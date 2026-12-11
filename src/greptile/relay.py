"""Dispatch Greptile review workflows from Forgejo webhooks, only for events that need a review.

Forgejo Actions creates a run for every pull request event and comment before any condition can
skip it, so filtering here keeps drafts, forks and ordinary comments from creating runs at all.

Environment:
    FORGEJO_API_URL  - Forgejo API base URL, e.g. http://server:3000/api/v1
    FORGEJO_TOKEN    - token acting as the review bot
    WEBHOOK_SECRET   - secret the webhook signs its deliveries with
    BOT_LOGIN        - login of the review bot
    MENTION          - mention that requests a review from a pull request comment
    STATUS_CONTEXT   - commit status context the review sets
    REVIEW_WORKFLOW  - workflow file dispatched for pull request events
    MENTION_WORKFLOW - workflow file dispatched for mentions
    EXCLUDE_AUTHORS  - space-separated logins, `*` matching any characters, whose pull requests
                       are reviewed only on a mention
    PORT             - port to listen on, 8080 by default
"""

import dataclasses
import hashlib
import hmac
import json
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable

from aiohttp import ClientError, ClientSession, web

from greptile import rules
from greptile.forgejo import Forgejo, ForgejoError, Reactions, open_session

DEFAULT_PORT = 8080
API_TIMEOUT_SECONDS = 10

log = logging.getLogger("greptile-relay")


@dataclasses.dataclass(frozen=True)
class Config:
    api_url: str
    token: str
    webhook_secret: bytes
    bot_login: str
    mention: str
    status_context: str
    review_workflow: str
    mention_workflow: str
    exclude_authors: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "Config":
        env = os.environ
        return cls(
            api_url=env["FORGEJO_API_URL"],
            token=env["FORGEJO_TOKEN"],
            webhook_secret=env["WEBHOOK_SECRET"].encode(),
            bot_login=env["BOT_LOGIN"],
            mention=env["MENTION"],
            status_context=env["STATUS_CONTEXT"],
            review_workflow=env["REVIEW_WORKFLOW"],
            mention_workflow=env["MENTION_WORKFLOW"],
            exclude_authors=tuple(env.get("EXCLUDE_AUTHORS", "").split()),
        )


CONFIG = web.AppKey("config", Config)
SESSION = web.AppKey("session", ClientSession)


@dataclasses.dataclass(frozen=True)
class Delivery:
    forgejo: Forgejo
    config: Config
    repository: dict
    payload: dict

    async def dispatch(self, workflow: str, inputs: dict[str, str]) -> bool:
        return await self.forgejo.dispatch(
            workflow, self.repository["default_branch"], inputs
        )

    async def acknowledge(self, reactions: Reactions) -> None:
        try:
            await reactions.add("eyes")
        except ForgejoError as error:
            log.warning("Reacting on %s failed: %s", reactions.path, error)


async def handle_pull_request(delivery: Delivery) -> str:
    config, forgejo = delivery.config, delivery.forgejo
    pr = delivery.payload["pull_request"]
    action = delivery.payload.get("action")
    if action not in rules.REVIEW_ACTIONS:
        return f"ignored action {action}"
    elif reason := rules.skip_reason(
        pr, delivery.repository["full_name"], requested=False
    ):
        return f"ignored: {reason}"
    elif author := rules.excluded_author(pr, config.exclude_authors):
        return f"ignored a pull request by excluded author {author}"
    elif (
        action == "edited"
        and await forgejo.latest_status(pr["head"]["sha"], config.status_context)
        in rules.REVIEWED_STATES
    ):
        return "ignored an edit of a reviewed commit"
    elif not await delivery.dispatch(
        config.review_workflow, {"pull-request": str(pr["number"])}
    ):
        return "repository has no review workflow"
    else:
        await delivery.acknowledge(
            Reactions.on_pr(forgejo, pr["number"], config.bot_login)
        )
        return f"dispatched a review of #{pr['number']}"


async def handle_comment(delivery: Delivery) -> str:
    config, forgejo = delivery.config, delivery.forgejo
    comment = delivery.payload["comment"]
    number = delivery.payload["issue"]["number"]
    author = (comment.get("user") or {}).get("login", "")
    if delivery.payload.get("action") != "created" or not delivery.payload.get(
        "is_pull"
    ):
        return "ignored a comment that isn't new or isn't on a pull request"
    elif rules.request_text(comment, config.mention, config.bot_login) is None:
        return "ignored a comment without a mention"
    elif not await forgejo.can_write(author):
        return f"ignored a mention by {author}, who can't write to the repository"
    elif not await delivery.dispatch(
        config.mention_workflow,
        {"pull-request": str(number), "comment-id": str(comment["id"])},
    ):
        return "repository has no mention workflow"
    else:
        await delivery.acknowledge(
            Reactions.on_comment(forgejo, comment["id"], config.bot_login)
        )
        return f"dispatched a requested review of #{number}"


HANDLERS: dict[str, Callable[[Delivery], Awaitable[str]]] = {
    "pull_request": handle_pull_request,
    "issue_comment": handle_comment,
}


def signature_valid(secret: bytes, body: bytes, signature: str) -> bool:
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


async def webhook(request: web.Request) -> web.Response:
    config = request.app[CONFIG]
    body = await request.read()
    delivery_id = request.headers.get("X-Forgejo-Delivery")
    if not signature_valid(
        config.webhook_secret, body, request.headers.get("X-Forgejo-Signature", "")
    ):
        log.warning("Rejected a delivery with an invalid signature")
        return web.Response(status=401, text="invalid signature")
    handler = HANDLERS.get(request.headers.get("X-Forgejo-Event", ""))
    if handler is None:
        return web.Response(status=204)
    try:
        payload = json.loads(body)
        repository = payload["repository"]
        forgejo = Forgejo(request.app[SESSION], config.api_url, repository["full_name"])
        outcome = await handler(Delivery(forgejo, config, repository, payload))
    except (ForgejoError, ClientError, TimeoutError, KeyError, ValueError):
        log.exception("Handling %s failed", delivery_id)
        return web.Response(
            status=502, text="handling the delivery failed, see the relay log"
        )
    log.info("%s: %s", delivery_id, outcome)
    return web.Response(text=outcome)


def create_app(config: Config) -> web.Application:
    async def client_session(app: web.Application) -> AsyncIterator[None]:
        async with open_session(config.token, API_TIMEOUT_SECONDS) as session:
            app[SESSION] = session
            yield

    app = web.Application()
    app[CONFIG] = config
    app.router.add_post("/", webhook)
    app.cleanup_ctx.append(client_session)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    port = int(os.environ.get("PORT") or DEFAULT_PORT)
    web.run_app(create_app(Config.from_env()), port=port, access_log=None, print=None)
