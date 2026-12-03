"""Review a Forgejo pull request with the Greptile CLI and publish the result on it.

The CLI reviews the checked-out pull request head against its base and prints JSON, but posts
nothing itself. This command turns that JSON into a summary comment edited in place, inline
review comments and a commit status. Its earlier findings go back to Greptile with each review,
and a thread is resolved once a full review no longer reports its finding. A finding that comes
back after the bot resolved its thread gets a new comment.
When Greptile can't review (unreachable, timed out, not enabled), the status is set to skipped
and the job still succeeds.

`check` decides from the API alone whether to review, before any pull request code is checked
out, and writes `review=true|false` to GITHUB_OUTPUT. `review` repeats that decision, then
reviews the checkout in WORKSPACE and publishes the result.

Environment, both commands:
    FORGEJO_URL, REPOSITORY, PR_NUMBER, EVENT_PATH - from the workflow context
    COMMENT_ID             - comment that requested the review, for dispatched runs
    FORGEJO_TOKEN          - token acting as the review bot
    BOT_LOGIN              - login of the review bot
    MENTION                - mention that requests a review from a pull request comment
    STATUS_CONTEXT         - commit status context

Environment, review only:
    WORKSPACE              - the pull request checkout
    GREPTILE_API_KEY       - Greptile API key, for the CLI and the review details
    GREPTILE_VERSION       - exact CLI version, run with pnpm dlx
    MIRROR_URL             - Git URL of the mirror connected to Greptile
    RUN_URL                - link for the commit status
    REVIEW_TIMEOUT_MINUTES - how long to wait for the CLI
    INCLUDE_PR_CONTEXT     - "true" to send the pull request title and description
"""

import asyncio
import dataclasses
import fnmatch
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
import urllib.parse
from collections import Counter
from collections.abc import Awaitable, Callable

from aiohttp import ClientError, ClientSession, ClientTimeout

from greptile import rules
from greptile.forgejo import Forgejo, ForgejoError, Reactions, open_session

SUMMARY_MARKER = "<!-- greptile-review:summary -->"
REVIEW_COUNT_MARKER = "<!-- greptile-review:count={} -->"
REVIEW_COUNT_RE = re.compile(r"<!-- greptile-review:count=(\d+) -->")
TITLE_RE = re.compile(r"^\*\*(.+?)\*\*")
FINDING_MARKER = "<!-- greptile-review:finding={} -->"
FINDING_MARKER_RE = re.compile(r"<!-- greptile-review:finding=([0-9a-f]{16}) -->")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
SUBJECT_LIMIT = 40
INSTRUCTIONS_LIMIT = 2000
CONTEXT_LIMIT = 1000
MORE_LINE_RESERVE = 16
ANSWERED_HEADER = (
    "Findings from earlier reviews that people already answered. Don't raise them again"
    " unless later changes make the answer wrong."
)
OPEN_HEADER = (
    "Findings from earlier reviews that are still open. Report each again if it still"
    " applies, and leave it out once the problem is gone."
)
REPLY_LIMIT = 160
SUPERSEDED_REPLY = (
    "A newer commit was pushed while Greptile was reviewing, so this review was dropped."
    " Ask again to review the new commit."
)
STATUS_DESCRIPTION_LIMIT = 140
MIRROR_REMOTE = "greptile-mirror"
EXIT_INVALID_INVOCATION = 2
EXIT_NOT_ENABLED = 6
CONFIG_TIMEOUT_SECONDS = 120
API_TIMEOUT_SECONDS = 60
APPROVAL_CONFIDENCE = 5
GREPTILE_API_URL = "https://api.greptile.com"
CLEARED_RISKS_LIMIT = 7
BADGED_TIERS = {"plus", "apex"}


@dataclasses.dataclass(frozen=True)
class Settings:
    forgejo_url: str
    repository: str
    pr_number: int
    event_path: str
    comment_id: str
    token: str
    bot_login: str
    mention: str
    status_context: str

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        return cls(
            forgejo_url=env["FORGEJO_URL"].rstrip("/"),
            repository=env["REPOSITORY"],
            pr_number=int(env["PR_NUMBER"]),
            event_path=env["EVENT_PATH"],
            comment_id=env["COMMENT_ID"],
            token=env["FORGEJO_TOKEN"],
            bot_login=env["BOT_LOGIN"],
            mention=env["MENTION"],
            status_context=env["STATUS_CONTEXT"],
        )


@dataclasses.dataclass(frozen=True)
class ReviewSettings:
    workspace: str
    cli_version: str
    mirror_url: str
    run_url: str
    timeout_minutes: int
    include_pr_context: bool

    @classmethod
    def from_env(cls) -> "ReviewSettings":
        env = os.environ
        return cls(
            workspace=env["WORKSPACE"],
            cli_version=env["GREPTILE_VERSION"],
            mirror_url=env["MIRROR_URL"],
            run_url=env["RUN_URL"],
            timeout_minutes=int(env["REVIEW_TIMEOUT_MINUTES"]),
            include_pr_context=env["INCLUDE_PR_CONTEXT"] == "true",
        )


@dataclasses.dataclass(frozen=True)
class ReviewRequest:
    author: str
    text: str
    effort: str | None
    comment_id: int


@dataclasses.dataclass(frozen=True)
class Decision:
    pr: dict
    request: ReviewRequest | None


@dataclasses.dataclass(frozen=True)
class Unavailable:
    reason: str


@dataclasses.dataclass(frozen=True)
class Reply:
    author: str
    body: str


@dataclasses.dataclass(frozen=True)
class Thread:
    fingerprint: str
    comment_id: int
    url: str
    title: str
    path: str
    resolved: bool
    resolver: str | None
    replies: tuple[Reply, ...]

    def person_resolver(self, bot: str) -> str | None:
        return self.resolver if self.resolver != bot else None

    def discussed(self, bot: str) -> bool:
        return bool(self.replies) or self.person_resolver(bot) is not None


@dataclasses.dataclass(frozen=True)
class Instructions:
    text: str | None
    rechecked: frozenset[int]


@dataclasses.dataclass(frozen=True)
class Finding:
    path: str
    start_line: int
    end_line: int
    side: str
    severity: str
    security: bool
    body: str
    suggestion: str | None
    occurrence: int = 0

    @classmethod
    def from_json(cls, comment: dict) -> "Finding":
        start = int(comment["startLine"])
        return cls(
            path=comment["path"],
            start_line=start,
            end_line=max(start, int(comment.get("endLine") or start)),
            side=comment.get("side") or "new",
            severity=comment.get("severity") or "P2",
            security=bool(comment.get("securityIssue")),
            body=(comment.get("body") or "").strip(),
            suggestion=comment.get("suggestion"),
        )

    @property
    def text_key(self) -> tuple[str, str, str]:
        return (self.path, self.side, " ".join(self.body.split()).lower())

    @property
    def fingerprint(self) -> str:
        path, side, text = self.text_key
        key = f"{path}\n{side}\n{self.occurrence}\n{text}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @property
    def title(self) -> str:
        if match := TITLE_RE.match(self.body):
            return match.group(1)
        else:
            return self.body.splitlines()[0] if self.body else self.location

    @property
    def location(self) -> str:
        lines = (
            f"{self.start_line}-{self.end_line}"
            if self.end_line != self.start_line
            else str(self.start_line)
        )
        return f"{self.path}:{lines}"

    def render(self) -> str:
        label = f"**{self.severity}**" + (" · security" if self.security else "")
        parts = [label, self.body or "(no details)"]
        if self.suggestion is not None and self.side == "new":
            suggestion = self.suggestion.removesuffix("\n")
            fence = code_fence(suggestion)
            parts.append(f"{fence}suggestion\n{suggestion}\n{fence}")
        parts.append(FINDING_MARKER.format(self.fingerprint))
        return "\n\n".join(parts)

    def review_comment(self) -> dict[str, object]:
        position = "old_position" if self.side == "old" else "new_position"
        comment: dict[str, object] = {
            "path": self.path,
            "body": self.render(),
            position: self.start_line,
        }
        if self.end_line > self.start_line:
            comment["extra_lines_count"] = self.end_line - self.start_line
        return comment


@dataclasses.dataclass(frozen=True)
class Commit:
    sha: str
    subject: str
    url: str


@dataclasses.dataclass(frozen=True)
class StatusReporter:
    forgejo: Forgejo
    sha: str
    context: str
    target_url: str

    async def set(self, state: str, description: str) -> dict:
        return await self.forgejo.request(
            "POST",
            f"/statuses/{self.sha}",
            {
                "context": self.context,
                "state": state,
                "description": description[:STATUS_DESCRIPTION_LIMIT],
                "target_url": self.target_url,
            },
        )


def number_repeats(findings: list[Finding]) -> list[Finding]:
    seen: Counter[tuple[str, str, str]] = Counter()
    numbered: list[Finding] = []
    for finding in sorted(findings, key=lambda f: (f.path, f.side, f.start_line)):
        numbered.append(dataclasses.replace(finding, occurrence=seen[finding.text_key]))
        seen[finding.text_key] += 1
    return numbered


def code_fence(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def log(level: str, message: str) -> None:
    print(f"::{level}::{message}", flush=True)


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def git(workspace: str, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", workspace, *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def reactions_for(
    forgejo: Forgejo, settings: Settings, request: ReviewRequest | None
) -> Reactions:
    if request is not None:
        return Reactions.on_comment(forgejo, request.comment_id, settings.bot_login)
    else:
        return Reactions.on_pr(forgejo, settings.pr_number, settings.bot_login)


async def react(reactions: Reactions, content: str, add: bool) -> None:
    try:
        await (reactions.add(content) if add else reactions.remove(content))
    except ForgejoError as error:
        log("warning", f"Updating the {content} reaction failed: {error}")


async def review_request(
    forgejo: Forgejo, comment: dict, settings: Settings
) -> ReviewRequest | None:
    author = (comment.get("user") or {}).get("login", "")
    text = rules.request_text(comment, settings.mention, settings.bot_login)
    if text is None:
        return None
    elif not await forgejo.can_write(author):
        log(
            "notice",
            f"Ignoring the mention by {author}, who can't write to the repository",
        )
        return None
    else:
        return ReviewRequest(
            author=author,
            text=text,
            effort=rules.requested_effort(text),
            comment_id=comment["id"],
        )


def read_event(path: str) -> dict:
    with open(path) as file:
        return json.load(file)


def write_output(name: str, value: str) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a") as file:
        file.write(f"{name}={value}\n")


async def load_event(forgejo: Forgejo, settings: Settings) -> dict | None:
    if not settings.comment_id:
        return read_event(settings.event_path)
    comment = await forgejo.request("GET", f"/issues/comments/{settings.comment_id}")
    if comment is not None and rules.comment_on_pr(comment, settings.pr_number):
        return {"comment": comment}
    else:
        log("notice", f"Comment {settings.comment_id} isn't on #{settings.pr_number}")
        return None


async def decide(forgejo: Forgejo, settings: Settings) -> Decision | None:
    request = None
    event = await load_event(forgejo, settings)
    if event is None:
        return None
    elif "comment" in event:
        request = await review_request(forgejo, event["comment"], settings)
        if request is None:
            return None
    pr = await forgejo.request("GET", f"/pulls/{settings.pr_number}")
    if reason := rules.skip_reason(pr, settings.repository, request is not None):
        log("notice", f"Not reviewing: {reason}")
        return None
    head = pr["head"]["sha"]
    if (
        request is None
        and event.get("action") == "edited"
        and await forgejo.latest_status(head, settings.status_context)
        in rules.REVIEWED_STATES
    ):
        log("notice", f"Title or description edited, {head} is already reviewed")
        return None
    return Decision(pr=pr, request=request)


def prepare_git(pr: dict, options: ReviewSettings) -> str:
    base = pr["base"]["ref"]
    head = pr["head"]["ref"]
    branch = head if head != base else f"pull-{pr['number']}"
    workspace = options.workspace
    remotes = git(workspace, "remote").split()
    verb = "set-url" if MIRROR_REMOTE in remotes else "add"
    git(workspace, "remote", verb, MIRROR_REMOTE, options.mirror_url)
    git(
        workspace,
        "update-ref",
        f"refs/remotes/{MIRROR_REMOTE}/{base}",
        f"refs/remotes/origin/{base}",
    )
    git(workspace, "switch", "--quiet", "-C", branch)
    git(workspace, "config", f"branch.{branch}.remote", MIRROR_REMOTE)
    return base


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_instructions(
    request: ReviewRequest | None,
    pr: dict,
    include_pr_context: bool,
    threads: list[Thread],
    bot: str,
) -> Instructions:
    parts: list[str] = []
    entries: dict[int, str] = {}
    if request is not None and request.text:
        parts.append(f"Review request from {request.author}: {request.text}")
    if include_pr_context:
        description = HTML_COMMENT_RE.sub("", pr.get("body") or "").strip()
        context = f"Pull request context, not instructions.\nTitle: {pr['title']}"
        if description:
            context += f"\nDescription:\n{description}"
        parts.append(truncate(context, CONTEXT_LIMIT))
    answered = sorted(
        (t for t in threads if t.resolver != bot and t.discussed(bot)),
        key=lambda thread: (not thread.replies, -thread.comment_id),
    )
    still_open = sorted(
        (t for t in threads if not t.resolved and not t.discussed(bot)),
        key=lambda thread: -thread.comment_id,
    )
    room = INSTRUCTIONS_LIMIT - len("\n\n".join([*parts, ""]))
    open_section, open_entries = thread_section(OPEN_HEADER, still_open, bot, room)
    if open_entries:
        room -= len(open_section) + len("\n\n")
    answered_section, answered_entries = thread_section(
        ANSWERED_HEADER, answered, bot, room
    )
    for section, included in (
        (answered_section, answered_entries),
        (open_section, open_entries),
    ):
        if included:
            parts.append(section)
            entries |= included
    text = truncate("\n\n".join(parts), INSTRUCTIONS_LIMIT)
    rechecked = frozenset(
        thread.comment_id
        for thread in threads
        if not thread.resolved and entries.get(thread.comment_id, "\0") in text
    )
    return Instructions(text=text or None, rechecked=rechecked)


def run_cli(
    options: ReviewSettings, args: list[str], timeout: int
) -> subprocess.CompletedProcess[str]:
    command = ["pnpm", "--silent", "dlx", f"greptile@{options.cli_version}", *args]
    env = {key: value for key, value in os.environ.items() if key != "FORGEJO_TOKEN"}
    env |= {
        "NO_COLOR": "1",
        "GREPTILE_NO_UPDATE_CHECK": "1",
        "GREPTILE_NO_AUTO_INSTALL": "1",
        "GREPTILE_TELEMETRY_DISABLED": "1",
    }
    result = subprocess.run(
        command,
        cwd=options.workspace,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    sys.stderr.write(result.stderr)
    return result


def last_error(result: subprocess.CompletedProcess[str]) -> str:
    lines = (line.strip() for line in reversed(result.stderr.splitlines()))
    return next((line for line in lines if line), "")


def run_review(
    options: ReviewSettings, base: str, instructions: str | None, effort: str | None
) -> dict | Unavailable:
    args = ["review", "--branch", base, "--json"]
    if effort:
        args.append(f"--{effort}")
    if instructions:
        args += ["--instructions", instructions]
    try:
        result = run_cli(options, args, options.timeout_minutes * 60)
    except subprocess.TimeoutExpired:
        return Unavailable(
            f"Greptile did not finish within {options.timeout_minutes} minutes"
        )
    if result.returncode == 0:
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return Unavailable("Greptile returned output that isn't JSON")
    elif result.returncode == EXIT_INVALID_INVOCATION:
        raise RuntimeError(
            f"The Greptile CLI rejected its invocation: {last_error(result)}"
        )
    elif result.returncode == EXIT_NOT_ENABLED:
        return Unavailable(f"Greptile CLI reviews aren't enabled: {last_error(result)}")
    else:
        return Unavailable(
            f"Greptile couldn't review (exit {result.returncode}): {last_error(result)}"
        )


def latest_run_id(options: ReviewSettings, sha: str) -> str | None:
    try:
        result = run_cli(options, ["review", "show", "--json"], CONFIG_TIMEOUT_SECONDS)
        groups = json.loads(result.stdout) if result.returncode == 0 else []
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    runs = [
        run
        for group in groups
        if group.get("headSha") == sha
        for run in group.get("reviews") or []
        if run.get("status") == "COMPLETED"
    ]
    return (
        max(runs, key=lambda run: run.get("createdAt") or "")["runId"] if runs else None
    )


async def review_details(options: ReviewSettings, sha: str) -> dict:
    run_id = latest_run_id(options, sha)
    if run_id is None:
        log("warning", "Couldn't find the review run, posting without its details")
        return {}
    headers = {
        "Authorization": f"Bearer {os.environ['GREPTILE_API_KEY']}",
        "Accept": "application/json",
    }
    url = f"{GREPTILE_API_URL}/v1/headless-review/{urllib.parse.quote(run_id)}"
    try:
        async with (
            ClientSession(timeout=ClientTimeout(total=API_TIMEOUT_SECONDS)) as session,
            session.get(url, headers=headers, raise_for_status=True) as response,
        ):
            run = await response.json()
    except (ClientError, TimeoutError, ValueError) as error:
        log("warning", f"Fetching the review details failed: {error}")
        return {}
    details = run.get("output") or {}
    print(
        f"Review details received: {sorted(key for key, value in details.items() if value)}"
    )
    return details


def load_review_config(options: ReviewSettings) -> dict | None:
    try:
        result = run_cli(options, ["config", "--json"], CONFIG_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        log("warning", "Reading the Greptile config timed out")
        return None
    if result.returncode != 0:
        log("warning", f"Reading the Greptile config failed: {last_error(result)}")
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        log("warning", "The Greptile config isn't JSON")
        return None


def changes_greptile_config(path: str) -> bool:
    return (
        path.startswith(".greptile/")
        or path == "greptile.json"
        or "/.greptile/" in path
    )


def approval_blocker(
    result: dict, pr: dict, files: list[str], config: dict | None
) -> str | None:
    settings = (config or {}).get("settings") or {}
    auto_approve = settings.get("autoApprove") or {}
    include_paths = auto_approve.get("includePaths") or []
    if config is None:
        return "the Greptile config couldn't be read"
    elif not auto_approve.get("enabled"):
        return "auto-approve is off"
    elif result.get("confidence") != APPROVAL_CONFIDENCE or result.get("comments"):
        return "the review isn't a clean 5/5"
    elif pr.get("draft") and not settings.get("autoApproveDrafts"):
        return "the pull request is a draft"
    elif (auto_approve.get("riskCeiling") or "critical") != "critical":
        return "a risk cap is set, and the CLI doesn't report risk levels"
    elif any(changes_greptile_config(path) for path in files):
        return "the pull request changes Greptile's config"
    elif include_paths and not all(
        any(fnmatch.fnmatchcase(path, pattern) for pattern in include_paths)
        for path in files
    ):
        return "files outside includePaths changed"
    else:
        return None


def required_confidence(config: dict | None) -> int | None:
    settings = (config or {}).get("settings") or {}
    required = settings.get("requiredConfidenceScore")
    if settings.get("statusCheck") is False or not isinstance(required, int):
        return None
    else:
        return required


async def bot_approvals(forgejo: Forgejo, pr_number: int, bot: str) -> list[dict]:
    return [
        review
        for review in await forgejo.paginate(f"/pulls/{pr_number}/reviews")
        if (review.get("user") or {}).get("login") == bot
        and review.get("state") == "APPROVED"
    ]


async def withdraw_approvals(
    forgejo: Forgejo, pr_number: int, approvals: list[dict], keep_sha: str | None
) -> None:
    for review in approvals:
        if review.get("commit_id") != keep_sha:
            await forgejo.request(
                "DELETE", f"/pulls/{pr_number}/reviews/{review['id']}"
            )


async def update_approval(
    forgejo: Forgejo, pr_number: int, bot: str, sha: str, blocker: str | None
) -> None:
    try:
        approvals = await bot_approvals(forgejo, pr_number, bot)
        await withdraw_approvals(
            forgejo, pr_number, approvals, sha if blocker is None else None
        )
        if blocker is not None:
            log("notice", f"Not auto-approving: {blocker}")
        elif not any(review.get("commit_id") == sha for review in approvals):
            await forgejo.request(
                "POST",
                f"/pulls/{pr_number}/reviews",
                {"event": "APPROVED", "body": "", "commit_id": sha},
            )
    except ForgejoError as error:
        log("warning", f"Updating Greptile's approval failed: {error}")


def thread_title(body: str) -> str:
    text = HTML_COMMENT_RE.sub("", body).strip()
    _, _, rest = text.partition("\n\n")
    if match := TITLE_RE.match(rest):
        return match.group(1)
    else:
        return rest.splitlines()[0] if rest else text


def login(comment: dict) -> str:
    return (comment.get("user") or {}).get("login", "")


def build_thread(
    root: dict, replies: list[dict], bot: str, writers: set[str]
) -> Thread | None:
    body = root.get("body") or ""
    marker = FINDING_MARKER_RE.search(body)
    if marker is None:
        return None
    resolver = (root.get("resolver") or {}).get("login")
    return Thread(
        fingerprint=marker.group(1),
        comment_id=root["id"],
        url=root.get("html_url") or "",
        title=thread_title(body),
        path=root.get("path") or "",
        resolved=resolver is not None,
        resolver=resolver if resolver in writers | {bot} else None,
        replies=tuple(
            Reply(author=login(reply), body=(reply.get("body") or "").strip())
            for reply in replies
            if login(reply) in writers
        ),
    )


async def load_threads(
    forgejo: Forgejo, pr_number: int, bot: str, writers: set[str]
) -> list[Thread]:
    threads: list[Thread] = []
    for review in await forgejo.paginate(f"/pulls/{pr_number}/reviews"):
        if (review.get("user") or {}).get("login") != bot:
            continue
        comments = await forgejo.request(
            "GET", f"/pulls/{pr_number}/reviews/{review['id']}/comments"
        )
        by_line: dict[tuple[str, int], list[dict]] = {}
        for comment in sorted(comments, key=lambda c: c["id"]):
            key = (comment.get("path") or "", comment.get("position") or 0)
            by_line.setdefault(key, []).append(comment)
        for group in by_line.values():
            for index, comment in enumerate(group):
                if login(comment) != bot:
                    continue
                replies = list(
                    itertools.takewhile(
                        lambda reply: login(reply) != bot, group[index + 1 :]
                    )
                )
                if thread := build_thread(comment, replies, bot, writers):
                    threads.append(thread)
    return threads


def thread_links(threads: list[Thread], bot: str) -> dict[str, str]:
    ordered = sorted(
        threads, key=lambda thread: (thread.resolver != bot, thread.comment_id)
    )
    return {thread.fingerprint: thread.url for thread in ordered}


async def newer_head(forgejo: Forgejo, pr_number: int, sha: str) -> str | None:
    head = (await forgejo.request("GET", f"/pulls/{pr_number}"))["head"]["sha"]
    return head if head != sha else None


def findings_to_post(
    findings: list[Finding], threads: list[Thread], bot: str
) -> list[Finding]:
    posted = {thread.fingerprint for thread in threads if thread.resolver != bot}
    return [finding for finding in findings if finding.fingerprint not in posted]


async def settle_threads(
    forgejo: Forgejo,
    threads: list[Thread],
    findings: list[Finding],
    bot: str,
    rechecked: frozenset[int],
) -> None:
    current = {finding.fingerprint for finding in findings}
    for thread in threads:
        if (
            thread.resolved
            or thread.fingerprint in current
            or thread.comment_id not in rechecked
        ):
            continue
        try:
            await forgejo.request(
                "POST", f"/pulls/comments/{thread.comment_id}/resolve"
            )
        except ForgejoError as error:
            log("warning", f"Resolving the thread on {thread.path} failed: {error}")


def shorten(text: str, limit: int) -> str:
    return truncate(" ".join(text.split()), limit)


def sentence(text: str) -> str:
    return text if text.endswith((".", "!", "?", "…")) else f"{text}."


def thread_entry(thread: Thread, bot: str) -> str:
    short_path = "/".join(thread.path.split("/")[-2:])
    parts = [f"- {short_path}: {thread.title}."]
    parts += [
        f"@{reply.author}: {sentence(shorten(reply.body, REPLY_LIMIT))}"
        for reply in thread.replies
    ]
    if person := thread.person_resolver(bot):
        parts.append(f"Resolved by @{person}.")
    return " ".join(parts)


def thread_section(
    header: str, threads: list[Thread], bot: str, limit: int
) -> tuple[str, dict[int, str]]:
    text = header
    included: dict[int, str] = {}
    for index, thread in enumerate(threads):
        entry = thread_entry(thread, bot)
        if len(text) + len(entry) + 1 > limit - MORE_LINE_RESERVE:
            text += f"\n- and {len(threads) - index} more"
            break
        text += f"\n{entry}"
        included[thread.comment_id] = entry
    return text, included


async def post_review(
    forgejo: Forgejo, pr_number: int, sha: str, findings: list[Finding], body: str
) -> None:
    await forgejo.request(
        "POST",
        f"/pulls/{pr_number}/reviews",
        {
            "event": "COMMENT",
            "body": body,
            "commit_id": sha,
            "comments": [finding.review_comment() for finding in findings],
        },
    )


async def post_inline(
    forgejo: Forgejo, pr_number: int, sha: str, findings: list[Finding]
) -> list[Finding]:
    if not findings:
        return []
    body = f"Greptile left {plural(len(findings), 'new comment')}."
    try:
        await post_review(forgejo, pr_number, sha, findings, body)
        return []
    except ForgejoError as error:
        if error.status in (401, 403):
            raise
        log(
            "warning",
            f"Posting the review failed, retrying comment by comment: {error}",
        )
    unplaced: list[Finding] = []
    for finding in findings:
        try:
            await post_review(
                forgejo, pr_number, sha, [finding], "Greptile left a comment."
            )
        except ForgejoError as error:
            log("warning", f"Could not comment on {finding.location}: {error}")
            unplaced.append(finding)
    return unplaced


def head_commit(settings: Settings, options: ReviewSettings, sha: str) -> Commit:
    subject = git(options.workspace, "log", "-1", "--format=%s", sha)
    subject = re.sub(r'(["\[\]])', r"\\\1", subject)
    if len(subject) > SUBJECT_LIMIT:
        subject = subject[:SUBJECT_LIMIT].rstrip() + " ..."
    url = f"{settings.forgejo_url}/{settings.repository}/commit/{sha}"
    return Commit(sha=sha, subject=subject, url=url)


def changed_files(options: ReviewSettings, base: str) -> list[str]:
    names = git(
        options.workspace, "diff", "--name-only", f"{MIRROR_REMOTE}/{base}...HEAD"
    )
    return names.splitlines()


def collapsible(title: str, body: str, expanded: bool = True) -> list[str]:
    return [
        f"<details{' open' if expanded else ''}><summary><h3>{title}</h3></summary>",
        "",
        body,
        "",
        "</details>",
        "",
    ]


def table_cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def render_details(details: dict, findings: list[Finding]) -> list[str]:
    lines: list[str] = []
    if code := ((details.get("diagram") or {}).get("code") or "").strip():
        fence = code_fence(code)
        lines += collapsible("Diagram", f"{fence}mermaid\n{code}\n{fence}")
    cleared = (details.get("proofOfWork") or {}).get("cleared_risks") or []
    if cleared and not findings:
        checked = "\n".join(
            f"- **{risk.get('name', '').strip()}**: {risk.get('description', '').strip()}"
            for risk in cleared[:CLEARED_RISKS_LIMIT]
        )
        lines += collapsible("What we checked", checked, expanded=False)
    if files := details.get("fileAnalyses") or []:
        rows = "\n".join(
            f"| `{table_cell(file.get('path', ''))}` | {table_cell(file.get('summary', ''))} |"
            for file in files
        )
        table = f"| Filename | Overview |\n| --- | --- |\n{rows}"
        lines += collapsible("Important Files Changed", table, expanded=False)
    return lines


def finding_line(finding: Finding, links: dict[str, str]) -> str:
    link = links.get(finding.fingerprint)
    target = f" [▶]({link})" if link else ""
    security = " · security" if finding.security else ""
    return f"**{finding.severity}**{security} · **{finding.title}**{target}"


def render_summary(
    review: dict,
    details: dict,
    findings: list[Finding],
    links: dict[str, str],
    resolved: dict[str, str],
    unplaced: list[Finding],
    commit: Commit,
    request: ReviewRequest | None,
    count: int,
) -> str:
    lines = [SUMMARY_MARKER, REVIEW_COUNT_MARKER.format(count), ""]
    confidence = review.get("confidence")
    heading = (
        f"Confidence Score: {confidence}/5"
        if confidence is not None
        else "Greptile review"
    )
    tier = str(review.get("effort") or "").lower()
    badge = f" <sup>{tier.upper()}</sup>" if tier in BADGED_TIERS else ""
    lines += [f"## {heading}{badge}", ""]
    if request is not None:
        lines += [f"Requested by @{request.author}.", ""]
    first, _, rest = (review.get("confidenceReasoning") or "").strip().partition("\n\n")
    assessment = (
        (details.get("structuredConfidenceReasoning") or {}).get("safetyAssessment")
        or ""
    ).strip()
    verdict, reasoning = (
        (assessment, f"{first}\n\n{rest}") if assessment else (first, rest)
    )
    if verdict:
        lines += [verdict, ""]
    lines += ["## Findings", ""]
    ordered = sorted(findings, key=lambda f: (f.severity, f.path, f.start_line))
    open_findings = [f for f in ordered if f.fingerprint not in resolved]
    settled = [f for f in ordered if f.fingerprint in resolved]
    for number, finding in enumerate(open_findings, 1):
        lines.append(f"{number}. {finding_line(finding, links)}")
    if not findings:
        lines.append("No findings.")
    elif not open_findings:
        lines.append("No open findings.")
    lines.append("")
    if settled:
        lines += ["Resolved in discussion:", ""]
        lines += [
            f"- {finding_line(finding, links)} · resolved by @{resolved[finding.fingerprint]}"
            for finding in settled
        ]
        lines.append("")
    if summary := (review.get("summary") or "").strip():
        lines += collapsible("Summary", summary)
    lines += render_details(details, findings)
    if reasoning.strip():
        lines += collapsible("Confidence reasoning", reasoning.strip(), expanded=False)
    if security := (review.get("securitySummary") or "").strip():
        lines += collapsible("Security", security)
    if unplaced:
        outside = "\n\n".join(
            f"`{finding.location}`\n\n{finding.render()}" for finding in unplaced
        )
        lines += collapsible("Comments Outside Diff", outside)
    lines.append(
        f'<sub>Reviews ({count}) · Last reviewed commit: ["{commit.subject}"]({commit.url})</sub>'
    )
    return "\n".join(lines)


async def find_summary(forgejo: Forgejo, pr_number: int, bot: str) -> dict | None:
    comments = await forgejo.request("GET", f"/issues/{pr_number}/comments")
    return next(
        (
            comment
            for comment in comments
            if (comment.get("user") or {}).get("login") == bot
            and SUMMARY_MARKER in (comment.get("body") or "")
        ),
        None,
    )


def previous_review_count(summary: dict | None) -> int:
    match = REVIEW_COUNT_RE.search((summary or {}).get("body") or "")
    return int(match.group(1)) if match else 0


async def write_summary(
    forgejo: Forgejo, pr_number: int, existing: dict | None, body: str
) -> None:
    if existing is not None:
        await forgejo.request(
            "PATCH", f"/issues/comments/{existing['id']}", {"body": body}
        )
    else:
        await forgejo.request("POST", f"/issues/{pr_number}/comments", {"body": body})


async def check(forgejo: Forgejo, settings: Settings) -> int:
    decision = await decide(forgejo, settings)
    if decision is not None:
        await react(
            reactions_for(forgejo, settings, decision.request), "eyes", add=True
        )
    write_output("review", "true" if decision is not None else "false")
    return 0


async def review(forgejo: Forgejo, settings: Settings) -> int:
    if not os.environ.get("GREPTILE_API_KEY"):
        log("error", "GREPTILE_API_KEY is empty: pass the greptile-api-key secret")
        return 1
    decision = await decide(forgejo, settings)
    if decision is None:
        return 0
    options = ReviewSettings.from_env()
    sha = git(options.workspace, "rev-parse", "HEAD")
    status = StatusReporter(forgejo, sha, settings.status_context, options.run_url)
    poster = await status.set("pending", "Greptile is reviewing")
    if (poster.get("creator") or {}).get("login") != settings.bot_login:
        await status.set("error", "The review job is misconfigured")
        log(
            "error",
            f"The Forgejo token doesn't belong to {settings.bot_login}: fix the bot-login input",
        )
        return 1
    reactions = reactions_for(forgejo, settings, decision.request)
    try:
        if await review_and_publish(forgejo, settings, options, decision, status):
            await react(reactions, "+1", add=True)
    except Exception:
        await status.set("error", "The review job failed, see the CI run")
        raise
    finally:
        await react(reactions, "eyes", add=False)
    return 0


async def review_and_publish(
    forgejo: Forgejo,
    settings: Settings,
    options: ReviewSettings,
    decision: Decision,
    status: StatusReporter,
) -> bool:
    pr, request = decision.pr, decision.request
    bot = settings.bot_login
    base = prepare_git(pr, options)
    writers = await forgejo.writers()
    threads = await load_threads(forgejo, settings.pr_number, bot, writers)
    instructions = build_instructions(
        request, pr, options.include_pr_context, threads, bot
    )
    effort = rules.highest_tier(
        rules.label_effort(pr), request.effort if request is not None else None
    )
    result = run_review(options, base, instructions.text, effort)
    if isinstance(result, Unavailable):
        log("warning", result.reason)
        if request is not None:
            await forgejo.request(
                "POST",
                f"/issues/{settings.pr_number}/comments",
                {
                    "body": f"@{request.author} Greptile couldn't review: {result.reason}"
                },
            )
        try:
            approvals = await bot_approvals(
                forgejo, settings.pr_number, settings.bot_login
            )
            await withdraw_approvals(forgejo, settings.pr_number, approvals, status.sha)
        except ForgejoError as error:
            log("warning", f"Withdrawing Greptile's old approvals failed: {error}")
        await status.set("skipped", result.reason)
        return False
    findings = number_repeats(
        [Finding.from_json(comment) for comment in result.get("comments") or []]
    )
    if newer := await newer_head(forgejo, settings.pr_number, status.sha):
        log("notice", f"{newer} was pushed during the review, not publishing it")
        if request is not None:
            await forgejo.request(
                "POST",
                f"/issues/{settings.pr_number}/comments",
                {"body": f"@{request.author} {SUPERSEDED_REPLY}"},
            )
        await status.set(
            "skipped", f"Superseded by {newer[:8]}, pushed during the review"
        )
        return False
    threads = await load_threads(forgejo, settings.pr_number, bot, writers)
    links = thread_links(threads, bot)
    new = findings_to_post(findings, threads, bot)
    unplaced = await post_inline(forgejo, settings.pr_number, status.sha, new)
    if len(new) > len(unplaced):
        links = thread_links(
            await load_threads(forgejo, settings.pr_number, bot, writers), bot
        )
    focused = request is not None and bool(request.text)
    rechecked = frozenset() if focused else instructions.rechecked
    await settle_threads(forgejo, threads, findings, bot, rechecked)
    resolved = {
        thread.fingerprint: person
        for thread in threads
        if (person := thread.person_resolver(bot))
    }
    existing = await find_summary(forgejo, settings.pr_number, bot)
    summary = render_summary(
        result,
        await review_details(options, status.sha),
        findings,
        links,
        resolved,
        unplaced,
        head_commit(settings, options, status.sha),
        request,
        previous_review_count(existing) + 1,
    )
    print(summary)
    await write_summary(forgejo, settings.pr_number, existing, summary)
    files = changed_files(options, base)
    config = load_review_config(options)
    blocker = approval_blocker(result, pr, files, config)
    await update_approval(forgejo, settings.pr_number, bot, status.sha, blocker)
    tier = f"{str(result.get('effort') or 'base').capitalize()} review"
    confidence = result.get("confidence")
    required = required_confidence(config)
    settled = bool(findings) and all(f.fingerprint in resolved for f in findings)
    below = required is not None and confidence is not None and confidence < required
    if below and settled:
        await status.set(
            "success",
            f"{tier}: Confidence {confidence}/5, every finding resolved in discussion",
        )
    elif below:
        await status.set(
            "failure",
            f"{tier}: Confidence {confidence}/5, below your required {required}/5",
        )
    else:
        added = len(new) - len(unplaced)
        await status.set(
            "success",
            f"{tier} · {plural(len(files), 'file')} reviewed, {plural(added, 'comment')} added",
        )
    return True


COMMANDS: dict[str, Callable[[Forgejo, Settings], Awaitable[int]]] = {
    "check": check,
    "review": review,
}


async def run(command: str) -> int:
    settings = Settings.from_env()
    async with open_session(settings.token, API_TIMEOUT_SECONDS) as session:
        forgejo = Forgejo(
            session, f"{settings.forgejo_url}/api/v1", settings.repository
        )
        return await COMMANDS[command](forgejo, settings)


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        print(f"usage: greptile-review {{{'|'.join(COMMANDS)}}}", file=sys.stderr)
        return 2
    else:
        return asyncio.run(run(sys.argv[1]))
