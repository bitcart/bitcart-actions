"""Async Forgejo API client scoped to one repository."""

import dataclasses
import json
import urllib.parse
from typing import Any

from aiohttp import ClientSession, ClientTimeout

from greptile import rules

PAGE_SIZE = 50
MISSING_WORKFLOW_STATUSES = {400, 404}


class ForgejoError(Exception):
    def __init__(self, status: int, method: str, path: str, body: str):
        super().__init__(f"{method} {path} returned {status}: {body[:500]}")
        self.status = status


def open_session(token: str, timeout_seconds: int) -> ClientSession:
    return ClientSession(
        headers={"Authorization": f"token {token}", "Accept": "application/json"},
        timeout=ClientTimeout(total=timeout_seconds),
    )


class Forgejo:
    def __init__(self, session: ClientSession, api_url: str, repository: str):
        self.session = session
        self.api_url = api_url.rstrip("/")
        self.repository = repository
        self.path = f"/repos/{urllib.parse.quote(repository, safe='/')}"

    async def request(
        self,
        method: str,
        path: str,
        body: object = None,
        query: dict[str, int | str] | None = None,
    ) -> Any:
        async with self.session.request(
            method, self.api_url + self.path + path, json=body, params=query
        ) as response:
            text = await response.text()
            if response.status >= 400:
                raise ForgejoError(response.status, method, self.path + path, text)
            return json.loads(text) if text else None

    async def paginate(self, path: str) -> list[dict]:
        items: list[dict] = []
        page = 1
        while True:
            batch = await self.request(
                "GET", path, query={"page": page, "limit": PAGE_SIZE}
            )
            items.extend(batch)
            if len(batch) < PAGE_SIZE:
                return items
            page += 1

    async def latest_status(self, sha: str, context: str) -> str | None:
        return rules.latest_state(
            await self.paginate(f"/commits/{sha}/statuses"), context
        )

    async def writers(self) -> set[str]:
        users = await self.request("GET", "/assignees") or []
        return {user["login"] for user in users if user.get("login")}

    async def can_write(self, login: str) -> bool:
        return login in await self.writers()

    async def dispatch(self, workflow: str, ref: str, inputs: dict[str, str]) -> bool:
        try:
            await self.request(
                "POST",
                f"/actions/workflows/{workflow}/dispatches",
                {"ref": ref, "inputs": inputs},
            )
        except ForgejoError as error:
            if error.status in MISSING_WORKFLOW_STATUSES:
                return False
            else:
                raise
        return True


@dataclasses.dataclass(frozen=True)
class Reactions:
    forgejo: Forgejo
    path: str
    bot_login: str

    @classmethod
    def on_pr(cls, forgejo: Forgejo, pr_number: int, bot_login: str) -> "Reactions":
        return cls(forgejo, f"/issues/{pr_number}/reactions", bot_login)

    @classmethod
    def on_comment(
        cls, forgejo: Forgejo, comment_id: int, bot_login: str
    ) -> "Reactions":
        return cls(forgejo, f"/issues/comments/{comment_id}/reactions", bot_login)

    async def has(self, content: str) -> bool:
        return any(
            reaction.get("content") == content
            and (reaction.get("user") or {}).get("login") == self.bot_login
            for reaction in await self.forgejo.request("GET", self.path) or []
        )

    async def add(self, content: str) -> None:
        if not await self.has(content):
            await self.forgejo.request("POST", self.path, {"content": content})

    async def remove(self, content: str) -> None:
        if await self.has(content):
            await self.forgejo.request("DELETE", self.path, {"content": content})
