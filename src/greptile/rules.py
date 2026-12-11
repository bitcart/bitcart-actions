"""Decisions shared by the review command and the webhook relay, on plain API data."""

import re

GITHUB_APP_MENTION = "@greptileai"
REVIEWED_STATES = {"success", "failure"}
REVIEW_ACTIONS = {"opened", "reopened", "synchronized", "edited"}
TIERS = ("base", "plus", "apex")
TIER_LABELS = {"review: plus": "plus", "review: apex": "apex"}
REQUESTED_TIER_RE = re.compile(r"\b(apex|plus)\b", re.IGNORECASE)


def mention_pattern(mention: str, bot_login: str) -> re.Pattern[str]:
    mentions = {mention, GITHUB_APP_MENTION, f"@{bot_login}"}
    names = "|".join(
        re.escape(name) for name in sorted(mentions, key=len, reverse=True)
    )
    return re.compile(rf"(?<![\w@])(?:{names})(?![\w-])", re.IGNORECASE)


def request_text(comment: dict, mention: str, bot_login: str) -> str | None:
    author = (comment.get("user") or {}).get("login", "")
    body = comment.get("body") or ""
    pattern = mention_pattern(mention, bot_login)
    if author == bot_login or not pattern.search(body):
        return None
    else:
        return pattern.sub("", body).strip()


def highest_tier(*tiers: str | None) -> str | None:
    chosen = [tier for tier in tiers if tier in TIERS]
    return max(chosen, key=TIERS.index) if chosen else None


def label_effort(pr: dict) -> str | None:
    names = [label.get("name") for label in pr.get("labels") or []]
    return highest_tier(*(TIER_LABELS.get(name) for name in names))


def requested_effort(text: str) -> str | None:
    tiers = {match.lower() for match in REQUESTED_TIER_RE.findall(text)}
    return "apex" if "apex" in tiers else "plus" if "plus" in tiers else None


def skip_reason(pr: dict, repository: str, requested: bool) -> str | None:
    head_repo = (pr.get("head") or {}).get("repo") or {}
    if pr.get("state") != "open":
        return "the pull request is not open"
    elif head_repo.get("full_name") != repository:
        return "the pull request comes from a fork"
    elif pr.get("draft") and not requested:
        return "the pull request is a draft"
    else:
        return None


def author_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(".*".join(map(re.escape, pattern.split("*"))), re.IGNORECASE)


def excluded_author(pr: dict, patterns: tuple[str, ...]) -> str | None:
    author = (pr.get("user") or {}).get("login", "")
    if any(author_pattern(pattern).fullmatch(author) for pattern in patterns):
        return author
    else:
        return None


def latest_state(statuses: list[dict], context: str) -> str | None:
    matching = [status for status in statuses if status.get("context") == context]
    return (
        max(matching, key=lambda status: status["id"])["status"] if matching else None
    )


def comment_on_pr(comment: dict, pr_number: int) -> bool:
    url = comment.get("pull_request_url") or comment.get("issue_url") or ""
    return re.search(rf"/(?:pulls|issues)/{pr_number}$", url) is not None
