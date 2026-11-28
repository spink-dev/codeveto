"""Pull-request steps both forges share: the report, the identity, the sticky comment, the re-check.

- :func:`read_checked_report`: load the report and run every untrusted-report
  check against the event, returning the report or a reason it is missing or
  rejected (never raising for those).
- :func:`identity`: the login of the token's user, so deduplication and the
  sticky comment only ever consider comments this identity wrote.
- :func:`upsert_sticky`: create or update the one summary comment marked
  :data:`SUMMARY_MARKER` that this identity wrote.
- :func:`moved`: re-read the pull request; true when it is closed or its head
  or base is no longer the event's (a newer run will publish).
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from codeveto.publish.event import Event
from codeveto.publish.http import Client, HttpError
from codeveto.publish.untrusted import ReportRejected, check_report, load_report
from codeveto.render import safe

__all__ = [
    "SUMMARY_MARKER",
    "Checked",
    "author",
    "bot_login",
    "failure_body",
    "identity",
    "is_own",
    "moved",
    "read_checked_report",
    "upsert_sticky",
]

SUMMARY_MARKER = "<!-- codeveto:summary -->"


@dataclass(frozen=True, slots=True)
class Checked:
    """The outcome of reading the report: ``report`` set, or ``problem`` saying why not.

    ``summarized``: the action's failed prepare step already wrote the reason
    to the job summary, so ``publish`` must not write it again.
    """

    report: dict[str, Any] | None
    problem: str | None
    missing: bool = False
    summarized: bool = False


def read_checked_report(
    path: str, event: Event, environ: Mapping[str, str] | None = None
) -> Checked:
    """The report at ``path`` if it passes every check (SPEC 10.4), else why not.

    When the action's prepare step did not get to the review
    (``CODEVETO_PREPARE_STATUS`` present and not ``review``), any file at
    ``path`` is ignored and the outcome is "did not complete" with the prepare
    step's message (``summarized`` when that step failed: it wrote the job
    summary itself). The outcome is also written as the step output
    ``report-status`` (``ok``, ``missing`` or ``rejected``) when
    ``$GITHUB_OUTPUT`` is set, so the action's last step can fail a run whose
    report was rejected.
    """
    env = environ or {}
    if "CODEVETO_PREPARE_STATUS" in env and env["CODEVETO_PREPARE_STATUS"] != "review":
        message = " ".join(env.get("CODEVETO_PREPARE_MESSAGE", "").split())
        checked = Checked(
            None,
            message or "the review was not prepared",
            missing=True,
            summarized=env["CODEVETO_PREPARE_STATUS"] == "fail",
        )
    elif not os.path.isfile(path):
        checked = Checked(None, "the review wrote no report", missing=True)
    else:
        try:
            report = load_report(path)
            check_report(report, head=event.head, base=event.base)
        except ReportRejected as exc:
            checked = Checked(None, f"report rejected: {exc}")
        else:
            checked = Checked(report, None)
    _report_status(env, checked)
    return checked


def _report_status(environ: Mapping[str, str], checked: Checked) -> None:
    output = environ.get("GITHUB_OUTPUT")
    if not output:
        return
    status = "ok" if checked.report is not None else "missing" if checked.missing else "rejected"
    try:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"report-status={status}\n")
    except OSError:
        pass  # the last step then falls back to the review's own exit code


def failure_body(checked: Checked) -> str:
    """The summary when there is no usable report (trusted text only)."""
    title = "CodeVeto did not complete" if checked.missing else "CodeVeto: report rejected"
    reason = checked.problem or "unknown reason"
    return (
        f"### {title}\n\n{safe.md_code(reason)}\n\n"
        "The check fails as incomplete (exit 2). See the job log.\n"
    )


def author(item: object) -> str | None:
    """The login that wrote a comment or review item."""
    if not isinstance(item, Mapping):
        return None
    user = item.get("user")
    login = user.get("login") if isinstance(user, Mapping) else None
    return login if isinstance(login, str) and login else None


_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,98}[A-Za-z0-9])?(?:\[bot\])?")


def bot_login(environ: Mapping[str, str], default: str) -> str:
    """The identity to assume when the token cannot read ``GET /user``.

    ``CODEVETO_BOT_LOGIN`` (the action's ``bot-login`` input) names it for a
    GitHub App or fine-grained token, such as ``my-app[bot]``; otherwise
    ``default`` (the forge's workflow-token bot).
    """
    value = environ.get("CODEVETO_BOT_LOGIN", "").strip()
    return value if value and _LOGIN.fullmatch(value) else default


def is_own(item: object, login: str) -> bool:
    """Did ``login`` write this comment?

    The author must be ``login``; when the forge also says which GitHub App
    performed it (``performed_via_github_app``), that App's bot must be the
    author too, so a comment is never taken as ours on a mismatched record.
    """
    if author(item) != login or not isinstance(item, Mapping):
        return False
    app = item.get("performed_via_github_app")
    if isinstance(app, Mapping):
        slug = app.get("slug")
        if isinstance(slug, str) and slug and login.endswith("[bot]"):
            return login == f"{slug}[bot]"
    return True


def identity(client: Client, fallback: str) -> str:
    """``GET /user``'s login; ``fallback`` when the token cannot read its own user.

    An installation token gets 403 here: GitHub's ``GITHUB_TOKEN`` acts as
    ``github-actions[bot]``, a GitHub App's token as the login given by
    :func:`bot_login`.
    """
    try:
        data = client.json("GET", "/user")
    except HttpError as exc:
        if exc.status in (401, 403, 404):
            return fallback
        raise
    login = data.get("login") if isinstance(data, Mapping) else None
    return login if isinstance(login, str) and login else fallback


def own_sticky(comments: Iterable[Any], login: str) -> Mapping[str, Any] | None:
    """The first summary comment ``login`` wrote, if any."""
    for comment in comments:
        if not isinstance(comment, Mapping) or not is_own(comment, login):
            continue
        body = comment.get("body")
        number = comment.get("id")
        if (
            isinstance(body, str)
            and body.startswith(SUMMARY_MARKER)
            and isinstance(number, int)
            and not isinstance(number, bool)
        ):
            return comment
    return None


def upsert_sticky(
    client: Client,
    *,
    repo: str,
    number: int,
    login: str,
    comments: Iterable[Any],
    body: str,
) -> str:
    """Update this identity's summary comment, or create one: ``"updated"`` or ``"created"``."""
    existing = own_sticky(comments, login)
    if existing is not None:
        client.json("PATCH", f"/repos/{repo}/issues/comments/{existing['id']}", body={"body": body})
        return "updated"
    client.json("POST", f"/repos/{repo}/issues/{number}/comments", body={"body": body})
    return "created"


def moved(client: Client, event: Event) -> bool:
    """Re-read the pull request: has its head or base moved since the event?"""
    data = client.json("GET", f"/repos/{event.repo}/pulls/{event.number}")
    if not isinstance(data, Mapping):
        raise HttpError("the pull request could not be read")
    head = data.get("head")
    base = data.get("base")
    head_sha = head.get("sha") if isinstance(head, Mapping) else None
    base_sha = base.get("sha") if isinstance(base, Mapping) else None
    state = data.get("state")
    return state != "open" or head_sha != event.head or base_sha != event.base
