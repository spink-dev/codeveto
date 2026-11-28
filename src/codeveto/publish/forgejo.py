"""``codeveto publish forgejo``: one commit status and one sticky comment (SPEC 10.5).

The API base is ``GITHUB_SERVER_URL`` + ``/api/v1`` (the runner's own
instance), the token ``GITHUB_TOKEN`` (the automatic workflow token, sent as
``Authorization: token``). The event must be ``pull_request_target``.

1. The report is checked as untrusted exactly as for GitHub
   (:mod:`.untrusted`). A missing or rejected report still publishes: the
   status is ``error`` and the comment says why.
2. The pull request's diff (``GET /repos/{o}/{r}/pulls/{n}.diff``) decides
   which findings are on lines it changes (:mod:`.diff`); the rest are
   dropped and counted.
3. The token's identity and the existing comments are read, and the pull
   request is re-read: when it is closed or its head or base moved, nothing is
   posted (a newer run will).
4. ``POST /repos/{o}/{r}/statuses/{head}`` with context ``codeveto / review``:
   ``success`` (clear), ``failure`` (vetoed), ``error`` (incomplete, missing or
   rejected report). Then the sticky comment (``<!-- codeveto:summary -->``),
   created or updated, only this identity's (``CODEVETO_COMMENT=false`` skips
   it).

Forgejo runners may not honour every workflow command, so the text rendering
goes to the log with every line prefixed ``codeveto | ``. The exit code is 0
when everything was published (or skipped because the pull request moved),
2 otherwise; it never changes the review's own exit code.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any, TextIO

from codeveto.publish import PublishError
from codeveto.publish.common import Output
from codeveto.publish.diff import parse_unified, placement
from codeveto.publish.event import Event, read_event
from codeveto.publish.http import Client
from codeveto.publish.pull import (
    SUMMARY_MARKER,
    Checked,
    bot_login,
    failure_body,
    identity,
    moved,
    read_checked_report,
    upsert_sticky,
)
from codeveto.render import RenderOptions, markdown
from codeveto.render import text as text_renderer

Sleep = Callable[[float], None] | None

__all__ = ["BOT_LOGIN", "CONTEXT", "publish", "status_for"]

CONTEXT = "codeveto / review"
BOT_LOGIN = "forgejo-actions"
MAX_COMMENT_PAGES = 50
_RUN = re.compile(r"[1-9][0-9]{0,17}")


def status_for(checked: Checked) -> tuple[str, str]:
    """The commit status ``(state, description)`` for a report outcome."""
    report = checked.report
    if report is None:
        if checked.missing:
            return "error", "CodeVeto did not complete"
        return "error", "CodeVeto report rejected"
    verdict = report["verdict"]
    blocking = report["summary"]["blocking"]
    if verdict == "clear":
        return "success", "No blocking findings"
    if verdict == "vetoed":
        return "failure", f"{blocking} blocking finding{'s' if blocking != 1 else ''}"
    return "error", "Review incomplete"


def publish(
    environ: Mapping[str, str],
    report_path: str,
    *,
    sleep: Sleep = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Publish the report at ``report_path`` for this Forgejo Actions run."""
    out = Output(environ, stdout=stdout, stderr=stderr)
    try:
        return _publish(environ, report_path, out, sleep)
    finally:
        out.finish()


def _log(out: Output, report: Mapping[str, Any]) -> None:
    body = text_renderer.render(report, RenderOptions(color=False))
    for line in body.splitlines():
        out.stdout.write(f"codeveto | {line}\n")


def _target_url(environ: Mapping[str, str], event: Event) -> str | None:
    run = environ.get("GITHUB_RUN_NUMBER", "")
    if not _RUN.fullmatch(run):
        return None
    return f"{event.server_url}/{event.repo}/actions/runs/{run}"


def _publish(environ: Mapping[str, str], report_path: str, out: Output, sleep: Sleep) -> int:
    try:
        event = read_event(environ, "forgejo")
        client = Client(event.api_url, environ.get("GITHUB_TOKEN", ""), auth="token", sleep=sleep)
    except PublishError as exc:
        out.warn(f"not published: {exc}")
        return 2
    comment = environ.get("CODEVETO_COMMENT", "true").strip().lower() != "false"
    checked = read_checked_report(report_path, event, environ)
    notes: list[str] = []
    kept: list[Mapping[str, Any]] = []
    if checked.report is None:
        out.warn(checked.problem or "no report")
        out.body_in_summary = not checked.summarized
        body = failure_body(checked)
    else:
        report = checked.report
        _log(out, report)
        try:
            diff = client.request(
                "GET", f"/repos/{event.repo}/pulls/{event.number}.diff", accept="text/plain"
            ).body.decode("utf-8", "surrogateescape")
        except PublishError as exc:
            out.warn(f"the pull request's diff could not be read; no comment posted: {exc}")
            comment = False
            kept = list(report["findings"])
        else:
            files = parse_unified(diff)
            kept = [f for f in report["findings"] if placement(f, files) is not None]
            dropped = len(report["findings"]) - len(kept)
            if dropped:
                notes.append(
                    f"{dropped} finding(s) not on a line this pull request changes "
                    "(as Forgejo shows it) not published here; the job log lists every finding."
                )
        body = markdown.summary(report, findings=kept, notes=notes)
    out.body = body
    try:
        login = identity(client, bot_login(environ, BOT_LOGIN)) if comment else BOT_LOGIN
        comments: list[Any] = []
        if comment:
            comments, _ = client.paginate(
                f"/repos/{event.repo}/issues/{event.number}/comments",
                per_page=50,
                limit_param="limit",
                max_pages=MAX_COMMENT_PAGES,
            )
        if moved(client, event):
            out.body = (
                body.rstrip("\n") + "\n\nThe pull request moved (closed, or a new head or base) "
                "while this run reviewed it: nothing was posted to it.\n"
            )
            return 0
    except PublishError as exc:
        out.warn(f"the pull request could not be read; nothing was posted: {exc}")
        return 2
    state, description = status_for(checked)
    status: dict[str, Any] = {"state": state, "context": CONTEXT, "description": description}
    target = _target_url(environ, event)
    if target:
        status["target_url"] = target
    try:
        client.json("POST", f"/repos/{event.repo}/statuses/{event.head}", body=status)
    except PublishError as exc:
        out.warn(f"commit status not posted: {exc}")
    if comment:
        try:
            upsert_sticky(
                client,
                repo=event.repo,
                number=event.number or 0,
                login=login,
                comments=comments,
                body=f"{SUMMARY_MARKER}\n{body}",
            )
        except PublishError as exc:
            out.warn(f"summary comment not posted: {exc}")
    return 2 if out.warnings else 0
