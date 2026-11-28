"""``codeveto publish github``: annotations, job summary, sticky comment and one review (SPEC 10.4).

Order of work:

1. The event (:mod:`.event`) and the report, checked as untrusted
   (:mod:`.untrusted`). Without a usable report the job summary says why and,
   on a pull request, the sticky comment is updated to say so too (after the
   head re-check), so it never keeps showing an older verdict.
2. The text rendering goes to the job log with workflow commands stopped.
3. ``pull_request_target``: the pull request's files (``GET /pulls/{n}/files``,
   every page up to GitHub's 3,000-file limit) decide which findings are on
   lines it changes (:mod:`.diff`); the others are dropped and counted. The
   token's identity, the existing issue comments and review comments are
   read; the pull request is re-read and nothing is posted if its head or
   base moved. Then: annotations, the sticky summary comment
   (``<!-- codeveto:summary -->``, created or updated, only this identity's)
   and at most one review per run (``event: COMMENT``, ``commit_id`` the head,
   ``side`` ``RIGHT`` or ``LEFT``) with at most :data:`MAX_INLINE` inline
   comments that this identity has not already posted (fingerprint marker;
   outdated comments count as absent). The rest are only in the summary.
4. ``merge_group`` and ``push``: annotations and the job summary, no comments.
5. ``CODEVETO_SARIF=true``: the SARIF of the published findings is uploaded
   to code scanning (needs ``security-events: write``).

``CODEVETO_COMMENT=false`` turns off the comment and the review. Annotations
are capped at :data:`MAX_ANNOTATIONS` per level (GitHub shows no more per
step), blocking findings first. The token is ``GITHUB_TOKEN``.

The exit code is 0 when everything was published (or skipped because the
pull request moved) and 2 when something could not be; it never affects the
review's own exit code, which the action takes from the review step.
"""

from __future__ import annotations

import base64
import gzip
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, TextIO

from codeveto.publish import PublishError
from codeveto.publish.common import Output
from codeveto.publish.diff import FileLines, from_github_files, placement
from codeveto.publish.event import Event, read_event
from codeveto.publish.http import Client, HttpError
from codeveto.publish.pull import (
    SUMMARY_MARKER,
    bot_login,
    failure_body,
    identity,
    is_own,
    moved,
    read_checked_report,
    upsert_sticky,
)
from codeveto.render import github as annotations
from codeveto.render import markdown, safe
from codeveto.render import sarif as sarif_renderer

Sleep = Callable[[float], None] | None

__all__ = [
    "BOT_LOGIN",
    "MAX_ANNOTATIONS",
    "MAX_INLINE",
    "REVIEW_MARKER",
    "inline_body",
    "publish",
]

MAX_INLINE = 25
MAX_ANNOTATIONS = 10
MAX_FILE_PAGES = 30  # GitHub lists at most 3,000 files
MAX_COMMENT_PAGES = 50
BOT_LOGIN = "github-actions[bot]"
REVIEW_MARKER = "<!-- codeveto:review -->"
_FP = re.compile(r"<!-- codeveto:fp=([0-9a-f]{16}) -->")  # the whole first line, exactly
_RANK = {"error": 0, "warning": 1, "note": 2}
_SYMBOL = {"error": "✕", "warning": "▲", "note": "·"}
_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def _order(findings: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(findings, key=lambda f: (not f["blocking"], _RANK[f["severity"]]))


def inline_body(finding: Mapping[str, Any]) -> str:
    """The body of one inline review comment (fingerprint marker first)."""
    severity = finding["severity"]
    label = f"{_SYMBOL[severity]} {severity}"
    if finding["blocking"]:
        label = f"**{label}** (blocking)"
    lines = [
        f"<!-- codeveto:fp={finding['fingerprint']} -->",
        f"{label} · {safe.md_code(finding['rule'])}",
        "",
        safe.md_code(finding["message"]),
    ]
    if finding.get("hint"):
        lines += ["", f"Fix: {safe.md_code(finding['hint'])}"]
    return "\n".join(lines)


def _annotate(out: Output, findings: Sequence[Mapping[str, Any]]) -> int:
    """Print capped annotations, blocking first; return how many were left out."""
    shown = {"error": 0, "warning": 0, "note": 0}
    left = 0
    for finding in _order(findings):
        level = finding["severity"]
        if shown[level] >= MAX_ANNOTATIONS:
            left += 1
            continue
        shown[level] += 1
        out.command(annotations.annotation(finding))
    return left


def _posted(comments: Sequence[Any], login: str) -> set[str]:
    """Fingerprints this identity already has as current (not outdated) inline comments."""
    seen: set[str] = set()
    for comment in comments:
        if not isinstance(comment, Mapping) or not is_own(comment, login):
            continue
        if comment.get("line") is None:  # outdated: treated as absent
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        # Only the first line, exactly as inline_body writes it: a marker quoted in a
        # message (Markdown code breaks "<!--" anyway) never counts.
        match = _FP.fullmatch(body.split("\n", 1)[0])
        if match:
            seen.add(match.group(1))
    return seen


def _review_comment(finding: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "path": finding["path"],
        "line": finding["line"],
        "side": "LEFT" if finding["side"] == "old" else "RIGHT",
        "body": inline_body(finding),
    }


def _upload_sarif(
    client: Client, event: Event, report: Mapping[str, Any], findings: Sequence[Any]
) -> None:
    if event.ref is None:
        raise PublishError("SARIF upload needs a ref, and this event has none")
    log = sarif_renderer.build({**report, "findings": list(findings)})
    payload = base64.b64encode(gzip.compress(json.dumps(log).encode("utf-8"), mtime=0))
    client.json(
        "POST",
        f"/repos/{event.repo}/code-scanning/sarifs",
        body={
            "commit_sha": event.head,
            "ref": event.ref,
            "sarif": payload.decode("ascii"),
            "tool_name": "codeveto",
        },
    )


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def publish(
    environ: Mapping[str, str],
    report_path: str,
    *,
    sleep: Sleep = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Publish the report at ``report_path`` for this GitHub Actions run (see module docstring)."""
    out = Output(environ, stdout=stdout, stderr=stderr)
    try:
        return _publish(environ, report_path, out, sleep)
    finally:
        out.finish()


def _client(environ: Mapping[str, str], event: Event, sleep: Sleep) -> Client:
    return Client(
        event.api_url, environ.get("GITHUB_TOKEN", ""), auth="Bearer", headers=_HEADERS, sleep=sleep
    )


def _publish(environ: Mapping[str, str], report_path: str, out: Output, sleep: Sleep) -> int:
    try:
        event = read_event(environ, "github")
    except PublishError as exc:
        out.body = "### CodeVeto: not published\n\nThe workflow event could not be used.\n"
        out.warn(str(exc))
        return 2
    comment = environ.get("CODEVETO_COMMENT", "true").strip().lower() != "false"
    checked = read_checked_report(report_path, event, environ)
    if checked.report is None:
        out.body = failure_body(checked)
        out.body_in_summary = not checked.summarized
        out.warn(checked.problem or "no report")
        if event.is_pull_request and comment:
            _sticky_failure(environ, event, out, sleep)
        return 2
    report = checked.report
    out.log_report(report)
    findings: list[Mapping[str, Any]] = list(report["findings"])
    if not event.is_pull_request:
        left = _annotate(out, findings)
        notes = [f"{_plural(left, 'annotation')} not shown (GitHub's limit)."] if left else []
        out.body = markdown.summary(report, notes=notes)
        _maybe_sarif(environ, event, report, findings, out, sleep)
        return 2 if out.warnings else 0
    return _publish_pull(environ, event, report, findings, comment, out, sleep)


def _sticky_failure(environ: Mapping[str, str], event: Event, out: Output, sleep: Sleep) -> None:
    try:
        client = _client(environ, event, sleep)
        login = identity(client, bot_login(environ, BOT_LOGIN))
        comments, _ = client.paginate(
            f"/repos/{event.repo}/issues/{event.number}/comments", max_pages=MAX_COMMENT_PAGES
        )
        if moved(client, event):
            return
        body = f"{SUMMARY_MARKER}\n{out.body or ''}"
        upsert_sticky(
            client,
            repo=event.repo,
            number=event.number or 0,
            login=login,
            comments=comments,
            body=body,
        )
    except PublishError as exc:
        out.warn(f"summary comment not updated: {exc}")


def _maybe_sarif(
    environ: Mapping[str, str],
    event: Event,
    report: Mapping[str, Any],
    findings: Sequence[Any],
    out: Output,
    sleep: Sleep,
) -> None:
    if environ.get("CODEVETO_SARIF", "false").strip().lower() != "true":
        return
    try:
        _upload_sarif(_client(environ, event, sleep), event, report, findings)
    except PublishError as exc:
        out.warn(f"SARIF not uploaded: {exc}")


def _publish_pull(
    environ: Mapping[str, str],
    event: Event,
    report: dict[str, Any],
    findings: list[Mapping[str, Any]],
    comment: bool,
    out: Output,
    sleep: Sleep,
) -> int:
    notes: list[str] = []
    try:
        client = _client(environ, event, sleep)
        entries, complete = client.paginate(
            f"/repos/{event.repo}/pulls/{event.number}/files", max_pages=MAX_FILE_PAGES
        )
    except PublishError as exc:
        out.warn(f"the pull request's files could not be read: {exc}")
        left = _annotate(out, findings)
        if left:
            notes.append(f"{_plural(left, 'annotation')} not shown (GitHub's limit).")
        out.body = markdown.summary(report, notes=notes)
        return 2
    files: dict[str, FileLines] = from_github_files(entries)
    placed = [(f, placement(f, files)) for f in findings]
    kept = [f for f, where in placed if where is not None]
    inline = [f for f, where in placed if where == "inline"]
    dropped = len(findings) - len(kept)
    if dropped:
        notes.append(
            f"{_plural(dropped, 'finding')} not on a line this pull request changes "
            "(as GitHub shows it) not published here; the job log lists every finding."
        )
    if not complete:
        notes.append("The pull request has more files than GitHub lists (3,000).")

    login = BOT_LOGIN
    issue_comments: list[Any] = []
    new_inline: list[Mapping[str, Any]] = []
    if comment:
        try:
            login = identity(client, bot_login(environ, BOT_LOGIN))
            issue_comments, _ = client.paginate(
                f"/repos/{event.repo}/issues/{event.number}/comments",
                max_pages=MAX_COMMENT_PAGES,
            )
            review_comments, _ = client.paginate(
                f"/repos/{event.repo}/pulls/{event.number}/comments",
                max_pages=MAX_COMMENT_PAGES,
            )
        except PublishError as exc:
            out.warn(f"existing comments could not be read; nothing was commented: {exc}")
            comment = False
        else:
            posted = _posted(review_comments, login)
            fresh = [f for f in _order(inline) if f["fingerprint"] not in posted]
            new_inline = fresh[:MAX_INLINE]
            if len(fresh) > MAX_INLINE:
                notes.append(
                    f"{_plural(len(fresh) - MAX_INLINE, 'finding')} beyond the "
                    f"{MAX_INLINE} inline comments per run are listed here only."
                )
    try:
        if moved(client, event):
            out.body = markdown.summary(
                report,
                findings=kept,
                notes=[
                    *notes,
                    "The pull request moved (closed, or a new head or base) while this run "
                    "reviewed it: nothing was posted to it. A newer run reviews the new state.",
                ],
            )
            return 0
    except PublishError as exc:
        out.warn(f"the pull request could not be re-read; nothing was posted: {exc}")
        out.body = markdown.summary(report, findings=kept, notes=notes)
        return 2

    left = _annotate(out, kept)
    if left:
        notes.append(f"{_plural(left, 'annotation')} not shown (GitHub's limit).")
    out.body = markdown.summary(report, findings=kept, notes=notes)
    if comment:
        body = markdown.summary(report, findings=kept, prefix=[SUMMARY_MARKER], notes=notes)
        try:
            upsert_sticky(
                client,
                repo=event.repo,
                number=event.number or 0,
                login=login,
                comments=issue_comments,
                body=body,
            )
        except PublishError as exc:
            out.warn(f"summary comment not posted: {exc}")
        if new_inline:
            _post_review(client, event, new_inline, out)
    _maybe_sarif(environ, event, report, kept, out, sleep)
    return 2 if out.warnings else 0


def _post_review(
    client: Client, event: Event, findings: Sequence[Mapping[str, Any]], out: Output
) -> None:
    count = len(findings)
    body = (
        f"{REVIEW_MARKER}\nCodeVeto: {_plural(count, 'new finding')} on lines this "
        "pull request changes. The summary comment lists every finding."
    )
    try:
        client.json(
            "POST",
            f"/repos/{event.repo}/pulls/{event.number}/reviews",
            body={
                "commit_id": event.head,
                "event": "COMMENT",
                "body": body,
                "comments": [_review_comment(f) for f in findings],
            },
        )
    except HttpError as exc:
        out.warn(f"review not posted: {exc}")
