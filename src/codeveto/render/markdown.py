"""``--format markdown``: the pull-request summary (SPEC 8.1 Markdown rules).

The same body is the job summary and the sticky PR comment that
``codeveto publish`` writes::

    ### CodeVeto: VETOED

    **2 blocking findings** · 0 warnings · 0 notes · exit 1

    3 files · 141 rules · `4f1c2a9`..`9be03d1`

    | Severity | Rule | Location | Message |
    | --- | --- | --- | --- |
    | **✕ error** | `agent/reviewer-directive` | `src/routes/export.ts:41` | `Comment …` |

- Heading with the verdict, then the counts and what was compared.
- **Incomplete**: why the review could not finish (issues that make it
  incomplete, changed files whose coverage is not benign), before the table
  so the reason survives the comment cap.
- Findings table in report order (at most :data:`MAX_ROWS` rows; blocking
  findings are bold). A finding on a removed line says ``(removed line)``.
- Notes: issues that do not affect the verdict, config notes, proposed
  ignores that were not applied, and the AI pass when one ran.

Untrusted text (paths, rule IDs, messages, reasons, AI fields) appears only
inside code spans from :func:`codeveto.render.safe.md_code`: escaped,
capped, mentions and references broken, fence longer than any backtick run,
``|`` escaped in table cells. No link or image is ever built from untrusted
text. :func:`codeveto.render.safe.cap_comment` keeps the whole body below
:data:`~codeveto.render.safe.MD_COMMENT_CAP` without cutting a span.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from codeveto.render import RenderOptions, safe
from codeveto.report import coverage_incomplete

__all__ = ["MAX_PROBLEMS", "MAX_ROWS", "render", "summary"]

#: Most findings listed in the table; the rest are counted.
MAX_ROWS = 100
#: Most incomplete-coverage entries and issues listed; the rest are counted.
MAX_PROBLEMS = 50

_SYMBOL = {"error": "✕", "warning": "▲", "note": "·"}
_FIELD = 300


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _short(oid: object) -> str:
    return safe.md_code(oid[:7]) if isinstance(oid, str) and oid else "empty"


def _compared(target: Mapping[str, Any]) -> str:
    mode = target.get("mode")
    if mode == "range":
        return f"{_short(target.get('merge_base') or target.get('base'))}..{_short(target['head'])}"
    if mode == "commit":
        return f"{_short(target.get('base'))}..{_short(target.get('head'))}"
    if mode == "staged":
        return f"{_short(target.get('base'))}..index"
    return f"{_short(target.get('anchor'))}..worktree"


def _location(finding: Mapping[str, Any]) -> str:
    where = finding["path"]
    if finding["line"] is not None:
        where = f"{where}:{finding['line']}"
    cell = safe.md_code(where, table=True)
    if finding["side"] == "old":
        cell += " (removed line)"
    return cell


def _row(finding: Mapping[str, Any]) -> str:
    severity = finding["severity"]
    label = f"{_SYMBOL[severity]} {severity}"
    if finding["blocking"]:
        label = f"**{label}**"
    cells = (
        label,
        safe.md_code(finding["rule"], table=True),
        _location(finding),
        safe.md_code(finding["message"], _FIELD, table=True),
    )
    return "| " + " | ".join(cells) + " |"


def _problems(report: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    explained: set[str] = set()
    for issue in report.get("issues", ()):
        if not issue.get("incomplete", True):
            continue
        if issue.get("path"):
            explained.add(issue["path"])
            lines.append(
                f"- {safe.md_code(issue['path'])}: {safe.md_code(issue['message'], _FIELD)}"
            )
        else:
            lines.append(f"- {safe.md_code(issue['message'], _FIELD)}")
    for entry in report.get("coverage", ()):
        if coverage_incomplete(entry) and entry["path"] not in explained:
            reason = entry.get("reason") or "no reason given"
            lines.append(
                f"- {safe.md_code(entry['path'])}: {entry['status']} "
                f"({safe.md_code(reason, _FIELD)})"
            )
    if len(lines) > MAX_PROBLEMS:
        extra = len(lines) - MAX_PROBLEMS
        lines = [*lines[:MAX_PROBLEMS], f"- {extra} more not shown"]
    return lines


def _notes(report: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    for issue in report.get("issues", ()):
        if issue.get("incomplete", True):
            continue
        where = f"{safe.md_code(issue['path'])}: " if issue.get("path") else ""
        lines.append(f"- {where}{safe.md_code(issue['message'], _FIELD)}")
    for note in report.get("config_notes", ()):
        lines.append(f"- {safe.md_code(note, _FIELD)}")
    proposed = len(report.get("proposed_ignores", ()))
    if proposed:
        lines.append(f"- {_plural(proposed, 'proposed ignore')} not applied")
    ai = report.get("ai") or {}
    if ai.get("status", "off") != "off":
        parts = [f"AI pass {safe.md_code(ai['status'])}"]
        if ai.get("provider"):
            parts.append(f"provider {safe.md_code(ai['provider'])}")
        if ai.get("model"):
            parts.append(f"model {safe.md_code(ai['model'])}")
        parts.append(f"{ai.get('verified', 0)} verified, {ai.get('rejected', 0)} rejected")
        lines.append("- " + " · ".join(parts))
    if len(lines) > MAX_PROBLEMS:
        extra = len(lines) - MAX_PROBLEMS
        lines = [*lines[:MAX_PROBLEMS], f"- {extra} more not shown"]
    return lines


def summary(
    report: Mapping[str, Any],
    *,
    findings: Sequence[Mapping[str, Any]] | None = None,
    prefix: Iterable[str] = (),
    notes: Iterable[str] = (),
    cap: int = safe.MD_COMMENT_CAP,
) -> str:
    """The Markdown summary of ``report``, at most ``cap`` characters.

    ``findings`` replaces the report's findings in the table (``publish``
    passes the findings left after dropping those outside the pull request).
    ``prefix`` lines (trusted Markdown, such as the sticky-comment marker) come
    first; ``notes`` are trusted Markdown lines added to the notes section.
    """
    rows = list(report["findings"] if findings is None else findings)
    summary_counts = report["summary"]
    verdict = report["verdict"]
    parts: list[str] = [*prefix, f"### CodeVeto: {verdict.upper()}", ""]
    blocking = _plural(summary_counts["blocking"], "blocking finding")
    parts.append(
        " · ".join(
            (
                f"**{blocking}**" if summary_counts["blocking"] else blocking,
                _plural(summary_counts["warnings"], "warning"),
                _plural(summary_counts["notes"], "note"),
                f"exit {report['exit_code']}",
            )
        )
    )
    parts.append("")
    parts.append(
        " · ".join(
            (
                _plural(summary_counts["files"], "file"),
                _plural(summary_counts["rules_run"], "rule"),
                _compared(report["target"]),
            )
        )
    )
    problems = _problems(report)
    if problems:
        parts += ["", "**Incomplete**", "", *problems]
    if rows:
        parts += ["", "| Severity | Rule | Location | Message |", "| --- | --- | --- | --- |"]
        parts += [_row(f) for f in rows[:MAX_ROWS]]
        if len(rows) > MAX_ROWS:
            parts += ["", f"{len(rows) - MAX_ROWS} more findings not shown."]
    elif report["findings"] and findings is not None:
        parts += ["", "No finding is on a line this pull request changes."]
    else:
        parts += ["", "No findings."]
    extra = [*_notes(report), *notes]
    if extra:
        parts += ["", "**Notes**", "", *extra]
    return safe.cap_comment(parts, cap, omitted="\n{n} more line(s) omitted (size limit).") + "\n"


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The Markdown summary (``options`` do not apply: Markdown is never coloured)."""
    return summary(report)
