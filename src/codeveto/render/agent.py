"""``--format agent``: a concise, colourless format for agent harness hooks (SPEC 8, 10.3).

One finding per line, ``path:line rule severity message`` (``path rule
severity message`` for a file-level finding; a finding on a removed line
ends with ``(removed line)``). Then one ``incomplete:`` line per issue or
not-benign coverage gap that kept the review from completing, one ``note:``
line per issue that does not affect the verdict, and a last line
``verdict <verdict> exit <code>``. Exit codes are unchanged. Every
repository-derived string goes through :func:`codeveto.render.safe.text`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from codeveto.render import RenderOptions, safe
from codeveto.report import coverage_incomplete

__all__ = ["render"]


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The report in agent format (``options`` do not apply: never coloured or truncated)."""
    lines: list[str] = []
    for f in report["findings"]:
        where = safe.text(f["path"])
        if f["line"] is not None:
            where += f":{f['line']}"
        message = safe.text(f["message"])
        if f["side"] == "old":
            message += " (removed line)"
        lines.append(f"{where} {safe.text(f['rule'])} {f['severity']} {message}")
    for issue in report.get("issues", ()):
        label = "incomplete" if issue.get("incomplete", True) else "note"
        where = f"{safe.text(issue['path'])}: " if issue.get("path") else ""
        lines.append(f"{label}: {where}{safe.text(issue['message'])}")
    for entry in report.get("coverage", ()):
        if coverage_incomplete(entry):
            reason = safe.text(entry.get("reason") or "no reason given")
            lines.append(f"incomplete: {safe.text(entry['path'])}: {entry['status']} ({reason})")
    lines.append(f"verdict {report['verdict']} exit {report['exit_code']}")
    return "\n".join(lines) + "\n"
