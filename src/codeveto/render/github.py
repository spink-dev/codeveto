"""``--format github``: GitHub Actions workflow-command annotations (SPEC 8.1).

One command per finding, in report order::

    ::error file=src/a.py,line=2,col=5,title=demo/forbidden-word::Forbidden word%0AFix it.

- Command by severity: ``error``, ``warning``, ``notice`` (for notes).
- A new-side line finding carries ``line`` (and ``endLine``, ``col``); a
  finding on a removed line or a whole file carries only ``file`` (the line
  does not exist in the reviewed revision) and says which removed line it is.
- The message is the finding's message, a line break and its hint.
- One ``::warning`` per issue or not-benign coverage gap that made the review
  incomplete, one ``::notice`` per issue that does not affect the verdict.
- A last plain line ``codeveto: <verdict>, <counts>, exit <code>``.

Untrusted text goes through :func:`codeveto.render.safe.workflow_property`
(properties: ``%``, CR, LF, ``:`` and ``,`` encoded) and
:func:`codeveto.render.safe.workflow_data` (data: ``%``, CR, LF encoded),
which also escape every other unsafe character, so a path or message can
never end a command, start a new one or forge a property.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from codeveto.render import RenderOptions, safe
from codeveto.report import coverage_incomplete

__all__ = ["annotation", "issue_commands", "render"]

_COMMAND = {"error": "error", "warning": "warning", "note": "notice"}
_MESSAGE_CAP = 4_000


def _command(name: str, properties: Mapping[str, object], data: str) -> str:
    props = ",".join(
        f"{key}={safe.workflow_property(value)}"
        for key, value in properties.items()
        if value is not None
    )
    head = f"{name} {props}" if props else name
    return f"::{head}::{safe.workflow_data(data)}"


def annotation(finding: Mapping[str, Any]) -> str:
    """The workflow command for one report finding."""
    line = finding["line"]
    message = safe.truncate(str(finding["message"]), _MESSAGE_CAP)
    props: dict[str, object] = {"file": finding["path"]}
    if line is not None and finding["side"] == "new":
        props["line"] = line
        end = finding["end_line"]
        if end is not None and end > line:
            props["endLine"] = end
        elif finding["column"] is not None:
            props["col"] = finding["column"]
    elif line is not None:
        props["file"] = finding.get("old_path") or finding["path"]
        message = f"{message} (removed line {line})"
    props["title"] = finding["rule"]
    hint = safe.truncate(str(finding.get("hint") or ""), _MESSAGE_CAP)
    data = f"{message}\n{hint}" if hint else message
    return _command(_COMMAND[finding["severity"]], props, data)


def issue_commands(report: Mapping[str, Any]) -> Iterator[str]:
    """One command per issue and per not-benign coverage gap."""
    explained: set[str] = set()
    for issue in report.get("issues", ()):
        incomplete = issue.get("incomplete", True)
        if incomplete and issue.get("path"):
            explained.add(issue["path"])
        props: dict[str, object] = {
            "file": issue.get("path") or None,
            "title": "codeveto incomplete" if incomplete else "codeveto",
        }
        message = safe.truncate(str(issue["message"]), _MESSAGE_CAP)
        yield _command("warning" if incomplete else "notice", props, message)
    for entry in report.get("coverage", ()):
        if coverage_incomplete(entry) and entry["path"] not in explained:
            reason = entry.get("reason") or "no reason given"
            props = {"file": entry["path"], "title": "codeveto incomplete"}
            yield _command("warning", props, f"{entry['status']}: {reason}")


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The report as workflow commands (``options`` do not apply)."""
    lines = [annotation(f) for f in report["findings"]]
    lines += issue_commands(report)
    summary = report["summary"]
    lines.append(
        f"codeveto: {report['verdict']}, {_plural(summary['blocking'], 'blocking finding')}, "
        f"{_plural(summary['warnings'], 'warning')}, exit {report['exit_code']}"
    )
    return "\n".join(lines) + "\n"
