"""What both publishers share: the job log, the job summary and the warnings.

- :class:`Output` collects publishing warnings and writes the job summary
  (``$GITHUB_STEP_SUMMARY``) once at the end, with a **Publishing warnings**
  section; without a summary file the warnings go to stderr.
- :meth:`Output.log_report` prints the text rendering of the report to the
  job log between ``::stop-commands::<random token>`` and the resume
  command, so no line of it (a path, a snippet) can act as a workflow
  command; only the publisher's own annotation commands run.
"""

from __future__ import annotations

import secrets
import sys
from collections.abc import Mapping
from typing import Any, TextIO

from codeveto.render import RenderOptions, safe
from codeveto.render import text as text_renderer

__all__ = ["DID_NOT_COMPLETE", "Output"]

DID_NOT_COMPLETE = "CodeVeto did not complete"


class Output:
    """The job summary, the job log and the warnings of one ``publish`` run."""

    def __init__(
        self,
        environ: Mapping[str, str],
        *,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self.summary_path = environ.get("GITHUB_STEP_SUMMARY") or None
        self.stdout = stdout or sys.stdout
        self.stderr = stderr or sys.stderr
        self.warnings: list[str] = []
        self.body: str | None = None
        # False when an earlier step already wrote ``body``'s message to the job summary.
        self.body_in_summary = True

    def warn(self, message: str) -> None:
        """Record a publishing warning (trusted text; it is escaped when written)."""
        self.warnings.append(message)

    def command(self, line: str) -> None:
        """Print one workflow command the publisher built (already escaped)."""
        self.stdout.write(line + "\n")

    def log_report(self, report: Mapping[str, Any]) -> None:
        """Print the text rendering to the log with workflow commands stopped."""
        token = secrets.token_hex(16)
        body = text_renderer.render(report, RenderOptions(color=False, unicode=True))
        self.stdout.write(f"::stop-commands::{token}\n{body}::{token}::\n")
        self.stdout.flush()

    def _summary_text(self) -> str:
        parts: list[str] = []
        if self.body and self.body_in_summary:
            parts.append(self.body.rstrip("\n"))
        if self.warnings:
            parts += ["", "**Publishing warnings**", ""]
            parts += [f"- {safe.md_code(w)}" for w in self.warnings]
        return "\n".join(parts).lstrip("\n") + "\n"

    def finish(self) -> None:
        """Write the job summary (or the warnings to stderr) and warning annotations."""
        for warning in self.warnings:
            self.command(f"::warning title=codeveto publish::{safe.workflow_data(warning)}")
        if self.summary_path is None:
            for warning in self.warnings:
                self.stderr.write(f"codeveto: publish: {safe.text(warning)}\n")
            return
        try:
            with open(self.summary_path, "a", encoding="utf-8") as stream:
                stream.write(self._summary_text())
        except OSError:
            self.stderr.write("codeveto: publish: cannot write the job summary\n")
            for warning in self.warnings:
                self.stderr.write(f"codeveto: publish: {safe.text(warning)}\n")
        self.stdout.flush()
