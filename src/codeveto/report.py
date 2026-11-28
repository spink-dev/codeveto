"""The JSON report v1 (SPEC 8): built from an engine result and the reviewed target.

:func:`build_report` turns an :class:`~codeveto.engine.EngineResult`, the
:class:`~codeveto.model.Changeset` it reviewed, the anchor notes and the
config notes into a plain ``dict`` in the shape of
``data/report-v1.schema.json``. Every renderer works from that dict, so the
text, agent and JSON outputs always agree.

- Ordering is deterministic: findings by path, line, column, rule, side and
  fingerprint; coverage by path; issues, anchor notes and config notes in the
  order they were produced (the engine's order is already deterministic).
- ``summary.duration_ms`` comes from an injected clock (``clock() -
  started``); :func:`deterministic` (``CODEVETO_DETERMINISTIC=1`` or
  ``SOURCE_DATE_EPOCH`` set) zeroes it so reproducible runs are
  byte-identical.
- The verdict is the engine's, made ``vetoed`` by a blocking AI finding the
  caller adds (``ai_findings``, already in report form, see
  :mod:`codeveto.ai.policy`) and ``incomplete`` (when nothing blocks) by any
  extra issue the caller adds with ``incomplete=True``; ``exit_code`` follows
  it (0 clear, 1 vetoed, 2 incomplete).
- Text here is not sanitized: the report holds the data as it is, and each
  renderer escapes it for its medium (``render/safe.py``).
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import cache
from importlib import resources
from typing import Any

from codeveto import __version__
from codeveto.engine import (
    BENIGN_REASONS,
    ConfigNote,
    Coverage,
    CoverageStatus,
    EngineResult,
    Finding,
    Issue,
    ProposedIgnore,
    Verdict,
)
from codeveto.model import Changeset

__all__ = [
    "SCHEMA_VERSION",
    "Report",
    "ai_off",
    "build_report",
    "coverage_incomplete",
    "deterministic",
    "load_schema",
    "verdict_exit_code",
]

SCHEMA_VERSION = 1
Report = dict[str, Any]

_EXIT = {"clear": 0, "vetoed": 1, "incomplete": 2}


def deterministic(environ: Mapping[str, str] | None = None) -> bool:
    """Should durations be zeroed (``CODEVETO_DETERMINISTIC=1`` or ``SOURCE_DATE_EPOCH`` set)?"""
    env = os.environ if environ is None else environ
    return env.get("CODEVETO_DETERMINISTIC") == "1" or "SOURCE_DATE_EPOCH" in env


def verdict_exit_code(verdict: str) -> int:
    """The process exit code of a verdict name."""
    return _EXIT[verdict]


@cache
def _schema_text() -> str:
    return resources.files("codeveto").joinpath("data/report-v1.schema.json").read_text("utf-8")


def load_schema() -> dict[str, Any]:
    """The report v1 JSON Schema shipped in the package (a fresh copy each call)."""
    return json.loads(_schema_text())


def coverage_incomplete(entry: Mapping[str, Any]) -> bool:
    """Does a report ``coverage[]`` entry make the review incomplete (not checked, not benign)?"""
    if entry["status"] == "checked":
        return False
    reasons = [r for r in (entry.get("reason") or "").split("; ") if r]
    return not reasons or not all(r in BENIGN_REASONS for r in reasons)


def ai_off(provider: str | None = None) -> dict[str, Any]:
    """The ``ai`` section of a review without an AI pass (SPEC 9.6 ``status: off``)."""
    return {
        "status": "off",
        "provider": provider,
        "model": None,
        "endpoint": None,
        "run_id": None,
        "effort": None,
        "packets": [],
        "coverage": [],
        "usage": {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
        },
        "verified": 0,
        "rejected": 0,
        "rejections": [],
    }


def _finding(f: Finding) -> dict[str, Any]:
    out: dict[str, Any] = {
        "fingerprint": f.fingerprint,
        "rule": f.rule,
        "severity": str(f.severity),
        "blocking": f.blocking,
        "path": f.path,
        "old_path": f.old_path,
        "side": str(f.side),
        "line": f.line,
        "end_line": f.end_line,
        "column": f.column,
        "message": f.message,
        "hint": f.hint,
        "snippet": f.snippet,
        "source": f.source,
    }
    category = getattr(f, "category", None)
    if category:
        out["category"] = category
    return out


def _finding_key(f: Mapping[str, Any]) -> tuple[object, ...]:
    return (
        f["path"],
        f["line"] if f["line"] is not None else 0,
        f["column"] if f["column"] is not None else 0,
        f["rule"],
        f["side"],
        f["fingerprint"],
    )


def _proposed(p: ProposedIgnore) -> dict[str, Any]:
    return {
        "path": p.path,
        "line": p.line,
        "rule": p.rule,
        "reason": p.reason,
        "target_rule": p.target_rule,
        "target_line": p.target_line,
        "severity": str(p.severity),
        "why": p.why,
        "comment_changed": p.comment_changed,
    }


def _coverage(c: Coverage) -> dict[str, Any]:
    return {
        "path": c.path,
        "status": str(c.status),
        "reason": "; ".join(c.reasons) if c.status is not CoverageStatus.CHECKED else None,
    }


def _issue(i: Issue) -> dict[str, Any]:
    return {
        "kind": i.kind,
        "message": i.message,
        "path": i.path,
        "rule": i.rule,
        "incomplete": i.incomplete,
    }


def _config_note(n: ConfigNote) -> str:
    return f"non-waivable {n.rule} ignored by config in {n.path}: {n.reason}"


def build_report(
    result: EngineResult,
    changeset: Changeset,
    *,
    started: float,
    clock: Callable[[], float] = time.perf_counter,
    anchor_notes: Sequence[str] = (),
    config_notes: Sequence[str] = (),
    extra_issues: Iterable[Issue] = (),
    ai: Mapping[str, Any] | None = None,
    ai_findings: Iterable[Mapping[str, Any]] = (),
    environ: Mapping[str, str] | None = None,
) -> Report:
    """The JSON report v1 of one review (see the module docstring).

    ``started`` is the ``clock()`` reading when the review began (before
    intake); ``config_notes`` are the :class:`~codeveto.config.Config` notes,
    followed in the report by one note per non-waivable finding the config
    ignored. ``extra_issues`` are issues the caller found outside the engine
    (an AI layer that is not available, for example); ``ai_findings`` are
    verified AI findings in report form (``source: "ai"``).
    """
    extras = tuple(extra_issues)
    issues = [_issue(i) for i in (*result.issues, *extras)]
    from_ai = [dict(f) for f in ai_findings]
    if result.verdict is Verdict.VETOED or any(f["blocking"] for f in from_ai):
        verdict = "vetoed"
    elif result.verdict is Verdict.INCOMPLETE or any(i.incomplete for i in extras):
        verdict = "incomplete"
    else:
        verdict = "clear"
    findings = sorted([*(_finding(f) for f in result.findings), *from_ai], key=_finding_key)
    elapsed = 0 if deterministic(environ) else max(0, round((clock() - started) * 1000))
    severities = [f["severity"] for f in findings]
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "codeveto", "version": __version__},
        "verdict": verdict,
        "exit_code": _EXIT[verdict],
        "fail_on": result.fail_on,
        "target": {
            "mode": changeset.mode,
            "base": changeset.base,
            "head": changeset.head,
            "merge_base": changeset.merge_base,
            "anchor": changeset.anchor,
            "anchor_source": changeset.anchor_source,
            "anchor_notes": list(anchor_notes),
        },
        "summary": {
            "files": result.files,
            "rules_run": result.rules_run,
            "errors": severities.count("error"),
            "warnings": severities.count("warning"),
            "notes": severities.count("note"),
            "blocking": sum(1 for f in findings if f["blocking"]),
            "duration_ms": elapsed,
        },
        "findings": findings,
        "proposed_ignores": [_proposed(p) for p in result.proposed_ignores],
        "ai": dict(ai) if ai is not None else ai_off(),
        "coverage": sorted((_coverage(c) for c in result.coverage), key=lambda c: c["path"]),
        "issues": issues,
        "config_notes": [*config_notes, *(_config_note(n) for n in result.config_notes)],
    }
