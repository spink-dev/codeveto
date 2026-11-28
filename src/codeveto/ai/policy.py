"""The report ``ai`` section, AI findings and the verdict policy (SPEC 9.6).

Verdict policy for one pass (a deterministic veto always wins, since a
blocking finding makes the review ``vetoed`` whatever the issues say):

| Pass | ``blocking = true`` | ``required = true`` | otherwise |
| --- | --- | --- | --- |
| did not start | incomplete | incomplete | incomplete (``--ai-optional``: advisory) |
| ``failed`` | incomplete | incomplete | advisory issue |
| ``partial`` | incomplete | advisory issue | advisory issue |
| ``complete`` | - | - | - |

``--ai-optional`` only covers a pass that could not start (the extra is not
installed, no credentials, bad settings, the capability step failed, the
provider rejected the credentials, model or request before any packet
verified, the secrets pack is missing, or a harness responses document is
unusable or stale); it never overrides ``blocking`` or ``required``.

AI findings (verified, ``source: "ai"``, rule ``ai/<category>``): with
``blocking = true`` a ``high`` finding is a blocking ``error`` (unless
``fail_on = "never"``); ``medium`` is a ``warning`` and ``low`` a ``note``,
never blocking. With ``blocking = false`` nothing an AI says blocks:
``high`` and ``medium`` are warnings, ``low`` notes. The message is the title
and explanation, the hint is the suggestion, the snippet the cited (redacted)
line. A verified finding on the same line (path, side, line) as a rule finding
of the same category is merged into it (it counts as verified but is not
reported twice) only when the rule finding's effective severity is at least
the AI finding's and it blocks whenever the AI finding would, so a note never
absorbs a blocking AI veto. A rule finding's category is the first of its tags
that is an AI category, else by pack (secrets, security, agent, ci, deps:
security; tests: testing; hygiene: maintainability; everything else:
correctness).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from typing import Any

from codeveto.ai.packets import PARTIAL_REASONS
from codeveto.ai.prompt import CATEGORIES
from codeveto.ai.runner import Pass
from codeveto.ai.verify import Verified
from codeveto.engine import MAX_SNIPPET_CHARS, Finding, Issue, normalize
from codeveto.report import ai_off
from codeveto.rules.base import Registry, Severity

__all__ = [
    "AI_RULE_PREFIX",
    "MAX_REJECTIONS",
    "ai_findings",
    "issues",
    "rule_category",
    "section",
]

AI_RULE_PREFIX = "ai/"
MAX_REJECTIONS = 200
"""Most rejection records the report lists (``ai.rejected`` still counts all)."""
_PACK_CATEGORY = {
    "secrets": "security",
    "security": "security",
    "agent": "security",
    "ci": "security",
    "deps": "security",
    "tests": "testing",
    "hygiene": "maintainability",
}


def rule_category(rule_id: str, registry: Registry | None = None) -> str:
    """The AI category a deterministic rule's findings belong to."""
    entry = registry.get(rule_id) if registry is not None else None
    if entry is not None:
        for category in CATEGORIES:
            if category in entry.meta.tags:
                return category
    return _PACK_CATEGORY.get(rule_id.split("/", 1)[0], "correctness")


def _severity(level: str, blocking: bool, fail_on: str) -> tuple[str, bool]:
    if level == "high":
        return ("error", fail_on != "never") if blocking else ("warning", False)
    return ("warning" if level == "medium" else "note"), False


def _fingerprint(rule: str, path: str, side: str, text: str, index: int) -> str:
    payload = json.dumps([rule, path, side, text, index], ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()[:16]


def ai_findings(
    verified: Iterable[Verified],
    *,
    blocking: bool,
    fail_on: str,
    rule_findings: Sequence[Finding] = (),
    registry: Registry | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Report findings for verified AI findings, and how many were merged into rule findings."""
    covered: dict[tuple[str, str, int | None, str], list[tuple[Severity, bool]]] = {}
    for f in rule_findings:
        key = (f.path, str(f.side), f.line, rule_category(f.rule, registry))
        covered.setdefault(key, []).append((f.severity, f.blocking))
    merged = 0
    out: list[dict[str, Any]] = []
    occurrences: dict[tuple[str, str, str], int] = {}
    for v in sorted(verified, key=lambda v: (v.path, v.line, v.side, v.category)):
        severity, blocks = _severity(v.severity, blocking, fail_on)
        rank = Severity(severity)
        rules = covered.get((v.path, v.side, v.line, v.category), ())
        if any(level >= rank and (stops or not blocks) for level, stops in rules):
            merged += 1  # the rule finding already says as much, at least as strongly
            continue
        rule = f"{AI_RULE_PREFIX}{v.category}"
        text = normalize(v.text)
        key = (rule, v.path, text)
        index = occurrences.get(key, 0)
        occurrences[key] = index + 1
        out.append(
            {
                "fingerprint": _fingerprint(rule, v.path, v.side, text, index),
                "rule": rule,
                "severity": severity,
                "blocking": blocks,
                "path": v.path,
                "old_path": v.old_path,
                "side": v.side,
                "line": v.line,
                "end_line": None,
                "column": None,
                "message": f"{v.title.rstrip('.')}: {v.explanation}",
                "hint": v.suggestion,
                "snippet": v.text[:MAX_SNIPPET_CHARS],
                "source": "ai",
                "category": v.category,
            }
        )
    return out, merged


def section(run: Pass | None, *, provider: str | None = None) -> dict[str, Any]:
    """The report ``ai`` object for ``run`` (``status: off`` when there was no pass)."""
    if run is None:
        return ai_off(provider)
    return {
        "status": run.status,
        "provider": run.provider,
        "model": run.model,
        "endpoint": run.endpoint,
        "run_id": run.run_id,
        "effort": run.effort,
        "packets": [
            {
                "packet_id": p.packet_id,
                "path": p.path,
                "status": p.status,
                "reason": p.reason,
                "served_model": p.served_model,
            }
            for p in run.packets
        ],
        "coverage": [{"path": path, "reason": reason} for path, reason in run.coverage],
        "usage": _usage(run),
        "verified": len(run.verified),
        "rejected": len(run.rejections),
        "rejections": [
            {"packet_id": r.packet_id, "reason": r.reason, "detail": r.detail}
            for r in run.rejections[:MAX_REJECTIONS]
        ],
    }


def _usage(run: Pass) -> dict[str, int]:
    usage = run.usage
    return {
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cache_creation_input_tokens": usage.cache_creation_input_tokens,
        "cache_read_input_tokens": usage.cache_read_input_tokens,
    }


def _summary(run: Pass) -> str:
    counts: dict[str, int] = {}
    for p in run.packets:
        if p.status != "verified":
            counts[p.status] = counts.get(p.status, 0) + 1
    parts = [f"{n} {status}" for status, n in sorted(counts.items())]
    gaps = sum(1 for _, reason in run.coverage if reason.split(":", 1)[0] in PARTIAL_REASONS)
    if gaps:
        parts.append(f"{gaps} file(s) not fully packetized")
    verified = len(run.packets) - sum(counts.values())
    return f"{verified} of {len(run.packets)} packet(s) verified" + (
        f" ({', '.join(parts)})" if parts else ""
    )


def issues(
    run: Pass | None, *, blocking: bool, required: bool, optional: bool = False
) -> list[Issue]:
    """The issues a pass adds to the report (see the policy table in the module docstring)."""
    if run is None or run.status in ("off", "complete"):
        return []
    name = run.provider
    setting = "blocking" if blocking else "required" if required else None
    if not run.started:
        strict = blocking or required or not optional
        message = f"AI pass ({name}) did not run: {run.problem}"
        if not strict:
            message += "; reviewed without AI (--ai-optional)"
        elif optional and setting:
            message += f"; --ai-optional does not apply because [ai] {setting} is set"
        return [Issue("ai", message, incomplete=strict)]
    if run.status == "failed":
        detail = run.problem or _summary(run)
        return [Issue("ai", f"AI pass ({name}) failed: {detail}", incomplete=blocking or required)]
    detail = _summary(run)
    if run.problem:
        detail = f"{run.problem}; {detail}"
    return [Issue("ai", f"AI pass ({name}) is partial: {detail}", incomplete=blocking)]
