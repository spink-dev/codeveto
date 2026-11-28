"""The report is untrusted input to ``publish`` (SPEC 10.4).

The review that wrote it read the change under review, so ``publish``
accepts a report only when all of these hold, and refuses it with a
:class:`ReportRejected` that names the first failed check otherwise:

1. at most :data:`MAX_REPORT_BYTES` bytes, UTF-8, strict JSON (no duplicate
   keys, no ``NaN``/``Infinity``), an object;
2. valid against ``data/report-v1.schema.json``, every number a JSON integer
   (``1.0`` is not one);
3. a ``range`` review whose ``target.head`` (and ``target.base`` when the
   event names one) are the event's commit IDs;
4. consistent: ``exit_code`` matches ``verdict``; ``vetoed`` if and only if a
   finding is blocking; ``clear`` only with no issue or coverage gap that makes
   the review incomplete; the summary counts equal the findings; no
   fingerprint repeats.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from codeveto import schema
from codeveto.publish import PublishError
from codeveto.publish.event import read_capped, strict_json
from codeveto.report import coverage_incomplete, load_schema, verdict_exit_code

__all__ = ["MAX_REPORT_BYTES", "ReportRejected", "check_report", "load_report"]

MAX_REPORT_BYTES = 16 * 1024 * 1024


class ReportRejected(PublishError):
    """The report failed a check; the message names which (never quotes report data)."""


def load_report(path: str, *, cap: int | None = None) -> dict[str, Any]:
    """Read, parse and schema-validate the report at ``path`` (checks 1 and 2)."""
    try:
        data = read_capped(path, cap or MAX_REPORT_BYTES, "report")
        report = strict_json(data, what="the report")
    except PublishError as exc:
        raise ReportRejected(str(exc)) from None
    if not isinstance(report, dict):
        raise ReportRejected("the report is not a JSON object")
    errors = schema.validate(report, load_schema())
    if errors:
        raise ReportRejected(
            f"the report does not match the report v1 schema ({len(errors)} error(s))"
        )
    if _has_float(report):
        raise ReportRejected("the report has a JSON float where an integer is required")
    return report


def _has_float(value: object) -> bool:
    """Does ``value`` hold a float anywhere?

    Every number in the report schema is an integer (a test keeps it so), but
    the schema validator, like JSON Schema, accepts an integral float such as
    ``1.0``; an untrusted report must use real integers (``type(x) is int``).
    Booleans are not numbers there, so the schema already rejects them.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            return True
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def check_report(report: Mapping[str, Any], *, head: str, base: str | None) -> None:
    """Checks 3 and 4 against the event's ``head`` and ``base`` commit IDs."""
    target = report["target"]
    if target["mode"] != "range":
        raise ReportRejected("the report is not a range review")
    if target["head"] != head:
        raise ReportRejected("the report's head commit is not the event's head")
    if base is not None and target["base"] != base:
        raise ReportRejected("the report's base commit is not the event's base")
    verdict = report["verdict"]
    if report["exit_code"] != verdict_exit_code(verdict):
        raise ReportRejected("the report's exit code does not match its verdict")
    findings = report["findings"]
    blocking = sum(1 for f in findings if f["blocking"])
    if (verdict == "vetoed") != (blocking > 0):
        raise ReportRejected("the report's verdict does not match its blocking findings")
    if verdict == "clear" and (
        any(i["incomplete"] for i in report["issues"])
        or any(coverage_incomplete(c) for c in report["coverage"])
    ):
        raise ReportRejected("the report is clear but lists what kept it from completing")
    counts = Counter(f["severity"] for f in findings)
    summary = report["summary"]
    if (
        summary["blocking"] != blocking
        or summary["errors"] != counts["error"]
        or summary["warnings"] != counts["warning"]
        or summary["notes"] != counts["note"]
    ):
        raise ReportRejected("the report's summary counts do not match its findings")
    fingerprints = Counter(f["fingerprint"] for f in findings)
    if fingerprints and fingerprints.most_common(1)[0][1] > 1:
        raise ReportRejected("the report repeats a finding fingerprint")
