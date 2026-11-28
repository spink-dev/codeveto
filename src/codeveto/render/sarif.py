"""``--format sarif``: SARIF 2.1.0 for code scanning and other SARIF consumers.

One run with one tool driver. ``tool.driver.rules`` lists every rule a
finding refers to, in rule-ID order, with its title, rationale and hint as
help text (from the rule catalogue; a rule the catalogue does not know, such
as an AI category, falls back to the finding's own hint). Each finding is a
result:

- ``level`` from the severity (``error``, ``warning``, ``note``) and
  ``properties`` with ``blocking``, ``severity``, ``source`` and ``side``;
- one location relative to ``%SRCROOT%``: the path as a URI reference
  (percent-encoded, so no character of a hostile path survives raw), and for
  a new-side line finding a region with the line, end line, column and the
  snippet. A finding on a removed line or a whole file has no region (the
  line does not exist in the reviewed revision); its message says which
  removed line it is;
- ``partialFingerprints["codevetoFingerprint/v1"]``: the report
  fingerprint, so consumers deduplicate results across runs exactly as the
  report does.

Plain-text ``message.text`` (results and notifications) has every ``[`` and
``]`` escaped with a backslash (SARIF 2.1.0 §3.11.6), and a backslash run
right before a bracket doubled, so ``[text](target)`` from the change is
never an embedded link in a SARIF viewer.

Report issues become ``toolExecutionNotifications`` of the one invocation,
whose ``executionSuccessful`` is false when the review is incomplete.

Every repository- or model-derived string goes through
:mod:`codeveto.render.safe` (visible escapes for control, bidi and other
unsafe characters), and the serialized document through
:func:`codeveto.render.json.document` (``\\uXXXX`` escapes for unsafe
characters and for the ``[`` of every ``##[``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

from codeveto.render import RenderOptions, safe
from codeveto.render import json as json_render

__all__ = ["FINGERPRINT_KEY", "SARIF_SCHEMA", "SARIF_VERSION", "build", "render"]

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
FINGERPRINT_KEY = "codevetoFingerprint/v1"
INFORMATION_URI = "https://github.com/spink-dev/codeveto"
SRCROOT = "%SRCROOT%"

_LEVEL = {"error": "error", "warning": "warning", "note": "note"}
_SNIPPET_CAP = 2_000
_MESSAGE_CAP = 4_000

#: ``rule_id -> metadata or None``; metadata needs ``title``, ``rationale``,
#: ``hint``, ``severity`` and ``tags`` (a :class:`~codeveto.rules.base.RuleMeta`).
Catalog = Callable[[str], Any]


_BRACKET = re.compile(r"(\\*)([\[\]])")


def _plain_message(text: str) -> str:
    """``text`` with no embedded link: brackets escaped, backslashes before them doubled."""
    return _BRACKET.sub(lambda m: m[1] * 2 + "\\" + m[2], text)


def _live_catalog() -> Catalog:
    try:
        from codeveto.rules import load_rules

        registry = load_rules()
    except Exception:  # a broken pack must not stop the output; help text falls back
        return lambda rule_id: None

    def lookup(rule_id: str) -> Any:
        entry = registry.get(rule_id)
        return None if entry is None else entry.meta

    return lookup


def _uri(path: str) -> str:
    # Git paths are relative and use "/"; everything else is percent-encoded
    # (control characters, spaces, "%", "#", "?", non-ASCII as UTF-8).
    return quote(path, safe="/", errors="surrogateescape")


def _rule(rule_id: str, meta: Any, fallback_hint: str, severity: str) -> dict[str, Any]:
    if meta is not None:
        title = safe.text(meta.title)
        rationale = safe.text(meta.rationale)
        hint = safe.text(meta.hint)
        level = _LEVEL[str(meta.severity)]
        tags = sorted(str(t) for t in meta.tags)
    else:
        title = safe.text(rule_id)
        rationale = ""
        hint = safe.text(fallback_hint, _MESSAGE_CAP)
        level = _LEVEL[severity]
        tags = []
    help_text = "\n\n".join(part for part in (rationale, f"Fix: {hint}" if hint else "") if part)
    entry: dict[str, Any] = {
        "id": safe.text(rule_id),
        "name": safe.text(rule_id.split("/", 1)[-1]),
        "shortDescription": {"text": title or safe.text(rule_id)},
        "fullDescription": {"text": rationale or title or safe.text(rule_id)},
        "help": {"text": help_text or title or safe.text(rule_id)},
        "defaultConfiguration": {"level": level},
        "properties": {"tags": tags} if tags else {},
    }
    if not entry["properties"]:
        del entry["properties"]
    return entry


def _snippet(value: object) -> str:
    raw = value if isinstance(value, str) else ""
    return safe.truncate(
        "\n".join(safe.text(line) for line in raw.replace("\r\n", "\n").split("\n")),
        _SNIPPET_CAP,
    )


def _result(finding: Mapping[str, Any], rule_index: int) -> dict[str, Any]:
    message = safe.text(finding["message"], _MESSAGE_CAP)
    line = finding["line"]
    location: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": _uri(finding["path"]), "uriBaseId": SRCROOT},
        }
    }
    if line is not None and finding["side"] == "new":
        region: dict[str, Any] = {"startLine": line}
        end = finding["end_line"]
        if end is not None and end >= line:
            region["endLine"] = end
        if finding["column"] is not None:
            region["startColumn"] = finding["column"]
        if finding.get("snippet"):
            region["snippet"] = {"text": _snippet(finding["snippet"])}
        location["physicalLocation"]["region"] = region
    elif line is not None:
        message = f"{message} (removed line {line})"
    if finding["side"] == "old" and finding.get("old_path"):
        location["physicalLocation"]["artifactLocation"]["uri"] = _uri(finding["old_path"])
    properties: dict[str, Any] = {
        "blocking": finding["blocking"],
        "severity": finding["severity"],
        "source": finding["source"],
        "side": finding["side"],
    }
    if finding.get("category"):
        properties["category"] = safe.text(finding["category"])
    return {
        "ruleId": safe.text(finding["rule"]),
        "ruleIndex": rule_index,
        "level": _LEVEL[finding["severity"]],
        "message": {"text": _plain_message(message or safe.text(finding["rule"]))},
        "locations": [location],
        "partialFingerprints": {FINGERPRINT_KEY: finding["fingerprint"]},
        "properties": properties,
    }


def _notification(issue: Mapping[str, Any]) -> dict[str, Any]:
    text = safe.text(issue["message"], _MESSAGE_CAP) or safe.text(issue["kind"])
    entry: dict[str, Any] = {
        "level": "warning" if issue.get("incomplete", True) else "note",
        "message": {"text": _plain_message(text)},
        "descriptor": {"id": safe.text(issue["kind"])},
    }
    if issue.get("path"):
        entry["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(issue["path"]), "uriBaseId": SRCROOT}
                }
            }
        ]
    return entry


def build(report: Mapping[str, Any], catalog: Catalog | None = None) -> dict[str, Any]:
    """The SARIF log of ``report`` as a dict (``catalog`` defaults to the live rule registry)."""
    lookup = catalog if catalog is not None else _live_catalog()
    findings = report["findings"]
    first: dict[str, Mapping[str, Any]] = {}
    for finding in findings:
        first.setdefault(finding["rule"], finding)
    rule_ids = sorted(first)
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    rules = [
        _rule(rule_id, lookup(rule_id), first[rule_id]["hint"], first[rule_id]["severity"])
        for rule_id in rule_ids
    ]
    results = [_result(f, index[f["rule"]]) for f in findings]
    invocation: dict[str, Any] = {
        "executionSuccessful": report["verdict"] != "incomplete",
        "exitCode": report["exit_code"],
        "toolExecutionNotifications": [_notification(i) for i in report.get("issues", ())],
    }
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "codeveto",
                "version": safe.text(report["tool"]["version"]),
                "semanticVersion": safe.text(report["tool"]["version"]),
                "informationUri": INFORMATION_URI,
                "rules": rules,
            }
        },
        "invocations": [invocation],
        "originalUriBaseIds": {SRCROOT: {"description": {"text": "The repository root."}}},
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": {
            "verdict": report["verdict"],
            "failOn": report["fail_on"],
            "head": report["target"].get("head"),
            "base": report["target"].get("base"),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The SARIF log as indented JSON ending with a newline (``options`` do not apply)."""
    return json_render.document(build(report))
