"""Renderer and sanitizer paths the golden tests leave out.

SARIF regions, removed-line locations, AI categories and the rule-catalog
fallback; text headers for other modes and narrow terminals; the JSON
sanitizer's fast path and secret redaction with empty values. Untrusted text
must come out escaped in every case.
"""

from __future__ import annotations

from typing import Any

import pytest
from reportdata import spec_example_report

from codeveto import redact
from codeveto.render import RenderOptions, safe, sarif
from codeveto.render import text as text_renderer

ESC = chr(0x1B)


def _report(**finding: Any) -> dict[str, Any]:
    data = spec_example_report()
    data["findings"] = [{**data["findings"][0], **finding}]
    return data


def _result(data: dict[str, Any]) -> dict[str, Any]:
    log = sarif.build(data, catalog=lambda rule_id: None)
    return log["runs"][0]["results"][0]


def test_sarif_region_carries_end_line_column_and_escaped_snippet() -> None:
    result = _result(_report(end_line=43, column=5, snippet=f"a{ESC}[2J\r\nb"))
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region == {
        "startLine": 41,
        "endLine": 43,
        "startColumn": 5,
        "snippet": {"text": "a\\x1b[2J\nb"},
    }
    # An end before the start is not written; a missing column is left out.
    region = _result(_report(end_line=40, column=None, snippet=None))["locations"][0][
        "physicalLocation"
    ]["region"]
    assert region == {"startLine": 41}


def test_sarif_removed_line_points_at_the_old_path() -> None:
    result = _result(_report(side="old", old_path=f"old{ESC}.ts", line=9))
    location = result["locations"][0]["physicalLocation"]
    assert "region" not in location
    assert "\x1b" not in location["artifactLocation"]["uri"]
    assert location["artifactLocation"]["uri"].startswith("old")
    assert result["message"]["text"].endswith("(removed line 9)")


def test_sarif_ai_category_is_escaped() -> None:
    result = _result(_report(source="ai", category=f"security{ESC}[31m"))
    assert result["properties"]["category"] == "security\\x1b[31m"


def test_sarif_without_a_rule_catalog_still_renders(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> None:
        raise ImportError("a broken pack")

    monkeypatch.setattr("codeveto.rules.load_rules", broken)
    log = sarif.build(spec_example_report())
    rules = log["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["agent/reviewer-directive", "security/sql-interpolation"]


def test_sarif_issue_notifications_are_escaped_with_locations() -> None:
    data = spec_example_report()
    data["issues"] = [
        {"kind": "file", "message": f"bad{ESC}", "path": "x.py", "rule": None, "incomplete": True},
        {"kind": "ai", "message": "", "path": None, "rule": None, "incomplete": False},
    ]
    data["verdict"], data["exit_code"] = "incomplete", 2
    run = sarif.build(data, catalog=lambda rule_id: None)["runs"][0]
    first, second = run["invocations"][0]["toolExecutionNotifications"]
    assert first["message"]["text"] == "bad\\x1b" and first["level"] == "warning"
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "x.py"
    assert second["message"]["text"] == "ai" and second["level"] == "note"
    assert run["invocations"][0]["executionSuccessful"] is False


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ({"mode": "commit", "base": "1" * 40, "head": "2" * 40}, "1111111..2222222"),
        ({"mode": "commit", "base": None, "head": "2" * 40}, "empty..2222222"),
        ({"mode": "staged", "base": "3" * 40}, "3333333..index"),
        ({"mode": "staged", "base": None}, "empty..index"),
    ],
)
def test_text_header_for_commit_and_staged(target: dict[str, Any], expected: str) -> None:
    data = spec_example_report()
    data["target"] = {**data["target"], **target}
    out = text_renderer.render(data, RenderOptions(color=False))
    assert out.splitlines()[0].split(" · ")[1] == expected


@pytest.mark.parametrize("width", [1, 3, 8, 20])
def test_text_lines_fit_a_narrow_terminal(width: int) -> None:
    out = text_renderer.render(spec_example_report(), RenderOptions(color=False, width=width))
    assert all(len(line) <= width for line in out.splitlines())
    ascii_out = text_renderer.render(
        spec_example_report(), RenderOptions(color=False, unicode=False, width=width)
    )
    assert all(len(line) <= width for line in ascii_out.splitlines())


def test_json_text_fast_path_and_escapes() -> None:
    assert safe.json_text('{"a": "b"}') == '{"a": "b"}'
    assert safe.json_text('{"a": "\u202e\U000e0041"}') == '{"a": "\\u202e\\udb40\\udc41"}'


def test_redaction_ignores_empty_secrets_and_merges_overlaps() -> None:
    assert redact.redact_text("abc", ["", "b"]) == "a[redacted]c"
    assert redact.redact_text("abcd", ["abc", "bcd"]) == redact.MARKER
    assert redact.redact_text("", ["x"]) == ""
    assert redact.redact_text(None, ["x"]) is None
    assert redact.redact_line("key=abc", 1, [(2, 1, 4)], ["abc"]) == "key=[redacted]"
    with pytest.raises(redact.SpanError):
        redact.redact_line("short", 1, [(1, 1, 99)])
    with pytest.raises(redact.SpanError):
        redact.secret_values(["one"], [(2, 1, None)])
