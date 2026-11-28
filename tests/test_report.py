"""The JSON report v1 builder (SPEC 8): shape, ordering, verdict, durations."""

from __future__ import annotations

import dataclasses
from typing import Any

import jsonschema
import pytest
from reportdata import OIDS, spec_example_report, synthetic_run

from codeveto import __version__, report, schema
from codeveto.engine import ConfigNote, Issue, Verdict
from codeveto.report import build_report, deterministic, load_schema

SCHEMA = load_schema()


def _valid(data: dict[str, Any]) -> None:
    assert schema.validate(data, SCHEMA) == []
    jsonschema.Draft202012Validator(SCHEMA).validate(data)


def _build(**kwargs: Any) -> dict[str, Any]:
    result, changeset = synthetic_run()
    ticks = iter([1.25])
    kwargs.setdefault("environ", {})
    return build_report(result, changeset, started=1.0, clock=lambda: next(ticks), **kwargs)


def test_report_shape_matches_spec_and_schema() -> None:
    data = _build()
    _valid(data)
    assert list(data) == [
        "schema_version",
        "tool",
        "verdict",
        "exit_code",
        "fail_on",
        "target",
        "summary",
        "findings",
        "proposed_ignores",
        "ai",
        "coverage",
        "issues",
        "config_notes",
    ]
    assert data["tool"] == {"name": "codeveto", "version": __version__}
    assert data["target"] == {
        "mode": "range",
        "base": OIDS["base"],
        "head": OIDS["head"],
        "merge_base": OIDS["merge_base"],
        "anchor": OIDS["merge_base"],
        "anchor_source": "base",
        "anchor_notes": [],
    }
    assert data["verdict"] == "vetoed" and data["exit_code"] == 1
    assert data["summary"] == {
        "files": 3,
        "rules_run": 3,
        "errors": 1,
        "warnings": 1,
        "notes": 1,
        "blocking": 1,
        "duration_ms": 250,
    }
    assert data["ai"]["status"] == "off"


def test_findings_are_sorted_and_complete() -> None:
    data = _build()
    keys = [(f["path"], f["line"], f["rule"]) for f in data["findings"]]
    assert keys == [
        ("src/a.py", 2, "demo/forbidden-word"),
        ("src/a.py", 3, "demo/shaky-word"),
        ("src/b.py", 1, "demo/fyi-word"),
    ]
    first = data["findings"][0]
    assert first["severity"] == "error" and first["blocking"] is True
    assert first["snippet"] == "y = FORBIDDEN" and first["message"] == "Forbidden word"
    assert first["hint"] == "Fix it." and first["source"] == "rules"
    assert "category" not in first


def test_coverage_is_sorted_with_joined_reasons() -> None:
    data = _build()
    assert [c["path"] for c in data["coverage"]] == ["docs/c.md", "src/a.py", "src/b.py"]
    assert all(c["status"] == "checked" and c["reason"] is None for c in data["coverage"])
    assert not report.coverage_incomplete(data["coverage"][0])
    assert not report.coverage_incomplete({"status": "skipped", "reason": "deleted file"})
    assert report.coverage_incomplete({"status": "partial", "reason": "lexer desync"})
    assert report.coverage_incomplete({"status": "skipped", "reason": "deleted file; x"})
    assert report.coverage_incomplete({"status": "skipped", "reason": None})


@pytest.mark.parametrize(
    "environ",
    [{"CODEVETO_DETERMINISTIC": "1"}, {"SOURCE_DATE_EPOCH": "1767225600"}],
)
def test_deterministic_mode_zeroes_durations(environ: dict[str, str]) -> None:
    assert deterministic(environ)
    assert _build(environ=environ)["summary"]["duration_ms"] == 0


def test_deterministic_needs_exactly_one() -> None:
    assert not deterministic({})
    assert not deterministic({"CODEVETO_DETERMINISTIC": "0"})


def test_two_builds_are_identical_in_deterministic_mode() -> None:
    env = {"CODEVETO_DETERMINISTIC": "1"}
    first = build_report(*synthetic_run(), started=0.0, environ=env)
    second = build_report(*synthetic_run(), started=5.0, environ=env)
    assert first == second


def test_extra_incomplete_issue_turns_clear_into_incomplete() -> None:
    result, changeset = synthetic_run(fail_on="never")
    assert result.verdict is Verdict.CLEAR
    extra = Issue("ai", "AI layer not available", incomplete=True)
    data = build_report(result, changeset, started=0.0, extra_issues=[extra], environ={})
    _valid(data)
    assert data["verdict"] == "incomplete" and data["exit_code"] == 2
    assert data["issues"][-1] == {
        "kind": "ai",
        "message": "AI layer not available",
        "path": None,
        "rule": None,
        "incomplete": True,
    }
    note = Issue("ai", "advisory only", incomplete=False)
    data = build_report(result, changeset, started=0.0, extra_issues=[note], environ={})
    assert data["verdict"] == "clear" and data["exit_code"] == 0


def test_vetoed_stays_vetoed_with_extra_issues() -> None:
    result, changeset = synthetic_run()
    data = build_report(result, changeset, started=0.0, extra_issues=[Issue("ai", "x")], environ={})
    assert data["verdict"] == "vetoed" and data["exit_code"] == 1


def test_anchor_and_config_notes_are_reported() -> None:
    result, changeset = synthetic_run()
    result = dataclasses.replace(
        result, config_notes=(ConfigNote("secrets/private-key", "tests/k.pem", "fixture"),)
    )
    data = build_report(
        result,
        changeset,
        started=0.0,
        anchor_notes=["anchored at HEAD"],
        config_notes=["user config: ignore[0] ignores non-waivable secrets/private-key"],
        environ={},
    )
    _valid(data)
    assert data["target"]["anchor_notes"] == ["anchored at HEAD"]
    assert data["config_notes"] == [
        "user config: ignore[0] ignores non-waivable secrets/private-key",
        "non-waivable secrets/private-key ignored by config in tests/k.pem: fixture",
    ]


def test_engine_issues_keep_their_order_and_fields() -> None:
    result, changeset = synthetic_run()
    issues = (
        Issue("rule-error", "rule demo/x raised ValueError", path="src/a.py", rule="demo/x"),
        Issue("changeset", "base and head have no merge base"),
    )
    result = dataclasses.replace(result, issues=issues, verdict=Verdict.INCOMPLETE)
    data = build_report(result, changeset, started=0.0, environ={})
    _valid(data)
    assert [i["kind"] for i in data["issues"]] == ["rule-error", "changeset"]
    assert data["issues"][0]["path"] == "src/a.py" and data["issues"][0]["rule"] == "demo/x"


def test_hand_built_example_report_is_valid() -> None:
    _valid(spec_example_report())


@pytest.mark.parametrize(
    ("mutate", "where"),
    [
        (lambda d: d.update(verdict="passed"), "/verdict"),
        (lambda d: d.update(extra=1), "/"),
        (lambda d: d["summary"].update(errors=-1), "/summary/errors"),
        (lambda d: d["summary"].pop("duration_ms"), "/summary"),
        (lambda d: d["findings"][0].update(fingerprint="xyz"), "/findings/0/fingerprint"),
        (lambda d: d["findings"][0].update(line=0), "/findings/0/line"),
        (lambda d: d["findings"][0].update(blocking="yes"), "/findings/0/blocking"),
        (lambda d: d["findings"][0].update(rule="Not A Rule"), "/findings/0/rule"),
        (lambda d: d["target"].update(anchor="abc"), "/target/anchor"),
        (lambda d: d["target"].update(anchor_source="guess"), "/target/anchor_source"),
        (lambda d: d["coverage"][0].update(status="fine"), "/coverage/0/status"),
        (lambda d: d["ai"].update(status="on"), "/ai/status"),
        (lambda d: d["ai"]["usage"].update(input_tokens=1.5), "/ai/usage/input_tokens"),
        (lambda d: d.update(exit_code=True), "/exit_code"),
        (lambda d: d["tool"].update(name="other"), "/tool/name"),
    ],
)
def test_invalid_reports_fail_both_validators(mutate: Any, where: str) -> None:
    data = spec_example_report()
    mutate(data)
    errors = schema.validate(data, SCHEMA)
    assert errors and any(e.startswith(f"{where}:") for e in errors), errors
    assert not jsonschema.Draft202012Validator(SCHEMA).is_valid(data)


def test_schema_ships_as_package_data() -> None:
    first, second = load_schema(), load_schema()
    assert first == second and first is not second
    assert first["$schema"] == "https://json-schema.org/draft/2020-12/schema"
