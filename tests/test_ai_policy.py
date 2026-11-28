"""The AI verdict policy, AI findings and the report ``ai`` section (SPEC 9.6)."""

from __future__ import annotations

import itertools
from typing import Any

import pytest
from aidata import BASE, HEAD, registry

from codeveto import engine, report, schema
from codeveto.ai import policy
from codeveto.ai.providers import Usage
from codeveto.ai.runner import PacketResult, Pass
from codeveto.ai.verify import Rejection, Verified
from codeveto.engine import DefaultPolicy, Finding, Issue, Severity
from codeveto.model import Changeset, FileChange, Side

SCHEMA = report.load_schema()
STATES = ("not_started", "failed", "partial", "complete")


def make_run(state: str) -> Pass:
    packets = {
        "not_started": [PacketResult("a" * 64, "x.py", "skipped", "the AI pass did not start")],
        "failed": [PacketResult("a" * 64, "x.py", "error", "rate limited (HTTP 429)")],
        "partial": [
            PacketResult("a" * 64, "x.py", "verified"),
            PacketResult("b" * 64, "y.py", "refused", "refusal"),
        ],
        "complete": [PacketResult("a" * 64, "x.py", "verified")],
    }[state]
    return Pass(
        status="complete" if state == "complete" else "partial" if state == "partial" else "failed",
        provider="claude",
        model="m",
        endpoint="api.example.invalid",
        effort="high",
        run_id="c" * 64,
        packets=packets,
        problem="install codeveto[claude]" if state == "not_started" else None,
        started=state != "not_started",
    )


def expected_incomplete(state: str, blocking: bool, required: bool, optional: bool) -> bool | None:
    """The SPEC 9.6 table, written out independently of the implementation."""
    if state == "complete":
        return None
    if state == "not_started":
        return blocking or required or not optional
    if state == "failed":
        return blocking or required
    return blocking


@pytest.mark.parametrize(
    ("state", "blocking", "required", "optional"),
    list(itertools.product(STATES, (False, True), (False, True), (False, True))),
)
def test_policy_matrix(state: str, blocking: bool, required: bool, optional: bool) -> None:
    issues = policy.issues(make_run(state), blocking=blocking, required=required, optional=optional)
    expected = expected_incomplete(state, blocking, required, optional)
    if expected is None:
        assert issues == []
        return
    [issue] = issues
    assert issue.kind == "ai" and issue.incomplete is expected
    word = {"not_started": "did not run", "failed": "failed", "partial": "is partial"}[state]
    assert issue.message.startswith(f"AI pass (claude) {word}: ")


def test_issue_messages() -> None:
    [optional] = policy.issues(
        make_run("not_started"), blocking=False, required=False, optional=True
    )
    assert optional.message == (
        "AI pass (claude) did not run: install codeveto[claude]; "
        "reviewed without AI (--ai-optional)"
    )
    [strict] = policy.issues(make_run("not_started"), blocking=True, required=False, optional=True)
    assert strict.message.endswith("--ai-optional does not apply because [ai] blocking is set")
    [partial] = policy.issues(make_run("partial"), blocking=False, required=False)
    assert partial.message == "AI pass (claude) is partial: 1 of 2 packet(s) verified (1 refused)"
    [failed] = policy.issues(make_run("failed"), blocking=False, required=True)
    assert failed.message == "AI pass (claude) failed: 0 of 1 packet(s) verified (1 error)"
    assert policy.issues(None, blocking=True, required=True) == []


# --- AI findings -------------------------------------------------------------------------------


def verified(**kw: Any) -> Verified:
    data: dict[str, Any] = {
        "packet_id": "a" * 64,
        "path": "src/a.py",
        "old_path": None,
        "file_class": "source",
        "side": "new",
        "line": 3,
        "text": "    total = eval(expr)",
        "category": "correctness",
        "severity": "medium",
        "title": "Loop bound is off by one.",
        "explanation": "The last element is skipped.",
        "suggestion": "Use len(items).",
    }
    data.update(kw)
    return Verified(**data)


@pytest.mark.parametrize(
    ("level", "blocking", "fail_on", "expected"),
    [
        ("high", True, "error", ("error", True)),
        ("high", True, "warning", ("error", True)),
        ("high", True, "never", ("error", False)),
        ("medium", True, "warning", ("warning", False)),
        ("low", True, "note", ("note", False)),
        ("high", False, "error", ("warning", False)),
        ("high", False, "note", ("warning", False)),
        ("medium", False, "error", ("warning", False)),
        ("low", False, "error", ("note", False)),
    ],
)
def test_severity_mapping(
    level: str, blocking: bool, fail_on: str, expected: tuple[str, bool]
) -> None:
    [found], merged = policy.ai_findings(
        [verified(severity=level)], blocking=blocking, fail_on=fail_on
    )
    assert (found["severity"], found["blocking"]) == expected and merged == 0


def test_finding_shape() -> None:
    [found], _ = policy.ai_findings(
        [verified(side="old", line=7, old_path="src/old.py")], blocking=False, fail_on="error"
    )
    assert found == {
        "fingerprint": found["fingerprint"],
        "rule": "ai/correctness",
        "severity": "warning",
        "blocking": False,
        "path": "src/a.py",
        "old_path": "src/old.py",
        "side": "old",
        "line": 7,
        "end_line": None,
        "column": None,
        "message": "Loop bound is off by one: The last element is skipped.",
        "hint": "Use len(items).",
        "snippet": "    total = eval(expr)",
        "source": "ai",
        "category": "correctness",
    }
    assert len(found["fingerprint"]) == 16


def test_fingerprints_are_stable_and_count_occurrences() -> None:
    a = verified(line=3)
    b = verified(line=9)  # the same text on another line
    first, _ = policy.ai_findings([a, b], blocking=False, fail_on="error")
    again, _ = policy.ai_findings([b, a], blocking=False, fail_on="error")
    assert [f["fingerprint"] for f in first] == [f["fingerprint"] for f in again]
    assert first[0]["fingerprint"] != first[1]["fingerprint"]


def _rule_finding(
    rule: str,
    line: int = 3,
    side: Side = Side.NEW,
    severity: Severity = Severity.ERROR,
    blocking: bool = True,
) -> Finding:
    return Finding(
        fingerprint="0" * 16,
        rule=rule,
        severity=severity,
        blocking=blocking,
        path="src/a.py",
        old_path=None,
        side=side,
        line=line,
        end_line=None,
        column=None,
        title="t",
        message="m",
        hint="h",
        snippet=None,
        evidence=None,
    )


def test_findings_on_a_rule_finding_line_of_the_same_category_merge() -> None:
    reg = registry()
    rules = [_rule_finding("demo/eval-word")]  # tagged security
    found, merged = policy.ai_findings(
        [
            verified(category="security"),
            verified(category="correctness"),
            verified(line=4, category="security"),
        ],
        blocking=True,
        fail_on="error",
        rule_findings=rules,
        registry=reg,
    )
    assert merged == 1
    assert [(f["line"], f["category"]) for f in found] == [(3, "correctness"), (4, "security")]
    other_side, merged = policy.ai_findings(
        [verified(category="security", side="old")],
        blocking=True,
        fail_on="error",
        rule_findings=rules,
        registry=reg,
    )
    assert merged == 0 and len(other_side) == 1


@pytest.mark.parametrize(
    ("rule_severity", "rule_blocks", "ai_level", "blocking", "merges"),
    [
        (Severity.NOTE, False, "high", True, False),  # a note never absorbs a blocking veto
        (Severity.WARNING, False, "high", True, False),
        (Severity.ERROR, False, "high", True, False),  # fail_on would not block the rule
        (Severity.ERROR, True, "high", True, True),
        (Severity.NOTE, False, "low", True, True),
        (Severity.NOTE, False, "medium", False, False),
        (Severity.WARNING, False, "medium", False, True),
        (Severity.WARNING, False, "high", False, True),  # advisory high is a warning
    ],
)
def test_merging_never_weakens_an_ai_finding(
    rule_severity: Severity, rule_blocks: bool, ai_level: str, blocking: bool, merges: bool
) -> None:
    rules = [_rule_finding("python/eq-none", severity=rule_severity, blocking=rule_blocks)]
    found, merged = policy.ai_findings(
        [verified(severity=ai_level)], blocking=blocking, fail_on="error", rule_findings=rules
    )
    assert (merged, len(found)) == ((1, 0) if merges else (0, 1))


@pytest.mark.parametrize(
    ("rule", "category"),
    [
        ("demo/eval-word", "security"),
        ("secrets/aws-access-key", "security"),
        ("ci/unpinned-action", "security"),
        ("deps/new-dependency", "security"),
        ("agent/hidden-unicode", "security"),
        ("tests/focused-test", "testing"),
        ("hygiene/todo-added", "maintainability"),
        ("python/bare-except", "correctness"),
        ("config/invalid-json", "correctness"),
    ],
)
def test_rule_category(rule: str, category: str) -> None:
    assert policy.rule_category(rule, registry()) == category


# --- the report ------------------------------------------------------------------------------


def _engine(text: str) -> tuple[engine.EngineResult, Changeset]:
    changeset = Changeset(
        "range",
        BASE,
        HEAD,
        BASE,
        BASE,
        "base",
        files=(FileChange.from_texts("src/a.py", "x = 1\n", f"x = 1\n{text}\n"),),
    )
    result = engine.review(changeset, registry=registry(), policy=DefaultPolicy())
    return result, changeset


def _report(
    text: str, *, issues: list[Issue], found: list[dict[str, Any]], run: Pass
) -> dict[str, Any]:
    result, changeset = _engine(text)
    built = report.build_report(
        result,
        changeset,
        started=0.0,
        clock=lambda: 0.0,
        extra_issues=issues,
        ai=policy.section(run),
        ai_findings=found,
    )
    assert schema.validate(built, SCHEMA) == []
    return built


def test_a_deterministic_veto_wins_over_an_incomplete_ai_pass() -> None:
    run = make_run("failed")
    issues = policy.issues(run, blocking=True, required=True)
    assert _report("y = eval(s)", issues=issues, found=[], run=run)["verdict"] == "vetoed"
    assert _report("y = 2", issues=issues, found=[], run=run)["verdict"] == "incomplete"


def test_blocking_ai_findings_veto_and_advisory_ones_do_not() -> None:
    run = make_run("complete")
    blocking, _ = policy.ai_findings([verified(severity="high")], blocking=True, fail_on="error")
    advisory, _ = policy.ai_findings([verified(severity="high")], blocking=False, fail_on="error")
    vetoed = _report("y = 2", issues=[], found=blocking, run=run)
    assert (vetoed["verdict"], vetoed["exit_code"], vetoed["summary"]["blocking"]) == (
        "vetoed",
        1,
        1,
    )
    clear = _report("y = 2", issues=[], found=advisory, run=run)
    assert (clear["verdict"], clear["summary"]["warnings"]) == ("clear", 1)
    assert [f["source"] for f in clear["findings"]] == ["ai"]


def test_section_shape_and_caps() -> None:
    run = make_run("partial")
    run.usage = Usage(1, 2, 3, 4)
    run.coverage = [("secrets/.env", "sensitive_path")]
    run.verified = [verified()]
    run.rejections = [Rejection("a" * 64, "quote_mismatch", f"finding {i}") for i in range(250)]
    section = policy.section(run)
    assert section["status"] == "partial" and section["run_id"] == "c" * 64
    assert section["usage"] == {
        "input_tokens": 1,
        "output_tokens": 2,
        "cache_creation_input_tokens": 3,
        "cache_read_input_tokens": 4,
    }
    assert section["coverage"] == [{"path": "secrets/.env", "reason": "sensitive_path"}]
    assert (section["verified"], section["rejected"], len(section["rejections"])) == (1, 250, 200)
    assert section["packets"][1] == {
        "packet_id": "b" * 64,
        "path": "y.py",
        "status": "refused",
        "reason": "refusal",
        "served_model": None,
    }
    assert policy.section(None, provider="none") == report.ai_off("none")
