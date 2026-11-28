"""Per-hit severity (SPEC 5.3): a hit may be lower than its rule, never higher."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator

from codeveto import engine
from codeveto.engine import DefaultPolicy, EngineResult, Verdict, review
from codeveto.model import Changeset, FileChange
from codeveto.rules.base import FileContext, Hit, Registry, RuleMeta, Severity

_TEXT = {"title": "Demo rule", "rationale": "Because.", "hint": "Fix it."}
_LEVELS = {"E": None, "W": Severity.WARNING, "N": Severity.NOTE, "X": "error"}


def cs(*files: FileChange) -> Changeset:
    return Changeset("range", None, None, None, None, "base", files=files)


def run(changeset: Changeset, registry: Registry, **kwargs: object) -> EngineResult:
    policy = kwargs.pop("policy", DefaultPolicy())
    return review(changeset, registry=registry, policy=policy, **kwargs)  # type: ignore[arg-type]


def level_rule(
    reg: Registry, *, rule_id: str = "demo/level", severity: str = "error", **meta: object
) -> None:
    """A line rule: ``E:<x>`` hits without a severity, ``W:``/``N:`` lower it, ``X:`` sets error."""

    @reg.rule(id=rule_id, severity=severity, **{**_TEXT, **meta})  # type: ignore[arg-type]
    def check(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            head, sep, rest = text.partition(":")
            if sep and head in _LEVELS:
                yield Hit(number, evidence=rest, severity=_LEVELS[head])  # type: ignore[arg-type]


def levels(result: EngineResult) -> list[tuple[int | None, Severity, bool]]:
    return [(f.line, f.severity, f.blocking) for f in result.findings]


@dataclasses.dataclass(frozen=True)
class Downgrade(DefaultPolicy):
    to: Severity = Severity.NOTE

    def severity(self, meta: RuleMeta) -> Severity:
        return self.to


def test_hit_severity_lowers_the_finding() -> None:
    reg = Registry()
    level_rule(reg)
    result = run(cs(FileChange.from_texts("a.txt", None, "E:a\nW:b\nN:c\n")), reg)
    assert levels(result) == [
        (1, Severity.ERROR, True),
        (2, Severity.WARNING, False),
        (3, Severity.NOTE, False),
    ]


def test_a_lowered_hit_blocks_only_at_its_own_level() -> None:
    reg = Registry()
    level_rule(reg)
    change = cs(FileChange.from_texts("a.txt", None, "W:b\n"))
    on_error = run(change, reg, policy=DefaultPolicy(fail_on="error"))
    assert levels(on_error) == [(1, Severity.WARNING, False)]
    assert on_error.verdict is Verdict.CLEAR
    on_warning = run(change, reg, policy=DefaultPolicy(fail_on="warning"))
    assert levels(on_warning) == [(1, Severity.WARNING, True)]
    assert on_warning.verdict is Verdict.VETOED


def test_a_config_downgrade_still_caps_every_hit() -> None:
    reg = Registry()
    level_rule(reg)
    change = cs(FileChange.from_texts("a.txt", None, "E:a\nW:b\nN:c\n"))
    to_warning = run(change, reg, policy=Downgrade(to=Severity.WARNING))
    assert [s for _, s, _ in levels(to_warning)] == [
        Severity.WARNING,
        Severity.WARNING,
        Severity.NOTE,
    ]
    to_note = run(change, reg, policy=Downgrade())
    assert {s for _, s, _ in levels(to_note)} == {Severity.NOTE}


def test_a_hit_equal_to_the_rule_maximum_is_valid() -> None:
    reg = Registry()
    level_rule(reg)
    result = run(cs(FileChange.from_texts("a.txt", None, "X:a\n")), reg)
    assert levels(result) == [(1, Severity.ERROR, True)] and result.issues == ()


def test_a_hit_above_the_rule_maximum_is_a_rule_error() -> None:
    reg = Registry()
    level_rule(reg, severity="warning")
    result = run(cs(FileChange.from_texts("a.txt", None, "X:a\nW:b\n")), reg)
    assert levels(result) == [(2, Severity.WARNING, False)]
    [issue] = result.issues
    assert (issue.kind, issue.rule, issue.path) == ("rule-error", "demo/level", "a.txt")
    assert "above its severity" in issue.message
    assert result.coverage[0].status is engine.CoverageStatus.PARTIAL
    assert result.verdict is Verdict.INCOMPLETE


def test_a_change_hit_above_the_rule_maximum_is_a_rule_error() -> None:
    reg = Registry()

    @reg.rule(id="demo/change", severity="note", scope="change", **_TEXT)  # type: ignore[arg-type]
    def check(ctx: object) -> Iterator[Hit]:
        yield Hit(1, path="a.txt", severity=Severity.WARNING)

    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg)
    assert result.findings == ()
    assert [(i.kind, i.rule) for i in result.issues] == [("rule-error", "demo/change")]
    assert result.verdict is Verdict.INCOMPLETE


def test_duplicate_locations_keep_the_highest_severity() -> None:
    reg = Registry()

    @reg.rule(id="demo/twice", severity="error", introduced_only=False, **_TEXT)  # type: ignore[arg-type]
    def twice(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(1, message="weak", severity=Severity.NOTE)
        yield Hit(1, message="strong")
        yield Hit(1, message="weak again", severity=Severity.WARNING)

    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg)
    assert [(f.message, f.severity) for f in result.findings] == [("strong", Severity.ERROR)]


def test_the_cap_keeps_blocking_hits_of_a_dual_severity_rule() -> None:
    reg = Registry()
    level_rule(reg)
    lines = "".join("W:w\n" if n % 10 else "E:e\n" for n in range(1, 701))
    result = run(cs(FileChange.from_texts("a.txt", None, lines)), reg)
    assert len(result.findings) == engine.MAX_FINDINGS
    blocking = [f for f in result.findings if f.blocking]
    assert len(blocking) == 70 and {f.severity for f in blocking} == {Severity.ERROR}
    assert all(f.line is not None and f.line % 10 == 0 for f in blocking)
    assert result.verdict is Verdict.VETOED


def test_introduced_only_reports_a_severity_upgrade() -> None:
    reg = Registry()
    level_rule(reg)
    upgrade = run(cs(FileChange.from_texts("a.txt", "W:same\n", "E:same\n")), reg)
    assert levels(upgrade) == [(1, Severity.ERROR, True)]
    downgrade = run(cs(FileChange.from_texts("a.txt", "E:same\n", "W:same\n")), reg)
    assert downgrade.findings == ()
    unchanged = run(cs(FileChange.from_texts("a.txt", "W:same\nx\n", "W:same\ny\n")), reg)
    assert unchanged.findings == ()


def test_introduced_only_compares_effective_severities() -> None:
    reg = Registry()
    level_rule(reg)
    # Capped to warning by config, W and E are the same severity: not an upgrade.
    capped = run(
        cs(FileChange.from_texts("a.txt", "W:same\n", "E:same\n")),
        reg,
        policy=Downgrade(to=Severity.WARNING),
    )
    assert capped.findings == ()


def test_suppression_added_uses_the_lowered_severity() -> None:
    reg = Registry()
    level_rule(reg)

    @reg.rule(id="agent/suppression-added", severity="error", **_TEXT)  # type: ignore[arg-type]
    def never(ctx: FileContext) -> Iterator[Hit]:
        yield from ()

    added = "# codeveto-ignore: demo/level -- later\nW:b\n"
    result = run(cs(FileChange.from_texts("a.py", None, added)), reg)
    by_rule = {f.rule: f.severity for f in result.findings}
    assert by_rule == {"demo/level": Severity.WARNING, "agent/suppression-added": Severity.WARNING}
    assert [p.severity for p in result.proposed_ignores] == [Severity.WARNING]
    assert result.verdict is Verdict.CLEAR


def _suppression_rule_that_reports_comments(reg: Registry) -> None:
    """Like the agent pack's rule: its own warning on every ignore comment line."""

    @reg.rule(id="agent/suppression-added", severity="error", **_TEXT)  # type: ignore[arg-type]
    def own(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            if "codeveto-ignore" in text:
                yield Hit(number, evidence="codeveto-ignore", severity=Severity.WARNING)


def test_suppression_proposal_outranks_the_rules_own_warning() -> None:
    reg = Registry()
    level_rule(reg)
    _suppression_rule_that_reports_comments(reg)
    added = "# codeveto-ignore: demo/level -- later\nE:danger\n"
    result = run(cs(FileChange.from_texts("a.py", None, added)), reg)
    suppression = [f for f in result.findings if f.rule == "agent/suppression-added"]
    assert [(f.line, f.severity, f.blocking) for f in suppression] == [(1, Severity.ERROR, True)]
    assert suppression[0].evidence == "demo/level"  # the engine's proposal, not the own hit
    assert result.verdict is Verdict.VETOED


def test_suppression_own_warning_stays_without_a_finding_or_above_a_weaker_one() -> None:
    reg = Registry()
    level_rule(reg)
    _suppression_rule_that_reports_comments(reg)
    alone = "# codeveto-ignore: demo/level -- later\nplain\n"
    weaker = "# codeveto-ignore: demo/level -- later\nN:minor\n"
    for text in (alone, weaker):
        result = run(cs(FileChange.from_texts("a.py", None, text)), reg)
        suppression = [f for f in result.findings if f.rule == "agent/suppression-added"]
        assert [(f.line, f.severity) for f in suppression] == [(1, Severity.WARNING)]
