"""Engine paths no other test reaches: change-scope rule failures, files with no
content and removed lines that the secret detectors could not scan.

A change rule that raises, times out, reports a gap or floods hits must make
the review incomplete; a removed-line finding whose old side was not fully
scanned for secrets must not carry a snippet.
"""

from __future__ import annotations

from collections.abc import Iterator

from codeveto import engine
from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, Verdict, review
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Side
from codeveto.rules.base import ChangeContext, FileContext, Hit, PartialCoverage, Registry

_TEXT = {"title": "Demo rule", "rationale": "Because.", "hint": "Fix it."}


def cs(*files: FileChange) -> Changeset:
    return Changeset("range", None, None, None, None, "base", files=files)


def run(changeset: Changeset, registry: Registry, **kwargs: object) -> EngineResult:
    return review(changeset, registry=registry, policy=DefaultPolicy(), **kwargs)  # type: ignore[arg-type]


def _change_rule(reg: Registry, body: object, rule_id: str = "demo/change") -> None:
    @reg.rule(id=rule_id, severity="error", scope="change", **_TEXT)  # type: ignore[arg-type]
    def change(ctx: ChangeContext) -> Iterator[Hit]:
        return body(ctx)  # type: ignore[operator, no-any-return]


def _issues(result: EngineResult) -> list[tuple[str, str | None, str | None, bool]]:
    return [(i.kind, i.rule, i.path, i.incomplete) for i in result.issues]


FILE = FileChange.from_texts("a.txt", None, "x\n")


def test_change_rule_exception_is_incomplete_and_never_echoes_text() -> None:
    reg = Registry()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        raise RuntimeError(ctx.files[0].new_text)

    _change_rule(reg, body)
    result = run(cs(FILE), reg)
    assert _issues(result) == [("rule-error", "demo/change", None, True)]
    assert result.issues[0].message == "rule raised RuntimeError"
    assert result.verdict is Verdict.INCOMPLETE


def test_change_rule_timeout_is_incomplete() -> None:
    reg = Registry()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        raise engine._RuleTimeout

    _change_rule(reg, body)
    result = run(cs(FILE), reg)
    assert _issues(result) == [("rule-timeout", "demo/change", None, True)]
    assert result.verdict is Verdict.INCOMPLETE


def test_change_rule_gap_keeps_its_hits_and_is_incomplete() -> None:
    reg = Registry()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        yield Hit(1, path="a.txt")
        raise PartialCoverage("could not check everything")

    _change_rule(reg, body, rule_id="demo/gap")
    result = run(cs(FILE), reg)
    assert [(f.rule, f.path, f.line) for f in result.findings] == [("demo/gap", "a.txt", 1)]
    assert _issues(result) == [("rule-partial", "demo/gap", None, True)]
    # A blocking finding still vetoes.
    assert result.verdict is Verdict.VETOED


def test_change_rule_hit_flood_is_cut_off() -> None:
    reg = Registry()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        while True:
            yield Hit(1, path="a.txt")

    _change_rule(reg, body, rule_id="demo/flood")
    result = run(cs(FILE), reg)
    kinds = [i[0] for i in _issues(result)]
    assert "rule-hits" in kinds
    assert len(result.findings) == 1  # deduplicated (rule, path, side, line)


def test_change_rule_hits_must_name_a_changed_path() -> None:
    reg = Registry()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        yield Hit(1)  # no path
        yield Hit(1, path="other.txt")  # not in the change
        yield "not a hit"  # type: ignore[misc]
        yield Hit(99, path="a.txt")  # past the end of the file

    _change_rule(reg, body, rule_id="demo/lost")
    result = run(cs(FILE), reg)
    assert result.findings == ()
    assert ("rule-error", "demo/lost", None, True) in _issues(result)
    assert result.verdict is Verdict.INCOMPLETE


def test_change_rule_not_scheduled_after_the_total_budget() -> None:
    clock = [0.0]
    reg = Registry()

    @reg.rule(id="demo/slow", severity="note", **_TEXT)  # type: ignore[arg-type]
    def slow(ctx: FileContext) -> Iterator[Hit]:
        clock[0] += 10.0
        yield from ()

    def body(ctx: ChangeContext) -> Iterator[Hit]:
        raise AssertionError("must not run")

    _change_rule(reg, body)
    result = run(cs(FILE), reg, clock=lambda: clock[0], total_budget_s=5.0, rule_budget_s=100.0)
    assert ("rule-budget", "demo/change", None, True) in _issues(result)
    assert result.verdict is Verdict.INCOMPLETE


def test_text_file_without_content_is_skipped() -> None:
    change = FileChange(
        path="gone.txt",
        old_path=None,
        status=FileStatus.MODIFIED,
        kind=FileKind.TEXT,
        old_mode="100644",
        new_mode="100644",
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=None,
    )
    result = run(cs(change), Registry())
    [coverage] = result.coverage
    assert coverage.status is CoverageStatus.SKIPPED
    assert coverage.reasons == ("no content",)
    assert result.verdict is Verdict.INCOMPLETE


# --- removed lines and secrets ----------------------------------------------------------

OLD = "keep = 1\npassword = 'hunter2-hunter2'\n"
NEW = "keep = 1\n"


def _removed_line_rule(reg: Registry) -> None:
    @reg.rule(id="demo/removed", severity="warning", introduced_only=False, **_TEXT)  # type: ignore[arg-type]
    def removed(ctx: FileContext) -> Iterator[Hit]:
        for number in sorted(ctx.removed_lines):
            yield Hit(number, side=Side.OLD)


def _secret_detector(reg: Registry, *, fail: bool) -> None:
    @reg.rule(id="secrets/demo", severity="error", **_TEXT)  # type: ignore[arg-type]
    def detect(ctx: FileContext) -> Iterator[Hit]:
        if fail and ctx.new_text and "hunter2" in ctx.new_text:
            raise RuntimeError("detector bug")
        for number, text in enumerate(ctx.lines, 1):
            at = text.find("hunter2-hunter2")
            if at >= 0 and number in ctx.added_lines:
                yield Hit(number, redact=((number, at + 1, at + 16),))


def test_removed_secret_is_redacted_when_the_old_side_was_scanned() -> None:
    reg = Registry()
    _removed_line_rule(reg)
    _secret_detector(reg, fail=False)
    result = run(cs(FileChange.from_texts("a.py", OLD, NEW)), reg)
    [finding] = [f for f in result.findings if f.rule == "demo/removed"]
    assert finding.side is Side.OLD and finding.line == 2
    assert finding.snippet is not None
    assert "hunter2" not in finding.snippet and "[redacted]" in finding.snippet


def test_removed_line_without_a_full_secret_scan_has_no_snippet() -> None:
    reg = Registry()
    _removed_line_rule(reg)
    _secret_detector(reg, fail=True)
    result = run(cs(FileChange.from_texts("a.py", OLD, NEW)), reg)
    [finding] = [f for f in result.findings if f.rule == "demo/removed"]
    assert finding.side is Side.OLD and finding.line == 2
    assert finding.snippet is None
    assert all("hunter2" not in (f.message or "") for f in result.findings)
