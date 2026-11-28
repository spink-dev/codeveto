"""Engine tests (SPEC 5.2, 5.6, 7.3) with small synthetic rules."""

from __future__ import annotations

import dataclasses
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from codeveto import engine
from codeveto.engine import (
    CoverageStatus,
    DefaultPolicy,
    EngineResult,
    Verdict,
    review,
)
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Side
from codeveto.rules import PackError, load_rules, pack_names
from codeveto.rules.base import (
    MAX_LINE_CHARS,
    ChangeContext,
    FileContext,
    Hit,
    PartialCoverage,
    Registry,
    RuleMeta,
    Severity,
)

_TEXT = {"title": "Demo rule", "rationale": "Because.", "hint": "Fix it."}


def cs(*files: FileChange, issues: tuple[str, ...] = ()) -> Changeset:
    return Changeset("range", None, None, None, None, "base", files=files, issues=issues)


def run(changeset: Changeset, registry: Registry, **kwargs: object) -> EngineResult:
    policy = kwargs.pop("policy", DefaultPolicy())
    return review(changeset, registry=registry, policy=policy, **kwargs)  # type: ignore[arg-type]


def word_rule(
    reg: Registry,
    word: str,
    *,
    rule_id: str = "demo/word",
    severity: str = "error",
    evidence: bool = True,
    **meta: object,
) -> None:
    """A line rule: hits every changed line containing ``word``."""

    @reg.rule(id=rule_id, severity=severity, **{**_TEXT, **meta})  # type: ignore[arg-type]
    def check(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            column = text.find(word)
            if column >= 0:
                yield Hit(number, column=column + 1, evidence=word if evidence else None)


def found(result: EngineResult, rule: str | None = None) -> list[tuple[str, int | None, str]]:
    return [
        (f.path, f.line, f.side.value) for f in result.findings if rule is None or f.rule == rule
    ]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


# --- Discovery ------------------------------------------------------------------------


def test_load_rules_is_idempotent_and_finds_reference_packs() -> None:
    first = load_rules()
    count = len(first)
    assert load_rules() is first and len(first) == count
    assert {"hygiene", "python", "tests"} <= set(pack_names())
    assert "base" not in pack_names()
    for rule_id in ("hygiene/conflict-marker", "python/syntax-error", "tests/untested-change"):
        assert rule_id in first


_RULE_HEADER = (
    'from codeveto.rules.base import rule\nT = {"title": "t", "rationale": "r", "hint": "h"}\n'
)
_FAKE_PACKS = {
    # e12/fakepacks1: registers, then fails to import.
    "broken": {
        "zz.py": _RULE_HEADER
        + '@rule(id="zz/ok", severity="error", **T)\ndef ok(ctx):\n    yield from ()\n'
        + 'raise ImportError("broken pack")\n'
    },
    # e12/fakepacks2: a helper module registers another pack's rule.
    "helper": {
        "_zyhelp.py": _RULE_HEADER
        + "def make():\n"
        + '    @rule(id="secrets/fake-from-helper", severity="note", **T)\n'
        + "    def f(ctx):\n        yield from ()\n",
        "zy.py": "from codeveto.rules._zyhelp import make\nmake()\n",
    },
    # e12/fakepacks3: a duplicate of a registered ID.
    "duplicate": {
        "zx.py": _RULE_HEADER
        + '@rule(id="hygiene/conflict-marker", severity="note", **T)\n'
        + "def dup(ctx):\n    yield from ()\n"
    },
    # A pack module naming another pack in its own decorator.
    "foreign": {
        "zw.py": _RULE_HEADER
        + '@rule(id="python/misplaced", severity="note", **T)\ndef m(ctx):\n    yield from ()\n'
    },
}


@pytest.mark.parametrize("case", sorted(_FAKE_PACKS))
def test_broken_packs_are_rolled_back(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import codeveto.rules as rules_pkg

    registry = load_rules()
    before = registry.ids()
    for name, source in _FAKE_PACKS[case].items():
        (tmp_path / name).write_text(source)
    monkeypatch.setattr(rules_pkg, "__path__", [*rules_pkg.__path__, str(tmp_path)])
    for _ in range(2):  # a failing pack fails the same way every time
        with pytest.raises(PackError):
            load_rules()
        assert registry.ids() == before
    assert not any(m.startswith("codeveto.rules.z") for m in sys.modules)
    assert "codeveto.rules._zyhelp" not in sys.modules


# --- Anchoring ------------------------------------------------------------------------


def test_span_anchors_to_first_changed_line() -> None:
    reg = Registry()

    @reg.rule(id="demo/span", severity="error", scope="file", **_TEXT)  # type: ignore[arg-type]
    def span(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(1, end_line=4, column=3)
        yield Hit(1, end_line=2)  # no changed line inside: dropped

    old = "a\nb\nc\nd\n"
    new = "a\nb\nC\nd\n"
    result = run(cs(FileChange.from_texts("x.txt", old, new)), reg)
    [finding] = result.findings
    assert (finding.line, finding.end_line, finding.column) == (3, 4, None)
    assert finding.snippet == "C"


def test_hits_on_unchanged_lines_are_dropped_and_deletion_points_anchor() -> None:
    reg = Registry()

    @reg.rule(id="demo/all", severity="note", scope="file", **_TEXT)  # type: ignore[arg-type]
    def every_line(ctx: FileContext) -> Iterator[Hit]:
        for n in range(1, len(ctx.lines) + 1):
            yield Hit(n)
        for n in range(1, len(ctx.old_lines) + 1):
            yield Hit(n, side=Side.OLD)

    old = "one\ntwo\nthree\nfour\n"
    new = "one\nfour\n"  # lines two and three deleted after line 1
    result = run(cs(FileChange.from_texts("x.txt", old, new)), reg)
    assert found(result) == [("x.txt", 1, "new"), ("x.txt", 2, "old"), ("x.txt", 3, "old")]
    old_finding = next(f for f in result.findings if f.side is Side.OLD and f.line == 2)
    assert old_finding.snippet == "two"


@pytest.mark.parametrize(
    "bad_hit",
    [
        Hit(99),
        Hit(1, end_line=99),
        Hit(5, side=Side.OLD),
        Hit(1, path="x.txt"),
        Hit(None),
        "not a hit",
    ],
    ids=["past-end", "span-past-end", "old-past-end", "path-set", "file-level", "garbage"],
)
def test_invalid_hits_are_rule_errors(bad_hit: object) -> None:
    reg = Registry()

    @reg.rule(id="demo/bad", severity="error", introduced_only=False, **_TEXT)  # type: ignore[arg-type]
    def broken(ctx: FileContext) -> Iterator[object]:
        yield bad_hit
        yield Hit(2)

    result = run(cs(FileChange.from_texts("x.txt", "a\nb\n", "a\nB\n")), reg)
    assert found(result) == [("x.txt", 2, "new")]  # the valid hit survives
    [cov] = result.coverage
    assert cov.status is CoverageStatus.PARTIAL and "rule demo/bad failed" in cov.reasons
    [issue] = result.issues
    assert (issue.kind, issue.rule, issue.path, issue.incomplete) == (
        "rule-error",
        "demo/bad",
        "x.txt",
        True,
    )
    assert result.verdict is Verdict.VETOED


@pytest.mark.parametrize(
    ("change", "allowed"),
    [
        (FileChange.from_texts("x.txt", None, "a\n"), True),
        (FileChange.from_texts("x.txt", "a\n", None), True),
        (FileChange.from_texts("x.txt", "a\n", "a\n", old_path="y.txt"), True),
        (
            FileChange.from_texts("x.txt", "a\n", "a\n", new_mode="100755", flags=["mode-change"]),
            True,
        ),
        (FileChange.from_texts("x.txt", "a\n", "b\n"), False),
    ],
    ids=["added", "deleted", "renamed", "mode-change", "modified"],
)
def test_file_level_hits_need_a_file_level_change(change: FileChange, allowed: bool) -> None:
    reg = Registry()

    @reg.rule(id="demo/file", severity="warning", scope="file", **_TEXT)  # type: ignore[arg-type]
    def whole(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(None, message="about the whole file")

    result = run(cs(change), reg)
    assert (found(result) == [("x.txt", None, "new")]) is allowed
    assert bool(result.issues) is not allowed


def test_line_rules_may_not_report_file_level_hits() -> None:
    reg = Registry()

    @reg.rule(id="demo/line", severity="warning", **_TEXT)  # type: ignore[arg-type]
    def whole(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(None)

    result = run(cs(FileChange.from_texts("x.txt", None, "a\n")), reg)
    assert not result.findings and result.issues[0].kind == "rule-error"


def test_change_rules_must_name_a_changed_path() -> None:
    reg = Registry()

    @reg.rule(id="demo/change", severity="warning", scope="change", **_TEXT)  # type: ignore[arg-type]
    def change(ctx: ChangeContext) -> Iterator[Hit]:
        assert [f.path for f in ctx.files] == ["a.py", "b.bin"]
        yield Hit(2, path="a.py")
        yield Hit(1, path="elsewhere.py")
        yield Hit(1)

    binary = FileChange(
        path="b.bin", old_path=None, status=FileStatus.ADDED, kind=FileKind.BINARY,
        old_mode=None, new_mode="100644", old_text=None, new_text=None, old_size=None,
        new_size=10,
    )  # fmt: skip
    result = run(cs(FileChange.from_texts("a.py", "x\ny\n", "x\nY\n"), binary), reg)
    assert found(result) == [("a.py", 2, "new")]
    assert [i.kind for i in result.issues].count("rule-error") == 1
    assert result.verdict is Verdict.INCOMPLETE


# --- Introduced-only ---------------------------------------------------------------------


def test_existing_hit_in_the_same_hunk_is_not_reported_again() -> None:
    reg = Registry()
    word_rule(reg, "eval(")
    old = "a = 1\nx = eval(a)\n"
    new = "a = 1\nx =  eval( a )\n"  # reformatted
    result = run(cs(FileChange.from_texts("m.py", old, new)), reg)
    assert result.findings == () and result.verdict is Verdict.CLEAR


def test_changed_evidence_is_reported() -> None:
    reg = Registry()

    @reg.rule(id="demo/token", severity="error", **_TEXT)  # type: ignore[arg-type]
    def token(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            if text.startswith("token="):
                yield Hit(number, evidence=text[6:])

    old = "token=aaaa\n"
    new = "token=bbbb\n"
    assert found(run(cs(FileChange.from_texts("c.ini", old, new)), reg)) == [("c.ini", 1, "new")]


def test_rename_on_a_line_matches_only_through_evidence() -> None:
    old = "x = eval(user_input)\n"
    new = "x = eval(user_data)\n"
    with_evidence = Registry()
    word_rule(with_evidence, "eval(")
    assert run(cs(FileChange.from_texts("m.py", old, new)), with_evidence).findings == ()
    # e2/N1: without evidence the line text is the key, so the edited line is new.
    without = Registry()
    word_rule(without, "eval(", evidence=False)
    assert found(run(cs(FileChange.from_texts("m.py", old, new)), without)) == [("m.py", 1, "new")]


def test_moved_block_is_not_reported() -> None:
    reg = Registry()
    word_rule(reg, "eval(", evidence=False)
    old = "def a():\n    return eval(x)\n\n\ndef b():\n    return 2\n"
    new = "def b():\n    return 2\n\n\ndef a():\n    return eval(x)\n"
    change = FileChange.from_texts("m.py", old, new)
    assert len(change.hunks) >= 2
    assert run(cs(change), reg).findings == ()


def test_duplicated_existing_code_is_reported() -> None:
    reg = Registry()
    word_rule(reg, "eval(")
    old = "x = eval(a)\n"
    new = "x = eval(a)\ny = eval(a)\n"  # the old line is unchanged: the copy is new
    assert found(run(cs(FileChange.from_texts("m.py", old, new)), reg)) == [("m.py", 2, "new")]


def test_each_old_hit_cancels_one_new_hit() -> None:
    reg = Registry()
    word_rule(reg, "eval(")
    old = "x = eval(a)\n"
    new = "x = eval(b)\nx = eval(c)\n"
    assert found(run(cs(FileChange.from_texts("m.py", old, new)), reg)) == [("m.py", 2, "new")]


def test_renamed_file_compares_with_its_old_path() -> None:
    reg = Registry()
    word_rule(reg, "eval(")
    old = "x = eval(a)\n"
    new = "x = eval(a)  # kept\n"
    change = FileChange.from_texts("new/m.py", old, new, old_path="old/m.py")
    assert run(cs(change), reg).findings == ()


def test_introduced_only_can_be_turned_off() -> None:
    reg = Registry()
    word_rule(reg, "eval(", introduced_only=False)
    old = "x = eval(a)\n"
    new = "x = eval(a)  # kept\n"
    assert found(run(cs(FileChange.from_texts("m.py", old, new)), reg)) == [("m.py", 1, "new")]


def test_old_side_run_sees_the_old_text_and_path() -> None:
    seen: list[tuple[str, str | None]] = []
    reg = Registry()

    @reg.rule(id="demo/spy", severity="note", **_TEXT)  # type: ignore[arg-type]
    def spy(ctx: FileContext) -> Iterator[Hit]:
        seen.append((ctx.path, ctx.new_text))
        for number, _ in ctx.changed_lines():
            yield Hit(number)

    run(cs(FileChange.from_texts("new.py", "old text\n", "new text\n", old_path="old.py")), reg)
    assert seen == [("new.py", "new text\n"), ("old.py", "old text\n")]


# --- Coverage -------------------------------------------------------------------------


def _binary(path: str, status: FileStatus = FileStatus.ADDED, **kw: object) -> FileChange:
    fields: dict[str, object] = {
        "path": path, "old_path": None, "status": status, "kind": FileKind.BINARY,
        "old_mode": None if status is FileStatus.ADDED else "100644",
        "new_mode": None if status is FileStatus.DELETED else "100644",
        "old_text": None, "new_text": None, "old_size": None, "new_size": None,
    }  # fmt: skip
    fields.update(kw)
    return FileChange(**fields)  # type: ignore[arg-type]


_IMAGE = frozenset({"image:png"})


@pytest.mark.parametrize(
    ("change", "reason", "verdict"),
    [
        (_binary("app.exe"), "binary file", Verdict.INCOMPLETE),
        (_binary("logo.PNG", flags=_IMAGE), engine.REASON_IMAGE_BINARY, Verdict.CLEAR),
        (_binary("logo.png"), "binary file", Verdict.INCOMPLETE),  # no magic bytes
        (_binary("tool.png", flags=_IMAGE, new_mode="100755"), "binary file", Verdict.INCOMPLETE),
        (
            _binary(
                "x.png",
                FileStatus.MODIFIED,
                flags=_IMAGE | {"mode-change"},
                old_mode="100755",
            ),
            "binary file",
            Verdict.INCOMPLETE,
        ),
        (_binary("app.exe", FileStatus.DELETED), engine.REASON_DELETED, Verdict.CLEAR),
        (
            _binary("b/app.exe", FileStatus.RENAMED, old_path="a/app.exe", similarity=100),
            engine.REASON_PURE_RENAME,
            Verdict.CLEAR,
        ),
        (
            _binary("link", kind=FileKind.SYMLINK, symlink_target="../x"),
            "symlink",
            Verdict.INCOMPLETE,
        ),
        (_binary("vendor/lib", kind=FileKind.SUBMODULE), "submodule", Verdict.INCOMPLETE),
        (_binary("big.psd", kind=FileKind.LFS_POINTER), "LFS pointer", Verdict.INCOMPLETE),
    ],
    ids=[
        "binary",
        "image",
        "image-name-only",
        "image-executable",
        "image-mode-change",
        "deleted",
        "pure-rename",
        "symlink",
        "submodule",
        "lfs",
    ],
)
def test_non_text_coverage_by_kind(change: FileChange, reason: str, verdict: Verdict) -> None:
    result = run(cs(change), Registry())
    [cov] = result.coverage
    assert (cov.status, cov.reasons) == (CoverageStatus.SKIPPED, (reason,))
    assert result.verdict is verdict


def test_a_file_rule_that_handles_a_kind_covers_it() -> None:
    reg = Registry()

    @reg.rule(id="demo/symlink", severity="warning", scope="file", kinds={"symlink"}, **_TEXT)  # type: ignore[arg-type]
    def symlink(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(None, message="symlink added")

    link = _binary("link", kind=FileKind.SYMLINK, symlink_target="../x")
    result = run(cs(link, _binary("app.exe")), reg)
    assert [c.status for c in result.coverage] == [CoverageStatus.CHECKED, CoverageStatus.SKIPPED]
    assert found(result) == [("link", None, "new")]


def test_kinds_are_validated() -> None:
    with pytest.raises(ValueError):
        Registry().rule(id="a/b", severity="note", kinds={"binary"}, **_TEXT)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Registry().rule(id="a/b", severity="note", scope="file", kinds={"folder"}, **_TEXT)  # type: ignore[arg-type]


def test_intake_skips_and_issues_make_the_review_incomplete() -> None:
    skipped = _binary(
        "big.txt",
        kind=FileKind.TEXT,
        flags=frozenset({"skipped:max-file-bytes"}),
        issues=("file exceeds the 1048576-byte limit",),
    )
    invalid = dataclasses.replace(
        skipped, path="?", flags=frozenset({"invalid-path", "skipped:invalid-path"})
    )
    result = run(cs(skipped, invalid, issues=("2 file(s) beyond the limit",)), Registry())
    assert [(c.status, c.reasons) for c in result.coverage] == [
        (CoverageStatus.SKIPPED, ("skipped: max-file-bytes",)),
        (CoverageStatus.SKIPPED, ("invalid path",)),
    ]
    kinds = [(i.kind, i.path) for i in result.issues]
    assert ("changeset", None) in kinds and ("file", "big.txt") in kinds
    assert result.verdict is Verdict.INCOMPLETE


def test_lexer_issues_make_coverage_partial() -> None:
    reg = Registry()
    word_rule(reg, "nothing-matches")
    result = run(cs(FileChange.from_texts("m.py", None, 'x = """never closed\n')), reg)
    [cov] = result.coverage
    assert cov.status is CoverageStatus.PARTIAL and cov.reasons[0].startswith("lexer:")
    assert result.verdict is Verdict.INCOMPLETE


def test_long_lines_are_scanned_in_windows_at_real_columns() -> None:
    reg = Registry()

    @reg.rule(id="demo/word", severity="error", **_TEXT)  # type: ignore[arg-type]
    def word(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            at = text.find("eval(")
            if at >= 0:
                yield Hit(number, column=text.column(at), evidence="eval(")

    long_line = "x" * (3 * MAX_LINE_CHARS) + "eval(1)"
    across = "y" * (MAX_LINE_CHARS - 2) + "eval(2)"  # straddles the first window's end
    text = f"{long_line}\n{across}\neval(3)\n"
    result = run(cs(FileChange.from_texts("m.txt", None, text)), reg)
    assert [(f.line, f.column) for f in result.findings] == [
        (1, 3 * MAX_LINE_CHARS + 1),
        (2, MAX_LINE_CHARS - 1),
        (3, 1),
    ]
    assert result.coverage[0].status is CoverageStatus.CHECKED


def test_deleted_text_files_are_checked() -> None:
    reg = Registry()
    word_rule(reg, "x")
    result = run(cs(FileChange.from_texts("gone.py", "x = 1\n", None)), reg)
    assert result.coverage[0].status is CoverageStatus.CHECKED
    assert result.verdict is Verdict.CLEAR


# --- Selection by language and class --------------------------------------------------


def test_rules_are_selected_by_language_class_and_pack() -> None:
    ran: list[tuple[str, str]] = []
    reg = Registry()
    for rule_id, meta in [
        ("python/lang", {"languages": {"python"}}),
        ("hygiene/any", {}),
        ("secrets/any", {}),
        ("hygiene/generated-only", {"classes": {"generated"}}),
    ]:

        def make(rid: str) -> Callable[[FileContext], Iterator[Hit]]:
            def check(ctx: FileContext) -> Iterator[Hit]:
                ran.append((rid, ctx.path))
                yield from ()

            return check

        reg.rule(id=rule_id, severity="note", **{**_TEXT, **meta})(make(rule_id))  # type: ignore[arg-type]
    files = [
        FileChange.from_texts("src/a.py", None, "x\n"),
        FileChange.from_texts("docs/conf.py", None, "x\n"),
        FileChange.from_texts("vendor/lib.py", None, "x\n"),
        FileChange.from_texts("gen/out_pb2.py", None, "x\n"),
    ]
    run(cs(*files), reg)
    assert sorted(ran) == sorted(
        [
            ("python/lang", "src/a.py"),
            ("hygiene/any", "src/a.py"),
            ("secrets/any", "src/a.py"),
            ("hygiene/any", "docs/conf.py"),
            ("secrets/any", "docs/conf.py"),
            ("secrets/any", "vendor/lib.py"),
            ("secrets/any", "gen/out_pb2.py"),
            ("hygiene/generated-only", "gen/out_pb2.py"),
        ]
    )


@dataclasses.dataclass(frozen=True)
class Policy(DefaultPolicy):
    disabled: frozenset[str] = frozenset()
    severities: tuple[tuple[str, Severity], ...] = ()
    ignores: tuple[tuple[str, str, str], ...] = ()
    classes: tuple[tuple[str, str], ...] = ()

    def enabled(self, meta: RuleMeta) -> bool:
        return meta.id not in self.disabled and super().enabled(meta)

    def severity(self, meta: RuleMeta) -> Severity:
        return dict(self.severities).get(meta.id, meta.severity)

    def ignore_reason(self, rule_id: str, path: str) -> str | None:
        return next((r for i, p, r in self.ignores if i == rule_id and p == path), None)

    def file_class(self, path: str) -> str | None:
        return dict(self.classes).get(path)


def test_policy_file_class_overrides_classification() -> None:
    reg = Registry()
    word_rule(reg, "x", rule_id="hygiene/x")
    change = FileChange.from_texts("src/a.py", None, "x\n")
    assert found(run(cs(change), reg)) == [("src/a.py", 1, "new")]
    policy = Policy(classes=(("src/a.py", "generated"),))
    assert found(run(cs(change), reg, policy=policy)) == []
    bad = Policy(classes=(("src/a.py", "mystery"),))
    result = run(cs(change), reg, policy=bad)
    assert result.issues[0].kind == "policy" and result.verdict is Verdict.VETOED


# --- Exceptions and budgets -----------------------------------------------------------


def test_rule_exceptions_are_contained_and_never_echo_their_text() -> None:
    reg = Registry()

    @reg.rule(id="demo/boom", severity="error", **_TEXT)  # type: ignore[arg-type]
    def boom(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(1)
        raise ValueError(ctx.new_text)

    word_rule(reg, "secret", rule_id="demo/other", severity="note")
    result = run(cs(FileChange.from_texts("a.txt", None, "secret text\n")), reg)
    # e5/M2: hits yielded before the exception are kept.
    assert [(f.rule, f.line) for f in result.findings] == [("demo/boom", 1), ("demo/other", 1)]
    [issue] = result.issues
    assert issue.message == "rule raised ValueError" and "secret" not in issue.message
    assert (issue.rule, issue.path) == ("demo/boom", "a.txt")
    assert result.coverage[0].status is CoverageStatus.PARTIAL
    assert result.verdict is Verdict.VETOED  # the kept error finding blocks


def test_partial_coverage_signal_keeps_earlier_hits() -> None:
    reg = Registry()

    @reg.rule(id="demo/gap", severity="warning", **_TEXT)  # type: ignore[arg-type]
    def gap(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(1)
        raise PartialCoverage("could not read the rest")

    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg)
    assert found(result) == [("a.txt", 1, "new")]
    assert result.coverage[0].reasons == ("demo/gap: could not read the rest",)
    assert not result.issues and result.verdict is Verdict.INCOMPLETE


def test_rule_budget_stops_scheduling_that_rule() -> None:
    clock = FakeClock()
    calls: list[str] = []
    reg = Registry()

    @reg.rule(id="demo/slow", severity="note", introduced_only=False, **_TEXT)  # type: ignore[arg-type]
    def slow(ctx: FileContext) -> Iterator[Hit]:
        calls.append(ctx.path)
        clock.now += 5.0
        yield from ()

    word_rule(reg, "x", rule_id="demo/fast", severity="note")
    files = [FileChange.from_texts(f"{n}.txt", None, "x\n") for n in "abc"]
    result = run(cs(*files), reg, clock=clock, rule_budget_s=4.0, total_budget_s=1000.0)
    assert calls == ["a.txt"]
    assert len(found(result, "demo/fast")) == 3
    assert [c.status for c in result.coverage] == [
        CoverageStatus.CHECKED,
        CoverageStatus.PARTIAL,
        CoverageStatus.PARTIAL,
    ]
    assert result.coverage[1].reasons == ("rule demo/slow not run: time budget spent",)
    assert [(i.kind, i.rule) for i in result.issues] == [("rule-budget", "demo/slow")]
    assert result.verdict is Verdict.INCOMPLETE


def test_total_budget_stops_all_scheduling() -> None:
    clock = FakeClock()
    reg = Registry()

    @reg.rule(id="demo/slow", severity="note", **_TEXT)  # type: ignore[arg-type]
    def slow(ctx: FileContext) -> Iterator[Hit]:
        clock.now += 3.0
        yield from ()

    @reg.rule(id="demo/change", severity="note", scope="change", **_TEXT)  # type: ignore[arg-type]
    def change(ctx: ChangeContext) -> Iterator[Hit]:
        raise AssertionError("must not run")

    files = [FileChange.from_texts(f"{n}.txt", None, "x\n") for n in "abcd"]
    result = run(cs(*files), reg, clock=clock, rule_budget_s=100.0, total_budget_s=5.0)
    statuses = [c.status for c in result.coverage]
    assert statuses == [CoverageStatus.CHECKED] * 2 + [CoverageStatus.PARTIAL] * 2
    assert result.coverage[2].reasons == ("total rule time budget spent",)
    kinds = [i.kind for i in result.issues]
    assert kinds.count("total-budget") == 1 and "rule-budget" in kinds
    assert result.verdict is Verdict.INCOMPLETE


def test_runaway_hit_streams_are_cut_off() -> None:
    reg = Registry()

    @reg.rule(id="demo/many", severity="note", **_TEXT)  # type: ignore[arg-type]
    def many(ctx: FileContext) -> Iterator[Hit]:
        while True:
            yield Hit(1)

    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg)
    assert len(result.findings) == 1
    assert [i.kind for i in result.issues] == ["rule-hits"]
    assert result.coverage[0].status is CoverageStatus.PARTIAL


# --- Dedupe, cap, fingerprints, ordering ----------------------------------------------


def test_duplicates_are_reported_once() -> None:
    reg = Registry()

    @reg.rule(id="demo/twice", severity="warning", introduced_only=False, **_TEXT)  # type: ignore[arg-type]
    def twice(ctx: FileContext) -> Iterator[Hit]:
        yield Hit(1, message="first")
        yield Hit(1, column=4, message="second")
        yield Hit(1, side=Side.OLD)

    result = run(cs(FileChange.from_texts("a.txt", "o\n", "n\n")), reg)
    assert [(f.line, f.side.value, f.message) for f in result.findings] == [
        (1, "new", "first"),
        (1, "old", "Demo rule"),
    ]


def test_findings_are_capped_keeping_blocking_ones() -> None:
    reg = Registry()
    word_rule(reg, "warn", rule_id="demo/a-warn", severity="warning")
    word_rule(reg, "err", rule_id="demo/z-err", severity="error")
    lines = "".join("warn\n" if n % 10 else "err\n" for n in range(1, 701))
    result = run(cs(FileChange.from_texts("a.txt", None, lines)), reg)
    assert len(result.findings) == engine.MAX_FINDINGS
    assert sum(f.blocking for f in result.findings) == 70
    lines_out = [f.line for f in result.findings]
    assert lines_out == sorted(lines_out)
    [issue] = result.issues
    assert issue.kind == "finding-cap" and not issue.incomplete
    assert result.verdict is Verdict.VETOED


def test_fingerprints_are_stable_and_ignore_line_shifts() -> None:
    reg = Registry()
    word_rule(reg, "eval(")
    first = run(cs(FileChange.from_texts("m.py", None, "x = eval(a)\nx = eval(a)\n")), reg)
    again = run(cs(FileChange.from_texts("m.py", None, "x = eval(a)\nx = eval(a)\n")), reg)
    shifted = run(cs(FileChange.from_texts("m.py", None, "\n\nx  =  eval(a)\nx = eval(a)\n")), reg)
    prints = [f.fingerprint for f in first.findings]
    assert prints == [f.fingerprint for f in again.findings]
    assert prints == [f.fingerprint for f in shifted.findings]
    assert len(set(prints)) == 2 and all(len(p) == 16 for p in prints)
    int(prints[0], 16)
    other_path = run(cs(FileChange.from_texts("n.py", None, "x = eval(a)\n")), reg)
    assert other_path.findings[0].fingerprint != prints[0]


def test_findings_are_ordered_by_file_line_and_rule() -> None:
    reg = Registry()
    word_rule(reg, "x", rule_id="demo/b", severity="note")
    word_rule(reg, "x", rule_id="demo/a", severity="note")

    @reg.rule(id="demo/c", severity="note", scope="change", **_TEXT)  # type: ignore[arg-type]
    def change(ctx: ChangeContext) -> Iterator[Hit]:
        yield Hit(1, path="first.txt")

    files = [
        FileChange.from_texts("first.txt", None, "y\nx\n"),
        FileChange.from_texts("a.txt", None, "x\n"),
    ]
    result = run(cs(*files), reg)
    assert [(f.path, f.line, f.rule) for f in result.findings] == [
        ("first.txt", 1, "demo/c"),
        ("first.txt", 2, "demo/a"),
        ("first.txt", 2, "demo/b"),
        ("a.txt", 1, "demo/a"),
        ("a.txt", 1, "demo/b"),
    ]


# --- Verdict --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "fail_on", "incomplete", "verdict"),
    [
        (None, "error", False, Verdict.CLEAR),
        (None, "error", True, Verdict.INCOMPLETE),
        ("error", "error", False, Verdict.VETOED),
        ("error", "error", True, Verdict.VETOED),
        ("warning", "error", False, Verdict.CLEAR),
        ("warning", "error", True, Verdict.INCOMPLETE),
        ("warning", "warning", False, Verdict.VETOED),
        ("note", "warning", False, Verdict.CLEAR),
        ("note", "note", False, Verdict.VETOED),
        ("error", "never", False, Verdict.CLEAR),
        ("error", "never", True, Verdict.INCOMPLETE),
    ],
)
def test_verdict_table(
    severity: str | None, fail_on: str, incomplete: bool, verdict: Verdict
) -> None:
    reg = Registry()
    if severity is not None:
        word_rule(reg, "x", severity=severity)
    files = [FileChange.from_texts("a.txt", None, "x\n")]
    if incomplete:
        files.append(_binary("app.exe"))
    result = run(cs(*files), reg, policy=DefaultPolicy(fail_on=fail_on))  # type: ignore[arg-type]
    assert result.verdict is verdict
    assert result.exit_code == {"clear": 0, "vetoed": 1, "incomplete": 2}[verdict.value]
    assert result.fail_on == fail_on


def test_unknown_fail_on_is_an_issue() -> None:
    result = run(cs(), Registry(), policy=DefaultPolicy(fail_on="sometimes"))  # type: ignore[arg-type]
    assert result.fail_on == "error" and result.verdict is Verdict.INCOMPLETE


# --- Policy hooks ---------------------------------------------------------------------


def test_disabled_and_opt_in_rules() -> None:
    reg = Registry()
    word_rule(reg, "x", rule_id="demo/on")
    word_rule(reg, "x", rule_id="demo/opt-in", default_enabled=False)
    change = FileChange.from_texts("a.txt", None, "x\n")
    assert {f.rule for f in run(cs(change), reg).findings} == {"demo/on"}
    every = run(cs(change), reg, policy=DefaultPolicy(all_rules=True))
    assert {f.rule for f in every.findings} == {"demo/on", "demo/opt-in"}
    assert every.rules_enabled == 2 and every.rules_run == 2
    off = run(cs(change), reg, policy=Policy(disabled=frozenset({"demo/on"})))
    assert off.findings == () and off.rules_enabled == 0


def test_severity_comes_from_the_policy_for_every_rule() -> None:
    reg = Registry()
    word_rule(reg, "x", rule_id="demo/plain")
    word_rule(reg, "x", rule_id="secrets/private-key")
    word_rule(reg, "x", rule_id="demo/as-shipped", severity="warning")
    policy = Policy(
        severities=(("demo/plain", Severity.NOTE), ("secrets/private-key", Severity.WARNING))
    )
    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg, policy=policy)
    severities = {f.rule: (f.severity, f.blocking) for f in result.findings}
    assert severities == {
        "demo/as-shipped": (Severity.WARNING, False),
        "demo/plain": (Severity.NOTE, False),
        "secrets/private-key": (Severity.WARNING, False),
    }
    assert result.verdict is Verdict.CLEAR


def test_invalid_policy_severity_is_an_issue() -> None:
    @dataclasses.dataclass(frozen=True)
    class Odd(DefaultPolicy):
        def severity(self, meta: RuleMeta) -> Severity:
            return "error"  # type: ignore[return-value]

    reg = Registry()
    word_rule(reg, "x", rule_id="demo/plain", severity="warning")
    result = run(cs(FileChange.from_texts("a.txt", None, "x\n")), reg, policy=Odd())
    assert result.findings[0].severity is Severity.WARNING
    assert [i.kind for i in result.issues] == ["policy"] and result.verdict is Verdict.INCOMPLETE


def test_config_ignores_suppress_and_note_non_waivable_rules() -> None:
    reg = Registry()
    word_rule(reg, "x", rule_id="demo/plain")
    word_rule(reg, "x", rule_id="secrets/private-key")
    policy = Policy(
        ignores=(
            ("demo/plain", "fixtures/a.txt", "fixture data"),
            ("secrets/private-key", "fixtures/a.txt", "fake key"),
        )
    )
    result = run(cs(FileChange.from_texts("fixtures/a.txt", None, "x\n")), reg, policy=policy)
    assert result.findings == () and result.verdict is Verdict.CLEAR
    assert [(s.finding.rule, s.reason, s.via) for s in result.suppressed] == [
        ("demo/plain", "fixture data", "config"),
        ("secrets/private-key", "fake key", "config"),
    ]
    assert [(n.rule, n.path, n.reason) for n in result.config_notes] == [
        ("secrets/private-key", "fixtures/a.txt", "fake key")
    ]


# --- Inline ignores -------------------------------------------------------------------


def test_added_inline_ignore_next_to_added_error_still_vetoes() -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger")
    new = "x = 1\ny = danger()  # codeveto-ignore: demo/danger -- trust me\n"
    policy = DefaultPolicy(allow_inline_ignores=True)
    result = run(cs(FileChange.from_texts("a.py", "x = 1\n", new)), reg, policy=policy)
    assert result.verdict is Verdict.VETOED
    assert found(result) == [("a.py", 2, "new")]
    [proposed] = result.proposed_ignores
    assert (proposed.line, proposed.rule, proposed.reason, proposed.why) == (
        2,
        "demo/danger",
        "trust me",
        "added-by-change",
    )
    assert proposed.comment_changed and proposed.severity is Severity.ERROR


def _ignored_above(rule_id: str) -> FileChange:
    old = f"# codeveto-ignore: {rule_id} -- reviewed in #42\nvalue = 1\n"
    new = f"# codeveto-ignore: {rule_id} -- reviewed in #42\nvalue = danger()\n"
    return FileChange.from_texts("a.py", old, new)


def test_unchanged_inline_ignore_is_honoured_when_allowed() -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger", evidence=False)
    # The ignore covered a demo/danger hit at the anchor, and still covers its line.
    old = "# codeveto-ignore: demo/danger -- reviewed in #42\nvalue = danger(0)\n"
    new = "# codeveto-ignore: demo/danger -- reviewed in #42\nvalue = danger(1)\n"
    rewritten = FileChange.from_texts("a.py", old, new)
    allowed = run(cs(rewritten), reg, policy=DefaultPolicy(allow_inline_ignores=True))
    assert allowed.findings == () and allowed.verdict is Verdict.CLEAR
    [suppressed] = allowed.suppressed
    assert (suppressed.via, suppressed.reason, suppressed.finding.line) == (
        "inline",
        "reviewed in #42",
        2,
    )
    disabled = run(cs(rewritten), reg)
    assert found(disabled) == [("a.py", 2, "new")]
    assert [p.why for p in disabled.proposed_ignores] == ["inline-ignores-disabled"]
    assert not disabled.proposed_ignores[0].comment_changed


@pytest.mark.parametrize("rule_id", ["secrets/token", "agent/x", "ci/x", "secrets/private-key"])
def test_some_rules_can_never_be_ignored_inline(rule_id: str) -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id=rule_id)
    result = run(cs(_ignored_above(rule_id)), reg, policy=DefaultPolicy(allow_inline_ignores=True))
    assert found(result) == [("a.py", 2, "new")]
    assert [p.why for p in result.proposed_ignores] == ["not-ignorable"]


@pytest.mark.parametrize(
    "comment",
    [
        "# codeveto-ignore: demo/danger",
        "# codeveto-ignore demo/danger -- no colon",
        "# codeveto-ignore: demo/* -- glob",
    ],
)
def test_malformed_inline_ignores_are_not_applied(comment: str) -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger")
    old = f"{comment}\nvalue = 1\n"
    new = f"{comment}\nvalue = danger()\n"
    policy = DefaultPolicy(allow_inline_ignores=True)
    result = run(cs(FileChange.from_texts("a.py", old, new)), reg, policy=policy)
    assert found(result) == [("a.py", 2, "new")]
    assert [p.why for p in result.proposed_ignores] == ["malformed"]


def test_trailing_ignore_applies_to_its_own_line_only() -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger")
    old = "a = 1  # codeveto-ignore: demo/danger -- ok\nb = 2\n"
    new = "a = 1  # codeveto-ignore: demo/danger -- ok\nb = danger()\n"
    policy = DefaultPolicy(allow_inline_ignores=True)
    result = run(cs(FileChange.from_texts("a.py", old, new)), reg, policy=policy)
    assert found(result) == [("a.py", 2, "new")] and result.proposed_ignores == ()


def test_ignore_for_another_rule_is_not_a_proposal() -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger")
    new = "y = danger()  # codeveto-ignore: demo/other -- unrelated\n"
    result = run(cs(FileChange.from_texts("a.py", None, new)), reg)
    assert found(result) == [("a.py", 1, "new")] and result.proposed_ignores == ()


def test_suppression_added_findings_when_the_rule_is_registered() -> None:
    reg = Registry()
    word_rule(reg, "danger", rule_id="demo/danger", severity="warning")

    @reg.rule(id="agent/suppression-added", severity="error", **_TEXT)  # type: ignore[arg-type]
    def never(ctx: FileContext) -> Iterator[Hit]:
        yield from ()

    added = "# codeveto-ignore: demo/danger -- later\nvalue = danger()\n"
    result = run(cs(FileChange.from_texts("a.py", None, added)), reg)
    by_rule = {f.rule: f for f in result.findings}
    suppression = by_rule["agent/suppression-added"]
    assert (suppression.line, suppression.severity) == (1, Severity.WARNING)
    assert suppression.evidence == "demo/danger"
    assert result.verdict is Verdict.CLEAR  # a warning does not block by default
    unchanged = run(cs(_ignored_above("demo/danger")), reg)
    assert "agent/suppression-added" not in {f.rule for f in unchanged.findings}


# --- Redaction ------------------------------------------------------------------------


def test_secrets_are_redacted_everywhere() -> None:
    secret = "sk" + "-" + "Zq9" * 6
    reg = Registry()

    @reg.rule(id="secrets/demo", severity="error", **_TEXT)  # type: ignore[arg-type]
    def secrets(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            at = text.find("sk-")
            if at >= 0:
                value = text[at:].split('"')[0]
                yield Hit(
                    number,
                    message=f"key {value} found",
                    evidence=value,
                    redact=((number, at + 1, at + 1 + len(value)),),
                )

    word_rule(reg, "key", rule_id="hygiene/key-word", severity="note")
    text = f'api_key = "{secret}"\nprint("{secret}")  # key reused\n'
    result = run(cs(FileChange.from_texts("app.py", None, text)), reg)
    assert len(result.findings) == 4
    for finding in result.findings:
        for field in (finding.snippet, finding.message, finding.evidence):
            assert secret not in (field or "")
    snippets = {f.snippet for f in result.findings}
    assert 'api_key = "[redacted]"' in snippets
    assert 'print("[redacted]")  # key reused' in snippets
