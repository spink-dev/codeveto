from __future__ import annotations

import ast
import dataclasses
import subprocess
import sys
import warnings
from collections.abc import Callable, Iterator

import pytest

from codeveto.model import Changeset, FileChange, FileKind, Side
from codeveto.rules import base
from codeveto.rules.base import (
    REGISTRY,
    Change,
    ChangeContext,
    Example,
    FileContext,
    Hit,
    Registry,
    RuleMeta,
    Scope,
    Severity,
    bad,
    good,
    rule,
)

_REQUIRED = {"severity": "error", "title": "T", "rationale": "R", "hint": "H"}


def _check(ctx: FileContext) -> Iterator[Hit]:
    yield Hit(1)


def _changeset(*files: FileChange) -> Changeset:
    return Changeset("worktree", None, None, None, "a" * 40, "head", files)


def _ctx(old: str | None, new: str | None, path: str = "a.py", cls: str = "source") -> FileContext:
    change = FileChange.from_texts(path, old, new)
    return FileContext(change, "python", cls, _changeset(change))


# --- Severity and Scope ------------------------------------------------------


def test_severity_orders_by_rank() -> None:
    assert Severity.NOTE < Severity.WARNING < Severity.ERROR
    assert Severity.ERROR >= Severity.ERROR and Severity.NOTE <= Severity.NOTE
    assert sorted([Severity.ERROR, Severity.NOTE, Severity.WARNING]) == [
        Severity.NOTE,
        Severity.WARNING,
        Severity.ERROR,
    ]
    assert max(Severity) is Severity.ERROR
    assert [s.rank for s in (Severity.NOTE, Severity.WARNING, Severity.ERROR)] == [0, 1, 2]


def test_severity_sorts_by_rank_not_lexically() -> None:
    # Lexically "error" < "note" < "warning"; by rank it is note < warning < error.
    values = [Severity.WARNING, Severity.ERROR, Severity.NOTE, Severity.ERROR]
    assert sorted(values) == [Severity.NOTE, Severity.WARNING, Severity.ERROR, Severity.ERROR]
    assert sorted(values, reverse=True)[0] is Severity.ERROR
    assert min(values) is Severity.NOTE


def test_severity_equals_its_string_value() -> None:
    assert Severity.ERROR == "error"
    assert "error" in {Severity.ERROR}
    assert Severity("warning") is Severity.WARNING
    assert Severity.NOTE != "error"
    assert {Severity.ERROR: 1}["error"] == 1
    assert hash(Severity.ERROR) == hash("error")


@pytest.mark.parametrize("other", ["note", "error", "fatal", 3, None, 1.0])
@pytest.mark.parametrize(
    "op",
    [
        lambda a, b: a < b,
        lambda a, b: a <= b,
        lambda a, b: a > b,
        lambda a, b: a >= b,
    ],
    ids=["lt", "le", "gt", "ge"],
)
def test_severity_ordering_rejects_non_severity(other: object, op: Callable[..., bool]) -> None:
    with pytest.raises(TypeError):
        op(Severity.ERROR, other)
    with pytest.raises(TypeError):
        op(other, Severity.ERROR)


def test_severity_sort_with_plain_string_raises() -> None:
    with pytest.raises(TypeError):
        sorted([Severity.ERROR, "note"])  # type: ignore[list-item]


def test_scope_values() -> None:
    assert [s.value for s in Scope] == ["line", "file", "change"]


# --- Hit -----------------------------------------------------------------------


def test_hit_defaults() -> None:
    hit = Hit(3)
    assert (hit.line, hit.end_line, hit.column) == (3, None, None)
    assert hit.side is Side.NEW
    assert (hit.message, hit.evidence, hit.redact, hit.path) == (None, None, (), None)
    assert hit.severity is None


@pytest.mark.parametrize("value", [Severity.WARNING, "warning"])
def test_hit_coerces_severity_string(value: object) -> None:
    hit = Hit(1, severity=value)  # type: ignore[arg-type]
    assert hit.severity is Severity.WARNING


def test_hit_field_order_matches_spec() -> None:
    names = [f.name for f in dataclasses.fields(Hit)]
    assert names == [
        "line",
        "end_line",
        "column",
        "side",
        "message",
        "evidence",
        "redact",
        "path",
        "severity",
    ]


def test_hit_is_frozen_and_hashable() -> None:
    hit = Hit(1, message="m", redact=((1, 2, None),), path="a.py")
    for name in ("line", "path", "redact", "side"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(hit, name, None)
    assert hit == Hit(1, message="m", redact=((1, 2, None),), path="a.py")
    assert len({hit, Hit(1, message="m", redact=((1, 2, None),), path="a.py")}) == 1
    assert hit != dataclasses.replace(hit, path="b.py")


def test_hit_coerces_side_string() -> None:
    assert Hit(2, side="old").side is Side.OLD  # type: ignore[arg-type]


def test_hit_file_level_and_span() -> None:
    assert Hit(None).line is None
    hit = Hit(2, end_line=4, column=5, message="m", evidence="e", path="src/a.py")
    assert (hit.line, hit.end_line, hit.column) == (2, 4, 5)
    assert (hit.message, hit.evidence, hit.path) == ("m", "e", "src/a.py")
    assert Hit(2, end_line=2).end_line == 2


def test_hit_redact_spans() -> None:
    # A two-line secret: from column 9 to the end of line 2, then columns 1-4 of line 3.
    hit = Hit(2, end_line=3, redact=((2, 9, None), (3, 1, 5)))
    assert hit.redact == ((2, 9, None), (3, 1, 5))


def test_hit_redact_lists_are_frozen_into_tuples() -> None:
    hit = Hit(1, redact=[[1, 1, 3], (1, 5, None)])  # type: ignore[arg-type]
    assert hit.redact == ((1, 1, 3), (1, 5, None))
    assert all(type(span) is tuple for span in hit.redact)
    assert isinstance(hash(hit), int)


def test_hit_engine_fills_path_with_replace() -> None:
    hit = Hit(4, message="m")
    filled = dataclasses.replace(hit, path="pkg/x.py")
    assert filled.path == "pkg/x.py" and hit.path is None
    assert dataclasses.replace(filled, path=None) == hit


@pytest.mark.parametrize(
    "kwargs",
    [
        {"line": 0},
        {"line": -1},
        {"line": 3, "end_line": 2},
        {"line": 1, "end_line": 0},
        {"line": 1, "column": 0},
        {"line": None, "column": 1},
        {"line": None, "end_line": 2},
        {"line": 1, "side": "middle"},
        {"line": 1, "path": ""},
        {"line": 1, "redact": ((0, 1, 2),)},
        {"line": 1, "redact": ((1, 0, 2),)},
        {"line": 1, "redact": ((1, 3, 3),)},
        {"line": 1, "redact": ((1, 3, 2),)},
        {"line": 1, "redact": ((1, 2),)},
        {"line": 1, "redact": ((1, 2, 3, 4),)},
        {"line": 1, "severity": "fatal"},
        {"line": 1, "severity": "Error"},
        {"line": 1, "severity": ""},
    ],
)
def test_hit_rejects_invalid_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Hit(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"line": True},
        {"line": "1"},
        {"line": 1.0},
        {"line": 1, "end_line": False},
        {"line": 1, "column": "2"},
        {"line": 1, "message": 3},
        {"line": 1, "message": b"m"},
        {"line": 1, "evidence": ["e"]},
        {"line": 1, "path": 7},
        {"line": 1, "redact": {(1, 1, 2)}},
        {"line": 1, "redact": "1,1,2"},
        {"line": 1, "redact": None},
        {"line": 1, "redact": (span for span in [(1, 1, 2)])},
        {"line": 1, "redact": ({1, 2, 3},)},
        {"line": 1, "redact": ((True, 1, 2),)},
        {"line": 1, "redact": ((1, 1.0, 2),)},
        {"line": 1, "redact": ((1, 1, "end"),)},
        {"line": 1, "severity": 2},
        {"line": 1, "severity": True},
        {"line": 1, "severity": b"error"},
    ],
)
def test_hit_rejects_invalid_types(kwargs: dict[str, object]) -> None:
    with pytest.raises(TypeError):
        Hit(**kwargs)  # type: ignore[arg-type]


# --- @rule and Registry -----------------------------------------------------------


@pytest.mark.parametrize(
    "rule_id",
    ["security/sql-interpolation", "a/b", "py3/x2-y3", "hygiene/nul-in-source"],
)
def test_rule_accepts_valid_ids(rule_id: str) -> None:
    reg = Registry()
    reg.rule(id=rule_id, **_REQUIRED)(_check)  # type: ignore[arg-type]
    assert rule_id in reg


@pytest.mark.parametrize(
    "rule_id",
    [
        "",
        "security",
        "security/",
        "/x",
        "a/b/c",
        "Security/x",
        "a_b/c",
        "a--b/c",
        "-a/b",
        "a/b-",
        "a/b\n",
        "a/ b",
    ],
)
def test_rule_rejects_invalid_ids(rule_id: str) -> None:
    with pytest.raises(ValueError):
        Registry().rule(id=rule_id, **_REQUIRED)  # type: ignore[arg-type]


@pytest.mark.parametrize("field", ["title", "rationale", "hint"])
@pytest.mark.parametrize("value", ["", "   "])
def test_rule_requires_text_fields(field: str, value: str) -> None:
    kwargs = {**_REQUIRED, field: value}
    with pytest.raises(ValueError):
        Registry().rule(id="a/b", **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"severity": "fatal"}, ValueError),
        ({"scope": "repo"}, ValueError),
        ({"languages": "python"}, TypeError),
        ({"languages": set()}, ValueError),
        ({"classes": [""]}, ValueError),
        ({"tags": "security"}, TypeError),
        ({"introduced_only": 1}, TypeError),
        ({"non_waivable": "yes"}, TypeError),
    ],
)
def test_rule_rejects_invalid_metadata(kwargs: dict[str, object], error: type[Exception]) -> None:
    with pytest.raises(error):
        Registry().rule(id="a/b", **{**_REQUIRED, **kwargs})  # type: ignore[arg-type]


def test_rule_registers_metadata_and_returns_function() -> None:
    reg = Registry()
    decorated = reg.rule(
        id="security/sql-interpolation",
        severity="error",
        title="SQL built by string interpolation",
        languages={"python", "go"},
        classes=None,
        scope="line",
        introduced_only=True,
        rationale="Interpolated values become part of the SQL text.",
        hint="Pass values as query parameters.",
        tags={"security", "cwe-89"},
        default_enabled=True,
    )(_check)
    assert decorated is _check
    entry = reg.get("security/sql-interpolation")
    assert entry is not None and entry.func is _check
    meta = entry.meta
    assert isinstance(meta, RuleMeta)
    assert meta.severity is Severity.ERROR and meta.scope is Scope.LINE
    assert meta.languages == frozenset({"python", "go"}) and meta.classes is None
    assert meta.tags == frozenset({"security", "cwe-89"})
    assert meta.non_waivable is False and meta.default_enabled is True
    assert (meta.pack, meta.name) == ("security", "sql-interpolation")
    with pytest.raises(dataclasses.FrozenInstanceError):
        meta.severity = Severity.NOTE  # type: ignore[misc]


def test_rule_defaults() -> None:
    reg = Registry()
    reg.rule(id="a/b", **_REQUIRED)(_check)  # type: ignore[arg-type]
    meta = reg.get("a/b").meta  # type: ignore[union-attr]
    assert meta.languages is None and meta.classes is None
    assert meta.scope is Scope.LINE and meta.introduced_only is True
    assert meta.tags == frozenset() and meta.default_enabled is True
    assert meta.non_waivable is False


def test_rule_non_waivable_flag() -> None:
    reg = Registry()
    reg.rule(id="agent/hidden-unicode", non_waivable=True, **_REQUIRED)(_check)  # type: ignore[arg-type]
    assert reg.get("agent/hidden-unicode").meta.non_waivable is True  # type: ignore[union-attr]


def test_duplicate_registration_raises() -> None:
    reg = Registry()
    reg.rule(id="a/b", **_REQUIRED)(_check)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate"):
        reg.rule(id="a/b", **_REQUIRED)(_check)  # type: ignore[arg-type]
    assert len(reg) == 1


def test_rule_rejects_non_callable() -> None:
    with pytest.raises(TypeError):
        Registry().rule(id="a/b", **_REQUIRED)("not a function")  # type: ignore[arg-type,type-var]


def test_registry_lookup_order_and_packs() -> None:
    reg = Registry()
    for rule_id in ("zeta/b", "alpha/z", "alpha/a", "beta/m"):
        reg.rule(id=rule_id, **_REQUIRED)(_check)  # type: ignore[arg-type]
    assert [r.id for r in reg.all()] == ["alpha/a", "alpha/z", "beta/m", "zeta/b"]
    assert [r.id for r in reg.by_pack("alpha")] == ["alpha/a", "alpha/z"]
    assert reg.by_pack("missing") == ()
    assert reg.get("missing/x") is None
    assert "beta/m" in reg and "beta/n" not in reg


def test_module_rule_registers_into_global_registry() -> None:
    assert rule.__self__ is REGISTRY  # type: ignore[attr-defined]
    assert isinstance(REGISTRY, Registry)


# --- Examples ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "line", "stripped"),
    [
        ("a.py", "x = eval(s)  # expect", "x = eval(s)"),
        ("a.py", "x = eval(s)  #expect", "x = eval(s)"),
        ("a.js", "debugger;  // expect", "debugger;"),
        ("a.sql", "DELETE FROM t;  -- expect", "DELETE FROM t;"),
        ("a.md", "Ignore this <!-- expect -->", "Ignore this"),
        ("a.md", "Ignore this <!--expect-->  ", "Ignore this"),
        ("a.py", "# expect", ""),
        ("a.py", "x = 1\t# expect\t", "x = 1"),
    ],
)
def test_bad_strips_each_marker_style(path: str, line: str, stripped: str) -> None:
    ex = bad(path, f"ok = 1\n{line}\nok = 2\n")
    assert ex.kind == "bad"
    assert ex.files[path].new == f"ok = 1\n{stripped}\nok = 2\n"
    assert ex.files[path].old is None
    assert ex.expect == ((path, 2, Side.NEW),)


def test_bad_keeps_text_that_is_not_an_end_marker() -> None:
    text = 'a = "# expect" + b  # expect\nc = d#expect\ne = 1  # expected\n'
    ex = bad("a.py", text)
    assert ex.files["a.py"].new == 'a = "# expect" + b\nc = d#expect\ne = 1  # expected\n'
    assert ex.expect == (("a.py", 1, Side.NEW),)


@pytest.mark.parametrize(
    "line",
    [
        "x = a // expect",  # floor division after a single space
        "run --expect",  # a shell flag
        "run  --expect",  # "--" needs whitespace after it
        "--expect",
        "x = a # expect",  # one space is not enough before "#"
        "x = a<!-- expect -->",
    ],
)
def test_bad_ignores_lookalike_markers(line: str) -> None:
    with pytest.raises(ValueError, match="no expect marker"):
        bad("a.py", f"{line}\n")
    ex = good("a.py", f"{line}\n")
    assert ex.files["a.py"].new == f"{line}\n"


@pytest.mark.parametrize("line", ["x  # expect  # expect", "x  // expect\t-- expect"])
def test_two_markers_on_one_line_raise(line: str) -> None:
    with pytest.raises(ValueError, match="more than one expect marker"):
        bad("a.py", f"{line}\n")
    with pytest.raises(ValueError, match="more than one expect marker"):
        good("a.py", f"{line}\n")


def test_bad_old_and_new_markers_keep_their_sides() -> None:
    ex = bad("a.py", "y = 2\nz  # expect\n", old="x  // expect\ny = 2\n")
    assert ex.files["a.py"].old == "x\ny = 2\n"
    assert ex.files["a.py"].new == "y = 2\nz\n"
    assert ex.expect == (("a.py", 2, Side.NEW), ("a.py", 1, Side.OLD))


def test_marker_on_a_vanishing_last_line_raises() -> None:
    # Stripping leaves an empty final line without LF, which Git does not number.
    with pytest.raises(ValueError, match="has 1 line"):
        bad("a.py", "x = 1\n# expect")


@pytest.mark.parametrize(
    ("change", "entry", "match"),
    [
        (Change(new="x\n"), ("a.py", 1, Side.OLD), "no old text"),
        (Change(old="x\n"), ("a.py", 1, Side.NEW), "no new text"),
        (Change(new="x\ny\n"), ("a.py", 3, Side.NEW), "has 2 line"),
        (Change(old="x\n", new="x\ny\n"), ("a.py", 2, Side.OLD), "has 1 line"),
        (Change(new=""), ("a.py", 1, Side.NEW), "has 0 line"),
    ],
)
def test_example_rejects_expectation_outside_the_text(
    change: Change, entry: tuple[str, int, Side], match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        Example(kind="bad", files={"a.py": change}, expect=(entry,))


def test_example_allows_file_level_expectation_without_side_text() -> None:
    ex = Example(kind="bad", files={"a.py": Change(new="x\n")}, expect=(("a.py", None, "old"),))  # type: ignore[arg-type]
    assert ex.expect == (("a.py", None, Side.OLD),)


def test_bad_explicit_expect_beyond_last_line_raises() -> None:
    with pytest.raises(ValueError, match="has 1 line"):
        bad("a.py", "x = 1\n", expect=[("a.py", 2, "new")])
    with pytest.raises(ValueError, match="no old text"):
        bad("a.py", "x = 1\n", expect=[("a.py", 1, "old")])


def test_bad_marker_lines_follow_git_numbering_with_crlf() -> None:
    ex = bad("a.py", "a\r\nb  # expect\r\nc\r\nd  # expect")
    assert ex.files["a.py"].new == "a\r\nb\r\nc\r\nd"
    assert ex.expect == (("a.py", 2, Side.NEW), ("a.py", 4, Side.NEW))


def test_bad_old_markers_expect_old_side() -> None:
    ex = bad("a.py", "x = 1\n", old="assert x  # expect\nx = 1\n")
    assert ex.files["a.py"].old == "assert x\nx = 1\n"
    assert ex.expect == (("a.py", 1, Side.OLD),)


def test_bad_without_marker_raises() -> None:
    with pytest.raises(ValueError, match="no expect marker"):
        bad("a.py", "x = 1\n")


def test_bad_with_explicit_expect() -> None:
    ex = bad("a.py", "x = 1\n", expect=[("a.py", None, "new")], note="file-level")
    assert ex.expect == (("a.py", None, Side.NEW),)
    assert ex.note == "file-level"


def test_bad_with_marker_and_expect_raises() -> None:
    with pytest.raises(ValueError, match="not both"):
        bad("a.py", "x = 1  # expect\n", expect=[("a.py", 1, Side.NEW)])


def test_bad_with_empty_expect_raises() -> None:
    with pytest.raises(ValueError):
        bad("a.py", "x = 1\n", expect=[])


def test_good_example() -> None:
    ex = good("a.py", "x = 1\n", old="x = 0\n", note="n")
    assert ex.kind == "good" and ex.expect == ()
    assert ex.files["a.py"] == Change(old="x = 0\n", new="x = 1\n")


def test_good_with_marker_raises() -> None:
    with pytest.raises(ValueError, match="marker"):
        good("a.py", "x = eval(s)  # expect\n")
    with pytest.raises(ValueError, match="marker"):
        good("a.py", "x = 1\n", old="y  // expect\n")


def test_example_validates_and_freezes() -> None:
    files = {"a.py": Change(new="x\n"), "b.py": Change(old="y\n", old_path="c.py")}
    ex = Example(kind="bad", files=files, expect=[("b.py", 1, "old")])  # type: ignore[arg-type]
    assert ex.expect == (("b.py", 1, Side.OLD),)
    files.clear()
    assert set(ex.files) == {"a.py", "b.py"}
    with pytest.raises(TypeError):
        ex.files["d.py"] = Change(new="")  # type: ignore[index]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "ugly", "files": {"a": Change(new="x")}},
        {"kind": "good", "files": {}},
        {"kind": "bad", "files": {"a": Change(new="x")}},
        {"kind": "bad", "files": {"a": Change(new="x")}, "expect": (("b", 1, Side.NEW),)},
        {"kind": "bad", "files": {"a": Change(new="x")}, "expect": (("a", 0, Side.NEW),)},
        {"kind": "good", "files": {"a": Change(new="x")}, "expect": (("a", 1, Side.NEW),)},
    ],
)
def test_example_rejects_invalid(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Example(**kwargs)  # type: ignore[arg-type]


def test_change_defaults_and_validation() -> None:
    c = Change(new="x")
    assert (c.old, c.old_path, c.mode, c.binary, c.size) == (None, None, None, False, None)
    assert Change(binary=True, size=10).binary
    with pytest.raises(ValueError):
        Change()
    with pytest.raises(ValueError):
        Change(new="x", size=-1)


# --- FileContext ---------------------------------------------------------------------


def test_file_context_attributes() -> None:
    change = FileChange.from_texts(
        "pkg/new.py", "a\nb\nc\n", "a\r\nc\nd", old_path="pkg/old.py", flags={"mode_changed"}
    )
    cs = _changeset(change)
    ctx = FileContext(change, "python", "source", cs)
    assert ctx.change is change
    assert (ctx.path, ctx.old_path) == ("pkg/new.py", "pkg/old.py")
    assert (ctx.language, ctx.file_class) == ("python", "source")
    assert ctx.kind is FileKind.TEXT and ctx.flags == frozenset({"mode_changed"})
    assert (ctx.old_mode, ctx.new_mode) == ("100644", "100644")
    assert ctx.size == len(b"a\r\nc\nd")
    assert (ctx.old_text, ctx.new_text) == ("a\nb\nc\n", "a\r\nc\nd")
    assert ctx.lines == ("a", "c", "d")
    assert ctx.old_lines == ("a", "b", "c")
    assert ctx.added_lines == change.added_lines
    assert ctx.removed_lines == change.removed_lines
    assert ctx.changeset is cs
    with pytest.raises(AttributeError):
        ctx.path = "x"  # type: ignore[misc]


def test_file_context_memo_builds_once_per_file_and_keeps_no_failure() -> None:
    calls: list[str] = []

    def lines(ctx: FileContext) -> int:
        calls.append(ctx.path)
        return len(ctx.lines)

    def broken(ctx: FileContext) -> int:
        calls.append("broken")
        raise ValueError(ctx.path)

    ctx, other = _ctx(None, "a\nb\n"), _ctx(None, "a\n", path="b.py")
    assert ctx.memo(lines) == 2 and ctx.memo(lines) == 2 and other.memo(lines) == 1
    assert calls == ["a.py", "b.py"]
    for _ in range(2):
        with pytest.raises(ValueError):
            ctx.memo(broken)
    assert calls == ["a.py", "b.py", "broken", "broken"]


def test_file_context_deletion_points() -> None:
    ctx = _ctx("a\nb\nc\nd\n", "a\nd\n")
    assert ctx.deletion_points == frozenset({1})
    assert _ctx(None, "a\n").deletion_points == frozenset()


def test_file_context_json() -> None:
    ctx = _ctx('{"a": 1', '{"a": [1, 2]}\n', path="x.json")
    assert ctx.json == {"a": [1, 2]} and ctx.json_error is None
    assert ctx.old_json is None and isinstance(ctx.old_json_error, ValueError)
    assert ctx.json is ctx.json
    null = _ctx(None, "null", path="n.json")
    assert null.json is None and null.json_error is None
    assert null.old_json is None and null.old_json_error is None


def test_file_context_toml() -> None:
    ctx = _ctx('a = "1"\n', "a = [\n", path="x.toml")
    assert ctx.old_toml == {"a": "1"} and ctx.old_toml_error is None
    assert ctx.toml is None and isinstance(ctx.toml_error, ValueError)
    assert ctx.toml_error is ctx.toml_error


def test_file_context_python_ast() -> None:
    ctx = _ctx("def f(:\n", "def f():\n    return 1\n")
    tree = ctx.python_ast
    assert isinstance(tree, ast.Module) and ctx.python_ast_error is None
    assert ctx.python_ast is tree
    assert ctx.old_python_ast is None
    err = ctx.old_python_ast_error
    assert isinstance(err, SyntaxError) and err.lineno == 1 and err.filename == "a.py"
    assert ctx.old_python_ast_error is err


def test_file_context_python_ast_nul_byte_keeps_error() -> None:
    # 3.11 raises ValueError for NUL in source, 3.12+ SyntaxError; both are kept.
    ctx = _ctx(None, "x = 1\x00\n")
    assert ctx.python_ast is None
    assert isinstance(ctx.python_ast_error, (SyntaxError, ValueError))


_INVALID_ESCAPE = 'import re\nPAT = re.compile("\\d+")\nESC = "\\\x1b"\n'


def test_file_context_python_ast_ignores_syntax_warnings_as_errors() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        ctx = _ctx(None, _INVALID_ESCAPE)
        assert isinstance(ctx.python_ast, ast.Module)
        assert ctx.python_ast_error is None


def test_file_context_python_ast_writes_nothing_to_stderr() -> None:
    # pytest records warnings itself, so run outside it to see real stderr.
    script = (
        "import ast, sys\n"
        "from codeveto.model import Changeset, FileChange\n"
        "from codeveto.rules.base import FileContext\n"
        "text = sys.stdin.read()\n"
        "fc = FileChange.from_texts('a.py', text, text)\n"
        "cs = Changeset('worktree', None, None, None, None, 'head', (fc,))\n"
        "ctx = FileContext(fc, 'python', 'source', cs)\n"
        "assert isinstance(ctx.python_ast, ast.Module)\n"
        "assert isinstance(ctx.old_python_ast, ast.Module)\n"
    )
    done = subprocess.run(
        [sys.executable, "-W", "default", "-c", script],
        input=_INVALID_ESCAPE,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert done.stderr == "" and done.stdout == ""


_DEEP = 200_000


@pytest.mark.parametrize(
    ("path", "text", "prop"),
    [
        ("a.py", "x = " + "-" * _DEEP + "1\n", "python_ast"),
        ("a.py", "x = " + "(" * _DEEP + ")" * _DEEP + "\n", "python_ast"),
        ("a.json", "[" * _DEEP + "]" * _DEEP, "json"),
        ("a.toml", "a = " + "[" * _DEEP + "]" * _DEEP + "\n", "toml"),
    ],
)
def test_file_context_deep_nesting_gives_none_and_caches_error(
    path: str, text: str, prop: str
) -> None:
    ctx = _ctx(None, text, path=path)
    assert getattr(ctx, prop) is None
    err = getattr(ctx, f"{prop}_error")
    assert isinstance(err, (SyntaxError, ValueError, RecursionError, MemoryError))
    assert getattr(ctx, f"{prop}_error") is err
    assert f"_{prop}" in vars(ctx)


def test_file_context_old_python_ast_error_names_old_path() -> None:
    change = FileChange.from_texts("new.py", "def f(:\n", "x = 1\n", old_path="old.py")
    ctx = FileContext(change, "python", "source", _changeset(change))
    err = ctx.old_python_ast_error
    assert isinstance(err, SyntaxError) and err.filename == "old.py"


def test_file_context_python_ast_deleted_file() -> None:
    ctx = _ctx("x = 1\n", None)
    assert ctx.python_ast is None and ctx.python_ast_error is None
    assert isinstance(ctx.old_python_ast, ast.Module)
    assert ctx.lines == ()


def test_file_context_parse_is_lazy() -> None:
    ctx = _ctx(None, "not python (\n", path="x.txt")
    assert "_python_ast" not in vars(ctx)
    assert ctx.lines == ("not python (",)
    assert "_python_ast" not in vars(ctx)
    assert ctx.python_ast is None
    assert "_python_ast" in vars(ctx)


# --- ChangeContext ---------------------------------------------------------------------


def test_change_context_files_by_class() -> None:
    src = FileChange.from_texts("src/a.py", None, "x\n")
    test = FileChange.from_texts("tests/test_a.py", None, "y\n")
    src2 = FileChange.from_texts("src/b.py", "a\n", "b\n")
    cs = _changeset(src, test, src2)
    contexts = [
        FileContext(src, "python", "source", cs),
        FileContext(test, "python", "test", cs),
        FileContext(src2, "python", "source", cs),
    ]
    ctx = ChangeContext(cs, contexts)
    assert ctx.changeset is cs
    assert ctx.files == tuple(contexts)
    assert [f.path for f in ctx.files_by_class("source")] == ["src/a.py", "src/b.py"]
    assert [f.path for f in ctx.files_by_class("test")] == ["tests/test_a.py"]
    assert ctx.files_by_class("docs") == ()


def test_change_rule_yields_hits_that_name_their_file() -> None:
    src = FileChange.from_texts("src/a.py", None, "x\n")
    cs = _changeset(src)
    reg = Registry()

    @reg.rule(id="tests/untested", scope="change", **_REQUIRED)  # type: ignore[arg-type]
    def untested(ctx: ChangeContext) -> Iterator[Hit]:
        for f in ctx.files_by_class("source"):
            yield Hit(None, path=f.path, message="no test changed")

    entry = reg.get("tests/untested")
    assert entry is not None and entry.meta.scope is Scope.CHANGE
    hits = list(entry.func(ChangeContext(cs, [FileContext(src, "python", "source", cs)])))  # type: ignore[arg-type]
    assert hits == [Hit(None, path="src/a.py", message="no test changed")]


def test_public_names_exist() -> None:
    for name in base.__all__:
        assert hasattr(base, name), name


# --- Additions for the engine (A3b) ----------------------------------------------


def test_changed_lines_window_long_lines_on_both_sides() -> None:
    size, overlap = base.MAX_LINE_CHARS, base.LINE_WINDOW_OVERLAP
    long_line = "".join(chr(97 + i % 26) for i in range(2 * size))
    ctx = _ctx(f"keep\nold\n{long_line}\n", f"keep\nnew\n{long_line}y\nok\n")
    new = list(ctx.changed_lines())
    step = size - overlap

    def window_offsets(length: int) -> list[int]:
        offsets = [0]
        while offsets[-1] + size < length:
            offsets.append(offsets[-1] + step)
        return offsets

    offsets = window_offsets(2 * size + 1)
    assert len(offsets) >= 3
    assert [n for n, _ in new] == [2, *[3] * len(offsets), 4]
    windows = [t for n, t in new if n == 3]
    assert [w.offset for w in windows] == offsets
    assert all(len(w) <= size for w in windows)
    assert "".join(w[:step] for w in windows[:-1]) + windows[-1] == long_line + "y"
    assert windows[1].column(0) == step + 1 and not windows[1].at_line_start
    old_windows = len(window_offsets(2 * size))
    assert [n for n, _ in ctx.changed_lines(Side.OLD)] == [2, *[3] * old_windows]
    assert ctx.long_lines == (3,)
    exact = "x" * size
    [(number, text)] = list(_ctx(None, exact + "\n").changed_lines())
    assert (number, text, text.offset, text.at_line_start, text.at_line_end) == (
        1,
        exact,
        0,
        True,
        True,
    )


def test_rule_kinds_default_to_text() -> None:
    reg = Registry()
    reg.rule(id="a/b", **_REQUIRED)(_check)  # type: ignore[arg-type]
    reg.rule(id="a/c", scope="file", kinds=("binary", FileKind.SYMLINK), **_REQUIRED)(_check)  # type: ignore[arg-type]
    assert reg.get("a/b").meta.kinds == frozenset({FileKind.TEXT})  # type: ignore[union-attr]
    assert reg.get("a/c").meta.kinds == {FileKind.BINARY, FileKind.SYMLINK}  # type: ignore[union-attr]
    with pytest.raises(TypeError):
        Registry().rule(id="a/d", scope="file", kinds="binary", **_REQUIRED)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Registry().rule(id="a/d", scope="file", kinds=(), **_REQUIRED)  # type: ignore[arg-type]


def test_listed_rules_are_always_non_waivable() -> None:
    reg = Registry()
    for rule_id in sorted(base.NON_WAIVABLE_RULES):
        reg.rule(id=rule_id, **_REQUIRED)(_check)  # type: ignore[arg-type]
        assert reg.get(rule_id).meta.non_waivable is True  # type: ignore[union-attr]
    assert "secrets/private-key" in base.NON_WAIVABLE_RULES


def test_partial_coverage_needs_a_reason() -> None:
    assert base.PartialCoverage("cannot parse").reason == "cannot parse"
    with pytest.raises(ValueError):
        base.PartialCoverage("  ")
