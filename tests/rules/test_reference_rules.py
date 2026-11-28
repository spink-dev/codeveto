"""Edge cases of the three reference rules beyond their examples."""

from __future__ import annotations

import sys

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules import python as python_pack

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _lines(result: EngineResult, rule: str) -> list[tuple[str, int | None]]:
    return [(f.path, f.line) for f in result.findings if f.rule == rule]


# --- hygiene/conflict-marker ------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    ["<<<<<<<< eight", "<<<<<<<x", " <<<<<<< indented", "=======x", "===== =="],
)
def test_conflict_marker_needs_exact_markers(line: str) -> None:
    text = f"<<<<<<< HEAD\n{line}\n>>>>>>> b\n"
    result = _review(FileChange.from_texts("notes.txt", None, text))
    assert _lines(result, "hygiene/conflict-marker") == []


def test_conflict_marker_needs_a_changed_marker_line() -> None:
    old = "<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> b\n"
    new = "<<<<<<< HEAD\nours, edited\n=======\ntheirs\n>>>>>>> b\n"
    assert (
        _lines(_review(FileChange.from_texts("notes.txt", old, new)), "hygiene/conflict-marker")
        == []
    )
    completed = "<<<<<<< HEAD\nours\n=======\ntheirs\n"
    result = _review(FileChange.from_texts("notes.txt", completed, completed + ">>>>>>> b\n"))
    assert _lines(result, "hygiene/conflict-marker") == [("notes.txt", 5)]


def test_conflict_marker_inside_a_string_is_reported() -> None:
    # Fixtures that hold conflicts on purpose are excluded by config, not by the rule.
    text = 'x = """\n<<<<<<< HEAD\n=======\n>>>>>>> b\n"""\n'
    result = _review(FileChange.from_texts("src/a.py", None, text))
    assert _lines(result, "hygiene/conflict-marker") == [
        ("src/a.py", 2),
        ("src/a.py", 3),
        ("src/a.py", 4),
    ]


def test_conflict_marker_in_markdown_after_a_closed_fence() -> None:
    text = "```\n<<<<<<< a\n```\n\n=======\n>>>>>>> b\n\n<<<<<<< c\n=======\n>>>>>>> d\n"
    result = _review(FileChange.from_texts("README.md", None, text))
    assert _lines(result, "hygiene/conflict-marker") == [
        ("README.md", 8),
        ("README.md", 9),
        ("README.md", 10),
    ]


# --- python/syntax-error --------------------------------------------------------------


def test_syntax_error_on_an_older_python_is_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = FileChange.from_texts("src/new.py", None, "def f(:\n    pass\n")
    modified = FileChange.from_texts("src/m.py", "x = 1\n", "x = (1\n")
    monkeypatch.setattr(python_pack, "NEWEST_PYTHON", (99, 0))
    older = _review(broken, modified)
    assert _lines(older, "python/syntax-error") == []
    for cov in older.coverage:
        assert cov.status is CoverageStatus.PARTIAL
        assert "python/syntax-error: run on Python 99.0 to parse this file" in cov.reasons
    monkeypatch.setattr(python_pack, "NEWEST_PYTHON", (3, 0))
    assert _lines(_review(broken, modified), "python/syntax-error") == [
        ("src/new.py", 1),
        ("src/m.py", 1),
    ]


def test_the_real_hint_names_python_3_15() -> None:
    if sys.version_info[:2] >= python_pack.NEWEST_PYTHON:
        pytest.skip("this interpreter is the newest supported Python")
    result = _review(FileChange.from_texts("src/n.py", None, "def f(:\n"))
    assert (
        "python/syntax-error: run on Python 3.15 to parse this file" in result.coverage[0].reasons
    )


@pytest.fixture
def newest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(python_pack, "NEWEST_PYTHON", (3, 0))


@pytest.mark.usefixtures("newest")
def test_syntax_error_reports_at_the_nearest_changed_line() -> None:
    old = "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n"
    new = "a = 1\nb = (2\nc = 3\nd = 4\ne = 5\n"
    result = _review(FileChange.from_texts("src/m.py", old, new))
    assert _lines(result, "python/syntax-error") == [("src/m.py", 2)]


def test_syntax_error_honours_a_coding_cookie() -> None:
    raw = "# -*- coding: latin-1 -*-\nname = 'caf\xe9'\n".encode("latin-1")
    text = raw.decode("utf-8", "surrogateescape")
    old = "# -*- coding: latin-1 -*-\nname = 'cafe'\n"
    change = FileChange.from_texts("src/latin.py", old, text, flags=["non-utf8"])
    assert _lines(_review(change), "python/syntax-error") == []


def test_syntax_error_ignores_deleted_and_valid_files() -> None:
    deleted = FileChange.from_texts("src/gone.py", "def f(:\n", None)
    fixed = FileChange.from_texts("src/fixed.py", "def f(:\n", "def f():\n    pass\n")
    assert _lines(_review(deleted, fixed), "python/syntax-error") == []


# --- tests/untested-change ---------------------------------------------------------------


def test_untested_change_counts_files_and_ignores_deletions() -> None:
    first = FileChange.from_texts("src/a.py", "x = 1\n", "x = 2\n")
    second = FileChange.from_texts("src/b.ts", None, "export const y = 1;\n")
    deleted = FileChange.from_texts("src/c.py", "z = 1\n", None)
    result = _review(deleted, first, second)
    [finding] = [f for f in result.findings if f.rule == "tests/untested-change"]
    assert (finding.path, finding.line) == ("src/a.py", 1)
    assert finding.message == "2 source files changed without a test change"


def test_untested_change_accepts_go_test_functions_in_place() -> None:
    old = "package a\n\nfunc A() int { return 1 }\n"
    new = (
        'package a\n\nimport "testing"\n\nfunc A() int { return 2 }\n\n'
        "func TestA(t *testing.T) {\n\tif A() != 2 {\n\t\tt.Fatal(A())\n\t}\n}\n"
    )
    result = _review(FileChange.from_texts("a.go", old, new))
    assert _lines(result, "tests/untested-change") == []


def test_untested_change_skips_string_only_lines() -> None:
    old = 'MESSAGE = (\n    "hello"\n)\n'
    new = 'MESSAGE = (\n    "hello there"\n)\n'
    result = _review(FileChange.from_texts("src/text.py", old, new))
    assert _lines(result, "tests/untested-change") == []
