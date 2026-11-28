from __future__ import annotations

import dataclasses

import pytest

from codeveto.model import (
    Changeset,
    FileChange,
    FileKind,
    FileStatus,
    Hunk,
    Side,
    deletion_points,
    git_lines,
)

# --- git_lines -------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, ()),
        ("", ()),
        ("\n", ("",)),
        ("a", ("a",)),
        ("a\n", ("a",)),
        ("a\nb", ("a", "b")),
        ("a\nb\n", ("a", "b")),
        ("a\n\n", ("a", "")),
        ("a\r\nb\r\n", ("a", "b")),
        ("a\r\nb", ("a", "b")),
        ("a\rb\n", ("a\rb",)),
        ("a\r", ("a\r",)),
        ("a\r\r\n", ("a\r",)),
        ("\r\n", ("",)),
    ],
)
def test_git_lines(text: str | None, expected: tuple[str, ...]) -> None:
    assert git_lines(text) == expected


def test_git_lines_returns_tuple() -> None:
    assert isinstance(git_lines("a\nb\n"), tuple)


# --- Hunk ------------------------------------------------------------------


def test_hunk_ranges_and_kinds() -> None:
    h = Hunk(3, 2, 3, 0)
    assert list(h.old_lines) == [3, 4]
    assert list(h.new_lines) == []
    assert h.is_pure_deletion and not h.is_pure_insertion
    ins = Hunk(0, 0, 1, 2)
    assert ins.is_pure_insertion and list(ins.new_lines) == [1, 2]


@pytest.mark.parametrize(
    "args",
    [(-1, 1, 1, 1), (1, 0, 1, 0), (0, 1, 1, 1), (1, 1, 0, 1), (True, 1, 1, 1)],
)
def test_hunk_rejects_invalid(args: tuple[int, int, int, int]) -> None:
    with pytest.raises(ValueError):
        Hunk(*args)


def test_hunk_is_frozen() -> None:
    h = Hunk(1, 1, 1, 1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        h.old_start = 2  # type: ignore[misc]


# --- deletion_points -------------------------------------------------------


def test_deletion_points() -> None:
    hunks = (Hunk(1, 2, 0, 0), Hunk(5, 1, 3, 0), Hunk(8, 1, 6, 1), Hunk(9, 0, 7, 2))
    assert deletion_points(hunks) == frozenset({1, 3})
    assert deletion_points(()) == frozenset()


# --- FileChange.from_texts --------------------------------------------------


def test_from_texts_added_file() -> None:
    fc = FileChange.from_texts("a.py", None, "x\ny\n")
    assert fc.status is FileStatus.ADDED
    assert fc.kind is FileKind.TEXT
    assert fc.hunks == (Hunk(0, 0, 1, 2),)
    assert fc.added_lines == frozenset({1, 2})
    assert fc.removed_lines == frozenset()
    assert (fc.old_mode, fc.new_mode) == (None, "100644")
    assert (fc.old_size, fc.new_size) == (None, 4)


def test_from_texts_deleted_file() -> None:
    fc = FileChange.from_texts("a.py", "x\ny", None)
    assert fc.status is FileStatus.DELETED
    assert fc.hunks == (Hunk(1, 2, 0, 0),)
    assert fc.removed_lines == frozenset({1, 2})
    assert fc.added_lines == frozenset()
    assert deletion_points(fc.hunks) == frozenset({1})
    assert fc.new_mode is None


def test_from_texts_pure_insertion() -> None:
    fc = FileChange.from_texts("a.py", "a\nb\nc\n", "a\nb\nNEW1\nNEW2\nc\n")
    assert fc.status is FileStatus.MODIFIED
    assert fc.hunks == (Hunk(2, 0, 3, 2),)
    assert fc.added_lines == frozenset({3, 4})
    assert fc.removed_lines == frozenset()


def test_from_texts_insertion_at_top() -> None:
    fc = FileChange.from_texts("a.py", "a\n", "top\na\n")
    assert fc.hunks == (Hunk(0, 0, 1, 1),)
    assert fc.added_lines == frozenset({1})


def test_from_texts_pure_deletion() -> None:
    fc = FileChange.from_texts("a.py", "a\nb\nc\nd\n", "a\nd\n")
    assert fc.hunks == (Hunk(2, 2, 1, 0),)
    assert fc.removed_lines == frozenset({2, 3})
    assert fc.added_lines == frozenset()
    assert deletion_points(fc.hunks) == frozenset({1})


def test_from_texts_deletion_at_top_clamps_to_one() -> None:
    fc = FileChange.from_texts("a.py", "a\nb\nc\n", "c\n")
    assert fc.hunks == (Hunk(1, 2, 0, 0),)
    assert deletion_points(fc.hunks) == frozenset({1})


def test_from_texts_replacement() -> None:
    fc = FileChange.from_texts("a.py", "a\nold\nc\nd\n", "a\nnew1\nnew2\nc\nD\n")
    assert fc.hunks == (Hunk(2, 1, 2, 2), Hunk(4, 1, 5, 1))
    assert fc.added_lines == frozenset({2, 3, 5})
    assert fc.removed_lines == frozenset({2, 4})
    assert deletion_points(fc.hunks) == frozenset()


def test_from_texts_rename_with_edit() -> None:
    fc = FileChange.from_texts("new.py", "a\nb\n", "a\nB\n", old_path="old.py", similarity=60)
    assert fc.status is FileStatus.RENAMED
    assert fc.old_path == "old.py"
    assert fc.similarity == 60
    assert fc.added_lines == frozenset({2})
    assert fc.removed_lines == frozenset({2})


def test_from_texts_pure_rename_has_no_hunks() -> None:
    fc = FileChange.from_texts("new.py", "a\n", "a\n", old_path="old.py")
    assert fc.status is FileStatus.RENAMED
    assert fc.hunks == ()
    assert fc.added_lines == frozenset() == fc.removed_lines


def test_from_texts_cr_before_lf_change_is_a_change_like_git() -> None:
    fc = FileChange.from_texts("a.txt", "a\r\nb\nc\n", "a\nb\nc\n")
    assert fc.hunks == (Hunk(1, 1, 1, 1),)


def test_from_texts_missing_final_newline_is_a_change_like_git() -> None:
    # git diff -U0 reports "a\nb" -> "a\nb\n" as @@ -2 +2 @@.
    fc = FileChange.from_texts("a.txt", "a\nb", "a\nb\n")
    assert fc.hunks == (Hunk(2, 1, 2, 1),)


def test_from_texts_lone_cr_stays_inside_line() -> None:
    fc = FileChange.from_texts("a.txt", "a\n", "a\rb\n")
    assert fc.hunks == (Hunk(1, 1, 1, 1),)
    assert fc.added_lines == frozenset({1})


def test_from_texts_lines_agree_with_git_lines() -> None:
    new = "a\r\nb\nc"
    fc = FileChange.from_texts("a.txt", None, new)
    assert fc.added_lines == frozenset(range(1, len(git_lines(new)) + 1))


def test_from_texts_options_pass_through() -> None:
    fc = FileChange.from_texts(
        "run.sh",
        "echo\n",
        "echo\n",
        new_mode="100755",
        flags=["mode_changed"],
        issues=["note"],
    )
    assert fc.old_mode == "100644" and fc.new_mode == "100755"
    assert fc.flags == frozenset({"mode_changed"})
    assert fc.issues == ("note",)


@pytest.mark.parametrize(
    ("kind", "mode"),
    [
        (FileKind.TEXT, "100644"),
        (FileKind.BINARY, "100644"),
        (FileKind.SYMLINK, "120000"),
        (FileKind.SUBMODULE, "160000"),
        ("symlink", "120000"),
    ],
)
def test_from_texts_default_modes_follow_kind(kind: FileKind, mode: str) -> None:
    fc = FileChange.from_texts("p", "a\n", "b\n", kind=kind)
    assert (fc.old_mode, fc.new_mode) == (mode, mode)
    added = FileChange.from_texts("p", None, "b\n", kind=kind)
    assert (added.old_mode, added.new_mode) == (None, mode)


def test_from_texts_size_counts_utf8_bytes() -> None:
    fc = FileChange.from_texts("a.txt", None, "é\udcff")
    assert fc.new_size == 3


def test_from_texts_needs_status_without_texts() -> None:
    with pytest.raises(ValueError):
        FileChange.from_texts("a.bin", None, None)
    fc = FileChange.from_texts(
        "a.bin", None, None, status=FileStatus.MODIFIED, kind=FileKind.BINARY, new_size=10
    )
    assert fc.kind is FileKind.BINARY and fc.hunks == () and fc.new_size == 10


# --- FileChange invariants --------------------------------------------------


def _change(**overrides: object) -> FileChange:
    fields: dict[str, object] = {
        "path": "a.py",
        "old_path": None,
        "status": FileStatus.MODIFIED,
        "kind": FileKind.TEXT,
        "old_mode": "100644",
        "new_mode": "100644",
        "old_text": "a\n",
        "new_text": "b\n",
        "old_size": 2,
        "new_size": 2,
    }
    fields.update(overrides)
    return FileChange(**fields)  # type: ignore[arg-type]


def test_filechange_coerces_enum_strings() -> None:
    fc = _change(status="modified", kind="symlink")
    assert fc.status is FileStatus.MODIFIED
    assert fc.kind is FileKind.SYMLINK


@pytest.mark.parametrize(
    "overrides",
    [
        {"path": ""},
        {"status": "bogus"},
        {"status": FileStatus.RENAMED},
        {"status": FileStatus.RENAMED, "old_path": "a.py"},
        {"old_path": "b.py"},
        {"status": FileStatus.ADDED},
        {"status": FileStatus.DELETED},
        {"added_lines": frozenset({0})},
        {"removed_lines": frozenset({-1})},
        {"similarity": 101},
        {"similarity": "50"},
        {"similarity": 50.0},
        {"similarity": True},
        {"new_size": -1},
        {"old_size": "1"},
    ],
)
def test_filechange_rejects_invalid(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        _change(**overrides)


@pytest.mark.parametrize(
    "overrides",
    [
        {"added_lines": {1}},
        {"removed_lines": [1]},
        {"added_lines": frozenset({True})},
        {"hunks": [Hunk(1, 1, 1, 1)]},
        {"hunks": ((1, 1, 1, 1),)},
        {"flags": {"mode_changed"}},
        {"flags": frozenset({1})},
        {"issues": ["x"]},
        {"issues": (1,)},
    ],
)
def test_filechange_rejects_wrong_container_types(overrides: dict[str, object]) -> None:
    with pytest.raises(TypeError):
        _change(**overrides)


def test_filechange_is_hashable() -> None:
    assert hash(_change()) == hash(_change())


def test_filechange_is_frozen() -> None:
    fc = _change()
    with pytest.raises(dataclasses.FrozenInstanceError):
        fc.path = "b.py"  # type: ignore[misc]


# --- Changeset ---------------------------------------------------------------


def test_changeset_valid() -> None:
    fc = _change()
    cs = Changeset("range", "a" * 40, "b" * 40, "a" * 40, "a" * 40, "base", (fc,))
    assert cs.files == (fc,)
    assert cs.issues == ()


@pytest.mark.parametrize(
    ("mode", "source"), [("bogus", "base"), ("range", "bogus"), ("index", "head")]
)
def test_changeset_rejects_unknown_literals(mode: str, source: str) -> None:
    with pytest.raises(ValueError):
        Changeset(mode, None, None, None, None, source)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("files", "issues"),
    [([_change()], ()), (("x",), ()), ((), ["x"]), ((), (1,))],
)
def test_changeset_requires_typed_tuples(files: object, issues: object) -> None:
    with pytest.raises(TypeError):
        Changeset("worktree", None, None, None, None, "head", files, issues)  # type: ignore[arg-type]


def test_side_values() -> None:
    assert Side("new") is Side.NEW
    assert Side.OLD == "old"
