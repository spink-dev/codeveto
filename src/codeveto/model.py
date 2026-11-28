"""Frozen data model for a reviewed change (SPEC 5, 5.1, 5.2).

Line numbers are 1-based and follow Git: text is split on LF, a CR is dropped
only where it precedes LF, and a final line without a newline still counts while
a trailing newline adds no phantom empty line. Hunks use Git's ``--unified=0``
header convention: a side with ``count == 0`` has ``start`` set to the line
*after which* the other side's block sits (``0`` at the top of the file).
"""

from __future__ import annotations

import difflib
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal, cast, get_args

__all__ = [
    "AnchorSource",
    "Changeset",
    "FileChange",
    "FileKind",
    "FileStatus",
    "Hunk",
    "Mode",
    "Side",
    "deletion_points",
    "git_lines",
]

Mode = Literal["range", "commit", "staged", "worktree"]
AnchorSource = Literal["explicit", "upstream", "origin-head", "head", "base", "parent"]

_MODES: frozenset[str] = frozenset(get_args(Mode))
_ANCHOR_SOURCES: frozenset[str] = frozenset(get_args(AnchorSource))
_REGULAR_MODE = "100644"
_SYMLINK_MODE = "120000"
_GITLINK_MODE = "160000"


class Side(StrEnum):
    """Which side of the comparison a line belongs to."""

    NEW = "new"
    OLD = "old"


class FileStatus(StrEnum):
    """How a path changed between the two sides."""

    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    TYPE_CHANGED = "type_changed"


class FileKind(StrEnum):
    """What a path holds (the new side, or the old side for a deletion)."""

    TEXT = "text"
    BINARY = "binary"
    SYMLINK = "symlink"
    SUBMODULE = "submodule"
    LFS_POINTER = "lfs_pointer"


def git_lines(text: str | None) -> tuple[str, ...]:
    """Split ``text`` into lines numbered as Git numbers them.

    Splits on LF only and strips a CR only when it precedes LF; a lone CR stays
    part of its line. A trailing LF does not create an empty last line, and a
    final line without LF is kept. ``None`` and ``""`` give no lines.
    """
    if not text:
        return ()
    parts = text.split("\n")
    result = [row.removesuffix("\r") for row in parts[:-1]]
    if parts[-1]:
        result.append(parts[-1])
    return tuple(result)


def _check_container(owner: str, name: str, value: object, kind: type, item: type) -> None:
    # Strict on purpose: a set or list here would make the frozen object
    # mutable or unhashable, and the mistake would surface far from its cause.
    if type(value) is not kind:
        raise TypeError(f"{owner}.{name} must be a {kind.__name__}, got {type(value).__name__}")
    for element in cast("Iterable[object]", value):
        if not isinstance(element, item) or (item is int and isinstance(element, bool)):
            raise TypeError(f"{owner}.{name} must hold {item.__name__} values, got {element!r}")


def _check_line_numbers(name: str, values: frozenset[int]) -> None:
    _check_container("FileChange", name, values, frozenset, int)
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must hold line numbers >= 1, got {value!r}")


@dataclass(frozen=True, slots=True)
class Hunk:
    """One changed block in Git ``--unified=0`` header form."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int

    def __post_init__(self) -> None:
        for name in ("old_start", "old_count", "new_start", "new_count"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"Hunk.{name} must be an int >= 0, got {value!r}")
        if self.old_count == 0 and self.new_count == 0:
            raise ValueError("Hunk must change at least one line")
        if self.old_count and self.old_start < 1:
            raise ValueError("Hunk.old_start must be >= 1 when old_count > 0")
        if self.new_count and self.new_start < 1:
            raise ValueError("Hunk.new_start must be >= 1 when new_count > 0")

    @property
    def old_lines(self) -> range:
        """Old-side line numbers removed or replaced by this hunk."""
        return range(self.old_start, self.old_start + self.old_count)

    @property
    def new_lines(self) -> range:
        """New-side line numbers added or replacing old lines in this hunk."""
        return range(self.new_start, self.new_start + self.new_count)

    @property
    def is_pure_deletion(self) -> bool:
        return self.new_count == 0

    @property
    def is_pure_insertion(self) -> bool:
        return self.old_count == 0


def deletion_points(hunks: Iterable[Hunk]) -> frozenset[int]:
    """New-side anchor line for each pure-deletion hunk.

    Git sets ``new_start`` of a pure deletion to the new line just before the
    removed block (``0`` when the block was at the top); that line is the
    anchor, clamped to 1 so a deletion at the top or of the whole file still
    has a reportable line.
    """
    return frozenset(max(h.new_start, 1) for h in hunks if h.is_pure_deletion)


def _diff_lines(text: str | None) -> tuple[str, ...]:
    # Same numbering as git_lines, but each line keeps its CR and LF so that a
    # CR-only or missing-final-newline difference is a change, as in ``git diff``.
    if not text:
        return ()
    parts = text.split("\n")
    result = [row + "\n" for row in parts[:-1]]
    if parts[-1]:
        result.append(parts[-1])
    return tuple(result)


def _hunks_from_lines(old: tuple[str, ...], new: tuple[str, ...]) -> tuple[Hunk, ...]:
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    hunks: list[Hunk] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        old_count = i2 - i1
        new_count = j2 - j1
        hunks.append(
            Hunk(
                old_start=i1 + 1 if old_count else i1,
                old_count=old_count,
                new_start=j1 + 1 if new_count else j1,
                new_count=new_count,
            )
        )
    return tuple(hunks)


def _text_size(text: str | None) -> int | None:
    if text is None:
        return None
    return len(text.encode("utf-8", "surrogateescape"))


@dataclass(frozen=True, slots=True)
class FileChange:
    """One changed path.

    ``old_path`` is set only for renames. ``old_mode``/``new_mode`` are Git
    octal mode strings (``"100644"``, ``"100755"``, ``"120000"``, ``"160000"``),
    ``None`` for an absent side. ``old_text``/``new_text`` are ``None`` when the
    side is absent or its content is not reviewed as text. ``added_lines`` are
    new-side and ``removed_lines`` old-side line numbers inside hunks.
    """

    path: str
    old_path: str | None
    status: FileStatus
    kind: FileKind
    old_mode: str | None
    new_mode: str | None
    old_text: str | None
    new_text: str | None
    old_size: int | None
    new_size: int | None
    added_lines: frozenset[int] = frozenset()
    removed_lines: frozenset[int] = frozenset()
    hunks: tuple[Hunk, ...] = ()
    similarity: int | None = None
    symlink_target: str | None = None
    submodule_old: str | None = None
    submodule_new: str | None = None
    flags: frozenset[str] = frozenset()
    issues: tuple[str, ...] = field(default=())

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", FileStatus(self.status))
        object.__setattr__(self, "kind", FileKind(self.kind))
        if not isinstance(self.path, str) or not self.path:
            raise ValueError("FileChange.path must be a non-empty string")
        if self.status is FileStatus.RENAMED:
            if not self.old_path or self.old_path == self.path:
                raise ValueError("a renamed FileChange needs an old_path different from path")
        elif self.old_path is not None:
            raise ValueError("FileChange.old_path is only set for renames")
        if self.status is FileStatus.ADDED and (
            self.old_text is not None or self.old_mode is not None
        ):
            raise ValueError("an added FileChange has no old side")
        if self.status is FileStatus.DELETED and (
            self.new_text is not None or self.new_mode is not None
        ):
            raise ValueError("a deleted FileChange has no new side")
        _check_line_numbers("added_lines", self.added_lines)
        _check_line_numbers("removed_lines", self.removed_lines)
        _check_container("FileChange", "hunks", self.hunks, tuple, Hunk)
        _check_container("FileChange", "flags", self.flags, frozenset, str)
        _check_container("FileChange", "issues", self.issues, tuple, str)
        for name in ("old_size", "new_size"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                raise ValueError(f"FileChange.{name} must be None or an int >= 0, got {value!r}")
        similarity = self.similarity
        if similarity is not None and (
            isinstance(similarity, bool)
            or not isinstance(similarity, int)
            or not 0 <= similarity <= 100
        ):
            raise ValueError(f"FileChange.similarity must be None or 0..100, got {similarity!r}")

    @classmethod
    def from_texts(
        cls,
        path: str,
        old: str | None,
        new: str | None,
        *,
        old_path: str | None = None,
        status: FileStatus | None = None,
        kind: FileKind = FileKind.TEXT,
        old_mode: str | None = None,
        new_mode: str | None = None,
        old_size: int | None = None,
        new_size: int | None = None,
        similarity: int | None = None,
        symlink_target: str | None = None,
        submodule_old: str | None = None,
        submodule_new: str | None = None,
        flags: Iterable[str] = (),
        issues: Iterable[str] = (),
    ) -> FileChange:
        """Build a text change, computing hunks and changed lines with difflib.

        For tests and rule examples; Git intake computes the same fields from
        ``git diff``. Both number lines as :func:`git_lines` does and compare
        lines with their line ending, so a CR-only change or a missing final
        newline is a changed line, as Git reports it. They do not always agree
        on hunk *shape*: where the alignment is ambiguous (for example an
        insertion next to a repeated line), difflib and Git's Myers diff can
        place the same edit one line apart, which moves ``added_lines``,
        ``deletion_points`` and introduced-only pairing. Keep example edits
        unambiguous when a rule depends on exact hunk placement.

        Status is inferred when omitted: no old text is ``added``, no new text
        is ``deleted``, an ``old_path`` is ``renamed``, otherwise ``modified``.
        Modes default per present side by ``kind``: ``120000`` for a symlink,
        ``160000`` for a submodule, otherwise ``100644``. Sizes default to the
        UTF-8 byte length of each text.
        """
        if status is None:
            if old is None and new is None:
                raise ValueError("from_texts needs a status when both sides are None")
            if old is None:
                status = FileStatus.ADDED
            elif new is None:
                status = FileStatus.DELETED
            elif old_path is not None:
                status = FileStatus.RENAMED
            else:
                status = FileStatus.MODIFIED
        status = FileStatus(status)
        kind = FileKind(kind)
        default_mode = {FileKind.SYMLINK: _SYMLINK_MODE, FileKind.SUBMODULE: _GITLINK_MODE}.get(
            kind, _REGULAR_MODE
        )
        has_old = status is not FileStatus.ADDED
        has_new = status is not FileStatus.DELETED
        if old_mode is None and has_old:
            old_mode = default_mode
        if new_mode is None and has_new:
            new_mode = default_mode
        hunks = _hunks_from_lines(_diff_lines(old), _diff_lines(new))
        added = frozenset(n for h in hunks for n in h.new_lines)
        removed = frozenset(n for h in hunks for n in h.old_lines)
        return cls(
            path=path,
            old_path=old_path,
            status=status,
            kind=kind,
            old_mode=old_mode,
            new_mode=new_mode,
            old_text=old,
            new_text=new,
            old_size=_text_size(old) if old_size is None else old_size,
            new_size=_text_size(new) if new_size is None else new_size,
            added_lines=added,
            removed_lines=removed,
            hunks=hunks,
            similarity=similarity,
            symlink_target=symlink_target,
            submodule_old=submodule_old,
            submodule_new=submodule_new,
            flags=frozenset(flags),
            issues=tuple(issues),
        )


@dataclass(frozen=True, slots=True)
class Changeset:
    """Everything one review compares (SPEC 5.1, 7.1).

    ``base``/``head``/``merge_base``/``anchor`` are full object IDs or ``None``
    where the mode has no such revision (``head`` is ``None`` for the private
    index and the working tree). ``snapshot`` is the tree OID of the reviewed
    private index or working tree (staged and worktree modes), else ``None``.
    """

    mode: Mode
    base: str | None
    head: str | None
    merge_base: str | None
    anchor: str | None
    anchor_source: AnchorSource
    files: tuple[FileChange, ...] = ()
    issues: tuple[str, ...] = ()
    snapshot: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in _MODES:
            raise ValueError(f"unknown Changeset.mode {self.mode!r}")
        if self.anchor_source not in _ANCHOR_SOURCES:
            raise ValueError(f"unknown Changeset.anchor_source {self.anchor_source!r}")
        _check_container("Changeset", "files", self.files, tuple, FileChange)
        _check_container("Changeset", "issues", self.issues, tuple, str)
        if self.snapshot is not None and not isinstance(self.snapshot, str):
            raise TypeError("Changeset.snapshot must be a tree OID string or None")
