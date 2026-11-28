"""Rule examples as data (SPEC 5.3): one module per pack, ``examples/<pack>.py``.

Each module defines ``EXAMPLES``, a mapping from rule ID to that rule's
examples (``bad(...)``, ``good(...)`` or :class:`~codeveto.rules.base.Example`
values). The mapping is the link between a rule and its examples:
``tests/rules/test_examples.py`` fails for a registered rule that has no
entry, fewer than two bad or two good examples, and for an entry whose rule
is not registered by the pack.

:func:`example_changeset` turns an example into the
:class:`~codeveto.model.Changeset` the engine reviews, the same way for the
tests, the website and the precision scripts.
"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from types import MappingProxyType

from codeveto.model import Changeset, FileChange, FileKind, FileStatus
from codeveto.rules.base import Change, Example

__all__ = ["ExampleError", "example_changeset", "load_examples"]

_SYMLINK = "120000"
_GITLINK = "160000"
_REGULAR = ("100644", "100755")


class ExampleError(ValueError):
    """An examples module is missing ``EXAMPLES`` or holds something else than examples."""


def load_examples(pack: str) -> Mapping[str, tuple[Example, ...]]:
    """``EXAMPLES`` of ``examples/<pack>.py``, validated; empty when there is no module."""
    try:
        module = importlib.import_module(f"{__name__}.{pack}")
    except ModuleNotFoundError as exc:
        if exc.name == f"{__name__}.{pack}":
            return MappingProxyType({})
        raise
    data = getattr(module, "EXAMPLES", None)
    if not isinstance(data, Mapping):
        raise ExampleError(f"examples module {pack!r} must define an EXAMPLES mapping")
    result: dict[str, tuple[Example, ...]] = {}
    for rule_id, examples in data.items():
        if not isinstance(rule_id, str) or not rule_id.startswith(f"{pack}/"):
            raise ExampleError(f"examples module {pack!r} has a key outside its pack: {rule_id!r}")
        items = tuple(examples)
        if any(not isinstance(e, Example) for e in items):
            raise ExampleError(f"examples for {rule_id!r} must all be Example values")
        result[rule_id] = items
    return MappingProxyType(result)


def _change(path: str, change: Change) -> FileChange:
    has_old = change.old is not None
    has_new = change.new is not None
    if change.old_path is not None:
        status = FileStatus.RENAMED
    elif has_old and not has_new:
        status = FileStatus.DELETED
    elif has_old:
        status = FileStatus.MODIFIED
    else:
        status = FileStatus.ADDED
    new_mode = change.mode
    if change.binary:
        old_mode = "100644" if status is not FileStatus.ADDED else None
        if status is FileStatus.DELETED:
            new_mode = None
        elif new_mode is None:
            new_mode = "100644"
        return FileChange(
            path=path,
            old_path=change.old_path,
            status=status,
            kind=FileKind.BINARY,
            old_mode=old_mode,
            new_mode=new_mode,
            old_text=None,
            new_text=None,
            old_size=None if old_mode is None else (change.size or 0),
            new_size=None if new_mode is None else (change.size or 0),
            similarity=100 if status is FileStatus.RENAMED and change.old == change.new else None,
        )
    if new_mode in (_SYMLINK, _GITLINK):
        kind = FileKind.SYMLINK if new_mode == _SYMLINK else FileKind.SUBMODULE
        target = change.new
        return FileChange(
            path=path,
            old_path=change.old_path,
            status=status,
            kind=kind,
            old_mode=new_mode if has_old else None,
            new_mode=new_mode if has_new else None,
            old_text=None,
            new_text=None,
            old_size=None,
            new_size=None,
            symlink_target=target if kind is FileKind.SYMLINK else None,
            submodule_old=change.old.strip() if kind is FileKind.SUBMODULE and change.old else None,
            submodule_new=target.strip() if kind is FileKind.SUBMODULE and target else None,
            similarity=100 if status is FileStatus.RENAMED and change.old == change.new else None,
        )
    flags = []
    old_mode = "100644" if has_old else None
    if has_new and new_mode is None:
        new_mode = "100644"
    if old_mode in _REGULAR and new_mode in _REGULAR and old_mode != new_mode:
        flags.append("mode-change")
    similarity = None
    if status is FileStatus.RENAMED:
        similarity = 100 if change.old == change.new else 90
    return FileChange.from_texts(
        path,
        change.old,
        change.new,
        old_path=change.old_path,
        status=status,
        old_mode=old_mode,
        new_mode=new_mode if has_new else None,
        new_size=change.size,
        similarity=similarity,
        flags=flags,
    )


def example_changeset(example: Example) -> Changeset:
    """The changeset an example stands for, files in the example's order.

    ``Change.mode`` is the new side's mode (old regular files are
    ``100644``): ``100755`` makes the file executable, ``120000`` a symlink
    to the ``new`` text, ``160000`` a submodule at the ``new`` commit.
    ``binary=True`` makes a binary file whose texts only say which sides
    exist. ``size`` overrides the new side's byte size.
    """
    files = tuple(_change(path, change) for path, change in example.files.items())
    return Changeset(
        mode="range",
        base=None,
        head=None,
        merge_base=None,
        anchor=None,
        anchor_source="base",
        files=files,
    )
