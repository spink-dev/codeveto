"""Whether two path globs can match the same Git path (private to ``config.py``).

The repository config may path-ignore non-waivable rules only on paths that
cannot be protected ones (SPEC 6.3). Probing a fixed list of sample paths
misses most of them (``.github/workflows/release.yml``), so :func:`overlap`
decides it for the whole glob language of :mod:`codeveto.globs` (SPEC 5.4):
``*`` and ``?`` stay inside one segment, ``**`` spans segments (a final one
needs at least one), classes, escapes and a trailing ``/`` (the directory and
everything below it).

Patterns are validated with :func:`codeveto.globs.compile_glob` and then
parsed here from their text: only the public API of ``globs.py`` is used. Both
patterns become automata over path segments, and within a segment over
characters; :func:`overlap` searches their product breadth first and returns
a shortest path both match (a witness), or ``None``. The search is exact:
classes and ranges are probed at every point where their membership changes.

``fresh=True`` restricts the first pattern's ``*`` and ``**`` wildcards (and
the part below a trailing ``/``) to names made only of a character that
neither pattern mentions: it answers whether the pattern *spells out* a path
of the second one, ignoring what its wildcards could stand for. ``?`` and
classes keep their full meaning. ``tests/fixtures/**`` then does not reach
``**/CLAUDE.md``, while ``docs/CLAUDE.md`` and ``docs/CLA?DE.md`` do.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from functools import lru_cache

from codeveto.globs import compile_glob

__all__ = ["overlap"]

# Atom kinds within one segment.
_CHAR = 0  # arg: the character
_ANY = 1  # "?"
_STAR = 2  # "*"
_CLASS = 3  # arg: _Class
_FRESH_STAR = 4  # "*" that matches only fresh characters

_MAX_CODE_POINT = 0x10FFFF


@dataclass(frozen=True, slots=True)
class _Class:
    negated: bool
    chars: frozenset[str]
    ranges: tuple[tuple[str, str], ...]

    def has(self, ch: str) -> bool:
        hit = ch in self.chars or any(lo <= ch <= hi for lo, hi in self.ranges)
        return hit != self.negated


_Atom = tuple[int, object]
_Atoms = tuple[_Atom, ...]
_ANY_SEGMENT: _Atoms = ((_STAR, None),)
_FRESH_SEGMENT: _Atoms = ((_FRESH_STAR, None),)


@dataclass(frozen=True, slots=True)
class _Pattern:
    """Segments (``None`` for ``**``) and what the directory tail and ``**`` may match."""

    segments: tuple[_Atoms | None, ...]
    directory: bool
    globstar: _Atoms = _ANY_SEGMENT  # one segment a "**" (or the directory tail) consumes


# --- parsing (mirrors globs.compile_glob on an already validated pattern) ---------------


def _split(body: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    i = 0
    in_class = False
    class_start = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            current.append(body[i : i + 2])
            i += 2
            continue
        if in_class:
            if ch == "]" and i > class_start:
                in_class = False
        elif ch == "[":
            in_class = True
            class_start = i + 1
            if i + 1 < len(body) and body[i + 1] in "!^":
                class_start = i + 2
        elif ch == "/":
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def _parse_class(raw: str, i: int) -> tuple[_Class, int]:
    negated = i < len(raw) and raw[i] == "!"
    i += negated
    members: set[str] = set()
    ranges: list[tuple[str, str]] = []
    first = True
    while True:
        ch = raw[i]
        if ch == "]" and not first:
            return _Class(negated, frozenset(members), tuple(ranges)), i + 1
        first = False
        if ch == "\\":
            ch = raw[i + 1]
            i += 1
        i += 1
        if i + 1 < len(raw) and raw[i] == "-" and raw[i + 1] != "]":
            hi = raw[i + 1]
            step = 2
            if hi == "\\":
                hi = raw[i + 2]
                step = 3
            ranges.append((ch, hi))
            i += step
        else:
            members.add(ch)


def _segment(raw: str) -> _Atoms | None:
    if raw == "**":
        return None
    atoms: list[_Atom] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "*":
            atoms.append((_STAR, None))
            i += 1
        elif ch == "?":
            atoms.append((_ANY, None))
            i += 1
        elif ch == "[":
            cls, i = _parse_class(raw, i + 1)
            atoms.append((_CLASS, cls))
        elif ch == "\\":
            atoms.append((_CHAR, raw[i + 1]))
            i += 2
        else:
            atoms.append((_CHAR, ch))
            i += 1
    return tuple(atoms)


@lru_cache(maxsize=1024)
def _parse(pattern: str) -> _Pattern:
    compile_glob(pattern)  # validates; raises GlobError
    body, directory = pattern, False
    if body.endswith("/") and not body.endswith("\\/"):
        body, directory = body[:-1], True
    return _Pattern(tuple(_segment(raw) for raw in _split(body)), directory)


def _freshen(pattern: _Pattern) -> _Pattern:
    segments = tuple(
        None
        if seg is None
        else tuple((_FRESH_STAR, None) if kind == _STAR else (kind, arg) for kind, arg in seg)
        for seg in pattern.segments
    )
    return _Pattern(segments, pattern.directory, _FRESH_SEGMENT)


# --- characters --------------------------------------------------------------------


def _points(atoms: _Atoms) -> set[str]:
    points: set[str] = set()
    for kind, arg in atoms:
        if kind == _CHAR:
            points.add(arg)  # type: ignore[arg-type]
        elif kind == _CLASS:
            cls: _Class = arg  # type: ignore[assignment]
            points.update(cls.chars)
            for lo, hi in cls.ranges:
                points.update((lo, hi))
    return points


def _fresh_char(*patterns: _Pattern) -> str:
    """A character no atom of ``patterns`` names (or lies in a named range)."""
    used: set[str] = set()
    ranges: list[tuple[str, str]] = []
    for pattern in patterns:
        for seg in pattern.segments:
            for kind, arg in seg or ():
                if kind == _CHAR:
                    used.add(arg)  # type: ignore[arg-type]
                elif kind == _CLASS:
                    used.update(arg.chars)  # type: ignore[attr-defined]
                    ranges.extend(arg.ranges)  # type: ignore[attr-defined]
    for code in (0xE000, 0xF8FF, 0xF0000, 0x10FFFD, ord("q"), ord("~")):
        ch = chr(code)
        if ch not in used and not any(lo <= ch <= hi for lo, hi in ranges):
            return ch
    for code in range(0x21, _MAX_CODE_POINT + 1):  # pragma: no cover - ranges cover the above
        ch = chr(code)
        if ch != "/" and ch not in used and not any(lo <= ch <= hi for lo, hi in ranges):
            return ch
    raise ValueError("no fresh character")  # pragma: no cover


def _accepts(atom: _Atom, ch: str, fresh: str) -> bool:
    kind, arg = atom
    if kind == _CHAR:
        return ch == arg
    if kind == _FRESH_STAR:
        return ch == fresh
    if kind == _CLASS:
        return arg.has(ch)  # type: ignore[attr-defined]
    return True  # "?" and "*"


def _candidates(a: _Atom, b: _Atom, fresh: str) -> list[str]:
    """Characters that cover every way the two atoms can both accept one."""
    out = {"x", fresh}
    for point in _points((a, b)):
        code = ord(point)
        out.update(chr(c) for c in (code - 1, code, code + 1) if 0 < c <= _MAX_CODE_POINT)
    out.discard("/")
    # Readable witnesses first: "x", then printable ASCII, then the rest.
    return sorted(out, key=lambda ch: (ch != "x", not ch.isascii() or not ch.isprintable(), ch))


def _star_closure(atoms: _Atoms, i: int) -> list[int]:
    out = [i]
    while i < len(atoms) and atoms[i][0] in (_STAR, _FRESH_STAR):
        i += 1
        out.append(i)
    return out


def _step(atoms: _Atoms, i: int, ch: str, fresh: str) -> int | None:
    atom = atoms[i]
    if not _accepts(atom, ch, fresh):
        return None
    return i if atom[0] in (_STAR, _FRESH_STAR) else i + 1


@lru_cache(maxsize=8192)
def _meet_segment(a: _Atoms, b: _Atoms, fresh: str) -> str | None:
    """A shortest non-empty string both segment patterns match, or ``None``."""
    parents: dict[tuple[int, int, bool], tuple[tuple[int, int, bool], str] | None] = {}
    queue: deque[tuple[int, int, bool]] = deque()
    for i in _star_closure(a, 0):
        for j in _star_closure(b, 0):
            parents[(i, j, False)] = None
            queue.append((i, j, False))
    while queue:
        state = queue.popleft()
        i, j, nonempty = state
        if nonempty and i == len(a) and j == len(b):
            chars: list[str] = []
            node: tuple[int, int, bool] | None = state
            while node is not None and parents[node] is not None:
                node, ch = parents[node]  # type: ignore[misc]
                chars.append(ch)
            return "".join(reversed(chars))
        if i == len(a) or j == len(b):
            continue
        for ch in _candidates(a[i], b[j], fresh):
            i2, j2 = _step(a, i, ch, fresh), _step(b, j, ch, fresh)
            if i2 is None or j2 is None:
                continue
            for i3 in _star_closure(a, i2):
                for j3 in _star_closure(b, j2):
                    nxt = (i3, j3, True)
                    if nxt not in parents:
                        parents[nxt] = (state, ch)
                        queue.append(nxt)
    return None


# --- paths -------------------------------------------------------------------------


def _skip(pattern: _Pattern, i: int) -> list[int]:
    # A non-final "**" may match no segment.
    out = [i]
    last = len(pattern.segments) - 1
    while i < last and pattern.segments[i] is None:
        i += 1
        out.append(i)
    return out


def _moves(pattern: _Pattern, i: int) -> list[tuple[_Atoms, int]]:
    """(what one segment must match, the state after it) from state ``i``."""
    total = len(pattern.segments)
    if i == total:
        return [(pattern.globstar, total)] if pattern.directory else []
    seg = pattern.segments[i]
    if seg is None:
        return [(pattern.globstar, i)] + ([(pattern.globstar, total)] if i == total - 1 else [])
    return [(seg, i + 1)]


def _readable(witness: str, spare: str, pattern: str, other: str) -> str:
    """``witness`` with the spare character shown as ``x`` when both globs still match."""
    if spare in witness:
        plain = witness.replace(spare, "x")
        if compile_glob(pattern).match(plain) and compile_glob(other).match(plain):
            return plain
    return witness


def overlap(pattern: str, other: str, *, fresh: bool = False) -> str | None:
    """A shortest path both globs match, or ``None`` if there is none.

    With ``fresh``, ``pattern``'s ``*``, ``**`` and directory tail only match
    names made of a character neither pattern mentions (see the module
    docstring); the witness then contains that character there.
    """
    a, b = _parse(pattern), _parse(other)
    if fresh:
        a = _freshen(a)
    spare = _fresh_char(a, b)
    total_a, total_b = len(a.segments), len(b.segments)
    parents: dict[tuple[int, int], tuple[tuple[int, int], str] | None] = {}
    queue: deque[tuple[int, int]] = deque()
    for i in _skip(a, 0):
        for j in _skip(b, 0):
            parents[(i, j)] = None
            queue.append((i, j))
    while queue:
        state = queue.popleft()
        i, j = state
        if i == total_a and j == total_b and parents[state] is not None:
            parts: list[str] = []
            node: tuple[int, int] | None = state
            while node is not None and parents[node] is not None:
                node, part = parents[node]  # type: ignore[misc]
                parts.append(part)
            return _readable("/".join(reversed(parts)), spare, pattern, other)
        for need_a, next_a in _moves(a, i):
            for need_b, next_b in _moves(b, j):
                part = _meet_segment(need_a, need_b, spare)
                if part is None:
                    continue
                for i2 in _skip(a, next_a):
                    for j2 in _skip(b, next_b):
                        if (i2, j2) not in parents:
                            parents[(i2, j2)] = (state, part)
                            queue.append((i2, j2))
    return None
