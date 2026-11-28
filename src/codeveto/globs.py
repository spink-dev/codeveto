"""Path globs over Git POSIX paths (SPEC 5.4), shared by languages and config.

Own implementation, never ``fnmatch``:

- Matching is case-sensitive and covers the whole path; there is no implicit
  basename matching (write ``**/name`` for "at any depth").
- ``*`` matches any run of characters within one path segment and ``?`` one
  character; neither matches ``/``.
- ``**`` as a whole segment spans directories: ``a/**/b`` matches ``a/b`` and
  ``a/x/y/b``, ``**/x`` matches ``x`` at any depth, and a trailing ``a/**``
  matches everything below ``a`` (at least one more segment). ``**`` inside a
  segment (``a**``) is invalid.
- ``[abc]``, ``[a-z]`` and ``[!a]`` are character classes; a ``]`` first in the
  class is a member. ``[^a]`` is rejected (write ``[!a]``). Classes never match
  ``/``.
- ``\\`` makes the next character literal. Braces have no meaning.
- A trailing ``/`` means the directory and everything below it: ``docs/``
  matches ``docs`` itself and every path under it.

Matching simulates the pattern as an automaton over path segments and, within
a segment, over characters, so its cost is bounded by path length times
pattern length (patterns are capped at 512 characters) and never backtracks.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

__all__ = ["MAX_PATTERN_LENGTH", "Glob", "GlobError", "compile_glob", "match_any"]

MAX_PATTERN_LENGTH = 512

# Atom kinds within one segment.
_CHAR = 0
_ANY = 1
_STAR = 2
_CLASS = 3


class GlobError(ValueError):
    """An invalid glob pattern; ``reason`` says why."""

    def __init__(self, pattern: object, reason: str) -> None:
        super().__init__(f"invalid glob {pattern!r}: {reason}")
        self.pattern = pattern
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Class:
    negated: bool
    chars: frozenset[str]
    ranges: tuple[tuple[str, str], ...]

    def matches(self, ch: str) -> bool:
        hit = ch in self.chars or any(lo <= ch <= hi for lo, hi in self.ranges)
        return hit != self.negated


_Atom = tuple[int, object]


@dataclass(frozen=True, slots=True)
class _Segment:
    """One compiled path segment, or ``**`` when ``globstar`` is set."""

    atoms: tuple[_Atom, ...] = ()
    literal: str | None = None
    globstar: bool = False
    prefix: str = ""
    suffix: str = ""
    simple_star: bool = False

    def match(self, seg: str) -> bool:
        if self.literal is not None:
            return seg == self.literal
        if self.simple_star:
            return (
                len(seg) >= len(self.prefix) + len(self.suffix)
                and seg.startswith(self.prefix)
                and seg.endswith(self.suffix)
            )
        return _match_atoms(self.atoms, seg)


def _closure(states: set[int], atoms: tuple[_Atom, ...]) -> set[int]:
    # A star may match nothing, so being before it also means being after it.
    result = set(states)
    pending = list(states)
    while pending:
        i = pending.pop()
        if i < len(atoms) and atoms[i][0] == _STAR and i + 1 not in result:
            result.add(i + 1)
            pending.append(i + 1)
    return result


def _match_atoms(atoms: tuple[_Atom, ...], seg: str) -> bool:
    end = len(atoms)
    states = _closure({0}, atoms)
    for ch in seg:
        nxt: set[int] = set()
        for i in states:
            if i == end:
                continue
            kind, arg = atoms[i]
            if kind == _STAR:
                nxt.add(i)
            elif (
                kind == _ANY
                or (kind == _CHAR and ch == arg)
                or (kind == _CLASS and arg.matches(ch))  # type: ignore[attr-defined]
            ):
                nxt.add(i + 1)
        if not nxt:
            return False
        states = _closure(nxt, atoms)
    return end in states


@dataclass(frozen=True, slots=True)
class Glob:
    """A compiled glob; :meth:`match` tests one Git path."""

    pattern: str
    segments: tuple[_Segment, ...]
    directory: bool

    def match(self, path: str) -> bool:
        """True when ``path`` (a Git POSIX path) matches the whole pattern."""
        if not isinstance(path, str) or not path:
            return False
        parts = path.split("/")
        if "" in parts:
            return False
        segs = self.segments
        total = len(segs)
        # Fast path for the common "**/name" form: only the last segment matters.
        if total == 2 and segs[0].globstar and not segs[1].globstar and not self.directory:
            return segs[1].match(parts[-1])
        states = self._skip({0})
        for part in parts:
            nxt: set[int] = set()
            for i in states:
                if i == total:
                    continue
                seg = segs[i]
                if seg.globstar:
                    nxt.add(i)
                    if i == total - 1:
                        nxt.add(total)
                elif seg.match(part):
                    nxt.add(i + 1)
            if not nxt:
                return False
            states = self._skip(nxt)
            if self.directory and total in states:
                return True
        return total in states

    def _skip(self, states: set[int]) -> set[int]:
        # A non-final "**" may span zero segments. A final one needs at least
        # one, so "a/**" matches below "a" but not "a" itself.
        result = set(states)
        pending = list(states)
        segs = self.segments
        total = len(segs)
        while pending:
            i = pending.pop()
            if i < total - 1 and segs[i].globstar and i + 1 not in result:
                result.add(i + 1)
                pending.append(i + 1)
        return result

    def __repr__(self) -> str:
        return f"Glob({self.pattern!r})"


def _parse_class(pattern: str, chars: str, i: int) -> tuple[_Class, int]:
    """Parse a class starting after ``[``; return it and the index after ``]``."""
    negated = False
    if i < len(chars) and chars[i] == "!":
        negated = True
        i += 1
    elif i < len(chars) and chars[i] == "^":
        raise GlobError(pattern, "use [!...] to negate a character class")
    members: set[str] = set()
    ranges: list[tuple[str, str]] = []
    first = True
    while True:
        if i >= len(chars):
            raise GlobError(pattern, "unclosed character class")
        ch = chars[i]
        if ch == "]" and not first:
            return _Class(negated, frozenset(members), tuple(ranges)), i + 1
        first = False
        if ch == "/":
            raise GlobError(pattern, "a character class cannot match '/'")
        if ch == "\\":
            if i + 1 >= len(chars):
                raise GlobError(pattern, "pattern ends with an escape")
            ch = chars[i + 1]
            i += 1
            if ch == "/":
                raise GlobError(pattern, "a character class cannot match '/'")
        i += 1
        if i + 1 < len(chars) and chars[i] == "-" and chars[i + 1] != "]":
            hi = chars[i + 1]
            step = 2
            if hi == "\\":
                if i + 2 >= len(chars):
                    raise GlobError(pattern, "pattern ends with an escape")
                hi = chars[i + 2]
                step = 3
            if hi == "/":
                raise GlobError(pattern, "a character class cannot match '/'")
            if hi < ch:
                raise GlobError(pattern, f"range {ch}-{hi} is reversed")
            ranges.append((ch, hi))
            i += step
        else:
            members.add(ch)


def _compile_segment(pattern: str, raw: str) -> _Segment:
    if raw == "**":
        return _Segment(globstar=True)
    if raw in (".", ".."):
        raise GlobError(pattern, f"'{raw}' segments never match a Git path")
    atoms: list[_Atom] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "*":
            if i + 1 < len(raw) and raw[i + 1] == "*":
                raise GlobError(pattern, "'**' must be a whole path segment")
            atoms.append((_STAR, None))
            i += 1
        elif ch == "?":
            atoms.append((_ANY, None))
            i += 1
        elif ch == "[":
            cls, i = _parse_class(pattern, raw, i + 1)
            atoms.append((_CLASS, cls))
        elif ch == "\\":
            if i + 1 >= len(raw):
                raise GlobError(pattern, "pattern ends with an escape")
            atoms.append((_CHAR, raw[i + 1]))
            i += 2
        else:
            atoms.append((_CHAR, ch))
            i += 1
    frozen = tuple(atoms)
    kinds = [kind for kind, _ in frozen]
    if all(kind == _CHAR for kind in kinds):
        return _Segment(atoms=frozen, literal="".join(str(arg) for _, arg in frozen))
    if kinds.count(_STAR) == 1 and all(k in (_CHAR, _STAR) for k in kinds):
        star = kinds.index(_STAR)
        return _Segment(
            atoms=frozen,
            simple_star=True,
            prefix="".join(str(arg) for _, arg in frozen[:star]),
            suffix="".join(str(arg) for _, arg in frozen[star + 1 :]),
        )
    return _Segment(atoms=frozen)


def _split_segments(pattern: str) -> list[str]:
    # Split on "/" outside classes and escapes, so "[a/b]" is caught as an error
    # in the class rather than silently split.
    parts: list[str] = []
    current: list[str] = []
    i = 0
    in_class = False
    class_start = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            if pattern[i + 1] == "/":
                raise GlobError(pattern, "'/' cannot be escaped")
            current.append(pattern[i : i + 2])
            i += 2
            continue
        if in_class:
            if ch == "/":
                raise GlobError(pattern, "a character class cannot match '/'")
            if ch == "]" and i > class_start:
                in_class = False
        elif ch == "[":
            in_class = True
            # A "]" right after "[" or "[!" is a member, not the end.
            class_start = i + 1
            if i + 1 < len(pattern) and pattern[i + 1] in "!^":
                class_start = i + 2
            current.append(ch)
            i += 1
            continue
        elif ch == "/":
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def compile_glob(pattern: str) -> Glob:
    """Compile ``pattern``; raise :class:`GlobError` with the reason if invalid."""
    if not isinstance(pattern, str):
        raise GlobError(pattern, "a pattern must be a string")
    if not pattern:
        raise GlobError(pattern, "empty pattern")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise GlobError(pattern, f"longer than {MAX_PATTERN_LENGTH} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in pattern):
        raise GlobError(pattern, "control character in pattern")
    if pattern.startswith("/"):
        raise GlobError(pattern, "patterns are relative to the repository root; drop the '/'")
    body = pattern
    directory = False
    if body.endswith("/") and not body.endswith("\\/"):
        body = body[:-1]
        directory = True
        if not body:
            raise GlobError(pattern, "empty pattern")
    raw_segments = _split_segments(body)
    if any(not seg for seg in raw_segments):
        raise GlobError(pattern, "empty path segment ('//')")
    segments = tuple(_compile_segment(pattern, seg) for seg in raw_segments)
    return Glob(pattern=pattern, segments=segments, directory=directory)


@lru_cache(maxsize=4096)
def _cached(pattern: str) -> Glob:
    return compile_glob(pattern)


def match_any(patterns: Iterable[str | Glob], path: str) -> bool:
    """True when any of ``patterns`` (strings or compiled globs) matches ``path``."""
    for pattern in patterns:
        glob = pattern if isinstance(pattern, Glob) else _cached(pattern)
        if glob.match(path):
            return True
    return False
