"""Rule and core regexes have no nested unbounded quantifiers (SPEC 5.3).

Every compiled pattern of a pack module, and of every ``codeveto`` module
outside ``codeveto.rules`` (at module level, or inside a module-level
container or dataclass) is parsed, and an unbounded repeat
(``*``, ``+``, ``{n,}``) inside another unbounded repeat is rejected: such
patterns can backtrack exponentially on hostile input.

Two unbounded repeats next to each other that can split one run of
characters between them (``\\s*&?\\s*``) are rejected too: they backtrack
quadratically from one start position, cubically under ``search``. A
possessive repeat (``\\s*+``) never gives characters back, so it cannot split
a run with the repeat after it.
"""

from __future__ import annotations

import dataclasses
import importlib
import pkgutil
import re
import sys
import time
from re import _compiler as sre_compile  # type: ignore[attr-defined]
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser as sre_parse  # type: ignore[attr-defined]

import pytest

import codeveto
from codeveto.rules import pack_names

_POSSESSIVE = getattr(sre, "POSSESSIVE_REPEAT", None)
_REPEATS = {sre.MAX_REPEAT, sre.MIN_REPEAT, _POSSESSIVE or sre.MAX_REPEAT}


def nested_unbounded(pattern: str | bytes, flags: int = 0) -> bool:
    """Does ``pattern`` hold an unbounded repeat inside another one?"""

    def walk(parsed: object, inside: bool) -> bool:
        for op, av in parsed:  # type: ignore[attr-defined]
            if op in _REPEATS:
                _, high, sub = av
                unbounded = high == sre.MAXREPEAT
                if unbounded and inside:
                    return True
                if walk(sub, inside or unbounded):
                    return True
            elif op is sre.SUBPATTERN:
                if walk(av[-1], inside):
                    return True
            elif op is sre.BRANCH:
                if any(walk(branch, inside) for branch in av[1]):
                    return True
            elif op in (sre.ASSERT, sre.ASSERT_NOT):
                if walk(av[1], inside):
                    return True
            elif op is sre.GROUPREF_EXISTS:
                if any(walk(branch, inside) for branch in av[1:] if branch is not None):
                    return True
            elif op is getattr(sre, "ATOMIC_GROUP", None) and walk(av, inside):
                return True
        return False

    return walk(sre_parse.parse(pattern, flags), False)


@pytest.mark.parametrize(
    ("pattern", "nested"),
    [
        (r"(a+)+", True),
        (r"(?:\s*\w+)*x", True),
        (r"(?:a|b+)*", True),
        (r"(?=(a*)*)", True),
        (r"a+b+", False),
        (r"(?:ab){0,8}c*", False),
        (r'"(?:[^"\\]|\\.)*"', False),
        (r"(?:\w{1,20})+", False),
    ],
)
def test_checker(pattern: str, nested: bool) -> None:
    assert nested_unbounded(pattern) is nested


# Every character a pattern can be asked about, so that an overlap test by
# search is exact for the engine's own classes, case folding and DOTALL.
_STR_UNIVERSE = "".join(map(chr, range(0x110000)))
_BYTES_UNIVERSE = bytes(range(256))
_SINGLE = {sre.LITERAL, sre.NOT_LITERAL, sre.IN, sre.ANY, sre.CATEGORY}


@dataclasses.dataclass
class _Chars:
    """A union of single-character atoms, each with its effective flags."""

    atoms: list[tuple[int, tuple[object, object]]] = dataclasses.field(default_factory=list)
    unknown: bool = False  # could be any character

    def __or__(self, other: _Chars) -> _Chars:
        return _Chars(self.atoms + other.atoms, self.unknown or other.unknown)

    def empty(self) -> bool:
        return not self.atoms and not self.unknown


@dataclasses.dataclass
class _Info:
    """What a parsed element consumes, and its unbounded repeats at each end."""

    nullable: bool
    first: _Chars
    last: _Chars
    chars: _Chars
    heads: list[tuple[_Chars, _Chars, _Chars]]  # (chars, first, last) per repeat
    tails: list[tuple[_Chars, _Chars, _Chars]]


def _empty_info(nullable: bool = True, chars: _Chars | None = None) -> _Info:
    chars = chars or _Chars()
    return _Info(nullable, chars, chars, chars, [], [])


_OVERLAPS: dict[str, bool] = {}


def _overlap(a: _Chars, b: _Chars, base: int, is_bytes: bool) -> bool:
    """Can a character of ``a`` also be one of ``b``?"""
    if a.empty() or b.empty():
        return False
    if a.unknown or b.unknown:
        return True
    state = sre_parse.State()
    state.flags = base

    def alternation(chars: _Chars) -> sre_parse.SubPattern:
        branches = [
            sre_parse.SubPattern(
                state,
                [
                    (
                        sre.SUBPATTERN,
                        (None, flags & ~base, base & ~flags, sre_parse.SubPattern(state, [atom])),
                    )
                ],
            )
            for flags, atom in chars.atoms
        ]
        return sre_parse.SubPattern(state, [(sre.BRANCH, (None, branches))])

    # (?=a)b: one character both sides match, found anywhere in the universe.
    both = sre_parse.SubPattern(state, [(sre.ASSERT, (1, alternation(a))), *alternation(b)])
    key = repr((both.data, base, is_bytes))
    if key not in _OVERLAPS:
        universe = _BYTES_UNIVERSE if is_bytes else _STR_UNIVERSE
        _OVERLAPS[key] = sre_compile.compile(both, base).search(universe) is not None
    return _OVERLAPS[key]


def adjacent_unbounded(pattern: str | bytes, flags: int = 0) -> bool:
    """Can two unbounded repeats next to each other split one run between them?

    They can when only nullable elements (optional items, nullable repeats,
    lookarounds, anchors) stand between them and the second one's first
    characters and the first one's last characters overlap the other's
    characters. Anything the walk cannot tell is assumed to overlap.
    """
    parsed = sre_parse.parse(pattern, flags)
    base = parsed.state.flags
    is_bytes = isinstance(pattern, bytes)
    found: list[bool] = []
    groups: dict[int, _Info] = {}

    def splits(tail: tuple[_Chars, _Chars, _Chars], head: tuple[_Chars, _Chars, _Chars]) -> bool:
        chars_a, _, last_a = tail
        chars_b, first_b, _ = head
        return _overlap(chars_a, first_b, base, is_bytes) and _overlap(
            last_a, chars_b, base, is_bytes
        )

    def check(
        tails: list[tuple[_Chars, _Chars, _Chars]], heads: list[tuple[_Chars, _Chars, _Chars]]
    ) -> None:
        if not found and any(splits(tail, head) for tail in tails for head in heads):
            found.append(True)

    def sequence(items: object, flags: int) -> _Info:
        info = _empty_info()
        open_tails: list[tuple[_Chars, _Chars, _Chars]] = []
        for op, av in items:  # type: ignore[attr-defined]
            part = element(op, av, flags)
            check(open_tails, part.heads)
            if info.nullable:
                info.first = info.first | part.first
                info.heads = info.heads + part.heads
            info.chars = info.chars | part.chars
            if part.nullable:
                info.last = info.last | part.last
                info.tails = info.tails + part.tails
                open_tails = open_tails + part.tails
            else:
                info.last = part.last
                info.tails = list(part.tails)
                open_tails = list(part.tails)
            info.nullable = info.nullable and part.nullable
        return info

    def element(op: object, av: object, flags: int) -> _Info:
        if op in _SINGLE:
            return _empty_info(False, _Chars([(flags, (op, av))]))
        if op in _REPEATS:
            low, high, sub = av  # type: ignore[misc]
            inner = sequence(sub, flags)
            info = _Info(low == 0 or inner.nullable, inner.first, inner.last, inner.chars, [], [])
            if high == sre.MAXREPEAT:
                rep = (inner.chars, inner.first, inner.last)
                info.heads, info.tails = [rep], [rep]
            else:
                if high >= 2:
                    check(inner.tails, inner.heads)
                info.heads, info.tails = inner.heads, inner.tails
            if op is _POSSESSIVE:
                info.tails = []  # gives nothing back to what follows
            return info
        if op is sre.SUBPATTERN:
            group, add, delete, sub = av  # type: ignore[misc]
            info = sequence(sub, sre_compile._combine_flags(flags, add, delete))
            if group is not None:
                groups[group] = info
            return info
        if op is sre.GROUPREF and av in groups:
            # A back reference matches one fixed string: no choice to split.
            known = groups[av]  # type: ignore[index]
            return _Info(known.nullable, known.first, known.last, known.chars, [], [])
        if op is getattr(sre, "ATOMIC_GROUP", None):
            return sequence(av, flags)
        if op is sre.BRANCH or op is sre.GROUPREF_EXISTS:
            branches = av[1] if op is sre.BRANCH else av[1:]  # type: ignore[index]
            parts = [sequence(b, flags) if b is not None else _empty_info() for b in branches]
            info = _empty_info(any(part.nullable for part in parts))
            for part in parts:
                info.first = info.first | part.first
                info.last = info.last | part.last
                info.chars = info.chars | part.chars
                info.heads = info.heads + part.heads
                info.tails = info.tails + part.tails
            return info
        if op in (sre.ASSERT, sre.ASSERT_NOT):
            sequence(av[1], flags)  # type: ignore[index]
            return _empty_info()
        if op is sre.AT:
            return _empty_info()
        # Back references and anything unknown: may be empty, may be anything.
        return _empty_info(True, _Chars(unknown=True))

    sequence(parsed, base)
    return bool(found)


@pytest.mark.parametrize(
    ("pattern", "adjacent"),
    [
        (r"\s*\s*", True),
        (r"\s*&?\s*", True),
        (r"\w+\s*\w+", True),
        (r".*?\s*x", True),
        (r"[a-z]+\w*", True),
        (r"chmod\s*\(?\s*", True),
        (r"\s*;?\s*\Z", True),
        (r"(?i)[A-Z]+[a-z]+", True),
        (r"(?s).*\n*", True),
        (r"\s*(?:\s*&)?", True),
        (r"(?:ab)+(?:ab)+", True),
        (r"(?:\s*,?){2}", True),
        (r"(\s*)\1\s*", True),
        (r"\s*\s*+", True),
        (r"\s*(?:&\s*)?", False),
        (r"\s*,\s*", False),
        (r"\d+\.\d+", False),
        (r"[A-Z]+[a-z]+", False),
        (r"\s*$", False),
        (r".*\n*", False),
        (r"[^\n]*\n+", False),
        (r"\s*+x\s*", False),
        (r"\s*+\s*", False),
        (r"[ \t]*+\w{0,9}[ \t]+", False),
        (r"(\w+)\s*\1\s*\(", False),
        (rb"[\x00-\x7f]+[\x80-\xff]+", False),
    ],
)
def test_adjacent_checker(pattern: str | bytes, adjacent: bool) -> None:
    assert adjacent_unbounded(pattern) is adjacent


Found = list[tuple[str, str, re.Pattern[str] | re.Pattern[bytes]]]


def _module_patterns(label: str, module: object, found: Found) -> None:
    """Add every compiled pattern of ``module`` (also in containers and dataclasses)."""

    def collect(name: str, value: object, depth: int) -> None:
        if isinstance(value, re.Pattern):
            found.append((label, name, value))
        elif depth < 4 and isinstance(value, dict):
            for key, item in value.items():
                collect(f"{name}[{key!r}]", item, depth + 1)
        elif depth < 4 and isinstance(value, (list, tuple, set, frozenset)):
            items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value
            for index, item in enumerate(items):
                collect(f"{name}[{index}]", item, depth + 1)
        elif depth < 4 and dataclasses.is_dataclass(value) and not isinstance(value, type):
            for item in dataclasses.fields(value):
                collect(f"{name}.{item.name}", getattr(value, item.name), depth + 1)

    for name, value in sorted(vars(module).items()):
        collect(name, value, 0)


def _patterns() -> Found:
    found: Found = []
    for pack in pack_names():
        _module_patterns(pack, importlib.import_module(f"codeveto.rules.{pack}"), found)
    return found


def _core_modules() -> list[str]:
    """Every ``codeveto`` module outside ``codeveto.rules`` (``__main__`` would run the CLI)."""
    return [
        info.name
        for info in pkgutil.walk_packages(codeveto.__path__, "codeveto.")
        if info.name != "codeveto.rules"
        and not info.name.startswith("codeveto.rules.")
        and info.name.rpartition(".")[2] != "__main__"
    ]


def _core_patterns() -> Found:
    """The patterns of the core modules; ones imported from ``codeveto.rules`` are not theirs."""
    found: Found = []
    for name in _core_modules():
        _module_patterns(name, importlib.import_module(name), found)
    rules: Found = []
    for name, module in sorted(sys.modules.items()):
        if module is not None and (name == "codeveto.rules" or name.startswith("codeveto.rules.")):
            _module_patterns(name, module, rules)
    imported = {id(pattern) for _, _, pattern in rules}
    return [entry for entry in found if id(entry[2]) not in imported]


# Core patterns the checks flag that are safe anyway, keyed by module and name.
# Keep this as small as possible: rewrite a pattern into a linear form instead
# whenever its input is not bounded.
_CORE_ALLOWED = {
    ("codeveto.git", "_REVISION"): (
        "GitRepo.resolve rejects a revision over 1024 characters before matching"
    ),
    ("codeveto.git", "_LFS_POINTER"): (
        "only matched on blobs of at most _LFS_MAX_BYTES (1024) bytes"
    ),
    # Lexer patterns: each iteration starts with a delimiter (a backslash or a
    # dot or comma) the inner repeat cannot consume, so iterations cannot split;
    # a lookahead rewrite is not trivially equivalent here and is left to review.
    ("codeveto.lexers", "_C_BLOCK_END"): "unrolled loop on a backslash; lexer, left to review",
    ("codeveto.lexers", "_C_SPLICES"): "unrolled loop on a backslash; lexer, left to review",
    ("codeveto.lexers", "_GSTRING_PATH"): "unrolled loop on a dot; lexer, left to review",
    ("codeveto.lexers", "_RB_LVAR_PATTERNS[1]"): "unrolled loop on a comma; lexer, left to review",
}


def _flagged(patterns: Found, check: object) -> list[str]:
    return [
        f"{module}.{name}"
        for module, name, pattern in patterns
        if check(pattern.pattern, pattern.flags & ~re.UNICODE)  # type: ignore[operator]
    ]


def test_rule_regexes_are_bounded() -> None:
    nested = _flagged(_patterns(), nested_unbounded)
    assert not nested, f"rule regexes nest unbounded quantifiers: {nested}"


def test_rule_regexes_do_not_split_runs() -> None:
    adjacent = _flagged(_patterns(), adjacent_unbounded)
    assert not adjacent, (
        f"rule regexes split one run between adjacent unbounded repeats: {adjacent}"
    )


def _core_unallowed() -> Found:
    return [entry for entry in _core_patterns() if entry[:2] not in _CORE_ALLOWED]


def test_core_scan_covers_the_core_modules() -> None:
    modules = {module for module, _, _ in _core_patterns()}
    for name in ("lexers", "statements", "languages", "yamlish", "engine", "git", "config"):
        assert f"codeveto.{name}" in modules
    assert any(module.startswith("codeveto.render") for module in modules)
    assert not any(module.startswith("codeveto.rules") for module in modules)


def test_core_regexes_are_bounded() -> None:
    nested = _flagged(_core_unallowed(), nested_unbounded)
    assert not nested, f"core regexes nest unbounded quantifiers: {nested}"


def test_core_regexes_do_not_split_runs() -> None:
    adjacent = _flagged(_core_unallowed(), adjacent_unbounded)
    assert not adjacent, (
        f"core regexes split one run between adjacent unbounded repeats: {adjacent}"
    )


def test_core_allow_list_is_needed() -> None:
    allowed = [entry for entry in _core_patterns() if entry[:2] in _CORE_ALLOWED]
    assert {entry[:2] for entry in allowed} == set(_CORE_ALLOWED)
    needed = set(_flagged(allowed, nested_unbounded)) | set(_flagged(allowed, adjacent_unbounded))
    assert needed == {f"{module}.{name}" for module, name in _CORE_ALLOWED}


@pytest.mark.parametrize(
    ("module", "name", "text"),
    [
        # was chmod\s*\(?\s*(...): quadratic from the one start after "chmod"
        ("security", "_WW_NEW", "chmod" + " " * 100_000 + "x"),
        # was \)\s*(?::...)?\s*(?:throws...)?\{: quadratic from every ")"
        ("security", "_FUNC_HEAD", ")" + " " * 100_000 + "x"),
    ],
)
def test_split_run_rewrites_are_linear(module: str, name: str, text: str) -> None:
    value = getattr(importlib.import_module(f"codeveto.rules.{module}"), name)
    pattern = value[0].regex if isinstance(value, tuple) else value
    start = time.perf_counter()
    assert pattern.search(text) is None
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize(
    "text",
    [
        # was [ \t]*(?P<rule>[^\s]{0,200})(?:[ \t]+--...)?: the blanks could split
        "codeveto-ignore" + " " * 100_000,
        "codeveto-ignore:" + " \t" * 50_000,
    ],
)
def test_ignore_comment_is_linear(text: str) -> None:
    from codeveto.engine import _IGNORE

    start = time.perf_counter()
    for _ in range(10):
        match = _IGNORE.match(text)
        assert match is not None
        assert match.group("rule") == ""
        assert match.group("reason") is None
        assert _IGNORE.search(text) is not None
    assert time.perf_counter() - start < 1.0
