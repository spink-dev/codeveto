"""Glob intersection for SPEC 6.3 protected paths (``codeveto._globoverlap``)."""

from __future__ import annotations

import itertools
import random

import pytest

from codeveto._globoverlap import overlap
from codeveto.globs import GlobError, compile_glob

# Pattern pieces over the characters "a", "." and "*"; paths also use "z", which no
# pattern names.
_ATOMS = ("a", ".", "*", "?", "[a]", "[!a]", "[.-a]", "\\a", "\\*")


def _segment(rng: random.Random) -> str:
    if rng.random() < 0.2:
        return "**"
    atoms: list[str] = []
    for _ in range(rng.randint(1, 2)):
        atom = rng.choice(_ATOMS)
        if atom == "*" and atoms and atoms[-1] == "*":
            atom = "a"
        atoms.append(atom)
    return "".join(atoms)


def _pattern(rng: random.Random, max_segments: int) -> str | None:
    text = "/".join(_segment(rng) for _ in range(rng.randint(1, max_segments)))
    if rng.random() < 0.2:
        text += "/"
    try:
        compile_glob(text)
    except GlobError:
        return None
    return text


def _patterns(seed: int, count: int, max_segments: int) -> list[str]:
    rng = random.Random(seed)  # noqa: S311 - deterministic test data
    out: list[str] = []
    while len(out) < count:
        pattern = _pattern(rng, max_segments)
        if pattern is not None:
            out.append(pattern)
    return out


_NAMES = [
    "".join(chars)
    for size in (1, 2)
    for chars in itertools.product("a.z*", repeat=size)
    if "".join(chars) not in (".", "..")
]
_PATHS = [
    "/".join(parts) for depth in (1, 2, 3) for parts in itertools.product(_NAMES, repeat=depth)
]


def _literal(path: str) -> str:
    return "".join("\\" + ch if ch in "\\*?[" else ch for ch in path)


def test_matches_exactly_what_the_glob_matches() -> None:
    rng = random.Random(7)  # noqa: S311 - deterministic test data
    for pattern in _patterns(1, 300, 3):
        glob = compile_glob(pattern)
        for path in rng.sample(_PATHS, 40):
            assert (overlap(pattern, _literal(path)) is not None) == glob.match(path), (
                pattern,
                path,
            )


def test_overlap_is_exact_on_small_patterns() -> None:
    patterns = _patterns(2, 60, 2)
    for first, second in itertools.combinations(patterns, 2):
        witness = overlap(first, second)
        one, two = compile_glob(first), compile_glob(second)
        if witness is not None:
            assert one.match(witness) and two.match(witness), (first, second, witness)
            assert overlap(second, first) is not None
        else:
            assert not any(one.match(p) and two.match(p) for p in _PATHS), (first, second)


def test_fresh_wildcards_only_restrict() -> None:
    patterns = _patterns(3, 80, 3)
    for first, second in itertools.combinations(patterns, 2):
        fresh = overlap(first, second, fresh=True)
        real = overlap(first, second)
        if fresh is not None:
            assert real is not None
            assert compile_glob(first).match(fresh) and compile_glob(second).match(fresh)
        if "*" not in first.replace("\\*", "") and not first.endswith("/"):
            assert (fresh is None) == (real is None), (first, second)


@pytest.mark.parametrize(
    ("pattern", "other", "fresh", "witness"),
    [
        (".github/workflows/release.yml", ".github/workflows/*.y*ml", False, None),
        (".github/workflows/*.yaml", ".github/workflows/*.y*ml", False, ".github/workflows/.yaml"),
        ("docs/", "docs/CODEOWNERS", False, "docs/CODEOWNERS"),
        ("a/**/b", "**/b/c/**", False, "a/b/c/b"),
        ("[!a]*", "a", False, ""),
        ("tests/fixtures/**", "**/CLAUDE.md", False, "tests/fixtures/CLAUDE.md"),
        ("tests/fixtures/**", "**/CLAUDE.md", True, ""),
        ("tests/fixtures/", "**/.claude/**", True, ""),
        ("src/vendor/certs/*", "**/.mcp.json", True, ""),
        ("testdata/keys/*.pem", "**/action.y*ml", True, ""),
        ("docs/*.md", "**/CLAUDE.md", True, ""),
        ("docs/CLAUDE.md", "**/CLAUDE.md", True, "docs/CLAUDE.md"),
        ("docs/CLA?DE.md", "**/CLAUDE.md", True, "docs/CLAUDE.md"),
        ("x/**/.claude/y", "**/.claude/**", True, "x/.claude/y"),
        ("x/*/AGENTS.md", "**/AGENTS.md", True, "x/x/AGENTS.md"),
        ("a\\*", "a*", False, "a*"),
        ("[]]x", "**/]*", False, "]x"),
    ],
)
def test_examples(pattern: str, other: str, fresh: bool, witness: str | None) -> None:
    got = overlap(pattern, other, fresh=fresh)
    if witness == "":
        assert got is None
    elif witness is None:
        assert got == pattern
    else:
        assert got == witness


def test_invalid_patterns_raise() -> None:
    with pytest.raises(GlobError):
        overlap("a/**b", "a")
    with pytest.raises(GlobError):
        overlap("a", "[a")
