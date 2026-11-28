"""Glob overlap for escaped class members and ranges, cross-checked by brute force.

The repository config may not path-ignore non-waivable rules on protected
paths; :func:`overlap` decides that. A class with an escaped member or an
escaped range end must be read exactly as :mod:`codeveto.globs` reads it, or a
pattern such as ``[\\.]github/**`` could slip past the check.
"""

from __future__ import annotations

import itertools
import random

import pytest

from codeveto._globoverlap import overlap
from codeveto.globs import GlobError, compile_glob


@pytest.mark.parametrize(
    ("pattern", "protected", "overlaps"),
    [
        ("[\\.]github/workflows/*.yml", ".github/workflows/*.yml", True),
        ("[+-\\.]github/**", ".github/**", True),  # "." inside an escaped range end
        ("[\\]]x/**", "]x/a", True),
        ("[a-\\c]x", "bx", True),
        ("[!\\.]github/**", ".github/**", False),
        ("[\\!a]x", "!x", True),
        ("[*]x", "**/x", False),
    ],
)
def test_escaped_classes(pattern: str, protected: str, overlaps: bool) -> None:
    witness = overlap(pattern, protected)
    assert (witness is not None) is overlaps
    if witness is not None:
        assert compile_glob(pattern).match(witness)
        assert compile_glob(protected).match(witness)


_PIECES = ["a", "b", ".", "*", "?", "**", "[ab]", "[!a]", "[\\.]", "[a-\\b]", "/"]
_ALPHABET = "ab."


def _random_pattern(rng: random.Random) -> str | None:
    text = "".join(rng.choice(_PIECES) for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.2:
        text += "/"
    try:
        compile_glob(text)
    except GlobError:
        return None
    return text


def _paths(max_len: int) -> list[str]:
    found = []
    for n in range(1, max_len + 1):
        for chars in itertools.product(_ALPHABET + "/", repeat=n):
            path = "".join(chars)
            parts = path.split("/")
            if all(parts):
                found.append(path)
    return found


PATHS = _paths(5)


def test_overlap_agrees_with_brute_force() -> None:
    rng = random.Random(20261128)  # noqa: S311 - reproducible fuzz input
    checked = 0
    while checked < 300:
        a, b = _random_pattern(rng), _random_pattern(rng)
        if a is None or b is None:
            continue
        checked += 1
        ga, gb = compile_glob(a), compile_glob(b)
        witness = overlap(a, b)
        if witness is not None:
            assert ga.match(witness) and gb.match(witness), (a, b, witness)
        common = next((p for p in PATHS if ga.match(p) and gb.match(p)), None)
        if common is not None:
            assert witness is not None, (a, b, common)
