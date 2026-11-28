"""Rule regexes have no nested unbounded quantifiers (SPEC 5.3).

Every compiled pattern at module level of a pack module is parsed, and an
unbounded repeat (``*``, ``+``, ``{n,}``) inside another unbounded repeat is
rejected: such patterns can backtrack exponentially on hostile input.
"""

from __future__ import annotations

import importlib
import re
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser as sre_parse  # type: ignore[attr-defined]

import pytest

from codeveto.rules import pack_names

_REPEATS = {sre.MAX_REPEAT, sre.MIN_REPEAT, getattr(sre, "POSSESSIVE_REPEAT", sre.MAX_REPEAT)}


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


def _patterns() -> list[tuple[str, str, re.Pattern[str] | re.Pattern[bytes]]]:
    found = []
    for pack in pack_names():
        module = importlib.import_module(f"codeveto.rules.{pack}")
        for name, value in sorted(vars(module).items()):
            if isinstance(value, re.Pattern):
                found.append((pack, name, value))
    return found


def test_rule_regexes_are_bounded() -> None:
    nested = [
        f"{pack}.{name}"
        for pack, name, pattern in _patterns()
        if nested_unbounded(pattern.pattern, pattern.flags & ~re.UNICODE)
    ]
    assert not nested, f"rule regexes nest unbounded quantifiers: {nested}"
