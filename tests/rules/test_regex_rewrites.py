"""Linear rewrites of rule regexes match exactly what the old forms matched.

Each rule regex that let two adjacent unbounded repeats split one run between
them (``\\s*\\(?\\s*``) was rewritten into a linear form (``\\s*(?:\\(\\s*)?``).
For every string made of up to ``LENGTH`` tokens from a small alphabet that
covers the pattern's literals and the characters around the rewrite, the old
and the shipped pattern must agree on ``match``, ``fullmatch``, ``search`` and
``finditer``: the same spans and the same groups.
"""

from __future__ import annotations

import importlib
import itertools
import re

import pytest

LENGTH = 5
"""Tokens per string in the suite; the rewrites were also run once at 7."""


def _resolve(name: str) -> re.Pattern[str]:
    """``security._WW_NEW[0].regex`` -> that compiled pattern."""
    module_name, _, path = name.partition(".")
    value: object = importlib.import_module(f"codeveto.rules.{module_name}")
    for part in re.findall(r"\.?(\w+)|\[(\d+)\]", "." + path):
        attr, index = part
        value = getattr(value, attr) if attr else value[int(index)]  # type: ignore[index]
    assert isinstance(value, re.Pattern)
    return value


def _results(pattern: re.Pattern[str], text: str) -> tuple[object, ...]:
    def one(m: re.Match[str] | None) -> object:
        return None if m is None else (m.span(), m.groups())

    return (
        one(pattern.match(text)),
        one(pattern.fullmatch(text)),
        one(pattern.search(text)),
        tuple(one(m) for m in pattern.finditer(text)),
    )


def differences(old: str, name: str, tokens: list[str], length: int) -> list[str]:
    """Strings of up to ``length`` tokens on which old and new disagree."""
    new = _resolve(name)
    old_pattern = re.compile(old, new.flags)
    seen: set[str] = set()
    bad = []
    for size in range(length + 1):
        for parts in itertools.product(tokens, repeat=size):
            text = "".join(parts)
            if text in seen:
                continue
            seen.add(text)
            if _results(old_pattern, text) != _results(new, text):
                bad.append(text)
    return bad


CASES = [
    (
        "agent._BARE_BASH",
        r"(?<![\w(])Bash(?:\(\s*\*?\s*\))?(?=[\s,\"'\]]|$)",
        ["Bash", "(", ")", "*", " ", "\n", "x"],
    ),
    (
        "agent._CLAUDE_ALL_BASH",
        r"Bash(?:\(\s*(?::?\*|\*:\*|\*\*)?\s*\))?",
        ["Bash", "(", ")", "*", ":", " ", "\t"],
    ),
    (
        "rust._ALLOW",
        r"#[ \t]*!?[ \t]*\[[ \t]*allow[ \t]*\(",
        ["#", "!", "[", " ", "\t", "allow", "("],
    ),
]


@pytest.mark.parametrize(("name", "old", "tokens"), CASES, ids=[case[0] for case in CASES])
def test_rewrite_matches_like_the_old_pattern(name: str, old: str, tokens: list[str]) -> None:
    assert differences(old, name, tokens, LENGTH) == []
