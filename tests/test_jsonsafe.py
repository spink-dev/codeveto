"""The nesting limit in front of ``json.loads`` for untrusted text."""

from __future__ import annotations

import json

import pytest

from codeveto import jsonsafe
from codeveto.jsonsafe import MAX_DEPTH, check_depth


def _nested(depth: int, open_: str = "[", close: str = "]") -> str:
    return open_ * depth + close * depth


def test_the_limit_itself_parses_and_one_more_level_does_not() -> None:
    assert jsonsafe.loads(_nested(MAX_DEPTH)) is not None
    with pytest.raises(json.JSONDecodeError, match=f"deeper than {MAX_DEPTH}"):
        jsonsafe.loads(_nested(MAX_DEPTH + 1))
    objects = '{"a": ' * MAX_DEPTH + "1" + "}" * MAX_DEPTH
    assert jsonsafe.loads(objects) is not None
    with pytest.raises(ValueError):  # the error invalid JSON raises
        jsonsafe.loads('{"a": ' * (MAX_DEPTH + 1) + "1" + "}" * (MAX_DEPTH + 1))


def test_depth_is_nesting_not_the_number_of_brackets() -> None:
    check_depth("[" + ", ".join(["[1]"] * 10_000) + "]", limit=2)
    with pytest.raises(json.JSONDecodeError) as caught:
        check_depth('{"a": [1],\n "b": [[[1]]]}', limit=3)
    assert (caught.value.lineno, caught.value.colno) == (2, 9)


@pytest.mark.parametrize(
    "text",
    [
        '["[[[[[[", "{{{{{{"]',
        r'["\"[[[[[[", "\\", "x\"{{{{"]',
        r'{"k\\": "[[[[[[[", "[[[[[[[": 1}',
    ],
)
def test_brackets_inside_strings_do_not_count(text: str) -> None:
    check_depth(text, limit=2)
    assert jsonsafe.loads(text)


def test_malformed_text_is_left_to_the_parser() -> None:
    for text in ['["unterminated [[[[', '["trailing backslash\\', "]]]][", "[" * 10]:
        with pytest.raises(json.JSONDecodeError):
            jsonsafe.loads(text)
    with pytest.raises(json.JSONDecodeError, match="deeper"):
        jsonsafe.loads("]]" + "[" * (MAX_DEPTH + 1))


def test_hooks_pass_through() -> None:
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        return {k.upper(): v for k, v in items}

    assert jsonsafe.loads('{"a": 1}', object_pairs_hook=pairs) == {"A": 1}


def test_the_scan_is_linear() -> None:
    import time

    text = '["' + "\\\\" * 1_000_000 + '", ' + '"x", ' * 200_000 + "1]"
    started = time.perf_counter()
    check_depth(text)
    check_depth('"' + '\\"' * 1_000_000)  # one unterminated string
    assert time.perf_counter() - started < 2.0
