"""``json.loads`` with a nesting limit, for text CodeVeto does not trust.

Up to Python 3.14 the C decoder raised ``RecursionError`` on deeply nested
input; from 3.15 it returns the structure, which then breaks recursive code
later on (``repr``, ``json.dumps``, tree walks) outside any handler. :func:`loads`
first counts ``[`` and ``{`` outside strings in one linear pass and refuses a
document nested deeper than :data:`MAX_DEPTH` with a
:class:`json.JSONDecodeError` (a ``ValueError``), the error invalid JSON
raises, so every caller keeps its invalid-JSON path on every Python version.
"""

from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["MAX_DEPTH", "check_depth", "loads"]

MAX_DEPTH = 512

_STRUCTURAL = re.compile(r'["\[\]{}]')
# The rest of a string after its opening quote, up to (not including) the closing one.
_STRING_BODY = re.compile(r'[^"\\]*(?:\\.[^"\\]*)*', re.DOTALL)


def check_depth(text: str, limit: int = MAX_DEPTH) -> None:
    """Raise :class:`json.JSONDecodeError` when ``text`` nests deeper than ``limit``.

    Brackets inside strings (escaped quotes included) do not count. Malformed
    input (an unterminated string, unbalanced brackets) is left to the parser.
    """
    depth = 0
    pos = 0
    end = len(text)
    while pos < end:
        m = _STRUCTURAL.search(text, pos)
        if m is None:
            return
        c, at = m.group(), m.start()
        if c == '"':
            body = _STRING_BODY.match(text, at + 1)  # always matches (possibly empty)
            close = body.end() if body else at + 1
            if close >= end or text[close] != '"':
                return  # unterminated: the parser reports it
            pos = close + 1
            continue
        if c in "[{":
            depth += 1
            if depth > limit:
                raise json.JSONDecodeError(f"nested deeper than {limit} levels", text, at)
        elif depth:
            depth -= 1
        pos = at + 1


def loads(text: str, **kwargs: Any) -> Any:
    """:func:`json.loads` of ``text`` (with the caller's hooks) after :func:`check_depth`."""
    check_depth(text)
    return json.loads(text, **kwargs)
