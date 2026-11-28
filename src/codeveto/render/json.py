"""``--format json``: the JSON report v1 exactly as :mod:`codeveto.report` builds it.

Keys keep the report's order, and the document ends with a newline. Text is
written as UTF-8; every character :mod:`codeveto.render.safe` treats as unsafe
(C1 controls, bidi and other format characters, line separators, lone
surrogates) is written as a ``\\uXXXX`` escape, so the data a JSON reader sees
is unchanged while a terminal showing the raw file sees nothing hidden.

:func:`document` (shared with ``--format sarif``) also writes every ``##[``
as ``##\\u005b``: the same JSON value to every parser, but no line of the
output can hold a V1 workflow command (``##[cmd]``, which GitHub's runner and
act find anywhere in a line) when it reaches a CI job log. The ``::cmd::``
form needs ``::`` at the start of a (trimmed) line, and no line of the output
starts that way: indented lines start with whitespace and a JSON token, and
strings hold no raw line breaks (CR and LF are escaped by ``json.dumps``, the
other separators by :func:`codeveto.render.safe.json_text`).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from codeveto.render import RenderOptions, safe

__all__ = ["document", "render"]

_V1_COMMAND = "##["
_V1_DEFUSED = "##\\u005b"  # "##[" with the bracket as a JSON escape


def document(value: Any) -> str:
    """``value`` as indented JSON ending with a newline, unsafe characters and ``##[`` escaped.

    Outside strings a JSON document holds no ``#``, so every ``##[`` is
    inside a string, where ``\\u005b`` decodes to the same ``[``.
    """
    serialized = safe.json_text(json.dumps(value, indent=2, ensure_ascii=False))
    return serialized.replace(_V1_COMMAND, _V1_DEFUSED) + "\n"


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The report as indented JSON (``options`` do not apply: never coloured or truncated)."""
    return document(report)
