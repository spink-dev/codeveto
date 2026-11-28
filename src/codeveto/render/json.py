"""``--format json``: the JSON report v1 exactly as :mod:`codeveto.report` builds it.

Keys keep the report's order, and the document ends with a newline. Text is
written as UTF-8; every character :mod:`codeveto.render.safe` treats as unsafe
(C1 controls, bidi and other format characters, line separators, lone
surrogates) is written as a ``\\uXXXX`` escape, so the data a JSON reader sees
is unchanged while a terminal showing the raw file sees nothing hidden.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from codeveto.render import RenderOptions, safe

__all__ = ["render"]


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """The report as indented JSON (``options`` do not apply: never coloured or truncated)."""
    return safe.json_text(json.dumps(report, indent=2, ensure_ascii=False)) + "\n"
