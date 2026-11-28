"""Output formats: a registry from ``--format`` name to renderer (SPEC 8).

Each format lives in its own module ``codeveto.render.<module>`` with a
function ``render(report, options) -> str`` that takes the JSON report v1
dict (:mod:`codeveto.report`) and returns the whole output. The registry
imports a module only when its format is used, so adding or finishing a
format touches only its own module: ``sarif``, ``markdown`` and ``github``
are stubs that raise :class:`NotImplementedError` until they land (C3), and
the CLI turns that into exit code 2 with a clear message.

Every renderer passes repository- and model-derived text through
:mod:`codeveto.render.safe`, and only renderers emit colour codes or markup.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = ["FORMATS", "RenderOptions", "Renderer", "get_renderer", "render"]


@dataclass(frozen=True, slots=True)
class RenderOptions:
    """How to draw a report.

    ``color``: emit ANSI colour (the CLI decides from ``--color``, the TTY and
    ``NO_COLOR``). ``unicode``: use the Unicode symbols (else the ASCII
    fallback). ``width``: truncate lines to this many columns (the CLI sets
    it only on a TTY), ``None`` for no truncation.
    """

    color: bool = False
    unicode: bool = True
    width: int | None = None


Renderer = Callable[[Mapping[str, Any], RenderOptions], str]

#: ``--format`` name → module under ``codeveto.render``.
_MODULES: dict[str, str] = {
    "text": "text",
    "json": "json",
    "sarif": "sarif",
    "markdown": "markdown",
    "github": "github",
    "agent": "agent",
}

FORMATS: tuple[str, ...] = tuple(_MODULES)
"""Every ``--format`` value, in the order the CLI lists them."""


def get_renderer(name: str) -> Renderer:
    """The renderer for ``--format name``; an unknown name raises ``KeyError``."""
    module = importlib.import_module(f"{__name__}.{_MODULES[name]}")
    return module.render  # type: ignore[no-any-return]


def render(name: str, report: Mapping[str, Any], options: RenderOptions | None = None) -> str:
    """Render ``report`` in format ``name`` (stubs raise ``NotImplementedError``)."""
    return get_renderer(name)(report, options or RenderOptions())
