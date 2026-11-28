"""``--format sarif``: SARIF 2.1.0 output (stub until task C3)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from codeveto.render import RenderOptions

__all__ = ["render"]


def render(report: Mapping[str, Any], options: RenderOptions) -> str:
    """Not available yet: the CLI reports this as exit code 2."""
    raise NotImplementedError("--format sarif is not implemented yet")
