"""The MCP server's door to the harness AI layer (SPEC 9.4 harness, 10.1).

``get_ai_packets`` and ``submit_ai_review`` call
``codeveto.ai.harness.build_packets`` and ``verify_responses`` through this
module only, so the server does not depend on the AI layer's internals and
works in a build without it: when ``codeveto.ai.harness`` (or one of the two
functions) cannot be imported, :class:`AIUnavailable` carries
:data:`AI_UNAVAILABLE` and the tool answers with that error.

Both functions receive the revision bound at server launch as keyword
arguments (see :meth:`codeveto.integrations.mcp.Binding.revision`), never
anything taken from a tool call except the responses document itself.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from types import ModuleType
from typing import Any

__all__ = ["AI_UNAVAILABLE", "AIUnavailable", "build_packets", "verify_responses"]

AI_UNAVAILABLE = "AI layer not available in this build"


class AIUnavailable(Exception):
    """The harness AI layer is not part of this build."""

    def __init__(self) -> None:
        super().__init__(AI_UNAVAILABLE)


def _harness() -> ModuleType:
    try:
        return importlib.import_module("codeveto.ai.harness")
    except ImportError as exc:
        raise AIUnavailable() from exc


def _function(name: str) -> Callable[..., Any]:
    function = getattr(_harness(), name, None)
    if not callable(function):
        raise AIUnavailable()
    return function  # type: ignore[no-any-return]


def build_packets(revision: Mapping[str, Any]) -> Any:
    """Packets for the bound revision (harness step 1)."""
    return _function("build_packets")(**revision)


def verify_responses(revision: Mapping[str, Any], responses: Mapping[str, Any]) -> Any:
    """Verify the harness's responses against freshly built packets (harness step 2)."""
    return _function("verify_responses")(**revision, responses=responses)
