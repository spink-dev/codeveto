"""``codeveto mcp``: the stdio MCP server (SPEC 10.1); see :mod:`codeveto.integrations.mcp`.

The repository, revision flags and trust anchor are resolved once, here, and
reported on stderr; stdout then carries only protocol messages until the
client closes stdin (exit 0). A usage error, or a revision or anchor that
cannot be resolved, exits 2 before anything is served.
"""

from __future__ import annotations

import argparse

from codeveto.cli import error_line
from codeveto.integrations import mcp
from codeveto.render import safe

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    try:
        binding = mcp.bind(args)
    except mcp.BindError as exc:
        error_line(f"usage: {exc}")
        return 2
    error_line(f"mcp: serving {safe.text(binding.repo, 500)}: {binding.describe()}")
    for note in binding.anchor_notes:
        error_line(f"mcp: note: {note}")
    return mcp.serve(binding)
