"""``codeveto mcp``: the stdio MCP server (SPEC 10.1). Stub until C2."""

from __future__ import annotations

import argparse

from codeveto.cli import error_line

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Not implemented yet: say so and exit 2 (incomplete), never 0 or 1."""
    error_line("mcp: not implemented yet")
    return 2
