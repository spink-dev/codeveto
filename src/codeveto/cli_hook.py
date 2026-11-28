"""``codeveto hook``: install or remove the Git hooks (SPEC 10.2). Stub until C2."""

from __future__ import annotations

import argparse

from codeveto.cli import error_line

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Not implemented yet: say so and exit 2 (incomplete), never 0 or 1."""
    error_line("hook: not implemented yet")
    return 2
