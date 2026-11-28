"""``codeveto publish``: publish a report to a forge (SPEC 10.4, 10.5). Stub until C3."""

from __future__ import annotations

import argparse

from codeveto.cli import error_line

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Not implemented yet: say so and exit 2 (incomplete), never 0 or 1."""
    error_line("publish: not implemented yet")
    return 2
