"""``codeveto packets``: write AI review packets for a harness (SPEC 9.1). Stub until C1."""

from __future__ import annotations

import argparse

from codeveto.cli import error_line

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Not implemented yet: say so and exit 2 (incomplete), never 0 or 1."""
    error_line("packets: not implemented yet")
    return 2
