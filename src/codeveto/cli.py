"""Command-line entry point for CodeVeto."""

from __future__ import annotations

import argparse

from codeveto import __version__

VERSION_STRING = f"codeveto {__version__}"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeveto",
        description="Strict, deterministic-first code review for Git changes.",
    )
    parser.add_argument("--version", action="version", version=VERSION_STRING)
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    subparsers.add_parser("version", help="print the CodeVeto version")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(VERSION_STRING)
        return 0
    parser.print_help()
    return 2
