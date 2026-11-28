"""``codeveto hook install|uninstall``: CodeVeto's Git hooks (SPEC 10.2).

See :mod:`codeveto.integrations.hooks`. Exit 0 when the hook was installed or
removed (or there was nothing to remove), 2 when it was refused; each step is
reported on stderr.
"""

from __future__ import annotations

import argparse

from codeveto.cli import error_line
from codeveto.integrations import hooks

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    name = "pre-commit" if args.pre_commit else "pre-push"
    repo = args.repo or "."
    try:
        if args.action == "install":
            messages = hooks.install(repo, name, force=args.force)
        else:
            messages = hooks.uninstall(repo, name)
    except hooks.HookError as exc:
        error_line(f"hook: {exc}")
        return 2
    for message in messages:
        error_line(f"hook: {message}")
    return 0
