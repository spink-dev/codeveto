"""``codeveto explain RULE_ID``: one rule's metadata, rationale and hint.

An unknown ID exits 2 and suggests the closest known IDs.
"""

from __future__ import annotations

import argparse
import difflib

from codeveto import rules
from codeveto.cli import error_line, write_stdout
from codeveto.render import safe

__all__ = ["run"]


def _names(values: frozenset[str] | None, everything: str) -> str:
    return everything if values is None else ", ".join(sorted(values)) or "none"


def run(args: argparse.Namespace) -> int:
    registry = rules.load_rules()
    entry = registry.get(args.rule_id)
    if entry is None:
        close = difflib.get_close_matches(args.rule_id, sorted(registry.ids()), n=3)
        hint = f"; did you mean {', '.join(close)}?" if close else "; see codeveto rules"
        error_line(f"unknown rule {args.rule_id!r}{hint}")
        return 2
    meta = entry.meta
    lines = [
        f"{meta.id}  {meta.severity}",
        safe.text(meta.title),
        "",
        safe.text(meta.rationale),
        "",
        f"Hint: {safe.text(meta.hint)}",
        "",
        f"Pack:       {meta.pack}",
        f"Scope:      {meta.scope}",
        f"Languages:  {_names(meta.languages, 'all')}",
        f"Classes:    {_names(meta.classes, 'all text files')}",
        f"Tags:       {_names(meta.tags, 'none')}",
        f"Default:    {'enabled' if meta.default_enabled else 'off (enable in config)'}",
        f"Waivable:   {'no (SPEC 6.3)' if meta.non_waivable else 'yes'}",
        f"Introduced-only filter: {'on' if meta.introduced_only else 'off'}",
    ]
    write_stdout("\n".join(lines) + "\n")
    return 0
