"""``codeveto rules [--format text|json] [--pack NAME]``: list the registered rules.

Text: one rule per line, ``<id>  <severity>  <title>``, aligned, with
``(off by default)`` and ``(non-waivable)`` marks, then a count. JSON: an
object ``{"rules": [...]}`` with every rule's metadata, sorted by ID. Shows
the rules as shipped; configuration does not apply here.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from codeveto import __version__, rules
from codeveto.cli import error_line, write_stdout
from codeveto.render import safe
from codeveto.rules.base import RuleMeta

__all__ = ["meta_dict", "run"]


def _sorted(values: frozenset[str] | None) -> list[str] | None:
    return None if values is None else sorted(values)


def meta_dict(meta: RuleMeta) -> dict[str, Any]:
    """A rule's metadata as JSON-ready data."""
    return {
        "id": meta.id,
        "pack": meta.pack,
        "severity": str(meta.severity),
        "title": meta.title,
        "scope": str(meta.scope),
        "languages": _sorted(meta.languages),
        "classes": _sorted(meta.classes),
        "kinds": sorted(str(k) for k in meta.kinds),
        "introduced_only": meta.introduced_only,
        "default_enabled": meta.default_enabled,
        "non_waivable": meta.non_waivable,
        "tags": sorted(meta.tags),
        "rationale": meta.rationale,
        "hint": meta.hint,
    }


def run(args: argparse.Namespace) -> int:
    registry = rules.load_rules()
    selected = registry.all() if args.pack is None else registry.by_pack(args.pack)
    if args.pack is not None and not selected:
        packs = ", ".join(sorted({r.meta.pack for r in registry.all()}))
        error_line(f"unknown pack {args.pack!r} (packs: {packs})")
        return 2
    if args.format == "json":
        data = {
            "tool": {"name": "codeveto", "version": __version__},
            "rules": [meta_dict(r.meta) for r in selected],
        }
        write_stdout(safe.json_text(json.dumps(data, indent=2, ensure_ascii=False)) + "\n")
        return 0
    width = max((len(r.id) for r in selected), default=0)
    lines: list[str] = []
    for entry in selected:
        meta = entry.meta
        marks = "".join(
            mark
            for mark, on in (
                (" (off by default)", not meta.default_enabled),
                (" (non-waivable)", meta.non_waivable),
            )
            if on
        )
        title = safe.text(meta.title)
        lines.append(f"{safe.text(meta.id):<{width}}  {meta.severity!s:<7}  {title}{marks}")
    packs = len({r.meta.pack for r in selected})
    lines += ["", f"{len(selected)} rules in {packs} {'pack' if packs == 1 else 'packs'}"]
    write_stdout("\n".join(lines) + "\n")
    return 0
