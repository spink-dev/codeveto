"""Validate a release tag and extract its notes from CHANGELOG.md.

Usage:
    uv run python scripts/release_notes.py --tag vX.Y.Z [--check-only] [--output FILE]

Checks, in order:
  1. the tag matches ``^v\\d+\\.\\d+\\.\\d+$``;
  2. the tag equals ``v`` + ``__version__`` parsed (not imported) from
     ``src/codeveto/__init__.py``;
  3. ``action.yml`` exists and every ``uses:`` in it is pinned to a full commit SHA
     (``owner/repo@<40 hex>``; local ``./`` actions are allowed);
  4. ``CHANGELOG.md`` has a non-empty ``## [X.Y.Z] - YYYY-MM-DD`` section.

The action runs from its own source at the commit a workflow pins, so it has no
version input to keep in step with ``__version__``.

The notes (the section body) are written to ``--output`` or stdout, unless
``--check-only`` is given. Exit status is 0 on success and 1 on any failure.
Standard library only.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
HEADING_RE = re.compile(r"^## \[(?P<version>[^\]]+)\](?P<rest>.*)$")
DATED_REST_RE = re.compile(r"^ - \d{4}-\d{2}-\d{2}\s*$")
LINK_REF_RE = re.compile(r"^\[[^\]]+\]:\s*\S+")
DEFAULT_ROOT = Path(__file__).resolve().parent.parent


class ReleaseError(Exception):
    """A release precondition failed."""


def tag_version(tag: str) -> str:
    match = TAG_RE.fullmatch(tag)
    if match is None:
        raise ReleaseError(f"tag {tag!r} does not match ^v<major>.<minor>.<patch>$")
    return match.group(1)


def read_package_version(init_file: Path) -> str:
    try:
        tree = ast.parse(init_file.read_text(encoding="utf-8"), filename=str(init_file))
    except (OSError, SyntaxError) as exc:
        raise ReleaseError(f"cannot read {init_file}: {exc}") from exc
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "__version__"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    raise ReleaseError(f"no __version__ = '<string>' assignment in {init_file}")


USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<value>[^#]*?)\s*(?:#.*)?$")
PINNED_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def check_action_pins(action_file: Path) -> list[str]:
    """Every ``uses:`` value of ``action_file``; raises if one is not pinned by full SHA."""
    try:
        lines = action_file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ReleaseError(f"cannot read {action_file.name}: {exc}") from exc
    uses: list[str] = []
    for number, line in enumerate(lines, 1):
        match = USES_RE.match(line)
        if match is None:
            continue
        value = match.group("value").strip("'\"")
        if not (value.startswith("./") or PINNED_RE.fullmatch(value)):
            raise ReleaseError(
                f"{action_file.name}:{number}: {value!r} is not pinned to a full commit SHA"
            )
        uses.append(value)
    return uses


def extract_section(changelog: Path, version: str) -> str:
    try:
        lines = changelog.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ReleaseError(f"cannot read {changelog}: {exc}") from exc
    start = None
    for index, line in enumerate(lines):
        match = HEADING_RE.match(line)
        if match and match.group("version") == version:
            if not DATED_REST_RE.match(match.group("rest")):
                raise ReleaseError(
                    f"{changelog.name}: heading {line.strip()!r} must read "
                    f"'## [{version}] - YYYY-MM-DD'"
                )
            start = index + 1
            break
    if start is None:
        raise ReleaseError(f"{changelog.name}: no '## [{version}] - YYYY-MM-DD' section")
    body: list[str] = []
    for line in lines[start:]:
        if line.startswith("## ") or LINK_REF_RE.match(line):
            break
        body.append(line)
    notes = "\n".join(body).strip()
    has_content = any(
        stripped and not stripped.startswith("#") for stripped in (line.strip() for line in body)
    )
    if not has_content:
        raise ReleaseError(f"{changelog.name}: section [{version}] is empty")
    return notes + "\n"


def run(tag: str, root: Path) -> tuple[str, list[str]]:
    """Validate everything and return (notes, informational messages)."""
    messages: list[str] = []
    version = tag_version(tag)
    package_version = read_package_version(root / "src" / "codeveto" / "__init__.py")
    if version != package_version:
        raise ReleaseError(
            f"tag {tag} does not match __version__ {package_version!r} "
            f"(expected tag v{package_version})"
        )
    action_file = root / "action.yml"
    if not action_file.is_file():
        raise ReleaseError("action.yml not found")
    uses = check_action_pins(action_file)
    messages.append(f"action.yml pins {len(uses)} action(s) by full commit SHA")
    notes = extract_section(root / "CHANGELOG.md", version)
    return notes, messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True, help="release tag, e.g. v0.1.0")
    parser.add_argument("--check-only", action="store_true", help="validate, write nothing")
    parser.add_argument("--output", type=Path, help="write notes here instead of stdout")
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="repository root (default: this repo)"
    )
    args = parser.parse_args(argv)
    try:
        notes, messages = run(args.tag, args.root)
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for message in messages:
        print(message, file=sys.stderr)
    if args.check_only:
        print(f"ok: {args.tag} is releasable", file=sys.stderr)
    elif args.output is not None:
        args.output.write_text(notes, encoding="utf-8")
        print(f"ok: wrote notes for {args.tag} to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
