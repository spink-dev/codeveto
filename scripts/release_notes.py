"""Validate a release tag and extract its notes from CHANGELOG.md.

Usage:
    uv run python scripts/release_notes.py --tag vX.Y.Z [--check-only] [--output FILE]

Checks, in order:
  1. the tag matches ``^v\\d+\\.\\d+\\.\\d+$``;
  2. the tag equals ``v`` + ``__version__`` parsed (not imported) from
     ``src/codeveto/__init__.py``;
  3. if ``action.yml`` exists, its ``inputs.version.default`` equals ``__version__``;
  4. ``CHANGELOG.md`` has a non-empty ``## [X.Y.Z] - YYYY-MM-DD`` section.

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


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _unquote(value: str) -> str:
    value = value.split(" #", 1)[0].strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def read_action_version_default(action_file: Path) -> str:
    """Return ``inputs.version.default`` from a block-style action.yml."""
    lines = action_file.read_text(encoding="utf-8").splitlines()
    i = 0
    n = len(lines)
    while i < n and not re.fullmatch(r"inputs:\s*(#.*)?", lines[i]):
        i += 1
    if i == n:
        raise ReleaseError(f"{action_file}: no top-level 'inputs:' block")
    i += 1
    version_indent = -1
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            indent = _indent(line)
            if indent == 0:
                break
            if version_indent < 0 and re.fullmatch(r"version:\s*(#.*)?", stripped):
                version_indent = indent
            elif version_indent >= 0:
                if indent <= version_indent:
                    break
                match = re.fullmatch(r"default:\s*(.*)", stripped)
                if match:
                    return _unquote(match.group(1))
        i += 1
    raise ReleaseError(f"{action_file}: no inputs.version.default found")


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
    if action_file.is_file():
        action_default = read_action_version_default(action_file)
        if action_default != package_version:
            raise ReleaseError(
                f"action.yml inputs.version.default {action_default!r} "
                f"does not match __version__ {package_version!r}"
            )
        messages.append(f"action.yml version default is {action_default}")
    else:
        messages.append("note: action.yml not found; skipped the action version check")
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
