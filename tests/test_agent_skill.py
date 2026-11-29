"""``skills/codeveto/``: the agent skill stays in step with the CLI and the rules."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from codeveto.cli import build_parser
from codeveto.rules import load_rules

SKILL_DIR = Path(__file__).resolve().parent.parent / "skills" / "codeveto"
SKILL = SKILL_DIR / "SKILL.md"
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
FENCE = re.compile(r"^(`{3,}|~{3,})[^\n]*\n(.*?)^\1[ \t]*$", re.MULTILINE | re.DOTALL)
SPAN = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
# The CI check's name, not a command line.
CHECK_NAME = "codeveto / review"
LINK = re.compile(r"\]\(([^)\s]+)\)")
# A rule ID as `<pack>/<kebab-name>`, inside a code span or a code block.
RULE_ID = re.compile(r"(?<![\w./-])([a-z0-9]+/[a-z0-9]+(?:-[a-z0-9]+)*)(?![\w./-])")


def _files() -> list[Path]:
    return sorted(SKILL_DIR.rglob("*.md"))


def _frontmatter(text: str) -> dict[str, str]:
    assert text.startswith("---\n"), "SKILL.md must start with YAML frontmatter"
    block, sep, _ = text[4:].partition("\n---\n")
    assert sep, "the frontmatter is not closed"
    fields: dict[str, str] = {}
    for line in block.splitlines():
        key, colon, value = line.partition(":")
        assert colon and key == key.strip() and key, f"unexpected frontmatter line: {line!r}"
        assert key not in fields, f"duplicate frontmatter key {key!r}"
        fields[key] = value.strip()
    return fields


def _code(text: str) -> list[str]:
    """Every code block body and every inline code span outside code blocks."""
    blocks = [m.group(2) for m in FENCE.finditer(text)]
    prose = FENCE.sub("", text)
    return blocks + SPAN.findall(prose)


def _commands() -> list[tuple[str, str]]:
    found = []
    for path in _files():
        for chunk in _code(path.read_text(encoding="utf-8")):
            for line in chunk.splitlines():
                line = line.strip()
                if line.startswith("codeveto ") and line != CHECK_NAME:
                    found.append((path.name, line))
    return found


def test_frontmatter_names_the_folder_and_describes_the_skill() -> None:
    fields = _frontmatter(SKILL.read_text(encoding="utf-8"))
    assert set(fields) == {"name", "description"}
    assert fields["name"] == SKILL_DIR.name
    assert NAME.fullmatch(fields["name"])
    description = fields["description"]
    assert description
    assert len(description) < 1024
    # A plain YAML scalar: no quoting or block syntax that a strict loader could read differently.
    assert not description.startswith(("'", '"', "|", ">"))
    assert ": " not in description and " #" not in description


def test_every_command_parses_with_the_real_cli_parser() -> None:
    commands = _commands()
    assert len(commands) >= 5, "the skill should show the commands it teaches"
    parser = build_parser()
    for name, line in commands:
        argv = shlex.split(line, comments=True)[1:]
        try:
            parser.parse_args(argv)
        except SystemExit as exc:  # argparse reports a bad command line by exiting
            pytest.fail(f"{name}: {line!r} does not parse (exit {exc.code})")


def test_every_rule_id_exists() -> None:
    known = load_rules().ids()
    named = set()
    for path in _files():
        for chunk in _code(path.read_text(encoding="utf-8")):
            named.update(RULE_ID.findall(chunk))
    assert "agent/reviewer-directive" in named
    assert sorted(named - known) == []


def test_every_relative_link_exists() -> None:
    for path in _files():
        for target in LINK.findall(path.read_text(encoding="utf-8")):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            resolved = (path.parent / target.split("#")[0]).resolve()
            assert resolved.is_file(), f"{path.name} links to missing {target}"
            assert resolved.is_relative_to(SKILL_DIR), f"{path.name} links outside the skill"
