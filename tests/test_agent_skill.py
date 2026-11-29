"""``skills/codeveto/``: the agent skill stays in step with the CLI, the rules and the docs."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from codeveto.ai.prompt import CATEGORIES
from codeveto.cli import build_parser
from codeveto.rules import load_rules

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / "skills" / "codeveto"
SKILL = SKILL_DIR / "SKILL.md"
REFERENCES = SKILL_DIR / "references"
FINDINGS = REFERENCES / "findings.md"
SETUP = REFERENCES / "setup.md"
AGENTS_DOC = ROOT / "site" / "src" / "content" / "docs" / "local-and-agents.md"
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
FENCE = re.compile(r"^(`{3,}|~{3,})([^\n]*)\n(.*?)^\1[ \t]*$", re.MULTILINE | re.DOTALL)
SPAN = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
# Fenced blocks with these info strings hold commands; the others hold output, config or data.
SHELL_FENCES = {"", "sh", "bash", "shell", "console"}
# The CI check's name, not a command line.
CHECK_NAME = "codeveto / review"
LINK = re.compile(r"\]\(([^)\s]+)\)")
# A rule ID as `<pack>/<kebab-name>`, inside a code span or a code block.
RULE_ID = re.compile(r"(?<![\w./-])([a-z0-9]+/[a-z0-9]+(?:-[a-z0-9]+)*)(?![\w./-])")
# Slash-separated names in code that are not rule IDs.
NOT_RULE_IDS = {"origin/main", "actions/checkout"}
# A row of a rule table: | `<rule-id>` | <severity> | ...
RULE_ROW = re.compile(r"^\| `([a-z0-9]+/[a-z0-9-]+)` \| (error|warning|note) \|", re.MULTILINE)
# Packs whose every rule findings.md lists in a table with its severity.
TABLED_PACKS = ("agent", "tests", "hygiene")
HOOK_SCRIPT = re.compile(r"```sh\n(#!/bin/sh\n# CodeVeto agent hook.*?)```\n", re.DOTALL)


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


def _code(text: str, *, commands_only: bool = False) -> list[str]:
    """Code block bodies and the inline code spans outside code blocks.

    With ``commands_only``, blocks tagged as output, config or data are left out.
    """
    blocks = [
        m.group(3)
        for m in FENCE.finditer(text)
        if not commands_only or m.group(2).strip() in SHELL_FENCES
    ]
    prose = FENCE.sub("", text)
    return blocks + SPAN.findall(prose)


def _commands() -> list[tuple[str, str]]:
    found = []
    for path in _files():
        for chunk in _code(path.read_text(encoding="utf-8"), commands_only=True):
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


def test_skill_body_stays_short_enough_to_load_whole() -> None:
    assert len(SKILL.read_text(encoding="utf-8").splitlines()) < 500


def test_every_command_parses_with_the_real_cli_parser() -> None:
    commands = _commands()
    assert len(commands) >= 20, "the skill should show the commands it teaches"
    parser = build_parser()
    for name, line in commands:
        argv = shlex.split(line, comments=True)[1:]
        try:
            parser.parse_args(argv)
        except SystemExit as exc:  # argparse reports a bad command line by exiting
            pytest.fail(f"{name}: {line!r} does not parse (exit {exc.code})")


def test_every_rule_id_exists() -> None:
    known = load_rules().ids() | {f"ai/{c}" for c in CATEGORIES}
    named = set()
    for path in _files():
        for chunk in _code(path.read_text(encoding="utf-8")):
            named.update(RULE_ID.findall(chunk))
    assert "agent/reviewer-directive" in named
    assert sorted(named - known - NOT_RULE_IDS) == []


def test_findings_reference_lists_every_process_rule_with_its_severity() -> None:
    listed = dict(RULE_ROW.findall(FINDINGS.read_text(encoding="utf-8")))
    catalogue = {
        r.meta.id: str(r.meta.severity) for r in load_rules().all() if r.meta.pack in TABLED_PACKS
    }
    assert sorted(set(catalogue) - set(listed)) == [], "rules missing from findings.md"
    wrong = {i: (listed[i], s) for i, s in catalogue.items() if listed[i] != s}
    assert wrong == {}, "findings.md severity differs from the catalogue"


def test_findings_reference_names_exactly_the_non_waivable_rules() -> None:
    text = FINDINGS.read_text(encoding="utf-8")
    section = text.split("## Non-waivable rules", 1)[1].split("\n## ", 1)[0]
    listed = set(re.findall(r"^\| `([^`]+)` \|", section, re.MULTILINE))
    assert listed == {r.meta.id for r in load_rules().all() if r.meta.non_waivable}


def test_setup_reference_carries_the_documented_agent_hook_script() -> None:
    documented = HOOK_SCRIPT.search(AGENTS_DOC.read_text(encoding="utf-8"))
    copied = HOOK_SCRIPT.search(SETUP.read_text(encoding="utf-8"))
    assert documented and copied
    assert copied.group(1) == documented.group(1)


def test_skill_links_every_reference() -> None:
    linked = {
        (SKILL.parent / target).resolve()
        for target in LINK.findall(SKILL.read_text(encoding="utf-8"))
    }
    for reference in sorted(REFERENCES.glob("*.md")):
        assert reference.resolve() in linked, f"SKILL.md does not link {reference.name}"


def test_every_relative_link_exists() -> None:
    for path in _files():
        for target in LINK.findall(path.read_text(encoding="utf-8")):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            resolved = (path.parent / target.split("#")[0]).resolve()
            assert resolved.is_file(), f"{path.name} links to missing {target}"
            assert resolved.is_relative_to(SKILL_DIR), f"{path.name} links outside the skill"
