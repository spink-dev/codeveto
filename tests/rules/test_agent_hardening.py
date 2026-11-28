"""Bypasses of the agent pack found by the phase G probe, and their near misses.

Hidden characters are built with ``chr()`` and the instructions and flags the
pack reports from fragments, as in the examples module.
"""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()

BYPASS = "bypass" + "Permissions"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(
    rule: str, path: str, new: str | None, old: str | None = None
) -> list[tuple[int | None, str, str]]:
    result = _review(FileChange.from_texts(path, old, new))
    failures = [i for i in result.issues if i.kind in ("rule-error", "rule-hits")]
    assert not failures, failures
    return [
        (f.line, f.side.value, f.severity.value)
        for f in result.findings
        if f.rule == f"agent/{rule}"
    ]


# --- Paths match whatever their case ---------------------------------------------------


@pytest.mark.parametrize(
    ("path", "rule"),
    [
        ("claude.md", "instructions-changed"),
        ("Agents.md", "instructions-changed"),
        ("docs/Claude.MD", "instructions-changed"),
        (".Claude/settings.json", "tool-config-changed"),
        (".VSCode/tasks.json", "tool-config-changed"),
    ],
)
def test_agent_paths_match_whatever_their_case(path: str, rule: str) -> None:
    assert _hits(rule, path, "x = 1\n") == [(None, "new", "warning")]


def test_settings_in_a_differently_cased_folder_are_read() -> None:
    text = f'{{"permissions": {{"defaultMode": "{BYPASS}"}}}}\n'
    assert _hits("auto-approve-enabled", ".Claude/settings.json", text) == [(1, "new", "error")]
    assert _hits("auto-approve-enabled", ".claude/Settings.Local.json", text) == [
        (1, "new", "error")
    ]
