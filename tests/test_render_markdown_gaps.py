"""Markdown summary paths the golden tests leave out: other review modes, the
problem and note caps, issues with paths and the AI note.

Every untrusted value (paths, messages, AI provider and model names) must stay
inside a code span with mentions broken, and a long list must say how much it
left out instead of silently ending.
"""

from __future__ import annotations

from typing import Any

import pytest
from reportdata import spec_example_report

from codeveto.render import markdown

ZWNJ = chr(0x200C)


def _incomplete() -> dict[str, Any]:
    data = spec_example_report()
    data["findings"] = []
    data["summary"].update(errors=0, blocking=0)
    data["verdict"], data["exit_code"] = "incomplete", 2
    return data


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ({"mode": "commit", "base": "1" * 40, "head": "2" * 40}, "`1111111`..`2222222`"),
        ({"mode": "commit", "base": None, "head": "2" * 40}, "empty..`2222222`"),
        ({"mode": "staged", "base": "3" * 40}, "`3333333`..index"),
        ({"mode": "staged", "base": None}, "empty..index"),
        ({"mode": "worktree", "anchor": "4" * 40}, "`4444444`..worktree"),
        ({"mode": "range", "base": "5" * 40, "merge_base": None, "head": "6" * 40}, "`5555555`.."),
    ],
)
def test_compared_line_for_every_mode(target: dict[str, Any], expected: str) -> None:
    data = spec_example_report()
    data["target"] = {**data["target"], **target}
    assert expected in markdown.summary(data)


def test_issues_with_paths_explain_their_coverage_once() -> None:
    data = _incomplete()
    data["coverage"].append({"path": "@team/x.py", "status": "partial", "reason": "rule failed"})
    data["issues"].append(
        {
            "kind": "rule-error",
            "message": "rule raised ValueError #12",
            "path": "@team/x.py",
            "rule": "demo/x",
            "incomplete": True,
        }
    )
    out = markdown.summary(data)
    assert f"- `@{ZWNJ}team/x.py`: `rule raised ValueError #{ZWNJ}12`" in out
    # The issue already explains the file; its coverage entry is not listed again.
    assert out.count(f"@{ZWNJ}team/x.py") == 1
    assert "@team" not in out and "#12" not in out


def test_coverage_gap_without_a_reason_still_shows() -> None:
    data = _incomplete()
    data["coverage"].append({"path": "x.bin", "status": "skipped", "reason": ""})
    assert "- `x.bin`: skipped (`no reason given`)" in markdown.summary(data)


def test_problem_list_is_capped_and_counted() -> None:
    data = _incomplete()
    extra = markdown.MAX_PROBLEMS + 7
    data["coverage"] += [
        {"path": f"f{n}.py", "status": "skipped", "reason": "limit"} for n in range(extra)
    ]
    out = markdown.summary(data)
    listed = [line for line in out.splitlines() if line.startswith("- `f")]
    assert len(listed) == markdown.MAX_PROBLEMS
    assert "- 7 more not shown" in out


def test_note_list_is_capped_and_counted() -> None:
    data = _incomplete()
    data["config_notes"] = [f"note {n}" for n in range(markdown.MAX_PROBLEMS + 3)]
    out = markdown.summary(data)
    assert "- 3 more not shown" in out
    assert "- `note 0`" in out and f"- `note {markdown.MAX_PROBLEMS}`" not in out


def test_advisory_issue_with_path_and_proposed_ignores_are_notes() -> None:
    data = _incomplete()
    data["issues"].append(
        {"kind": "file", "message": "advisory", "path": "a.py", "rule": None, "incomplete": False}
    )
    data["proposed_ignores"] = [{}, {}]
    out = markdown.summary(data)
    notes = out.split("**Notes**", 1)[1]
    assert "- `a.py`: `advisory`" in notes
    assert "- 2 proposed ignores not applied" in notes


def test_ai_note_keeps_provider_and_model_in_code() -> None:
    data = spec_example_report()
    data["ai"] = {
        **(data.get("ai") or {}),
        "status": "partial",
        "provider": "claude",
        "model": "@evil <img src=x> [x](http://e)",
        "verified": 2,
        "rejected": 1,
    }
    out = markdown.summary(data)
    line = next(line for line in out.splitlines() if line.startswith("- AI pass"))
    assert line.startswith("- AI pass `partial` · provider `claude` · model `")
    assert f"@{ZWNJ}evil" in line and "@evil" not in line
    assert line.endswith("· 2 verified, 1 rejected")
    # Off: no AI note at all.
    data["ai"]["status"] = "off"
    assert "AI pass" not in markdown.summary(data)
