"""Smoke test of ``scripts/precision.py`` (PLAN B10) on a fixed sample of the clean corpus.

The full precision runs need large local corpora; this keeps the script's
output shape, its determinism and the clean corpus's zero-error promise
checked in CI.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest
from gitrepo import GitRepo

from codeveto import engine
from codeveto.rules import load_rules

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "precision.py"
CLEAN = ROOT / "tests" / "corpus" / "clean"
SAMPLE = ("python", "js", "ci", "secrets")

TOP_KEYS = {
    "report_version",
    "codeveto_version",
    "python",
    "corpus",
    "size",
    "excluded",
    "verdicts",
    "coverage",
    "issues",
    "issue_rules",
    "totals",
    "packs",
    "rules",
    "errors",
    "reviews",
    "languages",
}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("precision", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


precision = _load()


def _run(*argv: str) -> None:
    assert precision.main(list(argv)) == 0


def _added(name: str, out: Path) -> dict:
    _run("added", str(CLEAN / name), "--name", name, "--out-dir", str(out))
    return json.loads((out / f"{name}.json").read_text("utf-8"))


@pytest.mark.parametrize("name", SAMPLE)
def test_clean_sample_has_the_report_shape_and_no_error(name: str, tmp_path: Path) -> None:
    report = _added(name, tmp_path)
    assert set(report) == TOP_KEYS
    assert report["corpus"]["mode"] == "added"
    files = [p for p in (CLEAN / name).rglob("*") if p.is_file()]
    assert report["size"]["files"] == len(files) and report["size"]["reviews"] == 1
    assert report["size"]["changed_lines"] > 0
    assert report["totals"]["errors"] == 0 and report["errors"] == []
    coverage = report["coverage"]
    assert coverage["checked"] + coverage["partial"] + coverage["skipped"] == len(files)
    registry = load_rules()
    enabled = [r.id for r in registry.all() if r.meta.default_enabled]
    assert [r["rule"] for r in report["rules"]] == enabled
    for rule in report["rules"]:
        assert set(rule) == {
            "rule",
            "pack",
            "severity",
            "scope",
            "findings",
            "by_severity",
            "files",
            "per_kloc",
        }
        assert rule["findings"] == sum(rule["by_severity"].values())
    assert sum(p["findings"] for p in report["packs"]) == report["totals"]["findings"]
    langs = report["languages"]
    assert sum(row["files"] for row in langs.values()) == len(files)
    assert sum(row["changed_lines"] for row in langs.values()) == report["size"]["changed_lines"]
    assert sum(row["partial"] for row in langs.values()) == coverage["partial"]
    found = sum(sum(row["findings"].values()) for row in langs.values())
    assert found == report["totals"]["findings"]
    for row in langs.values():
        assert sum(row["rules"].values()) == sum(row["findings"].values())
    assert not {"rule-error", "rule-hits", "rule-budget", "rule-timeout", "total-budget"} & set(
        report["issues"]
    )
    summary = (tmp_path / f"{name}.md").read_text("utf-8")
    assert summary.startswith(f"# Precision: {name}\n")


def test_output_is_deterministic_and_restores_the_finding_cap(tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    _added("python", first)
    _added("python", second)
    assert (first / "python.json").read_bytes() == (second / "python.json").read_bytes()
    assert (first / "python.md").read_bytes() == (second / "python.md").read_bytes()
    assert engine.MAX_FINDINGS == 500


def test_error_findings_are_listed_with_masked_text(tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    conflict = "x = 1\n<<<<<<< HEAD\ny = 2\n=======\ny = 3\n>>>>>>> topic\n"
    (tree / "app.py").write_text(conflict, encoding="utf-8")
    hidden = "x = 1\nif user == admin" + chr(0x202E) + ":\n    pass\n"
    (tree / "auth.py").write_text(hidden, encoding="utf-8")
    _run("added", str(tree), "--name", "tree", "--out-dir", str(tmp_path))
    report = json.loads((tmp_path / "tree.json").read_text("utf-8"))
    errors = {(e["rule"], e["language"], e["path"], e["line"]) for e in report["errors"]}
    assert ("hygiene/conflict-marker", "python", "app.py", 2) in errors
    assert report["languages"]["python"]["findings"]["error"] == len(report["errors"])
    texts = [e["text"] for e in report["errors"] if e["rule"] == "agent/hidden-unicode"]
    assert texts and all(chr(0x202E) not in t and "\\u202e" in t for t in texts)


def test_history_mode_reviews_each_commit(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path
) -> None:
    repo = make_git_repo()
    repo.commit_files({"src/a.py": "x = 1\n"}, "first")
    repo.commit_files({"src/a.py": "x = 1\ny = 2\n", "tests/corpus/b.py": "z = 3\n"}, "second")
    out = tmp_path / "out"
    _run(
        "history",
        str(repo.path),
        "--name",
        "hist",
        "--commits",
        "5",
        "--exclude",
        "tests/corpus/**",
        "--out-dir",
        str(out),
    )
    report = json.loads((out / "hist.json").read_text("utf-8"))
    assert report["corpus"]["commits"] == 2
    assert [r["changed_lines"] for r in report["reviews"]] == [2, 1]
    assert report["size"]["changed_lines"] == 2  # src/a.py: one line, then one more
    assert report["excluded"]["files"] == 1 and report["excluded"]["changed_lines"] == 1


def test_summary_merges_reports(tmp_path: Path) -> None:
    paths = []
    for name in ("python", "js"):
        _added(name, tmp_path)
        paths.append(str(tmp_path / f"{name}.json"))
    _run("summary", *paths, "--output", str(tmp_path / "all.md"))
    table = (tmp_path / "all.md").read_text("utf-8")
    assert "| python | added |" in table and "| js | added |" in table
    assert "| Rule | Severity | python | js | Per 1k lines |" in table
    assert "| Language | Files | Changed lines | Partial |" in table
    assert "\n| python | " in table and "\n| javascript | " in table
