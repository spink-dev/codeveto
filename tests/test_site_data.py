"""scripts/site_data.py: the website's generated data (SPEC 12 "Data")."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from codeveto import redact
from codeveto.engine import DefaultPolicy, review
from codeveto.rules import load_rules
from codeveto.rules.base import Change, Example
from codeveto.rules.examples import example_changeset

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "site_data.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("site_data", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sd = _load()


def _run(out: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--out", str(out), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def _outputs(tmp: Path) -> tuple[dict[str, bytes], dict[str, bytes]]:
    runs = []
    for name in ("first", "second"):
        out = tmp / name
        proc = _run(out)
        assert proc.returncode == 0, proc.stderr
        runs.append({p.name: p.read_bytes() for p in sorted(out.iterdir())})
    return runs[0], runs[1]


@pytest.fixture(scope="module")
def outputs(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, bytes], dict[str, bytes]]:
    return _outputs(tmp_path_factory.mktemp("site-data"))


@pytest.fixture(scope="module")
def rules_json(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> dict[str, Any]:
    return json.loads(outputs[0]["rules.json"])


@pytest.fixture(scope="module")
def demo_json(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> dict[str, Any]:
    return json.loads(outputs[0]["demo.json"])


def test_two_runs_are_byte_identical(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> None:
    first, second = outputs
    assert sorted(first) == ["demo.json", "rules.json"]
    assert first == second


def test_rules_cover_every_registered_rule(rules_json: dict[str, Any]) -> None:
    registry = load_rules()
    ids = [r["id"] for r in rules_json["rules"]]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(registry.ids())
    assert rules_json["total"] == len(registry)
    for data in rules_json["rules"]:
        meta = registry.get(data["id"]).meta
        assert data["severity"] == str(meta.severity)
        assert data["non_waivable"] is meta.non_waivable
        assert data["default_enabled"] is meta.default_enabled
        kinds = [e["kind"] for e in data["examples"]]
        assert kinds.count("bad") >= 2 and kinds.count("good") >= 2, data["id"]


def test_pack_counts_add_up(rules_json: dict[str, Any]) -> None:
    packs = {p["name"]: p for p in rules_json["packs"]}
    assert set(packs) == {r["pack"] for r in rules_json["rules"]}
    assert sum(p["total"] for p in packs.values()) == rules_json["total"]
    for name, pack in packs.items():
        members = [r for r in rules_json["rules"] if r["pack"] == name]
        assert pack["total"] == len(members) == sum(pack["counts"].values())
    assert sum(rules_json["counts"].values()) == rules_json["total"]


def test_bad_examples_mark_their_hits(rules_json: dict[str, Any]) -> None:
    for data in rules_json["rules"]:
        for example in data["examples"]:
            marked = any(
                f["file_hit"] or any(ln["hit"] for ln in f["lines"]) for f in example["files"]
            )
            assert marked is (example["kind"] == "bad"), data["id"]


def _site_lines(rules_json: dict[str, Any]) -> list[tuple[str, str]]:
    return [
        (f["path"], "\n".join(ln["text"] for ln in f["lines"]) + "\n")
        for data in rules_json["rules"]
        for example in data["examples"]
        for f in example["files"]
        if f["lines"]
    ]


def test_no_secret_reaches_the_site(rules_json: dict[str, Any]) -> None:
    # Review every rendered example file again: no rule may find a secret in it.
    registry = load_rules()
    policy = DefaultPolicy(all_rules=True)
    found: set[str] = set()
    with sd._capture_secrets(found):
        for path, text in _site_lines(rules_json):
            example = Example(kind="good", files={path: Change(new=text)})
            review(example_changeset(example), registry=registry, policy=policy)
    leaked = sorted(v for v in found if redact.MARKER not in v)
    assert not leaked
    for _, text in _site_lines(rules_json):
        for match in sd._TOKEN_SHAPES.finditer(text):
            assert sd._ONE_CHAR.fullmatch(match[0][-16:]), match[0]


def test_redaction_hides_every_secret_and_token_shape() -> None:
    assert sd.display('key = "abc123secret"', ["abc123secret"]) == f'key = "{redact.MARKER}"'
    shaped = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    assert sd.display(f"TOKEN = {shaped}", []) == f"TOKEN = {redact.MARKER}"
    # Placeholders are hidden too: scanners flag the shape, not the value.
    placeholder = "gh" + "p_" + "x" * 36
    assert sd.display(placeholder, []) == redact.MARKER
    webhook = "https://hooks.slack" + ".com/services/" + "T0000/B0000/" + "0" * 24
    assert sd.display(webhook, []) == redact.MARKER
    bidi = "a" + chr(0x202E) + "b\tc"
    assert sd.display(bidi, []) == "a\\u202eb c"  # tab to the next stop, escape visible


def test_demo_is_a_real_review(demo_json: dict[str, Any]) -> None:
    lines = demo_json["lines"]
    assert lines[0] == {"kind": "command", "text": "codeveto review --base main"}
    assert lines[1]["kind"] == "meta" and lines[1]["text"].startswith("codeveto ")
    assert lines[-1]["kind"] == "verdict" and lines[-1]["label"] == "VETOED"
    assert demo_json["exitCode"] == 1
    blocking = [ln["rule"] for ln in lines if ln["kind"] == "finding" and ln["severity"] == "error"]
    assert sorted(blocking) == [
        "agent/reviewer-directive",
        "ci/untrusted-checkout",
        "security/sql-interpolation",
    ]
    assert lines[-1]["text"].startswith("3 blocking findings")


def test_check_reports_stale_files(tmp_path: Path) -> None:
    outputs = {"demo.json": '{"a": 1}\n', "rules.json": '{"b": 2}\n'}
    (tmp_path / "demo.json").write_text('{"a": 1}\n', encoding="utf-8")
    (tmp_path / "rules.json").write_text('{"b": 3}\n', encoding="utf-8")
    problems = sd.check(outputs, tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("rules.json: 2 changed lines")
    (tmp_path / "rules.json").write_text('{"b": 2}\n', encoding="utf-8")
    assert sd.check(outputs, tmp_path) == []


def test_check_mode_passes_on_fresh_output(
    outputs: tuple[dict[str, bytes], dict[str, bytes]], tmp_path: Path
) -> None:
    for name, content in outputs[0].items():
        (tmp_path / name).write_bytes(content)
    proc = _run(tmp_path, "--check")
    assert proc.returncode == 0, proc.stderr
    (tmp_path / "demo.json").write_text("{}\n", encoding="utf-8")
    proc = _run(tmp_path, "--check")
    assert proc.returncode == 1
    assert "demo.json" in proc.stderr


def test_generated_files_hold_no_token_shapes() -> None:
    # Secret scanners such as GitHub push protection flag the shape of a
    # credential, so not even a zero-filled sample may reach the website data.
    for name in ("rules.json", "demo.json"):
        text = (sd.DATA / name).read_text("utf-8")
        assert not sd._TOKEN_SHAPES.search(text), name
