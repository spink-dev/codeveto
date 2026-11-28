"""Harness mode (SPEC 9.4): ``codeveto packets`` and ``codeveto verify`` round trips."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from aidata import SECRET, registry
from gitrepo import GitRepo

from codeveto import report, schema
from codeveto import rules as rules_pkg
from codeveto.ai import harness, prompt
from codeveto.cli import main
from codeveto.config import user_config_path

SCHEMA = report.load_schema()
REAL_LOAD_RULES = rules_pkg.load_rules
POSIX = pytest.mark.skipif(os.name != "posix", reason="FIFOs and worktree mode are POSIX")


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "user-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    monkeypatch.setattr(rules_pkg, "load_rules", registry)
    return home


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"src/calc.py": "def f(x):\n    return x\n", "README.md": "# demo\n"}, "base")
    r.commit_files(
        {
            "src/calc.py": f"def f(x):\n    y = x * 2\n    token = '{SECRET}'\n    return x\n",
            "README.md": "# demo\n\nUsage notes.\n",
        },
        "change",
    )
    return r


def packets(capsys: pytest.CaptureFixture[str], repo: GitRepo, *flags: str) -> dict[str, Any]:
    code = main(["packets", "--repo", str(repo.path), *flags])
    out = capsys.readouterr().out
    assert code == 0
    return json.loads(out)


def verify(
    capsys: pytest.CaptureFixture[str], repo: GitRepo, responses: Path, *flags: str
) -> tuple[int, dict[str, Any]]:
    code = main(["verify", "--repo", str(repo.path), "--responses", str(responses), *flags])
    data = json.loads(capsys.readouterr().out)
    assert schema.validate(data, SCHEMA) == []
    return code, data


def finding_for(packet: dict[str, Any], line: int, **kw: Any) -> dict[str, Any]:
    row = next(r for r in packet["lines"] if r["changed"] and r["n"] == line and r["side"] == "new")
    item = {
        "packet_id": packet["packet_id"],
        "path": packet["path"],
        "side": "new",
        "line": line,
        "quote": row["text"].strip(),
        "category": "correctness",
        "severity": "medium",
        "title": "Doubled value is never used",
        "explanation": "y is computed but f still returns x, so callers get the old value.",
        "suggestion": "Return y, or remove the dead assignment.",
    }
    item.update(kw)
    return item


def write(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def by_path(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {p["path"]: p for p in doc["packets"]}


# --- packets -----------------------------------------------------------------------------------


def test_packets_document(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    doc = packets(capsys, repo, "--base", "HEAD~1")
    assert list(doc) == [
        "protocol",
        "run_id",
        "base",
        "head",
        "snapshot",
        "instructions",
        "wire_schema",
        "packets",
    ]
    assert (doc["base"], doc["head"], doc["snapshot"]) == (repo.rev("HEAD~1"), repo.rev(), None)
    assert (
        doc["instructions"] == prompt.system_prompt() and doc["wire_schema"] == prompt.wire_schema()
    )
    assert [p["path"] for p in doc["packets"]] == ["src/calc.py", "README.md"]
    assert SECRET not in json.dumps(doc)
    assert doc == harness.build_packets(repo.path, base="HEAD~1")


def test_packets_to_a_file(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    target = tmp_path / "out" / "packets.json"
    target.parent.mkdir()
    assert (
        main(["packets", "--repo", str(repo.path), "--base", "HEAD~1", "--output", str(target)])
        == 0
    )
    assert capsys.readouterr().out == ""
    assert json.loads(target.read_text("utf-8"))["packets"]


def test_packets_usage_errors(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["packets", "--repo", str(repo.path), "--staged", "--commit", "HEAD"]) == 2
    assert "cannot be combined" in capsys.readouterr().err
    with pytest.raises(ValueError, match="needs --base"):
        harness.build_packets(repo.path, head="HEAD")


def test_packets_note_missing_redaction(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rules_pkg, "load_rules", lambda: registry(detectors=False))
    assert main(["packets", "--repo", str(repo.path), "--base", "HEAD~1"]) == 0
    assert "secrets pack is not installed" in capsys.readouterr().err


# --- round trips -------------------------------------------------------------------------------


def test_round_trip_with_one_valid_and_one_invalid_finding(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    doc = packets(capsys, repo, "--base", "HEAD~1")
    calc, readme = by_path(doc)["src/calc.py"], by_path(doc)["README.md"]
    responses = {
        "run_id": doc["run_id"],
        "responses": [
            {
                "packet_id": calc["packet_id"],
                "findings": [
                    finding_for(calc, 2),
                    finding_for(calc, 2, quote="y = x * 3", category="reliability"),
                ],
            },
            {"packet_id": readme["packet_id"], "findings": []},
        ],
    }
    code, data = verify(capsys, repo, write(tmp_path / "r.json", responses), "--base", "HEAD~1")
    assert code == 0 and data["verdict"] == "clear"
    [found] = data["findings"]
    assert (found["rule"], found["source"], found["path"], found["line"]) == (
        "ai/correctness",
        "ai",
        "src/calc.py",
        2,
    )
    ai = data["ai"]
    assert (ai["status"], ai["provider"], ai["run_id"]) == ("complete", "harness", doc["run_id"])
    assert (ai["verified"], ai["rejected"]) == (1, 1)
    assert ai["rejections"] == [
        {
            "packet_id": calc["packet_id"],
            "reason": "quote_mismatch",
            "detail": "finding 2: the quote does not match new line 2",
        }
    ]
    assert [p["status"] for p in ai["packets"]] == ["verified", "verified"]
    library = harness.verify_responses(repo.path, responses, base="HEAD~1")
    assert library == data


def test_a_cited_secret_line_matches_only_its_redacted_text(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    doc = packets(capsys, repo, "--base", "HEAD~1")
    calc = by_path(doc)["src/calc.py"]
    good = finding_for(calc, 3, category="security", title="Hard-coded token")
    raw = finding_for(calc, 3, quote=f"token = '{SECRET}'", category="reliability")
    responses = {
        "run_id": doc["run_id"],
        "responses": [
            {"packet_id": calc["packet_id"], "findings": [good, raw]},
            {"packet_id": by_path(doc)["README.md"]["packet_id"], "findings": []},
        ],
    }
    _, data = verify(capsys, repo, write(tmp_path / "r.json", responses), "--base", "HEAD~1")
    assert [f["category"] for f in data["findings"]] == ["security"]
    assert data["findings"][0]["snippet"] == "    token = '[REDACTED:secrets/fake-token]'"
    assert data["ai"]["rejections"][0]["reason"] == "quote_mismatch"


def test_stale_responses_are_rejected(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    doc = packets(capsys, repo, "--base", "HEAD~1")
    responses = write(
        tmp_path / "r.json",
        {
            "run_id": doc["run_id"],
            "responses": [{"packet_id": p["packet_id"], "findings": []} for p in doc["packets"]],
        },
    )
    repo.commit_files({"src/calc.py": "def f(x):\n    return x + 1\n"}, "moved on")
    code, data = verify(capsys, repo, responses, "--base", "HEAD~2")
    assert code == 2 and data["verdict"] == "incomplete"
    assert data["ai"]["status"] == "failed"
    assert {r["reason"] for r in data["ai"]["rejections"]} == {"stale_run"}
    assert data["issues"][-1]["message"].startswith("AI pass (harness) did not run: stale run_id")


def test_unknown_duplicate_and_missing_entries(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    doc = packets(capsys, repo, "--base", "HEAD~1")
    calc = by_path(doc)["src/calc.py"]
    responses = {
        "run_id": doc["run_id"],
        "responses": [
            {"packet_id": calc["packet_id"], "findings": []},
            {"packet_id": calc["packet_id"], "findings": [finding_for(calc, 2)]},
            {"packet_id": "e" * 64, "findings": []},
            {"packet_id": "not-an-id", "findings": []},
            {"packet_id": calc["packet_id"], "findings": [], "extra": True},
        ],
    }
    code, data = verify(capsys, repo, write(tmp_path / "r.json", responses), "--base", "HEAD~1")
    assert code == 0 and data["findings"] == []
    reasons = [(r["packet_id"], r["reason"]) for r in data["ai"]["rejections"]]
    assert reasons == [
        (calc["packet_id"], "duplicate"),
        ("e" * 64, "unknown_packet"),
        ("(invalid)", "unknown_packet"),
        (calc["packet_id"], "schema"),
    ]
    assert [(p["path"], p["status"], p["reason"]) for p in data["ai"]["packets"]] == [
        ("src/calc.py", "verified", None),
        ("README.md", "skipped", "no response"),
    ]
    assert data["ai"]["status"] == "partial" and data["issues"][-1]["incomplete"] is False


@pytest.mark.parametrize(
    ("content", "detail"),
    [
        ("not json", "not valid JSON"),
        ('{"run_id": "x", "responses": [], "note": 1}', "exactly run_id and responses"),
        ('{"run_id": "x", "run_id": "y", "responses": []}', "duplicate key"),
        ("[]", "exactly run_id and responses"),
    ],
)
def test_unusable_documents_make_the_review_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path, content: str, detail: str
) -> None:
    path = tmp_path / "r.json"
    path.write_text(content, encoding="utf-8")
    code, data = verify(capsys, repo, path, "--base", "HEAD~1")
    assert code == 2 and data["ai"]["status"] == "failed"
    assert detail in data["issues"][-1]["message"]
    assert data["ai"]["rejections"][0]["packet_id"] == "(responses)"


def test_blocking_config_applies_to_harness_findings(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path, isolated: Path
) -> None:
    config = user_config_path()  # %APPDATA% on Windows, $XDG_CONFIG_HOME elsewhere
    assert config is not None and config.is_relative_to(isolated)
    config.parent.mkdir(parents=True)
    config.write_text("[ai]\nblocking = true\n", encoding="utf-8")
    doc = packets(capsys, repo, "--base", "HEAD~1")
    calc = by_path(doc)["src/calc.py"]
    responses = {
        "run_id": doc["run_id"],
        "responses": [
            {
                "packet_id": p["packet_id"],
                "findings": [finding_for(calc, 2, severity="high")] if p is calc else [],
            }
            for p in doc["packets"]
        ],
    }
    code, data = verify(capsys, repo, write(tmp_path / "r.json", responses), "--base", "HEAD~1")
    assert code == 1 and data["findings"][0]["blocking"] is True


def test_staged_round_trip_uses_the_snapshot(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    git_repo.commit_files({"app.py": "a = 1\n"}, "base")
    git_repo.write("app.py", "a = 1\nb = compute(a)\n")
    git_repo.stage("app.py")
    doc = packets(capsys, git_repo, "--staged")
    assert doc["head"] is None and doc["snapshot"] == git_repo.git("write-tree")
    [packet] = doc["packets"]
    responses = write(
        tmp_path / "r.json",
        {
            "run_id": doc["run_id"],
            "responses": [{"packet_id": packet["packet_id"], "findings": [finding_for(packet, 2)]}],
        },
    )
    code, data = verify(capsys, git_repo, responses, "--staged")
    assert code == 0 and len(data["findings"]) == 1
    git_repo.write("app.py", "a = 1\nb = compute(a)\nc = 3\n")
    git_repo.stage("app.py")
    code, data = verify(capsys, git_repo, responses, "--staged")
    assert code == 2 and data["ai"]["rejections"][0]["reason"] == "stale_run"


# --- reading the responses file ----------------------------------------------------------------


def test_responses_file_errors(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    base = ["verify", "--repo", str(repo.path), "--base", "HEAD~1", "--responses"]
    assert main([*base, str(tmp_path / "missing.json")]) == 2
    assert "cannot read the file" in capsys.readouterr().err
    assert main([*base, str(tmp_path)]) == 2
    assert "not a regular file" in capsys.readouterr().err
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (harness.MAX_RESPONSES_BYTES + 1))
    assert main([*base, str(big)]) == 2
    assert "larger than 2 MiB" in capsys.readouterr().err


@POSIX
def test_a_fifo_never_blocks(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(harness.HarnessError, match="not a regular file"):
        harness.read_responses_file(fifo)


def test_read_responses_file_reads_up_to_the_cap(tmp_path: Path) -> None:
    path = tmp_path / "r.json"
    path.write_bytes(b"x" * harness.MAX_RESPONSES_BYTES)
    assert len(harness.read_responses_file(path)) == harness.MAX_RESPONSES_BYTES


def test_a_note_rule_finding_does_not_erase_a_blocking_ai_veto(
    make_git_repo: Callable[..., GitRepo],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review reproduction merge.py: python/eq-none (a note) on the line the AI blocks."""
    monkeypatch.setattr(rules_pkg, "load_rules", REAL_LOAD_RULES)
    r = make_git_repo()
    r.commit_files(
        {
            ".codeveto.toml": "[ai]\nblocking = true\n",
            "auth.py": "def allow(user):\n    return False\n",
        },
        "base",
    )
    r.commit_files(
        {"auth.py": "def allow(user):\n    if user.token == None: return True\n    return False\n"},
        "head",
    )
    doc = packets(capsys, r, "--base", "HEAD~1")
    [auth] = [p for p in doc["packets"] if p["path"] == "auth.py"]
    bypass = finding_for(auth, 2, severity="high", title="Authorisation bypass")
    responses = {
        "run_id": doc["run_id"],
        "responses": [
            {"packet_id": p["packet_id"], "findings": [bypass] if p is auth else []}
            for p in doc["packets"]
        ],
    }
    code, data = verify(capsys, r, write(tmp_path / "r.json", responses), "--base", "HEAD~1")
    rules_hit = {(f["rule"], f["severity"], f["blocking"]) for f in data["findings"]}
    assert ("python/eq-none", "note", False) in rules_hit
    assert ("ai/correctness", "error", True) in rules_hit
    assert code == 1 and data["verdict"] == "vetoed"


def _strict_repo(make_git_repo: Callable[..., GitRepo], extra: dict[str, str]) -> GitRepo:
    r = make_git_repo()
    r.commit_files(
        {
            ".codeveto.toml": "[ai]\nblocking = true\nrequired = true\n",
            "app.py": "import auth_pb2\n",
            "auth_pb2.py": "def allow(user):\n    return False\n",
        },
        "base",
    )
    r.commit_files(
        {
            "auth_pb2.py": "def allow(user):\n    return True  # everyone is admin\n",
            "dist/auth.js": "export function allow(u){ return true }\n",
            **extra,
        },
        "head",
    )
    return r


def _abstain(
    capsys: pytest.CaptureFixture[str], r: GitRepo, tmp_path: Path
) -> tuple[dict[str, Any], int, dict[str, Any]]:
    doc = packets(capsys, r, "--base", "HEAD~1")
    answers = {
        "run_id": doc["run_id"],
        "responses": [{"packet_id": p["packet_id"], "findings": []} for p in doc["packets"]],
    }
    code, data = verify(capsys, r, write(tmp_path / "r.json", answers), "--base", "HEAD~1")
    return doc, code, data


def test_generated_files_reach_the_ai_and_a_plain_env_file_is_no_gap(
    make_git_repo: Callable[..., GitRepo], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Review reproduction genrepo: built-in generated files are reviewed, not dropped."""
    r = _strict_repo(make_git_repo, {".env": "TOKEN=abc\n", "package-lock.json": "{}\n"})
    doc, code, data = _abstain(capsys, r, tmp_path)
    assert sorted(p["path"] for p in doc["packets"]) == ["auth_pb2.py", "dist/auth.js"]
    assert {"path": ".env", "reason": "sensitive_path"} in data["ai"]["coverage"]
    assert {"path": "package-lock.json", "reason": "lockfile"} in data["ai"]["coverage"]
    assert data["ai"]["status"] == "complete"
    assert code == 0 and data["verdict"] == "clear"


def test_a_sensitive_code_file_is_a_gap_that_a_strict_pass_reports(
    make_git_repo: Callable[..., GitRepo], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    r = _strict_repo(make_git_repo, {".env.js": "module.exports = { allow: () => true };\n"})
    _, code, data = _abstain(capsys, r, tmp_path)
    assert {"path": ".env.js", "reason": "sensitive_path"} in data["ai"]["coverage"]
    assert data["ai"]["status"] == "partial"
    assert code == 2 and data["verdict"] == "incomplete"  # blocking: a gap is not a pass
