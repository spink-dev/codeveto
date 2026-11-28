"""MCP server paths the main MCP tests leave out.

The child review can time out, fail to start, write no report, an oversized
or unreadable one, or one the agent renderer cannot read; each must end as a
tool error with exit 2 and no report, never as an empty (clean-looking)
result. Launch bindings must say plainly when no anchor could be fixed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from gitrepo import GitRepo

from codeveto.integrations import mcp
from codeveto.integrations.mcp import Binding, ReviewOutcome, Server


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "user-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))
    monkeypatch.delenv("CODEVETO_DEBUG", raising=False)


def _binding(repo: str, **overrides: Any) -> Binding:
    values: dict[str, Any] = {
        "repo": repo,
        "mode": "range",
        "anchor": "a" * 40,
        "anchor_source": "explicit",
        "base": "b" * 40,
        "head": "HEAD",
        "comparison": "direct",
    }
    values.update(overrides)
    return Binding(**values)


class _Child:
    """Stands in for ``subprocess.run``: writes ``report`` to the --output path."""

    def __init__(self, report: bytes | None, code: int = 0, stderr: bytes = b"") -> None:
        self.report = report
        self.code = code
        self.stderr = stderr
        self.argv: list[str] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        self.argv = argv
        kwargs["stderr"].write(self.stderr)
        output = next(a for a in argv if a.startswith("--output=")).split("=", 1)[1]
        if self.report is not None:
            Path(output).write_bytes(self.report)
        return subprocess.CompletedProcess(argv, self.code)


def _run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, child: Any) -> ReviewOutcome:
    monkeypatch.setattr(mcp.subprocess, "run", child)
    return mcp.run_review(_binding(str(tmp_path)), timeout=5)


def test_child_review_reads_its_report_and_maps_odd_exit_codes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    child = _Child(b'{"verdict": "vetoed"}', code=1)
    outcome = _run(monkeypatch, tmp_path, child)
    assert outcome == ReviewOutcome({"verdict": "vetoed"}, 1)
    assert child.argv[:5] == [sys.executable, "-I", "-m", "codeveto", "review"]
    assert "--ai=none" in child.argv and "--format=json" in child.argv
    assert f"--anchor={'a' * 40}" in child.argv
    assert _run(monkeypatch, tmp_path, _Child(b"{}", code=-9)).exit_code == 2


def test_child_review_timeout_is_a_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def slow(argv: list[str], **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    outcome = _run(monkeypatch, tmp_path, slow)
    assert outcome == ReviewOutcome(None, 2, "the review exceeded its time limit")


def test_child_review_that_cannot_start_is_a_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def missing(argv: list[str], **kwargs: Any) -> None:
        raise PermissionError("no exec")

    outcome = _run(monkeypatch, tmp_path, missing)
    assert outcome == ReviewOutcome(None, 2, "the review could not start (PermissionError)")


def test_child_review_without_a_report_passes_on_its_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    outcome = _run(monkeypatch, tmp_path, _Child(None, code=2, stderr=b"codeveto: git error\n"))
    assert outcome == ReviewOutcome(None, 2, "codeveto: git error")
    silent = _run(monkeypatch, tmp_path, _Child(None, code=0))
    # Even a "clear" exit without a report is a failure.
    assert silent == ReviewOutcome(None, 2, "the review exited 0")


def test_oversized_report_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(mcp, "MAX_REPORT", 10)
    outcome = _run(monkeypatch, tmp_path, _Child(b'{"verdict": "clear", "x": 1}'))
    assert outcome.report is None and outcome.exit_code == 2
    assert "exceeds the MCP size limit" in (outcome.error or "")


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff\xfe",
        b"{not json",
        b'{"a": 1, "a": 2}',
        b'{"a": NaN}',
        b"[" * 600 + b"]" * 600,
        b'["a report", "but a list"]',
        b'"text"',
    ],
)
def test_unreadable_report_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, raw: bytes
) -> None:
    outcome = _run(monkeypatch, tmp_path, _Child(raw))
    assert outcome == ReviewOutcome(None, 2, "the review wrote an unreadable report")


# --- tool results ---------------------------------------------------------------------


def _server(outcome: ReviewOutcome) -> Server:
    server = Server(_binding("/nowhere"), review=lambda binding: outcome)
    init = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {}},
    }
    assert "result" in server.handle(json.dumps(init).encode())
    return server


def _call(server: Server, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
    request = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params}
    return server.handle(json.dumps(request).encode())["result"]


def test_report_the_renderer_cannot_read_is_a_tool_error() -> None:
    result = _call(_server(ReviewOutcome({"verdict": "clear"}, 0)), "review")
    assert result["isError"] is True
    assert result["content"][0]["text"] == "the review wrote a report this server cannot read"


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    module = types.ModuleType("codeveto.ai.harness")
    monkeypatch.setitem(sys.modules, "codeveto.ai.harness", module)
    return module


def test_ai_layer_result_that_is_not_an_object_is_a_tool_error(
    harness: types.ModuleType,
) -> None:
    harness.build_packets = lambda repo, **kwargs: ["not", "an", "object"]  # type: ignore[attr-defined]
    result = _call(_server(ReviewOutcome(None, 2)), "get_ai_packets")
    assert result["isError"] is True
    assert result["content"][0]["text"] == "the AI layer returned an unexpected result"


def test_ai_layer_failure_is_a_sanitized_tool_error(harness: types.ModuleType) -> None:
    def failing(repo: str, **kwargs: Any) -> None:
        raise ValueError("bad \x1b[31mresponses")

    harness.build_packets = failing  # type: ignore[attr-defined]
    result = _call(_server(ReviewOutcome(None, 2)), "get_ai_packets")
    assert result["isError"] is True
    assert result["content"][0]["text"] == "get_ai_packets failed: bad \\x1b[31mresponses"


def test_verified_result_the_renderer_cannot_read_falls_back_to_json(
    harness: types.ModuleType,
) -> None:
    odd = {"verdict": "clear", "findings": [{"path": "a"}]}
    harness.verify_responses = lambda repo, responses, **kwargs: odd  # type: ignore[attr-defined]
    responses = {"run_id": "r", "responses": []}
    result = _call(_server(ReviewOutcome(None, 2)), "submit_ai_review", {"responses": responses})
    assert result["isError"] is False
    assert json.loads(result["content"][0]["text"]) == odd


# --- launch bindings --------------------------------------------------------------------


def test_describe_names_every_anchor_state() -> None:
    commit = Binding("/r", "commit", "a" * 40, "parent", commit="c" * 40)
    assert commit.describe() == (
        f"commit mode, commit {'c' * 40}, anchor {'a' * 40} (parent, fixed at server start)"
    )
    unborn = Binding("/r", "worktree", None, "unborn")
    assert unborn.describe() == "worktree mode, no anchor (HEAD had no commits at server start)"
    none = Binding("/r", "range", None, "none", base="b" * 40, head="x\x1b", comparison="direct")
    assert none.describe() == f"range mode, direct {'b' * 40}..x\\x1b, no anchor"


def _args(repo: Path, **flags: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "repo": str(repo),
        "base": None,
        "head": None,
        "comparison": None,
        "staged": False,
        "commit": None,
        "anchor": None,
    }
    values.update(flags)
    return argparse.Namespace(**values)


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "root")
    return r


def test_bind_commit_with_an_explicit_anchor(repo: GitRepo) -> None:
    root = repo.rev()
    tip = repo.commit_files({"a.txt": "a\n"}, "tip")
    binding = mcp.bind(_args(repo.path, commit="HEAD", anchor=root))
    assert (binding.mode, binding.commit, binding.anchor) == ("commit", tip, root)
    assert binding.anchor_source == "explicit"


def test_bind_range_without_a_unique_merge_base_has_no_anchor(repo: GitRepo) -> None:
    repo.git("checkout", "-q", "--orphan", "other")
    repo.commit_files({"b.txt": "b\n"}, "unrelated")
    binding = mcp.bind(_args(repo.path, base="main", head="other"))
    assert (binding.anchor, binding.anchor_source) == (None, "none")
    assert binding.anchor_notes == (
        "base and head have no unique merge base: every review will be incomplete",
    )
    assert not any(a.startswith("--anchor") for a in binding.review_args())


def test_bind_refuses_a_file_as_repository(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(mcp.BindError, match="existing directory"):
        mcp.bind(_args(path))
