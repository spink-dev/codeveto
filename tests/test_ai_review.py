"""``codeveto review --ai ...`` end to end with a fake provider (no SDK, no network)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from aidata import SECRET, FakeProvider, echo_empty, registry
from gitrepo import GitRepo

from codeveto import cli_review, report, schema
from codeveto import rules as rules_pkg
from codeveto.ai.providers import Outcome, Request, Usage
from codeveto.cli import main

SCHEMA = report.load_schema()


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


def user_config(home: Path, text: str) -> None:
    for base in (home / ".config", home / "AppData"):
        path = base / "codeveto" / "config.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class Factory:
    """Replaces ``providers.create``: records the call, hands out one fake provider."""

    def __init__(self, respond: Callable[[Request], Outcome]) -> None:
        self.provider = FakeProvider(respond)
        self.calls: list[tuple[str, Any, Any]] = []

    def __call__(self, name: str, settings: Any, *, response_format: Any = None) -> FakeProvider:
        self.calls.append((name, settings, response_format))
        self.provider.name = name
        return self.provider


def flag_first_line(
    severity: str = "high", category: str = "correctness"
) -> Callable[[Request], Outcome]:
    """Answer every packet with one finding on its first changed line."""

    def respond(request: Request) -> Outcome:
        packet = json.loads(request.message)
        first = next(line for line in packet["lines"] if line["changed"])
        found = {
            "packet_id": packet["packet_id"],
            "path": packet["path"]
            if first["side"] == "new"
            else (packet["old_path"] or packet["path"]),
            "side": first["side"],
            "line": first["n"],
            "quote": first["text"],
            "category": category,
            "severity": severity,
            "title": "Result is discarded",
            "explanation": "The computed value is never used, so the caller sees stale data.",
            "suggestion": "Return the computed value.",
        }
        text = json.dumps({"packet_id": packet["packet_id"], "findings": [found]})
        return Outcome("ok", text, "fake-model", Usage(1000, 50, 0, 900))

    return respond


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"src/calc.py": "def f(x):\n    return x\n"}, "base")
    r.commit_files({"src/calc.py": "def f(x):\n    y = x * 2\n    return x\n"}, "change")
    return r


def review(
    capsys: pytest.CaptureFixture[str], repo: GitRepo, *flags: str
) -> tuple[int, dict[str, Any]]:
    code = main(
        ["review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json", *flags]
    )
    data = json.loads(capsys.readouterr().out)
    assert schema.validate(data, SCHEMA) == []
    return code, data


def install(monkeypatch: pytest.MonkeyPatch, respond: Callable[[Request], Outcome]) -> Factory:
    factory = Factory(respond)
    monkeypatch.setattr(cli_review.ai_providers, "create", factory)
    return factory


def test_advisory_findings_do_not_change_the_verdict(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = install(monkeypatch, flag_first_line())
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 0 and data["verdict"] == "clear"
    [found] = data["findings"]
    assert (found["rule"], found["source"], found["severity"], found["blocking"]) == (
        "ai/correctness",
        "ai",
        "warning",
        False,
    )
    assert (found["path"], found["line"], found["snippet"]) == ("src/calc.py", 2, "    y = x * 2")
    ai = data["ai"]
    assert (ai["status"], ai["provider"], ai["model"], ai["effort"]) == (
        "complete",
        "claude",
        "fake-model",
        "high",
    )
    assert ai["verified"] == 1 and ai["rejected"] == 0
    assert ai["usage"] == {
        "input_tokens": 1000,
        "output_tokens": 50,
        "cache_creation_input_tokens": 0,
        "cache_read_input_tokens": 900,
    }
    assert [p["status"] for p in ai["packets"]] == ["verified"]
    assert factory.calls[0][0] == "claude"
    assert data["issues"] == []


def test_blocking_config_makes_high_findings_veto(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    isolated: Path,
) -> None:
    user_config(isolated, "[ai]\nblocking = true\n")
    install(monkeypatch, flag_first_line())
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 1 and data["verdict"] == "vetoed"
    assert data["findings"][0]["severity"] == "error" and data["summary"]["blocking"] == 1


def test_a_blocking_review_with_a_lockfile_update_and_an_env_change_is_not_incomplete(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    isolated: Path,
) -> None:
    user_config(isolated, "[ai]\nblocking = true\nrequired = true\n")
    repo.commit_files(
        {
            "package-lock.json": '{"lockfileVersion": 3}\n',
            ".env": "MODE=dev\n",
            "src/a.py": "a = 1\n",
        },
        "deps and env",
    )
    factory = install(monkeypatch, echo_empty())
    code, data = review(capsys, repo, "--ai", "claude")
    assert {c["path"]: c["reason"] for c in data["ai"]["coverage"]} == {
        "package-lock.json": "lockfile",
        ".env": "sensitive_path",
    }
    assert data["ai"]["status"] == "complete" and data["issues"] == []
    assert (code, data["verdict"]) == (0, "clear")
    sent = "\n".join(r.message for r in factory.provider.requests)
    assert "lockfileVersion" not in sent and "MODE=dev" not in sent


def test_ai_findings_merge_into_rule_findings_of_the_same_category(
    make_git_repo: Callable[..., GitRepo],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = make_git_repo()
    r.commit_files({"src/run.py": "x = 1\n"}, "base")
    r.commit_files({"src/run.py": "x = 1\ny = eval(s)\n"}, "change")
    install(monkeypatch, flag_first_line(category="security"))
    code, data = review(capsys, r, "--ai", "claude")
    assert code == 1  # demo/eval-word is an error
    assert [f["rule"] for f in data["findings"]] == ["demo/eval-word"]
    assert data["ai"]["verified"] == 1


def test_secrets_are_redacted_before_they_reach_the_provider(
    make_git_repo: Callable[..., GitRepo],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = make_git_repo()
    r.commit_files({"src/conf.py": f"OLD = '{SECRET}'\nx = 1\n", ".env": "A=1\n"}, "base")
    r.commit_files(
        {"src/conf.py": f"x = 2\nNEW = '{SECRET}'\nX = '{SECRET}'\n", ".env": f"A={SECRET}\n"},
        "change",
    )
    factory = install(monkeypatch, echo_empty())
    _, data = review(capsys, r, "--ai", "claude")
    sent = "\n".join(req.message for req in factory.provider.requests)
    assert factory.provider.requests and SECRET not in sent
    assert "[REDACTED:secrets/fake-token]" in sent
    assert {"path": ".env", "reason": "sensitive_path"} in data["ai"]["coverage"]
    assert SECRET not in json.dumps(data)


def test_failed_pass_is_advisory_unless_required(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    isolated: Path,
) -> None:
    install(monkeypatch, lambda r: Outcome("error", reason="rate limited (HTTP 429)"))
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 0 and data["ai"]["status"] == "failed"
    assert data["issues"][0]["incomplete"] is False
    user_config(isolated, "[ai]\nrequired = true\n")
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 2 and data["verdict"] == "incomplete"


def test_a_pass_that_cannot_start_is_incomplete_without_ai_optional(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = install(monkeypatch, echo_empty())
    factory.provider.unavailable = "install codeveto[claude]"
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 2 and data["ai"]["status"] == "failed"
    assert data["issues"][0]["message"] == "AI pass (claude) did not run: install codeveto[claude]"
    code, data = review(capsys, repo, "--ai", "claude", "--ai-optional")
    assert code == 0 and data["issues"][0]["incomplete"] is False


def test_partial_pass_from_the_packet_cap(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    isolated: Path,
) -> None:
    repo.commit_files({"src/a.py": "a = 1\n", "src/b.py": "b = 1\n"}, "two more")
    user_config(isolated, "[ai]\nmax_packets = 1\n")
    install(monkeypatch, echo_empty())
    code, data = review(capsys, repo, "--ai", "claude")
    assert code == 0 and data["ai"]["status"] == "partial"
    assert {"path": "src/b.py", "reason": "max_packets"} in data["ai"]["coverage"]
    assert data["issues"][0]["message"].startswith("AI pass (claude) is partial: ")


def test_ai_flags_reach_the_provider(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = install(monkeypatch, echo_empty())
    review(
        capsys,
        repo,
        "--ai",
        "openai",
        "--ai-model",
        "gpt-test",
        "--ai-base-url",
        "http://127.0.0.1:9/v1",
        "--ai-response-format",
        "json_object",
    )
    name, settings, response_format = factory.calls[0]
    assert (name, settings.model, settings.base_url, response_format) == (
        "openai",
        "gpt-test",
        "http://127.0.0.1:9/v1",
        "json_object",
    )


def test_agent_format_and_ai_none_never_build_a_provider(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    isolated: Path,
) -> None:
    user_config(isolated, '[ai]\nenabled = true\nprovider = "claude"\n')
    factory = install(monkeypatch, flag_first_line())
    assert main(["review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "agent"]) == 0
    assert main(["review", "--repo", str(repo.path), "--base", "HEAD~1", "--ai", "none"]) == 0
    assert factory.calls == []
    capsys.readouterr()
    assert main(["review", "--repo", str(repo.path), "--base", "HEAD~1"]) == 0
    assert factory.calls and "ai/correctness" in capsys.readouterr().out


def test_text_output_shows_ai_findings(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    install(monkeypatch, flag_first_line())
    code = main(
        [
            "review",
            "--repo",
            str(repo.path),
            "--base",
            "HEAD~1",
            "--ai",
            "claude",
            "--color",
            "never",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "ai/correctness" in out and "Result is discarded: The computed value" in out


def test_the_provider_receives_the_packet_json(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    factory = install(monkeypatch, echo_empty())
    review(capsys, repo, "--ai", "claude")
    [request] = factory.provider.requests
    sent = json.loads(request.message)
    assert sent["packet_id"] == request.packet_id and sent["path"] == "src/calc.py"
