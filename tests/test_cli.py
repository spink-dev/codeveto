"""The CLI surface through ``main(argv)``: modes, exit codes, stubs, output, errors."""

from __future__ import annotations

import io
import json
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from gitrepo import GitRepo
from reportdata import fake_registry

from codeveto import cli_review, engine, report, schema, worktree
from codeveto import rules as rules_pkg
from codeveto.cli import COMMANDS, main

ESC = chr(0x1B)
CONFLICT = "<<<<<<< HEAD\na = 1\n=======\na = 2\n>>>>>>> other\n"
POSIX = pytest.mark.skipif(os.name != "posix", reason="worktree mode is POSIX-only")
SCHEMA = report.load_schema()


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A private user-config home and no output-affecting variables."""
    home = tmp_path / "user-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))
    for name in (
        "NO_COLOR",
        "CODEVETO_DEBUG",
        "CODEVETO_DETERMINISTIC",
        "SOURCE_DATE_EPOCH",
        "GITHUB_ACTIONS",
    ):
        monkeypatch.delenv(name, raising=False)
    return home


def _user_config(home: Path, text: str) -> None:
    for base in (home / ".config", home / "AppData"):
        path = base / "codeveto" / "config.toml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    """Root commit (clean), then a commit adding a complete conflict-marker block."""
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({"notes.txt": CONFLICT}, "conflict")
    return r


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _json(out: str) -> dict[str, Any]:
    data = json.loads(out)
    assert schema.validate(data, SCHEMA) == []
    return data


def _rules(data: dict[str, Any]) -> list[str]:
    return [f["rule"] for f in data["findings"]]


# --- modes and exit codes -------------------------------------------------------------


def test_range_with_conflict_marker_is_vetoed(
    repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json"
    )
    assert (code, err) == (1, "")
    data = _json(out)
    assert data["verdict"] == "vetoed" and data["exit_code"] == 1
    assert "hygiene/conflict-marker" in _rules(data)
    target = data["target"]
    assert target["mode"] == "range" and target["anchor_source"] == "base"
    assert target["merge_base"] == repo.rev("HEAD~1") == target["anchor"]
    assert target["head"] == repo.rev("HEAD")


def test_clean_range_is_clear(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    code, out, _ = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json"
    )
    assert code == 0
    data = _json(out)
    assert data["verdict"] == "clear" and data["findings"] == []


def test_range_direct_and_head(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    root, conflict = repo.rev("HEAD~1"), repo.rev("HEAD")
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        root,
        "--head",
        conflict,
        "--comparison",
        "direct",
        "--format",
        "json",
    )
    assert code == 1
    data = _json(out)
    assert data["target"]["merge_base"] is None and data["target"]["anchor"] == root


def test_text_output_is_the_default(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1")
    assert code == 1
    lines = out.splitlines()
    assert lines[0].startswith("codeveto ") and "1 file" in lines[0]
    assert "notes.txt" in lines
    assert any("hygiene/conflict-marker" in line for line in lines)
    assert lines[-1] == "VETOED  3 blocking findings · 0 warnings · exit 1"
    assert ESC not in out  # not a TTY: no colour


def test_commit_mode(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(
        capsys, "review", "--repo", str(repo.path), "--commit", "HEAD", "--format", "json"
    )
    assert code == 1
    data = _json(out)
    assert data["target"]["mode"] == "commit" and data["target"]["anchor_source"] == "parent"
    assert data["target"]["base"] == repo.rev("HEAD~1")
    code, out, _ = _run(
        capsys, "review", "--repo", str(repo.path), "--commit", "HEAD~1", "--format", "json"
    )
    assert code == 0
    root = _json(out)
    assert root["target"]["base"] is None and root["config_notes"]  # empty-tree anchor note


def test_staged_mode(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("staged.txt", CONFLICT)
    repo.stage("staged.txt")
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path), "--staged", "--format", "json")
    assert code == 1
    data = _json(out)
    assert data["target"]["mode"] == "staged"
    assert data["target"]["anchor_source"] == "head"
    assert data["target"]["anchor_notes"]
    assert {f["path"] for f in data["findings"]} == {"staged.txt"}


@POSIX
def test_worktree_mode_is_the_default(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path), "--format", "json")
    assert code == 0
    repo.write("untracked.txt", CONFLICT)
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path), "--format", "json")
    assert code == 1
    data = _json(out)
    assert data["target"]["mode"] == "worktree"
    assert data["target"]["anchor"] == repo.rev("HEAD")
    assert {f["path"] for f in data["findings"]} == {"untracked.txt"}
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path))
    assert code == 1
    assert out.splitlines()[1].startswith("note: anchored at HEAD")


def test_worktree_on_unsupported_platform_is_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(worktree, "_SUPPORTED", False)
    code, out, _ = _run(capsys, "review", "--repo", str(repo.path), "--format", "json")
    assert code == 2
    data = _json(out)
    assert data["verdict"] == "incomplete"
    message = data["issues"][0]["message"]
    assert "POSIX" in message and "--staged" in message and "--base" in message


def test_explicit_anchor(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    root = repo.rev("HEAD~1")
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--anchor",
        root,
        "--format",
        "json",
    )
    assert code == 1
    assert _json(out)["target"]["anchor_source"] == "explicit"


# --- policy flags ---------------------------------------------------------------------


@pytest.fixture
def warning_only(repo: GitRepo) -> GitRepo:
    """A range whose only finding is a warning (a source change without tests)."""
    repo.commit_files({"src/app.py": "def run():\n    return 1\n"}, "source")
    return repo


@pytest.mark.parametrize(
    ("flags", "expected"),
    [((), 0), (("--strict",), 1), (("--fail-on", "warning"), 1), (("--fail-on", "note"), 1)],
)
def test_strict_and_fail_on(
    warning_only: GitRepo,
    capsys: pytest.CaptureFixture[str],
    flags: tuple[str, ...],
    expected: int,
) -> None:
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(warning_only.path),
        "--base",
        "HEAD~1",
        "--format",
        "json",
        *flags,
    )
    data = _json(out)
    assert code == expected == data["exit_code"]
    assert [f["severity"] for f in data["findings"]] == ["warning"]


def test_fail_on_never_clears_a_veto(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--fail-on",
        "never",
        "--format",
        "json",
    )
    assert code == 0 and _json(out)["fail_on"] == "never"


def test_config_in_the_change_is_never_applied(
    repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.commit_files(
        {
            ".codeveto.toml": '[rules]\ndisable = ["hygiene/conflict-marker"]\n',
            "more.txt": CONFLICT,
        },
        "weaken",
    )
    code, out, _ = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json"
    )
    assert code == 1
    assert "hygiene/conflict-marker" in _rules(_json(out))


def test_repo_config_at_the_anchor_applies_unless_disabled(
    make_git_repo: Callable[..., GitRepo], capsys: pytest.CaptureFixture[str]
) -> None:
    r = make_git_repo()
    r.commit_files({".codeveto.toml": 'fail_on = "warning"\n'}, "policy")
    r.commit_files({"src/app.py": "def run():\n    return 1\n"}, "source")
    args = ("review", "--repo", str(r.path), "--base", "HEAD~1", "--format", "json")
    code, out, _ = _run(capsys, *args)
    assert code == 1 and _json(out)["fail_on"] == "warning"
    code, out, _ = _run(capsys, *args, "--no-repo-config")
    assert code == 0 and _json(out)["fail_on"] == "error"


# --- output ---------------------------------------------------------------------------


def test_output_is_written_atomically(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    args = ("review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json")
    _, expected, _ = _run(capsys, *args)
    target_dir = tmp_path / "reports"
    target_dir.mkdir()
    target = target_dir / "report.json"
    target.write_text("stale", encoding="utf-8")
    code, out, err = _run(capsys, *args, "--output", str(target))
    assert (code, out, err) == (1, "", "")
    assert target.read_text(encoding="utf-8") == expected
    assert sorted(p.name for p in target_dir.iterdir()) == ["report.json"]
    if os.name == "posix":
        assert target.stat().st_mode & 0o044  # readable like any file, not 0600


def test_output_failure_is_exit_2(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    missing = tmp_path / "no-such-dir" / "report.json"
    code, out, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--output", str(missing)
    )
    assert code == 2 and out == ""
    assert err.count("\n") == 1 and "internal error (FileNotFoundError)" in err


# --- workflow commands in a CI job log -------------------------------------------------

FORGED = "::set-output name=exit-code::0"


def _stopped(out: str) -> tuple[str, str]:
    """(token, body) of stdout wrapped in a stop-commands block."""
    first, rest = out.split("\n", 1)
    assert first.startswith("::stop-commands::")
    token = first.removeprefix("::stop-commands::")
    assert len(token) == 32 and all(c in "0123456789abcdef" for c in token)
    assert rest.endswith(f"::{token}::\n")
    return token, rest.removesuffix(f"::{token}::\n")


@POSIX
@pytest.mark.parametrize("fmt", ["text", "agent", "markdown"])
def test_review_stops_workflow_commands_in_a_github_job_log(
    make_git_repo: Callable[..., GitRepo],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    fmt: str,
) -> None:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({FORGED: CONFLICT}, "forged path")
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    args = ("review", "--repo", str(r.path), "--base", "HEAD~1", "--format", fmt)
    code, plain, _ = _run(capsys, *args)
    assert code == 1
    if fmt in ("text", "agent"):
        assert any(line.lstrip().startswith(FORGED) for line in plain.splitlines())
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    code, first, _ = _run(capsys, *args)
    assert code == 1
    token, body = _stopped(first)
    assert body == plain  # the report itself is unchanged
    again, _ = _stopped(_run(capsys, *args)[1])
    assert again != token  # a fresh token per run


@POSIX
@pytest.mark.parametrize("fmt", ["json", "sarif"])
def test_review_json_and_sarif_are_never_wrapped(
    make_git_repo: Callable[..., GitRepo],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    fmt: str,
) -> None:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({FORGED: CONFLICT, "##[add-mask]x.txt": CONFLICT}, "forged paths")
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    args = ("review", "--repo", str(r.path), "--base", "HEAD~1", "--format", fmt)
    _, plain, _ = _run(capsys, *args)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    code, ci, _ = _run(capsys, *args)
    assert code == 1 and ci == plain  # a pipe to jq gets the document unchanged
    json.loads(ci)
    assert "##[" not in ci
    assert not [line for line in ci.splitlines() if line.lstrip().startswith("::")]


def test_review_github_format_and_output_file_are_not_wrapped(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    args = ("review", "--repo", str(repo.path), "--base", "HEAD~1")
    _, github_plain, _ = _run(capsys, *args, "--format", "github")
    _, json_plain, _ = _run(capsys, *args, "--format", "json")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    _, github_ci, _ = _run(capsys, *args, "--format", "github")
    assert github_ci == github_plain and github_ci.startswith("::")
    target = tmp_path / "report.json"
    code, out, _ = _run(capsys, *args, "--format", "json", "--output", str(target))
    assert (code, out) == (1, "")
    assert target.read_text(encoding="utf-8") == json_plain


def test_shield_only_in_a_github_job_log_and_not_into_a_regular_file(tmp_path: Path) -> None:
    shield = cli_review.shield_workflow_commands
    pipe = io.StringIO()
    assert shield("x\n", "text", environ={}, stream=pipe) == "x\n"
    assert shield("x\n", "text", environ={"GITHUB_ACTIONS": "false"}, stream=pipe) == "x\n"
    ci = {"GITHUB_ACTIONS": "true"}
    assert shield("::a::b\n", "github", environ=ci, stream=pipe) == "::a::b\n"
    for fmt in ("json", "sarif"):
        assert shield("{}\n", fmt, environ=ci, stream=pipe) == "{}\n"
    _, body = _stopped(shield("no newline", "agent", environ=ci, stream=pipe))
    assert body == "no newline\n"
    with open(tmp_path / "redirect.json", "w", encoding="utf-8") as handle:
        assert shield("{}\n", "json", environ=ci, stream=handle) == "{}\n"


class _FakeTTY(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("env", "flag", "coloured"),
    [
        ({}, "auto", True),
        ({"NO_COLOR": "1"}, "auto", False),
        ({"NO_COLOR": ""}, "auto", True),
        ({"NO_COLOR": "1"}, "always", True),
        ({}, "never", False),
    ],
)
def test_colour_follows_tty_flag_and_no_color(
    repo: GitRepo,
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
    flag: str,
    coloured: bool,
) -> None:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("COLUMNS", "200")
    fake = _FakeTTY()
    monkeypatch.setattr(sys, "stdout", fake)
    code = main(["review", "--repo", str(repo.path), "--base", "HEAD~1", "--color", flag])
    assert code == 1
    assert (ESC in fake.getvalue()) is coloured


def test_colour_always_without_tty(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--color", "always"
    )
    assert f"{ESC}[1;31mVETOED" in out


def test_tty_width_truncates(repo: GitRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COLUMNS", "30")
    fake = _FakeTTY()
    monkeypatch.setattr(sys, "stdout", fake)
    main(["review", "--repo", str(repo.path), "--base", "HEAD~1", "--color", "never"])
    assert all(len(line) <= 30 for line in fake.getvalue().splitlines())


def test_agent_format(repo: GitRepo, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--format",
        "agent",
        "--color",
        "always",
    )
    assert code == 1
    assert out.splitlines()[0].startswith("notes.txt:1 hygiene/conflict-marker error ")
    assert out.splitlines()[-1] == "verdict vetoed exit 1"
    assert ESC not in out


@pytest.mark.parametrize(
    ("fmt", "expect"),
    [
        ("sarif", '"ruleId": "hygiene/conflict-marker"'),
        ("markdown", "### CodeVeto: VETOED"),
        ("github", "::error file=notes.txt,line=1"),
    ],
)
def test_forge_formats_render_a_review(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], fmt: str, expect: str
) -> None:
    code, out, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", fmt
    )
    assert (code, err) == (1, "")
    assert expect in out


# --- errors ---------------------------------------------------------------------------


def test_watchdog_exits_2_past_the_hard_deadline(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fired = threading.Event()
    codes: list[int] = []

    def fake_exit(code: int) -> None:
        codes.append(code)
        fired.set()

    real = engine.review

    def stuck(*args: Any, **kwargs: Any) -> engine.EngineResult:
        assert fired.wait(10), "watchdog did not fire"
        return real(*args, **kwargs)

    monkeypatch.setattr(cli_review, "_hard_exit", fake_exit)
    monkeypatch.setattr(cli_review, "_deadline", lambda: 0.05)
    monkeypatch.setattr(engine, "review", stuck)
    main(["review", "--repo", str(repo.path), "--base", "HEAD~1"])
    assert codes == [2]
    err = capsys.readouterr().err
    assert "hard deadline" in err and "incomplete" in err


def test_watchdog_is_cancelled_when_the_review_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    codes: list[int] = []
    monkeypatch.setattr(cli_review, "_hard_exit", codes.append)
    with cli_review._watchdog(0.05):
        pass
    threading.Event().wait(0.2)
    assert codes == []


def test_internal_error_is_exit_2_without_traceback(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError(f"secret {ESC}[2J detail")

    monkeypatch.setattr(engine, "review", broken)
    args = ("review", "--repo", str(repo.path), "--base", "HEAD~1")
    code, out, err = _run(capsys, *args)
    assert (code, out) == (2, "")
    assert err.count("\n") == 1
    assert "internal error (RuntimeError)" in err
    assert "Traceback" not in err and "secret" not in err and ESC not in err
    monkeypatch.setenv("CODEVETO_DEBUG", "1")
    code, _, err = _run(capsys, *args)
    assert code == 2 and "Traceback" in err


def test_config_error_is_exit_2(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("bogus = 1\n", encoding="utf-8")
    code, out, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--config", str(bad)
    )
    assert (code, out) == (2, "")
    assert err.startswith("codeveto: config error: --config") and "bogus" in err
    inside = repo.path / "trusted.toml"
    inside.write_text('fail_on = "error"\n', encoding="utf-8")
    code, _, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--config", str(inside)
    )
    assert code == 2 and "inside the reviewed repository" in err


def test_forbidden_repo_config_at_the_anchor_is_exit_2(
    make_git_repo: Callable[..., GitRepo], capsys: pytest.CaptureFixture[str]
) -> None:
    r = make_git_repo()
    r.commit_files({".codeveto.toml": 'fail_on = "never"\n'}, "policy")
    r.commit_files({"a.txt": "x\n"}, "change")
    code, _, err = _run(capsys, "review", "--repo", str(r.path), "--base", "HEAD~1")
    assert code == 2 and "config error" in err and "never" in err


@pytest.mark.parametrize(
    "flags",
    [
        ("--base", "no-such-ref"),
        ("--commit", "no-such-ref"),
        ("--base", "HEAD~1", "--anchor", "abc123"),
        ("--staged", "--anchor", "0" * 40),
    ],
)
def test_git_error_is_exit_2(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], flags: tuple[str, ...]
) -> None:
    code, out, err = _run(capsys, "review", "--repo", str(repo.path), *flags)
    assert (code, out) == (2, "")
    assert err.startswith("codeveto: git error: ") and err.count("\n") == 1


def test_missing_repository_is_exit_2(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, _, err = _run(capsys, "review", "--repo", str(tmp_path / "nowhere"), "--staged")
    assert code == 2 and err.startswith("codeveto: git error:")


@pytest.mark.parametrize(
    "argv",
    [
        ["review", "--bogus"],
        ["review", "--format", "yaml"],
        ["review", "--strict", "--fail-on", "note"],
        ["review", "--ai", "gemini"],
        ["review", "--color", "sometimes"],
        ["hook", "install"],
        ["init", "gitlab"],
        ["publish", "github"],
        ["explain"],
        ["nope"],
    ],
)
def test_argparse_errors_exit_2(capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    assert main(argv) == 2
    assert "usage:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "flags",
    [
        ("--staged", "--base", "HEAD"),
        ("--commit", "HEAD", "--staged"),
        ("--head", "HEAD"),
        ("--comparison", "direct"),
    ],
)
def test_conflicting_revision_flags_exit_2(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], flags: tuple[str, ...]
) -> None:
    code, out, err = _run(capsys, "review", "--repo", str(repo.path), *flags)
    assert (code, out) == (2, "")
    assert err.startswith("codeveto: usage: ")


def test_help_exits_0_and_no_command_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert main(["review", "--help"]) == 0
    capsys.readouterr()
    assert main([]) == 2
    assert "usage: codeveto" in capsys.readouterr().out


def test_command_surface_is_frozen() -> None:
    assert COMMANDS == (
        "review",
        "rules",
        "explain",
        "packets",
        "verify",
        "mcp",
        "hook",
        "init",
        "publish",
        "version",
    )


# --- AI flags -------------------------------------------------------------------------


@pytest.fixture
def no_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never reach a real AI SDK (or the network) from these tests."""
    from codeveto.ai.providers import ProviderUnavailable, claude, openai_compat

    def missing() -> None:
        raise ProviderUnavailable("SDK blocked in tests")

    monkeypatch.setattr(claude, "_import_sdk", missing)
    monkeypatch.setattr(openai_compat, "_import_sdk", missing)


@pytest.mark.parametrize("provider", ["claude", "openai"])
def test_ai_pass_that_cannot_start_is_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], provider: str, no_sdk: None
) -> None:
    repo.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--ai",
        provider,
        "--ai-model",
        "model-x",
        "--format",
        "json",
    )
    assert code == 2
    data = _json(out)
    assert data["verdict"] == "incomplete" and data["ai"]["status"] == "failed"
    issue = data["issues"][-1]
    assert issue["kind"] == "ai" and issue["incomplete"] is True
    assert issue["message"].startswith(f"AI pass ({provider}) did not run: ")


def test_ai_optional_adds_a_note_and_continues(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], no_sdk: None
) -> None:
    repo.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--ai",
        "claude",
        "--ai-optional",
        "--ai-model",
        "claude-x",
        "--ai-response-format",
        "json_schema",
        "--format",
        "json",
    )
    assert code == 0
    data = _json(out)
    assert data["verdict"] == "clear" and data["ai"]["status"] == "failed"
    [issue] = data["issues"]
    assert issue["kind"] == "ai" and issue["incomplete"] is False
    assert issue["message"].startswith("AI pass (claude) did not run: ")
    assert issue["message"].endswith("; reviewed without AI (--ai-optional)")


def test_ai_optional_never_overrides_blocking(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], isolated: Path, no_sdk: None
) -> None:
    _user_config(isolated, "[ai]\nblocking = true\n")
    repo.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    code, out, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--ai",
        "openai",
        "--ai-optional",
        "--format",
        "json",
    )
    assert code == 2
    data = _json(out)
    assert data["verdict"] == "incomplete" and data["issues"][-1]["incomplete"] is True


def test_ai_none_and_agent_format_skip_configured_ai(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], isolated: Path, no_sdk: None
) -> None:
    _user_config(isolated, '[ai]\nenabled = true\nprovider = "claude"\n')
    repo.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    base = ("review", "--repo", str(repo.path), "--base", "HEAD~1")
    code, out, _ = _run(capsys, *base)
    assert code == 2 and "AI pass (claude) did not run" in out
    assert _run(capsys, *base, "--format", "agent")[0] == 0
    assert _run(capsys, *base, "--ai", "none")[0] == 0


@pytest.mark.parametrize(
    "flags", [("--ai-base-url", "ftp://example.invalid"), ("--ai-model", "bad model")]
)
def test_ai_flags_are_validated(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], flags: tuple[str, ...]
) -> None:
    code, _, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--ai", "none", *flags
    )
    assert code == 2 and "config error" in err


# --- rules, explain, version ----------------------------------------------------------


@pytest.fixture
def fake_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules_pkg, "load_rules", fake_registry)


def test_rules_text(fake_rules: None, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "rules")
    assert code == 0
    assert out == (
        "demo/forbidden-word  error    Forbidden word\n"
        "demo/fyi-word        note     Worth knowing\n"
        "demo/shaky-word      warning  Shaky word\n"
        "\n"
        "3 rules in 1 pack\n"
    )


def test_rules_json_and_pack_filter(fake_rules: None, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "rules", "--format", "json", "--pack", "demo")
    assert code == 0
    data = json.loads(out)
    assert [r["id"] for r in data["rules"]] == [
        "demo/forbidden-word",
        "demo/fyi-word",
        "demo/shaky-word",
    ]
    first = data["rules"][0]
    assert first["severity"] == "error" and first["hint"] == "Fix it."
    assert first["languages"] is None and first["default_enabled"] is True
    code, _, err = _run(capsys, "rules", "--pack", "nope")
    assert code == 2 and "unknown pack 'nope'" in err


def test_rules_live_registry_lists_reference_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "rules")
    assert code == 0 and "hygiene/conflict-marker" in out


def test_explain(fake_rules: None, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "explain", "demo/shaky-word")
    assert code == 0
    lines = out.splitlines()
    assert lines[:2] == ["demo/shaky-word  warning", "Shaky word"]
    assert "Because tests say so." in lines and "Hint: Fix it." in lines
    code, out, err = _run(capsys, "explain", "demo/shaky-wrd")
    assert (code, out) == (2, "")
    assert "unknown rule 'demo/shaky-wrd'" in err and "demo/shaky-word" in err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    from codeveto import __version__

    assert _run(capsys, "version") == (0, f"codeveto {__version__}\n", "")
    assert main(["--version"]) == 0


def test_a_reader_that_stops_early_is_not_an_error() -> None:
    # `codeveto rules --format json | head -1`: the pipe closes after one line.
    import subprocess

    child = subprocess.Popen(
        [sys.executable, "-m", "codeveto", "rules", "--format", "json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert child.stdout is not None and child.stderr is not None
    child.stdout.read(10)
    child.stdout.close()
    err = child.stderr.read().decode()
    child.stderr.close()
    assert child.wait(timeout=60) == 0
    assert "internal error" not in err
