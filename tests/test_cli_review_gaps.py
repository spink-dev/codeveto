"""``codeveto review`` paths the CLI tests leave out.

An AI provider that cannot be created, a renderer that is not implemented,
a Git failure in worktree mode and an ``--output`` that cannot be written
must all exit 2 (never 0 or 1) and leave no partial report behind; output to
a stream that cannot encode the symbols falls back to ASCII.
"""

from __future__ import annotations

import io
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from gitrepo import GitRepo

from codeveto import cli_review, worktree
from codeveto.ai import providers as ai_providers
from codeveto.cli import main
from codeveto.git import GitError

CONFLICT = "<<<<<<< HEAD\na = 1\n=======\na = 2\n>>>>>>> other\n"
POSIX = pytest.mark.skipif(os.name != "posix", reason="worktree mode is POSIX-only")


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "user-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))
    for name in ("NO_COLOR", "CODEVETO_DEBUG", "CODEVETO_DETERMINISTIC", "SOURCE_DATE_EPOCH"):
        monkeypatch.delenv(name, raising=False)
    return home


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({"docs/guide.md": "Plain words.\n"}, "docs")
    return r


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_ai_provider_that_cannot_be_created_is_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*args: object, **kwargs: object) -> None:
        raise ai_providers.ProviderUnavailable("the claude extra is not installed")

    monkeypatch.setattr(ai_providers, "create", unavailable)
    argv = ["review", "--repo", str(repo.path), "--base", "HEAD~1", "--format", "json"]
    code, out, _ = _run(capsys, *argv, "--ai", "claude")
    assert code == 2
    data: dict[str, Any] = json.loads(out)
    assert data["verdict"] == "incomplete"
    assert data["ai"]["status"] == "failed"
    assert data["issues"][-1]["incomplete"] is True
    assert "the claude extra is not installed" in data["issues"][-1]["message"]
    # --ai-optional turns it into a note, never into a silent pass.
    code, out, _ = _run(capsys, *argv, "--ai", "claude", "--ai-optional")
    data = json.loads(out)
    assert code == 0 and data["ai"]["status"] == "failed"
    assert data["issues"][-1]["incomplete"] is False


def test_unimplemented_renderer_exits_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def renderer(report: object, options: object) -> str:
        raise NotImplementedError

    monkeypatch.setattr(cli_review, "get_renderer", lambda name: renderer)
    code, out, err = _run(capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1")
    assert code == 2
    assert out == ""
    assert "is not implemented yet" in err


@POSIX
def test_worktree_git_failure_is_incomplete_not_unsupported(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(*args: object, **kwargs: object) -> None:
        raise GitError("Git ls-files failed", reason="failed")

    monkeypatch.setattr(worktree, "read_worktree", failing)
    code, out, err = _run(capsys, "review", "--repo", str(repo.path), "--anchor", repo.rev())
    assert code == 2
    assert out == ""
    assert "git error: Git ls-files failed" in err


def test_output_that_cannot_be_written_is_incomplete(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    target = tmp_path / "missing-dir" / "report.json"
    code, out, err = _run(
        capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--output", str(target)
    )
    assert code == 2
    assert out == "" and err.startswith("codeveto: ")
    assert not target.parent.exists()


def test_failed_rename_leaves_no_partial_report(
    repo: GitRepo,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "report.json").write_text("previous\n", encoding="utf-8")

    def refuse(src: object, dst: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(cli_review.os, "replace", refuse)
    code, _, _ = _run(
        capsys,
        "review",
        "--repo",
        str(repo.path),
        "--base",
        "HEAD~1",
        "--format",
        "json",
        "--output",
        str(out_dir / "report.json"),
    )
    assert code == 2
    assert [p.name for p in out_dir.iterdir()] == ["report.json"]
    assert (out_dir / "report.json").read_text(encoding="utf-8") == "previous\n"


def test_output_file_respects_the_umask(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    target = tmp_path / "report.txt"
    old = os.umask(0o027)
    try:
        code, _, _ = _run(
            capsys, "review", "--repo", str(repo.path), "--base", "HEAD~1", "--output", str(target)
        )
    finally:
        os.umask(old)
    assert code == 0
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o640


class _Stream(io.StringIO):
    def __init__(self, encoding: str | None, *, tty: object = False) -> None:
        super().__init__()
        self._encoding = encoding
        self._tty = tty

    @property
    def encoding(self) -> str | None:  # type: ignore[override]
        return self._encoding

    def isatty(self) -> bool:
        if isinstance(self._tty, BaseException):
            raise self._tty
        return bool(self._tty)


def test_stream_that_cannot_encode_symbols_gets_ascii(
    make_git_repo: Callable[..., GitRepo], monkeypatch: pytest.MonkeyPatch
) -> None:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({"notes.txt": CONFLICT}, "conflict")
    stream = _Stream("ascii")
    monkeypatch.setattr(cli_review.sys, "stdout", stream)
    monkeypatch.setattr("codeveto.cli.sys.stdout", stream)
    code = main(["review", "--repo", str(r.path), "--base", "HEAD~1"])
    assert code == 1
    text = stream.getvalue()
    assert text.isascii()
    assert "\x1b[" not in text
    assert "hygiene/conflict-marker" in text and "VETOED" in text


@pytest.mark.parametrize("encoding", [None, "no-such-codec"])
def test_stream_with_an_unknown_encoding_gets_ascii(encoding: str | None) -> None:
    import argparse

    args = argparse.Namespace(output=None, color="auto")
    stream = _Stream(encoding)
    original = cli_review.sys.stdout
    cli_review.sys.stdout = stream
    try:
        options = cli_review._options(args)
    finally:
        cli_review.sys.stdout = original
    assert options.unicode is False and options.color is False and options.width is None


@pytest.mark.parametrize("error", [ValueError("closed"), OSError("bad fd"), AttributeError("x")])
def test_isatty_failure_means_not_a_terminal(error: BaseException) -> None:
    assert cli_review._isatty(_Stream("utf-8", tty=error)) is False
    assert cli_review._isatty(object()) is False
