"""Hook install and uninstall refusals that the main hook tests leave out.

Every case here must refuse (``HookError``) or leave foreign files alone:
a hooks path that is not a directory, a bare repository, an unusable
interpreter path, a FIFO, symlink or oversized file in a hook's place, a
backup that already exists, and a failed write that must not leave a
temporary file behind.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto.integrations import hooks

POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX FIFOs, symlinks and permissions")
FOREIGN = "#!/bin/sh\necho mine\n"


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo], monkeypatch: pytest.MonkeyPatch) -> GitRepo:
    """A repository whose Git config this process uses, with hooks enabled."""
    r = make_git_repo()
    config = r.home / "gitconfig"
    config.write_text(
        config.read_text(encoding="utf-8").replace("\thooksPath = /dev/null\n", ""),
        encoding="utf-8",
    )
    for key in ("HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"):
        monkeypatch.setenv(key, r.env()[key])
    r.commit_files({"README.md": "# demo\n"}, "clean")
    return r


def _hooks_dir(repo: GitRepo) -> Path:
    return hooks.resolve_hooks_dir(repo.path).path


def test_repo_must_be_an_existing_directory(tmp_path: Path) -> None:
    with pytest.raises(hooks.HookError, match="existing directory"):
        hooks.resolve_hooks_dir(tmp_path / "missing")
    (tmp_path / "file").write_text("x", encoding="utf-8")
    with pytest.raises(hooks.HookError, match="existing directory"):
        hooks.resolve_hooks_dir(tmp_path / "file")


def test_bare_repository_is_refused(repo: GitRepo, tmp_path: Path) -> None:
    bare = tmp_path / "bare.git"
    subprocess.run(
        ["git", "init", "-q", "--bare", str(bare)], env=repo.env(), check=True, capture_output=True
    )
    with pytest.raises(hooks.HookError, match="no work tree"):
        hooks.install(bare, "pre-commit")


@POSIX
def test_hooks_path_naming_a_file_is_refused(repo: GitRepo, tmp_path: Path) -> None:
    target = tmp_path / "not-a-dir"
    target.write_text("x", encoding="utf-8")
    repo.git("config", "core.hooksPath", str(target))
    with pytest.raises(hooks.HookError, match=r"core.hooksPath .* is not a directory"):
        hooks.install(repo.path, "pre-commit")
    assert target.read_text(encoding="utf-8") == "x"


@POSIX
def test_missing_hooks_path_is_refused_not_created(repo: GitRepo, tmp_path: Path) -> None:
    target = tmp_path / "nowhere"
    repo.git("config", "core.hooksPath", str(target))
    with pytest.raises(hooks.HookError, match="is not a directory"):
        hooks.install(repo.path, "pre-push")
    assert not target.exists()


@POSIX
def test_hooks_directory_replaced_by_a_file_is_refused(repo: GitRepo) -> None:
    default = repo.git_dir / "hooks"
    for child in default.iterdir():
        child.unlink()
    default.rmdir()
    default.write_text("x", encoding="utf-8")
    with pytest.raises(hooks.HookError, match="is not a directory"):
        hooks.install(repo.path, "pre-commit")


def test_tracked_hooks_directory_is_refused_without_force(repo: GitRepo) -> None:
    repo.commit_files({"githooks/README": "hooks\n"}, "hooks dir")
    repo.git("config", "core.hooksPath", "githooks")
    found = hooks.resolve_hooks_dir(repo.path)
    assert found.inside_worktree and found.tracked
    with pytest.raises(hooks.HookError, match="holds tracked files"):
        hooks.install(repo.path, "pre-commit")
    assert not (repo.path / "githooks" / "pre-commit").exists()
    messages = hooks.install(repo.path, "pre-commit", force=True)
    assert messages[0].startswith("warning:") and "holds tracked files" in messages[0]


def test_unknown_hook_names_are_refused(repo: GitRepo) -> None:
    for call in (hooks.install, hooks.uninstall):
        with pytest.raises(ValueError, match="unknown hook"):
            call(repo.path, "post-checkout")
    with pytest.raises(ValueError, match="unknown hook"):
        hooks.script("post-checkout", "/usr/bin/python3")


@pytest.mark.parametrize("executable", ["", "python3", "/usr/bin/py\nthon"])
def test_interpreter_without_a_usable_absolute_path_is_refused(
    monkeypatch: pytest.MonkeyPatch, executable: str
) -> None:
    monkeypatch.setattr(hooks.sys, "executable", executable)
    with pytest.raises(hooks.HookError, match="no usable absolute path"):
        hooks.script("pre-commit")


def test_git_that_cannot_start_is_a_hook_error(
    repo: GitRepo, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = str(tmp_path / "no-such-git")
    monkeypatch.setattr(hooks.gitmod, "_git_program", lambda root: (missing, str(tmp_path)))
    with pytest.raises(hooks.HookError, match=r"git could not run \(FileNotFoundError\)"):
        hooks.resolve_hooks_dir(repo.path)


@POSIX
def test_existing_backup_blocks_a_forced_install(repo: GitRepo) -> None:
    directory = _hooks_dir(repo)
    (directory / "pre-commit").write_text(FOREIGN, encoding="utf-8")
    backup = directory / f"pre-commit{hooks.BACKUP_SUFFIX}"
    backup.write_text("older\n", encoding="utf-8")
    with pytest.raises(hooks.HookError, match="already exists; move it away"):
        hooks.install(repo.path, "pre-commit", force=True)
    assert (directory / "pre-commit").read_text(encoding="utf-8") == FOREIGN
    assert backup.read_text(encoding="utf-8") == "older\n"


@POSIX
def test_symlink_fifo_and_oversized_hooks_are_never_own_hooks(repo: GitRepo) -> None:
    directory = _hooks_dir(repo)
    own = directory / "real"
    own.write_text(hooks.script("pre-commit"), encoding="utf-8")
    assert hooks.is_own_hook(own, "pre-commit")

    link = directory / "pre-commit"
    link.symlink_to(own)
    assert not hooks.is_own_hook(link, "pre-commit")  # never followed
    with pytest.raises(hooks.HookError, match="not installed by CodeVeto"):
        hooks.install(repo.path, "pre-commit")
    with pytest.raises(hooks.HookError, match="left in place"):
        hooks.uninstall(repo.path, "pre-commit")
    assert link.is_symlink()

    fifo = directory / "pre-push"
    os.mkfifo(fifo)
    assert not hooks.is_own_hook(fifo, "pre-push")  # and the read never blocks
    with pytest.raises(hooks.HookError, match="left in place"):
        hooks.uninstall(repo.path, "pre-push")
    fifo.unlink()

    big = directory / "pre-push"
    big.write_text(hooks.script("pre-push") + "#" * (64 * 1024), encoding="utf-8")
    assert not hooks.is_own_hook(big, "pre-push")
    assert not hooks.is_own_hook(directory / "absent", "pre-push")


def test_uninstall_without_a_hook_reports_it(repo: GitRepo) -> None:
    messages = hooks.uninstall(repo.path, "pre-push")
    assert messages == [f"no pre-push hook is installed in {_hooks_dir(repo)}"]


@POSIX
def test_failed_write_leaves_no_temporary_file(
    repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = _hooks_dir(repo)
    before = sorted(p.name for p in directory.iterdir())

    def refuse(src: str, dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(hooks.os, "replace", refuse)
    with pytest.raises(OSError, match="disk full"):
        hooks.install(repo.path, "pre-commit")
    assert sorted(p.name for p in directory.iterdir()) == before
