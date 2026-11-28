"""Git hooks: install and uninstall rules, generated scripts end to end, pre-push records."""

from __future__ import annotations

import io
import os
import shlex
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto.cli import main
from codeveto.integrations import hooks, prepush

CONFLICT = "<<<<<<< HEAD\na = 1\n=======\na = 2\n>>>>>>> other\n"
ZERO = "0" * 40
POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX sh hooks and permissions")
FOREIGN = "#!/bin/sh\necho mine\n"


def _enable_hooks(repo: GitRepo) -> GitRepo:
    """Drop the fixture's global ``core.hooksPath = /dev/null`` so hooks can run."""
    config = repo.home / "gitconfig"
    config.write_text(
        config.read_text(encoding="utf-8").replace("\thooksPath = /dev/null\n", ""),
        encoding="utf-8",
    )
    return repo


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo], monkeypatch: pytest.MonkeyPatch) -> GitRepo:
    """A repository with one clean commit, whose Git config this process uses too."""
    r = _enable_hooks(make_git_repo())
    for key in ("HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"):
        monkeypatch.setenv(key, r.env()[key])
    monkeypatch.setenv("APPDATA", str(r.home / "AppData"))
    monkeypatch.delenv("CODEVETO_DEBUG", raising=False)
    r.commit_files({"README.md": "# demo\n"}, "clean")
    return r


def _hook(repo: GitRepo, name: str) -> Path:
    return repo.git_dir / "hooks" / name


def _cli(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    assert captured.out == ""
    return code, captured.err


# --- install and uninstall -------------------------------------------------------------


@pytest.mark.parametrize("name", hooks.HOOKS)
def test_install_writes_an_absolute_isolated_hook(
    repo: GitRepo, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    code, err = _cli(capsys, "hook", "install", f"--{name}", "--repo", str(repo.path))
    assert code == 0, err
    path = _hook(repo, name)
    assert f"installed {path}" in err
    text = path.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh\n")
    assert f"# codeveto-hook: {name} v1\n" in text
    assert f"{shlex.quote(sys.executable)} -I -m codeveto" in text
    assert "uv run" not in text and "--no-verify" in text
    assert hooks.is_own_hook(path, name)
    other = "pre-push" if name == "pre-commit" else "pre-commit"
    assert not hooks.is_own_hook(path, other)
    if os.name == "posix":
        assert path.stat().st_mode & 0o111
    # Reinstalling over its own hook needs no --force.
    assert _cli(capsys, "hook", "install", f"--{name}", "--repo", str(repo.path))[0] == 0


def test_scripts_quote_the_interpreter() -> None:
    text = hooks.script("pre-push", "/opt/my python/bin/python3")
    assert "exec '/opt/my python/bin/python3' -I -m codeveto.integrations.prepush \"$@\"" in text
    pre_commit = hooks.script("pre-commit", "/usr/bin/python3")
    assert "exec /usr/bin/python3 -I -m codeveto review --staged --format agent --ai none" in (
        pre_commit
    )
    with pytest.raises(ValueError):
        hooks.script("post-merge", "/usr/bin/python3")


def test_a_foreign_hook_is_kept_unless_forced(
    repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _hook(repo, "pre-commit")
    path.parent.mkdir(exist_ok=True)
    path.write_text(FOREIGN, encoding="utf-8")
    code, err = _cli(capsys, "hook", "install", "--pre-commit", "--repo", str(repo.path))
    assert code == 2 and "not installed by CodeVeto" in err and "--force" in err
    assert path.read_text(encoding="utf-8") == FOREIGN
    # uninstall never removes it either, even with --force
    for flags in ((), ("--force",)):
        code, err = _cli(
            capsys, "hook", "uninstall", "--pre-commit", "--repo", str(repo.path), *flags
        )
        assert code == 2 and "left in place" in err
    assert path.read_text(encoding="utf-8") == FOREIGN
    code, err = _cli(capsys, "hook", "install", "--pre-commit", "--repo", str(repo.path), "--force")
    assert code == 0, err
    backup = path.with_name("pre-commit.codeveto-backup")
    assert backup.read_text(encoding="utf-8") == FOREIGN and hooks.is_own_hook(path, "pre-commit")
    code, err = _cli(capsys, "hook", "uninstall", "--pre-commit", "--repo", str(repo.path))
    assert code == 0 and "restored" in err
    assert path.read_text(encoding="utf-8") == FOREIGN and not backup.exists()


def test_force_never_overwrites_an_existing_backup(repo: GitRepo) -> None:
    path = _hook(repo, "pre-push")
    path.parent.mkdir(exist_ok=True)
    path.write_text(FOREIGN, encoding="utf-8")
    path.with_name("pre-push.codeveto-backup").write_text("older\n", encoding="utf-8")
    with pytest.raises(hooks.HookError, match="already exists"):
        hooks.install(repo.path, "pre-push", force=True)
    assert path.read_text(encoding="utf-8") == FOREIGN


def test_uninstall_without_a_hook_is_fine(repo: GitRepo) -> None:
    assert hooks.uninstall(repo.path, "pre-push") == [
        f"no pre-push hook is installed in {_hook(repo, 'pre-push').parent.resolve()}"
    ]


@POSIX
def test_a_symlinked_hook_is_foreign_and_never_followed(repo: GitRepo, tmp_path: Path) -> None:
    real = tmp_path / "elsewhere"
    real.write_text(hooks.script("pre-commit"), encoding="utf-8")
    link = _hook(repo, "pre-commit")
    link.parent.mkdir(exist_ok=True)
    link.symlink_to(real)
    assert not hooks.is_own_hook(link, "pre-commit")
    with pytest.raises(hooks.HookError):
        hooks.install(repo.path, "pre-commit")
    hooks.install(repo.path, "pre-commit", force=True)
    assert not link.is_symlink() and hooks.is_own_hook(link, "pre-commit")
    assert link.with_name("pre-commit.codeveto-backup").is_symlink()
    assert real.read_text(encoding="utf-8") == hooks.script("pre-commit")


def test_marker_checks_are_bounded(repo: GitRepo) -> None:
    path = _hook(repo, "pre-commit")
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        hooks.script("pre-commit") + "#" * (70 * 1024), encoding="utf-8", newline="\n"
    )
    assert not hooks.is_own_hook(path, "pre-commit")
    path.write_text(
        "#!/bin/sh\n# codeveto-hook: pre-commit v1 (edited)\n", encoding="utf-8", newline="\n"
    )
    assert not hooks.is_own_hook(path, "pre-commit")


def test_hooks_path_inside_the_worktree_is_refused(
    repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo.path / "githooks").mkdir()
    repo.git("config", "core.hooksPath", "githooks")
    code, err = _cli(capsys, "hook", "install", "--pre-commit", "--repo", str(repo.path))
    assert code == 2 and "inside the work tree" in err and "--force" in err
    assert not (repo.path / "githooks" / "pre-commit").exists()
    code, err = _cli(capsys, "hook", "install", "--pre-commit", "--repo", str(repo.path), "--force")
    assert code == 0 and "warning:" in err
    assert hooks.is_own_hook(repo.path / "githooks" / "pre-commit", "pre-commit")


def test_tracked_hooks_directory_is_refused(repo: GitRepo) -> None:
    repo.commit_files({".githooks/post-checkout": "#!/bin/sh\n"}, "shared hooks")
    repo.git("config", "core.hooksPath", ".githooks")
    with pytest.raises(hooks.HookError, match="holds tracked files"):
        hooks.install(repo.path, "pre-push")
    resolved = hooks.resolve_hooks_dir(repo.path)
    assert resolved.tracked and resolved.inside_worktree
    assert resolved.configured == ".githooks"


def test_hooks_path_resolves_from_a_subdirectory(repo: GitRepo) -> None:
    (repo.path / "githooks").mkdir()
    (repo.path / "src").mkdir()
    repo.git("config", "core.hooksPath", "githooks")
    resolved = hooks.resolve_hooks_dir(repo.path / "src")
    assert resolved.path == (repo.path / "githooks").resolve()
    assert resolved.inside_worktree


def test_hooks_path_outside_the_worktree_is_used(repo: GitRepo, tmp_path: Path) -> None:
    shared = tmp_path / "shared-hooks"
    shared.mkdir()
    repo.git("config", "core.hooksPath", str(shared))
    hooks.install(repo.path, "pre-push")
    assert hooks.is_own_hook(shared / "pre-push", "pre-push")
    assert not _hook(repo, "pre-push").exists()


@pytest.mark.parametrize("value", [os.devnull, "missing-dir"])
def test_hooks_path_that_is_not_a_directory_is_refused(repo: GitRepo, value: str) -> None:
    repo.git("config", "core.hooksPath", value)
    with pytest.raises(hooks.HookError, match=r"core\.hooksPath"):
        hooks.install(repo.path, "pre-commit", force=True)


def test_default_hooks_directory_is_created_and_not_inside(repo: GitRepo) -> None:
    hooks_dir = repo.git_dir / "hooks"
    for child in hooks_dir.iterdir() if hooks_dir.exists() else ():
        child.unlink()
    if hooks_dir.exists():
        hooks_dir.rmdir()
    resolved = hooks.resolve_hooks_dir(repo.path)
    assert resolved.path == hooks_dir.resolve() and hooks_dir.is_dir()
    assert not resolved.inside_worktree and not resolved.tracked


def test_linked_worktree_uses_the_common_hooks_directory(repo: GitRepo, tmp_path: Path) -> None:
    linked = tmp_path / "linked"
    repo.git("worktree", "add", "-q", "-b", "side", str(linked))
    resolved = hooks.resolve_hooks_dir(linked)
    assert resolved.path == (repo.git_dir / "hooks").resolve()
    assert resolved.toplevel == linked.resolve()
    assert not resolved.inside_worktree


def test_bare_repository_and_missing_directory_are_refused(tmp_path: Path, repo: GitRepo) -> None:
    bare = tmp_path / "bare.git"
    repo.git("init", "-q", "--bare", str(bare))
    with pytest.raises(hooks.HookError, match="no work tree"):
        hooks.install(bare, "pre-push")
    with pytest.raises(hooks.HookError, match="existing directory"):
        hooks.install(tmp_path / "missing", "pre-push")


def test_git_repository_variables_are_ignored(
    repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    repo.git("init", "-q", str(other))
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    assert hooks.resolve_hooks_dir(repo.path).path == (repo.git_dir / "hooks").resolve()


# --- the generated hooks end to end ----------------------------------------------------


def _git(repo: GitRepo, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[str]:
    env = repo.env()
    env.pop("GIT_AUTHOR_DATE")  # real hooks run in the user's environment
    return subprocess.run(
        ["git", *args],
        cwd=repo.path,
        env=env,
        input=None if stdin is None else stdin.decode(),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


@POSIX
def test_pre_commit_blocks_a_conflict_marker(repo: GitRepo) -> None:
    hooks.install(repo.path, "pre-commit")
    head = repo.rev()
    repo.write("notes.txt", CONFLICT)
    repo.stage("notes.txt")
    done = _git(repo, "commit", "-m", "conflict")
    assert done.returncode != 0
    assert "notes.txt:1 hygiene/conflict-marker error" in done.stdout + done.stderr
    assert "verdict vetoed exit 1" in done.stdout + done.stderr
    assert repo.rev() == head
    repo.write("notes.txt", "resolved\n")
    repo.stage("notes.txt")
    done = _git(repo, "commit", "-m", "resolved")
    assert done.returncode == 0, done.stdout + done.stderr
    assert repo.rev() != head


@POSIX
def test_pre_commit_reviews_the_worktree_for_a_temporary_index(repo: GitRepo) -> None:
    hooks.install(repo.path, "pre-commit")
    head = repo.rev()
    repo.write("README.md", "# demo\n" + CONFLICT)
    done = _git(repo, "commit", "-a", "-m", "all")
    output = done.stdout + done.stderr
    assert done.returncode != 0
    assert "temporary index" in output and "README.md:2 hygiene/conflict-marker" in output
    assert repo.rev() == head
    done = _git(repo, "commit", "-m", "paths", "--", "README.md")
    assert done.returncode != 0 and "temporary index" in done.stdout + done.stderr


@pytest.fixture
def remote(repo: GitRepo, tmp_path: Path) -> Path:
    """A bare ``origin`` holding ``main``, with ``refs/remotes/origin/HEAD`` set."""
    bare = tmp_path / "origin.git"
    repo.git("init", "-q", "--bare", str(bare))
    repo.git("remote", "add", "origin", str(bare))
    repo.git("push", "-q", "--no-verify", "origin", "main")
    repo.git("remote", "set-head", "origin", "main")
    return bare


@POSIX
def test_pre_push_reviews_new_and_existing_branches(repo: GitRepo, remote: Path) -> None:
    hooks.install(repo.path, "pre-push")
    repo.checkout("topic", new_branch=True)
    repo.commit_files({"notes.txt": CONFLICT}, "conflict")
    done = _git(repo, "push", "origin", "topic")
    assert done.returncode != 0
    assert "merge base with the remote HEAD" in done.stderr
    assert "hygiene/conflict-marker" in done.stderr
    assert "refs/heads/topic" not in repo.git("--git-dir", str(remote), "for-each-ref")
    repo.checkout("main")
    repo.commit_files({"more.md": "more\n"}, "clean")
    done = _git(repo, "push", "origin", "main")
    assert done.returncode == 0, done.stderr
    assert "(direct)" in done.stderr
    assert repo.git("--git-dir", str(remote), "rev-parse", "main") == repo.rev("main")


@POSIX
def test_pre_push_new_branch_without_remote_head_is_incomplete(repo: GitRepo, remote: Path) -> None:
    hooks.install(repo.path, "pre-push")
    repo.git("remote", "set-head", "origin", "--delete")
    repo.checkout("topic", new_branch=True)
    repo.commit_files({"ok.md": "fine\n"}, "fine")
    done = _git(repo, "push", "origin", "topic")
    assert done.returncode != 0 and "no unique merge base" in done.stderr


# --- pre-push records ------------------------------------------------------------------


def _prepush(repo: GitRepo, rows: str, remote: str = "origin") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-m", "codeveto.integrations.prepush", remote, "url"],
        input=rows,
        text=True,
        cwd=repo.path,
        env=repo.env(),
        capture_output=True,
        timeout=180,
        check=False,
    )


def test_each_update_is_reviewed_even_after_a_veto(repo: GitRepo) -> None:
    base = repo.rev()
    bad = repo.commit_files({"notes.txt": CONFLICT}, "bad")
    good = repo.commit_files({"notes.txt": "fine\n"}, "good")
    out = _prepush(
        repo,
        f"refs/heads/topic {bad} refs/heads/topic {base}\n"
        f"HEAD {good} refs/heads/other;literal {bad}\n",
    )
    assert out.returncode == 1, out.stderr
    assert out.stdout == ""
    assert "hygiene/conflict-marker" in out.stderr
    assert "refs/heads/other;literal" in out.stderr
    assert out.stderr.count("(direct)") == 2


def test_force_update_compares_with_the_previous_remote_tip(repo: GitRepo) -> None:
    shared = repo.commit_files({"notes.txt": CONFLICT}, "shared")
    remote_tip = repo.commit_files({"notes.txt": "fixed\n"}, "fixed")
    repo.git("switch", "-q", "-c", "diverged", shared)
    local = repo.commit_files({"README.md": "# demo\nmore\n"}, "readme")
    out = _prepush(repo, f"refs/heads/diverged {local} refs/heads/topic {remote_tip}\n")
    assert out.returncode == 1, out.stderr
    assert "hygiene/conflict-marker" in out.stderr
    # As a new branch it is compared with its merge base: only the README changed.
    repo.git("update-ref", "refs/remotes/origin/main", remote_tip)
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    out = _prepush(repo, f"HEAD {local} refs/heads/new {ZERO}\n")
    assert out.returncode == 0, out.stderr
    assert "merge base with the remote HEAD" in out.stderr


def test_new_ref_needs_a_remote_head(repo: GitRepo) -> None:
    tip = repo.rev()
    row = f"HEAD {tip} refs/heads/new {ZERO}\n"
    assert _prepush(repo, row).returncode == 2
    repo.git("update-ref", "refs/remotes/origin/main", tip)
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    assert _prepush(repo, row).returncode == 0
    # A URL (or anything that is not a remote name) has no remote HEAD.
    assert _prepush(repo, row, remote="https://example.invalid/x.git").returncode == 2
    assert _prepush(repo, row, remote="../origin").returncode == 2
    # An existing remote ref whose old tip is unknown locally cannot be reviewed.
    assert _prepush(repo, f"HEAD {tip} refs/heads/existing {'a' * 40}\n").returncode == 2


def test_deletions_and_other_refs_are_skipped(repo: GitRepo) -> None:
    tip = repo.rev()
    repo.git("update-ref", "refs/remotes/origin/main", tip)
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    out = _prepush(
        repo,
        f"(delete) {ZERO} refs/heads/old {tip}\n"
        f"refs/tags/v1 {tip} refs/tags/v1 {ZERO}\n"
        f"refs/notes/commits {tip} refs/notes/commits {ZERO}\n",
    )
    assert out.returncode == 0, out.stderr
    assert "skip deletion" in out.stderr
    assert "skip non-branch ref" in out.stderr
    assert '"refs/tags/v1" at' in out.stderr
    assert _prepush(repo, "").returncode == 0


def test_invalid_input_is_rejected_before_any_review(repo: GitRepo) -> None:
    base = repo.rev()
    valid = f"HEAD {base} refs/heads/ok {base}\n"
    for wrong in (
        f"HEAD --version refs/heads/main {base}\n",
        f"HEAD {base} refs/heads/a..b {ZERO}\n",
        f"HEAD {base} --not-a-ref {ZERO}\n",
        f"HEAD {base} refs/heads/ok {base}\n",  # duplicate
        f"HEAD {ZERO} refs/heads/old {base}\n",
        f"(delete) {ZERO} refs/heads/old {ZERO}\n",
        f"HEAD {base} refs/heads/new {'0' * 64}\n",
        f"HEAD {base} refs/heads/new {ZERO}",  # EOF mid-record
    ):
        out = _prepush(repo, valid + wrong)
        assert out.returncode == 2, (wrong, out.stderr)
        assert out.stdout == ""
        assert "(direct)" not in out.stderr


@pytest.mark.parametrize(
    "data",
    [
        b"x" * (prepush.MAX_INPUT + 1),
        b"".join(
            f"HEAD {'1' * 40} refs/heads/b{n} {'2' * 40}\n".encode()
            for n in range(prepush.MAX_UPDATES + 1)
        ),
        b"HEAD " + b"A" * 40 + b" refs/heads/x " + b"1" * 40 + b"\n",
        b"HE\x01AD " + b"1" * 40 + b" refs/heads/x " + b"2" * 40 + b"\n",
        b"HEAD " + b"1" * 40 + b" refs/heads/x.lock " + b"2" * 40 + b"\n",
        b"HEAD " + b"1" * 40 + b" refs/heads/x " + b"2" * 40 + b" extra\n",
        b"HEAD "
        + b"1" * 40
        + b" refs/heads/a "
        + b"2" * 40
        + b"\n"
        + b"HEAD "
        + b"1" * 64
        + b" refs/heads/b "
        + b"2" * 64
        + b"\n",
    ],
)
def test_parse_rejects(data: bytes) -> None:
    with pytest.raises(ValueError):
        prepush.parse(io.BytesIO(data))


def test_parse_accepts_crlf_and_sha256() -> None:
    rows = (
        b"refs/heads/a " + b"1" * 64 + b" refs/heads/a " + b"2" * 64 + b"\r\n"
        b"(delete) " + b"0" * 64 + b" refs/heads/b " + b"3" * 64 + b"\n"
    )
    first, second = prepush.parse(io.BytesIO(rows))
    assert (first.remote_ref, first.created, first.deleted) == (b"refs/heads/a", False, False)
    assert second.deleted and second.remote_oid == "3" * 64
    assert prepush.parse(io.BytesIO(b"")) == []
