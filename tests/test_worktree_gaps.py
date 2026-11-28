"""Worktree-mode failure paths the main worktree tests leave out.

Unreadable files and directories, a failed untracked listing, local ignore
rules that cannot be evaluated, anchor ignore files that cannot be used and
races while opening a file must each surface as an issue or a skipped file
(the review is incomplete), never as a clean, shorter change.
"""

from __future__ import annotations

import errno
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import worktree
from codeveto.git import Anchor, Git, GitError, Limits
from codeveto.model import Changeset, FileChange

pytestmark = pytest.mark.skipif(os.name != "posix", reason="worktree review needs POSIX")
ROOT = os.name == "posix" and os.geteuid() == 0
needs_permissions = pytest.mark.skipif(ROOT, reason="root reads files without permission")


def review(repo: GitRepo, anchor: str, **kwargs: Limits) -> Changeset:
    return worktree.read_worktree(repo.path, anchor=Anchor(anchor, "explicit"), **kwargs)


def by_path(changeset: Changeset) -> dict[str, FileChange]:
    return {f.path: f for f in changeset.files}


def problems(changeset: Changeset) -> list[str]:
    """Every review-level and per-file issue: any of them makes the review incomplete."""
    return [*changeset.issues, *(i for f in changeset.files for i in f.issues)]


@pytest.fixture
def locked(git_repo: GitRepo) -> Iterator[list[Path]]:
    """Paths whose permissions a test removes; restored so tmp cleanup works."""
    paths: list[Path] = []
    yield paths
    for path in paths:
        path.chmod(0o755 if path.is_dir() else 0o644)


@needs_permissions
def test_unreadable_modified_file_is_reported(git_repo: GitRepo, locked: list[Path]) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n", "b.py": "y = 1\n"}, "base")
    path = git_repo.write("a.py", "x = 2\n")
    git_repo.write("b.py", "y = 2\n")
    path.chmod(0)
    locked.append(path)
    changeset = review(git_repo, head)
    files = by_path(changeset)
    # The index blob stands in for the unread file, so no stale content is reviewed
    # as if it were the change, and the path is named as not read.
    assert "a.py" not in files
    assert "a.py: file could not be read" in changeset.issues
    assert files["b.py"].new_text == "y = 2\n"


@needs_permissions
def test_unreadable_unchanged_file_is_still_reported(git_repo: GitRepo, locked: list[Path]) -> None:
    # The index blob equals the anchor's, so the comparison lists nothing for the
    # path; the review must still say that its working-tree content was not read.
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    path = git_repo.path / "a.py"
    path.chmod(0)
    locked.append(path)
    changeset = review(git_repo, head)
    assert changeset.files == ()
    assert changeset.issues == ("a.py: file could not be read",)


@needs_permissions
def test_unreadable_untracked_file_is_reported(git_repo: GitRepo, locked: list[Path]) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    path = git_repo.write("new.py", "import os\n")
    path.chmod(0)
    locked.append(path)
    assert "new.py: file could not be read" in problems(review(git_repo, head))


@needs_permissions
def test_unreadable_directory_of_a_tracked_file(git_repo: GitRepo, locked: list[Path]) -> None:
    head = git_repo.commit_files({"pkg/a.py": "x = 1\n"}, "base")
    git_repo.write("pkg/a.py", "x = 2\n")
    directory = git_repo.path / "pkg"
    directory.chmod(0)
    locked.append(directory)
    found = problems(review(git_repo, head))
    assert any(p.startswith("pkg/a.py: ") for p in found), found


def test_file_where_a_directory_was_reads_as_deleted(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"pkg/a.py": "x = 1\n"}, "base")
    git_repo.remove("pkg/a.py")
    if (git_repo.path / "pkg").exists():
        (git_repo.path / "pkg").rmdir()
    git_repo.write("pkg", "now a file\n")
    files = by_path(review(git_repo, head))
    assert files["pkg/a.py"].new_text is None and files["pkg/a.py"].old_text == "x = 1\n"
    assert files["pkg"].new_text == "now a file\n"


def test_file_swapped_for_a_symlink_while_opening(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    git_repo.write("a.py", "x = 2\n")
    real_open = os.open

    def racing(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if path == b"a.py" and kwargs.get("dir_fd") is not None:
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(worktree.os, "open", racing)
    changeset = review(git_repo, head)
    assert "a.py" not in by_path(changeset)
    assert "a.py: file changed while it was being read" in changeset.issues


def test_untracked_listing_over_a_limit_is_reported(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    git_repo.write("new.py", "import os\n")
    real = Git.run_status

    def capped(self: Git, args: list[str], **kwargs: object) -> tuple[int, bytes]:
        if args[:2] == ["ls-files", "-z"] and "--others" in args:
            raise GitError("Git ls-files exceeded its output cap", reason="output-cap")
        return real(self, args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Git, "run_status", capped)
    changeset = review(git_repo, head)
    assert "new.py" not in by_path(changeset)
    assert (
        "untracked files could not be listed within the Git limits; they were not reviewed"
        in changeset.issues
    )


def test_untracked_listing_failure_of_another_kind_raises(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    real = Git.run_status

    def failing(self: Git, args: list[str], **kwargs: object) -> tuple[int, bytes]:
        if "--others" in args:
            raise GitError("Git ls-files failed", reason="failed")
        return real(self, args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Git, "run_status", failing)
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "failed"


def test_local_ignore_check_failure_is_reported(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    git_repo.write("new.py", "import os\n")
    real = Git.run_status

    def failing(self: Git, args: list[str], **kwargs: object) -> tuple[int, bytes]:
        if args[0] == "check-ignore":
            raise GitError("Git check-ignore timed out", reason="timeout")
        return real(self, args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Git, "run_status", failing)
    changeset = review(git_repo, head)
    assert by_path(changeset)["new.py"].new_text == "import os\n"
    assert (
        "local ignore rules could not be evaluated; files they hide are not flagged"
        in changeset.issues
    )


def test_local_ignore_check_time_budget_is_not_swallowed(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    git_repo.write("new.py", "import os\n")
    real = Git.run_status

    def failing(self: Git, args: list[str], **kwargs: object) -> tuple[int, bytes]:
        if args[0] == "check-ignore":
            raise GitError("Git exceeded the total time budget", reason="time-budget")
        return real(self, args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Git, "run_status", failing)
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "time-budget"


def test_info_exclude_that_is_not_a_regular_file_is_reported(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    git_repo.write("new.py", "import os\n")
    exclude = git_repo.git_dir / "info" / "exclude"
    exclude.parent.mkdir(exist_ok=True)
    exclude.unlink(missing_ok=True)
    os.mkfifo(exclude)
    changeset = review(git_repo, head)
    assert by_path(changeset)["new.py"].new_text == "import os\n"
    assert "info/exclude could not be read; files it hides are not flagged" in changeset.issues


def test_anchor_ignore_file_over_the_size_limit_is_not_applied(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({".gitignore": "*.log\n" + "#" * 200 + "\n"}, "base")
    git_repo.write("debug.log", "token\n")
    changeset = review(git_repo, head, limits=Limits(max_file_bytes=100))
    assert ".gitignore: anchor ignore file exceeds a size limit; not applied" in changeset.issues
    # Its rules were not applied, so the file they would hide is reviewed.
    assert by_path(changeset)["debug.log"].new_text == "token\n"


def test_missing_anchor_ignore_blob_is_reported(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"sub/.gitignore": "*.log\n", "a.py": "x\n"}, "base")
    blob = git_repo.git("rev-parse", f"{head}:sub/.gitignore")
    (git_repo.git_dir / "objects" / blob[:2] / blob[2:]).unlink()
    git_repo.write("sub/debug.log", "token\n")
    changeset = review(git_repo, head)
    assert (
        "sub/.gitignore: anchor ignore file unavailable; its rules were not applied"
        in changeset.issues
    )
    assert by_path(changeset)["sub/debug.log"].new_text == "token\n"


# --- the walker on its own --------------------------------------------------------------


def _walker(top: Path, *, deadline: float = float("inf"), limit: int = 1 << 20) -> worktree._Walker:
    root = os.open(top, os.O_RDONLY | worktree._O_DIRECTORY)
    return worktree._Walker(root, "sha1", limit, 1 << 20, deadline)


def test_walker_states(tmp_path: Path) -> None:
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "f").write_bytes(b"data")
    (tmp_path / "file").write_bytes(b"x")
    (tmp_path / "link").symlink_to("dir")
    os.mkfifo(tmp_path / "fifo")
    walker = _walker(tmp_path)
    try:
        assert walker.inspect((b"dir", b"f")).data == b"data"
        assert walker.inspect((b"dir",)).kind == "directory"
        assert walker.inspect((b"fifo",)).kind == "special"
        assert walker.inspect((b"link", b"f")).kind == "symlinked-parent"
        assert walker.inspect((b"file", b"below")).kind == "absent"
        assert walker.inspect((b"missing", b"below")).kind == "absent"
        assert walker.inspect((b"link",)).kind == "symlink"
        # Remembered: a failed directory is not opened again.
        assert walker.failed[(b"link",)] == "symlinked-parent"
        assert walker.submodule((b"link", b"sub")) == ("symlinked-parent", False, False)
        assert walker.submodule((b"file",)) == ("other", False, False)
        assert walker.submodule((b"missing",)) == ("absent", False, False)
        assert walker.ignore_files_regular((b"link",)) is True  # nothing below was read
    finally:
        walker.close()


def test_walker_stops_reading_at_the_deadline(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"data")
    walker = _walker(tmp_path, deadline=float("-inf"))
    try:
        with pytest.raises(GitError) as raised:
            walker.inspect((b"f",))
        assert raised.value.reason == "time-budget"
    finally:
        walker.close()


def test_walker_read_error_after_open_is_an_error_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "f").write_bytes(b"data")

    def broken(fd: int, size: int) -> bytes:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(worktree, "_read", broken)
    walker = _walker(tmp_path)
    try:
        assert walker.inspect((b"f",)).kind == "error"
    finally:
        walker.close()


def test_walker_flags_a_gitignore_that_is_not_a_regular_file(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    os.mkfifo(tmp_path / "sub" / ".gitignore")
    walker = _walker(tmp_path)
    try:
        assert walker.ignore_files_regular(()) is True
        assert walker.ignore_files_regular((b"sub",)) is False
    finally:
        walker.close()


def test_read_regular_refuses_special_and_oversized_files(tmp_path: Path) -> None:
    assert worktree._read_regular(tmp_path / "absent", 10) is None
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(OSError, match="not a regular file"):
        worktree._read_regular(tmp_path / "fifo", 10)
    (tmp_path / "big").write_bytes(b"x" * 11)
    with pytest.raises(OSError, match="too large"):
        worktree._read_regular(tmp_path / "big", 10)
    (tmp_path / "target").write_bytes(b"x")
    (tmp_path / "link").symlink_to("target")
    with pytest.raises(OSError, match="not a regular file"):
        worktree._read_regular(tmp_path / "link", 10)
