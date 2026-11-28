from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto.anchor import HEAD_NOTE, UNBORN_NOTE, ResolvedAnchor, resolve_anchor
from codeveto.git import EMPTY_TREE, GitError


def track(repo: GitRepo, upstream: str) -> None:
    """Make the current branch track a local branch (``branch.<name>.remote = .``)."""
    repo.git("branch", f"--set-upstream-to={upstream}")


def set_origin_head(repo: GitRepo, commit: str) -> None:
    repo.git("update-ref", "refs/remotes/origin/main", commit)
    repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")


def ahead_of(repo: GitRepo, branch: str = "base") -> tuple[str, str]:
    """A base commit on ``branch`` and two local commits on main; return (base, head)."""
    base = repo.commit_files({"a.py": "a\n"}, "base")
    repo.git("branch", branch)
    repo.commit_files({"a.py": "a\nb\n"}, "local 1")
    head = repo.commit_files({"a.py": "a\nb\nc\n"}, "local 2")
    return base, head


def test_explicit_anchor(git_repo: GitRepo) -> None:
    _base, head = ahead_of(git_repo)
    track(git_repo, "base")  # explicit wins over every other source
    resolved = resolve_anchor(git_repo.path, explicit=head)
    assert resolved == ResolvedAnchor(resolved.anchor, ())
    assert (resolved.oid, resolved.source) == (head, "explicit")


@pytest.mark.parametrize(
    "bad",
    ["short", "tree", "unknown", "sha256-length", "upper", "ref-name"],
)
def test_invalid_explicit_anchor_never_falls_through(git_repo: GitRepo, bad: str) -> None:
    _base, head = ahead_of(git_repo)
    track(git_repo, "base")
    value = {
        "short": head[:12],
        "tree": git_repo.git("rev-parse", "HEAD^{tree}"),
        "unknown": "1" * 40,
        "sha256-length": "a" * 64,
        "upper": head.upper(),
        "ref-name": "base",
    }[bad]
    with pytest.raises(GitError):
        resolve_anchor(git_repo.path, explicit=value)


def test_upstream_merge_base(git_repo: GitRepo) -> None:
    base, head = ahead_of(git_repo)
    git_repo.checkout("base")
    git_repo.commit_files({"other.py": "o\n"}, "upstream moved on")
    git_repo.checkout("main")
    track(git_repo, "base")
    set_origin_head(git_repo, head)  # lower priority, never consulted
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source, resolved.notes) == (base, "upstream", ())


def test_remote_tracking_upstream(git_repo: GitRepo, make_git_repo: Callable[..., GitRepo]) -> None:
    origin = make_git_repo("origin")
    shared = origin.commit_files({"a.py": "a\n"}, "shared")
    git_repo.git("remote", "add", "origin", str(origin.path))
    git_repo.git("fetch", "-q", "origin")
    git_repo.git("checkout", "-q", "-b", "feature", "--track", "origin/main")
    git_repo.commit_files({"a.py": "a\nb\n"}, "feature work")
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (shared, "upstream")


def test_origin_head_without_upstream(git_repo: GitRepo) -> None:
    base, _head = ahead_of(git_repo)
    set_origin_head(git_repo, base)
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (base, "origin-head")
    assert resolved.notes == ("the current branch has no upstream with a remote-tracking branch",)


def test_upstream_without_merge_base_falls_through(git_repo: GitRepo) -> None:
    base, _head = ahead_of(git_repo)
    git_repo.git("checkout", "-q", "--orphan", "unrelated")
    git_repo.git("rm", "-q", "-rf", "--cached", ".")
    git_repo.commit_files({"u.py": "u\n"}, "unrelated root")
    git_repo.checkout("main")
    track(git_repo, "unrelated")
    set_origin_head(git_repo, base)
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (base, "origin-head")
    assert resolved.notes == (
        "HEAD and its upstream have no merge base; a unique merge base is required",
    )


def criss_cross(repo: GitRepo) -> None:
    """``left`` and ``right`` with two merge bases; HEAD on ``right``."""
    repo.commit_files({"a": "0\n"}, "root")
    repo.checkout("left", new_branch=True)
    repo.commit_files({"l": "1\n"}, "l1")
    repo.checkout("main")
    repo.checkout("right", new_branch=True)
    repo.commit_files({"r": "1\n"}, "r1")
    left_tip, right_tip = repo.rev("left"), repo.rev("right")
    repo.merge(left_tip, "right merges left")
    repo.checkout("left")
    repo.merge(right_tip, "left merges right")
    repo.commit_files({"l": "2\n"}, "l2")
    repo.checkout("right")
    repo.commit_files({"r": "2\n"}, "r2")


def test_ambiguous_merge_bases_fall_through_to_head(git_repo: GitRepo) -> None:
    criss_cross(git_repo)
    track(git_repo, "left")
    set_origin_head(git_repo, git_repo.rev("left"))
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (git_repo.rev("HEAD"), "head")
    assert resolved.notes == (
        "HEAD and its upstream have 2 merge bases; a unique merge base is required",
        "HEAD and refs/remotes/origin/HEAD have 2 merge bases; a unique merge base is required",
        HEAD_NOTE,
    )


def test_head_fallback_is_unprotected(git_repo: GitRepo) -> None:
    _, head = ahead_of(git_repo)
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (head, "head")
    assert resolved.notes == (
        "the current branch has no upstream with a remote-tracking branch",
        "refs/remotes/origin/HEAD is not set",
        HEAD_NOTE,
    )
    assert "unprotected" in HEAD_NOTE


def test_detached_head(git_repo: GitRepo) -> None:
    base, head = ahead_of(git_repo)
    git_repo.git("checkout", "-q", "--detach", head)
    set_origin_head(git_repo, base)
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (base, "origin-head")
    assert resolved.notes == ("HEAD is detached, so it has no upstream",)


def test_dangling_origin_head(git_repo: GitRepo) -> None:
    _, _head = ahead_of(git_repo)
    git_repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone")
    resolved = resolve_anchor(git_repo.path)
    assert resolved.source == "head"
    assert "refs/remotes/origin/HEAD is not set" in resolved.notes


def test_unborn_head_is_the_empty_tree(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("unborn")
    repo.write("a.py", "a\n")
    resolved = resolve_anchor(repo.path)
    assert (resolved.oid, resolved.source, resolved.notes) == (
        EMPTY_TREE["sha1"],
        "head",
        (UNBORN_NOTE,),
    )
    sha256 = make_git_repo("unborn256", object_format="sha256")
    assert resolve_anchor(sha256.path).oid == EMPTY_TREE["sha256"]


def test_sha256_upstream(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("sha256", object_format="sha256")
    base, _ = ahead_of(repo)
    track(repo, "base")
    resolved = resolve_anchor(repo.path)
    assert (resolved.oid, resolved.source) == (base, "upstream")
    assert len(resolved.oid) == 64


def test_upstream_named_like_an_option_or_hex(git_repo: GitRepo) -> None:
    """Branch names are never passed to Git: only the fixed ``@{upstream}`` spec."""
    base, _head = ahead_of(git_repo, branch="deadbeef")
    track(git_repo, "deadbeef")
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (base, "upstream")


def test_missing_repository(tmp_path: Path) -> None:
    with pytest.raises(GitError) as raised:
        resolve_anchor(tmp_path / "nope")
    assert raised.value.reason == "os"
