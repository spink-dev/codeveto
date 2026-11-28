"""Trust-anchor fallbacks the main anchor tests leave out.

A remote-tracking ref that does not point at a commit, or a merge base Git
cannot compute, must fall through to the next source with a fixed note; a
time-limit failure must never be mistaken for a weaker but valid anchor.
"""

from __future__ import annotations

import pytest
from gitrepo import GitRepo

from codeveto import anchor as anchormod
from codeveto.anchor import HEAD_NOTE, LOCAL_REF_NOTE, resolve_anchor
from codeveto.git import Git, GitError


def _track(repo: GitRepo, target: str) -> None:
    repo.git("remote", "add", "origin", "/nonexistent/origin.git")
    repo.git("update-ref", "refs/remotes/origin/main", target)
    repo.git("config", "branch.main.remote", "origin")
    repo.git("config", "branch.main.merge", "refs/heads/main")


def test_upstream_pointing_at_a_non_commit_falls_through(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a.txt": "1\n"}, "one")
    blob = git_repo.git("rev-parse", "HEAD:a.txt")
    _track(git_repo, blob)
    resolved = resolve_anchor(git_repo.path)
    assert resolved.source == "head"
    assert resolved.oid == git_repo.rev()
    assert anchormod._NO_UPSTREAM in resolved.notes
    assert resolved.notes[-1] == HEAD_NOTE


def test_origin_head_pointing_at_a_non_commit_falls_through(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a.txt": "1\n"}, "one")
    tree = git_repo.git("rev-parse", "HEAD^{tree}")
    git_repo.git("update-ref", "refs/remotes/origin/main", tree)
    git_repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    resolved = resolve_anchor(git_repo.path)
    assert resolved.source == "head"
    assert anchormod._NO_ORIGIN_HEAD in resolved.notes


def test_merge_base_failure_falls_through_with_a_note(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = git_repo.commit_files({"a.txt": "1\n"}, "one")
    git_repo.commit_files({"a.txt": "2\n"}, "two")
    _track(git_repo, base)
    assert resolve_anchor(git_repo.path).source == "upstream"

    def shallow(self: Git, a: str, b: str) -> list[str]:
        raise GitError("Git merge-base failed", reason="failed")

    monkeypatch.setattr(Git, "merge_bases", shallow)
    resolved = resolve_anchor(git_repo.path)
    assert resolved.source == "head"
    assert "the merge base of HEAD and its upstream could not be computed" in resolved.notes
    assert LOCAL_REF_NOTE not in resolved.notes


@pytest.mark.parametrize("reason", ["time-budget", "timeout", "output-cap"])
def test_merge_base_limit_failure_is_not_a_weaker_anchor(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    base = git_repo.commit_files({"a.txt": "1\n"}, "one")
    git_repo.commit_files({"a.txt": "2\n"}, "two")
    _track(git_repo, base)

    def slow(self: Git, a: str, b: str) -> list[str]:
        raise GitError("Git exceeded a limit", reason=reason)

    monkeypatch.setattr(Git, "merge_bases", slow)
    with pytest.raises(GitError) as raised:
        resolve_anchor(git_repo.path)
    assert raised.value.reason == reason


def test_explicit_anchor_limit_failure_keeps_its_reason(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.txt": "1\n"}, "one")

    def slow(self: Git, oid: str) -> str:
        raise GitError("Git exceeded the total time budget", reason="time-budget")

    monkeypatch.setattr(Git, "resolve_anchor", slow)
    with pytest.raises(GitError) as raised:
        resolve_anchor(git_repo.path, explicit=head)
    # Not reported as a bad --anchor value: the anchor was never checked.
    assert raised.value.reason == "time-budget"


@pytest.mark.parametrize("value", ["", "HEAD", "main", "a" * 39, "A" * 40, "g" * 40])
def test_explicit_anchor_must_be_a_full_commit_id(git_repo: GitRepo, value: str) -> None:
    git_repo.commit_files({"a.txt": "1\n"}, "one")
    with pytest.raises(GitError) as raised:
        resolve_anchor(git_repo.path, explicit=value)
    assert raised.value.reason == "invalid-anchor"
