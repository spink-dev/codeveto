"""``Changeset.snapshot``: the tree OID of the reviewed index or working tree (AI ``run_id``)."""

from __future__ import annotations

import os

import pytest
from gitrepo import GitRepo

from codeveto.git import Anchor, read_commit, read_range, read_staged
from codeveto.model import Changeset
from codeveto.worktree import read_worktree


def test_changeset_snapshot_defaults_to_none_and_is_type_checked() -> None:
    assert Changeset("range", None, None, None, None, "base").snapshot is None
    with pytest.raises(TypeError, match="snapshot"):
        Changeset("staged", None, None, None, None, "head", snapshot=1)  # type: ignore[arg-type]


def test_staged_snapshot_is_the_index_tree(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"})
    git_repo.write("a.py", "x = 2\n")
    git_repo.stage("a.py")
    git_repo.write("a.py", "x = 3\n")  # unstaged edits are not in the staged snapshot
    changeset = read_staged(git_repo.path, anchor=Anchor(head, "head"))
    assert changeset.snapshot == git_repo.git("write-tree")
    assert changeset.snapshot != git_repo.git("rev-parse", "HEAD^{tree}")


@pytest.mark.skipif(os.name == "nt", reason="worktree review needs POSIX")
def test_worktree_snapshot_is_the_working_tree(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "x = 1\n"})
    git_repo.write("a.py", "x = 2\n")
    git_repo.write("b.py", "y = 1\n")
    changeset = read_worktree(git_repo.path, anchor=Anchor(head, "explicit"))
    git_repo.stage()
    assert changeset.snapshot == git_repo.git("write-tree")
    git_repo.write("a.py", "x = 9\n")
    again = read_worktree(git_repo.path, anchor=Anchor(head, "explicit"))
    assert again.snapshot is not None and again.snapshot != changeset.snapshot


def test_revision_modes_have_no_snapshot(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({"a.py": "x = 1\n"})
    head = git_repo.commit_files({"a.py": "x = 2\n"})
    assert read_range(git_repo.path, base, head).snapshot is None
    assert read_commit(git_repo.path, head).snapshot is None
