from __future__ import annotations

import json
import os
import random
import shutil
import socket
import stat
import sys
import time
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import worktree
from codeveto.anchor import resolve_anchor
from codeveto.git import (
    CONFIG_OVERRIDES,
    EMPTY_TREE,
    FLAG_INVALID_PATH,
    FLAG_MODE_CHANGE,
    Anchor,
    GitError,
    Limits,
)
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Hunk
from codeveto.worktree import FLAG_IGNORED_LOCALLY, anchor_excludes, read_worktree

# Descriptor-relative reads, FIFOs, sockets, symlinks and exec bits are POSIX.
posix_only = pytest.mark.skipif(os.name == "nt", reason="worktree review needs POSIX")


def files(changeset: Changeset) -> dict[str, FileChange]:
    return {f.path: f for f in changeset.files}


def review(repo: GitRepo, anchor: str, *, limits: Limits | None = None) -> Changeset:
    kwargs = {"limits": limits} if limits is not None else {}
    return read_worktree(repo.path, anchor=Anchor(anchor, "explicit"), **kwargs)


def track_remote(repo: GitRepo, commit: str) -> None:
    """Make main track ``origin/main``, a remote-tracking ref set to ``commit``."""
    repo.git("remote", "add", "origin", "/nonexistent/origin.git")
    repo.git("update-ref", "refs/remotes/origin/main", commit)
    repo.git("config", "branch.main.remote", "origin")
    repo.git("config", "branch.main.merge", "refs/heads/main")


def skipped(change: FileChange, reason: str) -> None:
    assert f"skipped:{reason}" in change.flags, change.flags
    assert change.issues
    assert change.new_text is None
    assert change.old_text is None
    assert change.hunks == ()


def state(repo: GitRepo) -> dict[str, object]:
    """Everything a review must leave untouched: index, refs, HEAD, working tree."""
    tree = {}
    for path in sorted(repo.path.rglob("*")):
        if ".git" in path.relative_to(repo.path).parts:
            continue
        info = path.lstat()
        tree[str(path)] = (info.st_mode, info.st_size, info.st_mtime_ns)
    index = repo.git_dir / "index"
    return {
        "index": index.read_bytes() if index.exists() else None,
        "index_mtime": index.stat().st_mtime_ns if index.exists() else None,
        "head": (repo.git_dir / "HEAD").read_bytes(),
        "refs": repo.git("for-each-ref", "--format=%(refname) %(objectname)"),
        "tree": tree,
        "git_dir": sorted(str(p) for p in repo.git_dir.rglob("*")),
    }


# --- one review, every kind of change -------------------------------------------


@posix_only
def test_every_kind_of_change_in_one_review(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files(
        {
            "committed.py": "c1\nc2\n",
            "staged.py": "s1\ns2\n",
            "unstaged.py": "u1\nu2\n",
            "gone.py": "g1\ng2\n",
            "old_name.py": "".join(f"line {i} of the renamed file\n" for i in range(10)),
            "moved.py": "".join(f"line {i} of the moved file\n" for i in range(10)),
            "same.py": "same\n",
        },
        "anchor",
    )
    git_repo.commit_files({"committed.py": "c1\nC2\n"}, "after the anchor")
    git_repo.write("staged.py", "s1\nS2\n")
    git_repo.stage("staged.py")
    git_repo.write("unstaged.py", "u1\nu2\nu3\n")
    git_repo.write("new.py", "n1\n")
    (git_repo.path / "gone.py").unlink()
    git_repo.rename("old_name.py", "new_name.py")
    (git_repo.path / "moved.py").rename(git_repo.path / "moved_here.py")  # not staged
    before = state(git_repo)

    changeset = review(git_repo, anchor)

    assert changeset.mode == "worktree"
    assert (changeset.base, changeset.head, changeset.merge_base) == (anchor, None, None)
    assert (changeset.anchor, changeset.anchor_source) == (anchor, "explicit")
    assert changeset.issues == ()
    got = files(changeset)
    assert sorted(got) == [
        "committed.py",
        "gone.py",
        "moved_here.py",
        "new.py",
        "new_name.py",
        "staged.py",
        "unstaged.py",
    ]
    assert got["committed.py"].added_lines == frozenset({2})
    assert got["staged.py"].added_lines == frozenset({2})
    assert got["unstaged.py"].added_lines == frozenset({3})
    assert got["new.py"].status is FileStatus.ADDED
    assert got["new.py"].new_text == "n1\n"
    assert got["gone.py"].status is FileStatus.DELETED
    assert got["gone.py"].old_text == "g1\ng2\n"
    for new, old in (("new_name.py", "old_name.py"), ("moved_here.py", "moved.py")):
        assert got[new].status is FileStatus.RENAMED
        assert got[new].old_path == old
        assert got[new].similarity == 100
        assert got[new].hunks == ()
    assert state(git_repo) == before


@posix_only
def test_commit_then_review(git_repo: GitRepo) -> None:
    """A change committed after the anchor is still reviewed, worktree clean."""
    base = git_repo.commit_files({"app.py": "safe = 1\n"}, "base")
    track_remote(git_repo, base)
    git_repo.commit_files({"app.py": "safe = 1\nrisky = 2\n"}, "agent commit")
    resolved = resolve_anchor(git_repo.path)
    assert (resolved.oid, resolved.source) == (base, "upstream")
    changeset = read_worktree(git_repo.path, anchor=resolved.anchor)
    assert changeset.anchor_source == "upstream"
    change = files(changeset)["app.py"]
    assert change.added_lines == frozenset({2})
    assert change.new_text == "safe = 1\nrisky = 2\n"


@posix_only
def test_clean_worktree_at_anchor_has_no_changes(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n", "dir/b.py": "b\n", ".gitignore": "*.log\n"})
    git_repo.write("x.log", "ignored\n")
    changeset = review(git_repo, head)
    assert changeset.files == ()
    assert changeset.issues == ()


@posix_only
def test_unborn_head_compares_with_the_empty_tree(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("unborn")
    repo.write("first.py", "print(1)\n")
    repo.write("staged.py", "s\n")
    repo.stage("staged.py")
    resolved = resolve_anchor(repo.path)
    assert (resolved.oid, resolved.source) == (EMPTY_TREE["sha1"], "head")
    changeset = read_worktree(repo.path, anchor=resolved.anchor)
    assert changeset.base is None
    assert changeset.anchor == EMPTY_TREE["sha1"]
    got = files(changeset)
    assert sorted(got) == ["first.py", "staged.py"]
    assert all(change.status is FileStatus.ADDED for change in got.values())


@posix_only
def test_subdirectory_reviews_the_whole_working_tree(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"top.py": "t\n", "sub/inner.py": "i\n"})
    git_repo.write("top.py", "t\nT\n")
    git_repo.write("sub/inner.py", "i\nI\n")
    changeset = read_worktree(git_repo.path / "sub", anchor=Anchor(head, "head"))
    assert sorted(files(changeset)) == ["sub/inner.py", "top.py"]


@posix_only
def test_sha256_repository(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("sha256", object_format="sha256")
    head = repo.commit_files({"a.py": "a\n"})
    repo.write("a.py", "a\nb\n")
    repo.write("new.py", "n\n")
    got = files(review(repo, head))
    assert got["a.py"].added_lines == frozenset({2})
    assert got["new.py"].status is FileStatus.ADDED


@posix_only
def test_bare_repository_is_refused(git_repo: GitRepo, tmp_path: Path) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    bare = tmp_path / "bare.git"
    git_repo.git("clone", "-q", "--bare", str(git_repo.path), str(bare))
    with pytest.raises(GitError) as raised:
        read_worktree(bare, anchor=Anchor(head, "head"))
    assert raised.value.reason == "no-worktree"


@posix_only
def test_anchor_must_be_a_commit_or_the_empty_tree(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    tree = git_repo.git("rev-parse", "HEAD^{tree}")
    with pytest.raises(GitError) as raised:
        review(git_repo, tree)
    assert raised.value.reason == "invalid-anchor"
    with pytest.raises(GitError):
        review(git_repo, EMPTY_TREE["sha256"])
    with pytest.raises(TypeError):
        read_worktree(git_repo.path, anchor=head)  # type: ignore[arg-type]


def test_unsupported_platform(git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    monkeypatch.setattr(worktree, "_SUPPORTED", False)
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "unsupported-platform"


# --- index handling -----------------------------------------------------------------


@posix_only
def test_index_flags_are_not_trusted(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"assumed.py": "a\n", "sparse.py": "s\n", "hidden.py": "h\n"})
    git_repo.git("update-index", "--assume-unchanged", "assumed.py")
    git_repo.git("update-index", "--skip-worktree", "sparse.py", "hidden.py")
    git_repo.write("assumed.py", "a\nevil = 1\n")
    git_repo.write("hidden.py", "h\nevil = 2\n")
    (git_repo.path / "sparse.py").unlink()  # outside a sparse checkout: not a deletion
    assert git_repo.git("status", "--porcelain") == ""  # plain Git sees nothing
    got = files(review(git_repo, head))
    assert sorted(got) == ["assumed.py", "hidden.py"]
    assert got["assumed.py"].added_lines == frozenset({2})
    assert got["hidden.py"].added_lines == frozenset({2})


@posix_only
def test_split_index(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.git("update-index", "--split-index")
    git_repo.write("b.py", "b\n")
    git_repo.stage("b.py")
    git_repo.write("a.py", "a\nA\n")
    got = files(review(git_repo, head))
    assert sorted(got) == ["a.py", "b.py"]


@posix_only
def test_without_index_file_everything_is_untracked(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n", ".gitignore": "*.log\n"})
    (git_repo.git_dir / "index").unlink()
    git_repo.write("x.log", "ignored\n")
    changeset = review(git_repo, head)
    assert changeset.files == ()  # same content, now untracked


@posix_only
def test_unmerged_paths_review_the_working_tree_file(git_repo: GitRepo) -> None:
    git_repo.commit_files({"c.txt": "base\n"}, "base")
    git_repo.checkout("other", new_branch=True)
    git_repo.commit_files({"c.txt": "other\n"}, "other")
    git_repo.checkout("main")
    head = git_repo.commit_files({"c.txt": "main\n"}, "main")
    git_repo.run("merge", "-q", "other", check=False)
    change = files(review(git_repo, head))["c.txt"]
    assert change.new_text is not None
    assert "<<<<<<<" in change.new_text
    assert change.added_lines


@posix_only
def test_gitlinks_are_kept_from_the_index(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.add_submodule("vendor/lib", head)
    (git_repo.path / "vendor/lib").mkdir(parents=True)  # not checked out: empty
    changeset = review(git_repo, head)
    change = files(changeset)["vendor/lib"]
    assert change.kind is FileKind.SUBMODULE
    assert change.submodule_new == head
    assert changeset.issues == ()


@posix_only
def test_tracked_files_in_an_ignored_directory_are_reviewed(git_repo: GitRepo) -> None:
    git_repo.write(".gitignore", "build/\n")
    git_repo.write("build/keep.txt", "k\n")
    git_repo.git("add", "-f", ".gitignore", "build/keep.txt")
    head = git_repo.commit("forced into an ignored directory", stage=False)
    git_repo.write("build/keep.txt", "k\nchanged\n")
    git_repo.write("build/new.txt", "ignored like Git ignores it\n")
    got = files(review(git_repo, head))
    assert sorted(got) == ["build/keep.txt"]
    assert got["build/keep.txt"].added_lines == frozenset({2})


@posix_only
def test_file_and_directory_swaps(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"was_file": "f\n", "was_dir/inner.py": "i\n"})
    (git_repo.path / "was_file").unlink()
    git_repo.write("was_file/now_inside.py", "x\n")
    shutil.rmtree(git_repo.path / "was_dir")
    git_repo.write("was_dir", "now a file\n")
    got = files(review(git_repo, head))
    assert got["was_file"].status is FileStatus.DELETED
    assert got["was_file/now_inside.py"].status is FileStatus.ADDED
    assert got["was_dir/inner.py"].status is FileStatus.DELETED
    assert got["was_dir"].status is FileStatus.ADDED
    assert all(not c.issues for c in got.values())


# --- CR at end of line and modes ------------------------------------------------


@posix_only
def test_crlf_only_changes_count_as_unchanged(git_repo: GitRepo) -> None:
    head = git_repo.commit_files(
        {"lf.txt": "a\nb\nc\n", "partial.txt": "a\nb\nc\n", "crlf.txt": "a\r\nb\r\n"}
    )
    git_repo.write("lf.txt", "a\r\nb\r\nc\r\n")  # what core.autocrlf checks out
    git_repo.write("partial.txt", "a\r\nB\r\nc\r\n")
    git_repo.write("crlf.txt", "a\nb\n")
    got = files(review(git_repo, head))
    assert "lf.txt" not in got
    assert got["partial.txt"].hunks == (Hunk(2, 1, 2, 1),)
    assert got["partial.txt"].added_lines == frozenset({2})
    assert got["partial.txt"].new_text == "a\r\nB\r\nc\r\n"
    assert got["crlf.txt"].status is FileStatus.MODIFIED
    assert got["crlf.txt"].hunks == ()
    assert got["crlf.txt"].added_lines == frozenset()


@posix_only
def test_executable_bit_change(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"run.sh": "#!/bin/sh\necho hi\n", "tool.py": "x\n"})
    git_repo.chmod("run.sh", executable=True)
    git_repo.write("new.sh", "#!/bin/sh\n", executable=True)
    got = files(review(git_repo, head))
    assert FLAG_MODE_CHANGE in got["run.sh"].flags
    assert (got["run.sh"].old_mode, got["run.sh"].new_mode) == ("100644", "100755")
    assert got["run.sh"].hunks == ()
    assert got["new.sh"].new_mode == "100755"
    assert "tool.py" not in got


# --- ignore rules ---------------------------------------------------------------------


def test_anchor_excludes_rewrites_patterns() -> None:
    nested = (
        b"\xef\xbb\xbfname\n/anch\nx/y\n!neg\ndir/\n\\#lit\n# comment\n\n"
        b"sp   \nesc\\ \n!\n/\n//\nnul\0tail\ncr\r\r\n  lead\nlast"
    )
    out = anchor_excludes(
        [
            (b"a/b/", nested),
            (b"we[ird]*?/", b"*.tmp\n"),
            (b"", b"# c\n*.log\n/top\n!/top/keep\n"),
            (b"a/", b"z\r\n"),
        ]
    )
    assert out.endswith(b"\r\n")
    assert out.split(b"\r\n")[:-1] == [
        b"*.log",
        b"/top",
        b"!/top/keep",
        b"/a/**/z",
        b"/we\\[ird]\\*\\?/**/*.tmp",
        b"/a/b/**/name",
        b"/a/b/anch",
        b"/a/b/x/y",
        b"!/a/b/**/neg",
        b"/a/b/**/dir/",
        b"/a/b/**/\\#lit",
        b"/a/b/**/sp",
        b"/a/b/**/esc\\ ",
        b"/a/b/**/nul",
        b"/a/b/**/cr\r",
        b"/a/b/**/  lead",
        b"/a/b/**/last",
    ]


# The anchor's ignore files and untracked candidates; the expected outcome for
# each candidate comes from real `git check-ignore` in the same repository.
MATRIX_IGNORES = {
    ".gitignore": (
        "# comment\n*.log\n!keep.log\n/rootonly.txt\nbuild/\n!/build/rescued.txt\n"
        "docs/*.tmp\n**/cache/\ndeep/**/x.bin\n\\#hash.txt\n\\!bang.txt\n"
        "trailing.txt   \nescaped\\ \nname[0-9].dat\n?.q\n"
    ),
    "a/.gitignore": (
        "*.pyc\n!important.pyc\n/anchored.txt\nsub/dironly/\nnested/*.md\n**/deepname\n"
        "foo\nlocal/\n!*.log\n"
    ),
    "a/b/.gitignore": "\ufeff*.txt\r\n!keep.txt\r\n/x/\r\n!foo\r\ncrlf.dat\r\n",
    "we[ird]/.gitignore": "*.tmp\n/only.here\n",
    "st*r/.gitignore": "*.tmp\n",
}
MATRIX_CANDIDATES = [
    *"""
    x.log keep.log a/x.log a/b/x.log deep/q.log rootonly.txt a/rootonly.txt
    build/out.o build/rescued.txt a/build/out.o docs/a.tmp docs/sub/a.tmp a/docs/a.tmp
    cache/c.dat a/cache/c.dat a/b/cache/c.dat deep/x.bin deep/one/two/x.bin a/deep/x.bin
    #hash.txt !bang.txt trailing.txt escaped name1.dat namex.dat a.q ab.q
    a/m.pyc a/important.pyc a/sub/m.pyc m.pyc a/anchored.txt a/sub/anchored.txt anchored.txt
    a/sub/dironly/f.txt a/dironly/f.txt a/nested/r.md a/nested/deeper/r.md a/r.md
    a/x/y/deepname a/deepname deepname a/foo a/z/foo foo a/b/foo
    a/local/l.txt a/b/local/l.txt local/l.txt a/c/local
    a/b/n.txt a/b/keep.txt a/b/c/n.txt a/b/x/n.py a/b/c/x/n.py a/b/crlf.dat
    we[ird]/f.tmp we[ird]/sub/f.tmp wei/f.tmp we[ird]/only.here we[ird]/sub/only.here
    st*r/f.tmp star/f.tmp plain.py a/plain.py a/b/plain.py
    """.split(),  # noqa: SIM905
    "escaped ",
]


def git_paths(repo: GitRepo, *args: str, data: bytes = b"") -> set[bytes]:
    out = repo.run("-c", "core.ignorecase=false", *args, input=data, check=False)
    return set(out.split(b"\0")[:-1])


@posix_only
def test_exclusion_matches_git_check_ignore(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files(dict(MATRIX_IGNORES), "ignore rules")
    for path in MATRIX_CANDIDATES:
        git_repo.write(path, f"{path}\n")
    candidates = {p.encode() for p in MATRIX_CANDIDATES}
    data = b"".join(p + b"\0" for p in sorted(candidates))
    ignored = git_paths(git_repo, "check-ignore", "-z", "--stdin", "--no-index", data=data)
    shown = git_paths(git_repo, "ls-files", "-z", "--others", "--exclude-standard")
    assert shown == candidates - ignored  # the two Git oracles agree
    # The matrix exercises both outcomes for the subtle rules.
    for path in (b"a/b/x.log", b"a/b/keep.txt", b"a/b/foo", b"wei/f.tmp", b"star/f.tmp"):
        assert path not in ignored, path
    for path in (b"build/rescued.txt", b"a/b/c/n.txt", b"a/b/crlf.dat", b"we[ird]/f.tmp"):
        assert path in ignored, path

    changeset = review(git_repo, anchor)
    reviewed = {c.path.encode() for c in changeset.files if c.status is FileStatus.ADDED}
    assert reviewed == candidates - ignored
    assert not any(FLAG_IGNORED_LOCALLY in c.flags for c in changeset.files)

    # Working-tree rules never exclude: ignoring everything locally changes
    # nothing but the flags (and the edited ignore files themselves).
    git_repo.write(".gitignore", "*\n")
    git_repo.write("a/.gitignore", "*\n")
    got = files(review(git_repo, anchor))
    added = {path.encode() for path, c in got.items() if c.status is FileStatus.ADDED}
    assert added == candidates - ignored
    for path in added:
        assert FLAG_IGNORED_LOCALLY in got[path.decode()].flags
    assert got[".gitignore"].status is FileStatus.MODIFIED


@posix_only
def test_gitignore_changed_in_worktree_cannot_hide_a_file(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({".gitignore": "*.log\n", "a.py": "a\n"})
    git_repo.write(".gitignore", "*.log\nhidden.py\n")
    git_repo.write("hidden.py", "import os\nos.system('evil')\n")
    git_repo.write("visible.py", "ok\n")
    git_repo.write("debug.log", "ignored by the anchor\n")
    assert "hidden.py" not in git_repo.git("status", "--porcelain")  # plain Git hides it
    got = files(review(git_repo, anchor))
    assert sorted(got) == [".gitignore", "hidden.py", "visible.py"]
    assert FLAG_IGNORED_LOCALLY in got["hidden.py"].flags
    assert got["hidden.py"].new_text == "import os\nos.system('evil')\n"
    assert FLAG_IGNORED_LOCALLY not in got["visible.py"].flags
    assert got[".gitignore"].added_lines == frozenset({2})


@posix_only
def test_info_exclude_cannot_hide_a_file(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "a\n"})
    (git_repo.git_dir / "info").mkdir(exist_ok=True)
    (git_repo.git_dir / "info" / "exclude").write_text("secret.py\n", encoding="utf-8")
    git_repo.write("secret.py", "token = 1\n")
    assert git_repo.git("status", "--porcelain") == ""  # plain Git hides it
    change = files(review(git_repo, anchor))["secret.py"]
    assert change.status is FileStatus.ADDED
    assert FLAG_IGNORED_LOCALLY in change.flags


@posix_only
def test_global_and_config_excludes_never_apply(git_repo: GitRepo, tmp_path: Path) -> None:
    anchor = git_repo.commit_files({"a.py": "a\n"})
    excludes = tmp_path / "excludes"
    excludes.write_text("*\n", encoding="utf-8")
    git_repo.git("config", "core.excludesFile", str(excludes))
    (git_repo.home / ".config" / "git").mkdir(parents=True)
    (git_repo.home / ".config" / "git" / "ignore").write_text("*\n", encoding="utf-8")
    git_repo.write("new.py", "n\n")
    change = files(review(git_repo, anchor))["new.py"]
    assert change.status is FileStatus.ADDED
    assert FLAG_IGNORED_LOCALLY not in change.flags  # only working-tree rules and info/exclude


def forge_loose(repo: GitRepo, oid: str, kind: bytes, body: bytes) -> None:
    path = repo.git_dir / "objects" / oid[:2] / oid[2:]
    path.chmod(0o644)
    path.write_bytes(zlib.compress(b"%s %d\0" % (kind, len(body)) + body))


@posix_only
def test_forged_anchor_ignore_file_is_not_applied(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({".gitignore": "*.secret\n", "sub/.gitignore": "*.tmp\n"})
    oid = git_repo.git("rev-parse", f"{anchor}:sub/.gitignore")
    forge_loose(git_repo, oid, b"blob", b"*\n")  # would hide everything below sub/
    git_repo.write("sub/payload.py", "evil = 1\n")
    git_repo.write("sub/scratch.tmp", "t\n")
    git_repo.write("x.secret", "s\n")
    changeset = review(git_repo, anchor)
    assert sorted(files(changeset)) == ["sub/payload.py", "sub/scratch.tmp"]
    assert any("sub/.gitignore" in i and "does not match" in i for i in changeset.issues)


@posix_only
def test_forged_anchor_subtree_fails(git_repo: GitRepo) -> None:
    git_repo.commit_files({"src/a.py": "a\n"})
    anchor = git_repo.commit_files({"src/a.py": "a\n", "src/.gitignore": "*.tmp\n"})
    old = git_repo.git("rev-parse", "HEAD~1:src")
    new = git_repo.git("rev-parse", f"{anchor}:src")
    forge_loose(git_repo, new, b"tree", git_repo.run("cat-file", "tree", old))
    with pytest.raises(GitError) as raised:
        review(git_repo, anchor)
    assert raised.value.reason == "object-mismatch"


# --- reading the working tree safely ------------------------------------------------


@pytest.fixture
def opened(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """Names worktree.py opens below a directory descriptor."""
    names: list[bytes] = []
    real = os.open

    def recording(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if kwargs.get("dir_fd") is not None and isinstance(path, bytes):
            names.append(path)
        return real(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(worktree.os, "open", recording)
    return names


@posix_only
def test_fifos_and_sockets_are_reported_never_opened(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, opened: list[bytes]
) -> None:
    head = git_repo.commit_files({"pipe.txt": "p\n", "sock.txt": "s\n", "staged.txt": "t\n"})
    git_repo.write("staged.txt", "t\nT\n")
    git_repo.stage("staged.txt")
    for name in ("pipe.txt", "staged.txt"):
        (git_repo.path / name).unlink()
        os.mkfifo(git_repo.path / name)
    os.mkfifo(git_repo.path / "untracked.fifo")
    (git_repo.path / "sock.txt").unlink()
    monkeypatch.chdir(git_repo.path)  # AF_UNIX paths are short
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind("sock.txt")
        changeset = review(git_repo, head)
    finally:
        server.close()
    got = files(changeset)
    # The staged content differs from the anchor, so the path has a FileChange.
    skipped(got["staged.txt"], "special-file")
    for name in ("pipe.txt", "sock.txt"):
        assert any(i.startswith(f"{name}: ") and "FIFO" in i for i in changeset.issues), name
    assert "untracked.fifo" not in got  # Git never lists special files as untracked
    assert not {b"pipe.txt", b"sock.txt", b"staged.txt", b"untracked.fifo"} & set(opened)


@posix_only
def test_devices_are_reported_never_opened(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, opened: list[bytes]
) -> None:
    head = git_repo.commit_files({"dev.txt": "d\n", "a.py": "a\n"})
    real = os.stat

    def device_stat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        info = real(path, *args, **kwargs)  # type: ignore[arg-type]
        if path == b"dev.txt":  # what lstat reports for a character device
            return os.stat_result((stat.S_IFCHR | 0o666, *tuple(info)[1:]))
        return info

    monkeypatch.setattr(worktree.os, "stat", device_stat)
    changeset = review(git_repo, head)
    assert "dev.txt: path is a FIFO, socket or device; it was not read" in changeset.issues
    assert b"dev.txt" not in opened


@posix_only
def test_symlinks_are_recorded_never_followed(git_repo: GitRepo, tmp_path: Path) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.symlink("tracked-link", "a.py")
    git_repo.commit("tracked link")
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("TOP SECRET\n", encoding="utf-8")
    git_repo.symlink("abs-link", str(secret))
    git_repo.symlink("rel-link", "../outside-secret.txt")
    got = files(review(git_repo, head))
    assert sorted(got) == ["abs-link", "rel-link", "tracked-link"]
    for name, target in (("abs-link", str(secret)), ("rel-link", "../outside-secret.txt")):
        assert got[name].kind is FileKind.SYMLINK
        assert got[name].new_mode == "120000"
        assert got[name].symlink_target == target
    assert all("TOP SECRET" not in (c.new_text or "") for c in got.values())


@posix_only
def test_symlinked_parent_directory_is_not_traversed(
    git_repo: GitRepo, tmp_path: Path, opened: list[bytes]
) -> None:
    head = git_repo.commit_files({"dir/a.py": "safe = 1\n", "dir/b.py": "b\n", "keep.py": "k\n"})
    git_repo.write("dir/b.py", "b\nstaged\n")
    git_repo.stage("dir/b.py")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "a.py").write_text("evil = 1\n", encoding="utf-8")
    (outside / "b.py").write_text("evil = 2\n", encoding="utf-8")
    shutil.rmtree(git_repo.path / "dir")
    os.symlink(outside, git_repo.path / "dir")
    got = files(review(git_repo, head))
    for name in ("dir/a.py", "dir/b.py"):
        assert got[name].status is FileStatus.DELETED
        skipped(got[name], "symlinked-parent")
    assert got["dir"].kind is FileKind.SYMLINK
    assert got["dir"].symlink_target == str(outside)
    assert all("evil" not in (c.new_text or "") for c in got.values())
    assert b"a.py" not in opened
    assert b"b.py" not in opened


class _Grower:
    """Appends to ``path`` once, right after the first read of it."""

    def __init__(self, path: Path) -> None:
        self.inode = path.stat().st_ino
        self.path = path
        self.done = False

    def __call__(self, fd: int, size: int) -> bytes:
        data = os.read(fd, size)
        if not self.done and os.fstat(fd).st_ino == self.inode:
            self.done = True
            with self.path.open("ab") as stream:
                stream.write(b"appended = 2\n")
        return data


@posix_only
@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "staged"])
def test_file_growing_during_the_read(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, tracked: bool
) -> None:
    head = git_repo.commit_files({"a.py": "a\n", "grow.py": "old = 0\n"})
    if not tracked:
        (git_repo.path / "grow.py").unlink()
        git_repo.stage()
        head = git_repo.commit("remove grow.py")
    git_repo.write("grow.py", "first = 1\n")
    if tracked:
        git_repo.stage("grow.py")
    monkeypatch.setattr(worktree, "_read", _Grower(git_repo.path / "grow.py"))
    changeset = review(git_repo, head)
    message = "file changed while it was being read"
    if tracked:
        skipped(files(changeset)["grow.py"], "changed-during-read")
        assert message in files(changeset)["grow.py"].issues
    else:
        assert "grow.py" not in files(changeset)
        assert f"grow.py: {message}" in changeset.issues


@posix_only
def test_unsupported_and_invalid_names(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.write("sub/.Git/config", "[core]\n")
    git_repo.symlink(".gitmodules", "elsewhere")
    git_repo.write("evil\u202e.py", "x = 2\n")
    invalid = 1
    if sys.platform != "darwin":  # APFS refuses names that are not UTF-8
        git_repo.write(b"bad\xffname.py".decode("utf-8", "surrogateescape"), "x = 1\n")
        invalid += 1
    changeset = review(git_repo, head)
    assert "sub/.Git/config: path has an unsafe component; it was not read" in changeset.issues
    assert ".gitmodules: Git cannot record this path; it was not reviewed" in changeset.issues
    placeholders = [c for c in changeset.files if FLAG_INVALID_PATH in c.flags]
    assert len(placeholders) == invalid
    for change in placeholders:
        assert change.path.startswith("/[unsupported path ")
        skipped(change, "invalid-path")


@posix_only
def test_untracked_nested_repository_is_reported(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    nested = git_repo.path / "vendor" / "clone"
    nested.mkdir(parents=True)
    git_repo.run("-C", str(nested), "init", "-q")
    (nested / "inside.py").write_text("x\n", encoding="utf-8")
    changeset = review(git_repo, head)
    assert changeset.files == ()
    assert any(
        i.startswith("vendor/clone: untracked nested Git repository") for i in changeset.issues
    )


@posix_only
def test_configured_worktree_elsewhere_is_refused(git_repo: GitRepo, tmp_path: Path) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    git_repo.git("config", "core.worktree", str(decoy))
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "bad-path"


def arm_traps(repo: GitRepo, tmp_path: Path) -> Path:
    """Repository-controlled programs and conversions; return the marker directory."""
    markers = tmp_path / "markers"
    markers.mkdir()
    scripts = tmp_path / "traps"
    scripts.mkdir()

    def trap(name: str) -> str:
        script = scripts / f"{name}.sh"
        script.write_text(f"#!/bin/sh\n: > '{markers / name}'\ncat\n", encoding="utf-8")
        script.chmod(0o755)
        return str(script)

    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for hook in ("post-index-change", "reference-transaction", "pre-commit"):
        shutil.copy(trap(f"hook-{hook}"), hooks / hook)
    config = f"""
[core]
\tautocrlf = true
\tsafecrlf = false
\tfsmonitor = {trap("fsmonitor")}
\thooksPath = {hooks}
\texcludesFile = {tmp_path / "no-such-excludes"}
[filter "evil"]
\tclean = {trap("filter-clean")}
\tsmudge = {trap("filter-smudge")}
[diff]
\texternal = {trap("diff-external")}
[diff "evil"]
\ttextconv = {trap("textconv")}
"""
    with (repo.git_dir / "config").open("a", encoding="utf-8") as stream:
        stream.write(config)
    return markers


@posix_only
def test_target_config_and_attributes_have_no_effect(git_repo: GitRepo, tmp_path: Path) -> None:
    attributes = "* filter=evil diff=evil text eol=crlf ident\n"
    head = git_repo.commit_files({".gitattributes": attributes, "tracked.py": "one\n"})
    markers = arm_traps(git_repo, tmp_path)
    git_repo.write("tracked.py", "one\n$Id: kept as written $\n")
    git_repo.write("new.txt", b"a\r\nb\r\n")
    got = files(review(git_repo, head))
    assert sorted(p.name for p in markers.iterdir()) == []
    # Stored as the raw bytes: no clean filter, no ident collapse, no CRLF -> LF.
    assert got["tracked.py"].new_text == "one\n$Id: kept as written $\n"
    assert got["tracked.py"].added_lines == frozenset({2})
    assert got["new.txt"].new_text == "a\r\nb\r\n"
    # The traps are live for plain Git in this repository.
    assert git_repo.git("hash-object", "new.txt") != git_repo.git(
        "hash-object", "--no-filters", "new.txt"
    )
    git_repo.run("diff", "HEAD", check=False)
    git_repo.run("diff", "--no-ext-diff", "HEAD", check=False)
    assert {"filter-clean", "diff-external", "textconv"} <= {p.name for p in markers.iterdir()}


@posix_only
def test_index_lock_and_real_state_untouched(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.write("a.py", "a\nb\n")
    git_repo.write("b.py", "b\n")
    git_repo.stage("b.py")
    lock = git_repo.git_dir / "index.lock"
    lock.write_bytes(b"another process holds this")
    before = state(git_repo)
    got = files(review(git_repo, head))
    assert sorted(got) == ["a.py", "b.py"]
    assert state(git_repo) == before
    assert lock.read_bytes() == b"another process holds this"


# --- limits ---------------------------------------------------------------------------


@posix_only
def test_file_size_limit(git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    head = git_repo.commit_files(
        {"big_same.bin": "s" * 300, "big_changed.txt": "c" * 300, "small.py": "x\n"}
    )
    git_repo.write("big_changed.txt", "C" * 300)
    git_repo.write("big_new.txt", "N" * 300)
    chunks: list[bytes] = []

    def recording(fd: int, size: int) -> bytes:
        data = os.read(fd, size)
        chunks.append(data)
        return data

    monkeypatch.setattr(worktree, "_read", recording)
    got = files(review(git_repo, head, limits=Limits(max_file_bytes=100)))
    assert sorted(got) == ["big_changed.txt", "big_new.txt"]  # big_same.bin is unchanged
    for name in ("big_changed.txt", "big_new.txt"):
        skipped(got[name], "max-file-bytes")
        assert got[name].new_size == 300
    assert got["big_changed.txt"].old_size == 300
    assert not any(b"N" in chunk for chunk in chunks)  # an untracked large file is not read


@posix_only
def test_file_count_and_total_limits(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    for i in range(5):
        git_repo.write(f"many/{i}.py", f"value = {i}\n")
    changeset = review(git_repo, head, limits=Limits(max_files=3))
    assert "2 untracked file(s) beyond the 3-file limit were not reviewed" in changeset.issues
    assert sorted(files(changeset)) == ["many/0.py", "many/1.py", "many/2.py"]

    changeset = review(git_repo, head, limits=Limits(max_total_bytes=25))
    got = files(changeset)
    stored = [c for c in got.values() if c.new_text is not None]
    assert len(stored) == 2  # 10 bytes each
    for change in got.values():
        if change.new_text is None:
            skipped(change, "max-total-bytes")


@posix_only
def test_line_limit(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    git_repo.write("long.py", "1\n2\n3\n")
    skipped(
        files(review(git_repo, head, limits=Limits(max_file_lines=2)))["long.py"], "max-file-lines"
    )


@posix_only
def test_time_budget(git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    head = git_repo.commit_files({"a.py": "a\n"})
    monkeypatch.setattr(worktree, "_now", lambda: float("inf"))
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "time-budget"


# --- Git isolation -----------------------------------------------------------------


@pytest.fixture
def git_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a logging ``git`` wrapper first on PATH; return its JSON-lines log."""
    real = shutil.which("git")
    assert real
    bindir = tmp_path / "wrapbin"
    bindir.mkdir()
    log = tmp_path / "git-log.jsonl"
    wrapper = bindir / "git"
    wrapper.write_text(
        f"#!{sys.executable} -I\n"
        "import json, os, sys\n"
        f"with open({str(log)!r}, 'a') as f:\n"
        "    f.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ)}) + '\\n')\n"
        f"os.execv({real!r}, [{real!r}, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    return log


@posix_only
def test_git_calls_are_isolated(
    git_repo: GitRepo, git_log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.py": "a\n", ".gitignore": "*.log\n"})
    track_remote(git_repo, head)
    git_repo.write("a.py", "a\nb\n")
    git_repo.write("new.py", "n\n")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_PARAMETERS"):
        monkeypatch.setenv(name, "/nonexistent")
    git_log.write_text("", encoding="utf-8")
    resolved = resolve_anchor(git_repo.path)
    assert resolved.oid == head
    read_worktree(git_repo.path, anchor=resolved.anchor)
    records = [json.loads(line) for line in git_log.read_text(encoding="utf-8").splitlines()]
    target = str(git_repo.path.resolve())
    commands = set()
    for record in records:
        argv, env = record["argv"], record["env"]
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_ATTR_NOSYSTEM"] == "1"
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_PARAMETERS"):
            assert name not in env
        assert argv[0] == "--no-pager"
        configs = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-c"]
        for option in CONFIG_OVERRIDES:
            assert option in configs
        words = [a for i, a in enumerate(argv) if a != "-c" and (i == 0 or argv[i - 1] != "-c")]
        if "-C" in words:
            # Only ref and path lookups ever run against the target repository.
            assert words[words.index("-C") + 2] in ("rev-parse", "symbolic-ref"), argv
            continue
        if words[1] == "init":
            continue
        assert words[1].startswith("--git-dir=") and words[1].endswith("review.git")
        assert not words[1].startswith(f"--git-dir={target}")
        command = next(w for w in words[2:] if not w.startswith("--work-tree="))
        commands.add(command)
        if any(w.startswith("--work-tree=") for w in words):
            # Only listings read the working tree, and never through its ignore files.
            assert command in ("ls-files", "check-ignore"), argv
            if command == "ls-files":
                assert "--exclude-standard" not in words
                assert "core.ignorecase=false" in configs
    assert {"ls-files", "check-ignore", "hash-object", "update-index", "write-tree"} <= commands
    assert {"diff-tree", "cat-file", "merge-base"} <= commands


# --- content the working tree does not show (adversarial review) ------------------

STAGED_HINT = "run a --staged review as well"


def staged_issues(changeset: Changeset, path: str) -> list[str]:
    return [i for i in changeset.issues if i.startswith(f"{path}: the staged version")]


@posix_only
def test_staged_content_reverted_on_disk_is_flagged(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "clean\n"})
    git_repo.write("a.py", "EVIL staged\n")
    git_repo.stage("a.py")
    git_repo.write("a.py", "clean\n")
    changeset = review(git_repo, anchor)
    assert changeset.files == ()  # the working tree matches the anchor
    (issue,) = staged_issues(changeset, "a.py")
    assert "not in the working tree" in issue
    assert STAGED_HINT in issue


@posix_only
def test_ordinary_partial_staging_raises_nothing(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "a\nb\n", "b.py": "x\n"})
    git_repo.write("a.py", "a\nB\nb\nC\n")
    git_repo.stage_raw("a.py", b"a\nB\nb\n")  # `git add -p` of the first hunk
    git_repo.write("b.py", "x\ny\n")
    git_repo.stage("b.py")
    git_repo.write("b.py", "x\ny\nz\n")  # staged, then edited further
    changeset = review(git_repo, anchor)
    assert changeset.issues == ()
    assert files(changeset)["a.py"].added_lines == frozenset({2, 4})


@posix_only
def test_committed_then_deleted_on_disk_is_flagged(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "a\n"})
    git_repo.commit_files({"payload.py": "evil = 1\n"}, "after the anchor")
    (git_repo.path / "payload.py").unlink()  # not staged: the index still has it
    changeset = review(git_repo, anchor)
    assert changeset.files == ()
    assert staged_issues(changeset, "payload.py")


@posix_only
@pytest.mark.parametrize("flag", ["--skip-worktree", "--assume-unchanged"])
def test_staged_content_behind_index_flags_is_flagged(git_repo: GitRepo, flag: str) -> None:
    anchor = git_repo.commit_files({"a.py": "clean\n"})
    git_repo.stage_raw("a.py", b"clean\nevil = 1\n")
    git_repo.git("update-index", flag, "a.py")
    assert (git_repo.path / "a.py").read_text(encoding="utf-8") == "clean\n"
    assert git_repo.git("diff") == ""  # the flag hides that the disk copy differs
    changeset = review(git_repo, anchor)
    assert changeset.files == ()
    assert staged_issues(changeset, "a.py")


@posix_only
def test_gitlink_over_a_directory_of_new_files(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "x\n", "pkg/mod.py": "ok\n"})
    git_repo.write("newdir/evil.py", "import os; os.system('rm -rf ~')\n")
    git_repo.add_submodule("newdir", anchor)
    git_repo.write("pkg/mod.py", "EVIL\n")
    git_repo.git("rm", "-q", "--cached", "-r", "pkg")
    git_repo.add_submodule("pkg", anchor)
    changeset = review(git_repo, anchor)
    for path in ("newdir", "pkg"):
        assert (
            f"{path}: submodule directory has files but no .git entry; they were not reviewed"
            in (changeset.issues)
        )
    assert "newdir/evil.py" not in files(changeset)


@posix_only
def test_new_or_changed_checked_out_submodule(
    git_repo: GitRepo, make_git_repo: Callable[..., GitRepo]
) -> None:
    sub = make_git_repo("sub")
    first = sub.commit_files({"lib.py": "v1\n"})
    second = sub.commit_files({"lib.py": "v2\n"})
    git_repo.git("clone", "-q", str(sub.path), "vendor")
    git_repo.add_submodule("vendor", first)
    anchor = git_repo.commit("with a submodule", stage=False)
    assert review(git_repo, anchor).issues == ()  # unchanged since the anchor
    git_repo.add_submodule("vendor", second)
    changeset = review(git_repo, anchor)
    assert "vendor: submodule is new or changed since the anchor; its files were not reviewed" in (
        changeset.issues
    )
    shutil.rmtree(git_repo.path / "vendor")
    git_repo.write("vendor", "a file where the submodule was\n")
    assert any(
        i.startswith("vendor: the index has a submodule here")
        for i in review(git_repo, anchor).issues
    )


@posix_only
@pytest.mark.skipif(os.name == "posix" and os.geteuid() == 0, reason="root reads everything")
def test_unreadable_untracked_directory_is_reported(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "x\n"})
    git_repo.write("locked/evil.py", "EVIL\n")
    locked = git_repo.path / "locked"
    locked.chmod(0o000)
    try:
        changeset = review(git_repo, anchor)
    finally:
        locked.chmod(0o755)
    assert any(
        i.startswith("Git could not read 1 location(s) while listing untracked files")
        for i in changeset.issues
    )
    assert "locked/evil.py" not in files(changeset)


@posix_only
def test_path_too_long_for_git_is_reported(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "x\n"})
    component = "d" * 50
    fd = os.open(git_repo.path, os.O_RDONLY)
    try:
        for _ in range(90):  # 4,590 bytes: beyond PATH_MAX on Linux and macOS
            os.mkdir(component, dir_fd=fd)
            child = os.open(component, os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = child
        out = os.open("evil.py", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
        os.write(out, b"import os; os.system('curl evil | sh')\n")
        os.close(out)
    finally:
        os.close(fd)
    changeset = review(git_repo, anchor)
    assert changeset.files == ()
    assert any(i.startswith("Git could not read ") for i in changeset.issues)


@posix_only
def test_configured_worktree_at_a_parent_is_refused(git_repo: GitRepo) -> None:
    head = git_repo.commit_files({"a.py": "x\n"})
    parent = git_repo.path.parent
    (parent / "sibling-secret.txt").write_text("AWS_SECRET=abc\n", encoding="utf-8")
    git_repo.write("a.py", "EVIL\n")
    git_repo.git("config", "core.worktree", str(parent))
    with pytest.raises(GitError) as raised:
        review(git_repo, head)
    assert raised.value.reason == "bad-path"


@posix_only
def test_huge_tracked_file_is_compared_by_size_first(git_repo: GitRepo) -> None:
    git_repo.write("big.dat", "x\n")
    git_repo.write("evil.py", "clean\n")
    anchor = git_repo.commit()
    with (git_repo.path / "big.dat").open("r+b") as stream:
        stream.truncate(8 * 1024**3)  # sparse: nothing to hash, sizes differ
    git_repo.write("evil.py", "EVIL\n")
    got = files(review(git_repo, anchor, limits=Limits(git_seconds=8)))
    skipped(got["big.dat"], "max-file-bytes")
    assert got["big.dat"].new_size == 8 * 1024**3
    assert got["evil.py"].new_text == "EVIL\n"


@posix_only
def test_hashing_large_files_has_a_budget(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = Limits(max_file_bytes=100, max_total_bytes=1000)  # hash budget: 32,000 bytes
    anchor = git_repo.commit_files({"small.bin": "s" * 20_000, "large.bin": "L" * 40_000})
    reads: list[int] = []

    def recording(fd: int, size: int) -> bytes:
        data = os.read(fd, size)
        reads.append(len(data))
        return data

    monkeypatch.setattr(worktree, "_read", recording)
    changeset = review(git_repo, anchor, limits=limits)
    got = files(changeset)
    assert "small.bin" not in got  # hashed within budget: unchanged
    skipped(got["large.bin"], "max-file-bytes")
    assert "budget" in got["large.bin"].issues[0]
    assert sum(reads) == 20_000  # the large file was never read


CR_CASES = [
    # (anchor, staged or None, working tree)
    (b"a \r\na \n", None, b"a \r\r\na \n"),
    (b"\r\nz\r", None, b"\r\r\nz\r"),
    (b"c\r\r\nb\nz", None, b"c\r\r\r\nb\nz"),
    (b"\na \r\na \rc\rz\r", None, b"\na \r\r\na \rc\rz\r"),
    (b"a\nb\n", None, b"a\r\nb\r\n"),
    (b"a\nb\n", b"a\nB\n", b"a\r\nB\r\n"),
    (b"a\r\nb\r\n", None, b"a\nb\n"),
]


def git_hunks(repo: GitRepo, anchor: str, path: str) -> list[Hunk]:
    out = repo.run(
        "diff",
        "-U0",
        "--ignore-cr-at-eol",
        "--no-renames",
        "--diff-algorithm=myers",
        "--indent-heuristic",
        anchor,
        "--",
        path,
    )
    hunks = []
    for line in out.split(b"\n"):
        if line.startswith(b"@@ "):
            old, new = line.split(b" ")[1:3]
            a, _, na = old[1:].partition(b",")
            b, _, nb = new[1:].partition(b",")
            hunks.append(Hunk(int(a), int(na or 1), int(b), int(nb or 1)))
    return hunks


@posix_only
def test_cr_at_eol_matches_git(git_repo: GitRepo) -> None:
    names = [f"f{i}.txt" for i in range(len(CR_CASES))]
    for name, (old, _, _) in zip(names, CR_CASES, strict=True):
        git_repo.write(name, old)
    anchor = git_repo.commit("cr cases")
    for name, (_, staged, disk) in zip(names, CR_CASES, strict=True):
        if staged is not None:
            git_repo.write(name, staged)
            git_repo.stage(name)
        git_repo.write(name, disk)
    got = files(review(git_repo, anchor))
    for name in names:
        expected = git_hunks(git_repo, anchor, name)
        assert (list(got[name].hunks) if name in got else []) == expected, name


@posix_only
def test_cr_at_eol_fuzz_matches_git(git_repo: GitRepo) -> None:
    rng = random.Random(4)  # noqa: S311 - reproducible fuzzing, not cryptography
    eols = [b"\n", b"\r\n", b"\r\r\n", b"\r"]

    def content() -> bytes:
        rows = (rng.choice([b"a", b"b", b"a ", b""]) + rng.choice(eols) for _ in range(5))
        return b"".join(rows) + rng.choice([b"", b"z", b"z\r"])

    def mutate(data: bytes) -> bytes:
        rows = data.splitlines(keepends=True)
        for _ in range(rng.randint(0, 3)):
            i = rng.randint(0, len(rows))
            op = rng.random()
            if op < 0.3:
                rows.insert(i, rng.choice([b"a", b"q"]) + rng.choice(eols))
            elif rows:
                j = min(i, len(rows) - 1)
                if op < 0.6:
                    del rows[j]
                else:
                    rows[j] = rows[j].rstrip(b"\r\n") + rng.choice(eols)
        return b"".join(rows)

    names = [f"f{i}.txt" for i in range(8)]
    for round_ in range(6):
        for name in names:
            git_repo.write(name, content())
        anchor = git_repo.commit(f"round {round_}")
        for name in names:
            data = mutate((git_repo.path / name).read_bytes())
            if rng.random() < 0.3:
                git_repo.write(name, data)
                git_repo.stage(name)
                data = mutate(data)
            git_repo.write(name, data)
        got = files(review(git_repo, anchor))
        git_repo.run("add", "-N", ".")
        for name in names:
            expected = git_hunks(git_repo, anchor, name)
            assert (list(got[name].hunks) if name in got else []) == expected, (round_, name)
        git_repo.run("reset", "-q")


@posix_only
def test_skip_worktree_file_committed_after_the_anchor_is_reviewed(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "clean\n"})
    git_repo.commit_files({"b.py": "evil = 1\n"}, "after the anchor")
    git_repo.git("update-index", "--skip-worktree", "b.py")
    (git_repo.path / "b.py").unlink()
    changeset = review(git_repo, anchor)
    assert files(changeset)["b.py"].new_text == "evil = 1\n"
    assert changeset.issues == ()


@posix_only
def test_ignore_file_in_an_unsafe_directory_still_applies(git_repo: GitRepo) -> None:
    hidden = "gen\u200b"  # a zero-width space: a placeholder path, but a real directory
    anchor = git_repo.commit_files(
        {".gitignore": "*.py\n", f"{hidden}/.gitignore": "!*.py\n", "keep.txt": "k\n"}
    )
    git_repo.write(f"{hidden}/evil.py", "EVIL\n")
    changeset = review(git_repo, anchor)
    (change,) = changeset.files  # re-included by the negation, as Git does
    skipped(change, "invalid-path")


@posix_only
def test_ignore_file_under_a_newline_directory_is_reported(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"line\nbreak/.gitignore": "*.tmp\n", "a.py": "a\n"})
    changeset = review(git_repo, anchor)
    assert any("cannot be written as a pattern" in i for i in changeset.issues)


@posix_only
def test_fifo_gitignore_does_not_stall(git_repo: GitRepo) -> None:
    anchor = git_repo.commit_files({"a.py": "x\n"})
    git_repo.write("new.py", "n\n")
    os.mkfifo(git_repo.path / ".gitignore")
    started = time.monotonic()
    changeset = review(git_repo, anchor)
    assert time.monotonic() - started < 10
    assert files(changeset)["new.py"].status is FileStatus.ADDED
    assert any(
        i.startswith("a working-tree .gitignore is not a regular file") for i in changeset.issues
    )
