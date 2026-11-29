"""Git intake guards no other test reaches: malformed Git output, revision walks,
missing blobs and odd modes. Each must fail closed (a ``GitError`` or a skipped
file that keeps the review incomplete), never yield a silently shorter diff.
"""

from __future__ import annotations

import stat
import struct
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import git as gitmod
from codeveto.git import Git, GitError, read_range
from codeveto.model import FileStatus

A = "a" * 40
B = "b" * 40


def _git(repo: GitRepo, tmp_path: Path) -> Git:
    temp = tmp_path / "gitstate"
    temp.mkdir(exist_ok=True)
    git = Git(repo.path.resolve(), temp)
    git.isolate()
    return git


def _record(letter: str = "M", score: str = "", old: str = "100644", new: str = "100644") -> bytes:
    return f":{old} {new} {A} {B} {letter}{score}".encode()


# --- --raw -z listings ----------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        _record() + b"\0a.py",  # path without its NUL
        _record(),  # header without its NUL
        b":100644 100644 short short M\0a.py\0",
        _record("C", "90") + b"\0a\0b\0",  # copies are never requested
        _record("R") + b"\0a\0b\0",  # rename without a score
        _record("M", "50") + b"\0a\0",  # score on a non-rename
        _record("R", "101") + b"\0a\0b\0",  # similarity over 100
        _record() + b"\0\0",  # empty path
        _record("R", "90") + b"\0\0b\0",  # empty old path
        _record("M", "", "040000", "100644") + b"\0d\0",  # tree changed into a file
        _record("R", "100", "040000", "040000") + b"\0d\0e\0",  # renamed tree
    ],
)
def test_malformed_raw_listing_is_refused(raw: bytes) -> None:
    with pytest.raises(GitError) as raised:
        gitmod._parse_raw(raw, 40, 10)
    assert raised.value.reason == "bad-output"


def test_raw_listing_counts_unmerged_trees_and_overflow() -> None:
    raw = (
        _record("U", "", "000000", "000000")
        + b"\0conflict\0"
        + _record("M", "", "040000", "040000")
        + b"\0dir\0"
        + _record("A", "", "000000", "040000")
        + b"\0new\0"
        + _record()
        + b"\0one\0"
        + _record("R", "075")
        + b"\0two\0three\0"
        + _record("D", "", "100644", "000000")
        + b"\0four\0"
    )
    listing = gitmod._parse_raw(raw, 40, 2)
    assert listing.unmerged == 1
    assert listing.trees == {A, B}
    assert [(e.path, e.old_path, e.similarity) for e in listing.entries] == [
        (b"one", None, None),
        (b"three", b"two", 75),
    ]
    assert listing.entries[1].status is FileStatus.RENAMED
    assert listing.overflow == 1  # counted, never materialised


# --- -U0 patches ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "patch",
    [
        b"@@ -x +1 @@\n",
        b"@@ -1,2 +1,2\n",  # no closing marker
        b"@@ -0,1 +1 @@\n",  # a hunk at line 0 that removes a line
    ],
)
def test_malformed_hunk_header_is_refused(patch: bytes) -> None:
    with pytest.raises(GitError, match="malformed Git hunk header"):
        gitmod._patch_hunks(b"diff --git a/x b/x\n" + patch)


def test_patch_without_hunks_is_refused_unless_cr_is_ignored() -> None:
    with pytest.raises(GitError, match="no hunks"):
        gitmod._patch_hunks(b"diff --git a/x b/x\nindex 1..2\n")
    assert gitmod._patch_hunks(b"", allow_empty=True) == ()
    # Content lines never start with "@@ ", so a removed line that looks like one is data.
    (hunk,) = gitmod._patch_hunks(b"@@ -1 +1 @@\n-@@ -9 +9 @@\n+x\n")
    assert (hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count) == (1, 1, 1, 1)


# --- index snapshots -------------------------------------------------------------------


def _index(entries: bytes, count: int, version: int, extensions: bytes = b"") -> bytes:
    return struct.pack(">4sII", b"DIRC", version, count) + entries + extensions + b"\x22" * 20


@pytest.mark.parametrize(
    ("data", "message"),
    [
        # v4: the entry ends inside its path-prefix varint.
        (_index(b"\0" * 40 + b"\x11" * 20 + struct.pack(">H", 1), 1, 4), "path prefix"),
        # v2: the entry's padding would run into the checksum.
        (_index(b"\0" * 40 + b"\x11" * 20 + struct.pack(">H", 2) + b"ab\0", 1, 2), "padding"),
    ],
)
def test_truncated_index_entries_are_refused(tmp_path: Path, data: bytes, message: str) -> None:
    path = tmp_path / "index"
    path.write_bytes(data)
    with pytest.raises(GitError) as raised:
        gitmod._split_index_name(path, 20)
    assert message in str(raised.value)
    assert raised.value.reason == "bad-index"


def test_all_zero_link_is_not_a_split_index(tmp_path: Path) -> None:
    entry = b"\0" * 40 + b"\x11" * 20 + struct.pack(">H", 1) + b"a\0"
    entry += b"\0" * (-len(entry) % 8)
    link = b"link" + struct.pack(">I", 20) + b"\0" * 20
    path = tmp_path / "index"
    path.write_bytes(_index(entry, 1, 2, link))
    assert gitmod._split_index_name(path, 20) is None


def test_index_that_is_a_fifo_is_refused(tmp_path: Path) -> None:
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("needs FIFOs")
    fifo = tmp_path / "index"
    os.mkfifo(fifo)
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(fifo, tmp_path / "copy")
    assert raised.value.reason == "bad-index"
    assert not (tmp_path / "copy").exists()


# --- object reads with forged Git output -----------------------------------------------


def test_read_objects_refuses_output_that_does_not_line_up(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    head = git_repo.commit_files({"a.txt": "hello\n"}, "a")
    blob = git_repo.git("rev-parse", f"{head}:a.txt")
    git = _git(git_repo, tmp_path)
    wanted = {blob: ("blob", 6)}
    good = f"{blob} blob 6\n".encode() + b"hello\n" + b"\n"
    assert git.read_objects(wanted) == ({blob: b"hello\n"}, set())

    for output, message in (
        (f"{blob} blob 7\n".encode() + b"hello\n\n", "metadata mismatch"),
        (f"{blob} blob 6\nhel".encode(), "truncated"),
        (f"{blob} blob 6\n".encode() + b"hello\nX", "truncated"),
        (good + b"extra", "unexpected data"),
    ):
        monkeypatch.setattr(Git, "run", lambda self, *a, _o=output, **k: _o)
        with pytest.raises(GitError, match=message) as raised:
            git.read_objects(wanted)
        assert raised.value.reason == "bad-output"

    # Same length, other bytes: the content is returned but flagged as a mismatch.
    forged = f"{blob} blob 6\n".encode() + b"HELLO\n" + b"\n"
    monkeypatch.setattr(Git, "run", lambda self, *a, **k: forged)
    contents, mismatched = git.read_objects(wanted)
    assert mismatched == {blob}
    assert contents == {blob: b"HELLO\n"}  # the caller skips it


def test_object_info_refuses_a_short_listing_and_drops_foreign_records(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git_repo.commit_files({"a.txt": "x\n"}, "a")
    git = _git(git_repo, tmp_path)
    assert git.object_info([]) == {}
    monkeypatch.setattr(Git, "run", lambda self, *a, **k: f"{A} blob 3\n".encode())
    with pytest.raises(GitError, match="incomplete"):
        git.object_info([A, B])
    # A record naming another object, an unknown type or a non-numeric size is left out,
    # so the caller treats the object as unavailable.
    for line in (f"{B} blob 3", f"{A} weird 3", f"{A} blob -3", f"{A} missing"):
        monkeypatch.setattr(Git, "run", lambda self, *a, _l=line, **k: (_l + "\n").encode())
        assert git.object_info([A]) == {}


def test_verified_refuses_missing_wrong_kind_and_oversized_objects(
    git_repo: GitRepo, tmp_path: Path
) -> None:
    head = git_repo.commit_files({"a.txt": "hello\n"}, "a")
    blob = git_repo.git("rev-parse", f"{head}:a.txt")
    git = _git(git_repo, tmp_path)
    cases = [
        (([A], "blob", 100), "missing-object"),
        (([head], "blob", 100), "object-mismatch"),
        (([blob], "blob", 5), "output-cap"),
    ]
    for (oids, kind, cap), reason in cases:
        with pytest.raises(GitError) as raised:
            git.verified(oids, kind, cap)
        assert raised.value.reason == reason


def test_unprepared_git_refuses_object_reads(git_repo: GitRepo, tmp_path: Path) -> None:
    temp = tmp_path / "raw"
    temp.mkdir()
    git = Git(git_repo.path.resolve(), temp)
    for read in (lambda: git.empty_tree, lambda: git.oid_length):
        with pytest.raises(GitError) as raised:
            read()
        assert raised.value.reason == "not-isolated"


def test_isolate_refuses_an_unusable_store_or_format(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git_repo.commit_files({"a.txt": "x\n"}, "a")
    temp = tmp_path / "iso"
    temp.mkdir()
    git = Git(git_repo.path.resolve(), temp)
    real = Git.run

    def fake(outputs: dict[str, bytes]):  # type: ignore[no-untyped-def]
        def run(self: Git, args: list[str], **kwargs: object) -> bytes:
            for key, value in outputs.items():
                if key in args:
                    return value
            return real(self, args, **kwargs)  # type: ignore[arg-type]

        return run

    for outputs, reason in (
        ({"objects": b"/tmp/a\n/tmp/b\n"}, "bad-store"),
        ({"objects": b'"quoted"\n'}, "bad-store"),
        ({"objects": b"relative/objects\n"}, "bad-store"),
        ({"objects": str(tmp_path / "absent").encode() + b"\n"}, "bad-store"),
        ({"--show-object-format": b"md5\n"}, "bad-format"),
    ):
        monkeypatch.setattr(Git, "run", fake(outputs))
        with pytest.raises(GitError) as raised:
            git.isolate()
        assert raised.value.reason == reason


# --- revisions -------------------------------------------------------------------------


def test_revision_walks_past_the_history_are_unknown(git_repo: GitRepo, tmp_path: Path) -> None:
    git_repo.commit_files({"a.txt": "1\n"}, "one")
    git_repo.commit_files({"a.txt": "2\n"}, "two")
    git = _git(git_repo, tmp_path)
    assert git.resolve("HEAD~1") == git_repo.rev("HEAD~1")
    assert git.resolve("HEAD^0") == git_repo.rev()
    for spec in ("HEAD~2", "HEAD^2", "HEAD~1^"):
        with pytest.raises(GitError) as raised:
            git.resolve(spec)
        assert raised.value.reason == "unknown-ref"
    with pytest.raises(GitError) as raised:
        git.resolve(f"HEAD~{gitmod.MAX_REVISION_STEPS + 1}")
    assert raised.value.reason == "invalid-ref"


def test_names_that_are_not_refs_are_refused(git_repo: GitRepo, tmp_path: Path) -> None:
    head = git_repo.commit_files({"a.txt": "1\n"}, "one")
    git_repo.git("tag", "-a", "-m", "t", "v1")
    git = _git(git_repo, tmp_path)
    # A tag object peels to its commit; the tag name is a ref.
    assert git.resolve("v1") == head
    # A commit-ish that is no ref at all (a tree path, ORIG_HEAD-like files) is refused.
    (git_repo.git_dir / "SOMETHING_HEAD").write_text(head + "\n", encoding="utf-8")
    with pytest.raises(GitError) as raised:
        git.resolve("SOMETHING_HEAD")
    assert raised.value.reason == "ambiguous-ref"
    with pytest.raises(GitError) as raised:
        git.resolve("no-such-branch")
    assert raised.value.reason == "unknown-ref"


def test_head_that_is_not_a_commit(make_git_repo, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    repo: GitRepo = make_git_repo()
    repo.commit_files({"a.txt": "1\n"}, "one")
    tree = repo.git("rev-parse", "HEAD^{tree}")
    # HEAD detached onto a tree: neither a commit nor an unborn branch.
    (repo.git_dir / "HEAD").write_text(tree + "\n", encoding="utf-8")
    git = _git(repo, tmp_path)
    for call in (git.head_or_none, lambda: git.resolve("HEAD")):
        with pytest.raises(GitError) as raised:
            call()
        assert raised.value.reason == "unknown-ref"


# --- per-file outcomes -----------------------------------------------------------------


def test_missing_blob_skips_the_file(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    head = git_repo.commit_files({"a.py": "x = 2\n", "b.py": "ok = 1\n"}, "head")
    blob = git_repo.git("rev-parse", f"{head}:a.py")
    loose = git_repo.git_dir / "objects" / blob[:2] / blob[2:]
    loose.chmod(stat.S_IWRITE | stat.S_IREAD)  # Git writes objects read-only; Windows refuses
    loose.unlink()  # to delete a read-only file
    files = {f.path: f for f in read_range(git_repo.path, base, head).files}
    assert "skipped:missing-object" in files["a.py"].flags
    assert files["a.py"].new_text is None and files["a.py"].hunks == ()
    assert files["a.py"].issues == ("Git object unavailable",)
    assert files["b.py"].new_text == "ok = 1\n"


def test_unknown_entry_mode_is_skipped(git_repo: GitRepo) -> None:
    entry = gitmod._Entry(FileStatus.MODIFIED, b"x", None, "100600", "100644", A, B, None)
    (item,) = gitmod._plan([entry])
    assert item.skipped == "unsupported-mode"
    assert "skipped:unsupported-mode" in item.flags


def test_unexpected_diff_failure_is_not_swallowed(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = git_repo.commit_files({"a.py": "x = 1\n"}, "base")
    head = git_repo.commit_files({"a.py": "x = 2\n"}, "head")

    def failing(self: Git, old: str, new: str, cap: int) -> tuple[()]:
        raise GitError("Git diff failed", reason="failed")

    monkeypatch.setattr(Git, "blob_hunks", failing)
    with pytest.raises(GitError) as raised:
        read_range(git_repo.path, base, head)
    assert raised.value.reason == "failed"


def test_session_refuses_bad_arguments(tmp_path: Path) -> None:
    bad_limits = {"max_files": 1}
    with pytest.raises(TypeError, match="Limits"), gitmod._session(tmp_path, bad_limits):  # type: ignore[arg-type]
        pass
    (tmp_path / "file").write_text("x", encoding="utf-8")
    with pytest.raises(GitError), gitmod._session(tmp_path / "file", gitmod.DEFAULT_LIMITS):
        pass
