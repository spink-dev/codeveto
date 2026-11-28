"""Image binaries are recognised by magic bytes in every intake mode (SPEC 5.6, M4)."""

from __future__ import annotations

import os

import pytest
from gitrepo import GitRepo

from codeveto.git import FLAG_IMAGE_PREFIX, Anchor, image_format, read_commit, read_staged
from codeveto.model import Changeset, FileChange, FileKind
from codeveto.worktree import read_worktree

posix_only = pytest.mark.skipif(os.name == "nt", reason="worktree review needs POSIX")

PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
JUNK = b"\x7fELF\x02\x01\x01\x00\x00\x00 not an image"


def _bmp(size: int, stated: int) -> bytes:
    return b"BM" + stated.to_bytes(4, "little") + b"\0" * (size - 6)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (PNG, "png"),
        (b"\xff\xd8\xff\xe0\x00\x10JFIF", "jpeg"),
        (b"GIF89a\x01\x00\x01\x00", "gif"),
        (b"RIFF\x24\x00\x00\x00WEBPVP8 ", "webp"),
        (b"\x00\x00\x01\x00\x01\x00\x10\x10", "ico"),
        (_bmp(64, 64), "bmp"),
        (b"II*\x00\x08\x00\x00\x00", "tiff"),
        (b"MM\x00*\x00\x00\x00\x08", "tiff"),
        (b"\x00\x00\x00\x1cftypavif\x00\x00", "avif"),
        (b"\x00\x00\x00\x18ftypheic\x00\x00", "heic"),
        (_bmp(64, 99), None),
        (b"\x00\x00\x01\x00\x00\x00", None),
        (b"\x00\x00\x00\x18ftypisom\x00\x00", None),
        (JUNK, None),
        (b"", None),
    ],
)
def test_image_format(raw: bytes, expected: str | None) -> None:
    assert image_format(raw) == expected


def _flags(changeset: Changeset) -> dict[str, frozenset[str]]:
    return {f.path: f.flags for f in changeset.files}


def _commit_images(repo: GitRepo) -> str:
    repo.commit_files({"keep.txt": "x\n", "old.png": PNG}, "base")
    base = repo.rev()
    repo.write("logo.png", PNG)
    repo.write("tool.png", JUNK)
    repo.write("old.png", JUNK)  # was an image, is not one any more
    return base


def _check(files: dict[str, FileChange]) -> None:
    assert files["logo.png"].kind is FileKind.BINARY
    assert FLAG_IMAGE_PREFIX + "png" in files["logo.png"].flags
    assert not any(f.startswith(FLAG_IMAGE_PREFIX) for f in files["tool.png"].flags)
    assert not any(f.startswith(FLAG_IMAGE_PREFIX) for f in files["old.png"].flags)


def test_range_and_commit_modes_flag_images(git_repo: GitRepo) -> None:
    _commit_images(git_repo)
    head = git_repo.commit()
    _check({f.path: f for f in read_commit(git_repo.path, head).files})


def test_staged_mode_flags_images(git_repo: GitRepo) -> None:
    base = _commit_images(git_repo)
    git_repo.stage("logo.png", "tool.png", "old.png")
    changeset = read_staged(git_repo.path, anchor=Anchor(base, "explicit"))
    _check({f.path: f for f in changeset.files})


@posix_only
def test_worktree_mode_flags_images(git_repo: GitRepo) -> None:
    base = _commit_images(git_repo)
    changeset = read_worktree(git_repo.path, anchor=Anchor(base, "explicit"))
    _check({f.path: f for f in changeset.files})
