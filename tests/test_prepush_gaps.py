"""Pre-push runner paths the end-to-end hook tests cannot reach in-process.

The hook tests run ``codeveto.integrations.prepush`` as a subprocess; these
call :func:`prepush.run` and :func:`prepush.main` directly so the refusals
(time limits, odd exit codes, internal errors, an unusable remote name) are
exercised and must all end in exit 2, never 0 or 1.
"""

from __future__ import annotations

import io
import subprocess
import sys
from collections.abc import Callable

import pytest
from gitrepo import GitRepo

from codeveto.integrations import prepush

ZERO = "0" * 40
A = "a" * 40
B = "b" * 40


def _update(ref: str, local: str = A, remote: str = B) -> prepush.Update:
    return prepush.Update(
        ref.encode(), local, remote, deleted=local == ZERO, created=remote == ZERO
    )


class Reviews(list[tuple[str, str, float]]):
    """Reviews the runner started; each returns the next code in ``codes`` (default 0)."""

    def __init__(self) -> None:
        super().__init__()
        self.codes: list[int] = []

    def __call__(self, base: str, head: str, timeout: float) -> int:
        self.append((base, head, timeout))
        return self.codes.pop(0) if self.codes else 0


@pytest.fixture
def reviews(monkeypatch: pytest.MonkeyPatch) -> Reviews:
    fake = Reviews()
    monkeypatch.setattr(prepush, "_review", fake)
    return fake


def test_run_reviews_every_update_and_keeps_the_worst_code(
    reviews: Reviews, capsys: pytest.CaptureFixture[str]
) -> None:
    reviews.codes.extend([1, 0])
    updates = [
        _update("refs/heads/one"),
        _update("refs/heads/two", local=B, remote=A),
        _update("refs/heads/gone", local=ZERO),
        _update("refs/notes/commits"),
    ]
    assert prepush.run("origin", updates) == 1
    assert [(b, h) for b, h, _ in reviews] == [(B, A), (A, B)]
    err = capsys.readouterr().err
    assert 'skip deletion of "refs/heads/gone"' in err
    assert 'skip non-branch ref "refs/notes/commits"' in err


def test_incomplete_outranks_a_veto(reviews: Reviews, monkeypatch: pytest.MonkeyPatch) -> None:
    reviews.codes.extend([1])
    monkeypatch.setattr(prepush, "_new_branch_base", lambda remote, local: None)
    updates = [_update("refs/heads/vetoed"), _update("refs/heads/new", remote=ZERO)]
    assert prepush.run("origin", updates) == 2
    # The vetoed update was still reviewed; the new one had no base to review against.
    assert len(reviews) == 1


def test_new_ref_is_reviewed_from_its_merge_base(
    reviews: Reviews, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(prepush, "_new_branch_base", lambda remote, local: "c" * 40)
    assert prepush.run("origin", [_update("refs/tags/v1", remote=ZERO)]) == 0
    assert reviews[0][:2] == ("c" * 40, A)


def test_spent_time_budget_stops_the_hook_incomplete(
    reviews: Reviews, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(prepush, "TOTAL_SECONDS", -1.0)
    assert prepush.run("origin", [_update("refs/heads/a"), _update("refs/heads/b")]) == 2
    assert reviews == []


def test_each_review_gets_at_most_the_remaining_budget(
    reviews: Reviews, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(prepush, "TOTAL_SECONDS", 5.0)
    assert prepush.run("origin", [_update("refs/heads/a")]) == 0
    assert 0 < reviews[0][2] <= 5.0


class _Done:
    def __init__(self, code: int) -> None:
        self.returncode = code


@pytest.mark.parametrize(("code", "expected"), [(0, 0), (1, 1), (2, 2), (3, 2), (-9, 2), (127, 2)])
def test_review_exit_codes_other_than_clear_or_vetoed_are_incomplete(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: int
) -> None:
    seen: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> _Done:
        seen.append(argv)
        assert kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["stdout"] is sys.stderr
        return _Done(code)

    monkeypatch.setattr(prepush.subprocess, "run", fake_run)
    assert prepush._review(B, A, 10.0) == expected
    argv = seen[0]
    assert argv[:5] == [sys.executable, "-I", "-m", "codeveto", "review"]
    assert f"--anchor={B}" in argv and "--comparison=direct" in argv and "--ai=none" in argv


def test_review_time_limit_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_run(argv: list[str], **kwargs: object) -> _Done:
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])  # type: ignore[arg-type]

    monkeypatch.setattr(prepush.subprocess, "run", fake_run)
    assert prepush._review(B, A, 0.1) == 2
    assert "exceeded its time limit" in capsys.readouterr().err


class _Stdin:
    def __init__(self, data: bytes, *, tty: bool = False) -> None:
        self.buffer = io.BytesIO(data)
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


def test_main_without_records_on_a_terminal_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(prepush.sys, "stdin", _Stdin(b"", tty=True))
    assert prepush.main(["origin", "url"]) == 2
    assert "expected Git's pre-push records" in capsys.readouterr().err
    monkeypatch.setattr(prepush.sys, "stdin", None)
    assert prepush.main(["origin", "url"]) == 2


def test_main_maps_invalid_input_to_incomplete(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(prepush.sys, "stdin", _Stdin(b"not a record\n"))
    assert prepush.main(["origin"]) == 2
    assert "incomplete: 'invalid pre-push record 1'" in capsys.readouterr().err


def test_main_maps_an_internal_error_to_incomplete_never_vetoed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(remote: str, updates: list[prepush.Update]) -> int:
        raise KeyError("bug")

    monkeypatch.setattr(prepush, "run", boom)
    monkeypatch.setattr(prepush.sys, "stdin", _Stdin(b""))
    assert prepush.main([]) == 2
    err = capsys.readouterr().err
    assert "internal error (KeyError); incomplete" in err
    assert "Traceback" not in err


def test_main_drops_an_unprintable_remote_name(
    monkeypatch: pytest.MonkeyPatch, reviews: Reviews
) -> None:
    seen: list[str] = []

    def base(remote: str, local: str) -> str | None:
        seen.append(remote)
        return None

    monkeypatch.setattr(prepush, "_new_branch_base", base)
    row = f"HEAD {A} refs/heads/new {ZERO}\n".encode()
    monkeypatch.setattr(prepush.sys, "stdin", _Stdin(row))
    assert prepush.main(["origin\x1b[2J", "url"]) == 2
    assert seen == [""]
    assert reviews == []


# --- the merge base of a new ref -------------------------------------------------------


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo], monkeypatch: pytest.MonkeyPatch) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "root")
    monkeypatch.chdir(r.path)
    return r


def _remote_head(repo: GitRepo, commit: str, remote: str = "origin") -> None:
    repo.git("update-ref", f"refs/remotes/{remote}/main", commit)
    repo.git("symbolic-ref", f"refs/remotes/{remote}/HEAD", f"refs/remotes/{remote}/main")


def test_new_branch_base_is_the_unique_merge_base(repo: GitRepo) -> None:
    root = repo.rev()
    _remote_head(repo, root)
    tip = repo.commit_files({"a.txt": "a\n"}, "a")
    assert prepush._new_branch_base("origin", tip) == root


@pytest.mark.parametrize("remote", ["", "../origin", "orígin", "a b", "x..y", "o:x"])
def test_new_branch_base_refuses_unusable_remote_names(repo: GitRepo, remote: str) -> None:
    _remote_head(repo, repo.rev())
    assert prepush._new_branch_base(remote, repo.rev()) is None


def test_new_branch_base_without_a_remote_head(repo: GitRepo) -> None:
    assert prepush._new_branch_base("origin", repo.rev()) is None
    # An unknown local commit is a Git error, not a crash.
    _remote_head(repo, repo.rev())
    assert prepush._new_branch_base("origin", "d" * 40) is None


def test_new_branch_base_refuses_a_criss_cross_history(repo: GitRepo) -> None:
    repo.checkout("left", new_branch=True)
    left = repo.commit_files({"l.txt": "l\n"}, "left")
    repo.checkout("main")
    right = repo.commit_files({"r.txt": "r\n"}, "right")
    # Two merges that each take the other side: their merge bases are left and right.
    repo.checkout("x", new_branch=True)
    x = repo.merge(left, "x")
    repo.git("checkout", "-q", "-b", "y", right)
    repo.git("merge", "-q", "--no-edit", left)
    y = repo.rev()
    assert len(repo.git("merge-base", "--all", x, y).split()) == 2
    _remote_head(repo, x)
    assert prepush._new_branch_base("origin", y) is None


def test_parse_reads_a_bounded_prefix_of_an_endless_stream() -> None:
    # parse() reads at most MAX_INPUT + 1 bytes even from an endless stream.
    class Endless(io.RawIOBase):
        def readable(self) -> bool:
            return True

        def readinto(self, buffer: bytearray) -> int:  # type: ignore[override]
            buffer[:] = b"x" * len(buffer)
            return len(buffer)

    with pytest.raises(ValueError, match="byte limit"):
        prepush.parse(io.BufferedReader(Endless()))
