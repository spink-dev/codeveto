from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo


@pytest.fixture(autouse=True)
def _not_in_a_ci_job_log(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run as outside GitHub Actions: in a job log, ``review`` wraps stdout in stop-commands."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.fixture
def make_git_repo(tmp_path: Path) -> Callable[..., GitRepo]:
    """Factory for isolated repositories: ``make_git_repo("name")``."""

    def make(name: str = "repo", *, object_format: str = "sha1") -> GitRepo:
        return GitRepo(tmp_path / name, tmp_path / f"{name}-home", object_format=object_format)

    return make


@pytest.fixture
def git_repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    """A fresh, empty repository with an isolated Git configuration."""
    return make_git_repo()
