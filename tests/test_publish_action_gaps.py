"""``prepare`` refusals the action tests leave out.

Every way the commits to compare can be missing (no workspace repository, a
pull request head or base that cannot be fetched, merge-group commits that are
absent, a push whose default branch is unusable or unreachable) must end in
``fail`` with a fixed message, never in a review of something else.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from actionsim import base_env
from gitrepo import GitRepo
from publishdata import REPO, pr_event, write_json

from codeveto.publish import action

MISSING = "1" * 40


def _git(cwd: Path, *args: str, env: dict[str, str]) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


class Forge:
    """A server repository (with ``refs/pull/7/head``) and a workspace cloned from it."""

    def __init__(self, make: Callable[..., GitRepo], tmp: Path) -> None:
        self.server = make("server")
        self.base = self.server.commit_files({"README.md": "# demo\n"}, "base")
        self.server.checkout("topic", new_branch=True)
        self.head = self.server.commit_files({"notes.txt": "x\n"}, "change")
        self.server.checkout("main")
        self.server.git("update-ref", "refs/pull/7/head", self.head)
        self.workspace = tmp / "workspace"
        _git(
            tmp,
            "clone",
            "-q",
            "--branch",
            "main",
            "--no-local",
            f"file://{self.server.path}",
            str(self.workspace),
            env=self.server.env(),
        )
        self.tmp = tmp

    def prepare(self, event: dict[str, Any], name: str = "pull_request_target", **env: str):  # type: ignore[no-untyped-def]
        environ = {
            **base_env(self.tmp / "home"),
            "GITHUB_EVENT_NAME": name,
            "GITHUB_EVENT_PATH": str(write_json(self.tmp / "event.json", event)),
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_WORKSPACE": str(self.workspace),
            "RUNNER_TEMP": str(self.tmp),
            **env,
        }
        return action.prepare(
            environ, "github", remote=str(self.server.path), allow_protocols="file"
        )

    def event(self, **over: Any) -> dict[str, Any]:
        event = pr_event(**over)
        event["pull_request"]["base"]["sha"] = self.base
        event["pull_request"]["head"]["sha"] = self.head
        return event

    def push(self, **over: Any) -> dict[str, Any]:
        return {
            "repository": {"full_name": REPO, "default_branch": "main"},
            "ref": "refs/heads/topic",
            "before": self.base,
            "after": self.head,
            **over,
        }


@pytest.fixture
def forge(make_git_repo: Callable[..., GitRepo], tmp_path: Path) -> Forge:
    return Forge(make_git_repo, tmp_path)


def test_workspace_without_a_repository_fails(forge: Forge, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    prepared = forge.prepare(forge.event(), GITHUB_WORKSPACE=str(empty))
    assert prepared.status == "fail"
    assert "run actions/checkout first" in prepared.message


def test_unreadable_event_fails(forge: Forge, tmp_path: Path) -> None:
    prepared = forge.prepare(forge.event(), GITHUB_EVENT_PATH=str(tmp_path / "absent.json"))
    assert prepared.status == "fail"


def test_pull_request_head_that_cannot_be_fetched_fails(forge: Forge) -> None:
    prepared = forge.prepare(forge.event(number=8))  # no refs/pull/8/head on the server
    assert (prepared.status, prepared.message) == (
        "fail",
        "could not fetch the pull request's head",
    )


def test_pull_request_base_that_is_not_available_fails(forge: Forge) -> None:
    event = forge.event()
    event["pull_request"]["base"]["sha"] = MISSING
    prepared = forge.prepare(event)
    assert (prepared.status, prepared.message) == (
        "fail",
        "the pull request's base commit is not available",
    )


@pytest.mark.parametrize("which", ["base_sha", "head_sha"])
def test_merge_group_with_a_missing_commit_fails(forge: Forge, which: str) -> None:
    group = {"base_sha": forge.base, "head_sha": forge.head, "head_ref": "refs/x"}
    group[which] = MISSING
    event = {"repository": {"full_name": REPO, "default_branch": "main"}, "merge_group": group}
    prepared = forge.prepare(event, "merge_group")
    assert (prepared.status, prepared.message) == (
        "fail",
        "the merge group's commits are not available",
    )


def test_push_of_an_unavailable_commit_fails(forge: Forge) -> None:
    prepared = forge.prepare(forge.push(after=MISSING), "push")
    assert (prepared.status, prepared.message) == ("fail", "the pushed commit is not available")


@pytest.mark.parametrize("branch", ["", "a..b", "-main", "main branch"])
def test_new_branch_push_with_an_unusable_default_branch_fails(forge: Forge, branch: str) -> None:
    event = forge.push(before="0" * 40)
    event["repository"]["default_branch"] = branch
    prepared = forge.prepare(event, "push")
    assert prepared.status == "fail"


def test_new_branch_push_whose_default_branch_cannot_be_fetched_fails(forge: Forge) -> None:
    event = forge.push(before="0" * 40)
    event["repository"]["default_branch"] = "release"  # exists nowhere
    prepared = forge.prepare(event, "push")
    assert (prepared.status, prepared.message) == (
        "fail",
        "the default branch could not be fetched",
    )


def test_new_branch_push_fetches_the_default_branch_when_untracked(forge: Forge) -> None:
    env = forge.server.env()
    _git(forge.workspace, "update-ref", "-d", "refs/remotes/origin/main", env=env)
    prepared = forge.prepare(forge.push(before="0" * 40), "push")
    assert (prepared.status, prepared.base, prepared.comparison) == (
        "review",
        forge.base,
        "merge-base",
    )
    assert _git(forge.workspace, "rev-parse", action.DEFAULT_REF, env=env) == forge.base


def test_git_that_cannot_run_reads_as_no_repository(
    forge: Forge, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise OSError("no git")

    monkeypatch.setattr(action.subprocess, "run", broken)
    prepared = forge.prepare(forge.event())
    assert prepared.status == "fail"
    assert "run actions/checkout first" in prepared.message


def test_main_maps_bad_arguments_to_2_and_runs_prepare(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert action.main(["prepare"]) == 2  # --forge is required
    assert action.main(["unknown"]) == 2
    assert action.main(["cli", "version"]) == 0
    output = tmp_path / "out"
    summary = tmp_path / "summary"
    for key in list(os.environ):
        if key.startswith("GITHUB_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "issue_comment")
    # The step itself always exits 0: the outcome travels in its outputs.
    assert action.main(["prepare", "--forge", "github"]) == 0
    text = output.read_text(encoding="utf-8")
    assert "status=fail\n" in text
    assert summary.read_text(encoding="utf-8").startswith(f"### {action.DID_NOT_COMPLETE}")
    assert "codeveto: prepare: fail" in capsys.readouterr().err


def test_outputs_go_to_stdout_without_an_output_file(capsys: pytest.CaptureFixture[str]) -> None:
    action.write_outputs({}, action.Prepared("skip", "nothing\nto review"))
    out = capsys.readouterr().out
    assert "status=skip\n" in out
    assert "message=nothing to review\n" in out
