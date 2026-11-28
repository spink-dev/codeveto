"""The composite action (action.yml): static checks, ``prepare`` with real Git repositories,
and the whole action run step by step with bash against fixture repositories."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from actionsim import base_env, load, pinned, run_composite, uses_lines, walk_runs
from gitrepo import GitRepo
from publishdata import REPO, pr_event, write_json

from codeveto.publish import action

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / "action.yml"
SPEC_INPUTS = [
    "fail-on",
    "ai",
    "ai-model",
    "ai-base-url",
    "anthropic-api-key",
    "openai-api-key",
    "ai-on-forks",
    "comment",
    "sarif",
    "github-token",
    "bot-login",
]
CONFLICT = "<<<<<<< HEAD\na = 1\n=======\na = 2\n>>>>>>> other\n"
BASH = pytest.mark.skipif(
    shutil.which("bash") is None or os.name != "posix", reason="needs a POSIX bash"
)


# --- static checks --------------------------------------------------------------------


def test_inputs_are_exactly_the_spec_list() -> None:
    data = load(ACTION)
    assert list(data["inputs"]) == SPEC_INPUTS
    defaults = {k: v.get("default") for k, v in data["inputs"].items()}
    assert defaults["fail-on"] == "error"
    assert defaults["ai"] == "none"
    assert defaults["ai-on-forks"] == "false"
    assert defaults["comment"] == "true"
    assert defaults["sarif"] == "false"
    assert defaults["github-token"] == "${{ github.token }}"
    assert data["runs"]["using"] == "composite"


def test_every_action_is_pinned_by_full_sha() -> None:
    uses = uses_lines(ACTION)
    assert uses, "the action uses setup-python"
    assert all(pinned(u) for u in uses), uses
    assert any(u.startswith("actions/setup-python@") for u in uses)


def test_no_expression_inside_run_scripts() -> None:
    for script in walk_runs(load(ACTION)):
        assert "${{" not in script


def test_every_codeveto_step_uses_the_fixed_bootstrap() -> None:
    data = load(ACTION)
    scripts = list(walk_runs(data))
    calls = [s for s in scripts if "-I -c" in s]
    assert len(calls) == 3
    for script in calls:
        assert f"-I -c '{action.BOOTSTRAP}' \"$CODEVETO_SRC\"" in script
    for step in data["runs"]["steps"]:
        if "run" in step:
            assert step["shell"] == "bash"
            assert step["working-directory"] == "${{ runner.temp }}"
    setup = data["runs"]["steps"][0]
    assert setup["with"] == {"python-version": "3.15", "update-environment": "false"}


def test_ai_sdks_install_only_when_needed_and_only_with_hashes() -> None:
    steps = {s.get("id"): s for s in load(ACTION)["runs"]["steps"]}
    ai = steps["ai"]
    assert "steps.prepare.outputs.ai != 'none'" in ai["if"]
    assert (
        "-m pip install --isolated --no-input --disable-pip-version-check "
        '--only-binary=:all: --require-hashes -r "$CODEVETO_REQUIREMENTS"'
    ) in ai["run"]
    assert ai["env"]["CODEVETO_VENV"] == "${{ runner.temp }}/codeveto-venv"


def test_review_publish_and_result_steps() -> None:
    steps = load(ACTION)["runs"]["steps"]
    review = next(s for s in steps if s.get("id") == "review")
    assert review["run"].startswith("set +e\n")
    assert 'echo "exit-code=$code"' in review["run"]
    assert "::stop-commands::" in review["run"]
    publish, result = steps[-2], steps[-1]
    # Publish also after a failed prepare (not after a skip), with prepare's outcome.
    assert publish["if"] == "always() && steps.prepare.outputs.status != 'skip'"
    assert publish["env"]["CODEVETO_PREPARE_STATUS"] == "${{ steps.prepare.outputs.status }}"
    assert publish["env"]["CODEVETO_BOT_LOGIN"] == "${{ inputs.bot-login }}"
    assert "exit 0" in publish["run"]
    assert result["if"] == "always()"
    assert "CodeVeto did not complete" in result["run"]
    assert result["env"]["CODEVETO_REPORT_STATUS"] == "${{ steps.publish.outputs.report-status }}"
    assert review["env"]["CODEVETO_AI_API_KEY"] == "${{ inputs.openai-api-key }}"
    assert review["env"]["OPENAI_API_KEY"] == "${{ inputs.openai-api-key }}"
    # Secrets reach only the review step.
    for step in steps:
        env = step.get("env") or {}
        if step.get("id") != "review":
            assert not {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEVETO_AI_API_KEY"} & set(env)


def test_actionlint_if_available(tmp_path: Path) -> None:
    """actionlint over this repository's workflows, the dogfood gate with action.yml
    (``uses: ./`` makes actionlint check the inputs against it) and both templates."""
    tool = shutil.which("actionlint")
    if tool is None:
        pytest.skip("actionlint is not installed")
    from codeveto import cli_init

    subprocess.run(  # actionlint finds the project by its Git repository
        ["git", "init", "-q", str(tmp_path)], env=base_env(tmp_path), check=True
    )
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    shutil.copy(ACTION, tmp_path / "action.yml")
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        shutil.copy(path, workflows / path.name)
    (workflows / "init-github.yml").write_text(cli_init.github_workflow(action_sha="c" * 40))
    (workflows / "init-forgejo.yml").write_text(cli_init.forgejo_workflow(["sha256:" + "a" * 64]))
    # The Forgejo template's runner label is an instance label, not a GitHub one.
    (tmp_path / ".github" / "actionlint.yaml").write_text(
        "self-hosted-runner:\n  labels: [docker]\n"
    )
    done = subprocess.run(
        [tool, "-no-color"], cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr


# --- prepare --------------------------------------------------------------------------


def _git(cwd: Path, *args: str, env: dict[str, str]) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


class Forge:
    """A "server" repository with a pull request ref and a workspace cloned from it."""

    def __init__(self, make: Callable[..., GitRepo], tmp: Path, *, depth: int | None = None):
        self.server = make("server")
        self.base = self.server.commit_files({"README.md": "# demo\n"}, "base")
        self.server.checkout("topic", new_branch=True)
        self.head = self.server.commit_files({"notes.txt": CONFLICT}, "change")
        self.server.checkout("main")
        self.server.git("update-ref", "refs/pull/7/head", self.head)
        self.workspace = tmp / "workspace"
        clone = ["clone", "-q", "--branch", "main", "--no-local"]
        if depth:
            clone += ["--depth", str(depth)]
        _git(tmp, *clone, f"file://{self.server.path}", str(self.workspace), env=self.server.env())
        self.tmp = tmp

    def env(self, event: dict[str, Any], name: str = "pull_request_target") -> dict[str, str]:
        return {
            **base_env(self.tmp / "home"),
            "GITHUB_EVENT_NAME": name,
            "GITHUB_EVENT_PATH": str(write_json(self.tmp / "event.json", event)),
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_WORKSPACE": str(self.workspace),
            "RUNNER_TEMP": str(self.tmp),
        }

    def prepare(self, event: dict[str, Any], name: str = "pull_request_target", **env: str):  # type: ignore[no-untyped-def]
        return action.prepare(
            {**self.env(event, name), **env},
            "github",
            remote=str(self.server.path),
            allow_protocols="file",
        )

    def event(self, **over: Any) -> dict[str, Any]:
        event = pr_event(**over)
        event["pull_request"]["base"]["sha"] = self.base
        event["pull_request"]["head"]["sha"] = self.head
        return event


@pytest.fixture
def forge(make_git_repo: Callable[..., GitRepo], tmp_path: Path) -> Forge:
    return Forge(make_git_repo, tmp_path)


def test_prepare_fetches_the_head_as_data_and_verifies_it(forge: Forge) -> None:
    before = _git(forge.workspace, "rev-parse", "HEAD", env=forge.server.env())
    prepared = forge.prepare(forge.event())
    assert prepared.outputs() == {
        "status": "review",
        "message": "",
        "base": forge.base,
        "head": forge.head,
        "comparison": "merge-base",
        "ai": "none",
    }
    env = forge.server.env()
    assert _git(forge.workspace, "rev-parse", action.HEAD_REF, env=env) == forge.head
    assert _git(forge.workspace, "rev-parse", "HEAD", env=env) == before  # nothing checked out
    assert not (forge.workspace / "notes.txt").exists()
    config = (forge.workspace / ".git" / "config").read_text()
    assert "extraheader" not in config


def test_prepare_refuses_a_head_that_is_not_the_event_head(forge: Forge) -> None:
    event = forge.event()
    event["pull_request"]["head"]["sha"] = forge.base
    prepared = forge.prepare(event)
    assert prepared.status == "fail"
    assert "not pull_request.head.sha" in prepared.message


def test_prepare_refuses_a_shallow_repository(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path
) -> None:
    shallow = Forge(make_git_repo, tmp_path, depth=1)
    prepared = shallow.prepare(shallow.event())
    assert (prepared.status, prepared.message) == ("fail", action.SHALLOW_FIX)


@pytest.mark.parametrize(
    ("fork", "on_forks", "expected"),
    [(False, "false", "claude"), (True, "false", "none"), (True, "true", "claude")],
)
def test_ai_is_off_for_forks_unless_allowed(
    forge: Forge, fork: bool, on_forks: str, expected: str
) -> None:
    prepared = forge.prepare(
        forge.event(fork=fork), CODEVETO_AI="claude", CODEVETO_AI_ON_FORKS=on_forks
    )
    assert (prepared.status, prepared.ai) == ("review", expected)
    if expected == "none":
        assert "forks" in prepared.message


def test_invalid_ai_input_fails(forge: Forge) -> None:
    prepared = forge.prepare(forge.event(), CODEVETO_AI="gpt")
    assert prepared.status == "fail"


def test_unsupported_event_fails(forge: Forge) -> None:
    prepared = forge.prepare(forge.event(), "issue_comment")
    assert (prepared.status, prepared.message) == ("fail", "unsupported event 'issue_comment'")


def _push(forge: Forge, **over: Any) -> dict[str, Any]:
    return {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "ref": "refs/heads/topic",
        "before": forge.base,
        "after": forge.head,
        **over,
    }


def test_push_events(forge: Forge) -> None:
    normal = forge.prepare(_push(forge), "push")
    assert (normal.status, normal.base, normal.head, normal.comparison) == (
        "review",
        forge.base,
        forge.head,
        "direct",
    )
    new_branch = forge.prepare(_push(forge, before="0" * 40), "push")
    assert (new_branch.status, new_branch.base, new_branch.comparison) == (
        "review",
        forge.base,
        "merge-base",
    )
    first_main = forge.prepare(_push(forge, before="0" * 40, ref="refs/heads/main"), "push")
    assert first_main.status == "fail"
    deleted = forge.prepare(_push(forge, after="0" * 40, deleted=True), "push")
    assert deleted.status == "skip"
    unreachable = forge.prepare(_push(forge, before="1" * 40), "push")
    assert unreachable.status == "fail"
    assert "not reachable" in unreachable.message


def test_merge_group_event(forge: Forge) -> None:
    _git(forge.workspace, "fetch", "-q", "origin", "topic", env=forge.server.env())
    event = {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "merge_group": {"base_sha": forge.base, "head_sha": forge.head, "head_ref": "refs/x"},
    }
    prepared = forge.prepare(event, "merge_group")
    assert (prepared.status, prepared.comparison) == ("review", "direct")


def test_write_outputs_never_splits_a_value(tmp_path: Path) -> None:
    output, summary = tmp_path / "out", tmp_path / "summary"
    env = {"GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
    action.write_outputs(env, action.Prepared("fail", "bad\nstatus=review"))
    lines = output.read_text().splitlines()
    assert lines[0] == "status=fail"
    assert lines[1] == "message=bad status=review"
    assert "CodeVeto did not complete" in summary.read_text()


def test_bootstrap_runs_the_cli_from_source(tmp_path: Path) -> None:
    done = subprocess.run(
        [sys.executable, "-I", "-c", action.BOOTSTRAP, str(ROOT / "src"), "cli", "version"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=base_env(tmp_path),
    )
    assert (done.returncode, done.stdout.startswith("codeveto ")) == (0, True)
    assert action.main(["prepare", "--forge", "gitlab"]) == 2


# --- the whole action, step by step ---------------------------------------------------


def _simulate(  # type: ignore[no-untyped-def]
    forge: Forge,
    event: dict[str, Any],
    name: str,
    *,
    review_run: str | None = None,
    prepare_run: str | None = None,
    **inputs: str,
):
    temp = forge.tmp / "runner-temp"
    temp.mkdir(exist_ok=True)
    summary = forge.tmp / "step-summary.md"
    summary.write_text("")
    env = {
        **forge.env(event, name),
        "RUNNER_TEMP": str(temp),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_API_URL": "http://127.0.0.1:9",  # nothing listens: publishing fails
    }
    action_data = load(ACTION)
    for step_id, run in (("review", review_run), ("prepare", prepare_run)):
        if run is not None:
            next(s for s in action_data["runs"]["steps"] if s.get("id") == step_id)["run"] = run
    result = run_composite(
        action_data,
        inputs=inputs,
        variables={
            "github.action_path": str(ROOT),
            "github.token": "fake-token",
            "runner.temp": str(temp),
        },
        env=env,
        uses_outputs={"python": {"python-path": sys.executable}},
        tmp=forge.tmp,
    )
    return result, summary.read_text()


def _merge_group(forge: Forge, head: str) -> dict[str, Any]:
    return {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "merge_group": {"base_sha": forge.base, "head_sha": head, "head_ref": "refs/heads/q"},
    }


@BASH
def test_action_vetoes_a_merge_group_and_reports_it(forge: Forge) -> None:
    _git(forge.workspace, "fetch", "-q", "origin", "topic", env=forge.server.env())
    result, summary = _simulate(forge, _merge_group(forge, forge.head), "merge_group")
    assert result.outputs["prepare"]["status"] == "review"
    assert result.outputs["review"]["exit-code"] == "1"
    assert "ai" in result.skipped
    assert result.final == 1
    assert "### CodeVeto: VETOED" in summary
    assert "::error file=notes.txt,line=1" in result.stdout["publish"]
    report = json.loads(Path(result.outputs["review"]["report"]).read_text())
    assert report["target"]["head"] == forge.head


@BASH
def test_publishing_errors_never_change_the_exit_code(forge: Forge) -> None:
    _git(forge.workspace, "fetch", "-q", "origin", "topic", env=forge.server.env())
    result, summary = _simulate(forge, _merge_group(forge, forge.head), "merge_group", sarif="true")
    assert result.exit_codes["publish"] == 0  # the publish step itself never fails the job
    assert "SARIF not uploaded" in summary
    assert "Publishing was incomplete" in result.stdout["publish"]
    assert result.final == 1


@BASH
def test_action_clear_change_exits_0(forge: Forge) -> None:
    result, summary = _simulate(forge, _merge_group(forge, forge.base), "merge_group")
    assert result.final == 0
    assert "### CodeVeto: CLEAR" in summary


@BASH
def test_missing_report_is_did_not_complete(forge: Forge) -> None:
    _git(forge.workspace, "fetch", "-q", "origin", "topic", env=forge.server.env())
    result, summary = _simulate(
        forge, _merge_group(forge, forge.head), "merge_group", **{"fail-on": "bogus"}
    )
    assert result.outputs["review"]["exit-code"] == "2"
    assert result.final == 2
    assert "CodeVeto did not complete" in result.stdout["step5"]
    assert "CodeVeto did not complete" in summary


@BASH
def test_unsupported_event_exits_2_without_reviewing(forge: Forge) -> None:
    result, summary = _simulate(forge, {"repository": {"full_name": REPO}}, "issue_comment")
    assert "review" in result.skipped
    assert result.final == 2
    assert "unsupported event" in result.stdout["step5"]
    assert "CodeVeto did not complete" in summary


@BASH
def test_deleted_branch_push_exits_0(forge: Forge) -> None:
    event = _push(forge, after="0" * 40, deleted=True)
    result, _ = _simulate(forge, event, "push")
    assert "review" in result.skipped
    assert result.final == 0


# --- this repository's dogfood workflow -----------------------------------------------


def test_dogfood_workflow_uses_the_base_revisions_action() -> None:
    path = ROOT / ".github" / "workflows" / "codeveto.yml"
    data = load(path)
    assert list(data["on"]) == ["pull_request_target"]
    assert data["permissions"] == {}
    job = data["jobs"]["review"]
    assert job["name"] == "codeveto / review"
    assert job["permissions"] == {"contents": "read", "pull-requests": "write"}
    checkout, gate = job["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert "ref" not in checkout["with"]  # the base revision, never the head
    assert checkout["with"]["persist-credentials"] == "false"
    assert checkout["with"]["fetch-depth"] == "0"
    assert gate == {"uses": "./", "with": {"fail-on": "error"}}
    assert all(pinned(u) for u in uses_lines(path))


def test_every_workflow_in_this_repository_is_pinned() -> None:
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        uses = uses_lines(path)
        assert all(pinned(u) for u in uses), (path.name, uses)


@BASH
def test_rejected_report_fails_the_run_with_exit_2(forge: Forge) -> None:
    # A review step that exits 0 with a report the publisher rejects must not
    # turn the check green.
    forged = json.dumps({"schema_version": 1, "verdict": "clear"})
    review_run = (
        f'printf \'%s\' \'{forged}\' > "$CODEVETO_REPORT"\necho "exit-code=0" >> "$GITHUB_OUTPUT"\n'
    )
    result, summary = _simulate(
        forge, _merge_group(forge, forge.base), "merge_group", review_run=review_run
    )
    assert result.outputs["review"]["exit-code"] == "0"
    assert result.outputs["publish"]["report-status"] == "rejected"
    assert result.final == 2
    assert "the report was rejected" in result.stdout["step5"]
    assert "report rejected" in summary


@BASH
def test_failed_prepare_still_publishes_its_reason(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path
) -> None:
    shallow = Forge(make_git_repo, tmp_path, depth=1)  # prepare fails before any fetch
    result, summary = _simulate(shallow, _merge_group(shallow, shallow.base), "merge_group")
    assert result.outputs["prepare"]["status"] == "fail"
    assert "review" in result.skipped and "publish" not in result.skipped
    assert result.outputs["publish"]["report-status"] == "missing"
    assert result.final == 2
    # Prepare wrote the reason; publish does not repeat it.
    assert summary.count("CodeVeto did not complete") == 1
    assert summary.startswith(f"### CodeVeto did not complete\n\n{action.SHALLOW_FIX}")


@BASH
def test_crashed_prepare_is_reported_once_by_publish(forge: Forge) -> None:
    # A prepare step that dies before writing its outputs leaves the summary to publish.
    result, text = _simulate(
        forge, _merge_group(forge, forge.base), "merge_group", prepare_run="exit 1\n"
    )
    assert result.final == 2
    assert text.count("CodeVeto did not complete") == 1
    assert "the review was not prepared" in text
