"""``examples/setups/``: the ready-to-copy setups load, and equal what the CLI writes."""

from __future__ import annotations

import argparse
import functools
import json
import shlex
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import cli_init
from codeveto.config import load_config
from codeveto.integrations import hooks
from codeveto.rules import load_rules

SETUPS = Path(__file__).resolve().parent.parent / "examples" / "setups"
DOCS = Path(__file__).resolve().parent.parent / "site" / "src" / "content" / "docs"
# The release the CI and hook examples were written for (RELEASING.md regenerates them).
VERSION = "0.3.0"
ACTION_SHA = "59ab713d629f00d96aafe87147cc931a4f0eab13"  # tag v0.3.0
WHEEL_HASH = "sha256:2f1b0faa64da2fc08e6184aaa4e31ee5f724fdeac3ff7038057c7b18e8155c5c"
INTERPRETER = "/absolute/path/to/python"
HEADER = (
    "# Example only: what `codeveto init {forge}` writes for codeveto {version}.\n"
    "# Do not copy the pins from here; run `codeveto init {forge}` in your repository\n"
    "# to get the pins of the version you have installed.\n"
)


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo], monkeypatch: pytest.MonkeyPatch) -> GitRepo:
    """A repository whose Git config this process uses too, with hooks enabled."""
    r = make_git_repo()
    config = r.home / "gitconfig"
    config.write_text(
        config.read_text(encoding="utf-8").replace("\thooksPath = /dev/null\n", ""),
        encoding="utf-8",
    )
    for key in ("HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"):
        monkeypatch.setenv(key, r.env()[key])
    return r


# --- configuration -------------------------------------------------------------------


def test_project_and_user_configs_load_through_the_real_loader(repo: GitRepo) -> None:
    project = (SETUPS / "project.codeveto.toml").read_text(encoding="utf-8")
    anchor = repo.commit_files({".codeveto.toml": project, "README.md": "# demo\n"}, "config")
    config = load_config(
        load_rules(), repo=repo.path, anchor=anchor, user_config=SETUPS / "user-config.toml"
    )
    kinds = [layer.kind for layer in config.layers]
    assert kinds == ["repository", "user"]
    repository = config.layers[0]
    assert repository.disable == ("hygiene/todo-added",)
    assert repository.enable == ("python/print-call",)
    assert repository.ignores[0].reason == "Fixture credentials are fake"
    assert config.limits.max_files == 500
    assert config.allow_inline_ignores is True
    assert set(config.classes) == {"vendored", "generated", "minified"}
    assert (config.ai.enabled, config.ai.provider) == (True, "claude")
    assert (config.ai.required, config.ai.blocking) == (True, True)
    assert config.ai.max_packets == 20  # the lower of the two layers


def test_user_config_alone_has_no_errors() -> None:
    config = load_config(load_rules(), user_config=SETUPS / "user-config.toml")
    assert [layer.kind for layer in config.layers] == ["user"]


# --- files the CLI writes ------------------------------------------------------------


@pytest.mark.parametrize("forge", ["github", "forgejo"])
def test_ci_examples_equal_init_output(
    forge: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `init` as a release of VERSION runs it, whatever version this checkout is.
    monkeypatch.setattr(
        cli_init, "github_workflow", functools.partial(cli_init.github_workflow, VERSION)
    )
    monkeypatch.setattr(
        cli_init,
        "forgejo_workflow",
        functools.partial(cli_init.forgejo_workflow, version=VERSION),
    )
    args = argparse.Namespace(
        forge=forge,
        repo=str(tmp_path),
        force=False,
        hash=[WHEEL_HASH],
        action_sha=ACTION_SHA,
        allow_tag=False,
    )
    assert cli_init.run(args) == 0
    written = (tmp_path / f".{forge}" / "workflows" / "codeveto.yml").read_text(encoding="utf-8")
    example = (SETUPS / "ci" / f"{forge}-codeveto.yml").read_text(encoding="utf-8")
    header = HEADER.format(forge=forge, version=VERSION)
    assert example.startswith(header)
    assert example.removeprefix(header) == written


@pytest.mark.parametrize("name", hooks.HOOKS)
def test_hook_examples_equal_hook_install_output(
    name: str, repo: GitRepo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hooks, "__version__", VERSION)
    hooks.install(repo.path, name)
    installed = (repo.git_dir / "hooks" / name).read_text(encoding="utf-8")
    python = shlex.quote(sys.executable)
    assert python in installed
    example = (SETUPS / "git-hooks" / name).read_text(encoding="utf-8")
    assert example == installed.replace(python, INTERPRETER)


# --- coding agents -------------------------------------------------------------------


def test_every_json_file_parses() -> None:
    files = sorted(SETUPS.rglob("*.json"))
    assert files
    for path in files:
        assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict), path


def _doc_blocks(language: str) -> list[str]:
    text = (DOCS / "local-and-agents.md").read_text(encoding="utf-8")
    blocks, current = [], None
    for line in text.splitlines(keepends=True):
        if current is None and line == f"```{language}\n":
            current = []
        elif current is not None and line == "```\n":
            blocks.append("".join(current))
            current = None
        elif current is not None:
            current.append(line)
    return blocks


def test_agent_files_equal_the_documented_recipes() -> None:
    agents = SETUPS / "coding-agents"
    script = next(b for b in _doc_blocks("sh") if b.startswith("#!/bin/sh"))
    claude, codex = _doc_blocks("json")
    assert (agents / "agent-hook.sh").read_text(encoding="utf-8") == script
    assert (agents / "claude-code-settings.json").read_text(encoding="utf-8") == claude
    assert (agents / "codex-hooks.json").read_text(encoding="utf-8") == codex
    assert (agents / "codex-mcp.toml").read_text(encoding="utf-8") == _doc_blocks("toml")[0]


def test_no_setup_file_has_a_live_config_name() -> None:
    for path in SETUPS.rglob("*"):
        parts = path.relative_to(SETUPS).parts
        assert path.name not in (".codeveto.toml", ".mcp.json"), path
        assert ".claude" not in parts and ".github" not in parts, path
