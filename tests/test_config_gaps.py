"""Config guards the main config tests leave out.

Endpoint URLs that do not parse, a ``--config`` file whose repository cannot be
located, unreadable local files and a changed repository config that cannot
be decoded must all be refused or counted as a weakening, never applied or
skipped silently.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import config as configmod
from codeveto.config import ConfigError, load_config, parse_layer, parse_toml, weakened
from codeveto.git import GitError
from codeveto.rules.base import Registry


def _registry() -> Registry:
    registry = Registry()

    def add(rule_id: str, severity: str) -> None:
        registry.rule(id=rule_id, severity=severity, title="t", rationale="r", hint="h")(  # type: ignore[arg-type]
            lambda ctx: ()
        )

    add("secrets/aws-key", "error")
    add("python/bare-except", "warning")
    return registry


REG = _registry()


def _user_layer(text: str) -> None:
    parse_layer(parse_toml(text, "user (test)"), source="user (test)", kind="user", registry=REG)


@pytest.mark.parametrize(
    ("url", "problem"),
    [
        ("https://[::1", "is not a URL"),
        ("https://[not-an-ip]/v1", "is not a URL"),
        ("https://exa mple.invalid", "spaces or control characters"),
        ("https://example.invalid/\x7f", "spaces or control characters"),
        ("ftp://example.invalid", "must be an http(s) URL with a host"),
        ("https:///v1", "must be an http(s) URL with a host"),
        ("example.invalid/v1", "must be an http(s) URL with a host"),
    ],
)
def test_unusable_ai_base_urls_are_refused(url: str, problem: str) -> None:
    escaped = url.replace("\\", "\\\\").replace("\x7f", "\\u007f")
    with pytest.raises(ConfigError) as raised:
        _user_layer(f'[ai]\nbase_url = "{escaped}"\n')
    assert problem in str(raised.value)
    assert raised.value.key == "ai.base_url"


def test_anchor_without_repository_is_a_programming_error() -> None:
    with pytest.raises(ValueError, match="needs both repo and anchor"):
        load_config(REG, anchor="a" * 40, user_config=False)
    with pytest.raises(ValueError, match="needs both repo and anchor"):
        load_config(REG, repo=".", user_config=False)


def test_config_file_is_refused_when_the_repository_cannot_be_located(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "outside.toml"
    config.write_text('fail_on = "warning"\n', encoding="utf-8")

    def lost(repo: object) -> frozenset[tuple[int, int]]:
        raise GitError("cannot read the repository (PermissionError)", reason="os")

    monkeypatch.setattr(configmod._git, "repository_identities", lost)
    with pytest.raises(ConfigError, match="cannot locate the reviewed repository"):
        load_config(REG, repo=tmp_path, no_repo_config=True, user_config=False, config_file=config)


def test_config_file_inside_a_linked_worktree_git_dir_is_refused(
    git_repo: GitRepo, tmp_path: Path
) -> None:
    git_repo.commit_files({"a.txt": "x\n"}, "base")
    linked = tmp_path / "linked"
    git_repo.git("worktree", "add", "-q", "-b", "side", str(linked))
    git_dir = Path(git_repo.git("rev-parse", "--git-path", "worktrees/linked"))
    if not git_dir.is_absolute():
        git_dir = git_repo.path / git_dir
    planted = git_dir / "codeveto.toml"
    planted.write_text('fail_on = "warning"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="inside the reviewed repository"):
        load_config(REG, repo=linked, no_repo_config=True, user_config=False, config_file=planted)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.skipif(os.name == "posix" and os.geteuid() == 0, reason="root reads anything")
def test_unreadable_config_file_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "secret.toml"
    config.write_text('fail_on = "warning"\n', encoding="utf-8")
    config.chmod(0)
    try:
        with pytest.raises(ConfigError, match=r"cannot be read \(PermissionError\)"):
            load_config(REG, user_config=False, config_file=config)
    finally:
        config.chmod(0o644)


def test_config_read_error_after_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "flaky.toml"
    config.write_text('fail_on = "warning"\n', encoding="utf-8")

    def broken(fd: int, size: int) -> bytes:
        raise OSError(5, "I/O error")

    monkeypatch.setattr(configmod.os, "read", broken)
    with pytest.raises(ConfigError, match=r"cannot be read \(OSError\)"):
        load_config(REG, user_config=False, config_file=config)


def test_config_file_that_is_a_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not a regular file"):
        load_config(REG, user_config=False, config_file=tmp_path)


@pytest.mark.parametrize(
    "new",
    [
        b'fail_on = "warning"\n\xff\n',  # not UTF-8
        b"x" * (configmod.MAX_CONFIG_BYTES + 1),  # over the size cap
        b"[[ignore]\n",  # not TOML
    ],
)
def test_changed_config_that_cannot_be_read_is_a_weakening(new: bytes) -> None:
    (found,) = weakened(b'fail_on = "warning"\n', new, REG)
    assert found.kind == "invalid"
    assert found.detail.isascii() and "\xff" not in found.detail


def test_widened_ignore_with_a_wildcard_directory_counts_as_widened() -> None:
    def ignore(path: str) -> str:
        return f'[[ignore]]\npaths = ["{path}"]\nrules = ["secrets/*"]\nreason = "fixtures"\n'

    # Narrowing stays allowed.
    assert weakened(ignore("tests/fixtures/**"), ignore("tests/fixtures/keys/**"), REG) == []
    assert weakened(ignore("tests/fixtures/"), ignore("tests/fixtures/a.pem"), REG) == []
    # A wildcard in the old directory is never assumed to cover a new path.
    (found,) = weakened(ignore("tests/fix*/**"), ignore("tests/fixtures/keys/**"), REG)
    assert found.kind == "ignore-widened-paths"
    (found,) = weakened(ignore("tests/fixtures/a.pem"), ignore("tests/fixtures/*.pem"), REG)
    assert found.kind == "ignore-widened-paths"
