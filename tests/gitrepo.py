"""Build real Git repositories for tests, isolated from the developer's Git setup.

Every command runs with a private ``HOME``, ``GIT_CONFIG_GLOBAL`` pointing at a
generated file, ``GIT_CONFIG_NOSYSTEM=1``, a fixed identity and fixed,
increasing dates, so OIDs are reproducible and nothing on the machine leaks in.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

__all__ = ["GitRepo"]

_GLOBAL_CONFIG = """\
[user]
\tname = CodeVeto Tests
\temail = tests@codeveto.invalid
[init]
\tdefaultBranch = main
[commit]
\tgpgsign = false
[tag]
\tgpgsign = false
[core]
\tautocrlf = false
\tsymlinks = true
\tfileMode = true
\thooksPath = /dev/null
[advice]
\tdetachedHead = false
"""

# 2026-01-01T00:00:00Z; each commit advances by one minute.
_EPOCH = 1_767_225_600


class GitRepo:
    """A working repository under ``path`` with helpers that return OIDs."""

    def __init__(self, path: Path, home: Path, *, object_format: str = "sha1") -> None:
        self.path = path
        self.home = home
        self._tick = 0
        home.mkdir(parents=True, exist_ok=True)
        (home / "gitconfig").write_text(_GLOBAL_CONFIG, encoding="utf-8")
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", f"--object-format={object_format}", ".")

    # --- running Git ----------------------------------------------------

    def env(self) -> dict[str, str]:
        date = f"@{_EPOCH + 60 * self._tick} +0000"
        # Windows needs its system variables to start processes at all.
        system = {
            k: os.environ[k]
            for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
            if k in os.environ
        }
        return {
            **system,
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "GIT_CONFIG_GLOBAL": str(self.home / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "CodeVeto Tests",
            "GIT_AUTHOR_EMAIL": "tests@codeveto.invalid",
            "GIT_COMMITTER_NAME": "CodeVeto Tests",
            "GIT_COMMITTER_EMAIL": "tests@codeveto.invalid",
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_DATE": date,
            "LC_ALL": "C",
        }

    def run(self, *args: str, input: bytes | None = None, check: bool = True) -> bytes:
        """Run ``git args`` in the repository and return raw stdout."""
        result = subprocess.run(
            ["git", *args],
            cwd=self.path,
            env=self.env(),
            input=input,
            capture_output=True,
            check=False,
        )
        if check and result.returncode != 0:
            raise AssertionError(
                f"git {' '.join(args)} failed ({result.returncode}): "
                f"{result.stderr.decode(errors='replace')}"
            )
        return result.stdout

    def git(self, *args: str, input: bytes | None = None) -> str:
        """Run ``git args`` and return stdout as text without the final newline."""
        return self.run(*args, input=input).decode("utf-8", "surrogateescape").rstrip("\n")

    def rev(self, ref: str = "HEAD") -> str:
        return self.git("rev-parse", "--verify", f"{ref}^{{commit}}")

    @property
    def git_dir(self) -> Path:
        return Path(self.git("rev-parse", "--path-format=absolute", "--git-dir"))

    # --- working tree ---------------------------------------------------

    def write(self, path: str, content: str | bytes, *, executable: bool | None = None) -> Path:
        """Write a file (text as UTF-8 with no newline translation); return its path."""
        target = self.path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink():
            target.unlink()
        data = content.encode("utf-8") if isinstance(content, str) else content
        target.write_bytes(data)
        if executable is not None:
            self.chmod(path, executable=executable)
        return target

    def chmod(self, path: str, *, executable: bool) -> None:
        (self.path / path).chmod(0o755 if executable else 0o644)

    def symlink(self, path: str, target: str) -> Path:
        link = self.path / path
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.is_symlink() or link.exists():
            link.unlink()
        os.symlink(target, link)
        return link

    def remove(self, path: str) -> None:
        self.git("rm", "-q", "--", path)

    def rename(self, old: str, new: str) -> None:
        (self.path / new).parent.mkdir(parents=True, exist_ok=True)
        self.git("mv", "--", old, new)

    # --- index and history ----------------------------------------------

    def stage(self, *paths: str) -> None:
        """Stage the given paths, or every change when none are given."""
        if paths:
            self.git("add", "--", *paths)
        else:
            self.git("add", "--all")

    def stage_raw(self, path: str | bytes, data: bytes, *, mode: str = "100644") -> str:
        """Stage a blob under an arbitrary byte path without touching the worktree."""
        oid = self.git("hash-object", "-w", "--stdin", input=data)
        self.stage_entry(path, oid, mode=mode)
        return oid

    def stage_entry(self, path: str | bytes, oid: str, *, mode: str) -> None:
        raw = path.encode("utf-8", "surrogateescape") if isinstance(path, str) else path
        record = mode.encode() + b" " + oid.encode() + b"\t" + raw + b"\0"
        self.git("update-index", "-z", "--add", "--index-info", input=record)

    def add_submodule(self, path: str, commit: str) -> None:
        """Stage a gitlink (mode 160000) pointing at ``commit``; no clone needed."""
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},{path}")

    def commit(self, message: str = "change", *, stage: bool = True) -> str:
        """Commit (staging everything first by default) and return the new OID."""
        if stage:
            self.stage()
        self._tick += 1
        self.git("commit", "-q", "--allow-empty", "--no-verify", "-m", message)
        return self.rev()

    def commit_files(self, files: dict[str, str | bytes], message: str = "change") -> str:
        """Write ``files`` and commit them; return the new OID."""
        for path, content in files.items():
            self.write(path, content)
        return self.commit(message)

    def checkout(self, ref: str, *, new_branch: bool = False) -> None:
        if new_branch:
            self.git("checkout", "-q", "-b", ref)
        else:
            self.git("checkout", "-q", ref)

    def merge(self, ref: str, message: str = "merge") -> str:
        self._tick += 1
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", message, ref)
        return self.rev()

    def blob(self, ref: str, path: str) -> bytes:
        return self.run("cat-file", "blob", f"{ref}:{path}")
