"""``codeveto hook install|uninstall``: CodeVeto's Git hooks (SPEC 10.2).

The hooks are POSIX ``sh`` scripts (Git for Windows runs them the same way)
that call the absolute path of the interpreter running this command with
``-I -m codeveto`` (isolated mode: no ``PYTHON*`` variables, no user site, no
current directory on ``sys.path``), never ``uv run`` or a path relative to the
repository:

- ``pre-commit``: ``review --staged --format agent --ai none``. A commit that
  Git stages through a temporary index (``git commit -a``, ``git commit
  <paths>``) cannot be reviewed as staged content, so the hook reviews the
  working tree against the trust anchor instead (a superset of what is
  committed) and says so.
- ``pre-push``: ``python -I -m codeveto.integrations.prepush`` reads and
  validates Git's update records (see :mod:`codeveto.integrations.prepush`).

The effective hooks directory comes from Git with fixed arguments
(``rev-parse --path-format=absolute --git-path hooks``, which applies
``core.hooksPath``), run with the user's own Git configuration because that is
where ``core.hooksPath`` lives, but with the repository-locating ``GIT_*``
variables removed and ``core.fsmonitor`` off. The result is validated: an
absolute, printable path that resolves to a directory (``core.hooksPath =
/dev/null`` disables hooks and is refused). ``install`` refuses without
``--force`` when that directory lies inside the work tree (outside the Git
directory) or holds tracked files, since the change under review could then
rewrite the hook, and never replaces a hook it did not write without
``--force`` (the old hook is then kept as ``<hook>.codeveto-backup``).
CodeVeto's own hooks carry the marker line ``# codeveto-hook: <name> v1``;
``uninstall`` removes only those, restoring a backup it made.

Local hooks are a convenience: ``git commit --no-verify`` and ``git push
--no-verify`` skip them. The CI check is the enforcement.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from codeveto import __version__
from codeveto import git as gitmod

__all__ = [
    "BACKUP_SUFFIX",
    "HOOKS",
    "HookError",
    "HooksDir",
    "install",
    "is_own_hook",
    "resolve_hooks_dir",
    "script",
    "uninstall",
]

HOOKS: tuple[str, ...] = ("pre-commit", "pre-push")
BACKUP_SUFFIX = ".codeveto-backup"
_MARKER = re.compile(r"^# codeveto-hook: (pre-commit|pre-push) v1$", re.MULTILINE)
_MAX_HOOK_BYTES = 64 * 1024
_GIT_TIMEOUT = 30.0
# Never follow a symlinked hook, never block on a FIFO; read bytes untranslated on Windows.
_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)
# Variables that point Git at another repository, index or object store.
_LOCATING = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
)


class HookError(Exception):
    """The hook cannot be installed or removed; the message says why."""


@dataclass(frozen=True, slots=True)
class HooksDir:
    """The effective hooks directory of a repository and where it lies."""

    path: Path
    toplevel: Path
    configured: str | None
    inside_worktree: bool
    tracked: bool


# --- Git with the user's configuration ----------------------------------------------


def _git(repo: Path, args: list[str], *, ok: tuple[int, ...] = (0,)) -> tuple[int, bytes]:
    program, path = gitmod._git_program(repo)
    env = {k: v for k, v in os.environ.items() if k not in _LOCATING}
    env.update(
        {
            "PATH": path,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }
    )
    argv = [program, "--no-pager", "-c", "core.fsmonitor=false", "-C", str(repo), *args]
    try:
        # Fixed arguments; the program comes from PATH entries outside the repository.
        done = subprocess.run(  # noqa: S603
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            timeout=_GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HookError(f"git could not run ({type(exc).__name__})") from exc
    if done.returncode not in ok:
        raise HookError(f"git {args[0]} failed: {_printable(done.stderr) or 'no message'}")
    return done.returncode, done.stdout


def _printable(raw: bytes, limit: int = 300) -> str:
    text = raw.decode("utf-8", "replace").strip()
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def _path_output(raw: bytes, what: str) -> Path:
    value = raw.removesuffix(b"\n")
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HookError(f"Git reported a {what} that is not UTF-8") from exc
    if not text or not text.isprintable() or not os.path.isabs(text):
        raise HookError(f"Git reported an unusable {what}")
    return Path(text)


def _within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def resolve_hooks_dir(repo: str | os.PathLike[str]) -> HooksDir:
    """Find and validate the effective hooks directory of ``repo``."""
    try:
        root = Path(repo).resolve(strict=True)
    except OSError as exc:
        raise HookError("--repo must name an existing directory") from exc
    if not root.is_dir():
        raise HookError("--repo must name an existing directory")
    _, bare = _git(root, ["rev-parse", "--is-bare-repository"])
    if bare.strip() == b"true":
        raise HookError("the repository has no work tree; CodeVeto hooks need one")

    def ask(*args: str, what: str) -> Path:
        _, out = _git(root, ["rev-parse", "--path-format=absolute", *args])
        return _path_output(out, what)

    toplevel = ask("--show-toplevel", what="work tree").resolve()
    git_dir = ask("--git-dir", what="Git directory").resolve()
    common = ask("--git-common-dir", what="Git directory").resolve()
    hooks = ask("--git-path", "hooks", what="hooks directory")
    code, value = _git(root, ["config", "--get", "core.hooksPath"], ok=(0, 1))
    configured = _printable(value) if code == 0 else None
    if configured is None and not os.path.lexists(hooks) and _within(hooks.resolve(), common):
        hooks.mkdir(mode=0o755)  # a fresh clone may have no hooks directory yet
    real = hooks.resolve()
    if not real.is_dir():
        if configured is not None:
            raise HookError(
                f"core.hooksPath ({configured}) is not a directory, so Git runs no hooks; "
                "point it at a directory or unset it"
            )
        raise HookError(f"the hooks directory {real} is not a directory")
    worktrees = {toplevel}
    if common.name == ".git":
        worktrees.add(common.parent)  # the main work tree, seen from a linked one
    inside = any(_within(real, top) for top in worktrees) and not (
        _within(real, git_dir) or _within(real, common)
    )
    tracked = False
    if inside and _within(real, toplevel):
        relative = real.relative_to(toplevel).as_posix() or "."
        _, listed = _git(toplevel, ["ls-files", "-z", "--cached", "--", relative])
        tracked = bool(listed)
    return HooksDir(real, toplevel, configured, inside, tracked)


# --- hook scripts --------------------------------------------------------------------


def _interpreter() -> str:
    executable = sys.executable
    if not executable or not os.path.isabs(executable) or not executable.isprintable():
        raise HookError("the Python interpreter has no usable absolute path")
    return executable


def _header(name: str) -> str:
    return (
        "#!/bin/sh\n"
        f"# codeveto-hook: {name} v1\n"
        f"# Installed by `codeveto hook install --{name}` (codeveto {__version__}); remove it\n"
        f"# with `codeveto hook uninstall --{name}`. Local hooks are a convenience that\n"
        "# `--no-verify` skips; the CI check is the enforcement.\n"
    )


def script(name: str, interpreter: str | None = None) -> str:
    """The hook script for ``name`` calling ``interpreter`` (default: this one)."""
    python = shlex.quote(interpreter or _interpreter())
    if name == "pre-commit":
        return (
            _header(name)
            + 'case "${GIT_INDEX_FILE:-index}" in\n'
            + "  index | */index | *\\\\index)\n"
            + f"    exec {python} -I -m codeveto review --staged --format agent --ai none ;;\n"
            + "esac\n"
            + "echo 'codeveto pre-commit: this commit uses a temporary index (git commit -a or"
            + " git commit <paths>); reviewing the working tree against the trust anchor"
            + " instead' >&2\n"
            + f"exec {python} -I -m codeveto review --format agent --ai none\n"
        )
    if name == "pre-push":
        return _header(name) + f'exec {python} -I -m codeveto.integrations.prepush "$@"\n'
    raise ValueError(f"unknown hook {name!r}")


def is_own_hook(path: Path, name: str) -> bool:
    """True when ``path`` is a regular file carrying CodeVeto's marker for ``name``."""
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        data = os.read(fd, _MAX_HOOK_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > _MAX_HOOK_BYTES:
        return False
    match = _MARKER.search(data.decode("utf-8", "replace"))
    return match is not None and match[1] == name


def _write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o755)  # noqa: S103 - Git runs only executable hooks
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


# --- install and uninstall -------------------------------------------------------------


def install(repo: str | os.PathLike[str], name: str, *, force: bool = False) -> list[str]:
    """Install hook ``name``; return what was done, one message per line."""
    if name not in HOOKS:
        raise ValueError(f"unknown hook {name!r}")
    hooks = resolve_hooks_dir(repo)
    messages: list[str] = []
    if hooks.tracked or hooks.inside_worktree:
        where = "holds tracked files" if hooks.tracked else "is inside the work tree"
        problem = (
            f"the hooks directory {hooks.path} {where}, so a change under review could "
            "rewrite the hook"
        )
        if not force:
            raise HookError(f"{problem}; use --force to install anyway")
        messages.append(f"warning: {problem}")
    target = hooks.path / name
    text = script(name)
    if os.path.lexists(target) and not is_own_hook(target, name):
        if not force:
            raise HookError(
                f"{target} exists and was not installed by CodeVeto; use --force to replace "
                f"it (it is kept as {name}{BACKUP_SUFFIX})"
            )
        backup = target.with_name(name + BACKUP_SUFFIX)
        if os.path.lexists(backup):
            raise HookError(f"{backup} already exists; move it away first")
        os.rename(target, backup)
        messages.append(f"kept the previous hook as {backup}")
    _write(target, text)
    messages.append(f"installed {target}")
    return messages


def uninstall(repo: str | os.PathLike[str], name: str) -> list[str]:
    """Remove CodeVeto's hook ``name`` (never another hook); return what was done."""
    if name not in HOOKS:
        raise ValueError(f"unknown hook {name!r}")
    hooks = resolve_hooks_dir(repo)
    target = hooks.path / name
    backup = target.with_name(name + BACKUP_SUFFIX)
    if not os.path.lexists(target):
        return [f"no {name} hook is installed in {hooks.path}"]
    if not is_own_hook(target, name):
        raise HookError(f"{target} was not installed by CodeVeto; left in place")
    os.unlink(target)
    messages = [f"removed {target}"]
    if os.path.lexists(backup):
        os.rename(backup, target)
        messages.append(f"restored the previous hook from {backup}")
    return messages
