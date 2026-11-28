"""Worktree review: the trust anchor compared with the working tree (SPEC 5.1, 7.1).

This is the default local mode. It covers commits since the anchor plus staged,
unstaged and untracked changes, and it never writes the target's index, refs or
working tree.

How the snapshot is built
-------------------------

1. **Tracked paths** come from a private copy of the target's index (with its
   shared index when split), listed in the isolation repository. Index flags
   are not trusted: assume-unchanged entries are read like any other, and a
   skip-worktree entry is kept from the index only when its file is absent.
2. **Untracked paths** come from ``git ls-files --others`` run with the private
   Git directory and ``--work-tree``. The working tree's ``.gitignore`` files,
   ``info/exclude`` and global excludes are never used for exclusion: the only
   rules are the anchor revision's ``.gitignore`` blobs (read from hash-verified
   trees), combined by :func:`anchor_excludes` into one exclude file passed with
   ``--exclude-from``. At most ``max_files`` untracked paths are taken.
3. **Every path is read safely** below a directory descriptor of the top-level
   directory, one component at a time: directories with
   ``O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK``, files after an ``lstat`` with
   ``O_NOFOLLOW|O_NONBLOCK`` and an ``fstat`` that must show the same regular
   file. Symlinks are recorded with their ``readlinkat`` target and never
   followed; a symlinked parent directory is never traversed; FIFOs, sockets
   and devices are reported and never opened (Git never lists them as
   untracked, so only a tracked path can turn into one). A file is read up to
   ``max_file_bytes + 1`` bytes; a larger untracked file is not read at all,
   and a larger *tracked* file is hashed in fixed-size chunks (nothing kept,
   bounded by the time budget) only to learn whether it still matches the
   index. A file that changes while it is read is reported.
4. **Changed content is stored** as blobs in the private repository only
   (``hash-object -w --no-filters`` over private copies, so the target's
   attributes, filters and ``core.autocrlf`` never apply). A private index of
   every path is written as a tree, with modes from ``fstat`` (``100755`` when
   the owner may execute, ``120000`` for symlinks, gitlinks kept from the
   index). Content that differs from the index only by CR before LF keeps the
   index blob.
5. **The anchor tree and the private tree are compared** with the range-mode
   machinery (renames, kinds, flags, limits, verification), with
   ``--ignore-cr-at-eol`` for hunks; line numbers still follow Git.

Paths that could not be snapshotted (special files, unreadable or racing files,
symlinked parents, unsupported names, content over a limit) are marked
``skipped:<reason>`` on their FileChange, or become a changeset issue when the
comparison has no FileChange for them. Untracked files that the target's
current ignore rules (working-tree ``.gitignore`` files and ``info/exclude``)
would hide but the anchor's rules do not are reviewed and flagged
``ignored-locally``.

Combined exclude file
---------------------

Git applies a ``.gitignore`` in directory ``D`` to paths below ``D``: a
pattern without a slash (other than a trailing one) matches a name at any depth
below ``D``, a pattern with a slash is relative to ``D``. Deeper files take
precedence over shallower ones and, within a file, the last matching pattern
wins. Excluded directories are not descended into, so nothing below them can be
re-included. :func:`anchor_excludes` reproduces this in one root-level file:

* Each blob is parsed as Git parses it (UTF-8 BOM skipped, lines split on LF,
  comments and blank lines dropped, one CR before LF removed, the line cut at a
  NUL, unescaped trailing spaces trimmed).
* The root file's patterns are kept as they are. For ``D/.gitignore`` the
  directory is glob-escaped and prepended: ``/x`` becomes ``/D/x``, ``a/b``
  becomes ``/D/a/b`` and ``name`` becomes ``/D/**/name``; ``!`` and a trailing
  ``/`` are kept. Patterns that match nothing (``!``, ``/``) are dropped.
* Files are emitted shallowest first, so a later (deeper) pattern overrides an
  earlier one exactly where Git's per-directory precedence would. Git's own
  traversal still refuses to descend into excluded directories.
* Every pattern line ends in CR LF, so Git strips exactly that CR and a pattern
  ending in a literal CR survives. A ``.gitignore`` whose path is not a valid
  review path (control or format characters, invalid UTF-8) is not applied,
  which can only make the review cover more files.

``core.ignorecase`` is forced off for listing and checking, so patterns match
case-sensitively on every platform (SPEC 5.4).

Windows: descriptor-relative opens are POSIX only, so :func:`read_worktree`
raises :class:`GitError` (reason ``unsupported-platform``) there; staged and
range reviews are unaffected.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import secrets
import stat
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from codeveto import git as gitmod
from codeveto.anchor import anchor_commit
from codeveto.git import DEFAULT_LIMITS, MAX_RAW_BYTES, Anchor, Git, GitError, Limits
from codeveto.model import Changeset

__all__ = ["FLAG_IGNORED_LOCALLY", "anchor_excludes", "read_worktree"]

FLAG_IGNORED_LOCALLY = "ignored-locally"

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_FILE = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
_O_DIR = _O_FILE | _O_DIRECTORY

#: Reading below a directory descriptor needs POSIX openat/fstatat/readlinkat.
_SUPPORTED = (
    os.name == "posix"
    and bool(_O_NOFOLLOW and _O_DIRECTORY)
    and {os.open, os.stat, os.readlink} <= os.supports_dir_fd
)

_CHUNK = 256 * 1024
#: Most paths named in issues before the rest are summarised.
_MAX_PATH_ISSUES = 100
#: Options for commands that read the working tree or write the private index:
#: case-sensitive matching everywhere, and no checkout-time path protections
#: (the private index is never checked out; a name Git cannot record is
#: detected and reported instead of silently dropped).
_CASE = ("-c", "core.ignorecase=false")
_INDEX_OPTIONS = (*_CASE, "-c", "core.protectNTFS=false", "-c", "core.protectHFS=false")

# Indirections so tests can simulate a file growing mid-read and a slow read.
_read = os.read
_now = time.monotonic


# --- the anchor's ignore rules ----------------------------------------------------


def anchor_excludes(files: Iterable[tuple[bytes, bytes]]) -> bytes:
    """Combine ``.gitignore`` blobs into one root-level exclude file.

    ``files`` holds ``(directory, content)`` pairs; ``directory`` is ``b""``
    for the top level or a path ending in ``/``. See the module docstring for
    the rewriting rules.
    """
    out = bytearray()
    for directory, content in sorted(files, key=lambda f: (f[0].count(b"/"), f[0])):
        prefix = _glob_escape(directory.removesuffix(b"/"))
        for pattern in _patterns(content):
            rebased = _rebase(pattern, prefix)
            if rebased:
                out += rebased + b"\r\n"
    return bytes(out)


def _patterns(content: bytes) -> Iterator[bytes]:
    """Patterns of one ignore file, parsed as Git's ``add_patterns_from_buffer`` does."""
    content = content.removeprefix(b"\xef\xbb\xbf")
    lines = content.split(b"\n")
    if lines and not lines[-1]:
        lines.pop()
    for line in lines:
        if not line or line.startswith(b"#"):
            continue
        line = line.removesuffix(b"\r")
        nul = line.find(b"\0")
        if nul >= 0:
            line = line[:nul]
        line = _trim_trailing_spaces(line)
        if line:
            yield line


def _trim_trailing_spaces(text: bytes) -> bytes:
    """Drop trailing spaces unless the last one is escaped (Git's ``trim_trailing_spaces``)."""
    last_space: int | None = None
    i = 0
    while i < len(text):
        c = text[i]
        if c == 0x20:
            if last_space is None:
                last_space = i
        elif c == 0x5C:  # a backslash escapes the next byte
            i += 1
            if i >= len(text):
                return text
            last_space = None
        else:
            last_space = None
        i += 1
    return text if last_space is None else text[:last_space]


def _glob_escape(text: bytes) -> bytes:
    return re.sub(rb"([\\*?\[])", rb"\\\1", text)


def _rebase(pattern: bytes, prefix: bytes) -> bytes | None:
    """Rewrite one pattern of ``<prefix>/.gitignore`` for a top-level exclude file."""
    if not prefix:
        return pattern
    negative = pattern.startswith(b"!")
    body = pattern[1:] if negative else pattern
    core = body.removesuffix(b"/")
    if not core.strip(b"/"):
        return None
    if core.startswith(b"/"):
        rebased = b"/" + prefix + body
    elif b"/" in core:
        rebased = b"/" + prefix + b"/" + body
    else:
        rebased = b"/" + prefix + b"/**/" + body
    return b"!" + rebased if negative else rebased


def _tree_entries(body: bytes, width: int) -> Iterator[tuple[bytes, bytes, str]]:
    """(mode, name, oid) of each entry of a raw tree object."""
    pos = 0
    while pos < len(body):
        space = body.find(b" ", pos)
        nul = body.find(b"\0", space + 1) if space >= 0 else -1
        if space < 0 or nul < 0 or nul + 1 + width > len(body):
            raise GitError("malformed Git tree object", reason="bad-output")
        yield body[pos:space], body[space + 1 : nul], body[nul + 1 : nul + 1 + width].hex()
        pos = nul + 1 + width


def _anchor_ignore_files(
    git: Git, tree: str, limits: Limits
) -> tuple[list[tuple[bytes, bytes]], list[str]]:
    """The anchor's ``.gitignore`` blobs as (directory, content), from verified trees."""
    width = git.oid_length // 2
    level: list[tuple[bytes, str]] = [(b"", tree)]
    found: list[tuple[bytes, str]] = []
    budget = MAX_RAW_BYTES
    while level:
        trees = git.verified(sorted({oid for _, oid in level}), "tree", budget)
        budget -= sum(len(body) for body in trees.values())
        below: list[tuple[bytes, str]] = []
        for prefix, oid in level:
            for mode, name, child in _tree_entries(trees[oid], width):
                if mode == b"40000":
                    below.append((prefix + name + b"/", child))
                elif name == b".gitignore" and mode in (b"100644", b"100755"):
                    found.append((prefix, child))
        level = below
    issues: list[str] = []
    info = git.object_info({oid for _, oid in found})
    wanted: dict[str, tuple[str, int]] = {}
    used = 0
    kept: list[tuple[bytes, str]] = []
    for prefix, oid in found:
        name, ok = gitmod._safe_name(prefix + b".gitignore")
        if not ok:
            continue
        kind, size = info.get(oid, ("", 0))
        if kind != "blob":
            issues.append(f"{name}: anchor ignore file unavailable; its rules were not applied")
        elif size > limits.max_file_bytes or used + size > limits.max_total_bytes:
            issues.append(f"{name}: anchor ignore file exceeds a size limit; not applied")
        else:
            used += size if oid not in wanted else 0
            wanted[oid] = (kind, size)
            kept.append((prefix, oid))
    contents, mismatched = git.read_objects(wanted)
    result: list[tuple[bytes, bytes]] = []
    for prefix, oid in kept:
        if oid in mismatched:
            name = gitmod._safe_name(prefix + b".gitignore")[0]
            issues.append(f"{name}: anchor ignore file does not match its ID; not applied")
        else:
            result.append((prefix, contents[oid]))
    return result, issues


# --- Git listings ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Indexed:
    mode: str
    oid: str
    skip_worktree: bool


def _index_entries(git: Git) -> dict[bytes, _Indexed]:
    """Entries of the private index copy; for unmerged paths stage 2, then 3, then 1."""
    out = git.run(["ls-files", "-z", "--stage", "-t"], cap=MAX_RAW_BYTES)
    if out and not out.endswith(b"\0"):
        raise GitError("malformed Git index listing", reason="bad-output")
    header = re.compile(rb"([A-Z?]) ([0-7]{6}) ([0-9a-f]{%d}) ([0-3])\t" % git.oid_length)
    entries: dict[bytes, _Indexed] = {}
    ranks: dict[bytes, int] = {}
    for record in out.split(b"\0")[:-1]:
        m = header.match(record)
        path = record[m.end() :] if m else b""
        if m is None or not path:
            raise GitError("malformed Git index listing", reason="bad-output")
        rank = (0, 2, 3, 1).index(int(m[4]))
        if ranks.get(path, 4) > rank:
            entries[path] = _Indexed(m[2].decode(), m[3].decode(), m[1] == b"S")
            ranks[path] = rank
    return entries


@dataclass(slots=True)
class _Untracked:
    paths: list[bytes] = field(default_factory=list)
    nested: list[bytes] = field(default_factory=list)
    overflow: int = 0
    failed: bool = False


def _untracked(git: Git, top: str, excludes: Path, max_files: int) -> _Untracked:
    result = _Untracked()
    try:
        out = git.run(
            ["ls-files", "-z", "--others", f"--exclude-from={excludes}"],
            options=(f"--work-tree={top}", *_CASE),
            cap=MAX_RAW_BYTES,
        )
    except GitError as exc:
        if exc.reason not in ("timeout", "output-cap"):
            raise
        result.failed = True
        return result
    if out and not out.endswith(b"\0"):
        raise GitError("malformed Git file listing", reason="bad-output")
    for raw in out.split(b"\0")[:-1]:
        if raw.endswith(b"/"):  # an untracked nested repository
            result.nested.append(raw[:-1])
        elif len(result.paths) >= max_files:
            result.overflow += 1
        else:
            result.paths.append(raw)
    return result


def _read_regular(path: Path, cap: int) -> bytes | None:
    """A small regular file outside the working tree, never through a symlink; None if absent."""
    try:
        named = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(named.st_mode):
        raise OSError(errno.EINVAL, "not a regular file")
    fd = os.open(path, _O_FILE)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(named, opened):
            raise OSError(errno.EINVAL, "file changed while it was opened")
        data = b""
        while len(data) <= cap:
            chunk = _read(fd, cap + 1 - len(data))
            if not chunk:
                return data
            data += chunk
        raise OSError(errno.EFBIG, "file too large")
    finally:
        os.close(fd)


def _ignored_locally(
    git: Git, top: str, paths: list[bytes], limits: Limits
) -> tuple[set[bytes], list[str]]:
    """Which ``paths`` the working tree's own ignore rules and ``info/exclude`` would hide."""
    if not paths:
        return set(), []
    failed = "local ignore rules could not be evaluated; files they hide are not flagged"
    try:
        raw = git.run(
            ["rev-parse", "--path-format=absolute", "--git-path", "info/exclude"], source=True
        ).removesuffix(b"\n")
    except GitError as exc:
        if exc.reason == "time-budget":
            raise
        return set(), [failed]
    exclude = Path(os.fsdecode(raw))
    if b"\n" in raw or b"\r" in raw or not exclude.is_absolute():
        return set(), [failed]
    try:
        content = _read_regular(exclude, limits.max_file_bytes)
    except OSError:
        return set(), ["info/exclude could not be read; files it hides are not flagged"]
    copy = Path(os.devnull)
    if content is not None:
        copy = git.tmp / "local-exclude"
        copy.write_bytes(content)
    data = b"".join(path + b"\0" for path in paths)
    try:
        code, out = git.run_status(
            ["check-ignore", "-z", "--stdin", "--no-index"],
            options=(f"--work-tree={top}", *_CASE, "-c", f"core.excludesFile={copy}"),
            data=data,
            cap=len(data) + 1024,
            ok=(0, 1),
        )
    except GitError as exc:
        if exc.reason == "time-budget":
            raise
        return set(), [failed]
    return (set(out.split(b"\0")[:-1]) if code == 0 else set()), []


# --- reading the working tree ------------------------------------------------------


def _blob_oid(object_format: str, data: bytes) -> str:
    return hashlib.new(object_format, b"blob %d\0" % len(data) + data).hexdigest()


def _components(raw: bytes) -> tuple[bytes, ...] | None:
    """Path components, or None for a path that could leave the tree or enter ``.git``."""
    parts = tuple(raw.split(b"/"))
    for part in parts:
        if part in (b"", b".", b"..") or part.lower() == b".git":
            return None
    return parts


@dataclass(slots=True)
class _State:
    """What one path is in the working tree."""

    #: file | symlink | absent | directory | symlinked-parent | special | error | changed
    kind: str
    data: bytes | None = None  # file content (None when over the limit) or symlink target
    oid: str | None = None  # blob ID of the full content, when it was read or hashed
    size: int = 0
    executable: bool = False


class _Walker:
    """Inspect paths below the top-level directory, one component at a time.

    Paths are visited in sorted order, so only the current directory chain is
    kept open (a stack of descriptors); failed directories are remembered.
    """

    def __init__(self, root: int, object_format: str, limit: int, deadline: float) -> None:
        self.root = root
        self.object_format = object_format
        self.limit = limit
        self.deadline = deadline
        self.stack: list[tuple[bytes, int]] = []
        self.failed: dict[tuple[bytes, ...], str] = {}

    def close(self) -> None:
        while self.stack:
            os.close(self.stack.pop()[1])
        os.close(self.root)

    def _directory(self, parts: tuple[bytes, ...]) -> int | str:
        """A descriptor for directory ``parts``, or the state that stopped the walk."""
        keep = 0
        while keep < min(len(self.stack), len(parts)) and self.stack[keep][0] == parts[keep]:
            keep += 1
        while len(self.stack) > keep:
            os.close(self.stack.pop()[1])
        fd = self.stack[-1][1] if self.stack else self.root
        for depth in range(keep, len(parts)):
            prefix = parts[: depth + 1]
            if prefix in self.failed:
                return self.failed[prefix]
            try:
                child = os.open(parts[depth], _O_DIR, dir_fd=fd)
            except OSError:
                self.failed[prefix] = state = self._why(fd, parts[depth])
                return state
            self.stack.append((parts[depth], child))
            fd = child
        return fd

    @staticmethod
    def _why(fd: int, name: bytes) -> str:
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except (FileNotFoundError, NotADirectoryError):
            return "absent"
        except OSError:
            return "error"
        if stat.S_ISLNK(info.st_mode):
            return "symlinked-parent"
        # A file or special file where a directory was: nothing below it exists.
        return "error" if stat.S_ISDIR(info.st_mode) else "absent"

    def inspect(self, parts: tuple[bytes, ...], *, hash_large: bool) -> _State:
        where = self._directory(parts[:-1])
        if isinstance(where, str):
            return _State(where)
        name = parts[-1]
        try:
            info = os.stat(name, dir_fd=where, follow_symlinks=False)
        except (FileNotFoundError, NotADirectoryError):
            return _State("absent")
        except OSError:
            return _State("error")
        if stat.S_ISLNK(info.st_mode):
            try:
                target = os.readlink(name, dir_fd=where)
            except FileNotFoundError:
                return _State("absent")
            except OSError:
                return _State("error")
            oid = _blob_oid(self.object_format, target)
            return _State("symlink", data=target, oid=oid, size=len(target))
        if stat.S_ISDIR(info.st_mode):
            return _State("directory")
        if not stat.S_ISREG(info.st_mode):
            return _State("special")  # FIFO, socket or device: never opened
        try:
            fd = os.open(name, _O_FILE, dir_fd=where)
        except FileNotFoundError:
            return _State("absent")
        except OSError as exc:
            # ELOOP: replaced by a symlink after the lstat.
            return _State("changed" if exc.errno == errno.ELOOP else "error")
        try:
            return self._read(fd, info, hash_large=hash_large)
        except OSError:
            return _State("error")
        finally:
            os.close(fd)

    def _read(self, fd: int, named: os.stat_result, *, hash_large: bool) -> _State:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(named, opened):
            return _State("changed")
        size = opened.st_size
        executable = bool(opened.st_mode & stat.S_IXUSR)
        keep = size <= self.limit
        if not keep and not hash_large:
            # Only the size matters: nothing of the file is read.
            return _State("file", size=size, executable=executable)
        digest = hashlib.new(self.object_format, b"blob %d\0" % size)
        chunks: list[bytes] = []
        total = 0
        while total <= size:
            if _now() > self.deadline:
                raise GitError("working tree read exceeded the time budget", reason="time-budget")
            chunk = _read(fd, min(_CHUNK, size + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            if keep:
                chunks.append(chunk)
        after = os.fstat(fd)
        before = (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
        if total != size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != before:
            return _State("changed")
        data = b"".join(chunks) if keep else None
        return _State("file", data=data, oid=digest.hexdigest(), size=size, executable=executable)


# --- the private snapshot ---------------------------------------------------------


@dataclass(slots=True)
class _Mark:
    """What the comparison must know about a path it cannot learn from the blobs."""

    reason: str | None = None
    message: str = ""
    size: int | None = None
    flags: set[str] = field(default_factory=set)
    used: bool = False


_MESSAGES = {
    "special-file": "path is a FIFO, socket or device; it was not read",
    "symlinked-parent": "a parent directory is a symbolic link; it was not followed",
    "unreadable": "file could not be read",
    "changed-during-read": "file changed while it was being read",
    "unsafe-path": "path has an unsafe component; it was not read",
    "unsupported-path": "Git cannot record this path; it was not reviewed",
    "unsupported-mode": "index entry has an unsupported mode; it was not read",
}
_PROBLEMS = {"special": "special-file", "error": "unreadable", "changed": "changed-during-read"}
_INDEX_MODES = frozenset({"100644", "100755", "120000"})
_PLACEHOLDER_REASONS = frozenset({"max-file-bytes", "max-total-bytes"})


class _Snapshot:
    """Collects the private tree's entries, the blobs to store and per-path marks."""

    def __init__(self, git: Git, limits: Limits) -> None:
        self.git = git
        self.limits = limits
        self.format = git.object_format or "sha1"
        self.entries: dict[bytes, tuple[str, str]] = {}
        self.marks: dict[bytes, _Mark] = {}
        self.read_untracked: list[bytes] = []
        self.spool = git.temp / "worktree"
        self.spool.mkdir(mode=0o700)
        if b"\n" in os.fsencode(self.spool):
            raise GitError("temporary directory path cannot be used", reason="bad-path")
        self.spooled: dict[str, Path] = {}
        self.stored_bytes = 0
        # Placeholders for content that is not stored are unique and unguessable,
        # so no anchor blob can equal one.
        self.nonce = secrets.token_hex(16).encode()

    def mark(self, raw: bytes, reason: str, message: str | None = None) -> _Mark:
        mark = self.marks.setdefault(raw, _Mark())
        if mark.reason is None:
            mark.reason = reason
            mark.message = message or _MESSAGES[reason]
        return mark

    def _store(self, data: bytes) -> str:
        oid = _blob_oid(self.format, data)
        if oid not in self.spooled:
            path = self.spool / str(len(self.spooled))
            path.write_bytes(data)
            self.spooled[oid] = path
        return oid

    def _changed(self, raw: bytes, mode: str, state: _State) -> None:
        """Record changed content: store it, or a placeholder when it is over a limit."""
        limits = self.limits
        size = state.size
        if state.data is None or size > limits.max_file_bytes:
            reason = "max-file-bytes"
            message = f"file exceeds the {limits.max_file_bytes}-byte limit"
        elif self.stored_bytes + size > limits.max_total_bytes:
            reason = "max-total-bytes"
            message = f"change exceeds the {limits.max_total_bytes}-byte total limit"
        else:
            self.stored_bytes += size
            self.entries[raw] = (mode, self._store(state.data))
            return
        # A unique stand-in blob keeps the path in the tree (so the comparison
        # lists it, and rename detection never reads a missing object); the
        # mark makes the comparison skip it before anything is read.
        placeholder = b"codeveto placeholder " + self.nonce + b" " + raw
        self.entries[raw] = (mode, self._store(placeholder))
        self.mark(raw, reason, message).size = size

    def tracked(self, raw: bytes, entry: _Indexed, walker: _Walker) -> None:
        if entry.mode == gitmod._GITLINK:
            self.entries[raw] = (entry.mode, entry.oid)
            return
        parts = _components(raw)
        if parts is None:
            self.mark(raw, "unsafe-path")
            return
        if entry.mode not in _INDEX_MODES:
            self.mark(raw, "unsupported-mode")
            return
        state = walker.inspect(parts, hash_large=True)
        kind = state.kind
        if kind == "absent":
            if entry.skip_worktree:  # sparse checkout: absent is not deleted
                self.entries[raw] = (entry.mode, entry.oid)
            return
        if kind == "directory":
            return  # deleted; anything inside is untracked
        if kind == "symlinked-parent":
            self.mark(raw, kind)
            return
        if kind in _PROBLEMS:
            self.entries[raw] = (entry.mode, entry.oid)
            self.mark(raw, _PROBLEMS[kind])
            return
        mode = self._mode(state)
        if state.oid == entry.oid:
            self.entries[raw] = (mode, entry.oid)
        elif self._crlf_of(state, entry.oid):
            # Only CRs before LFs differ from the index: the index blob stands.
            self.entries[raw] = (mode, entry.oid)
        else:
            self._changed(raw, mode, state)

    def untracked(self, raw: bytes, walker: _Walker) -> None:
        parts = _components(raw)
        if parts is None:
            self.mark(raw, "unsafe-path")
            return
        state = walker.inspect(parts, hash_large=False)
        kind = state.kind
        if kind == "absent":
            return  # removed after it was listed
        if kind == "directory":
            self.mark(raw, "changed-during-read")
        elif kind == "symlinked-parent":
            self.mark(raw, kind)
        elif kind in _PROBLEMS:
            self.mark(raw, _PROBLEMS[kind])
        else:
            self.read_untracked.append(raw)
            self._changed(raw, self._mode(state), state)

    def _mode(self, state: _State) -> str:
        if state.kind == "symlink":
            return gitmod._SYMLINK
        return gitmod._EXECUTABLE if state.executable else "100644"

    def _crlf_of(self, state: _State, oid: str) -> bool:
        data = state.data
        if state.kind != "file" or data is None or b"\0" in data or b"\r\n" not in data:
            return False
        return _blob_oid(self.format, data.replace(b"\r\n", b"\n")) == oid

    def write_tree(self) -> str:
        """Store the blobs and write every entry as a tree in the isolation repository."""
        git = self.git
        if self.spooled:
            listing = b"".join(os.fsencode(path) + b"\n" for path in self.spooled.values())
            out = git.run(
                ["hash-object", "-w", "--no-filters", "--stdin-paths"],
                data=listing,
                cap=(git.oid_length + 1) * len(self.spooled),
            )
            if out.split() != [oid.encode() for oid in self.spooled]:
                raise GitError(
                    "Git stored working-tree content under another ID", reason="bad-output"
                )
        (git.bare / "index").unlink(missing_ok=True)
        records = b"".join(
            f"{mode} {oid}\t".encode() + raw + b"\0"
            for raw, (mode, oid) in sorted(self.entries.items())
        )
        if records:
            git.run(
                ["update-index", "-z", "--add", "--index-info"],
                data=records,
                options=_INDEX_OPTIONS,
            )
        # update-index skips names it refuses (".git" variants, a symlinked
        # .gitmodules) with only a warning: compare what it recorded.
        out = git.run(["ls-files", "-z"], cap=MAX_RAW_BYTES, options=_INDEX_OPTIONS)
        recorded = set(out.split(b"\0")[:-1])
        for raw in sorted(self.entries.keys() - recorded):
            mark = self.marks.setdefault(raw, _Mark())
            mark.reason, mark.message = "unsupported-path", _MESSAGES["unsupported-path"]
        tree = git.run(["write-tree", "--missing-ok"], options=_INDEX_OPTIONS)
        return git._oid(tree.strip())

    def prepare(self, work: list[gitmod._Work]) -> None:
        """``_compare`` hook: skip and flag planned entries before any blob is read."""
        skipped: list[gitmod._Work] = []
        for item in work:
            mark = self.marks.get(item.entry.path)
            if mark is None:
                continue
            mark.used = True
            item.flags.update(mark.flags)
            if mark.reason is not None:
                item.skip(mark.reason, mark.message)
                item.sizes = {} if mark.size is None else {"new": mark.size}
                skipped.append(item)
        # The comparison only sizes entries it reads; report the anchor side too.
        readable = {*gitmod._REGULAR, gitmod._SYMLINK}
        old = {i.entry.old_oid for i in skipped if i.entry.old_mode in readable}
        info = self.git.object_info(old)
        for item in skipped:
            if item.entry.old_mode in readable and item.entry.old_oid in info:
                item.sizes["old"] = info[item.entry.old_oid][1]

    def unmatched_issues(self) -> list[str]:
        """Marked paths the comparison had no FileChange for.

        A path held by a placeholder blob always differs from the anchor, so it
        only lacks a FileChange when the comparison stopped at ``max_files``,
        which the comparison already reports.
        """
        issues = []
        left = [
            raw
            for raw, mark in sorted(self.marks.items())
            if mark.reason and not mark.used and mark.reason not in _PLACEHOLDER_REASONS
        ]
        for raw in left[:_MAX_PATH_ISSUES]:
            issues.append(f"{gitmod._safe_name(raw)[0]}: {self.marks[raw].message}")
        if len(left) > _MAX_PATH_ISSUES:
            issues.append(f"{len(left) - _MAX_PATH_ISSUES} more path(s) could not be reviewed")
        return issues


# --- entry point --------------------------------------------------------------------


def _anchor_tree(git: Git, anchor: Anchor) -> tuple[str | None, str]:
    """(anchor commit or None for the empty tree, its hash-verified tree)."""
    if anchor.oid == git.empty_tree:
        return None, git.empty_tree
    oid = anchor_commit(git, anchor.oid)
    return oid, git.commit(oid)[0]


def _open_top(git: Git) -> tuple[str, int]:
    """The top-level directory as Git reports it, opened, and checked to contain ``repo``."""
    code, out = git.run_status(["rev-parse", "--show-toplevel"], source=True, ok=(0, 128))
    raw = out.removesuffix(b"\n")
    if code != 0 or not raw:
        raise GitError(
            "worktree review needs a repository with a working tree", reason="no-worktree"
        )
    top = os.fsdecode(raw)
    if b"\n" in raw or b"\r" in raw or not os.path.isabs(top):
        raise GitError("Git working tree path cannot be used", reason="bad-path")
    # Repository config (core.worktree) can point Git elsewhere: the reviewed
    # directory must be the top level or inside it.
    allowed = set()
    for path in (git.source, *git.source.parents):
        info = path.stat()
        allowed.add((info.st_dev, info.st_ino))
    fd = os.open(top, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    info = os.fstat(fd)
    if (info.st_dev, info.st_ino) not in allowed:
        os.close(fd)
        raise GitError(
            "Git reports a working tree outside the reviewed directory", reason="bad-path"
        )
    return top, fd


def read_worktree(
    repo: str | os.PathLike[str],
    *,
    anchor: Anchor,
    limits: Limits = DEFAULT_LIMITS,
) -> Changeset:
    """Compare the trust anchor's tree with the working tree (SPEC 5.1 ``worktree``).

    ``anchor`` is the resolved trust anchor (see :mod:`codeveto.anchor`); an
    anchor equal to the empty tree compares against nothing (unborn ``HEAD``).
    The result has mode ``"worktree"``, ``base`` the anchor commit (``None``
    for the empty tree) and no ``head``.
    """
    if not isinstance(anchor, Anchor):
        raise TypeError("anchor must be an Anchor")
    if not _SUPPORTED:
        raise GitError(
            "worktree review needs a POSIX system; review staged changes or a range instead",
            reason="unsupported-platform",
        )
    with gitmod._session(repo, limits) as git:
        git.ignore_cr_at_eol = True
        base, anchor_tree = _anchor_tree(git, anchor)
        top, root = _open_top(git)
        walker = _Walker(root, git.object_format or "sha1", limits.max_file_bytes, git.deadline)
        try:
            gitmod._copy_target_index(git)
            indexed = _index_entries(git)
            ignore_files, issues = _anchor_ignore_files(git, anchor_tree, limits)
            excludes = git.tmp / "anchor-excludes"
            excludes.write_bytes(anchor_excludes(ignore_files))
            untracked = _untracked(git, top, excludes, limits.max_files)
            if untracked.failed:
                issues.append(
                    "untracked files could not be listed within the Git limits; "
                    "they were not reviewed"
                )
            for raw in untracked.nested[:_MAX_PATH_ISSUES]:
                issues.append(
                    f"{gitmod._safe_name(raw)[0]}: untracked nested Git repository; "
                    "its files were not reviewed"
                )
            if untracked.overflow:
                issues.append(
                    f"{untracked.overflow} untracked file(s) beyond the "
                    f"{limits.max_files}-file limit were not reviewed"
                )
            snapshot = _Snapshot(git, limits)
            listed = set(untracked.paths)
            for raw in sorted(listed | indexed.keys()):
                if _now() > git.deadline:
                    raise GitError(
                        "working tree read exceeded the time budget", reason="time-budget"
                    )
                if raw in listed:
                    snapshot.untracked(raw, walker)
                else:
                    snapshot.tracked(raw, indexed[raw], walker)
        finally:
            walker.close()
        flagged, flag_issues = _ignored_locally(git, top, snapshot.read_untracked, limits)
        issues += flag_issues
        for raw in flagged:
            snapshot.marks.setdefault(raw, _Mark()).flags.add(FLAG_IGNORED_LOCALLY)
        new_tree = snapshot.write_tree()
        files, compare_issues = gitmod._compare(
            git, anchor_tree, new_tree, limits, prepare=snapshot.prepare
        )
        return Changeset(
            mode="worktree",
            base=base,
            head=None,
            merge_base=None,
            anchor=anchor.oid,
            anchor_source=anchor.source,
            files=files,
            issues=(*issues, *compare_issues, *snapshot.unmatched_issues()),
        )
