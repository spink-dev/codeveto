"""Hardened Git intake for range, commit and staged reviews (SPEC 5.1, 5.2, 7.1).

Repository content is data. Git runs from a PATH entry outside the reviewed
repository with a scrubbed environment, and every read goes through a private
bare repository that borrows the target's object store as an alternate, so the
target's config, attributes, hooks, filters and replace refs never apply. Only
ref resolution and Git-path lookups touch the target itself, always with the
fixed ``-c`` overrides below.

Limits never raise: a file over a limit is kept as ``skipped:<reason>`` with an
issue and no text. :class:`GitError` is raised only when the comparison itself
cannot be read (bad ref, Git failure, output cap, time budget spent before the
file list was read); its message is short and never contains Git's stderr.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import mmap
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import time
import unicodedata
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, get_args

from codeveto.model import AnchorSource, Changeset, FileChange, FileKind, FileStatus, Hunk

__all__ = [
    "DEFAULT_LIMITS",
    "EMPTY_TREE",
    "FLAG_INVALID_PATH",
    "FLAG_MODE_CHANGE",
    "FLAG_NON_UTF8",
    "FLAG_NUL_BYTES",
    "SKIPPED_PREFIX",
    "Anchor",
    "Git",
    "GitError",
    "Limits",
    "read_commit",
    "read_range",
    "read_staged",
]

FLAG_NUL_BYTES = "nul-bytes"
FLAG_NON_UTF8 = "non-utf8"
FLAG_MODE_CHANGE = "mode-change"
FLAG_INVALID_PATH = "invalid-path"
SKIPPED_PREFIX = "skipped:"

#: Per-invocation timeout; the total budget is ``Limits.git_seconds``.
CALL_TIMEOUT_SECONDS = 20.0
#: Default output cap for small queries (rev-parse, merge-base, rev-list).
SMALL_OUTPUT_CAP = 64 * 1024
#: Output cap for the raw ``-z`` file listing.
MAX_RAW_BYTES = 64 * 1024 * 1024
#: Largest index file copied for staged mode.
MAX_INDEX_BYTES = 64 * 1024 * 1024
#: Rename detection: fixed threshold and candidate limit, never from config.
RENAME_THRESHOLD = "-M50%"
RENAME_LIMIT = "-l1000"

#: ``-c`` overrides on every invocation (SPEC 5.1 and legacy).
CONFIG_OVERRIDES: tuple[str, ...] = (
    "core.fsmonitor=false",
    f"core.hooksPath={os.devnull}",
    "core.untrackedCache=false",
    f"core.excludesFile={os.devnull}",
    f"core.attributesFile={os.devnull}",
)

#: The empty tree per object format; a root commit is compared against it.
EMPTY_TREE: dict[str, str] = {
    "sha1": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    "sha256": "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
}

_ABSENT = "000000"
_REGULAR = frozenset({"100644", "100755"})
_EXECUTABLE = "100755"
_SYMLINK = "120000"
_GITLINK = "160000"
_KNOWN_MODES = _REGULAR | {_ABSENT, _SYMLINK, _GITLINK}
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_HUNK = re.compile(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: |$)")
_STATUS = {
    b"A": FileStatus.ADDED,
    b"M": FileStatus.MODIFIED,
    b"D": FileStatus.DELETED,
    b"R": FileStatus.RENAMED,
    b"T": FileStatus.TYPE_CHANGED,
}
_REF_FORBIDDEN = frozenset(":{}\\*?[")
_LFS_POINTER = re.compile(
    rb"version https://git-lfs\.github\.com/spec/v1\n"
    rb"(?:ext-[0-9]-[a-z0-9-]+ sha256:[0-9a-f]{64}\n)*"
    rb"oid sha256:[0-9a-f]{64}\n"
    rb"size [0-9]{1,20}\n"
)
_LFS_MAX_BYTES = 1024

# Magic numbers of binary formats. Each contains a byte outside printable ASCII,
# so a source file cannot start with one and still be valid text in its
# language; printable signatures (GIF8, %PDF, BM, MZ, RIFF ...) are left to the
# extension rule, since ``BM = 1`` plus a NUL would otherwise hide a .py file.
_BINARY_MAGIC: tuple[bytes, ...] = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x1f\x8b",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\x00asm",
    b"SQLite format 3\x00",
    b"\x00\x00\x01\x00",
    b"II*\x00",
    b"MM\x00*",
    b"wOFF",
    b"wOF2",
    b"\x00\x01\x00\x00\x00",
    b"OTTO\x00",
)

# Extensions and names reviewed as text even when they contain NUL bytes
# (SPEC 5.1). Kept local until the language table (A3a) can supply it.
_SOURCE_EXTENSIONS = frozenset(
    # A word list reads better than a 120-line literal.
    """
    py pyi pyw pyx js mjs cjs jsx ts tsx mts cts go rs java kt kts scala groovy gradle
    c h cc cpp cxx hpp hh hxx m mm cs fs vb swift dart rb php pl pm lua r jl ex exs erl
    hrl hs ml mli clj cljs elm nim zig v sol sh bash zsh fish ksh ps1 psm1 bat cmd
    sql html htm xhtml css scss sass less vue svelte astro json jsonc json5 yaml yml
    toml ini cfg conf properties env xml xsd xsl plist md markdown rst txt adoc tex
    tf tfvars hcl nix proto graphql gql mk cmake dockerfile csv tsv svg lock
    """.split()  # noqa: SIM905
)
_SOURCE_NAMES = frozenset(
    """
    dockerfile containerfile makefile gnumakefile gemfile rakefile jenkinsfile
    procfile vagrantfile brewfile justfile codeowners license readme
    """.split()  # noqa: SIM905
)


class GitError(Exception):
    """The comparison could not be read. ``reason`` is a short machine code."""

    def __init__(self, message: str, *, reason: str = "failed") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Limits:
    """Intake limits (SPEC 5.1). Values may only ever be lowered.

    The defaults are also the ceilings: constructing a ``Limits`` above them,
    or calling :meth:`lowered` with a larger value, raises ``ValueError``.
    """

    max_files: int = 2_000
    max_file_bytes: int = 1024 * 1024
    max_total_bytes: int = 32 * 1024 * 1024
    max_file_lines: int = 50_000
    max_total_lines: int = 300_000
    git_seconds: float = 60.0

    def __post_init__(self) -> None:
        for spec in dataclasses.fields(self):
            value = getattr(self, spec.name)
            allowed = (int, float) if spec.name == "git_seconds" else (int,)
            if isinstance(value, bool) or not isinstance(value, allowed):
                raise TypeError(f"Limits.{spec.name} must be a number, got {value!r}")
            ceiling = spec.default
            if not 0 < value <= ceiling:  # type: ignore[operator]
                raise ValueError(f"Limits.{spec.name} must be > 0 and <= {ceiling}, got {value!r}")

    def lowered(self, **values: float) -> Limits:
        """Return a copy with some limits lowered; raising any of them is rejected."""
        names = {spec.name for spec in dataclasses.fields(self)}
        for name, value in values.items():
            if name not in names:
                raise ValueError(f"unknown limit {name!r}")
            current = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise TypeError(f"limit {name} must be a number, got {value!r}")
            if value > current:
                raise ValueError(f"limit {name} can only be lowered ({value!r} > {current!r})")
        return dataclasses.replace(self, **values)  # type: ignore[arg-type]


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True, slots=True)
class Anchor:
    """A trust anchor resolved by the caller (SPEC 7.1): a full commit OID and its source.

    Staged mode takes one from the anchor resolver (A2c); intake only checks
    that the OID is well formed and names a commit in the repository.
    """

    oid: str
    source: AnchorSource

    def __post_init__(self) -> None:
        if not isinstance(self.oid, str) or not _OID.fullmatch(self.oid):
            raise ValueError("Anchor.oid must be a full 40- or 64-hex commit ID")
        if self.source not in get_args(AnchorSource):
            raise ValueError(f"unknown Anchor.source {self.source!r}")


def _git_program(source: Path) -> tuple[str, str]:
    """Return (git executable, PATH) using only PATH entries outside the repository."""
    forbidden = {source}
    forbidden.update(p for p in source.parents if (p / ".git").exists())
    search: list[str] = []
    for entry in os.get_exec_path():
        if os.path.isabs(entry):
            resolved = Path(entry).resolve()
            if not any(resolved.is_relative_to(p) for p in forbidden):
                search.append(str(resolved))
    # An absolute executable name prevents Windows' lookup in the current
    # directory, which may be a checkout unrelated to the reviewed repository.
    executable = "git.exe" if os.name == "nt" else "git"
    for entry in search:
        candidate = shutil.which(str(Path(entry) / executable))
        if candidate and not any(Path(candidate).resolve().is_relative_to(p) for p in forbidden):
            return candidate, os.pathsep.join(search)
    raise GitError("Git executable unavailable outside the reviewed repository", reason="no-git")


class Git:
    """Run Git against ``source`` with a scrubbed environment and private state under ``temp``.

    ``temp`` must be a private directory owned by the caller; it holds the
    private ``HOME``/``TMPDIR`` and the isolation repository. Commands run
    against the isolation repository unless ``source=True`` (ref resolution and
    Git-path lookups only).
    """

    def __init__(
        self,
        source: Path,
        temp: Path,
        *,
        time_budget: float = DEFAULT_LIMITS.git_seconds,
        call_timeout: float = CALL_TIMEOUT_SECONDS,
    ) -> None:
        self.source = source
        self.temp = temp
        self.home = temp / "home"
        self.tmp = temp / "tmp"
        self.home.mkdir(mode=0o700, exist_ok=True)
        self.tmp.mkdir(mode=0o700, exist_ok=True)
        self.bare = temp / "review.git"
        self.program, path = _git_program(source)
        # Drop inherited Git, loader, pager and shell options: build from scratch.
        self.env = {
            k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ
        }
        self.env.update(
            {
                "PATH": path,
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "XDG_CONFIG_HOME": str(self.home),
                "TMPDIR": str(self.tmp),
                "TEMP": str(self.tmp),
                "TMP": str(self.tmp),
                "LC_ALL": "C",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_ATTR_NOSYSTEM": "1",
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_NO_LAZY_FETCH": "1",
                "GIT_ALLOW_PROTOCOL": "",
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_OPTIONAL_LOCKS": "0",
            }
        )
        self.call_timeout = call_timeout
        self.deadline = time.monotonic() + time_budget
        self.object_format: str | None = None

    @property
    def empty_tree(self) -> str:
        if self.object_format is None:
            raise GitError("Git isolation repository not prepared", reason="not-isolated")
        return EMPTY_TREE[self.object_format]

    @property
    def oid_length(self) -> int:
        if self.object_format is None:
            raise GitError("Git isolation repository not prepared", reason="not-isolated")
        return 64 if self.object_format == "sha256" else 40

    def argv(self, args: list[str], *, source: bool = False) -> list[str]:
        if args[0] == "init":
            prefix: list[str] = []
        elif source:
            prefix = ["-C", str(self.source)]
        else:
            prefix = [f"--git-dir={self.bare}"]
        overrides = [arg for option in CONFIG_OVERRIDES for arg in ("-c", option)]
        return [self.program, "--no-pager", *overrides, *prefix, *args]

    def run_status(
        self,
        args: list[str],
        *,
        source: bool = False,
        cap: int = SMALL_OUTPUT_CAP,
        data: bytes = b"",
        ok: Collection[int] = (0,),
    ) -> tuple[int, bytes]:
        """Run Git; return (exit code, stdout). Exit codes outside ``ok`` raise."""
        name = args[0]
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise GitError("Git exceeded the total time budget", reason="time-budget")
        timeout = min(self.call_timeout, remaining)
        fired = threading.Event()
        # A hard byte limit protects the readers even when an input has far
        # more paths or patch lines than a normal repository. Stdin is a file,
        # so a large request can never deadlock against unread output.
        with tempfile.TemporaryFile(dir=self.tmp) as stdin:
            stdin.write(data)
            stdin.seek(0)
            # Fixed argv (no shell), Git resolved outside the repository.
            with subprocess.Popen(  # noqa: S603
                self.argv(args, source=source),
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=self.tmp,
                env=self.env,
            ) as child:

                def kill() -> None:
                    fired.set()
                    child.kill()

                timer = threading.Timer(timeout, kill)
                timer.daemon = True
                timer.start()
                try:
                    if child.stdout is None:  # pragma: no cover - PIPE always gives one
                        raise GitError(f"Git {name} produced no output stream")
                    out = child.stdout.read(cap + 1)
                    if len(out) > cap:
                        child.kill()
                        raise GitError(f"Git {name} exceeded its output cap", reason="output-cap")
                    code = child.wait()
                finally:
                    timer.cancel()
        if fired.is_set():
            if timeout < self.call_timeout:
                raise GitError("Git exceeded the total time budget", reason="time-budget")
            raise GitError(f"Git {name} timed out", reason="timeout")
        if code not in ok:
            raise GitError(
                f"Git {name} failed; check refs, history and object availability",
                reason="failed",
            )
        return code, out

    def run(
        self,
        args: list[str],
        *,
        source: bool = False,
        cap: int = SMALL_OUTPUT_CAP,
        data: bytes = b"",
    ) -> bytes:
        return self.run_status(args, source=source, cap=cap, data=data)[1]

    def _oid(self, raw: bytes) -> str:
        oid = raw.decode("ascii", "replace")
        if not _OID.fullmatch(oid) or len(oid) != self.oid_length:
            raise GitError("Git returned an invalid object identifier", reason="bad-output")
        return oid

    def isolate(self) -> str:
        """Create the private bare repository over the target's objects; return the format."""
        raw = self.run(
            ["rev-parse", "--path-format=absolute", "--git-path", "objects"], source=True
        )
        store = raw.removesuffix(b"\n")
        if b"\n" in store or b"\r" in store or store.startswith(b'"'):
            raise GitError("Git object store path cannot be used", reason="bad-store")
        if not Path(os.fsdecode(store)).is_absolute() or not Path(os.fsdecode(store)).is_dir():
            raise GitError("Git object store unavailable", reason="bad-store")
        fmt = self.run(["rev-parse", "--show-object-format"], source=True).strip()
        if fmt not in (b"sha1", b"sha256"):
            raise GitError("unsupported Git object format", reason="bad-format")
        self.object_format = fmt.decode("ascii")
        self.run(
            [
                "init",
                "-q",
                "--bare",
                "--template=",
                f"--object-format={self.object_format}",
                str(self.bare),
            ]
        )
        # The scratch repository has no refs, config, index, attributes,
        # replacements or hooks of the target; it only borrows its objects.
        # Object reads also work on linked worktrees and packed clones.
        info = self.bare / "objects" / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "alternates").write_bytes(store + b"\n")
        return self.object_format

    def resolve(self, ref: str) -> str:
        """Resolve a user-supplied revision to a full commit OID in the target."""
        if (
            not isinstance(ref, str)
            or not ref
            or len(ref) > 1024
            or ref.startswith(("-", "+"))
            or ".." in ref
            or any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in _REF_FORBIDDEN for c in ref)
        ):
            raise GitError("invalid revision: supply a commit or ref name", reason="invalid-ref")
        code, out = self.run_status(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"],
            source=True,
            ok=(0, 1),
        )
        if code != 0:
            raise GitError("revision does not resolve to a commit", reason="unknown-ref")
        return self._oid(out.rstrip(b"\n"))

    def resolve_anchor(self, oid: str) -> str:
        """Validate an explicit anchor: a full OID naming a commit."""
        if not isinstance(oid, str) or not _OID.fullmatch(oid) or len(oid) != self.oid_length:
            raise GitError("anchor must be a full commit object ID", reason="invalid-anchor")
        if self.resolve(oid) != oid:
            raise GitError("anchor does not name a commit", reason="invalid-anchor")
        return oid

    def head_or_none(self) -> str | None:
        """HEAD's commit, or ``None`` on an unborn branch (no commits yet)."""
        code, out = self.run_status(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}"],
            source=True,
            ok=(0, 1),
        )
        if code == 0:
            return self._oid(out.rstrip(b"\n"))
        code, ref = self.run_status(["symbolic-ref", "--quiet", "HEAD"], source=True, ok=(0, 1))
        ref = ref.rstrip(b"\n")
        if code == 0 and re.fullmatch(rb"refs/heads/[\x21-\x7e]{1,1000}", ref):
            code, _ = self.run_status(
                ["rev-parse", "--verify", "--quiet", "--end-of-options", ref.decode("ascii")],
                source=True,
                ok=(0, 1),
            )
            if code == 1:
                return None
        raise GitError("HEAD does not resolve to a commit", reason="unknown-ref")

    def merge_bases(self, a: str, b: str) -> list[str]:
        code, out = self.run_status(["merge-base", "--all", a, b], ok=(0, 1))
        return [] if code == 1 else [self._oid(line) for line in out.splitlines()]

    def parents(self, commit: str) -> list[str]:
        out = self.run(["rev-list", "--no-walk", "--parents", commit, "--"])
        oids = [self._oid(part) for part in out.split()]
        if not oids or oids[0] != commit:
            raise GitError("Git returned an unexpected parent list", reason="bad-output")
        return oids[1:]

    def git_path(self, name: str) -> Path:
        raw = self.run(["rev-parse", "--path-format=absolute", "--git-path", name], source=True)
        path = Path(os.fsdecode(raw.removesuffix(b"\n")))
        if not path.is_absolute():
            raise GitError(f"Git {name} path unavailable", reason="bad-path")
        return path

    def diff_trees(self, old: str, new: str) -> bytes:
        return self.run(
            [
                "diff-tree",
                "-r",
                RENAME_THRESHOLD,
                RENAME_LIMIT,
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-commit-id",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                old,
                new,
                "--",
            ],
            cap=MAX_RAW_BYTES,
        )

    def diff_index(self, old: str) -> bytes:
        return self.run(
            [
                "diff-index",
                "--cached",
                "--ita-invisible-in-index",
                "-r",
                RENAME_THRESHOLD,
                RENAME_LIMIT,
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                old,
                "--",
            ],
            cap=MAX_RAW_BYTES,
        )

    def blob_hunks(self, old: str, new: str, cap: int) -> tuple[Hunk, ...]:
        """Hunks between two text blobs, numbered exactly as ``git diff -U0`` numbers them."""
        # Only object IDs and fixed options reach Git. Git computes line matches
        # without running configurable diff drivers or applying filters.
        data = self.run(
            [
                "diff",
                "--text",
                "--unified=0",
                "--inter-hunk-context=0",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-renames",
                "--diff-algorithm=myers",
                "--indent-heuristic",
                old,
                new,
                "--",
            ],
            cap=cap,
        )
        return _patch_hunks(data)


def _patch_hunks(data: bytes) -> tuple[Hunk, ...]:
    hunks: list[Hunk] = []
    for line in data.split(b"\n"):
        # Content lines carry a +, - or space prefix, so only hunk headers
        # start with "@@ ".
        if line.startswith(b"@@ "):
            m = _HUNK.match(line)
            if not m:
                raise GitError("malformed Git hunk header", reason="bad-output")
            a, na, b, nb = (int(v) if v is not None else 1 for v in m.groups())
            try:
                hunks.append(Hunk(old_start=a, old_count=na, new_start=b, new_count=nb))
            except ValueError as exc:
                raise GitError("malformed Git hunk header", reason="bad-output") from exc
    if not hunks:
        raise GitError("different text blobs yielded no hunks", reason="bad-output")
    return tuple(hunks)


def _safe_name(raw: bytes) -> tuple[str, bool]:
    """Decode a Git path; invalid ones become a stable placeholder (``ok`` False)."""
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        name = ""
    # Cc: controls (newline, ESC); Cf: format characters including every bidi
    # control; Zl/Zp: U+2028/U+2029.
    if (
        not name
        or "\\" in name
        or any(part in ("", ".", "..") for part in name.split("/"))
        or any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in name)
    ):
        return f"[unsupported path {hashlib.sha256(raw).hexdigest()[:20]}]", False
    return name, True


def _copy_index(source: Path, dest: Path) -> None:
    """Copy one generation of a Git index into a trusted directory."""
    # An index can be much larger than the subset of changed files. Copy into
    # a trusted directory, preserving a single generation while git add races.
    named = source.lstat()
    if not stat.S_ISREG(named.st_mode):
        raise GitError("expected a regular Git index", reason="bad-index")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags), "rb") as stream, dest.open("xb") as out:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(named, opened):
            raise GitError("Git index changed while it was being opened", reason="bad-index")
        size = opened.st_size
        if size > MAX_INDEX_BYTES:
            raise GitError(f"Git index exceeds {MAX_INDEX_BYTES}-byte limit", reason="bad-index")
        remaining = size
        while remaining:
            block = stream.read(min(remaining, 256 * 1024))
            if not block:
                raise GitError("incomplete Git index", reason="bad-index")
            out.write(block)
            remaining -= len(block)
        finished = os.fstat(stream.fileno())
        if stream.read(1) or finished.st_size != size or finished.st_mtime_ns != opened.st_mtime_ns:
            raise GitError("Git index changed while it was being read", reason="bad-index")


def _split_index_name(private_index: Path, hash_width: int) -> str | None:
    """Locate the split-index ``link`` extension in a private snapshot (gitformat-index)."""
    with private_index.open("rb") as stream:
        end = os.fstat(stream.fileno()).st_size - hash_width
        if end < 12:
            raise GitError("truncated Git index header", reason="bad-index")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            magic, version, entries = struct.unpack_from(">4sII", data)
            if magic != b"DIRC" or version not in {2, 3, 4}:
                raise GitError("unsupported Git index header", reason="bad-index")
            pos = 12
            for _ in range(entries):
                start = pos
                pos += 40 + hash_width + 2  # stat fields, object ID, flags
                if pos > end:
                    raise GitError("truncated Git index entry", reason="bad-index")
                if data[pos - 2] & 0x40:
                    if version == 2:
                        raise GitError("invalid flags in Git index v2", reason="bad-index")
                    pos += 2
                if version == 4:
                    # The prefix length is a variable-width integer. We only
                    # need its boundary to skip the NUL-terminated suffix.
                    for _ in range(10):
                        if pos >= end:
                            raise GitError("truncated Git index path prefix", reason="bad-index")
                        pos += 1
                        if not data[pos - 1] & 0x80:
                            break
                    else:
                        raise GitError("oversized Git index path prefix", reason="bad-index")
                nul = data.find(b"\0", pos, end)
                if nul < 0:
                    raise GitError("unterminated Git index path", reason="bad-index")
                pos = nul + 1
                if version < 4:
                    pos += -(pos - start) % 8
                if pos > end:
                    raise GitError("truncated Git index padding", reason="bad-index")
            link = None
            while pos < end:
                if end - pos < 8:
                    raise GitError("truncated Git index extension header", reason="bad-index")
                kind, length = struct.unpack_from(">4sI", data, pos)
                pos += 8
                if length > end - pos:
                    raise GitError("truncated Git index extension", reason="bad-index")
                if kind == b"link":
                    if link is not None or length < hash_width:
                        raise GitError("invalid split-index link", reason="bad-index")
                    link = data[pos : pos + hash_width]
                pos += length
            return "sharedindex." + link.hex() if link is not None and any(link) else None


# --- building FileChanges ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Entry:
    status: FileStatus
    path: bytes
    old_path: bytes | None  # renames only
    old_mode: str
    new_mode: str
    old_oid: str
    new_oid: str
    similarity: int | None


def _parse_raw(raw: bytes, oid_length: int) -> tuple[list[_Entry], int]:
    """Parse ``--raw -z`` output; return entries and the number of unmerged paths."""
    if not raw:
        return [], 0
    fields = raw.split(b"\0")
    if fields.pop() != b"":
        raise GitError("malformed Git diff listing", reason="bad-output")
    oid = rb"([0-9a-f]{%d})" % oid_length
    header = re.compile(
        rb":([0-7]{6}) ([0-7]{6}) " + oid + b" " + oid + rb" ([AMDRTU])([0-9]{0,3})"
    )
    entries: list[_Entry] = []
    unmerged = 0
    i = 0
    while i < len(fields):
        m = header.fullmatch(fields[i])
        letter = m[5] if m else b""
        width = 3 if letter == b"R" else 2
        if not m or i + width > len(fields):
            raise GitError("unsupported Git diff record", reason="bad-output")
        names = fields[i + 1 : i + width]
        i += width
        if letter == b"U":
            unmerged += 1
            continue
        score = m[6]
        if (letter == b"R") != bool(score) or not all(names) or (score and int(score) > 100):
            raise GitError("unsupported Git diff record", reason="bad-output")
        old_mode, new_mode, old_oid, new_oid = (v.decode("ascii") for v in m.groups()[:4])
        entries.append(
            _Entry(
                status=_STATUS[letter],
                path=names[-1],
                old_path=names[0] if letter == b"R" else None,
                old_mode=old_mode,
                new_mode=new_mode,
                old_oid=old_oid,
                new_oid=new_oid,
                similarity=int(score) if score else None,
            )
        )
    return entries, unmerged


def _line_count(raw: bytes) -> int:
    return raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)


def _source_like(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if name.startswith(".") or name in _SOURCE_NAMES:
        return True
    return "." in name and name.rsplit(".", 1)[-1] in _SOURCE_EXTENSIONS


def _is_binary(raw: bytes, mode: str, path: str) -> bool:
    """SPEC 5.1 NUL policy, called only for content that contains a NUL byte."""
    if raw.startswith(_BINARY_MAGIC):
        return True
    return not (_source_like(path) or raw.startswith(b"#!") or mode == _EXECUTABLE)


@dataclass(slots=True)
class _Side:
    kind: FileKind
    text: str | None = None
    flags: frozenset[str] = frozenset()
    lines: int = 0
    target: str | None = None


def _classify(raw: bytes, mode: str, path: str) -> _Side:
    if mode == _SYMLINK:
        return _Side(FileKind.SYMLINK, target=raw.decode("utf-8", "surrogateescape"))
    flags: set[str] = set()
    if len(raw) <= _LFS_MAX_BYTES and _LFS_POINTER.fullmatch(raw):
        kind = FileKind.LFS_POINTER
    elif b"\0" in raw:
        if _is_binary(raw, mode, path):
            return _Side(FileKind.BINARY)
        kind = FileKind.TEXT
        flags.add(FLAG_NUL_BYTES)
    else:
        kind = FileKind.TEXT
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "surrogateescape")
        flags.add(FLAG_NON_UTF8)
    return _Side(kind, text=text, flags=frozenset(flags), lines=_line_count(raw))


@dataclass(slots=True)
class _Work:
    entry: _Entry
    path: str
    old_path: str | None
    flags: set[str] = field(default_factory=set)
    issues: list[str] = field(default_factory=list)
    skipped: str | None = None
    sizes: dict[str, int] = field(default_factory=dict)  # "old"/"new" -> bytes

    def skip(self, reason: str, message: str) -> None:
        if self.skipped is None:
            self.skipped = reason
            self.flags.add(SKIPPED_PREFIX + reason)
            self.issues.append(message)

    def sides(self) -> list[tuple[str, str, str]]:
        """(side, mode, oid) for the sides whose blob holds content to read."""
        e = self.entry
        return [
            (side, mode, oid)
            for side, mode, oid in (("old", e.old_mode, e.old_oid), ("new", e.new_mode, e.new_oid))
            if mode in _REGULAR or mode == _SYMLINK
        ]


def _blob_sizes(git: Git, oids: list[str]) -> dict[str, int]:
    if not oids:
        return {}
    out = git.run(
        ["cat-file", "--batch-check"],
        data="".join(oid + "\n" for oid in oids).encode("ascii"),
        cap=(git.oid_length + 32) * len(oids),
    )
    records = out.splitlines()
    if len(records) != len(oids):
        raise GitError("Git object size list is incomplete", reason="bad-output")
    sizes: dict[str, int] = {}
    for oid, record in zip(oids, records, strict=True):
        parts = record.split(b" ")
        if len(parts) == 3 and parts[:2] == [oid.encode(), b"blob"] and parts[2].isdigit():
            sizes[oid] = int(parts[2])
    return sizes


def _read_blobs(git: Git, wanted: dict[str, int]) -> dict[str, bytes]:
    if not wanted:
        return {}
    data = git.run(
        ["cat-file", "--batch"],
        data="".join(oid + "\n" for oid in wanted).encode("ascii"),
        cap=sum(wanted.values()) + len(wanted) * (git.oid_length + 32),
    )
    pos = 0
    blobs: dict[str, bytes] = {}
    for oid, size in wanted.items():
        header = f"{oid} blob {size}\n".encode("ascii")
        if not data.startswith(header, pos):
            raise GitError("Git blob metadata mismatch", reason="bad-output")
        pos += len(header)
        blobs[oid] = data[pos : pos + size]
        pos += size
        if data[pos : pos + 1] != b"\n":
            raise GitError("truncated Git blob", reason="bad-output")
        pos += 1
    if pos != len(data):
        raise GitError("unexpected data after Git blobs", reason="bad-output")
    return blobs


def _plan(entries: list[_Entry], limits: Limits) -> list[_Work]:
    work: list[_Work] = []
    for index, e in enumerate(entries):
        path, ok = _safe_name(e.path)
        old_path, old_ok = _safe_name(e.old_path) if e.old_path is not None else (None, True)
        item = _Work(e, path, old_path)
        if e.old_mode in _REGULAR and e.new_mode in _REGULAR and e.old_mode != e.new_mode:
            item.flags.add(FLAG_MODE_CHANGE)
        if not (ok and old_ok):
            item.flags.add(FLAG_INVALID_PATH)
            item.skip(
                "invalid-path",
                "path is not valid UTF-8 or contains control, format or separator "
                "characters; shown as a placeholder and not reviewed",
            )
        if index >= limits.max_files:
            item.skip("max-files", f"change has more than {limits.max_files} files")
        if e.old_mode not in _KNOWN_MODES or e.new_mode not in _KNOWN_MODES:
            item.skip("unsupported-mode", "unsupported Git entry mode")
        work.append(item)
    return work


def _apply_byte_limits(git: Git, work: list[_Work], limits: Limits) -> dict[str, int]:
    oids = sorted({oid for item in work if not item.skipped for _, _, oid in item.sides()})
    sizes = _blob_sizes(git, oids)
    wanted: dict[str, int] = {}
    used = 0
    for item in work:
        if item.skipped:
            continue
        sides = item.sides()
        if any(oid not in sizes for _, _, oid in sides):
            item.skip("missing-object", "Git object unavailable")
            continue
        item.sizes = {side: sizes[oid] for side, _, oid in sides}
        total = sum(item.sizes.values())
        if any(size > limits.max_file_bytes for size in item.sizes.values()):
            item.skip("max-file-bytes", f"file exceeds the {limits.max_file_bytes}-byte limit")
        elif used + total > limits.max_total_bytes:
            item.skip(
                "max-total-bytes", f"change exceeds the {limits.max_total_bytes}-byte total limit"
            )
        else:
            used += total
            wanted.update((oid, sizes[oid]) for _, _, oid in sides)
    return wanted


def _build(git: Git, item: _Work, blobs: dict[str, bytes], state: dict[str, int]) -> FileChange:
    """Turn one planned entry into a FileChange; ``state`` carries running totals."""
    e = item.entry
    old_mode = None if e.old_mode == _ABSENT else e.old_mode
    new_mode = None if e.new_mode == _ABSENT else e.new_mode
    primary = new_mode or old_mode or _ABSENT
    kind = {_SYMLINK: FileKind.SYMLINK, _GITLINK: FileKind.SUBMODULE}.get(primary, FileKind.TEXT)
    sides: dict[str, _Side] = {}
    hunks: tuple[Hunk, ...] = ()
    if not item.skipped:
        for side, mode, oid in item.sides():
            path = item.old_path if side == "old" and item.old_path else item.path
            sides[side] = _classify(blobs[oid], mode, path)
        lines = {s: v.lines for s, v in sides.items() if v.text is not None}
        if any(n > state["max_file_lines"] for n in lines.values()):
            item.skip("max-file-lines", f"file exceeds the {state['max_file_lines']}-line limit")
        elif state["lines"] + sum(lines.values()) > state["max_total_lines"]:
            item.skip(
                "max-total-lines", f"change exceeds the {state['max_total_lines']}-line total limit"
            )
        else:
            state["lines"] += sum(lines.values())
    if item.skipped:
        sides = {}
    old = sides.get("old")
    new = sides.get("new")
    main = new if new_mode is not None else old
    if main is not None:
        kind = main.kind
        item.flags.update(main.flags)
    for other in (old, new):
        if other is not None and other is not main:
            item.flags.update(other.flags)
    old_text = old.text if old else None
    new_text = new.text if new else None
    if not item.skipped:
        hunks = _hunks(git, item, old_text, new_text, old, new, state)
    if item.skipped:  # a time-budget skip inside _hunks drops the content
        old_text = new_text = None
        hunks = ()
    return FileChange(
        path=item.path,
        old_path=item.old_path,
        status=e.status,
        kind=kind,
        old_mode=old_mode,
        new_mode=new_mode,
        old_text=old_text,
        new_text=new_text,
        old_size=item.sizes.get("old"),
        new_size=item.sizes.get("new"),
        added_lines=frozenset(n for h in hunks for n in h.new_lines),
        removed_lines=frozenset(n for h in hunks for n in h.old_lines),
        hunks=hunks,
        similarity=e.similarity,
        symlink_target=main.target if main is not None else None,
        submodule_old=e.old_oid if e.old_mode == _GITLINK else None,
        submodule_new=e.new_oid if e.new_mode == _GITLINK else None,
        flags=frozenset(item.flags),
        issues=tuple(item.issues),
    )


def _hunks(
    git: Git,
    item: _Work,
    old_text: str | None,
    new_text: str | None,
    old: _Side | None,
    new: _Side | None,
    state: dict[str, int],
) -> tuple[Hunk, ...]:
    e = item.entry
    if old_text is not None and new_text is not None:
        if e.old_oid == e.new_oid:
            return ()
        if state["out_of_time"]:
            item.skip("git-time", "Git time budget exhausted before this file was compared")
            return ()
        cap = 2 * (item.sizes["old"] + item.sizes["new"]) + 64 * 1024
        try:
            return git.blob_hunks(e.old_oid, e.new_oid, cap)
        except GitError as exc:
            if exc.reason not in ("time-budget", "timeout"):
                raise
            state["out_of_time"] = int(exc.reason == "time-budget")
            item.skip("git-time", "Git time budget exhausted before this file was compared")
            return ()
    # One side has no text (absent, binary, symlink or submodule): every line of
    # the text side is changed.
    if new_text is not None and new is not None and new.lines:
        return (Hunk(old_start=0, old_count=0, new_start=1, new_count=new.lines),)
    if old_text is not None and old is not None and old.lines:
        return (Hunk(old_start=1, old_count=old.lines, new_start=0, new_count=0),)
    return ()


def _materialize(git: Git, raw: bytes, limits: Limits) -> tuple[tuple[FileChange, ...], list[str]]:
    entries, unmerged = _parse_raw(raw, git.oid_length)
    issues: list[str] = []
    if unmerged:
        issues.append(f"{unmerged} unmerged index path(s) cannot be reviewed")
    work = _plan(entries, limits)
    if len(entries) > limits.max_files:
        issues.append(
            f"{len(entries) - limits.max_files} file(s) beyond the {limits.max_files}-file "
            "limit were not reviewed"
        )
    blobs = _read_blobs(git, _apply_byte_limits(git, work, limits))
    state = {
        "lines": 0,
        "max_file_lines": limits.max_file_lines,
        "max_total_lines": limits.max_total_lines,
        "out_of_time": 0,
    }
    return tuple(_build(git, item, blobs, state) for item in work), issues


# --- entry points ----------------------------------------------------------------


@contextlib.contextmanager
def _session(repo: str | os.PathLike[str], limits: Limits) -> Iterator[Git]:
    if not isinstance(limits, Limits):
        raise TypeError("limits must be a Limits value")
    try:
        source = Path(repo).resolve(strict=True)
        if not source.is_dir():
            raise GitError("review repository must be a directory", reason="bad-repo")
        with tempfile.TemporaryDirectory(prefix="codeveto-git-") as tmp:
            git = Git(source, Path(tmp), time_budget=limits.git_seconds)
            git.isolate()
            yield git
    except OSError as exc:
        raise GitError(f"cannot read the repository ({type(exc).__name__})", reason="os") from exc


def read_range(
    repo: str | os.PathLike[str],
    base: str,
    head: str = "HEAD",
    *,
    comparison: Literal["merge-base", "direct"] = "merge-base",
    anchor: str | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> Changeset:
    """Compare ``head`` with the merge base of ``base`` and ``head`` (or ``base`` itself).

    The anchor is the merge base (``direct``: the base) with source ``"base"``;
    an explicit full-OID ``anchor`` overrides it with source ``"explicit"``.
    Without a unique merge base the result has no files and an issue.
    """
    if comparison not in ("merge-base", "direct"):
        raise ValueError(f"unknown comparison {comparison!r}")
    with _session(repo, limits) as git:
        start, end = git.resolve(base), git.resolve(head)
        explicit = git.resolve_anchor(anchor) if anchor is not None else None
        source: AnchorSource = "explicit" if explicit else "base"
        merge_base: str | None = None
        compared = start
        if comparison == "merge-base":
            bases = git.merge_bases(start, end)
            if len(bases) != 1:
                problem = "no merge base" if not bases else f"{len(bases)} merge bases"
                return Changeset(
                    mode="range",
                    base=start,
                    head=end,
                    merge_base=None,
                    anchor=explicit,
                    anchor_source=source,
                    issues=(
                        f"base and head have {problem}; a unique merge base is required "
                        "(use a direct comparison or a different base)",
                    ),
                )
            merge_base = compared = bases[0]
        files, issues = _materialize(git, git.diff_trees(compared, end), limits)
        return Changeset(
            mode="range",
            base=start,
            head=end,
            merge_base=merge_base,
            anchor=explicit or compared,
            anchor_source=source,
            files=files,
            issues=tuple(issues),
        )


def read_commit(
    repo: str | os.PathLike[str],
    commit: str,
    *,
    anchor: str | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> Changeset:
    """Compare ``commit`` with its first parent (a root commit: the empty tree).

    The anchor is the first parent (or the empty tree OID) with source
    ``"parent"``; an explicit full-OID ``anchor`` overrides it.
    """
    with _session(repo, limits) as git:
        target = git.resolve(commit)
        explicit = git.resolve_anchor(anchor) if anchor is not None else None
        parents = git.parents(target)
        compared = parents[0] if parents else git.empty_tree
        files, issues = _materialize(git, git.diff_trees(compared, target), limits)
        return Changeset(
            mode="commit",
            base=parents[0] if parents else None,
            head=target,
            merge_base=None,
            anchor=explicit or compared,
            anchor_source="explicit" if explicit else "parent",
            files=files,
            issues=tuple(issues),
        )


def read_staged(
    repo: str | os.PathLike[str],
    *,
    anchor: Anchor,
    limits: Limits = DEFAULT_LIMITS,
) -> Changeset:
    """Compare ``HEAD`` (the empty tree on an unborn branch) with a private copy of the index.

    The index (and its shared index when split) is copied once into the
    isolation repository, so later ``git add`` races and an ``index.lock``
    do not matter and the target's index is never written. ``anchor`` is
    the caller's resolved trust anchor and is reported as given.
    """
    if not isinstance(anchor, Anchor):
        raise TypeError("anchor must be an Anchor")
    with _session(repo, limits) as git:
        head = git.head_or_none()
        anchor_oid = git.resolve_anchor(anchor.oid)
        index = git.git_path("index")
        # No index file yet (nothing ever staged) reads as an empty index.
        if os.path.lexists(index):
            private = git.bare / "index"
            _copy_index(index, private)
            shared = _split_index_name(private, git.oid_length // 2)
            if shared:
                _copy_index(index.with_name(shared), git.bare / shared)
        compared = head or git.empty_tree
        files, issues = _materialize(git, git.diff_index(compared), limits)
        return Changeset(
            mode="staged",
            base=head,
            head=None,
            merge_base=None,
            anchor=anchor_oid,
            anchor_source=anchor.source,
            files=files,
            issues=tuple(issues),
        )
