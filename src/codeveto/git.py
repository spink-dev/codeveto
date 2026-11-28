"""Hardened Git intake for range, commit and staged reviews (SPEC 5.1, 5.2, 7.1).

Repository content is data. Git runs from a PATH entry outside the reviewed
repository with a scrubbed environment, and every read goes through a private
bare repository that borrows the target's object store as an alternate, so the
target's config, attributes, hooks, filters, grafts and replace refs never
apply. Only ref-name and Git-dir lookups touch the target itself, always with
the fixed ``-c`` overrides below.

Every commit, tree and blob that intake reads is hash-checked in Python
against its object ID, so a forged loose object, pack entry, multi-pack index
or commit-graph cannot change what is compared. Parents and ``~``/``^``
suffixes are taken from verified commit objects.

Limits never raise: a file over a limit is kept as ``skipped:<reason>`` with an
issue and no text. :class:`GitError` is raised only when the comparison itself
cannot be read (bad ref, Git failure, forged commit or tree, time budget spent
before the file list was read); its message is short and never contains Git's
stderr.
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
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Literal, get_args

from codeveto import languages
from codeveto.model import AnchorSource, Changeset, FileChange, FileKind, FileStatus, Hunk

__all__ = [
    "DEFAULT_LIMITS",
    "EMPTY_TREE",
    "FLAG_IMAGE_PREFIX",
    "FLAG_INVALID_PATH",
    "FLAG_MODE_CHANGE",
    "FLAG_NON_UTF8",
    "FLAG_NUL_BYTES",
    "SKIPPED_PREFIX",
    "Anchor",
    "Git",
    "GitError",
    "Limits",
    "read_anchor_file",
    "read_commit",
    "read_range",
    "read_staged",
    "repository_identities",
]

FLAG_NUL_BYTES = "nul-bytes"
FLAG_NON_UTF8 = "non-utf8"
FLAG_MODE_CHANGE = "mode-change"
FLAG_INVALID_PATH = "invalid-path"
FLAG_IMAGE_PREFIX = "image:"
"""``image:<format>`` marks a new-side binary whose magic bytes name an image format."""
SKIPPED_PREFIX = "skipped:"

#: Per-invocation timeout; the total budget is ``Limits.git_seconds``.
CALL_TIMEOUT_SECONDS = 20.0
#: Default output cap for small queries (rev-parse, merge-base, write-tree).
SMALL_OUTPUT_CAP = 64 * 1024
#: Output cap for the raw ``-z`` file listing and for all trees read together.
MAX_RAW_BYTES = 64 * 1024 * 1024
#: Largest commit object read.
MAX_COMMIT_BYTES = 16 * 1024 * 1024
#: Largest index file copied for staged mode.
MAX_INDEX_BYTES = 64 * 1024 * 1024
#: Most ``~``/``^`` steps in one revision.
MAX_REVISION_STEPS = 1000
#: Rename detection: fixed threshold and candidate limit, never from config.
RENAME_THRESHOLD = "-M50%"
RENAME_LIMIT = "-l1000"

#: ``-c`` overrides on every invocation (SPEC 5.1 and legacy). Commands that run
#: against the target also get ``safe.directory=<repo>``.
CONFIG_OVERRIDES: tuple[str, ...] = (
    "core.fsmonitor=false",
    f"core.hooksPath={os.devnull}",
    "core.untrackedCache=false",
    f"core.excludesFile={os.devnull}",
    f"core.attributesFile={os.devnull}",
    "core.commitGraph=false",
    "core.multiPackIndex=false",
)

#: The empty tree per object format; a root commit is compared against it.
EMPTY_TREE: dict[str, str] = {
    "sha1": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    "sha256": "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
}

_ABSENT = "000000"
_TREE = "040000"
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
_REVISION = re.compile(r"(.*?)((?:[~^][0-9]{0,6})*)")
_LFS_POINTER = re.compile(
    rb"version https://git-lfs\.github\.com/spec/v1\n"
    rb"(?:ext-[0-9]-[a-z0-9-]+ sha256:[0-9a-f]{64}\n)*"
    rb"oid sha256:[0-9a-f]{64}\n"
    rb"size [0-9]{1,20}\n"
)
_LFS_MAX_BYTES = 1024

# Extensions and names reviewed as text even when they contain NUL bytes or
# start with a binary magic number (SPEC 5.1): this list plus every extension
# and name the language table knows (see ``_source_like``). Server-side script
# and template extensions are here because servers run them whatever precedes
# the code, which is how image-magic webshells (``GIF89a<?php ...``) work.
_SOURCE_EXTENSIONS = frozenset(
    # A word list reads better than a 120-line literal.
    """
    py pyi pyw pyx js mjs cjs jsx ts tsx mts cts go rs java kt kts scala groovy gradle
    c h cc cpp cxx hpp hh hxx m mm cs fs vb swift dart rb php phtml pl pm lua r jl ex exs
    erl hrl hs ml mli clj cljs elm nim zig v sol sh bash zsh fish ksh ps1 psm1 bat cmd
    sql html htm xhtml css scss sass less vue svelte astro json jsonc json5 yaml yml
    toml ini cfg conf properties env xml xsd xsl plist md markdown rst txt adoc tex
    tf tfvars hcl nix proto graphql gql mk cmake dockerfile csv tsv svg lock
    php3 php4 php5 php7 php8 pht phar phps inc jsp jspx jspf asp aspx ascx ashx asmx
    asax cshtml vbhtml razor cfm cfml cfc shtml erb rhtml ejs eex heex leex haml slim
    hbs handlebars mustache twig jinja jinja2 j2 tpl liquid njk pug jade xslt cgi fcgi
    vbs vbe wsf wsh hta jse command csh tcsh awk sed coffee
    """.split()  # noqa: SIM905
)
_SOURCE_NAMES = frozenset(
    """
    dockerfile containerfile makefile gnumakefile gemfile rakefile jenkinsfile
    procfile vagrantfile brewfile justfile codeowners license readme
    .bashrc .zshrc .profile .bash_profile .gitignore .gitattributes .gitmodules
    .editorconfig .npmrc .env .envrc .dockerignore .prettierrc .eslintrc .babelrc
    .nvmrc .python-version .tool-versions .cursorrules .windsurfrules .clinerules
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


# --- locating Git ------------------------------------------------------------------


def _repository_identities(source: Path) -> set[tuple[int, int]]:
    """(st_dev, st_ino) of the reviewed directory and every enclosing repository."""
    identities = set()
    for path in (source, *source.parents):
        if path == source or (path / ".git").exists():
            info = path.stat()
            identities.add((info.st_dev, info.st_ino))
    return identities


def _inside(path: Path, identities: set[tuple[int, int]]) -> bool:
    """Whether ``path`` resolves to a location under one of ``identities``.

    Identities, not strings, are compared, so case variants on case-insensitive
    file systems and firmlinks (``/System/Volumes/Data/...``) are caught too.
    """
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return True
    for ancestor in (resolved, *resolved.parents):
        try:
            info = ancestor.stat()
        except OSError:
            continue
        if (info.st_dev, info.st_ino) in identities:
            return True
    return False


def _git_program(source: Path) -> tuple[str, str]:
    """Return (git executable, PATH) using only PATH entries outside the repository."""
    identities = _repository_identities(source)
    search: list[str] = []
    for entry in os.get_exec_path():
        if os.path.isabs(entry) and not _inside(Path(entry), identities):
            search.append(str(Path(entry).resolve()))
    # An absolute executable name prevents Windows' lookup in the current
    # directory, which may be a checkout unrelated to the reviewed repository.
    executable = "git.exe" if os.name == "nt" else "git"
    for entry in search:
        candidate = shutil.which(str(Path(entry) / executable))
        if candidate and not _inside(Path(candidate), identities):
            return candidate, os.pathsep.join(search)
    raise GitError("Git executable unavailable outside the reviewed repository", reason="no-git")


# --- running Git -------------------------------------------------------------------


class Git:
    """Run Git against ``source`` with a scrubbed environment and private state under ``temp``.

    ``temp`` must be a private directory owned by the caller; it holds the
    private ``HOME``/``TMPDIR`` and the isolation repository. Commands run
    against the isolation repository unless ``source=True`` (ref names and the
    Git directory only).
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
        #: Worktree mode counts lines that differ only by CR at EOL as unchanged.
        self.ignore_cr_at_eol = False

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

    def argv(
        self, args: list[str], *, source: bool = False, options: Sequence[str] = ()
    ) -> list[str]:
        """Full argv; ``options`` are extra global options placed before ``args``."""
        overrides = [arg for option in CONFIG_OVERRIDES for arg in ("-c", option)]
        if args[0] == "init":
            prefix: list[str] = []
        elif source:
            # Repository config is already hostile input, so ownership checks
            # add nothing; CI checkouts are often owned by another user.
            prefix = ["-c", f"safe.directory={self.source}", "-C", str(self.source)]
        else:
            prefix = [f"--git-dir={self.bare}"]
        return [self.program, "--no-pager", *overrides, *prefix, *options, *args]

    def run_status(
        self,
        args: list[str],
        *,
        source: bool = False,
        cap: int = SMALL_OUTPUT_CAP,
        data: bytes = b"",
        ok: Collection[int] = (0,),
        options: Sequence[str] = (),
        stderr: BinaryIO | None = None,
    ) -> tuple[int, bytes]:
        """Run Git; return (exit code, stdout). Exit codes outside ``ok`` raise.

        Standard error is discarded unless ``stderr`` (a file the caller owns)
        is given; its text must never reach output or messages.
        """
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
                self.argv(args, source=source, options=options),
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL if stderr is None else stderr,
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
        options: Sequence[str] = (),
    ) -> bytes:
        return self.run_status(args, source=source, cap=cap, data=data, options=options)[1]

    def _oid(self, raw: bytes) -> str:
        oid = raw.decode("ascii", "replace")
        if not _OID.fullmatch(oid) or len(oid) != self.oid_length:
            raise GitError("Git returned an invalid object identifier", reason="bad-output")
        return oid

    # --- isolation ---------------------------------------------------------------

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
        # grafts, replacements or hooks of the target; it only borrows its
        # objects. Object reads also work on linked worktrees and packed clones.
        info = self.bare / "objects" / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "alternates").write_bytes(store + b"\n")
        return self.object_format

    def git_dir(self) -> Path:
        """The target's Git directory, as Git reports it (the index lives directly in it)."""
        raw = self.run(["rev-parse", "--absolute-git-dir"], source=True)
        path = Path(os.fsdecode(raw.removesuffix(b"\n")))
        if not path.is_absolute():
            raise GitError("Git directory unavailable", reason="bad-path")
        return path

    # --- verified objects ----------------------------------------------------------

    def object_info(self, oids: Collection[str]) -> dict[str, tuple[str, int]]:
        """Type and size of each object; missing objects are left out."""
        if not oids:
            return {}
        ordered = list(oids)
        out = self.run(
            ["cat-file", "--batch-check"],
            data="".join(oid + "\n" for oid in ordered).encode("ascii"),
            cap=(self.oid_length + 32) * len(ordered),
        )
        records = out.splitlines()
        if len(records) != len(ordered):
            raise GitError("Git object list is incomplete", reason="bad-output")
        info: dict[str, tuple[str, int]] = {}
        for oid, record in zip(ordered, records, strict=True):
            parts = record.split(b" ")
            if (
                len(parts) == 3
                and parts[0] == oid.encode()
                and parts[1] in (b"blob", b"tree", b"commit", b"tag")
                and parts[2].isdigit()
            ):
                info[oid] = (parts[1].decode("ascii"), int(parts[2]))
        return info

    def read_objects(self, wanted: dict[str, tuple[str, int]]) -> tuple[dict[str, bytes], set[str]]:
        """Read objects with ``cat-file --batch``; return (content, OIDs whose hash mismatches).

        Each object is hashed as Git hashes it (``"<type> <size>\\0" + data``),
        so a forged object stored under another object's ID is detected.
        """
        if not wanted:
            return {}, set()
        if self.object_format is None:
            raise GitError("Git isolation repository not prepared", reason="not-isolated")
        data = self.run(
            ["cat-file", "--batch"],
            data="".join(oid + "\n" for oid in wanted).encode("ascii"),
            cap=sum(size for _, size in wanted.values()) + len(wanted) * (self.oid_length + 32),
        )
        pos = 0
        contents: dict[str, bytes] = {}
        mismatched: set[str] = set()
        for oid, (kind, size) in wanted.items():
            header = f"{oid} {kind} {size}\n".encode("ascii")
            if not data.startswith(header, pos):
                raise GitError("Git object metadata mismatch", reason="bad-output")
            pos += len(header)
            body = data[pos : pos + size]
            pos += size
            if len(body) != size or data[pos : pos + 1] != b"\n":
                raise GitError("truncated Git object", reason="bad-output")
            pos += 1
            digest = hashlib.new(self.object_format, b"%s %d\0" % (kind.encode(), size) + body)
            if digest.hexdigest() != oid:
                mismatched.add(oid)
            contents[oid] = body
        if pos != len(data):
            raise GitError("unexpected data after Git objects", reason="bad-output")
        return contents, mismatched

    def verified(self, oids: Collection[str], kind: str, cap: int) -> dict[str, bytes]:
        """Read and hash-check objects that must exist; any problem raises."""
        info = self.object_info(oids)
        for oid in oids:
            if oid not in info:
                raise GitError(f"Git {kind} object unavailable", reason="missing-object")
            if info[oid][0] != kind:
                raise GitError(f"Git object is not a {kind}", reason="object-mismatch")
        if sum(size for _, size in info.values()) > cap:
            raise GitError(f"Git {kind} objects exceed the size limit", reason="output-cap")
        contents, mismatched = self.read_objects(info)
        if mismatched:
            raise GitError(f"Git {kind} object does not match its ID", reason="object-mismatch")
        return contents

    def commit(self, oid: str) -> tuple[str, list[str]]:
        """A hash-verified commit's (tree, parents), parsed as Git's commit parser does.

        The first header must be ``tree``, and only the ``parent`` headers right
        after it are parents: Git's fsck accepts a ``parent`` header after the
        committer, but Git never follows it, so neither may a comparison.
        """
        body = self.verified([oid], "commit", MAX_COMMIT_BYTES)[oid]
        lines = iter(body.split(b"\n"))
        first = next(lines)
        if not first.startswith(b"tree "):
            raise GitError("Git commit has no tree", reason="bad-output")
        tree = self._oid(first[5:])
        parents: list[str] = []
        for line in lines:
            if not line.startswith(b"parent "):
                break
            parents.append(self._oid(line[7:]))
        return tree, parents

    def verify_trees(self, oids: Iterable[str]) -> None:
        """Hash-check every tree a comparison reads; a forged tree raises."""
        self.verified(sorted(set(oids)), "tree", MAX_RAW_BYTES)

    # --- revisions -------------------------------------------------------------------

    def resolve(self, ref: str) -> str:
        """Resolve a user-supplied revision to a full commit OID.

        * Lower-case hex of 4 up to a full object ID is an object, looked up in
          the private repository (which has no refs), so a branch named like a
          hex prefix cannot shadow it.
        * ``HEAD``/``@`` is the target's ``HEAD``. Any other name must resolve
          unambiguously to a full ref (``refs/...``) in the target; a name that
          is ambiguous or not a ref (``FETCH_HEAD``, a file at the top of the
          Git directory) is rejected; pass a commit ID instead.
        * A ``~n``/``^n`` suffix is walked here over hash-verified commits, so
          target grafts, shallow files and forged parents never apply.
        """
        if (
            not isinstance(ref, str)
            or not ref
            or len(ref) > 1024
            or ref.startswith(("-", "+"))
            or ".." in ref
            or any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in _REF_FORBIDDEN for c in ref)
        ):
            raise GitError("invalid revision: supply a commit or ref name", reason="invalid-ref")
        m = _REVISION.fullmatch(ref)
        if m is None or not m[1] or "~" in m[1] or "^" in m[1]:
            raise GitError("invalid revision: supply a commit or ref name", reason="invalid-ref")
        name, suffix = m[1], m[2]
        if re.fullmatch(rf"[0-9a-f]{{4,{self.oid_length}}}", name):
            oid = self._object_commit(name)
        else:
            oid = self.target_commit(name)
        return self._walk(oid, suffix)

    def _object_commit(self, prefix: str) -> str:
        code, out = self.run_status(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{prefix}^{{commit}}"],
            ok=(0, 1),
        )
        if code != 0:
            raise GitError("revision does not resolve to a commit", reason="unknown-ref")
        return self._oid(out.rstrip(b"\n"))

    def _target_rev(self, spec: str) -> tuple[int, bytes]:
        return self.run_status(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", spec],
            source=True,
            ok=(0, 1),
        )

    def target_commit(self, name: str) -> str:
        """Resolve a ref name (not a suffix) to a commit in the target."""
        if name in ("HEAD", "@"):
            code, out = self._target_rev("HEAD^{commit}")
            if code != 0:
                raise GitError("HEAD does not resolve to a commit", reason="unknown-ref")
            return self._oid(out.rstrip(b"\n"))
        code, out = self.run_status(
            ["rev-parse", "--verify", "--quiet", "--symbolic-full-name", "--end-of-options", name],
            source=True,
            ok=(0, 1),
        )
        full = out.rstrip(b"\n")
        if code != 0 or not full.startswith(b"refs/") or b"\n" in full:
            if self._target_rev(f"{name}^{{commit}}")[0] == 0:
                raise GitError(
                    "revision name is ambiguous or not a ref; use a full ref name or commit ID",
                    reason="ambiguous-ref",
                )
            raise GitError("revision does not resolve to a commit", reason="unknown-ref")
        try:
            ref = full.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GitError("Git returned an invalid ref name", reason="bad-output") from exc
        if any(ord(c) < 32 or ord(c) == 127 for c in ref):
            raise GitError("Git returned an invalid ref name", reason="bad-output")
        code, out = self._target_rev(f"{ref}^{{commit}}")
        if code != 0:
            raise GitError("revision does not resolve to a commit", reason="unknown-ref")
        return self._oid(out.rstrip(b"\n"))

    def _walk(self, oid: str, suffix: str) -> str:
        steps = 0
        for op, digits in re.findall(r"([~^])([0-9]*)", suffix):
            count = int(digits) if digits else 1
            steps += max(count, 1)
            if steps > MAX_REVISION_STEPS:
                raise GitError("revision suffix walks too far", reason="invalid-ref")
            if op == "~":
                for _ in range(count):
                    parents = self.commit(oid)[1]
                    if not parents:
                        raise GitError(
                            "revision does not resolve to a commit", reason="unknown-ref"
                        )
                    oid = parents[0]
            elif count:
                parents = self.commit(oid)[1]
                if len(parents) < count:
                    raise GitError("revision does not resolve to a commit", reason="unknown-ref")
                oid = parents[count - 1]
        return oid

    def resolve_anchor(self, oid: str) -> str:
        """Validate an explicit anchor: a full OID naming a commit."""
        if not isinstance(oid, str) or not _OID.fullmatch(oid) or len(oid) != self.oid_length:
            raise GitError("anchor must be a full commit object ID", reason="invalid-anchor")
        if self.resolve(oid) != oid:
            raise GitError("anchor does not name a commit", reason="invalid-anchor")
        return oid

    def head_or_none(self) -> str | None:
        """HEAD's commit, or ``None`` on an unborn branch (no commits yet)."""
        code, out = self._target_rev("HEAD^{commit}")
        if code == 0:
            return self._oid(out.rstrip(b"\n"))
        code, ref = self.run_status(["symbolic-ref", "--quiet", "HEAD"], source=True, ok=(0, 1))
        ref = ref.rstrip(b"\n")
        if code == 0 and re.fullmatch(rb"refs/heads/[\x21-\x7e]{1,1000}", ref):
            code, _ = self._target_rev(ref.decode("ascii"))
            if code == 1:
                return None
        raise GitError("HEAD does not resolve to a commit", reason="unknown-ref")

    def merge_bases(self, a: str, b: str) -> list[str]:
        code, out = self.run_status(["merge-base", "--all", a, b], ok=(0, 1))
        return [] if code == 1 else [self._oid(line) for line in out.splitlines()]

    # --- comparisons -----------------------------------------------------------------

    def diff_trees(self, old: str, new: str) -> bytes:
        """Raw ``-z`` listing between two trees; ``-t`` also lists every changed tree."""
        return self.run(
            [
                "diff-tree",
                "-r",
                "-t",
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
        """Raw listing of the private index against ``old`` (used to find unmerged paths)."""
        return self.run(
            [
                "diff-index",
                "--cached",
                "--ita-invisible-in-index",
                "-r",
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-renames",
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
        cr = ["--ignore-cr-at-eol"] if self.ignore_cr_at_eol else []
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
                *cr,
                old,
                new,
                "--",
            ],
            cap=cap,
        )
        # Blobs that differ only by CR at EOL have no hunks when CRs are ignored.
        return _patch_hunks(data, allow_empty=self.ignore_cr_at_eol)


def _patch_hunks(data: bytes, *, allow_empty: bool = False) -> tuple[Hunk, ...]:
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
    if not hunks and not allow_empty:
        raise GitError("different text blobs yielded no hunks", reason="bad-output")
    return tuple(hunks)


def _safe_name(raw: bytes) -> tuple[str, bool]:
    """Decode a Git path; invalid ones become a placeholder (``ok`` False).

    The placeholder starts with ``/``, which this check itself rejects, so it
    can never equal a real path; it is derived from the raw bytes, so distinct
    invalid paths keep distinct placeholders.
    """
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
        return f"/[unsupported path {hashlib.sha256(raw).hexdigest()[:32]}]", False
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


@dataclass(slots=True)
class _Listing:
    entries: list[_Entry] = field(default_factory=list)
    trees: set[str] = field(default_factory=set)
    overflow: int = 0  # files beyond max_files, counted only
    unmerged: int = 0


def _parse_raw(raw: bytes, oid_length: int, max_files: int) -> _Listing:
    """Parse ``--raw -z`` output without materialising more than ``max_files`` entries.

    Tree records (``-t``) are collected for verification, not reviewed.
    """
    listing = _Listing()
    oid = rb"([0-9a-f]{%d})" % oid_length
    header = re.compile(
        rb":([0-7]{6}) ([0-7]{6}) " + oid + b" " + oid + rb" ([AMDRTU])([0-9]{0,3})"
    )
    pos, size = 0, len(raw)

    def field_at(start: int) -> tuple[bytes, int]:
        end = raw.find(b"\0", start)
        if end < 0:
            raise GitError("malformed Git diff listing", reason="bad-output")
        return raw[start:end], end + 1

    while pos < size:
        record, pos = field_at(pos)
        m = header.fullmatch(record)
        if not m:
            raise GitError("unsupported Git diff record", reason="bad-output")
        letter, score = m[5], m[6]
        names = []
        for _ in range(2 if letter == b"R" else 1):
            name, pos = field_at(pos)
            names.append(name)
        old_mode, new_mode, old_oid, new_oid = (v.decode("ascii") for v in m.groups()[:4])
        if _TREE in (old_mode, new_mode):
            if {old_mode, new_mode} - {_TREE, _ABSENT} or letter not in b"AMD":
                raise GitError("unsupported Git diff record", reason="bad-output")
            listing.trees.update(
                o for mode, o in ((old_mode, old_oid), (new_mode, new_oid)) if mode == _TREE
            )
            continue
        if letter == b"U":
            listing.unmerged += 1
            continue
        if (letter == b"R") != bool(score) or not all(names) or (score and int(score) > 100):
            raise GitError("unsupported Git diff record", reason="bad-output")
        if len(listing.entries) >= max_files:
            listing.overflow += 1
            continue
        listing.entries.append(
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
    return listing


def _line_count(raw: bytes) -> int:
    return raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)


#: Every name and extension (without the dot) the language table maps to a
#: language, lower-cased: a file the engine would review as code is never binary.
_LANGUAGE_NAMES = frozenset(name.lower() for name in languages._NAMES)
_LANGUAGE_EXTENSIONS = frozenset(ext.lower().lstrip(".") for ext in languages._EXTENSIONS)


def _source_like(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if name in _SOURCE_NAMES or name in _LANGUAGE_NAMES or name.startswith(".env."):
        return True
    extension = name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else None
    if extension in _SOURCE_EXTENSIONS or extension in _LANGUAGE_EXTENSIONS:
        return True
    # Name rules beyond the tables (``Dockerfile.prod``, ``.vue``/``.svelte``).
    return languages._path_language(path, None) is not None


def _is_binary(raw: bytes, mode: str, path: str) -> bool:
    """SPEC 5.1 NUL policy, called only for content that contains a NUL byte.

    A source-like name, a shebang or the executable bit keeps the file text even
    when it starts with a binary magic number, so a polyglot (PNG header plus
    PHP) is still reviewed.
    """
    return not (_source_like(path) or raw.startswith(b"#!") or mode == _EXECUTABLE)


_BMFF_BRANDS = {
    b"avif": "avif",
    b"avis": "avif",
    b"heic": "heic",
    b"heix": "heic",
    b"hevc": "heic",
    b"hevx": "heic",
    b"heim": "heic",
    b"heis": "heic",
    b"mif1": "heif",
    b"msf1": "heif",
}


def image_format(raw: bytes) -> str | None:
    """The image format ``raw`` starts with (PNG, JPEG, GIF, WebP, ICO, BMP, TIFF, AVIF/HEIC)."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp"
    if raw[:4] == b"\x00\x00\x01\x00" and raw[4:6] not in (b"", b"\x00", b"\x00\x00"):
        return "ico"
    # "BM" alone is too weak: the header also states the file's exact size.
    if raw[:2] == b"BM" and len(raw) >= 14 and int.from_bytes(raw[2:6], "little") == len(raw):
        return "bmp"
    if raw[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if raw[4:8] == b"ftyp" and raw[8:12] in _BMFF_BRANDS:
        return _BMFF_BRANDS[raw[8:12]]
    return None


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
            image = image_format(raw)
            return _Side(
                FileKind.BINARY, flags=frozenset({FLAG_IMAGE_PREFIX + image} if image else ())
            )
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


def _plan(entries: list[_Entry]) -> list[_Work]:
    work: list[_Work] = []
    for e in entries:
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
        if e.old_mode not in _KNOWN_MODES or e.new_mode not in _KNOWN_MODES:
            item.skip("unsupported-mode", "unsupported Git entry mode")
        work.append(item)
    return work


def _apply_byte_limits(git: Git, work: list[_Work], limits: Limits) -> dict[str, tuple[str, int]]:
    oids = sorted({oid for item in work if not item.skipped for _, _, oid in item.sides()})
    info = git.object_info(oids)
    wanted: dict[str, tuple[str, int]] = {}
    used = 0
    for item in work:
        if item.skipped:
            continue
        sides = item.sides()
        if any(info.get(oid, ("", 0))[0] != "blob" for _, _, oid in sides):
            item.skip("missing-object", "Git object unavailable")
            continue
        item.sizes = {side: info[oid][1] for side, _, oid in sides}
        total = sum(item.sizes.values())
        if any(size > limits.max_file_bytes for size in item.sizes.values()):
            item.skip("max-file-bytes", f"file exceeds the {limits.max_file_bytes}-byte limit")
        elif used + total > limits.max_total_bytes:
            item.skip(
                "max-total-bytes", f"change exceeds the {limits.max_total_bytes}-byte total limit"
            )
        else:
            used += total
            wanted.update((oid, info[oid]) for _, _, oid in sides)
    return wanted


@dataclass(slots=True)
class _State:
    max_file_lines: int
    max_total_lines: int
    lines: int = 0
    out_of_time: bool = False


def _build(git: Git, item: _Work, blobs: dict[str, bytes], state: _State) -> FileChange:
    """Turn one planned entry into a FileChange."""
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
        if any(n > state.max_file_lines for n in lines.values()):
            item.skip("max-file-lines", f"file exceeds the {state.max_file_lines}-line limit")
        elif state.lines + sum(lines.values()) > state.max_total_lines:
            item.skip(
                "max-total-lines", f"change exceeds the {state.max_total_lines}-line total limit"
            )
        else:
            state.lines += sum(lines.values())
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
            # An image flag describes the reviewed (main) side only.
            item.flags.update(f for f in other.flags if not f.startswith(FLAG_IMAGE_PREFIX))
    old_text = old.text if old else None
    new_text = new.text if new else None
    if not item.skipped:
        hunks = _hunks(git, item, old, new, state)
    if item.skipped:  # a per-file Git failure inside _hunks drops the content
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


_PER_FILE_FAILURES = {
    "output-cap": "Git diff output for this file exceeded its cap",
    "timeout": "Git diff for this file timed out",
}


def _hunks(
    git: Git, item: _Work, old: _Side | None, new: _Side | None, state: _State
) -> tuple[Hunk, ...]:
    e = item.entry
    old_text = old.text if old else None
    new_text = new.text if new else None
    if old is not None and new is not None and old_text is not None and new_text is not None:
        if e.old_oid == e.new_oid:
            return ()
        if state.out_of_time:
            item.skip("git-time", "Git time budget exhausted before this file was compared")
            return ()
        # Each -U0 hunk adds a header and each line a prefix; the overhead per
        # line bounds the output for any ordinary file.
        cap = item.sizes["old"] + item.sizes["new"] + 64 * (old.lines + new.lines) + 64 * 1024
        try:
            return git.blob_hunks(e.old_oid, e.new_oid, cap)
        except GitError as exc:
            if exc.reason == "time-budget":
                state.out_of_time = True
                item.skip("git-time", "Git time budget exhausted before this file was compared")
                return ()
            if exc.reason in _PER_FILE_FAILURES:
                item.skip(exc.reason, _PER_FILE_FAILURES[exc.reason])
                return ()
            raise
    # One side has no text (absent, binary, symlink or submodule): every line of
    # the text side is changed.
    if new_text is not None and new is not None and new.lines:
        return (Hunk(old_start=0, old_count=0, new_start=1, new_count=new.lines),)
    if old_text is not None and old is not None and old.lines:
        return (Hunk(old_start=1, old_count=old.lines, new_start=0, new_count=0),)
    return ()


def _compare(
    git: Git,
    old_tree: str,
    new_tree: str,
    limits: Limits,
    prepare: Callable[[list[_Work]], None] | None = None,
) -> tuple[tuple[FileChange, ...], list[str]]:
    """Compare two hash-verified trees and build every FileChange.

    ``prepare`` sees the planned entries before any blob is read (worktree mode
    marks paths it could not snapshot as skipped and adds flags there).
    """
    listing = _parse_raw(git.diff_trees(old_tree, new_tree), git.oid_length, limits.max_files)
    # Root trees plus every changed tree Git descended into: a forged tree
    # could otherwise hide or invent changes.
    git.verify_trees({old_tree, new_tree, *listing.trees})
    issues: list[str] = []
    if listing.overflow:
        issues.append(
            f"{listing.overflow} file(s) beyond the {limits.max_files}-file limit were not reviewed"
        )
    work = _plan(listing.entries)
    if prepare is not None:
        prepare(work)
    blobs, mismatched = git.read_objects(_apply_byte_limits(git, work, limits))
    for item in work:
        if not item.skipped and any(oid in mismatched for _, _, oid in item.sides()):
            item.skip("object-mismatch", "Git object content does not match its ID")
    state = _State(limits.max_file_lines, limits.max_total_lines)
    return tuple(_build(git, item, blobs, state) for item in work), issues


# --- entry points ----------------------------------------------------------------


@contextlib.contextmanager
def _session(repo: str | os.PathLike[str], limits: Limits) -> Iterator[Git]:
    if not isinstance(limits, Limits):
        raise TypeError("limits must be a Limits value")
    if "\0" in os.fsdecode(os.fspath(repo)):
        raise GitError("review repository path contains a NUL byte", reason="bad-repo")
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
        old_tree, new_tree = git.commit(compared)[0], git.commit(end)[0]
        files, issues = _compare(git, old_tree, new_tree, limits)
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
        new_tree, parents = git.commit(target)
        parent = parents[0] if parents else None
        old_tree = git.commit(parent)[0] if parent else git.empty_tree
        files, issues = _compare(git, old_tree, new_tree, limits)
        return Changeset(
            mode="commit",
            base=parent,
            head=target,
            merge_base=None,
            anchor=explicit or parent or git.empty_tree,
            anchor_source="explicit" if explicit else "parent",
            files=files,
            issues=tuple(issues),
        )


def _copy_target_index(git: Git) -> None:
    """Copy the target's index (and its shared index when split) into the isolation repository.

    The copy is taken once, so later ``git add`` races and an ``index.lock``
    do not matter, and the target's index is never written.
    """
    # Built from the Git directory without resolving the final component,
    # so a symlinked index is refused rather than followed.
    index = git.git_dir() / "index"
    # No index file yet (nothing ever staged) reads as an empty index.
    if os.path.lexists(index):
        private = git.bare / "index"
        _copy_index(index, private)
        shared = _split_index_name(private, git.oid_length // 2)
        if shared:
            _copy_index(index.with_name(shared), git.bare / shared)


def read_anchor_file(
    repo: str | os.PathLike[str],
    anchor: str,
    name: str = ".codeveto.toml",
    *,
    cap: int = 64 * 1024,
    limits: Limits = DEFAULT_LIMITS,
) -> bytes | None:
    """Bytes of the top-level file ``name`` in the trust anchor's tree (SPEC 7.2).

    Only Git objects are read, through the isolation repository: the anchor
    commit, its root tree and the blob are each hash-verified, so the working
    tree, the index, the reviewed head and forged objects never apply.
    Returns ``None`` when the tree has no such entry or ``anchor`` is the
    empty tree (a root commit's anchor). A non-regular entry (symlink,
    directory, submodule), a duplicated entry or a blob over ``cap`` bytes
    raises :class:`GitError` (reasons ``not-regular``, ``bad-tree`` and
    ``output-cap``).
    """
    if not name or "/" in name or "\0" in name or name in (".", ".."):
        raise ValueError("name must be a top-level file name")
    with _session(repo, limits) as git:
        if anchor == git.empty_tree:
            return None
        tree = git.commit(git.resolve_anchor(anchor))[0]
        data = git.verified([tree], "tree", MAX_RAW_BYTES)[tree]
        wanted, width = name.encode("utf-8"), git.oid_length // 2
        found: list[tuple[bytes, str]] = []
        pos = 0
        while pos < len(data):
            space = data.find(b" ", pos)
            nul = data.find(b"\0", space + 1) if space >= 0 else -1
            if nul < 0 or nul + 1 + width > len(data):
                raise GitError("Git tree is malformed", reason="bad-tree")
            if data[space + 1 : nul] == wanted:
                found.append((data[pos:space], data[nul + 1 : nul + 1 + width].hex()))
            pos = nul + 1 + width
        if not found:
            return None
        if len(found) > 1:
            raise GitError(f"{name} appears twice in the anchor tree", reason="bad-tree")
        mode, oid = found[0]
        if mode not in (b"100644", b"100755"):
            raise GitError(f"{name} at the anchor is not a regular file", reason="not-regular")
        return git.verified([oid], "blob", cap)[oid]


def repository_identities(repo: str | os.PathLike[str]) -> frozenset[tuple[int, int]]:
    """(st_dev, st_ino) of ``repo``, its working tree top, Git directory and common Git directory.

    These are the places the change under review can write. Unlike the PATH
    check, enclosing repositories are not included: a home directory kept in
    Git is not part of the reviewed repository. Test a path with ``_inside``.
    """
    with _session(repo, DEFAULT_LIMITS) as git:
        places = [git.source]
        for args in (
            ["rev-parse", "--show-toplevel"],  # exits 128 in a bare repository
            ["rev-parse", "--absolute-git-dir"],
            ["rev-parse", "--path-format=absolute", "--git-common-dir"],
        ):
            code, out = git.run_status(args, source=True, ok=(0, 128))
            raw = out.removesuffix(b"\n")
            if code != 0:
                continue
            path = Path(os.fsdecode(raw))
            if not raw or b"\n" in raw or not path.is_absolute():
                raise GitError("Git directory unavailable", reason="bad-path")
            places.append(path)
        identities = set()
        for place in places:
            info = place.stat()
            identities.add((info.st_dev, info.st_ino))
        return frozenset(identities)


def read_staged(
    repo: str | os.PathLike[str],
    *,
    anchor: Anchor,
    limits: Limits = DEFAULT_LIMITS,
) -> Changeset:
    """Compare ``HEAD`` (the empty tree on an unborn branch) with a private copy of the index.

    The index (and its shared index when split) is copied once into the
    isolation repository, so later ``git add`` races and an ``index.lock`` do
    not matter and the target's index is never written. The copy is written
    as a tree in the isolation repository (what ``git commit`` would record),
    and that tree is compared like a commit's. ``anchor`` is the caller's
    resolved trust anchor and is reported as given.
    """
    if not isinstance(anchor, Anchor):
        raise TypeError("anchor must be an Anchor")
    with _session(repo, limits) as git:
        head = git.head_or_none()
        anchor_oid = git.resolve_anchor(anchor.oid)
        _copy_target_index(git)
        old_tree = git.commit(head)[0] if head else git.empty_tree
        code, out = git.run_status(["write-tree"], ok=(0, 128))

        def staged(
            files: tuple[FileChange, ...], issues: Iterable[str], tree: str | None = None
        ) -> Changeset:
            return Changeset(
                mode="staged",
                base=head,
                head=None,
                merge_base=None,
                anchor=anchor_oid,
                anchor_source=anchor.source,
                files=files,
                issues=tuple(issues),
                snapshot=tree,
            )

        if code != 0:
            unmerged = _parse_raw(git.diff_index(old_tree), git.oid_length, 0).unmerged
            if not unmerged:
                raise GitError("Git index cannot be written as a tree", reason="bad-index")
            return staged(
                (), [f"{unmerged} unmerged index path(s); resolve conflicts before review"]
            )
        new_tree = git._oid(out.strip())
        files, issues = _compare(git, old_tree, new_tree, limits)
        return staged(files, issues, new_tree)
