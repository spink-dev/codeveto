"""The pre-push hook (SPEC 10.2): review every update Git is about to push.

Run by the installed hook as ``<python> -I -m codeveto.integrations.prepush
<remote name> <remote URL>`` with Git's records on stdin, one per line:
``<local ref> <local oid> <remote ref> <remote oid>``. The whole input is
read (at most :data:`MAX_INPUT` bytes and :data:`MAX_UPDATES` records) and
validated before anything is reviewed, as in the legacy ``pre_push.py``:
four space-separated fields, a well-formed remote ref, full lower-case object
IDs of one width, a deletion exactly when the local side is ``(delete)``, and
no remote ref twice. Any problem ends the hook with exit 2 (incomplete).

For each update of a branch or tag (other refs, such as notes, are skipped
with a message; deletions are not reviewed):

- an existing remote ref: ``codeveto review --base <remote oid> --head <local
  oid> --comparison direct --anchor <remote oid>``;
- a new remote ref: the same with the unique merge base of the local commit
  and ``refs/remotes/<remote>/HEAD`` as base and anchor; without one (no such
  ref, a URL instead of a remote name, no unique merge base) that update is
  incomplete (exit 2).

Every update is reviewed even after one is vetoed; the exit code is the worst
of them (0 clear, 1 vetoed, 2 incomplete). Review output goes to stderr.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import BinaryIO

from codeveto import engine
from codeveto import git as gitmod
from codeveto.git import DEFAULT_LIMITS, GitError

__all__ = ["MAX_INPUT", "MAX_UPDATES", "TOTAL_SECONDS", "Update", "main", "parse", "valid_ref"]

OID = re.compile(rb"[0-9a-f]{40}|[0-9a-f]{64}")
MAX_INPUT = 128 * 1024
MAX_UPDATES = 256
TOTAL_SECONDS = 900.0
_PREFIX = "codeveto pre-push"


@dataclass(frozen=True, slots=True)
class Update:
    """One validated pre-push record."""

    remote_ref: bytes
    local_oid: str
    remote_oid: str
    deleted: bool
    created: bool


def valid_ref(ref: bytes) -> bool:
    """A full ref name Git would accept (the legacy check, kept byte for byte)."""
    return (
        ref.startswith(b"refs/")
        and not ref.endswith(b".")
        and not any(b in ref for b in (b"..", b"@{"))
        and not any(c <= 32 or c == 127 or c in b"~^:?*[\\" for c in ref)
        and all(
            part and not part.startswith(b".") and not part.endswith(b".lock")
            for part in ref.split(b"/")
        )
    )


def parse(stream: BinaryIO) -> list[Update]:
    """Read and validate every record on ``stream``; raise ``ValueError`` on any problem."""
    data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("pre-push input exceeds the byte limit")
    if not data:
        return []
    if not data.endswith(b"\n"):
        raise ValueError("incomplete pre-push record")
    lines = data[:-1].split(b"\n")
    if len(lines) > MAX_UPDATES:
        raise ValueError("pre-push input exceeds the ref limit")
    parsed: list[Update] = []
    seen: set[bytes] = set()
    width: int | None = None
    for n, row in enumerate(lines, 1):
        fields = row.removesuffix(b"\r").split(b" ")
        if len(fields) != 4:
            raise ValueError(f"invalid pre-push record {n}")
        source, new, target, old = fields
        if (
            not source
            or any(c <= 32 or c == 127 for c in source)
            or not valid_ref(target)
            or not OID.fullmatch(new)
            or not OID.fullmatch(old)
            or len(new) != len(old)
            or (width is not None and len(new) != width)
        ):
            raise ValueError(f"invalid ref or object ID in record {n}")
        deleted = new == b"0" * len(new)
        created = old == b"0" * len(old)
        if deleted != (source == b"(delete)") or (deleted and created):
            raise ValueError(f"inconsistent pre-push object IDs in record {n}")
        if target in seen:
            raise ValueError(f"duplicate remote ref in record {n}")
        seen.add(target)
        width = len(new)
        parsed.append(Update(target, new.decode("ascii"), old.decode("ascii"), deleted, created))
    return parsed


def _display(raw: bytes) -> str:
    return json.dumps(raw.decode("utf-8", "backslashreplace"), ensure_ascii=True)


def _say(message: str) -> None:
    print(f"{_PREFIX}: {message}", file=sys.stderr, flush=True)


def _new_branch_base(remote: str, local: str) -> str | None:
    """The unique merge base of ``local`` and ``refs/remotes/<remote>/HEAD``, if any."""
    ref = f"refs/remotes/{remote}/HEAD"
    if not remote or not valid_ref(os.fsencode(ref)) or not remote.isascii():
        return None
    try:
        with gitmod._session(".", DEFAULT_LIMITS) as git:
            head = git.resolve(ref)
            commit = git.resolve(local)
            bases = git.merge_bases(commit, head)
            if len(bases) != 1:
                return None
            git.commit(bases[0])  # hash-verified
            return bases[0]
    except GitError:
        return None


def _review(base: str, head: str, timeout: float) -> int:
    argv = [
        sys.executable,
        "-I",
        "-m",
        "codeveto",
        "review",
        f"--base={base}",
        f"--head={head}",
        "--comparison=direct",
        f"--anchor={base}",
        "--ai=none",
    ]
    try:
        # Fixed argv: this interpreter, codeveto and validated object IDs.
        done = subprocess.run(  # noqa: S603
            argv, stdin=subprocess.DEVNULL, stdout=sys.stderr, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        _say("the review exceeded its time limit; incomplete")
        return 2
    return done.returncode if done.returncode in (0, 1) else 2


def run(remote: str, updates: list[Update]) -> int:
    """Review each update; return the worst exit code."""
    deadline = time.monotonic() + TOTAL_SECONDS
    per_review = engine.hard_deadline_s() + DEFAULT_LIMITS.git_seconds + 30.0
    result = 0
    for update in updates:
        ref = update.remote_ref
        if update.deleted:
            _say(f"skip deletion of {_display(ref)}")
            continue
        if not ref.startswith((b"refs/heads/", b"refs/tags/")):
            _say(f"skip non-branch ref {_display(ref)}")
            continue
        if update.created:
            base = _new_branch_base(remote, update.local_oid)
            if base is None:
                _say(
                    f"new ref {_display(ref)}: no unique merge base with the HEAD of remote "
                    f"{_display(os.fsencode(remote))}; incomplete (run git remote set-head "
                    "<remote> --auto, or review it with codeveto review --base)"
                )
                result = 2
                continue
            how = "new, from its merge base with the remote HEAD"
        else:
            base, how = update.remote_oid, "direct"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _say("the reviews exceeded the hook's time budget; incomplete")
            return 2
        _say(f"{_display(ref)} at {update.local_oid} ({how})")
        result = max(result, _review(base, update.local_oid, min(per_review, remaining)))
    return result


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    remote = args[0] if args else ""
    if not remote.isprintable():
        remote = ""
    stdin = sys.stdin
    if stdin is None or stdin.isatty():
        _say("expected Git's pre-push records on standard input; incomplete")
        return 2
    try:
        return run(remote, parse(stdin.buffer))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        _say(f"incomplete: {str(exc)!a}")
        return 2
    except Exception as exc:  # never exit 1 (vetoed) or with a traceback for a failure
        _say(f"internal error ({type(exc).__name__}); incomplete")
        return 2


if __name__ == "__main__":
    sys.exit(main())
