"""Trust-anchor resolution for local reviews (SPEC 7.1).

The anchor is a commit the reviewed change cannot have produced; repository
config and ignore rules are read from it. Sources, in order:

1. ``explicit``: a full object ID given by the caller (``--anchor``, or the
   OID ``codeveto mcp`` and agent hooks capture at session start), validated as
   a commit in the isolation repository. Anything else (a tree, blob, tag,
   unknown or abbreviated ID, a ref name) raises reason ``invalid-anchor``.
2. ``upstream``: the unique merge base of ``HEAD`` with ``@{upstream}``, used
   only when the upstream is a remote-tracking ref (``refs/remotes/*``); a local
   branch as upstream (``branch.<name>.remote = .``) is skipped.
3. ``origin-head``: the unique merge base of ``HEAD`` with the ref that
   ``refs/remotes/origin/HEAD`` points to, used only when that ref lies in
   ``refs/remotes/origin/``.
4. ``head``: ``HEAD`` itself, which the change can have produced, so config is
   unprotected; an unborn ``HEAD`` gives the empty tree.

Only ``explicit`` resists a process that can write ``.git``: remote-tracking
refs are local files too, so ``upstream`` and ``origin-head`` anchors carry
:data:`LOCAL_REF_NOTE`.

Only fixed arguments reach Git (never a user-supplied name), merge bases are
computed in the isolation repository, and every anchor commit is hash-verified.
When a source is missing, not acceptable, or its merge base is absent or not
unique, resolution falls through to the next source and records why in
``notes``. The notes are fixed strings and never contain repository text.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from codeveto import git as gitmod
from codeveto.git import DEFAULT_LIMITS, Anchor, Git, GitError
from codeveto.model import AnchorSource

__all__ = [
    "HEAD_NOTE",
    "LOCAL_REF_NOTE",
    "UNBORN_NOTE",
    "ResolvedAnchor",
    "anchor_commit",
    "resolve_anchor",
]

#: The visible note for an anchor at ``HEAD`` (SPEC 7.1).
HEAD_NOTE = (
    "anchored at HEAD, which the change itself can produce: repository config "
    "and ignore rules are unprotected (pass --anchor with a commit captured earlier)"
)
#: The note for an unborn ``HEAD``: the empty tree carries no repository config.
UNBORN_NOTE = (
    "HEAD has no commits yet: anchored at the empty tree, so no repository "
    "config or ignore rules apply"
)
#: The note on every ``upstream`` and ``origin-head`` anchor (SPEC 7.1).
LOCAL_REF_NOTE = (
    "anchored through local remote-tracking refs, which any process that can write "
    ".git (such as an agent) can move: pass --anchor with a commit captured before "
    "the agent ran"
)

_NO_UPSTREAM = "the current branch has no upstream with a remote-tracking branch"
_LOCAL_UPSTREAM = (
    "the upstream of the current branch is not a remote-tracking ref (refs/remotes/*); skipped"
)
_NO_ORIGIN_HEAD = "refs/remotes/origin/HEAD is not set"
_FOREIGN_ORIGIN_HEAD = "refs/remotes/origin/HEAD does not point into refs/remotes/origin/; skipped"
# A full ref name as Git prints it: no controls, spaces or path tricks.
_REF = re.compile(
    rb"refs/(?:[^\x00-\x20\x7f/.][^\x00-\x20\x7f/]*/)*[^\x00-\x20\x7f/.][^\x00-\x20\x7f/]*"
)


@dataclass(frozen=True, slots=True)
class ResolvedAnchor:
    """An anchor and why earlier sources were not used."""

    anchor: Anchor
    notes: tuple[str, ...] = ()

    @property
    def oid(self) -> str:
        return self.anchor.oid

    @property
    def source(self) -> AnchorSource:
        return self.anchor.source


def anchor_commit(git: Git, oid: str) -> str:
    """Validate an explicit anchor: a full object ID of a hash-verified commit.

    Every way it can fail to be one raises :class:`GitError` with reason
    ``invalid-anchor``.
    """
    try:
        resolved = git.resolve_anchor(oid)
        git.commit(resolved)  # hash-verified
    except GitError as exc:
        if exc.reason in ("invalid-anchor", "invalid-ref", "unknown-ref", "ambiguous-ref"):
            raise GitError(
                "anchor must be the full object ID of a commit in the repository",
                reason="invalid-anchor",
            ) from exc
        raise
    return resolved


def resolve_anchor(repo: str | os.PathLike[str], *, explicit: str | None = None) -> ResolvedAnchor:
    """Resolve the trust anchor of ``repo`` (SPEC 7.1).

    An invalid ``explicit`` anchor raises :class:`GitError` (reason
    ``invalid-anchor``); it never falls through to another source.
    """
    with gitmod._session(repo, DEFAULT_LIMITS) as git:
        if explicit is not None:
            return ResolvedAnchor(Anchor(anchor_commit(git, explicit), "explicit"))
        head = git.head_or_none()
        if head is None:
            return ResolvedAnchor(Anchor(git.empty_tree, "head"), (UNBORN_NOTE,))
        git.commit(head)
        notes: list[str] = []
        upstream = _upstream(git, notes)
        if upstream is not None:
            base = _merge_base(git, head, upstream, "its upstream", notes)
            if base is not None:
                return ResolvedAnchor(Anchor(base, "upstream"), (*notes, LOCAL_REF_NOTE))
        origin = _origin_head(git, notes)
        if origin is not None:
            base = _merge_base(git, head, origin, "refs/remotes/origin/HEAD", notes)
            if base is not None:
                return ResolvedAnchor(Anchor(base, "origin-head"), (*notes, LOCAL_REF_NOTE))
        notes.append(HEAD_NOTE)
        return ResolvedAnchor(Anchor(head, "head"), tuple(notes))


def _target(git: Git, args: list[str]) -> bytes | None:
    """A full ref name that a fixed Git query prints, or ``None``."""
    code, out = git.run_status(args, source=True, ok=(0, 1, 128))
    ref = out.removesuffix(b"\n")
    return ref if code == 0 and _REF.fullmatch(ref) else None


def _commit_of(git: Git, ref: bytes) -> str | None:
    """The commit a full ref name (already validated) points to, or ``None``."""
    spec = ref.decode("utf-8", "surrogateescape") + "^{commit}"
    code, out = git.run_status(
        ["rev-parse", "--verify", "--quiet", "--end-of-options", spec],
        source=True,
        ok=(0, 1, 128),
    )
    return git._oid(out.rstrip(b"\n")) if code == 0 else None


def _upstream(git: Git, notes: list[str]) -> str | None:
    code, _ = git.run_status(["symbolic-ref", "--quiet", "HEAD"], source=True, ok=(0, 1))
    if code != 0:
        notes.append("HEAD is detached, so it has no upstream")
        return None
    ref = _target(
        git,
        ["rev-parse", "--verify", "--quiet", "--symbolic-full-name", "--end-of-options", "@{u}"],
    )
    if ref is None:
        notes.append(_NO_UPSTREAM)
        return None
    if not ref.startswith(b"refs/remotes/"):
        notes.append(_LOCAL_UPSTREAM)
        return None
    oid = _commit_of(git, ref)
    if oid is None:
        notes.append(_NO_UPSTREAM)
    return oid


def _origin_head(git: Git, notes: list[str]) -> str | None:
    ref = _target(git, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"])
    if ref is None:
        # Not a symbolic ref: missing, or a plain ref that points nowhere in particular.
        plain = _commit_of(git, b"refs/remotes/origin/HEAD")
        notes.append(_NO_ORIGIN_HEAD if plain is None else _FOREIGN_ORIGIN_HEAD)
        return None
    if not ref.startswith(b"refs/remotes/origin/") or ref == b"refs/remotes/origin/HEAD":
        notes.append(_FOREIGN_ORIGIN_HEAD)
        return None
    oid = _commit_of(git, ref)
    if oid is None:
        notes.append(_NO_ORIGIN_HEAD)
    return oid


def _merge_base(git: Git, head: str, other: str, label: str, notes: list[str]) -> str | None:
    try:
        bases = git.merge_bases(head, other)
    except GitError as exc:
        # A shallow or incomplete history makes the walk fail; anything else
        # (time budget, output cap) is not a reason to pick a weaker anchor.
        if exc.reason != "failed":
            raise
        notes.append(f"the merge base of HEAD and {label} could not be computed")
        return None
    if len(bases) != 1:
        count = "no merge base" if not bases else f"{len(bases)} merge bases"
        notes.append(f"HEAD and {label} have {count}; a unique merge base is required")
        return None
    git.commit(bases[0])  # hash-verified
    return bases[0]
