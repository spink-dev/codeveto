"""Trust-anchor resolution for local reviews (SPEC 7.1).

The anchor is a commit the reviewed change cannot have produced; repository
config and ignore rules are read from it. Sources, in order:

1. ``explicit``: a full object ID given by the caller (``--anchor``, or the
   OID ``codeveto mcp`` and agent hooks capture at session start), validated as
   a commit in the isolation repository.
2. ``upstream``: the unique merge base of ``HEAD`` with ``@{upstream}``.
3. ``origin-head``: the unique merge base of ``HEAD`` with
   ``refs/remotes/origin/HEAD``.
4. ``head``: ``HEAD`` itself, which the change can have produced, so config is
   unprotected; an unborn ``HEAD`` gives the empty tree.

Only fixed arguments reach Git (never a user-supplied name), merge bases are
computed in the isolation repository, and every anchor commit is hash-verified.
When a source is missing or its merge base is absent or not unique, resolution
falls through to the next source and records why in ``notes``. The notes are
fixed strings and never contain repository text.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from codeveto import git as gitmod
from codeveto.git import DEFAULT_LIMITS, Anchor, Git, GitError
from codeveto.model import AnchorSource

__all__ = ["HEAD_NOTE", "UNBORN_NOTE", "ResolvedAnchor", "resolve_anchor"]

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


def resolve_anchor(repo: str | os.PathLike[str], *, explicit: str | None = None) -> ResolvedAnchor:
    """Resolve the trust anchor of ``repo`` (SPEC 7.1).

    An invalid ``explicit`` anchor raises :class:`GitError` (reason
    ``invalid-anchor``); it never falls through to another source.
    """
    with gitmod._session(repo, DEFAULT_LIMITS) as git:
        if explicit is not None:
            oid = git.resolve_anchor(explicit)
            git.commit(oid)  # hash-verified
            return ResolvedAnchor(Anchor(oid, "explicit"))
        head = git.head_or_none()
        if head is None:
            return ResolvedAnchor(Anchor(git.empty_tree, "head"), (UNBORN_NOTE,))
        git.commit(head)
        notes: list[str] = []
        upstream = _upstream(git, notes)
        if upstream is not None:
            base = _merge_base(git, head, upstream, "its upstream", notes)
            if base is not None:
                return ResolvedAnchor(Anchor(base, "upstream"), tuple(notes))
        origin = _origin_head(git, notes)
        if origin is not None:
            base = _merge_base(git, head, origin, "refs/remotes/origin/HEAD", notes)
            if base is not None:
                return ResolvedAnchor(Anchor(base, "origin-head"), tuple(notes))
        notes.append(HEAD_NOTE)
        return ResolvedAnchor(Anchor(head, "head"), tuple(notes))


def _commit_of(git: Git, spec: str) -> str | None:
    """The commit a fixed revision names in the target, or ``None``."""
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
    oid = _commit_of(git, "@{upstream}^{commit}")
    if oid is None:
        notes.append("the current branch has no upstream with a remote-tracking branch")
    return oid


def _origin_head(git: Git, notes: list[str]) -> str | None:
    oid = _commit_of(git, "refs/remotes/origin/HEAD^{commit}")
    if oid is None:
        notes.append("refs/remotes/origin/HEAD is not set")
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
