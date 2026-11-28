"""CI steps around ``review`` and ``publish``: the composite action's entry point (SPEC 10.4, 10.5).

The action runs CodeVeto from its own source with one fixed bootstrap,
:data:`BOOTSTRAP`, as ``python -I -c "$BOOTSTRAP" <action>/src <command> ...``:
``-I`` keeps the environment, the user site and the working directory off
``sys.path``, and the bootstrap puts only the action's ``src`` first. Commands:

- ``cli <args>``: ``codeveto <args>`` (the CLI, for ``review`` and ``publish``);
- ``prepare --forge github|forgejo``: work out what to review from the event
  and make the head's Git objects available, writing step outputs.

The Forgejo workflow runs the installed package the same way with
``python -I -m codeveto.publish.action prepare --forge forgejo``.

``prepare`` (outputs to ``$GITHUB_OUTPUT``: ``status``, ``message``, ``base``,
``head``, ``comparison``, ``ai``):

- ``pull_request_target``: fetches ``refs/pull/<n>/head`` from the base
  repository into the private ref ``refs/codeveto/head`` (data only: nothing
  is checked out or run), verifies it equals ``pull_request.head.sha`` and that
  the base commit is present; merge-base comparison.
- ``merge_group``: ``base_sha..head_sha``, direct; both commits must be present
  (fetched by ID if not).
- ``push``: ``before..after``, direct. A zero ``before`` (new branch) compares
  with the merge base with the default branch (a first push to the default
  branch has nothing to compare with: incomplete); ``deleted`` → ``skip``
  (exit 0); a ``before`` that cannot be fetched (rewritten history) →
  incomplete.
- Anything else: ``unsupported event``, incomplete. A shallow repository is
  incomplete with the fix (``fetch-depth: 0``).
- ``ai``: the ``CODEVETO_AI`` input, or ``none`` for a pull request from a fork
  unless ``CODEVETO_AI_ON_FORKS`` is ``true`` (cost control).

``status`` is ``review``, ``skip`` or ``fail``; on ``fail`` the job summary says
why and the action's last step exits 2. Git runs with no system or global
config, no hooks, no prompts, no redirects, HTTPS only, and the token only in
the fetch's environment (``http.<url>.extraheader`` via ``GIT_CONFIG_*``),
never on a command line or in ``.git/config``.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from codeveto.publish import PublishError
from codeveto.publish.common import DID_NOT_COMPLETE
from codeveto.publish.event import Event, is_oid, read_event

__all__ = ["BOOTSTRAP", "Prepared", "main", "prepare", "write_outputs"]

BOOTSTRAP = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from codeveto.publish.action import main; sys.exit(main(sys.argv[1:]))"
)
HEAD_REF = "refs/codeveto/head"
BASE_REF = "refs/codeveto/base"
DEFAULT_REF = "refs/codeveto/default"
FETCH_TIMEOUT = 600
_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,255}")
_AI = frozenset({"none", "claude", "openai"})
SHALLOW_FIX = (
    "the repository is shallow, so the change cannot be compared: "
    "set fetch-depth: 0 on actions/checkout"
)


@dataclass(slots=True)
class Prepared:
    """The outcome of ``prepare``: what the next steps read from the step outputs."""

    status: str
    message: str = ""
    base: str = ""
    head: str = ""
    comparison: str = ""
    ai: str = "none"
    notes: list[str] = field(default_factory=list)

    def outputs(self) -> dict[str, str]:
        return {
            "status": self.status,
            "message": self.message,
            "base": self.base,
            "head": self.head,
            "comparison": self.comparison,
            "ai": self.ai,
        }


class _Git:
    def __init__(self, workspace: str, environ: Mapping[str, str], allow: str) -> None:
        self.workspace = workspace
        self.env = {
            "PATH": environ.get("PATH", os.defpath),
            "HOME": environ.get("RUNNER_TEMP") or environ.get("HOME", "/"),
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": allow,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_ASKPASS": "",
            "SSH_ASKPASS": "",
        }
        self.prefix = [
            "git",
            "-c",
            f"safe.directory={workspace}",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "gc.auto=0",
            "-c",
            "http.followRedirects=false",
        ]

    def run(
        self, *args: str, extra: Mapping[str, str] | None = None, timeout: float = 60
    ) -> tuple[int, str]:
        try:
            done = subprocess.run(  # noqa: S603 - fixed git argv, no shell
                [*self.prefix, *args],
                cwd=self.workspace,
                env={**self.env, **(extra or {})},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return 1, ""
        return done.returncode, done.stdout.decode("ascii", "replace").strip()

    def commit(self, rev: str) -> str | None:
        code, out = self.run(
            "rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}"
        )
        return out if code == 0 and is_oid(out) else None

    def shallow(self) -> bool:
        code, out = self.run("rev-parse", "--is-shallow-repository")
        return code != 0 or out != "false"


def _auth(url: str, token: str) -> dict[str, str]:
    if not token:
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{url}.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
    }


def _fetch(git: _Git, url: str, token: str, *refspecs: str) -> bool:
    code, _ = git.run(
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
        "--no-write-fetch-head",
        "--end-of-options",
        url,
        *refspecs,
        extra=_auth(url, token),
        timeout=FETCH_TIMEOUT,
    )
    return code == 0


def _ensure(git: _Git, url: str, token: str, oid: str, ref: str) -> bool:
    """Is commit ``oid`` present, fetching it by ID into ``ref`` if not?"""
    if git.commit(oid) == oid:
        return True
    _fetch(git, url, token, f"+{oid}:{ref}")
    return git.commit(oid) == oid


def _effective_ai(environ: Mapping[str, str], event: Event, notes: list[str]) -> str:
    ai = environ.get("CODEVETO_AI", "none").strip() or "none"
    if ai not in _AI:
        raise PublishError(f"invalid ai input {ai!r} (none, claude or openai)")
    on_forks = environ.get("CODEVETO_AI_ON_FORKS", "false").strip().lower() == "true"
    if ai != "none" and event.fork and not on_forks:
        notes.append("AI review is off for pull requests from forks (ai-on-forks: false)")
        return "none"
    return ai


def prepare(
    environ: Mapping[str, str],
    forge: str,
    *,
    remote: str | None = None,
    allow_protocols: str = "https",
) -> Prepared:
    """Decide what to review and make its objects available (see the module docstring).

    ``remote`` overrides the fetch URL (tests use a local repository).
    """
    try:
        event = read_event(environ, forge)
    except PublishError as exc:
        return Prepared("fail", str(exc))
    workspace = environ.get("GITHUB_WORKSPACE") or os.getcwd()
    git = _Git(workspace, environ, allow_protocols)
    url = remote or f"{event.server_url}/{event.repo}.git"
    token = environ.get("GITHUB_TOKEN", "")
    notes: list[str] = []
    try:
        ai = _effective_ai(environ, event, notes)
    except PublishError as exc:
        return Prepared("fail", str(exc))
    if event.deleted:
        return Prepared("skip", "the branch was deleted: nothing to review")
    if git.commit("HEAD") is None:
        return Prepared("fail", "no Git repository in the workspace: run actions/checkout first")
    if git.shallow():
        return Prepared("fail", SHALLOW_FIX)
    if event.name == "pull_request_target":
        if not _fetch(git, url, token, f"+refs/pull/{event.number}/head:{HEAD_REF}"):
            return Prepared("fail", "could not fetch the pull request's head")
        if git.commit(HEAD_REF) != event.head:
            return Prepared(
                "fail",
                "the fetched head is not pull_request.head.sha "
                "(the pull request moved; a newer run reviews it)",
            )
        if event.base is None or not _ensure(git, url, token, event.base, BASE_REF):
            return Prepared("fail", "the pull request's base commit is not available")
        base = event.base
    elif event.name == "merge_group":
        base = event.base or ""  # merge_group events always name both commits
        for oid, ref in ((event.head, HEAD_REF), (base, BASE_REF)):
            if not oid or not _ensure(git, url, token, oid, ref):
                return Prepared("fail", "the merge group's commits are not available")
    else:  # push
        if not _ensure(git, url, token, event.head, HEAD_REF):
            return Prepared("fail", "the pushed commit is not available")
        if event.base is None:
            branch = event.default_branch or ""
            if not _BRANCH.fullmatch(branch) or ".." in branch:
                return Prepared("fail", "the event names no usable default branch")
            if event.ref == f"refs/heads/{branch}":
                return Prepared(
                    "fail", "the first push to the default branch has no base to compare with"
                )
            resolved = git.commit(f"refs/remotes/origin/{branch}")
            if resolved is None:
                _fetch(git, url, token, f"+refs/heads/{branch}:{DEFAULT_REF}")
                resolved = git.commit(DEFAULT_REF)
            if resolved is None:
                return Prepared("fail", "the default branch could not be fetched")
            base = resolved
        else:
            if not _ensure(git, url, token, event.base, BASE_REF):
                return Prepared(
                    "fail",
                    "the push's before commit is not reachable (rewritten or missing history), "
                    "so the change cannot be compared",
                )
            base = event.base
    return Prepared(
        "review",
        "; ".join(notes),
        base=base,
        head=event.head,
        comparison=event.comparison,
        ai=ai,
        notes=notes,
    )


def write_outputs(environ: Mapping[str, str], prepared: Prepared) -> None:
    """Append the step outputs (and, on ``fail``, the job summary)."""
    lines = []
    for key, value in prepared.outputs().items():
        single = " ".join(str(value).split())  # never a line break in an output value
        lines.append(f"{key}={single}\n")
    output = environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.writelines(lines)
    else:
        sys.stdout.writelines(lines)
    summary = environ.get("GITHUB_STEP_SUMMARY")
    if prepared.status == "fail" and summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(f"### {DID_NOT_COMPLETE}\n\n{prepared.message}.\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="codeveto-action")
    sub = parser.add_subparsers(dest="command", required=True)
    step = sub.add_parser("prepare")
    step.add_argument("--forge", choices=("github", "forgejo"), required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point of :data:`BOOTSTRAP` and ``python -m codeveto.publish.action``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["cli"]:
        from codeveto.cli import main as cli_main

        return cli_main(args[1:])
    try:
        parsed = _parser().parse_args(args)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    prepared = prepare(os.environ, parsed.forge)
    write_outputs(os.environ, prepared)
    print(f"codeveto: prepare: {prepared.status} {prepared.message}".rstrip(), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
