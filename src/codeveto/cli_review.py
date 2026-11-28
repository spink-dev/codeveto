"""``codeveto review``: intake, trusted config, engine, report, render (SPEC 5-8).

Order of work, so that nothing the change wrote can steer the review:

1. **Mode** from the flags: ``--base`` (range, with ``--head`` and
   ``--comparison``), ``--staged``, ``--commit``, else worktree.
2. **Trust anchor** (SPEC 7.1) before anything is read: ``--anchor`` if
   given; for a range the merge base (``direct``: the base), for a commit its
   first parent (the empty tree for a root commit), both computed from
   hash-verified objects; for staged and worktree modes
   :func:`codeveto.anchor.resolve_anchor`. Range and commit revisions are
   resolved to full OIDs once, so the intake compares exactly what the
   anchor was computed for.
3. **Config** (SPEC 7.2): the repository layer read from Git objects at the
   anchor (unless ``--no-repo-config``, or a range without a unique merge
   base, which is incomplete anyway), user config, ``--config``, then the
   flags (``--fail-on``/``--strict``, ``--ai*``).
4. **Intake** with the effective limits, then the **engine** under a
   watchdog: if :func:`codeveto.engine.review` runs past
   :func:`codeveto.engine.hard_deadline_s`, one line goes to stderr and the
   process exits 2 at once (a rule stuck in C code cannot be interrupted).
5. **Report** and **render** to stdout or ``--output`` (temp file + rename).
   The exit code is the verdict's. In a GitHub Actions (or Forgejo/act) job
   log (``GITHUB_ACTIONS=true``, stdout not redirected to a regular file),
   the human formats (``text``, ``agent``, ``markdown``) are printed between
   ``::stop-commands::<random token>`` and ``::<token>::``, so no path or
   snippet of the change can act as a workflow command
   (:func:`shield_workflow_commands`). ``json`` and ``sarif`` are never
   wrapped (a pipe to ``jq`` looks like the log): their renderers defuse
   ``##[`` themselves and no line of theirs starts with ``::``.

6. **AI pass** (SPEC 9), after the engine, only when ``[ai] enabled`` with a
   network provider (``--ai claude|openai`` sets both; ``--ai none`` and
   ``--format agent`` turn it off): packets from the reviewed changeset,
   :func:`codeveto.ai.runner.run` with the configured budgets, and the
   verdict policy of :mod:`codeveto.ai.policy` (``blocking``, ``required``,
   ``--ai-optional``). Verified findings join the report with ``source:
   "ai"``.

:func:`prepare` (steps 1-4 without the engine) is shared with ``codeveto
packets``, ``codeveto verify`` and :mod:`codeveto.ai.harness`.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import secrets
import shutil
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codeveto import anchor as anchormod
from codeveto import engine, report, rules, worktree
from codeveto import git as gitmod
from codeveto.ai import packets as ai_packets
from codeveto.ai import policy as ai_policy
from codeveto.ai import providers as ai_providers
from codeveto.ai import runner as ai_runner
from codeveto.cli import error_line, write_stdout
from codeveto.config import NETWORK_PROVIDERS, Config, load_config
from codeveto.engine import EngineResult, Issue
from codeveto.git import DEFAULT_LIMITS, GitError, Limits
from codeveto.model import AnchorSource, Changeset
from codeveto.render import RenderOptions, get_renderer
from codeveto.rules.base import Registry

__all__ = [
    "Prepared",
    "prepare",
    "run",
    "shield_workflow_commands",
    "usage_problem",
    "write_atomic",
]

_UNICODE_PROBE = "✕▲·…"
#: Formats printed inside a stop-commands block in a CI job log.
_SHIELDED_FORMATS = frozenset({"text", "agent", "markdown"})
#: How the watchdog ends the process; tests replace it.
_hard_exit: Callable[[int], object] = os._exit
#: The watchdog deadline in seconds; tests replace it.
_deadline: Callable[[], float] = engine.hard_deadline_s


@dataclass(frozen=True, slots=True)
class _Plan:
    """What to compare and the anchor config is read from."""

    mode: str
    anchor: str | None
    anchor_source: AnchorSource
    anchor_notes: tuple[str, ...] = ()
    base: str = ""
    head: str = ""


@dataclass(frozen=True, slots=True)
class Prepared:
    """Everything before the engine: the rules, the plan, trusted config and the changeset."""

    repo: str
    registry: Registry
    plan: _Plan
    config: Config
    changeset: Changeset


def usage_problem(args: argparse.Namespace) -> str | None:
    """A usage error in the revision flags (``None`` when they are consistent)."""
    return _usage(args)


def _usage(args: argparse.Namespace) -> str | None:
    chosen = [
        flag
        for flag, on in (
            ("--base", args.base),
            ("--staged", args.staged),
            ("--commit", args.commit),
        )
        if on
    ]
    if len(chosen) > 1:
        return f"{' and '.join(chosen)} cannot be combined"
    if args.base is None:
        for flag, value in (("--head", args.head), ("--comparison", args.comparison)):
            if value is not None:
                return f"{flag} needs --base"
    return None


def _mode(args: argparse.Namespace) -> str:
    if args.base is not None:
        return "range"
    if args.commit is not None:
        return "commit"
    return "staged" if args.staged else "worktree"


def _plan(repo: str, args: argparse.Namespace, mode: str) -> _Plan:
    if mode in ("staged", "worktree"):
        resolved = anchormod.resolve_anchor(repo, explicit=args.anchor)
        return _Plan(mode, resolved.oid, resolved.source, resolved.notes)
    with gitmod._session(repo, DEFAULT_LIMITS) as git:
        explicit = anchormod.anchor_commit(git, args.anchor) if args.anchor is not None else None
        if mode == "commit":
            target = git.resolve(args.commit)
            parents = git.commit(target)[1]
            default = parents[0] if parents else git.empty_tree
            return _Plan(
                mode, explicit or default, "explicit" if explicit else "parent", head=target
            )
        start, end = git.resolve(args.base), git.resolve(args.head or "HEAD")
        compared: str | None = start
        if (args.comparison or "merge-base") == "merge-base":
            bases = git.merge_bases(start, end)
            compared = bases[0] if len(bases) == 1 else None
        return _Plan(
            mode, explicit or compared, "explicit" if explicit else "base", base=start, head=end
        )


def _intake(repo: str, args: argparse.Namespace, plan: _Plan, limits: Limits) -> Changeset:
    if plan.mode == "range":
        return gitmod.read_range(
            repo,
            plan.base,
            plan.head,
            comparison=args.comparison or "merge-base",
            anchor=args.anchor,
            limits=limits,
        )
    if plan.mode == "commit":
        return gitmod.read_commit(repo, plan.head, anchor=args.anchor, limits=limits)
    anchor = gitmod.Anchor(plan.anchor or "", plan.anchor_source)  # always set here
    if plan.mode == "staged":
        return gitmod.read_staged(repo, anchor=anchor, limits=limits)
    try:
        return worktree.read_worktree(repo, anchor=anchor, limits=limits)
    except GitError as exc:
        if exc.reason != "unsupported-platform":
            raise
        return Changeset(
            mode="worktree",
            base=None,
            head=None,
            merge_base=None,
            anchor=plan.anchor,
            anchor_source=plan.anchor_source,
            issues=(f"{exc}: run codeveto review --staged or codeveto review --base REF",),
        )


def _overrides(args: argparse.Namespace) -> dict[str, Any]:
    cli: dict[str, Any] = {}
    if args.fail_on is not None:
        cli["fail_on"] = args.fail_on
    if args.strict:
        cli["fail_on"] = "warning"
    ai: dict[str, Any] = {}
    if args.ai is not None:
        ai["provider"] = args.ai
        if args.ai != "none":
            ai["enabled"] = True
    elif args.format == "agent":
        ai["provider"] = "none"  # SPEC 9.6: --format agent defaults to --ai none
    if args.ai_model is not None:
        ai["model"] = args.ai_model
    if args.ai_base_url is not None:
        ai["base_url"] = args.ai_base_url
    if ai:
        cli["ai"] = ai
    return cli


@contextlib.contextmanager
def _watchdog(seconds: float) -> Iterator[None]:
    def fire() -> None:
        error_line(f"rule run exceeded its hard deadline ({seconds:g}s); the review is incomplete")
        with contextlib.suppress(Exception):
            sys.stdout.flush()
        _hard_exit(2)

    timer = threading.Timer(seconds, fire)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


def _isatty(stream: object) -> bool:
    try:
        return bool(stream.isatty())  # type: ignore[attr-defined]
    except (AttributeError, ValueError, OSError):
        return False


def _options(args: argparse.Namespace) -> RenderOptions:
    to_file = args.output is not None
    tty = not to_file and _isatty(sys.stdout)
    if args.color == "always":
        color = True
    elif args.color == "never":
        color = False
    else:
        color = tty and not os.environ.get("NO_COLOR")
    unicode = True
    if not to_file:
        encoding = getattr(sys.stdout, "encoding", None) or "ascii"
        try:
            _UNICODE_PROBE.encode(encoding)
        except (UnicodeEncodeError, LookupError):
            unicode = False
    width = shutil.get_terminal_size().columns if tty else None
    return RenderOptions(color=color, unicode=unicode, width=width)


def _regular_file(stream: object) -> bool:
    try:
        return stat.S_ISREG(os.fstat(stream.fileno()).st_mode)  # type: ignore[attr-defined]
    except (AttributeError, ValueError, OSError):
        return False


def shield_workflow_commands(
    output: str,
    fmt: str,
    *,
    environ: Mapping[str, str] | None = None,
    stream: object | None = None,
) -> str:
    """``output`` as it may go to stdout: inside a stop-commands block in a CI job log.

    GitHub's runner and act (Forgejo, Gitea) parse every stdout line of a step
    for workflow commands (``::cmd::``, ``##[cmd]``). When ``GITHUB_ACTIONS``
    is ``true`` and stdout is not a regular file (a redirect is not a log),
    the human formats (:data:`_SHIELDED_FORMATS`) are wrapped in
    ``::stop-commands::<token>`` ... ``::<token>::`` with a fresh random token.
    ``github`` is not (its commands must run), nor are ``json`` and ``sarif``:
    a step's stdout is a pipe both to the log and to ``| jq``, a wrap would
    break the document there, and their renderers already keep every line
    free of workflow commands (:func:`codeveto.render.json.document`).
    """
    env = os.environ if environ is None else environ
    if fmt not in _SHIELDED_FORMATS or env.get("GITHUB_ACTIONS") != "true":
        return output
    if _regular_file(sys.stdout if stream is None else stream):
        return output
    token = secrets.token_hex(16)
    body = output if not output or output.endswith("\n") else output + "\n"
    return f"::stop-commands::{token}\n{body}::{token}::\n"


def write_atomic(path: str, text: str) -> None:
    """Write ``text`` to ``path`` through a temp file and a rename."""
    _write_atomic(path, text)


def _write_atomic(path: str, text: str) -> None:
    target = Path(path)
    directory = target.parent if str(target.parent) else Path(".")
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tmp, 0o666 & ~umask)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def prepare(args: argparse.Namespace, *, overrides: dict[str, Any] | None = None) -> Prepared:
    """Mode, anchor, trusted config and intake for ``args`` (revision flags, ``--repo``).

    ``--config`` and ``--no-repo-config`` are read when ``args`` has them;
    ``overrides`` are the command-line config overrides.
    """
    repo = args.repo or "."
    mode = _mode(args)
    registry = rules.load_rules()
    plan = _plan(repo, args, mode)
    config = load_config(
        registry,
        repo=repo,
        anchor=plan.anchor,
        no_repo_config=getattr(args, "no_repo_config", False) or plan.anchor is None,
        config_file=getattr(args, "config", None),
        cli=overrides or {},
    )
    changeset = _intake(repo, args, plan, config.limits)
    return Prepared(repo, registry, plan, config, changeset)


def _ai_pass(
    args: argparse.Namespace, prepared: Prepared, result: EngineResult
) -> tuple[dict[str, Any], list[Issue], list[dict[str, Any]]]:
    """(report ``ai`` section, issues, AI findings) of the configured AI pass."""
    settings = prepared.config.ai
    if not settings.enabled or settings.provider not in NETWORK_PROVIDERS:
        return report.ai_off(settings.provider), [], []
    packet_set = ai_packets.build(
        prepared.changeset,
        registry=prepared.registry,
        file_class=prepared.config.policy().file_class,
        max_packets=settings.max_packets,
    )
    try:
        provider = ai_providers.create(
            settings.provider, settings, response_format=args.ai_response_format
        )
    except ai_providers.ProviderUnavailable as exc:
        run = ai_runner.failed_to_start(packet_set, str(exc), provider=settings.provider)
    else:
        run = ai_runner.run(provider, packet_set, settings)
    found, _ = ai_policy.ai_findings(
        run.verified,
        blocking=settings.blocking,
        fail_on=result.fail_on,
        rule_findings=result.findings,
        registry=prepared.registry,
    )
    issues = ai_policy.issues(
        run, blocking=settings.blocking, required=settings.required, optional=args.ai_optional
    )
    return ai_policy.section(run), issues, found


def run(args: argparse.Namespace, *, clock: Callable[[], float] = time.perf_counter) -> int:
    started = clock()
    problem = _usage(args)
    if problem is not None:
        error_line(f"usage: {problem}")
        return 2
    prepared = prepare(args, overrides=_overrides(args))
    changeset, config = prepared.changeset, prepared.config
    with _watchdog(_deadline()):
        result = engine.review(changeset, registry=prepared.registry, policy=config.policy())
    ai_section, ai_issues, ai_found = _ai_pass(args, prepared, result)
    built = report.build_report(
        result,
        changeset,
        started=started,
        clock=clock,
        anchor_notes=prepared.plan.anchor_notes,
        config_notes=config.config_notes,
        extra_issues=ai_issues,
        ai=ai_section,
        ai_findings=ai_found,
    )
    try:
        output = get_renderer(args.format)(built, _options(args))
    except NotImplementedError:
        error_line(f"--format {args.format} is not implemented yet; use text, json or agent")
        return 2
    if args.output is not None:
        _write_atomic(args.output, output)
    else:
        write_stdout(shield_workflow_commands(output, args.format))
    return int(built["exit_code"])
