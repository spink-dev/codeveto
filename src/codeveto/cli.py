"""Command-line entry point: the whole SPEC 8 command surface.

The parser here is frozen: every subcommand and flag of SPEC 8 exists now,
and each subcommand runs ``codeveto.cli_<name>.run(args) -> int``, so later
tasks only edit their own ``cli_<name>.py``. ``packets``, ``verify``,
``mcp``, ``hook``, ``init`` and ``publish`` are stubs until their tasks land.

Exit codes never lie (SPEC 5.6): 0 clear, 1 vetoed, 2 incomplete. A usage
error is 2 (argparse's own exits included; only ``--help`` and ``--version``
exit 0), a :class:`~codeveto.config.ConfigError` or
:class:`~codeveto.git.GitError` is 2 with its sanitized message, and any
other exception is 2 with one sanitized line on stderr and no traceback
(set ``CODEVETO_DEBUG=1`` to see it). Nothing maps to 1 except a verdict.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
import traceback

from codeveto import __version__
from codeveto.config import ConfigError
from codeveto.git import GitError
from codeveto.render import FORMATS
from codeveto.render import safe as _safe

__all__ = ["COMMANDS", "VERSION_STRING", "build_parser", "error_line", "main", "write_stdout"]

VERSION_STRING = f"codeveto {__version__}"

#: Every subcommand (``version`` is handled here, the rest by ``cli_<name>.py``).
COMMANDS: tuple[str, ...] = (
    "review",
    "rules",
    "explain",
    "packets",
    "verify",
    "mcp",
    "hook",
    "init",
    "publish",
    "version",
)

_LEVELS = ("error", "warning", "note", "never")


def error_line(message: object) -> None:
    """Write ``codeveto: <message>`` to stderr as one sanitized line."""
    print(f"codeveto: {_safe.text(message, 2000)}", file=sys.stderr, flush=True)


def _reader_gone() -> None:
    # The reader closed the pipe (`codeveto ... | head`). Point stdout at the
    # null device so the interpreter's final flush cannot fail again; the
    # command still exits with its own code (a review keeps its verdict).
    try:
        fd = sys.stdout.fileno()
    except (AttributeError, OSError, ValueError):
        return
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, fd)
    finally:
        os.close(devnull)


def write_stdout(text: str) -> None:
    """Write ``text`` to stdout; characters the stream cannot encode become escapes.

    A reader that stops reading early is not an error: the rest is dropped.
    """
    stream = sys.stdout
    try:
        try:
            stream.write(text)
        except UnicodeEncodeError:
            encoding = getattr(stream, "encoding", None) or "utf-8"
            stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
        stream.flush()
    except BrokenPipeError:
        _reader_gone()


def _add_revision_flags(parser: argparse.ArgumentParser, *, repo: bool = True) -> None:
    group = parser.add_argument_group("revision")
    group.add_argument("--base", metavar="REF", help="review REF..HEAD (or ..--head)")
    group.add_argument("--head", metavar="REF", help="head revision of a --base review")
    group.add_argument(
        "--comparison",
        choices=("merge-base", "direct"),
        help="compare head with the merge base (default) or with base itself",
    )
    group.add_argument(
        "--staged", action="store_true", help="review the index against HEAD (pre-commit)"
    )
    group.add_argument("--commit", metavar="REF", help="review one commit against its parent")
    group.add_argument(
        "--anchor", metavar="OID", help="trust anchor: full commit OID that config is read from"
    )
    if repo:
        group.add_argument("--repo", metavar="PATH", help="repository to review (default: .)")


def build_parser() -> argparse.ArgumentParser:
    """The frozen ``codeveto`` argument parser (SPEC 8)."""
    parser = argparse.ArgumentParser(
        prog="codeveto",
        description="Strict, deterministic-first code review for Git changes.",
    )
    parser.add_argument("--version", action="version", version=VERSION_STRING)
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    review = sub.add_parser(
        "review", help="review a change and exit 0 clear, 1 vetoed, 2 incomplete"
    )
    _add_revision_flags(review)
    review.add_argument("--format", choices=FORMATS, default="text", help="output format")
    review.add_argument("--output", metavar="FILE", help="write the output to FILE (atomically)")
    level = review.add_mutually_exclusive_group()
    level.add_argument("--fail-on", choices=_LEVELS, help="lowest severity that blocks")
    level.add_argument("--strict", action="store_true", help="same as --fail-on warning")
    review.add_argument("--config", metavar="FILE", help="extra trusted config file")
    review.add_argument(
        "--no-repo-config", action="store_true", help="ignore the repository's .codeveto.toml"
    )
    review.add_argument("--ai", choices=("claude", "openai", "none"), help="AI provider")
    review.add_argument("--ai-model", metavar="ID", help="AI model ID")
    review.add_argument(
        "--ai-base-url", metavar="URL", help="model API base URL (https; http only for loopback)"
    )
    review.add_argument(
        "--ai-optional", action="store_true", help="continue without AI if it is unavailable"
    )
    review.add_argument(
        "--ai-response-format",
        choices=("json_schema", "json_object", "prompt"),
        help="how the model is asked for structured output",
    )
    review.add_argument(
        "--color", choices=("auto", "always", "never"), default="auto", help="colour output"
    )

    rules = sub.add_parser("rules", help="list the rules")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.add_argument("--pack", metavar="NAME", help="only this pack")

    explain = sub.add_parser("explain", help="explain one rule")
    explain.add_argument("rule_id", metavar="RULE_ID")

    packets = sub.add_parser("packets", help="write AI review packets (harness step 1)")
    _add_revision_flags(packets)
    packets.add_argument("--output", metavar="FILE")

    verify = sub.add_parser("verify", help="verify AI responses (harness step 2)")
    _add_revision_flags(verify)
    verify.add_argument("--responses", metavar="FILE", required=True)

    mcp = sub.add_parser("mcp", help="run the stdio MCP server")
    _add_revision_flags(mcp, repo=False)
    mcp.add_argument("--repo", metavar="PATH", required=True)

    hook = sub.add_parser("hook", help="install or remove a Git hook")
    hook.add_argument("action", choices=("install", "uninstall"))
    which = hook.add_mutually_exclusive_group(required=True)
    which.add_argument("--pre-commit", action="store_true")
    which.add_argument("--pre-push", action="store_true")
    hook.add_argument("--repo", metavar="PATH")
    hook.add_argument("--force", action="store_true")

    init = sub.add_parser("init", help="write a CI workflow for a forge")
    init.add_argument("forge", choices=("github", "forgejo"))
    init.add_argument("--repo", metavar="PATH")
    init.add_argument("--force", action="store_true", help="overwrite an existing workflow")
    init.add_argument(
        "--hash",
        metavar="sha256:HEX",
        action="append",
        help="forgejo: wheel hash to pin instead of asking PyPI (repeatable)",
    )
    init.add_argument(
        "--action-sha",
        metavar="SHA",
        help="github: full commit SHA of the CodeVeto release to pin the action to",
    )
    init.add_argument(
        "--allow-tag",
        action="store_true",
        help="github: use the movable vX.Y tag when no release commit SHA is known",
    )

    publish = sub.add_parser("publish", help="publish a report to a forge")
    publish.add_argument("forge", choices=("github", "forgejo"))
    publish.add_argument("--report", metavar="FILE", required=True)

    sub.add_parser("version", help="print the CodeVeto version")
    return parser


def _debug() -> bool:
    return os.environ.get("CODEVETO_DEBUG") == "1"


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "version":
        print(VERSION_STRING)
        return 0
    if args.command is None:
        parser.print_help()
        return 2
    module = importlib.import_module(f"codeveto.cli_{args.command}")
    code = module.run(args)
    return code if code in (0, 1, 2) else 2


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code (0, 1 or 2)."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits 0 only for --help/--version; every parse error is 2.
        return exc.code if exc.code in (0, 2) else 2
    try:
        return _dispatch(parser, args)
    except ConfigError as exc:
        error_line(f"config error: {exc}")
        return 2
    except GitError as exc:
        error_line(f"git error: {exc}")
        return 2
    except KeyboardInterrupt:
        error_line("interrupted; the review is incomplete")
        return 2
    except BaseException as exc:  # every failure must exit 2, never 1 or a traceback
        if isinstance(exc, SystemExit) and exc.code in (0, 2):
            return int(exc.code)
        error_line(
            f"internal error ({type(exc).__name__}); the review is incomplete "
            "(set CODEVETO_DEBUG=1 for a traceback)"
        )
        if _debug():
            traceback.print_exc(file=sys.stderr)
        return 2
