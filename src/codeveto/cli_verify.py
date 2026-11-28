"""``codeveto verify``: verify a harness's AI responses (SPEC 9.3, 9.4 step 2).

Reads ``--responses`` as a regular file (``O_NONBLOCK``, at most 2 MiB), then
runs a fresh review of the selected change (same flags, anchor and trusted
config as ``review``), regenerates its packets and verifies the responses
against them (:mod:`codeveto.ai.harness`). The output is the JSON report v1
with the verified AI findings and the ``ai`` section; the exit code is its
verdict's (0 clear, 1 vetoed, 2 incomplete, also for an unreadable file).
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Callable

from codeveto import cli_review, engine
from codeveto.ai import harness
from codeveto.cli import error_line, write_stdout
from codeveto.render import RenderOptions, get_renderer

__all__ = ["run"]


def run(args: argparse.Namespace, *, clock: Callable[[], float] = time.perf_counter) -> int:
    """Verify the responses file against the fresh packets and print the report."""
    started = clock()
    problem = cli_review.usage_problem(args)
    if problem is not None:
        error_line(f"usage: {problem}")
        return 2
    try:
        raw = harness.read_responses_file(args.responses)
    except harness.HarnessError as exc:
        error_line(f"--responses: {exc}")
        return 2
    except OSError as exc:
        error_line(f"--responses: cannot read the file ({exc.strerror or type(exc).__name__})")
        return 2
    prepared = cli_review.prepare(args)
    with cli_review._watchdog(cli_review._deadline()):
        result = engine.review(
            prepared.changeset, registry=prepared.registry, policy=prepared.config.policy()
        )
    built = harness.review_with_responses(prepared, result, raw, started=started, clock=clock)
    write_stdout(get_renderer("json")(built, RenderOptions()))
    return int(built["exit_code"])
