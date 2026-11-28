"""``codeveto publish github|forgejo --report FILE``: publish a report to a forge (SPEC 10.4, 10.5).

Runs inside the forge's CI job and reads its context from the runner's
environment (``GITHUB_EVENT_NAME``, ``GITHUB_EVENT_PATH``,
``GITHUB_REPOSITORY``, ``GITHUB_SERVER_URL``, ``GITHUB_API_URL``,
``GITHUB_STEP_SUMMARY``), the token from ``GITHUB_TOKEN``, and two switches
the action sets from its inputs: ``CODEVETO_COMMENT`` (default ``true``) and
``CODEVETO_SARIF`` (default ``false``, GitHub only).

The report is untrusted (:mod:`codeveto.publish.untrusted`). Exit 0 when
everything was published, 2 when anything could not be (every problem is a
job-summary warning). The review's own exit code is never changed: the
action and the workflow template take it from the review step.
"""

from __future__ import annotations

import argparse
import os

from codeveto.publish import forgejo, github

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Publish ``args.report`` to ``args.forge``."""
    publisher = github.publish if args.forge == "github" else forgejo.publish
    return publisher(dict(os.environ), args.report)
