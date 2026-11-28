"""``codeveto packets``: write AI review packets for a harness (SPEC 9.1, 9.4 step 1).

Same revision flags, anchor and trusted config as ``review``; the output is
the packets document of :func:`codeveto.ai.packets.PacketSet.document` as
indented ASCII JSON, to stdout or atomically to ``--output``. Exit 0 when the
document was written; 2 for a usage, config or Git error. No network is used.
"""

from __future__ import annotations

import argparse
import json

from codeveto import cli_review
from codeveto.ai import harness
from codeveto.cli import error_line, write_stdout

__all__ = ["run"]


def run(args: argparse.Namespace) -> int:
    """Build the packets of the selected change and write the document."""
    problem = cli_review.usage_problem(args)
    if problem is not None:
        error_line(f"usage: {problem}")
        return 2
    packets = harness.packets_for(cli_review.prepare(args))
    if packets.packets and not packets.redaction:
        error_line("note: the secrets pack is not installed, so these packets are not redacted")
    text = json.dumps(packets.document(), indent=2, ensure_ascii=True) + "\n"
    if args.output is not None:
        cli_review.write_atomic(args.output, text)
    else:
        write_stdout(text)
    return 0
