"""Harness mode (SPEC 9.4): the agent of the harness answers the packets, CodeVeto verifies.

No network is involved. :func:`build_packets` is ``codeveto packets``: the
document ``{protocol, run_id, base, head, snapshot, instructions,
wire_schema, packets[]}``. The agent answers with a responses document
``{"run_id": ..., "responses": [{"packet_id": ..., "findings": [...]}]}``
holding exactly one entry per packet (empty findings mean "nothing to
report"). :func:`verify_responses` is ``codeveto verify``: it runs a fresh
intake and the rules, **regenerates** the packets, and checks the document
against them:

- a document that is not strict JSON, does not have exactly ``run_id`` and
  ``responses``, or whose ``run_id`` is not the fresh run's (``stale_run``,
  the change moved since ``codeveto packets``) means the pass could not be
  done: it is ``failed`` and the review ``incomplete``;
- an entry for a packet the fresh run does not have is ``unknown_packet``, a
  second entry for one packet ``duplicate``, a malformed or oversized entry
  ``schema`` or ``bounds``; a packet without an entry is ``skipped`` (``no
  response``);
- every finding goes through :class:`codeveto.ai.verify.Verifier`.

The result is a full JSON report v1 with ``ai.provider = "harness"``, under
the same policy as a network pass (:mod:`codeveto.ai.policy`).
:func:`read_responses_file` reads the file the CLI is given: a regular file
opened with ``O_NONBLOCK`` (a FIFO or device never blocks the review), at
most 2 MiB.
"""

from __future__ import annotations

import argparse
import os
import stat
import time
from collections.abc import Callable, Mapping
from typing import Any

from codeveto import cli_review, engine, report, schema
from codeveto.ai import packets as ai_packets
from codeveto.ai import policy as ai_policy
from codeveto.ai import prompt
from codeveto.ai.runner import PacketResult, Pass, failed_to_start, pass_status
from codeveto.ai.verify import Rejection, ResponseError, Verifier, parse, safe_id
from codeveto.engine import EngineResult

__all__ = [
    "MAX_RESPONSES_BYTES",
    "PROVIDER",
    "HarnessError",
    "build_packets",
    "check_responses",
    "packets_for",
    "read_responses_file",
    "review_with_responses",
    "verify_responses",
]

PROVIDER = "harness"
MAX_RESPONSES_BYTES = 2 * 1024 * 1024
_DOCUMENT_ID = "(responses)"
_DOCUMENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["run_id", "responses"],
    "properties": {"run_id": {"type": "string"}, "responses": {"type": "array"}},
}


class HarnessError(ValueError):
    """The responses file cannot be read (not a regular file, too large)."""


def read_responses_file(path: str | os.PathLike[str]) -> bytes:
    """The bytes of a responses file: a regular file, opened non-blocking, at most 2 MiB."""
    flags = os.O_RDONLY
    for name in ("O_NONBLOCK", "O_NOCTTY", "O_CLOEXEC", "O_BINARY"):
        flags |= getattr(os, name, 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        # Windows refuses to open a directory (PermissionError); give the same
        # message as the fstat check below on every platform.
        if os.path.isdir(path):
            raise HarnessError("the responses file is not a regular file") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise HarnessError("the responses file is not a regular file")
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_RESPONSES_BYTES:
            chunk = os.read(fd, min(65536, MAX_RESPONSES_BYTES + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > MAX_RESPONSES_BYTES:
            raise HarnessError("the responses file is larger than 2 MiB")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _args(
    repo: str | os.PathLike[str],
    *,
    base: str | None,
    head: str | None,
    comparison: str | None,
    staged: bool,
    commit: str | None,
    anchor: str | None,
) -> argparse.Namespace:
    args = argparse.Namespace(
        repo=os.fspath(repo),
        base=base,
        head=head,
        comparison=comparison,
        staged=staged,
        commit=commit,
        anchor=anchor,
    )
    problem = cli_review.usage_problem(args)
    if problem is not None:
        raise ValueError(problem)
    return args


def packets_for(prepared: cli_review.Prepared) -> ai_packets.PacketSet:
    """The packets of a prepared review, under its trusted config."""
    config = prepared.config
    return ai_packets.build(
        prepared.changeset,
        registry=prepared.registry,
        file_class=config.policy().file_class,
        max_packets=config.ai.max_packets,
    )


def build_packets(
    repo: str | os.PathLike[str] = ".",
    *,
    base: str | None = None,
    head: str | None = None,
    comparison: str | None = None,
    staged: bool = False,
    commit: str | None = None,
    anchor: str | None = None,
) -> dict[str, Any]:
    """The ``codeveto packets`` document for a revision selection (as for ``review``)."""
    args = _args(
        repo,
        base=base,
        head=head,
        comparison=comparison,
        staged=staged,
        commit=commit,
        anchor=anchor,
    )
    return packets_for(cli_review.prepare(args)).document()


def _unusable(packets: ai_packets.PacketSet, problem: str, rejections: list[Rejection]) -> Pass:
    run = failed_to_start(packets, problem, provider=PROVIDER)
    run.rejections = rejections
    return run


def check_responses(
    packets: ai_packets.PacketSet, responses: bytes | str | Mapping[str, Any]
) -> Pass:
    """Verify a responses document against freshly built ``packets``."""
    try:
        doc = (
            responses
            if isinstance(responses, Mapping)
            else parse(responses, limit=MAX_RESPONSES_BYTES)
        )
    except ResponseError as exc:
        problem = f"the responses document is unusable ({exc.detail})"
        return _unusable(packets, problem, [Rejection(_DOCUMENT_ID, exc.reason, exc.detail)])
    if not isinstance(doc, Mapping) or schema.validate(doc, _DOCUMENT_SCHEMA):
        detail = "the document must be an object with exactly run_id and responses"
        problem = f"the responses document is unusable ({detail})"
        return _unusable(packets, problem, [Rejection(_DOCUMENT_ID, "schema", detail)])
    entries = list(doc["responses"])
    if doc["run_id"] != packets.run_id:
        detail = "the responses are for another run; run codeveto packets again"
        rejections = [
            Rejection(
                safe_id(e.get("packet_id") if isinstance(e, Mapping) else None), "stale_run", detail
            )
            for e in entries
        ] or [Rejection(_DOCUMENT_ID, "stale_run", detail)]
        return _unusable(packets, f"stale run_id: {detail}", rejections)
    verifier = Verifier(secrets=packets.secrets)
    run = Pass(
        status="complete",
        provider=PROVIDER,
        model=None,
        endpoint=None,
        effort=None,
        run_id=packets.run_id,
        coverage=list(packets.coverage),
        gaps=list(packets.gaps),
    )
    statuses: dict[str, PacketResult] = {}
    for number, entry in enumerate(entries, 1):
        try:
            if len(prompt.canonical(entry)) > prompt.MAX_RESPONSE_BYTES:
                raise ResponseError("bounds", "the response is larger than 256 KiB")
            packet_id, findings = verifier.envelope(entry)
        except ResponseError as exc:
            claimed = entry.get("packet_id") if isinstance(entry, Mapping) else None
            run.rejections.append(
                Rejection(safe_id(claimed), exc.reason, f"response {number}: {exc.detail}")
            )
            continue
        except (TypeError, ValueError):
            detail = f"response {number}: not encodable as JSON"
            run.rejections.append(Rejection("(invalid)", "schema", detail))
            continue
        packet = packets.get(packet_id)
        if packet is None:
            detail = f"response {number}: no packet of this run has this packet_id"
            run.rejections.append(Rejection(safe_id(packet_id), "unknown_packet", detail))
            continue
        if packet_id in statuses:
            detail = f"response {number}: a second response for this packet"
            run.rejections.append(Rejection(packet_id, "duplicate", detail))
            continue
        verified, rejections = verifier.check(packet, findings)
        run.verified += verified
        run.rejections += rejections
        statuses[packet_id] = PacketResult(packet_id, packet.path, "verified")
    run.packets = [
        statuses.get(p.packet_id) or PacketResult(p.packet_id, p.path, "skipped", "no response")
        for p in packets.packets
    ]
    run.status = pass_status(run.packets, packets)
    return run


def review_with_responses(
    prepared: cli_review.Prepared,
    result: EngineResult,
    responses: bytes | str | Mapping[str, Any],
    *,
    started: float,
    clock: Callable[[], float] = time.perf_counter,
) -> dict[str, Any]:
    """The JSON report of a prepared review whose AI pass is the harness's responses."""
    settings = prepared.config.ai
    run = check_responses(packets_for(prepared), responses)
    found, _ = ai_policy.ai_findings(
        run.verified,
        blocking=settings.blocking,
        fail_on=result.fail_on,
        rule_findings=result.findings,
        registry=prepared.registry,
    )
    issues = ai_policy.issues(run, blocking=settings.blocking, required=settings.required)
    return report.build_report(
        result,
        prepared.changeset,
        started=started,
        clock=clock,
        anchor_notes=prepared.plan.anchor_notes,
        config_notes=prepared.config.config_notes,
        extra_issues=issues,
        ai=ai_policy.section(run),
        ai_findings=found,
    )


def verify_responses(
    repo: str | os.PathLike[str],
    responses: bytes | str | Mapping[str, Any],
    *,
    base: str | None = None,
    head: str | None = None,
    comparison: str | None = None,
    staged: bool = False,
    commit: str | None = None,
    anchor: str | None = None,
    clock: Callable[[], float] = time.perf_counter,
) -> dict[str, Any]:
    """``codeveto verify`` as a function: fresh intake, rules, packets, verification, report."""
    started = clock()
    args = _args(
        repo,
        base=base,
        head=head,
        comparison=comparison,
        staged=staged,
        commit=commit,
        anchor=anchor,
    )
    prepared = cli_review.prepare(args)
    result = engine.review(
        prepared.changeset, registry=prepared.registry, policy=prepared.config.policy()
    )
    return review_with_responses(prepared, result, responses, started=started, clock=clock)
