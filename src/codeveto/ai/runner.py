"""One AI pass against a provider: budgets, deadline and bounded concurrency (SPEC 9.5).

:func:`run` sends the packets of a :class:`~codeveto.ai.packets.PacketSet` in
order and verifies every answer as it arrives:

- The pass starts only when the secrets pack is registered (otherwise packets
  could carry unredacted secrets to a network provider) and the provider's
  :meth:`~codeveto.ai.providers.Provider.prepare` (SDK import, credentials,
  capability step) succeeds; otherwise it is ``failed`` and not ``started``.
- Packet 1 is sent alone, so the cacheable system prompt is written once
  before the rest go out, at most ``concurrency`` at a time.
- Budgets are reserved before a packet is sent, so the totals never exceed
  them: every request in flight holds its ``max_tokens`` against
  ``max_total_output_tokens`` and an upper bound of its input (the UTF-8
  bytes of the system prompt with the wire schema, of the packet, and a
  fixed allowance for message framing; a token is never shorter than a
  byte) against ``max_total_input_tokens``, until its usage replaces the
  reservation. A packet's ``max_tokens`` is ``max_output_tokens``, lowered to
  the output budget left after usage and reservations; a packet is
  ``skipped`` (``input token budget``, ``output token budget``) when its
  reservation does not fit, when less than :data:`MIN_OUTPUT_TOKENS` of
  output would be left, once the deadline has passed, or after an abort. A
  request's timeout is 180 s or the time left before the deadline. Requests
  still in flight at the deadline are abandoned (``error``, ``deadline``) and
  keep their reservations: worker threads are daemons, so a hung request
  never keeps the process alive.
- Outcomes map to packet statuses: an answer that verifies (even with every
  finding rejected) is ``verified``; an unusable answer, an error, an
  unexpected stop or an abort is ``error``; ``truncated`` and ``refused`` keep
  their names. An ``abort`` stops the pass: the remaining packets are skipped,
  and when no packet had verified yet the pass counts as not ``started`` (the
  AI was unavailable, like a failed capability step).
- Usage adds up every outcome's counters. The pass is ``complete`` when every
  packet verified and nothing was left out for a non-deliberate reason,
  ``failed`` when no packet verified, else ``partial``.
"""

from __future__ import annotations

import queue
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from codeveto.ai import prompt
from codeveto.ai.packets import Packet, PacketSet
from codeveto.ai.providers import Outcome, Provider, ProviderUnavailable, Request, Usage
from codeveto.ai.verify import Rejection, Verified, Verifier

__all__ = [
    "FRAMING_TOKENS",
    "MIN_OUTPUT_TOKENS",
    "NO_REDACTION",
    "REQUEST_TIMEOUT_S",
    "PacketResult",
    "Pass",
    "failed_to_start",
    "pass_status",
    "run",
]

REQUEST_TIMEOUT_S = 180.0
FRAMING_TOKENS = 512
"""Input allowance per request for roles, message framing and structured-output setup."""
MIN_OUTPUT_TOKENS = 1024
"""A packet is not sent with less output room than this (``output token budget``)."""
NO_REDACTION = (
    "the secrets pack is not installed, so packets could not be redacted; "
    "no code was sent to the provider"
)


@dataclass(frozen=True, slots=True)
class PacketResult:
    packet_id: str
    path: str
    status: str  # verified | refused | truncated | error | skipped
    reason: str | None = None
    served_model: str | None = None


@dataclass(slots=True)
class Pass:
    """The outcome of one AI pass (network provider or harness)."""

    status: str
    provider: str
    model: str | None
    endpoint: str | None
    effort: str | None
    run_id: str | None
    packets: list[PacketResult] = field(default_factory=list)
    coverage: list[tuple[str, str]] = field(default_factory=list)
    gaps: list[tuple[str, str]] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    verified: list[Verified] = field(default_factory=list)
    rejections: list[Rejection] = field(default_factory=list)
    problem: str | None = None
    started: bool = True


def pass_status(results: list[PacketResult], packets: PacketSet) -> str:
    """``complete``, ``partial`` or ``failed`` for the packet results of a pass."""
    verified = sum(1 for r in results if r.status == "verified")
    if packets.packets and verified == 0:
        return "failed"
    if verified < len(packets.packets) or packets.partial:
        return "partial"
    return "complete"


def failed_to_start(
    packets: PacketSet,
    problem: str,
    *,
    provider: str,
    model: str | None = None,
    endpoint: str | None = None,
    effort: str | None = None,
) -> Pass:
    """A pass that could not start: every packet ``skipped``, status ``failed``."""
    return Pass(
        status="failed",
        provider=provider,
        model=model,
        endpoint=endpoint,
        effort=effort,
        run_id=packets.run_id,
        packets=[
            PacketResult(p.packet_id, p.path, "skipped", "the AI pass did not start")
            for p in packets.packets
        ],
        coverage=list(packets.coverage),
        gaps=list(packets.gaps),
        problem=problem,
        started=False,
    )


class _Settings:
    """The budget fields the runner reads from ``AISettings`` (or a test double)."""

    def __init__(self, settings: object) -> None:
        self.max_output_tokens = int(getattr(settings, "max_output_tokens", 32_000))
        total_in = getattr(settings, "max_total_input_tokens", None)
        total_out = getattr(settings, "max_total_output_tokens", None)
        self.max_total_input = None if total_in is None else int(total_in)
        self.max_total_output = None if total_out is None else int(total_out)
        self.deadline_s = float(getattr(settings, "deadline_s", 600.0))
        self.concurrency = max(1, int(getattr(settings, "concurrency", 4)))


def run(
    provider: Provider,
    packets: PacketSet,
    settings: object,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Pass:
    """Run one pass (see the module docstring)."""
    budget = _Settings(settings)
    if packets.packets and not packets.redaction:
        return failed_to_start(packets, NO_REDACTION, provider=provider.name, model=provider.model)
    if packets.packets:
        try:
            provider.prepare()
        except ProviderUnavailable as exc:
            return failed_to_start(
                packets,
                str(exc),
                provider=provider.name,
                model=provider.model,
                endpoint=provider.endpoint,
            )
    result = Pass(
        status="complete",
        provider=provider.name,
        model=provider.model,
        endpoint=provider.endpoint,
        effort=provider.effort,
        run_id=packets.run_id,
        coverage=list(packets.coverage),
        gaps=list(packets.gaps),
    )
    verifier = Verifier(secrets=packets.secrets)
    deadline = clock() + budget.deadline_s
    done: dict[int, PacketResult] = {}
    pending: deque[tuple[int, Packet]] = deque(enumerate(packets.packets))
    inflight: dict[int, tuple[Packet, tuple[int, int]]] = {}
    answers: queue.Queue[tuple[int, Outcome]] = queue.Queue()
    aborted: list[str] = []
    first = True

    def worker(index: int, request: Request) -> None:
        try:
            outcome = provider.review(request)
        except Exception as exc:  # an adapter bug fails its packet, never the process
            outcome = Outcome("error", reason=f"the provider failed ({type(exc).__name__})")
        answers.put((index, outcome))

    reserved = {"input": 0, "output": 0}
    prompt_bytes = len(prompt.system_prompt(embed_schema=True).encode("utf-8"))

    def input_bound(packet: Packet) -> int:
        return prompt_bytes + len(packet.message.encode("utf-8")) + FRAMING_TOKENS

    def skip_reason(packet: Packet) -> str | None:
        if aborted:
            return "the AI pass was aborted"
        if clock() >= deadline:
            return "deadline"
        if budget.max_total_input is not None and (
            result.usage.total_input + reserved["input"] + input_bound(packet)
            > budget.max_total_input
        ):
            return "input token budget"
        if budget.max_total_output is not None and (
            budget.max_total_output - result.usage.output_tokens - reserved["output"]
            < MIN_OUTPUT_TOKENS
        ):
            return "output token budget"
        return None

    def send(index: int, packet: Packet) -> None:
        reason = skip_reason(packet)
        if reason is not None:
            done[index] = PacketResult(packet.packet_id, packet.path, "skipped", reason)
            return
        max_tokens = budget.max_output_tokens
        if budget.max_total_output is not None:
            room = budget.max_total_output - result.usage.output_tokens - reserved["output"]
            max_tokens = min(max_tokens, room)
        timeout = max(1.0, min(REQUEST_TIMEOUT_S, deadline - clock()))
        request = Request(packet.packet_id, packet.message, max_tokens, timeout)
        holds = (input_bound(packet), max_tokens)
        reserved["input"] += holds[0]
        reserved["output"] += holds[1]
        inflight[index] = (packet, holds)
        threading.Thread(target=worker, args=(index, request), daemon=True).start()

    while pending or inflight:
        limit = 1 if first else budget.concurrency
        while pending and len(inflight) < limit:
            send(*pending.popleft())
        if not inflight:
            continue
        try:
            index, outcome = answers.get(timeout=max(0.0, deadline - clock()))
        except queue.Empty:
            if clock() < deadline:
                continue
            for index, (packet, _) in sorted(inflight.items()):
                done[index] = PacketResult(packet.packet_id, packet.path, "error", "deadline")
            inflight.clear()
            continue
        first = False
        packet, (held_input, held_output) = inflight.pop(index)
        reserved["input"] -= held_input
        reserved["output"] -= held_output
        result.usage = result.usage + outcome.usage
        done[index] = _handle(packet, outcome, verifier, result, aborted)
    result.packets = [done[i] for i in sorted(done)]
    result.status = pass_status(result.packets, packets)
    if aborted:
        result.problem = aborted[0]
        # Rejected credentials, an unknown model or a rejected request before any
        # packet verified: the AI was unavailable, as if the capability step failed.
        result.started = any(r.status == "verified" for r in result.packets)
    return result


def _handle(
    packet: Packet, outcome: Outcome, verifier: Verifier, result: Pass, aborted: list[str]
) -> PacketResult:
    served = outcome.served_model

    def packet_result(status: str, reason: str | None) -> PacketResult:
        return PacketResult(packet.packet_id, packet.path, status, reason, served)

    if outcome.status == "ok":
        verified, rejections, error = verifier.response(packet, outcome.text or "")
        result.verified += verified
        result.rejections += rejections
        if error is not None:
            return packet_result("error", f"the response was rejected ({error})")
        return packet_result("verified", None)
    if outcome.status in ("truncated", "refused"):
        return packet_result(outcome.status, outcome.reason)
    if outcome.status == "abort":
        aborted.append(outcome.reason or "the provider aborted the pass")
    return packet_result("error", outcome.reason or outcome.status)
