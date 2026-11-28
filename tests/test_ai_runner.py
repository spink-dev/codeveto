"""Running a pass (SPEC 9.5): packet 1 alone, bounded concurrency, deadline, budgets, outcomes."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest
from aidata import FakeProvider, answer, changeset, echo_empty, finding, registry

from codeveto.ai import prompt, runner
from codeveto.ai.packets import PacketSet, build
from codeveto.ai.providers import Outcome, Request, Usage
from codeveto.config import AISettings
from codeveto.model import FileChange


def packet_set(count: int, **kw: object) -> PacketSet:
    files = tuple(
        FileChange.from_texts(f"src/m{i:02}.py", None, f"value_{i} = compute({i})\n")
        for i in range(count)
    )
    return build(changeset(*files), registry=kw.pop("reg", registry()), **kw)  # type: ignore[arg-type]


def settings(**kw: object) -> AISettings:
    return AISettings(enabled=True, provider="claude", **kw)  # type: ignore[arg-type]


class Clock:
    """A fake monotonic clock that providers can advance."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.lock = threading.Lock()

    def __call__(self) -> float:
        with self.lock:
            return self.now

    def advance(self, seconds: float) -> None:
        with self.lock:
            self.now += seconds


@pytest.fixture
def release() -> Iterator[threading.Event]:
    event = threading.Event()
    yield event
    event.set()  # let abandoned worker threads finish


def test_all_abstentions_complete_and_usage_adds_up() -> None:
    packets = packet_set(5)
    provider = FakeProvider(echo_empty(Usage(100, 10, 5, 1)))
    result = runner.run(provider, packets, settings())
    assert provider.prepared
    assert result.status == "complete" and result.problem is None and result.started
    assert [p.status for p in result.packets] == ["verified"] * 5
    assert [p.packet_id for p in result.packets] == [p.packet_id for p in packets.packets]
    assert all(p.served_model == "fake-model" for p in result.packets)
    assert result.usage == Usage(500, 50, 25, 5)
    assert (result.provider, result.model, result.endpoint, result.effort) == (
        "claude",
        "fake-model",
        "api.example.invalid",
        "high",
    )
    assert result.run_id == packets.run_id
    assert all(r.max_tokens == 32000 and r.timeout == 180.0 for r in provider.requests)


def test_packet_one_goes_alone_then_concurrency_is_bounded() -> None:
    packets = packet_set(10)  # packet 1, then three full groups of three
    seen_first: list[int] = []
    group = threading.Barrier(3, timeout=10)

    def respond(request: Request) -> Outcome:
        if request.packet_id == packets.packets[0].packet_id:
            time.sleep(0.05)
            seen_first.append(len(provider.requests))
        else:
            group.wait()  # proves three requests are in flight together
        return echo_empty()(request)

    provider = FakeProvider(respond)
    result = runner.run(provider, packets, settings(concurrency=3))
    assert result.status == "complete"
    assert provider.requests[0].packet_id == packets.packets[0].packet_id
    assert seen_first == [1]  # nothing else was sent while packet 1 was in flight
    assert max(provider.concurrent) == 3


def test_deadline_skips_packets_not_yet_sent() -> None:
    clock = Clock()

    def respond(request: Request) -> Outcome:
        clock.advance(400)
        return echo_empty()(request)

    provider = FakeProvider(respond)
    result = runner.run(provider, packet_set(4), settings(concurrency=1), clock=clock)
    assert [(p.status, p.reason) for p in result.packets] == [
        ("verified", None),
        ("verified", None),
        ("skipped", "deadline"),
        ("skipped", "deadline"),
    ]
    assert result.status == "partial"
    assert provider.requests[1].timeout == pytest.approx(180.0)


def test_request_timeout_shrinks_to_the_deadline() -> None:
    clock = Clock()

    def respond(request: Request) -> Outcome:
        clock.advance(550)
        return echo_empty()(request)

    provider = FakeProvider(respond)
    runner.run(provider, packet_set(2), settings(concurrency=1), clock=clock)
    assert [r.timeout for r in provider.requests] == [180.0, 50.0]


def test_requests_in_flight_at_the_deadline_are_abandoned(release: threading.Event) -> None:
    packets = packet_set(3)

    def respond(request: Request) -> Outcome:
        if request.packet_id != packets.packets[0].packet_id:
            release.wait(30)
        return echo_empty()(request)

    started = time.monotonic()
    result = runner.run(FakeProvider(respond), packets, settings(deadline_s=0.3, concurrency=4))
    assert time.monotonic() - started < 5
    assert [(p.status, p.reason) for p in result.packets] == [
        ("verified", None),
        ("error", "deadline"),
        ("error", "deadline"),
    ]
    assert result.status == "partial"


def bound(packet: Any) -> int:
    system = prompt.system_prompt(embed_schema=True).encode("utf-8")
    return len(system) + len(packet.message.encode("utf-8")) + runner.FRAMING_TOKENS


def test_input_token_budget_reserves_an_upper_bound() -> None:
    packets = packet_set(3)
    by_id = {p.packet_id: p for p in packets.packets}

    def respond(request: Request) -> Outcome:  # input usage at its upper bound
        return echo_empty(Usage(bound(by_id[request.packet_id]), 10, 0, 0))(request)

    budget = bound(packets.packets[0]) + bound(packets.packets[1]) + 10
    result = runner.run(
        FakeProvider(respond), packets, settings(concurrency=1, max_total_input_tokens=budget)
    )
    assert [(p.status, p.reason) for p in result.packets] == [
        ("verified", None),
        ("verified", None),
        ("skipped", "input token budget"),
    ]
    assert result.usage.total_input <= budget
    tight = runner.run(
        FakeProvider(respond),
        packets,
        settings(concurrency=1, max_total_input_tokens=bound(packets.packets[0]) - 1),
    )
    assert [p.reason for p in tight.packets] == ["input token budget"] * 3


def test_output_token_budget_lowers_max_tokens_then_stops() -> None:
    provider = FakeProvider(echo_empty(Usage(10, 1000, 0, 0)))
    result = runner.run(
        provider, packet_set(3), settings(concurrency=1, max_total_output_tokens=2100)
    )
    assert [r.max_tokens for r in provider.requests] == [2100, 1100]
    assert result.packets[2].reason == "output token budget"


def test_max_output_tokens_is_the_per_packet_cap() -> None:
    provider = FakeProvider(echo_empty())
    runner.run(provider, packet_set(2), settings(max_output_tokens=4000))
    assert {r.max_tokens for r in provider.requests} == {4000}


@pytest.mark.parametrize(
    ("outcome", "status", "reason"),
    [
        (Outcome("truncated", reason="max_tokens"), "truncated", "max_tokens"),
        (Outcome("refused", reason="refusal (cyber)"), "refused", "refusal (cyber)"),
        (
            Outcome("unexpected_stop", reason="stop_reason pause_turn"),
            "error",
            "stop_reason pause_turn",
        ),
        (Outcome("error", reason="rate limited (HTTP 429)"), "error", "rate limited (HTTP 429)"),
        (Outcome("ok", "not json"), "error", "the response was rejected (schema)"),
    ],
)
def test_outcomes_map_to_packet_statuses(outcome: Outcome, status: str, reason: str) -> None:
    packets = packet_set(2)

    def respond(request: Request) -> Outcome:
        if request.packet_id == packets.packets[1].packet_id:
            return outcome
        return echo_empty()(request)

    result = runner.run(FakeProvider(respond), packets, settings())
    assert (result.packets[1].status, result.packets[1].reason) == (status, reason)
    assert result.status == "partial"


def test_findings_are_verified_as_answers_arrive() -> None:
    packets = packet_set(2)
    by_id = {p.packet_id: p for p in packets.packets}

    def respond(request: Request) -> Outcome:
        packet = by_id[request.packet_id]
        good = finding(packet, "new", 1)
        bad = finding(packet, "new", 1, quote="something else", category="testing")
        return Outcome("ok", answer(packet, good, bad), "m", Usage())

    result = runner.run(FakeProvider(respond), packets, settings())
    assert result.status == "complete"
    assert len(result.verified) == 2
    assert [r.reason for r in result.rejections] == ["quote_mismatch", "quote_mismatch"]


def test_an_abort_on_packet_one_stops_the_pass() -> None:
    provider = FakeProvider(lambda r: Outcome("abort", reason="refused the credentials (HTTP 401)"))
    result = runner.run(provider, packet_set(4), settings())
    assert len(provider.requests) == 1
    assert result.status == "failed" and result.problem == "refused the credentials (HTTP 401)"
    assert [p.status for p in result.packets] == ["error", "skipped", "skipped", "skipped"]
    assert result.packets[1].reason == "the AI pass was aborted"
    assert not result.started  # the AI was unavailable, like a failed capability step


def test_an_abort_later_makes_the_pass_partial() -> None:
    packets = packet_set(4)

    def respond(request: Request) -> Outcome:
        if request.packet_id == packets.packets[1].packet_id:
            return Outcome("abort", reason="the Anthropic API rejected the request (HTTP 400)")
        return echo_empty()(request)

    result = runner.run(FakeProvider(respond), packets, settings(concurrency=1))
    assert result.status == "partial" and result.problem is not None and result.started
    assert [p.status for p in result.packets] == ["verified", "error", "skipped", "skipped"]


def test_a_provider_bug_fails_only_its_packet() -> None:
    packets = packet_set(2)

    def respond(request: Request) -> Outcome:
        if request.packet_id == packets.packets[1].packet_id:
            raise KeyError("bug")
        return echo_empty()(request)

    result = runner.run(FakeProvider(respond), packets, settings())
    assert result.packets[1].status == "error"
    assert result.packets[1].reason == "the provider failed (KeyError)"


def test_a_pass_that_cannot_start() -> None:
    packets = packet_set(2)
    provider = FakeProvider(echo_empty(), unavailable="install codeveto[claude]")
    result = runner.run(provider, packets, settings())
    assert not result.started and result.status == "failed"
    assert result.problem == "install codeveto[claude]"
    assert [(p.status, p.reason) for p in result.packets] == [
        ("skipped", "the AI pass did not start")
    ] * 2
    assert provider.requests == []


def test_no_code_leaves_without_the_secrets_pack() -> None:
    packets = packet_set(2, reg=registry(detectors=False))
    provider = FakeProvider(echo_empty())
    result = runner.run(provider, packets, settings())
    assert not result.started and result.problem == runner.NO_REDACTION
    assert not provider.prepared and provider.requests == []


def test_nothing_to_review_needs_no_provider() -> None:
    provider = FakeProvider(echo_empty(), unavailable="would fail")
    result = runner.run(provider, packet_set(0), settings())
    assert result.status == "complete" and result.started and not provider.requests


def test_coverage_gaps_make_an_otherwise_clean_pass_partial() -> None:
    packets = packet_set(3, max_packets=2)
    result = runner.run(FakeProvider(echo_empty()), packets, settings())
    assert [p.status for p in result.packets] == ["verified", "verified"]
    assert result.status == "partial"
    assert ("src/m02.py", "max_packets") in result.coverage


def test_every_answer_is_verified_against_its_own_packet() -> None:
    packets = packet_set(2)
    other = packets.packets[1]

    def respond(request: Request) -> Outcome:
        # Every answer claims the second packet: only that packet's own answer verifies.
        return Outcome("ok", json.dumps({"packet_id": other.packet_id, "findings": []}))

    result = runner.run(FakeProvider(respond), packets, settings(concurrency=1))
    assert [p.status for p in result.packets] == ["error", "verified"]
    assert result.rejections[0].reason == "unknown_packet"


def test_budgets_hold_even_when_every_request_uses_its_whole_allowance() -> None:
    """Review reproduction prov.py: concurrent requests that each spend all they may."""
    packets = packet_set(10)
    total_in = sum(bound(p) for p in packets.packets[:5])

    def respond(request: Request) -> Outcome:
        time.sleep(0.02)
        packet = next(p for p in packets.packets if p.packet_id == request.packet_id)
        used = Usage(bound(packet), request.max_tokens, 0, 0)  # the worst case
        return Outcome(
            "ok", json.dumps({"packet_id": request.packet_id, "findings": []}), "m", used
        )

    provider = FakeProvider(respond)
    result = runner.run(
        provider,
        packets,
        settings(
            concurrency=4,
            max_output_tokens=32000,
            max_total_output_tokens=40000,
            max_total_input_tokens=total_in,
        ),
    )
    assert result.usage.output_tokens <= 40000
    assert result.usage.total_input <= total_in
    assert [r.max_tokens for r in provider.requests][:2] == [32000, 8000]
    assert {p.reason for p in result.packets if p.status == "skipped"} <= {
        "output token budget",
        "input token budget",
    }
