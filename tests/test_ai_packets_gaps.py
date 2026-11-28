"""AI packet redaction guards the packet tests leave out, plus one policy message.

A secret detector that floods hits or reports a redact span outside the text
must keep the file out of every packet (``secret_scan_failed``); a hit that
spans several lines without spans hides every one of them; a secrets-pack
path helper that fails counts the path as sensitive. Nothing may reach a
packet unredacted because a detector misbehaved.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from aidata import changeset

from codeveto.ai import packets, policy
from codeveto.ai.packets import build, sensitive_path
from codeveto.ai.runner import PacketResult, Pass
from codeveto.model import FileChange
from codeveto.rules.base import FileContext, Hit, Registry

_META = {"title": "Fake", "rationale": "Test detector.", "hint": "Remove it."}
SECRETISH = "MARK-" + "s3cr3t-" + "value"


def _registry(detector: object) -> Registry:
    reg = Registry()
    reg.rule(id="secrets/fake-odd", severity="error", **_META)(detector)  # type: ignore[arg-type]
    return reg


def _text(result: packets.PacketSet) -> str:
    return "\n".join(p.message for p in result.packets)


def test_detector_flooding_hits_keeps_the_file_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(packets, "_MAX_HITS", 5)

    def flood(ctx: FileContext) -> Iterator[Hit]:
        while "MARK" in (ctx.new_text or ""):
            yield Hit(1)

    files = (
        FileChange.from_texts("a.py", None, f"x = '{SECRETISH}'\n"),
        FileChange.from_texts("b.py", None, "fine = 1\n"),
    )
    result = build(changeset(*files), registry=_registry(flood))
    assert ("a.py", "secret_scan_failed") in result.coverage
    assert [p.path for p in result.packets] == ["b.py"]
    assert SECRETISH not in _text(result)


@pytest.mark.parametrize(
    "span",
    [
        (5, 1, 3),  # a line the file does not have
        (1, 50, None),  # starts past the end of the line
        (1, 1, 99),  # ends past the end of the line
    ],
)
def test_redact_span_outside_the_text_keeps_the_file_out(span: tuple[int, int, int | None]) -> None:
    def wrong(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            if "MARK" in text:
                yield Hit(number, redact=(span,))

    files = (FileChange.from_texts("a.py", None, f"x = '{SECRETISH}'\n"),)
    result = build(changeset(*files), registry=_registry(wrong))
    assert result.coverage == (("a.py", "secret_scan_failed"),)
    assert result.packets == ()
    assert result.partial


def test_multi_line_hit_without_spans_hides_every_line() -> None:
    def block(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            if "BEGIN" in text:
                yield Hit(number, end_line=number + 2)

    text = "safe = 1\nBEGIN\nsecret-one\nsecret-two\nafter = 2\n"
    result = build(changeset(FileChange.from_texts("a.txt", None, text)), registry=_registry(block))
    (packet,) = result.packets
    marker = "[REDACTED:secrets/fake-odd]"
    assert [packet.anchors[("new", n)] for n in range(1, 6)] == [
        "safe = 1",
        marker,
        marker,
        marker,
        "after = 2",
    ]
    assert "secret-one" not in packet.message and "secret-two" not in packet.message


def test_span_hit_on_a_sensitive_file_redacts_its_value_elsewhere() -> None:
    def token(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            at = text.find(SECRETISH)
            if at >= 0:
                start = text.column(at)
                yield Hit(number, redact=((number, start, start + len(SECRETISH)),))

    files = (
        FileChange.from_texts(".env", None, f"TOKEN={SECRETISH}\n"),
        FileChange.from_texts("src/use.py", None, f"# copied {SECRETISH} here\n"),
    )
    result = build(changeset(*files), registry=_registry(token))
    assert (".env", "sensitive_path") in result.coverage
    assert [p.path for p in result.packets] == ["src/use.py"]
    assert SECRETISH not in _text(result)


def test_failing_secrets_pack_helper_counts_the_path_as_sensitive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Broken:
        @staticmethod
        def is_env_file(path: str) -> bool:
            raise RuntimeError("helper bug")

        @staticmethod
        def credential_kind(path: str) -> str | None:
            return None

    monkeypatch.setattr(packets, "_secrets_pack", lambda: Broken)
    assert sensitive_path("src/ordinary.py") is True
    monkeypatch.setattr(packets, "_secrets_pack", lambda: None)
    assert sensitive_path("src/ordinary.py") is False
    assert sensitive_path("deploy/.env") is True  # the built-in list still applies


def test_partial_pass_with_a_problem_names_it() -> None:
    run = Pass(
        status="partial",
        provider="claude",
        model="m",
        endpoint="api.example.invalid",
        effort="high",
        run_id="c" * 64,
        packets=[
            PacketResult("a" * 64, "x.py", "verified"),
            PacketResult("b" * 64, "y.py", "skipped", "deadline"),
        ],
        problem="the total deadline was reached",
        started=True,
    )
    [advisory] = policy.issues(run, blocking=False, required=True)
    assert advisory.incomplete is False
    assert advisory.message == (
        "AI pass (claude) is partial: the total deadline was reached; "
        "1 of 2 packet(s) verified (1 skipped)"
    )
    [blocking] = policy.issues(run, blocking=True, required=False)
    assert blocking.incomplete is True
