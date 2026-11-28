"""Shared helpers for the AI-layer tests: fake detectors, changesets, a fake provider.

Nothing here talks to a network or imports an AI SDK. Fake secrets are built
from fragments so the repository never holds a literal credential-shaped
string.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from codeveto.ai.packets import Packet
from codeveto.ai.providers import Outcome, ProviderUnavailable, Request, Usage
from codeveto.model import Changeset, FileChange
from codeveto.rules.base import FileContext, Hit, Registry

__all__ = [
    "BASE",
    "HEAD",
    "SECRET",
    "FakeProvider",
    "answer",
    "changeset",
    "echo_empty",
    "finding",
    "registry",
]

BASE = "1" * 40
HEAD = "2" * 40
# A fake token the fake detector recognises: "tok_" + 16 alphanumerics.
SECRET = "tok" + "_" + "Zq81" + "Xy72" + "Wv63" + "Ut54"
_TOKEN = re.compile(r"tok_[A-Za-z0-9]{16}")
_META = {"rationale": "Test detector.", "hint": "Remove it."}


def registry(*, detectors: bool = True, broken: bool = False) -> Registry:
    """A registry with fake ``secrets/*`` detectors and one ``demo`` rule.

    - ``secrets/fake-token`` marks each token with a redact span (off by
      default, which must not matter for packet redaction);
    - ``secrets/fake-blob`` hits lines containing ``BLOB-MARK`` without spans;
    - ``secrets/fake-file`` hits a whole file whose first line is ``ALL-SECRET``;
    - ``secrets/fake-broken`` raises on ``BOOM`` when ``broken``;
    - ``demo/eval-word`` (tag ``security``) hits lines containing ``eval(``.
    """
    reg = Registry()
    if detectors:

        @reg.rule(
            id="secrets/fake-token",
            severity="error",
            title="Fake token",
            default_enabled=False,
            **_META,
        )
        def token(ctx: FileContext) -> Iterator[Hit]:
            for number, text in ctx.changed_lines():
                for match in _TOKEN.finditer(str(text)):
                    start = text.column(match.start())
                    yield Hit(number, redact=((number, start, start + 20),))

        @reg.rule(id="secrets/fake-blob", severity="error", title="Fake blob", **_META)
        def blob(ctx: FileContext) -> Iterator[Hit]:
            for number, text in ctx.changed_lines():
                if "BLOB-MARK" in text:
                    yield Hit(number)

        @reg.rule(
            id="secrets/fake-file", severity="error", title="Fake file", scope="file", **_META
        )
        def whole(ctx: FileContext) -> Iterator[Hit]:
            if ctx.lines and ctx.lines[0] == "ALL-SECRET":
                yield Hit(None)

        if broken:

            @reg.rule(id="secrets/fake-broken", severity="error", title="Broken", **_META)
            def explode(ctx: FileContext) -> Iterator[Hit]:
                for _, text in ctx.changed_lines():
                    if "BOOM" in text:
                        raise RuntimeError("detector bug")
                yield from ()

    @reg.rule(id="demo/eval-word", severity="error", title="eval call", tags={"security"}, **_META)
    def eval_word(ctx: FileContext) -> Iterator[Hit]:
        for number, text in ctx.changed_lines():
            if "eval(" in text:
                yield Hit(number)

    return reg


def changeset(
    *files: FileChange, mode: str = "range", head: str | None = HEAD, snapshot: str | None = None
) -> Changeset:
    return Changeset(
        mode=mode,  # type: ignore[arg-type]
        base=BASE,
        head=head,
        merge_base=BASE if mode == "range" else None,
        anchor=BASE,
        anchor_source="base" if mode == "range" else "explicit",
        files=tuple(files),
        snapshot=snapshot,
    )


def finding(packet: Packet, side: str, line: int, /, **overrides: Any) -> dict[str, Any]:
    """A valid finding for ``(side, line)`` of ``packet`` (override any field)."""
    item = {
        "packet_id": packet.packet_id,
        "path": packet.path_for(side),
        "side": side,
        "line": line,
        "quote": packet.anchors[(side, line)],
        "category": "correctness",
        "severity": "medium",
        "title": "Off-by-one in the loop bound",
        "explanation": "The loop stops one element early, so the last item is never processed.",
        "suggestion": "Iterate up to and including the last index.",
    }
    item.update(overrides)
    return item


def answer(packet: Packet, *findings: dict[str, Any]) -> str:
    return json.dumps({"packet_id": packet.packet_id, "findings": list(findings)})


@dataclass
class FakeProvider:
    """A provider double: ``respond(request) -> Outcome`` decides each answer.

    Records every request (with the number of requests in flight when it
    arrived) and never touches the network.
    """

    respond: Callable[[Request], Outcome]
    name: str = "claude"
    model: str | None = "fake-model"
    endpoint: str | None = "api.example.invalid"
    effort: str | None = "high"
    unavailable: str | None = None
    requests: list[Request] = field(default_factory=list)
    concurrent: list[int] = field(default_factory=list)
    prepared: bool = False
    _active: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def prepare(self) -> None:
        if self.unavailable is not None:
            raise ProviderUnavailable(self.unavailable)
        self.prepared = True

    def review(self, request: Request) -> Outcome:
        with self._lock:
            self._active += 1
            self.requests.append(request)
            self.concurrent.append(self._active)
        try:
            return self.respond(request)
        finally:
            with self._lock:
                self._active -= 1


def echo_empty(usage: Usage | None = None) -> Callable[[Request], Outcome]:
    """A responder that abstains on every packet."""

    def respond(request: Request) -> Outcome:
        text = json.dumps({"packet_id": request.packet_id, "findings": []})
        return Outcome("ok", text, "fake-model", usage or Usage(100, 10, 0, 0))

    return respond
