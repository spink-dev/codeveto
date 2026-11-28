"""Verification of AI responses against the packets they answer (SPEC 9.3).

Nothing a model (or a harness's agent) returns is trusted. A response is
parsed strictly (:func:`parse`: size cap, no duplicate keys, no NaN or
Infinity, no oversized integers), its envelope is validated against the wire
schema with :mod:`codeveto.schema`, and then every finding is checked in this
order; the first failure is its rejection reason:

1. ``schema``: the finding fails the wire schema's finding object, its
   ``line`` is not an ``int`` (``type(x) is int``) or is below 1.
2. ``bounds``: after cleaning (control and format characters replaced,
   whitespace collapsed, secrets redacted), an empty or over-long ``title``
   (120 characters), ``explanation`` or ``suggestion`` (600); findings beyond
   the eighth of a packet are rejected together as one ``bounds`` rejection.
3. ``unknown_packet``: the finding names another packet than the response.
4. ``path_mismatch``: the path is not the packet's path for that side.
5. ``line_not_changed``: the line is not one of the packet's own changed
   lines on that side.
6. ``trivial_anchor``: the cited line has fewer than 3 alphanumeric
   characters.
7. ``quote_mismatch``: after NFC normalization, removal of Cf characters and
   stripping ASCII spaces and tabs at both ends, the quote does not equal the
   **redacted** packet text of that line.
8. ``url_in_text``: title, explanation or suggestion contains ``://``,
   ``www.``, ``javascript:``, ``data:``/``mailto:``/``vbscript:`` URLs (after
   any non-alphanumeric character, ``_`` included), a protocol-relative
   ``//host.tld``, a Markdown link to a URL or path, an image or an HTML link,
   also once format characters are removed and NFKC is applied.
9. ``duplicate``: a verified finding already has the same ``(path, side,
   line, category)``.

A verified finding's prose has control and format characters replaced by
spaces and every known secret value redacted (:func:`codeveto.redact.redact_text`).
Response-level problems (unparseable, too large, bad envelope) reject the
response as a whole (``schema`` or ``bounds``); a response for an unknown or
stale packet is ``unknown_packet`` or ``stale_run``. Rejection details are
written by CodeVeto (counts and numbers), never copied from the response.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from codeveto import jsonsafe, redact, schema
from codeveto.ai import prompt
from codeveto.ai.packets import Packet

__all__ = [
    "REASONS",
    "Rejection",
    "ResponseError",
    "Verified",
    "Verifier",
    "normalize_quote",
    "parse",
    "safe_id",
    "trivial",
]

REASONS: tuple[str, ...] = (
    "unknown_packet",
    "stale_run",
    "path_mismatch",
    "line_not_changed",
    "quote_mismatch",
    "trivial_anchor",
    "schema",
    "bounds",
    "url_in_text",
    "duplicate",
)
"""The fixed ``ai.rejections[].reason`` enum (SPEC 9.3)."""

_MIN_ALNUM = 3
_URL = re.compile(
    r"://"  # any scheme, wherever it starts (a GFM autolink after "_" too)
    r"|(?<![a-z0-9])www\."  # www. after anything but a letter or digit
    r"|(?<![a-z0-9])javascript:"
    r"|(?<![a-z0-9])(?:data|mailto|vbscript):\S"
    # protocol-relative //host.tld; a dot only when a label follows, so no nested repeat
    r"|(?<![a-z0-9:/])//[a-z0-9\-]+\.[a-z0-9\-](?:[a-z0-9\-]|\.(?=[a-z0-9\-]))*"
    r"|!\["  # Markdown image
    r"|\]\(\s*(?:[a-z][a-z0-9+.\-]{0,30}:|/|#|\.{1,2}/)"  # Markdown link to a URL or path
    r"|<\s*(?:a\s+href|img\s)",  # HTML link or image
    re.IGNORECASE,
)
_UNSAFE = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class ResponseError(ValueError):
    """A response that cannot be used at all; ``reason`` is ``schema`` or ``bounds``."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ResponseError("schema", "the JSON has a duplicate key")
        result[key] = value
    return result


def _no_constant(name: str) -> object:
    raise ResponseError("schema", "the JSON has NaN or Infinity")


def parse(raw: str | bytes, *, limit: int = prompt.MAX_RESPONSE_BYTES) -> object:
    """Strict JSON: at most ``limit`` UTF-8 bytes, no duplicate keys, no NaN/Infinity."""
    data = raw.encode("utf-8", "surrogatepass") if isinstance(raw, str) else bytes(raw)
    if len(data) > limit:
        raise ResponseError("bounds", f"the response is larger than {limit // 1024} KiB")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ResponseError("schema", "the response is not UTF-8") from None
    try:
        return jsonsafe.loads(
            text.removeprefix("\N{ZERO WIDTH NO-BREAK SPACE}"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
        )
    except ResponseError:
        raise
    except (ValueError, RecursionError):
        raise ResponseError("schema", "the response is not valid JSON") from None


def normalize_quote(text: str) -> str:
    """NFC, Cf characters removed, ASCII spaces and tabs stripped at both ends."""
    nfc = unicodedata.normalize("NFC", text)
    kept = "".join(c for c in nfc if unicodedata.category(c) != "Cf")
    return kept.strip(" \t")


def trivial(text: str) -> bool:
    """Has the line fewer than 3 alphanumeric characters (``trivial_anchor``)?"""
    count = 0
    for char in normalize_quote(text):
        if char.isalnum():
            count += 1
            if count >= _MIN_ALNUM:
                return False
    return True


def _without_cf(text: str) -> str:
    """``text`` without format characters (a URL split by zero-width characters shows)."""
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def _has_link(text: str) -> bool:
    """A URL, link or image in ``text``, also once format characters are gone and NFKC applied."""
    bare = _without_cf(text)
    return any(_URL.search(v) for v in (text, bare, unicodedata.normalize("NFKC", bare)))


def _plain(text: str) -> str:
    """Control and format characters as spaces, whitespace runs collapsed."""
    return " ".join("".join(" " if unicodedata.category(c) in _UNSAFE else c for c in text).split())


def _clean(text: str, secrets: Sequence[str]) -> str:
    return (redact.redact_text(_plain(text), secrets) or "").strip()


@dataclass(frozen=True, slots=True)
class Rejection:
    packet_id: str
    reason: str
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class Verified:
    """A finding that passed every check; prose is cleaned and redacted."""

    packet_id: str
    path: str
    old_path: str | None
    file_class: str
    side: str
    line: int
    text: str  # the redacted packet text of the cited line
    category: str
    severity: str
    title: str
    explanation: str
    suggestion: str


class Verifier:
    """Checks responses for one run; keeps the duplicate keys across packets.

    ``secrets`` are the raw secret values the packets redacted; they are
    redacted from AI prose too.
    """

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        self.secrets = tuple(secrets)
        self.seen: set[tuple[str, str, int, str]] = set()
        wire = prompt.wire_schema()
        self._finding_schema: dict[str, Any] = wire["properties"]["findings"]["items"]
        self._envelope_schema: dict[str, Any] = {
            **wire,
            "properties": {**wire["properties"], "findings": {"type": "array"}},
        }

    def envelope(self, value: object) -> tuple[str, list[object]]:
        """``(packet_id, findings)`` of a response object, or :class:`ResponseError`."""
        if not isinstance(value, Mapping) or schema.validate(value, self._envelope_schema):
            raise ResponseError("schema", "the response does not match the wire schema")
        return value["packet_id"], list(value["findings"])

    def check(
        self, packet: Packet, findings: Sequence[object]
    ) -> tuple[list[Verified], list[Rejection]]:
        """Verify the findings of one response to ``packet``."""
        verified: list[Verified] = []
        rejections: list[Rejection] = []
        pid = packet.packet_id
        limit = prompt.MAX_FINDINGS_PER_PACKET
        for index, item in enumerate(findings[:limit], 1):
            outcome = self._one(packet, item, index)
            if isinstance(outcome, Rejection):
                rejections.append(outcome)
            else:
                verified.append(outcome)
        extra = len(findings) - limit
        if extra > 0:
            rejections.append(
                Rejection(pid, "bounds", f"{extra} finding(s) beyond the {limit}-finding limit")
            )
        return verified, rejections

    def _one(self, packet: Packet, item: object, index: int) -> Verified | Rejection:
        pid = packet.packet_id

        def reject(reason: str, detail: str) -> Rejection:
            return Rejection(pid, reason, f"finding {index}: {detail}")

        if not isinstance(item, Mapping) or schema.validate(item, self._finding_schema):
            return reject("schema", "does not match the wire schema")
        line = item["line"]
        if type(line) is not int or line < 1:
            return reject("schema", "line must be an integer of at least 1")
        title, explanation, suggestion = item["title"], item["explanation"], item["suggestion"]
        cleaned = {
            name: _clean(item[name], self.secrets)
            for name in ("title", "explanation", "suggestion")
        }
        for name, cap in (
            ("title", prompt.MAX_TITLE_CHARS),
            ("explanation", prompt.MAX_EXPLANATION_CHARS),
            ("suggestion", prompt.MAX_SUGGESTION_CHARS),
        ):
            if not 1 <= len(cleaned[name]) <= cap:
                return reject("bounds", f"{name} must have 1 to {cap} characters")
        if item["packet_id"] != pid:
            return reject("unknown_packet", "names a different packet")
        side = item["side"]
        if item["path"] != packet.path_for(side):
            return reject("path_mismatch", f"the path is not this packet's {side}-side path")
        text = packet.anchors.get((side, line))
        if text is None:
            return reject("line_not_changed", f"{side} line {line} is not a changed line here")
        if trivial(text):
            return reject("trivial_anchor", f"{side} line {line} has too little content to cite")
        if normalize_quote(item["quote"]) != normalize_quote(text):
            return reject("quote_mismatch", f"the quote does not match {side} line {line}")
        if any(_has_link(v) for v in (title, explanation, suggestion)):
            return reject("url_in_text", "the text contains a URL, link or image")
        category = item["category"]
        key = (packet.path, side, line, category)
        if key in self.seen:
            return reject("duplicate", f"{side} line {line} already has a {category} finding")
        self.seen.add(key)
        return Verified(
            packet_id=pid,
            path=packet.path,
            old_path=packet.old_path,
            file_class=packet.file_class,
            side=side,
            line=line,
            text=text,
            category=category,
            severity=item["severity"],
            title=cleaned["title"],
            explanation=cleaned["explanation"],
            suggestion=cleaned["suggestion"],
        )

    def response(
        self, packet: Packet, raw: str | bytes
    ) -> tuple[list[Verified], list[Rejection], str | None]:
        """Verify one provider response (text) to ``packet``.

        Returns ``(verified, rejections, error)``; ``error`` is set (and the
        response rejected as a whole) when the response could not be used.
        """
        try:
            value = parse(raw)
            packet_id, findings = self.envelope(value)
        except ResponseError as exc:
            return [], [Rejection(packet.packet_id, exc.reason, exc.detail)], exc.reason
        if packet_id != packet.packet_id:
            detail = "the response names a different packet"
            return [], [Rejection(packet.packet_id, "unknown_packet", detail)], "unknown_packet"
        verified, rejections = self.check(packet, findings)
        return verified, rejections, None


def safe_id(value: object) -> str:
    """A packet ID fit for a rejection record: the value when it looks like one, else a label."""
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
        return value
    return "(invalid)"
