"""Secret redaction for findings (SPEC 5.3, 5.6).

A rule marks secret text with ``Hit.redact`` spans ``(line, start_col,
end_col)``: 1-based columns on the hit's side, ``end_col`` exclusive, ``None``
meaning to the end of the line. The engine resolves every span to the secret
substring it covers (:func:`secret_values`) and, before any finding leaves the
engine, replaces

- each span on a snippet's own line, by column (:func:`redact_line`), and
- every occurrence of every secret substring in snippets, messages and
  evidence (:func:`redact_text`), so a secret quoted by a message or seen by
  another rule on another line is hidden too.

Redacted text becomes :data:`MARKER`, which does not reveal the length of
what it replaces. Occurrences are found one secret at a time, overlapping
ones included, and merged before replacing, so a marker never contains part
of a secret and never gets redacted itself.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from codeveto.rules.base import RedactSpan

__all__ = ["MARKER", "SpanError", "redact_line", "redact_text", "secret_values"]

MARKER = "[redacted]"


class SpanError(ValueError):
    """A redact span does not lie inside the text it refers to."""


def _span_range(span: RedactSpan, text: str) -> tuple[int, int]:
    _, start, end = span
    stop = len(text) + 1 if end is None else end
    if start > len(text) + 1 or stop > len(text) + 1:
        raise SpanError("redact span runs past the end of its line")
    return start - 1, stop - 1


def secret_values(lines: Sequence[str], spans: Iterable[RedactSpan]) -> tuple[str, ...]:
    """The non-empty substrings the ``spans`` cover in ``lines`` (``lines[n - 1]`` is line ``n``).

    Raises :class:`SpanError` when a span names a line or column outside
    ``lines``, so a wrong span can never leave its secret unredacted silently.
    """
    values: list[str] = []
    for span in spans:
        line = span[0]
        if line > len(lines):
            raise SpanError("redact span names a line past the end of the file")
        text = lines[line - 1]
        lo, hi = _span_range(span, text)
        if hi > lo:
            values.append(text[lo:hi])
    return tuple(dict.fromkeys(values))


def _occurrences(text: str, secrets: Iterable[str]) -> list[tuple[int, int]]:
    found: list[tuple[int, int]] = []
    for secret in secrets:
        if not secret:
            continue
        at = text.find(secret)
        while at >= 0:
            found.append((at, at + len(secret)))
            at = text.find(secret, at + 1)
    return found


def _replace(text: str, ranges: list[tuple[int, int]]) -> str:
    if not ranges:
        return text
    ranges.sort()
    out: list[str] = []
    pos = 0
    cur_lo, cur_hi = ranges[0]
    for lo, hi in ranges[1:]:
        if lo <= cur_hi:
            cur_hi = max(cur_hi, hi)
            continue
        out.append(text[pos:cur_lo])
        out.append(MARKER)
        pos = cur_hi
        cur_lo, cur_hi = lo, hi
    out.append(text[pos:cur_lo])
    out.append(MARKER)
    out.append(text[cur_hi:])
    return "".join(out)


def redact_text(text: str | None, secrets: Iterable[str]) -> str | None:
    """``text`` with every occurrence of every secret replaced by :data:`MARKER`."""
    if not text:
        return text
    return _replace(text, _occurrences(text, secrets))


def redact_line(
    text: str, line: int, spans: Iterable[RedactSpan], secrets: Iterable[str] = ()
) -> str:
    """Line ``line`` of a file with its own spans and every known secret redacted.

    Spans on other lines are ignored here (their substrings still count when
    they are among ``secrets``). Raises :class:`SpanError` for a span that runs
    past the end of ``text``.
    """
    ranges = [_span_range(span, text) for span in spans if span[0] == line]
    ranges = [(lo, hi) for lo, hi in ranges if hi > lo]
    ranges.extend(_occurrences(text, secrets))
    return _replace(text, ranges)
