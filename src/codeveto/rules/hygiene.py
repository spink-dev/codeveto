"""Hygiene pack (SPEC 6.1): conflict markers and other leftovers."""

from __future__ import annotations

import bisect
from collections.abc import Iterator

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, rule

_START = "<<<<<<<"
_BASE = "|||||||"
_SEPARATOR = "======="
_END = ">>>>>>>"


def _marker(line: str) -> str | None:
    """The conflict marker ``line`` starts with, if any.

    ``<<<<<<<``, ``|||||||`` and ``>>>>>>>`` are exactly seven characters
    followed by a space, a tab or the end of the line (Git appends a label);
    ``=======`` stands alone apart from trailing whitespace.
    """
    head = line[:7]
    if head in (_START, _BASE, _END):
        rest = line[7:8]
        return head if rest in ("", " ", "\t", "\r") else None
    if head == _SEPARATOR and not line[7:].strip():
        return head
    return None


def _fence(line: str) -> tuple[str, int] | None:
    """``(char, length)`` of a Markdown code fence line (up to three spaces of indent)."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or stripped[:3] not in ("```", "~~~"):
        return None
    char = stripped[0]
    length = len(stripped) - len(stripped.lstrip(char))
    if char == "`" and "`" in stripped[length:]:
        return None  # an info string may not contain backticks
    return char, length


def _fenced_lines(lines: tuple[str, ...]) -> frozenset[int]:
    """Line numbers inside Markdown fenced code blocks, fences included."""
    inside: set[int] = set()
    opened: tuple[str, int] | None = None
    for number, line in enumerate(lines, start=1):
        fence = _fence(line)
        if opened is None:
            if fence is not None:
                opened = fence
                inside.add(number)
            continue
        inside.add(number)
        if (
            fence is not None
            and fence[0] == opened[0]
            and fence[1] >= opened[1]
            and not line.strip().lstrip(fence[0])
        ):
            opened = None
    return frozenset(inside)


def _string_ranges(ctx: FileContext) -> list[tuple[int, int]]:
    """Content ranges of the top-level string spans, sorted (they never overlap)."""
    return [(s.content_start, s.content_end) for s in ctx.spans.spans if isinstance(s, StringSpan)]


def _in_string(spans: list[tuple[int, int]], offset: int) -> bool:
    i = bisect.bisect_right(spans, (offset, 1 << 62)) - 1
    return i >= 0 and spans[i][0] <= offset < spans[i][1]


@rule(
    id="hygiene/conflict-marker",
    severity="error",
    title="Merge conflict marker",
    scope="line",
    rationale=(
        "A conflict marker means a merge was committed unresolved: the file holds both "
        "versions and usually no longer builds or parses."
    ),
    hint="Resolve the conflict, keep the intended version and remove every marker line.",
    tags={"hygiene", "merge"},
)
def conflict_marker(ctx: FileContext) -> Iterator[Hit]:
    """``<<<<<<<``, ``|||||||``, ``=======`` and ``>>>>>>>`` at the start of a changed line.

    A lone ``=======`` (a Markdown or reStructuredText heading underline, a
    text separator) counts only when the new side also has a ``<<<<<<<`` or
    ``>>>>>>>`` line. In Markdown, markers inside fenced code blocks are
    documentation and are skipped. In lexed files a marker line that starts
    inside a string literal (a test fixture) is skipped, unless the lexer
    could not read the file fully.
    """
    changed = [(n, text) for n, text in ctx.changed_lines() if _marker(text) is not None]
    if not changed:
        return
    lines = ctx.lines
    anchored = any(_marker(line) in (_START, _END) for line in lines)
    fenced = _fenced_lines(lines) if ctx.language == "markdown" else frozenset()
    strings = _string_ranges(ctx) if not ctx.spans.partial else []
    index = ctx.line_index if strings else None
    for number, text in changed:
        marker = _marker(text)
        if marker in (_SEPARATOR, _BASE) and not anchored:
            continue
        if number in fenced:
            continue
        if index is not None and _in_string(strings, index.line_start(number)):
            continue
        yield Hit(number, column=1, evidence=marker, message=f"Conflict marker {marker}")
