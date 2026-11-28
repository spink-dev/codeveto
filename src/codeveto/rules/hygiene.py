"""Hygiene pack (SPEC 6.1): conflict markers and other leftovers."""

from __future__ import annotations

from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, rule

_START = "<<<<<<<"
_BASE = "|||||||"
_SEPARATOR = "======="
_END = ">>>>>>>"


def _marker(line: str) -> str | None:
    """The conflict marker ``line`` is, if any (column 0, no indentation).

    ``<<<<<<<``, ``|||||||`` and ``>>>>>>>`` are exactly seven characters
    followed by a space, a tab or the end of the line (Git appends a label);
    ``=======`` stands alone apart from trailing whitespace.
    """
    head = line[:7]
    if head in (_START, _BASE, _END):
        return head if line[7:8] in ("", " ", "\t", "\r") else None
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


def conflict_blocks(
    lines: tuple[str, ...], skip: frozenset[int] = frozenset()
) -> Iterator[tuple[tuple[int, str], ...]]:
    """Complete conflict blocks: ``<<<<<<<`` [``|||||||``] ``=======`` ``>>>>>>>`` in order.

    Each block is its marker lines as ``(number, marker)``. A new ``<<<<<<<``
    restarts an unfinished block; lines in ``skip`` are never markers.
    """
    block: list[tuple[int, str]] = []
    separated = False
    for number, line in enumerate(lines, start=1):
        if number in skip:
            continue
        marker = _marker(line)
        if marker is None:
            continue
        if marker == _START:
            block, separated = [(number, marker)], False
        elif not block:
            continue
        elif marker == _BASE and not separated:
            block.append((number, marker))
        elif marker == _SEPARATOR and not separated:
            block.append((number, marker))
            separated = True
        elif marker == _END and separated:
            block.append((number, marker))
            yield tuple(block)
            block, separated = [], False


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
    """A complete conflict block with at least one marker on a changed line.

    The markers must come in Git's order (``<<<<<<<``, optionally the diff3
    ``|||||||``, ``=======``, ``>>>>>>>``), each at column 0, so a lone
    setext heading underline, a mail quote or an indented example (a YAML
    block scalar, a reStructuredText literal block) is not a hit. In Markdown,
    lines inside fenced code blocks are documentation and never markers.
    Fixture files that hold conflicts on purpose are a job for config
    ignores, not for this rule. Every marker line of the block is reported;
    the engine keeps those on changed lines.
    """
    if not ctx.added_lines:
        return
    lines = ctx.lines
    skip = _fenced_lines(lines) if ctx.language == "markdown" else frozenset()
    for block in conflict_blocks(lines, skip):
        for number, marker in block:
            yield Hit(number, column=1, evidence=marker, message=f"Conflict marker {marker}")
