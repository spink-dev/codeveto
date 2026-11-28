"""Tests pack (SPEC 6.1): focused, skipped, weakened and missing tests."""

from __future__ import annotations

import bisect
from collections.abc import Iterator

from codeveto.lexers import StringSpan, code_only
from codeveto.model import FileKind
from codeveto.rules.base import ChangeContext, FileContext, Hit, rule

TESTED_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
"""Languages whose source changes are expected to come with tests."""


def _code_lines(ctx: FileContext) -> list[int]:
    """Added lines outside in-file test regions that hold code.

    A line holds code when a non-blank character of it lies outside every
    comment and every top-level string literal, so comment, docstring and
    blank-line edits do not count.
    """
    text = ctx.new_text
    if not text or not ctx.added_lines:
        return []
    masked = code_only(text, ctx.spans)
    strings = [(s.start, s.end) for s in ctx.spans.spans if isinstance(s, StringSpan)]
    starts = [s for s, _ in strings]
    index = ctx.line_index
    lines = ctx.lines
    found: list[int] = []
    for number in sorted(ctx.added_lines):
        if number > len(lines) or ctx.in_test_region(number):
            continue
        lo = index.line_start(number)
        hi = lo + len(lines[number - 1])
        if _has_code(masked, strings, starts, lo, hi):
            found.append(number)
    return found


def _has_code(
    masked: str, strings: list[tuple[int, int]], starts: list[int], lo: int, hi: int
) -> bool:
    k = max(bisect.bisect_right(starts, lo) - 1, 0)
    pos = lo
    while pos < hi:
        while k < len(strings) and strings[k][1] <= pos:
            k += 1
        if k == len(strings) or strings[k][0] >= hi:
            return bool(masked[pos:hi].strip())
        start, end = strings[k]
        if start > pos and masked[pos:start].strip():
            return True
        pos = max(pos, end)
        k += 1
    return False


def _touches_tests(ctx: FileContext) -> bool:
    if ctx.file_class == "test":
        return True
    return any(ctx.in_test_region(n) for n in ctx.added_lines)


@rule(
    id="tests/untested-change",
    severity="warning",
    title="Source changed without a test change",
    scope="change",
    rationale=(
        "Code changed but no test did, so nothing shows that the new behaviour works or "
        "that the old behaviour still does."
    ),
    hint="Add or update a test that exercises the changed code.",
    tags={"tests"},
)
def untested_change(ctx: ChangeContext) -> Iterator[Hit]:
    """Source code lines changed and no test file (or in-file test region) changed.

    Counts source-class files in Python, JavaScript, TypeScript, Go, Rust,
    Java and Kotlin whose added lines hold code outside comments, string
    literals and in-file test regions; a change to any test-class file, or an
    added line inside a Rust ``#[cfg(test)]`` or Go test function, is a test
    change. Reports once, at the first such line of the first such file.
    """
    if any(_touches_tests(f) for f in ctx.files):
        return
    first: tuple[str, int] | None = None
    count = 0
    for f in ctx.files:
        if f.file_class != "source" or f.language not in TESTED_LANGUAGES:
            continue
        if f.kind is not FileKind.TEXT:
            continue
        lines = _code_lines(f)
        if not lines:
            continue
        count += 1
        if first is None:
            first = (f.path, lines[0])
    if first is None:
        return
    files = "1 source file" if count == 1 else f"{count} source files"
    yield Hit(first[1], path=first[0], message=f"{files} changed without a test change")
