"""Tests pack (SPEC 6.1): focused, skipped, weakened and missing tests."""

from __future__ import annotations

import bisect
from collections import Counter
from collections.abc import Iterator

from codeveto import lexers
from codeveto.lexers import LexResult, LineIndex, StringSpan
from codeveto.model import FileKind, git_lines
from codeveto.rules.base import ChangeContext, FileContext, Hit, rule

TESTED_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
"""Languages whose source changes are expected to come with tests."""


def _has_code(
    masked: str, strings: list[tuple[int, int]], starts: list[int], lo: int, hi: int
) -> bool:
    """Is a non-blank character of ``masked[lo:hi]`` outside every string span?"""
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


def _code_keys(text: str, spans: LexResult, numbers: list[int]) -> list[tuple[int, str]]:
    """``(line, whitespace-free text)`` of the given lines that hold code.

    A line holds code when a non-blank character of it lies outside every
    comment and every top-level string literal, so comment, docstring and
    blank-line edits do not count.
    """
    masked = lexers.code_only(text, spans)
    strings = [(s.start, s.end) for s in spans.spans if isinstance(s, StringSpan)]
    starts = [s for s, _ in strings]
    comments = [(c.start, c.end) for c in lexers.flatten(spans)[1]]
    comment_starts = [c for c, _ in comments]
    index = LineIndex(text)
    lines = git_lines(text)
    found: list[tuple[int, str]] = []
    for number in numbers:
        if number > len(lines):
            continue
        lo = index.line_start(number)
        hi = lo + len(lines[number - 1])
        if _has_code(masked, strings, starts, lo, hi):
            found.append((number, _key(text, comments, comment_starts, lo, hi)))
    return found


def _key(text: str, comments: list[tuple[int, int]], starts: list[int], lo: int, hi: int) -> str:
    """``text[lo:hi]`` without comments and whitespace (strings kept)."""
    parts: list[str] = []
    pos = lo
    k = max(bisect.bisect_right(starts, lo) - 1, 0)
    while pos < hi and k < len(comments):
        start, end = comments[k]
        k += 1
        if end <= pos:
            continue
        if start >= hi:
            break
        parts.append(text[pos : max(start, pos)])
        pos = max(pos, end)
    parts.append(text[pos:hi])
    return "".join("".join(parts).split())


def changed_code_lines(ctx: FileContext) -> list[int]:
    """Added lines whose code is new: not blank, not only comments or strings.

    An added code line that matches a removed code line apart from
    whitespace (a re-indent, a moved line) is not a change.
    """
    text = ctx.new_text
    if not text or not ctx.added_lines:
        return []
    added = _code_keys(text, ctx.spans, sorted(ctx.added_lines))
    removed: Counter[str] = Counter()
    old = ctx.old_text
    if old and ctx.removed_lines:
        old_spans = lexers.lex(old, ctx.language, path=ctx.old_path or ctx.path)
        removed.update(key for _, key in _code_keys(old, old_spans, sorted(ctx.removed_lines)))
    result: list[int] = []
    for number, key in added:
        if removed[key] > 0:
            removed[key] -= 1
        else:
            result.append(number)
    return result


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
    """Source code changed and no test code was added or modified.

    A code change is a :func:`changed_code_lines` line of a source-class file
    in Python, JavaScript, TypeScript, Go, Rust, Java or Kotlin, outside
    in-file test regions. A test change is such a line in a test-class file,
    or inside a Rust ``#[cfg(test)]`` item or Go test function; deleting test
    files or lines, comment and whitespace edits do not count. Reports once,
    at the first changed code line of the first such source file.
    """
    first: tuple[str, int] | None = None
    count = 0
    for f in ctx.files:
        if f.kind is not FileKind.TEXT:
            continue
        lines = changed_code_lines(f)
        if not lines:
            continue
        if f.file_class == "test" or any(f.in_test_region(n) for n in lines):
            return
        if f.file_class != "source" or f.language not in TESTED_LANGUAGES:
            continue
        code = [n for n in lines if not f.in_test_region(n)]
        if code:
            count += 1
            if first is None:
                first = (f.path, code[0])
    if first is None:
        return
    files = "1 source file" if count == 1 else f"{count} source files"
    yield Hit(first[1], path=first[0], message=f"{files} changed without a test change")
