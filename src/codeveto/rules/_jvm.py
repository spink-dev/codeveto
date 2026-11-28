"""Shared helpers of the ``java`` and ``kotlin`` packs (not a pack).

Everything here reads ``masked_code``, where string and comment interiors
are blanked (Kotlin template expressions stay code), so braces, keywords and
calls inside literals and comments never count. :func:`blocks` is one brace
scan that classifies each ``{`` by the header before it as a type body, a
function body or any other block.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto.rules.base import FileContext, Hit

_HEADER_MAX = 600

_JAVA_TYPE = re.compile(
    r"(?<![\w$.@])(?:class|interface|enum|record)[ \t\r\n]{1,20}([A-Za-z_$][\w$]{0,100})"
)
_JAVA_FUNC = re.compile(
    r"(?<![\w$.@])([A-Za-z_$][\w$]{0,100})\s{0,20}\([^;{}]{0,2000}\)\s{0,50}"
    r"(?:throws\s[\w$., \t\r\n<>]{1,500})?$"
)
_NEW_BEFORE = re.compile(r"\bnew\s{1,20}(?:[\w$.]{1,200}\s{0,5})?$")
_KOTLIN_TYPE = re.compile(r"(?<![\w.@])(?:class|interface|object)\b")
_KOTLIN_FUN = re.compile(r"(?<![\w.@])fun\b([^(=]{0,300})\(")
_WORD = re.compile(r"[A-Za-z_]\w{0,100}")
_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "synchronized",
        "try",
        "else",
        "do",
        "return",
        "new",
        "throw",
        "case",
        "when",
        "yield",
        "assert",
        "super",
        "this",
    }
)

# Test code the language table does not class as ``test``: Kotlin
# Multiplatform and Android test source sets (src/jvmTest/, src/androidTest/),
# Gradle test fixtures, test-support modules (okhttp-testing-support,
# guava-testlib, test-utils) and JMH benchmarks, which are entry points.
_TEST_SUPPORT = re.compile(
    r"(?:^|/)(?:src/[A-Za-z]{1,40}Test|testFixtures|test-?utils?|test-?support|testlib|testing"
    r"|jmh|benchmarks?|[\w.]{1,80}-(?:test|testing|testlib|test-?support|test-?utils?"
    r"|testing-support|benchmarks?))/"
)


@dataclass(frozen=True, slots=True)
class Block:
    """One ``{ ... }`` of the masked text."""

    open: int
    close: int  # offset of the matching ``}``, or the text length when unclosed
    kind: str  # "type", "func" or "block"
    name: str | None


def _header(masked: str, brace: int, floor: int) -> str:
    return masked[max(floor, brace - _HEADER_MAX) : brace]


def _classify(header: str, language: str) -> tuple[str, str | None]:
    if language == "kotlin":
        if _KOTLIN_TYPE.search(header):
            return "type", None
        m = _KOTLIN_FUN.search(header)
        if m is not None:
            words = _WORD.findall(m.group(1))
            return "func", words[-1] if words else None
        return "block", None
    m = _JAVA_TYPE.search(header)
    if m is not None:
        return "type", m.group(1)
    m = _JAVA_FUNC.search(header)
    if m is not None and m.group(1) not in _KEYWORDS:
        if _NEW_BEFORE.search(header[: m.start()]):
            return "type", None  # anonymous class body
        return "func", m.group(1)
    return "block", None


def blocks(masked: str, language: str) -> list[Block]:
    """Every brace block of ``masked``, in order of their opening brace."""
    found: list[Block] = []
    stack: list[tuple[int, str, str | None]] = []
    boundary = 0
    for i, c in enumerate(masked):
        if c == "{":
            kind, name = _classify(_header(masked, i, boundary), language)
            stack.append((i, kind, name))
            boundary = i + 1
        elif c == "}":
            if stack:
                start, kind, name = stack.pop()
                found.append(Block(start, i, kind, name))
            boundary = i + 1
        elif c == ";":
            boundary = i + 1
    found.extend(Block(start, len(masked), kind, name) for start, kind, name in stack)
    found.sort(key=lambda b: b.open)
    return found


def enclosing(all_blocks: list[Block], offset: int, kind: str) -> Block | None:
    """The innermost block of ``kind`` around ``offset``."""
    best: Block | None = None
    for block in all_blocks:
        if block.open >= offset:
            break
        if block.close > offset and block.kind == kind:
            best = block
    return best


def is_test_support(path: str) -> bool:
    """Test, fixture or benchmark code outside the ``test`` class (see ``_TEST_SUPPORT``)."""
    return _TEST_SUPPORT.search(path) is not None


def changed_masked_lines(ctx: FileContext) -> Iterator[tuple[int, int, str]]:
    """``(line, offset of its start, masked text)`` of each added line."""
    masked = ctx.masked_code
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, start, masked[start : end if end >= 0 else len(masked)]


# --- empty catch ------------------------------------------------------------------------

_CATCH = re.compile(r"(?<![\w$.])catch(?![\w$])")
_INTENTIONAL = frozenset(
    {"ignored", "ignore", "expected", "unused", "tolerated", "acceptable", "ok", "_"}
)


def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t\r\n":
        i += 1
    return i


def _matching_paren(text: str, i: int) -> int | None:
    depth = 0
    for j in range(i, min(len(text), i + 2000)):
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
    return None


def _param_name(params: str, language: str) -> str | None:
    params = params.strip()
    if language == "kotlin":
        name = params.split(":", 1)[0].strip()
        return name or None
    words = params.replace("|", " ").split()
    return words[-1] if words else None


def empty_catches(ctx: FileContext, language: str) -> Iterator[Hit]:
    """``catch (...) { }`` blocks holding nothing but whitespace.

    A block with a comment is an explicit decision and not a hit; nor is a
    catch parameter named for a deliberate ignore (``ignored``, ``expected``,
    ``tolerated``, ``_``...: the IDE and Guava conventions). The hit spans ``catch`` to
    the closing brace, so emptying an existing block counts too.
    """
    if (not ctx.added_lines and not ctx.deletion_points) or is_test_support(ctx.path):
        return
    masked = ctx.masked_code
    index = ctx.line_index
    pos = 0
    for number, line in enumerate(masked.split("\n"), start=1):
        base = pos
        pos += len(line) + 1
        if "catch" not in line:
            continue
        for match in _CATCH.finditer(line):
            i = _skip_ws(masked, base + match.end())
            if i >= len(masked) or masked[i] != "(":
                continue
            close = _matching_paren(masked, i)
            if close is None:
                continue
            name = _param_name(masked[i + 1 : close], language)
            if name in _INTENTIONAL:
                continue
            j = _skip_ws(masked, close + 1)
            if j >= len(masked) or masked[j] != "{":
                continue
            k = _skip_ws(masked, j + 1)
            if k >= len(masked) or masked[k] != "}":
                continue
            yield Hit(
                number,
                end_line=index.line_of(k),
                column=match.start() + 1,
                evidence="catch {}",
            )
