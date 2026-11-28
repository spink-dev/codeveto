"""Java pack (SPEC 6.1, PLAN phase F): language bug patterns.

Every rule reads ``masked_code``, so string literals, text blocks, char
literals and comments that only mention a construct never match. Class and
method structure comes from one brace scan (:func:`codeveto.rules._jvm.blocks`).
Injection, deserialization and TLS checks for Java live in the ``security``
pack.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.rules._jvm import (
    Block,
    blocks,
    changed_masked_lines,
    empty_catches,
    enclosing,
    is_test_support,
)
from codeveto.rules.base import FileContext, Hit, rule

_JAVA = frozenset({"java"})
_SOURCE = frozenset({"source"})
_CODE = frozenset({"source", "test"})

# --- string-reference-equality ----------------------------------------------------------

_EQ_RIGHT = re.compile(r"(?<![=!<>])([=!]=)(?!=)[ \t]{0,40}\"")
_EQ_LEFT = re.compile(r"\"[ \t]{0,40}([=!]=)(?!=)")


@rule(
    id="java/string-reference-equality",
    severity="error",
    title="String compared with == or !=",
    languages=_JAVA,
    classes=_CODE,
    rationale=(
        "In Java, == and != on strings compare object identity, not content. A comparison "
        "with a string literal is true only when both sides happen to be the same interned "
        "instance, so it works in a quick test and fails on strings read from input, built "
        "at run time or deserialized. There is no case where == against a literal is the "
        "intended content check."
    ),
    hint='Use "literal".equals(value) or Objects.equals(value, "literal").',
    tags={"java", "correctness"},
)
def string_reference_equality(ctx: FileContext) -> Iterator[Hit]:
    """``x == "a"``, ``"a" != x`` (text blocks included)."""
    if not ctx.added_lines:
        return
    source = ctx.new_text or ""
    starts = {s.start: s for s in ctx.strings()}
    ends = {s.end: s for s in ctx.strings()}
    for number, offset, text in changed_masked_lines(ctx):
        found = []
        for m in _EQ_RIGHT.finditer(text):
            span = starts.get(offset + m.end() - 1)
            if span is not None:
                found.append((m.start(1), m.group(1), span))
        for m in _EQ_LEFT.finditer(text):
            span = ends.get(offset + m.start() + 1)
            if span is not None:
                found.append((m.start(1), m.group(1), span))
        if not found:
            continue
        found.sort(key=lambda f: f[0])
        col, op, span = found[0]
        literal = source[span.start : min(span.end, span.start + 120)]
        yield Hit(
            number,
            column=col + 1,
            message=f"String literal compared with {op} (identity, not content)",
            evidence=f"{op} {literal}",
        )


# --- empty-catch ------------------------------------------------------------------------


@rule(
    id="java/empty-catch",
    severity="warning",
    title="Empty catch block",
    languages=_JAVA,
    classes=_SOURCE,
    rationale=(
        "An empty catch block swallows the exception, including ones nobody anticipated, "
        "so the failure disappears without a trace. A block with a comment, or a catch "
        "parameter named ignored, ignore, expected or _ (the IDE convention for a "
        "deliberate ignore), states the intent and is not reported; nor are test files."
    ),
    hint="Handle, log or rethrow the exception, or name the parameter `ignored` with a comment.",
    tags={"java", "error-handling"},
)
def empty_catch(ctx: FileContext) -> Iterator[Hit]:
    """``catch (E e) {}`` with nothing but whitespace in the block."""
    yield from empty_catches(ctx, "java")


# --- equals-without-hashcode ------------------------------------------------------------

_EQUALS = re.compile(
    r"(?<![\w$.])boolean\s{1,20}equals\s{0,20}\(\s{0,20}(?:final\s{1,20})?"
    r"(?:@[\w$.]{1,100}\s{1,20}){0,3}(?:final\s{1,20})?(?:java\.lang\.)?Object"
    r"\s{1,20}[A-Za-z_$][\w$]{0,100}\s{0,20}\)\s{0,20}\{"
)
_HASHCODE = re.compile(r"(?<![\w$.])int\s{1,20}hashCode\s{0,20}\(\s{0,20}\)")
_SUPER_EQUALS = re.compile(
    r"\{\s{0,200}return\s{1,20}super\s{0,20}\.\s{0,20}equals\s{0,20}\([\w$\s]{1,120}\)\s{0,20};\s{0,200}\}"
)
# java.util's Set, List and Map contracts define hashCode from the elements, so a
# collection subclass that overrides equals (for speed) keeps a matching hashCode.
_COLLECTION_SUPER = re.compile(
    r"\bextends\s{1,20}[\w$.]{0,200}(?:Set|List|Map|Collection|Multiset|Multimap|Table|Queue|Deque)\b"
)


@rule(
    id="java/equals-without-hashcode",
    severity="warning",
    title="equals overridden without hashCode",
    languages=_JAVA,
    classes=_SOURCE,
    rationale=(
        "Objects that are equal must have equal hash codes. A class that overrides "
        "equals(Object) but keeps Object.hashCode() breaks HashMap, HashSet and every "
        "other hash-based collection: equal keys land in different buckets and lookups "
        "miss. Reported on the class when it declares equals(Object) with a body and no "
        "hashCode(). Not reported: an equals that only returns super.equals(...) (an "
        "override for documentation), subclasses of a Set, List, Map or other collection "
        "(whose contract defines hashCode), test code. Any other hashCode inherited from "
        "a superclass that already matches equals is fine and can be waived."
    ),
    hint="Override hashCode() alongside equals(), using the same fields (Objects.hash(...)).",
    tags={"java", "correctness"},
)
def equals_without_hashcode(ctx: FileContext) -> Iterator[Hit]:
    """A type body with ``boolean equals(Object o) {`` and no ``int hashCode()``.

    The hit spans the whole type body, so adding equals or removing hashCode
    both count; the old side cancels a class that already lacked it.
    """
    if (not ctx.added_lines and not ctx.deletion_points) or is_test_support(ctx.path):
        return
    masked = ctx.masked_code
    if "equals" not in masked:
        return
    all_blocks = blocks(masked, "java")
    index = ctx.line_index
    reported: set[int] = set()
    for number, line in enumerate(masked.split("\n"), start=1):
        if "equals" not in line:
            continue
        start = index.line_start(number)
        m = _EQUALS.search(masked, start, min(len(masked), start + len(line) + 400))
        if m is None or m.start() >= start + len(line):
            continue
        if _SUPER_EQUALS.match(masked, m.end() - 1):
            continue
        owner = enclosing(all_blocks, m.start(), "type")
        if owner is None or owner.open in reported:
            continue
        header_start = max(0, owner.open - 600)
        header_start = max(
            header_start, *(masked.rfind(c, header_start, owner.open) + 1 for c in "{};")
        )
        if _COLLECTION_SUPER.search(masked, header_start, owner.open):
            continue
        if any(
            enclosing(all_blocks, h.start(), "type") == owner
            for h in _HASHCODE.finditer(masked, owner.open, owner.close)
        ):
            continue
        reported.add(owner.open)
        name = owner.name or "anonymous class"
        yield Hit(
            index.line_of(owner.open),
            end_line=index.line_of(owner.close),
            message=f"{name} overrides equals(Object) (line {number}) but not hashCode()",
            evidence="equals(Object) without hashCode()",
        )


# --- print-stack-trace ------------------------------------------------------------------

_PRINT_STACK = re.compile(r"\.\s{0,20}printStackTrace\s{0,20}\(\s{0,20}\)")


@rule(
    id="java/print-stack-trace",
    severity="note",
    title="printStackTrace() in source",
    languages=_JAVA,
    classes=_SOURCE,
    rationale=(
        "printStackTrace() writes to the process's stderr, bypassing the logging setup: "
        "no level, no context, often lost in production and sometimes shown to users. "
        "It is usually a placeholder left in a catch block. printStackTrace(writer) to a "
        "chosen stream and test files are not reported."
    ),
    hint="Log the exception through the project's logger, or rethrow it.",
    tags={"java", "hygiene", "error-handling"},
)
def print_stack_trace(ctx: FileContext) -> Iterator[Hit]:
    """``e.printStackTrace()`` with no argument."""
    if is_test_support(ctx.path):
        return
    for number, _offset, text in changed_masked_lines(ctx):
        m = _PRINT_STACK.search(text)
        if m is not None:
            yield Hit(number, column=m.start() + 2, evidence="printStackTrace()")


# --- system-exit ------------------------------------------------------------------------

_EXIT = re.compile(
    r"(?<![\w$.])(?:java\.lang\.)?(?:System\s{0,20}\.\s{0,20}exit"
    r"|Runtime\s{0,20}\.\s{0,20}getRuntime\s{0,20}\(\s{0,20}\)\s{0,20}\.\s{0,20}(?:exit|halt))"
    r"\s{0,20}\("
)


@rule(
    id="java/system-exit",
    severity="note",
    title="System.exit outside main",
    languages=_JAVA,
    classes=_SOURCE,
    rationale=(
        "System.exit and Runtime.halt stop the whole JVM, skipping the caller's error "
        "handling, finally blocks of other threads and, in a server or library, every "
        "other user of the process. Code outside main should throw or return a status "
        "and let the entry point decide. Calls inside a main method and test files are "
        "not reported."
    ),
    hint="Throw an exception or return an exit code to main.",
    tags={"java", "robustness"},
)
def system_exit(ctx: FileContext) -> Iterator[Hit]:
    """``System.exit(...)`` and ``Runtime.getRuntime().exit/halt(...)`` outside ``main``."""
    if not ctx.added_lines or is_test_support(ctx.path):
        return
    all_blocks: list[Block] | None = None
    for number, offset, text in changed_masked_lines(ctx):
        m = _EXIT.search(text)
        if m is None:
            continue
        if all_blocks is None:
            all_blocks = blocks(ctx.masked_code, "java")
        method = enclosing(all_blocks, offset + m.start(), "func")
        if method is not None and method.name == "main":
            continue
        call = "Runtime.halt/exit" if "Runtime" in m.group(0) else "System.exit"
        yield Hit(
            number,
            column=m.start() + 1,
            message=f"{call} outside main",
            evidence=" ".join(m.group(0).split()),
        )
