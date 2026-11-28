"""Go pack (SPEC 6.1, 6.5): language bug patterns.

Every rule reads ``masked_code``, so strings, raw strings and comments that
only mention a construct never match. Block structure comes from a single
brace scan over the masked text (:func:`_scan`): each ``{`` is classified by
the header before it as a loop (``for``), a function (``func``, literal or
declaration) or any other block.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto.rules.base import FileContext, Hit, rule

_PACKAGE = re.compile(r"^[ \t]*package[ \t]+([A-Za-z_]\w{0,100})")
_FOR = re.compile(r"^\s{0,200}(?:[A-Za-z_]\w{0,100}[ \t]*:\s{0,200})?for\b")
_FUNC_WORD = re.compile(r"(?<![\w.])func\b")
_FUNC_NAME = re.compile(r"^\s{0,200}func[ \t]*(?:\([^)\n]{0,300}\)[ \t]*)?([A-Za-z_]\w{0,100})")
_DEFER = re.compile(r"(?<![\w.])defer\b")
_PANIC = re.compile(r"(?<![\w.])panic[ \t]*\(")
_PRINT = re.compile(
    r"(?<![\w.])(?:fmt\.Print(?:ln|f)?|println|print|spew\.(?:Dump|Printf|Println))[ \t]*\("
)
_IGNORED = re.compile(
    r"^[ \t]*(?:[A-Za-z_]\w{0,100}[ \t]*,[ \t]*){0,8}_[ \t]*:?=[ \t]*"
    r"([A-Za-z_][\w.]{0,200})[ \t]*\("
)
_TOKENS = {"defer": _DEFER, "panic": _PANIC}

# Calls whose dropped last result is a bool, a size or a value, not an error.
_NOT_ERRORS = frozenset(
    {
        "Load",
        "LoadOrStore",
        "LoadAndDelete",
        "Swap",
        "CompareAndSwap",
        "LookupEnv",
        "Cut",
        "CutPrefix",
        "CutSuffix",
        "DecodeRune",
        "DecodeRuneInString",
        "DecodeLastRune",
        "DecodeLastRuneInString",
        "Peek",
        "Get",
        "Lookup",
        "Value",
        "Deadline",
        "Caller",
        "ReadBuildInfo",
        "FromContext",
        "Frexp",
        "Modf",
        "Sincos",
        "Bits",
        "Add",
        "Sub",
        "Mul",
        "Uint64",
        "Int64",
        "Float64",
        "Next",
        "Pop",
        "TrySend",
        "TryRecv",
        "Recv",
        "Stop",
    }
)


@dataclass(frozen=True, slots=True)
class _Token:
    offset: int
    name: str
    kinds: tuple[str, ...]  # enclosing block kinds, innermost last
    top: str | None  # name of the enclosing top-level function


def _header_start(masked: str, brace: int, floor: int) -> int:
    """Start of the header of the ``{`` at ``brace``: back to a newline outside parens."""
    depth = 0
    i = brace - 1
    while i >= floor:
        c = masked[i]
        if c in ")]":
            depth += 1
        elif c in "([":
            depth = max(depth - 1, 0)
        elif c == "\n" and depth == 0:
            # A line that ends in an operator or comma continues the header.
            j = i - 1
            while j >= floor and masked[j] in " \t\r":
                j -= 1
            if j < floor or masked[j] not in ",+-&|=<>!(:":
                return i + 1
        i -= 1
    return floor


def _literal_brace(masked: str, brace: int, stack: list[tuple[str, str | None]]) -> bool:
    """Is the ``{`` at ``brace`` a composite or type literal, not a block?

    gofmt puts a space (or a ``)``) before a block's brace; a literal's brace
    follows its type directly (``[]T{``, ``map[K]V{``, ``struct{``), and any
    brace inside a literal belongs to it. Literal braces never reset a header.
    """
    if stack and stack[-1][0] == "literal":
        return True
    before = masked[brace - 1] if brace > 0 else " "
    return before not in " \t\r\n)"


def _scan(masked: str) -> tuple[list[_Token], str | None]:
    """Tokens of interest with their enclosing blocks, and the package name."""
    tokens: list[_Token] = []
    package: str | None = None
    stack: list[tuple[str, str | None]] = []  # (kind, top-level function name)
    last_brace = 0
    pos = 0
    for line in masked.split("\n"):
        if package is None:
            m = _PACKAGE.match(line)
            if m is not None:
                package = m.group(1)
        found: list[tuple[int, str]] = []
        for name, pattern in _TOKENS.items():
            found.extend((m.start(), name) for m in pattern.finditer(line))
        found.sort()
        k = 0
        for col, c in enumerate(line):
            while k < len(found) and found[k][0] == col:
                top = stack[0][1] if stack else None
                kinds = tuple(kind for kind, _ in stack)
                tokens.append(_Token(pos + col, found[k][1], kinds, top))
                k += 1
            if c == "{" and _literal_brace(masked, pos + col, stack):
                stack.append(("literal", None))
            elif c == "{":
                header = masked[_header_start(masked, pos + col, last_brace) : pos + col]
                if _FOR.match(header):
                    kind = "loop"
                elif _FUNC_WORD.search(header):
                    kind = "func"
                else:
                    kind = "block"
                name = None
                if not stack and kind == "func":
                    m = _FUNC_NAME.match(header)
                    name = m.group(1) if m is not None else None
                stack.append((kind, name))
                last_brace = pos + col + 1
            elif c == "}":
                if stack and stack.pop()[0] == "literal":
                    continue
                last_brace = pos + col + 1
        pos += len(line) + 1
    return tokens, package


def _in_loop(kinds: tuple[str, ...]) -> bool:
    for kind in reversed(kinds):
        if kind == "func":
            return False
        if kind == "loop":
            return True
    return False


def _hit(ctx: FileContext, offset: int, evidence: str, message: str | None = None) -> Hit:
    line, column = ctx.line_index.position(offset)
    return Hit(line, column=column, message=message, evidence=evidence)


def _code_line(ctx: FileContext, line: int) -> str:
    """The masked text of ``line``, whitespace collapsed (a stable evidence key)."""
    index = ctx.line_index
    start = index.line_start(line)
    end = ctx.masked_code.find("\n", start)
    text = ctx.masked_code[start : end if end >= 0 else len(ctx.masked_code)]
    return " ".join(text.split())[:300]


def _changed_masked_lines(ctx: FileContext) -> Iterator[tuple[int, int, str]]:
    """``(line, offset of its start, masked text)`` of each added line."""
    masked = ctx.masked_code
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, start, masked[start : end if end >= 0 else len(masked)]


@rule(
    id="go/defer-in-loop",
    severity="warning",
    title="defer inside a loop",
    languages={"go"},
    rationale=(
        "A deferred call runs when the function returns, not at the end of the loop "
        "iteration, so files, locks and connections opened in the loop stay held until "
        "the whole loop finishes. A defer inside a function literal called in the loop "
        "runs per iteration and is not reported."
    ),
    hint="Move the loop body into a function (or a func literal) and defer there.",
    tags={"go", "correctness", "resources"},
)
def defer_in_loop(ctx: FileContext) -> Iterator[Hit]:
    """``defer`` whose nearest enclosing loop is nearer than its nearest function."""
    if not ctx.masked_code:
        return
    tokens, _ = _scan(ctx.masked_code)
    for token in tokens:
        if token.name == "defer" and _in_loop(token.kinds):
            hit = _hit(ctx, token.offset, "")
            yield Hit(hit.line, column=hit.column, evidence=_code_line(ctx, hit.line))


@rule(
    id="go/panic",
    severity="warning",
    title="panic in library code",
    languages={"go"},
    classes={"source"},
    rationale=(
        "A panic in a library crashes every program that calls it unless the caller "
        "recovers; Go code returns errors instead. Not reported: package main (a "
        "program may stop itself), init functions, functions named Must... (whose "
        "contract is to panic), test files and test functions."
    ),
    hint="Return an error, or name the function Must... if panicking is its contract.",
    tags={"go", "robustness"},
)
def panic(ctx: FileContext) -> Iterator[Hit]:
    """``panic(...)`` outside ``package main``, ``init`` and ``Must...`` functions."""
    if not ctx.masked_code:
        return
    tokens, package = _scan(ctx.masked_code)
    if package == "main":
        return
    for token in tokens:
        if token.name != "panic" or token.top is None:
            continue
        if token.top == "init" or token.top.startswith(("Must", "must")):
            continue
        hit = _hit(ctx, token.offset, "")
        if ctx.in_test_region(hit.line):
            continue
        yield Hit(hit.line, column=hit.column, evidence=_code_line(ctx, hit.line))


@rule(
    id="go/ignored-error",
    severity="note",
    title="Call result discarded with _",
    languages={"go"},
    classes={"source"},
    rationale=(
        "Heuristic: an assignment whose last target is `_` and whose value is a call "
        "(`_ = f()`, `n, _ := f()`, `_, _ = f()`) usually drops an error, which by Go "
        "convention is the last result. Calls known to return a bool, size or value "
        "last (sync.Map.Load, os.LookupEnv, strings.Cut, utf8.DecodeRune...) and map "
        "lookups, type assertions and channel receives are not reported. Test files "
        "are skipped."
    ),
    hint="Handle the error, or comment why dropping it is safe.",
    tags={"go", "correctness"},
)
def ignored_error(ctx: FileContext) -> Iterator[Hit]:
    """``x, _ := pkg.F(...)`` and ``_ = f(...)``."""
    for number, _start, text in _changed_masked_lines(ctx):
        m = _IGNORED.match(text)
        if m is None:
            continue
        callee = m.group(1)
        if callee.endswith(".") or callee.rsplit(".", 1)[-1] in _NOT_ERRORS:
            continue
        if ctx.in_test_region(number):
            continue
        yield Hit(
            number,
            column=m.start(1) + 1,
            message=f"Result of {callee}(...) discarded with _",
            evidence=" ".join(text.split())[:300],
        )


@rule(
    id="go/print-debug",
    severity="note",
    title="Debug print in library code",
    languages={"go"},
    classes={"source"},
    rationale=(
        "fmt.Print*, the print/println builtins and spew dumps in a library write to "
        "the program's stdout or stderr, usually left over from debugging. Package main "
        "(where printing is the program's output), test files and test functions are "
        "not reported; fmt.Fprint* to a chosen writer is fine."
    ),
    hint="Remove it, or log through the package's logger.",
    tags={"go", "hygiene"},
)
def print_debug(ctx: FileContext) -> Iterator[Hit]:
    """``fmt.Println``, ``println`` and friends outside ``package main``."""
    if not ctx.masked_code:
        return
    _, package = _scan(ctx.masked_code)
    if package == "main":
        return
    for number, _, text in _changed_masked_lines(ctx):
        if ctx.in_test_region(number):
            continue
        for m in _PRINT.finditer(text):
            call = m.group().split("(")[0].strip()
            yield Hit(
                number,
                column=m.start() + 1,
                message=f"{call} left in library code",
                evidence=" ".join(text.split())[:300],
            )
            break
