"""Logical statements over lexed text (``FileContext.statements()``, SPEC 5.3).

A :class:`Statement` is a source range that rules can treat as one unit:

- Python: AST node ranges. A simple statement is whole; a compound statement
  contributes its header (decorators included) up to its first body
  statement, then its bodies recurse, and clause lines between bodies
  (``else:``, ``except E:``, ``case x:``) are statements of their own. Without
  an AST (a syntax error, or a lone CR that would shift AST line numbers) the
  lexer-based bracket joining below is used.
- C family: bracket-balanced. ``;`` ends a statement (except inside a Go
  ``if``/``for``/``switch`` header), so does a block ``{`` (inclusive) or a
  closing ``}``; an object or struct literal's braces stay inside their
  statement. A brace opens a block after ``)``, ``=>`` or a name (in
  JavaScript/TypeScript not after ``return`` and similar keywords; in Go and
  Rust only when the statement starts with a block keyword such as ``if``,
  ``fn`` or ``struct``). C, C++ and Objective-C keep brace initialization
  (``T v{1}``, ``return {a, b}``) inside the statement and open a block
  after ``case x:``; C# keeps object and collection initializers, switch and
  ``with`` expressions inside a statement that is an expression (``=``,
  ``=>``, ``new``, ``return``...); Swift, Scala and Groovy open a block after
  ``=``. A preprocessor directive (C family, C#) is a statement of its own
  line, and so is an Objective-C ``@interface``/``@implementation``/``@end``
  line. JavaScript, TypeScript, Go, Kotlin, Swift, Scala and Groovy also end
  a statement at a line break unless the line ends with an operator or the
  next line starts with ``.``, ``?.``, ``&&`` or ``||``; Java, Rust, C, C++,
  Objective-C, C# and Dart do not.
- PHP: the C-family rules inside ``<?php ... ?>`` regions; ``?>`` ends a
  statement and markup is blank.
- Shell and Dockerfile: physical lines joined by line continuations, trailing
  ``|``/``&&``/``||``, multi-line strings and heredoc bodies.
- YAML: physical lines joined by multi-line strings and block scalar bodies.
- TOML: lines joined by multi-line strings and open brackets.
- SQL: ``;``-separated.
- Ruby, Perl, Lua, R, Elixir, PowerShell and HCL: physical lines joined by
  heredoc bodies, multi-line strings, open ``(``/``[``/literal ``{``, line
  continuations (Ruby ``\\``, PowerShell backtick) and trailing operators
  (Elixir: a next line starting ``|>``; Ruby and Lua: one starting ``.``). A
  Perl statement runs to its ``;``; HCL joins only brackets. Blocks are not
  joined: a ``{`` after ``)``, a name or ``}`` opens one in Ruby, Perl, R,
  PowerShell and HCL, and so do ``do``/``fn``/``function``/``if`` up to
  ``end`` in Ruby (``do``), Elixir and Lua, so a body's lines stay statements
  of their own even inside a call's parentheses.
- Everything else: physical lines, joined by multi-line strings.

A statement longer than :data:`MAX_LINES` lines or :data:`MAX_CHARS`
characters is split into chunks marked ``truncated``.
"""

from __future__ import annotations

import ast
import bisect
import re
from dataclasses import dataclass

from codeveto import lexers
from codeveto.lexers import LexResult, LineIndex, StringSpan

__all__ = ["MAX_CHARS", "MAX_LINES", "Statement", "split"]

MAX_LINES = 64
MAX_CHARS = 16_000

_WS = " \t\r\n\f\v"


@dataclass(frozen=True, slots=True)
class Statement:
    """One logical statement.

    ``text`` and ``masked`` are the same slice (``start..end``) of the source
    and of the masked source. ``line_starts`` holds the offsets within ``text``
    where each line of the statement begins (the first is ``0``).
    """

    start_line: int
    end_line: int
    text: str
    masked: str
    start: int
    end: int
    line_starts: tuple[int, ...]
    truncated: bool = False

    def line_of(self, offset: int) -> int:
        """1-based file line of ``offset``, an index into ``text``."""
        return self.start_line + bisect.bisect_right(self.line_starts, offset) - 1


# --- Building statements from ranges ---------------------------------------------------


class _Builder:
    def __init__(self, text: str, masked: str, code: str, index: LineIndex) -> None:
        self.text = text
        self.masked = masked
        # The flat view (comments blanked, strings opaque) decides trimming and
        # emptiness, so comment-only ranges are skipped and strings count.
        self.code = code
        self.index = index
        self.out: list[Statement] = []

    def add(self, start: int, end: int) -> None:
        code = self.code
        end = min(end, len(code))
        while start < end and code[start] in _WS:
            start += 1
        while end > start and code[end - 1] in _WS:
            end -= 1
        if start >= end:
            return
        first = self.index.line_of(start)
        last = self.index.line_of(end - 1)
        if last - first + 1 <= MAX_LINES and end - start <= MAX_CHARS:
            self.out.append(self._make(start, end, first, last, truncated=False))
            return
        self._split(start, end)

    def _split(self, start: int, end: int) -> None:
        text = self.text
        cursor = start
        while cursor < end:
            stop = cursor
            lines = 0
            while stop < end and lines < MAX_LINES:
                nl = text.find("\n", stop, end)
                line_end = end if nl < 0 else nl + 1
                if line_end - cursor > MAX_CHARS:
                    if lines == 0:
                        stop = cursor + MAX_CHARS  # one overlong line: cut it
                    break
                stop = line_end
                lines += 1
            piece_end = stop
            while piece_end > cursor and text[piece_end - 1] in "\r\n":
                piece_end -= 1
            if piece_end > cursor:
                first = self.index.line_of(cursor)
                last = self.index.line_of(piece_end - 1)
                self.out.append(self._make(cursor, piece_end, first, last, truncated=True))
            cursor = stop

    def _make(self, start: int, end: int, first: int, last: int, *, truncated: bool) -> Statement:
        starts = [0]
        text = self.text
        i = text.find("\n", start, end)
        while i >= 0:
            if i + 1 < end:
                starts.append(i + 1 - start)
            i = text.find("\n", i + 1, end)
        return Statement(
            start_line=first,
            end_line=last,
            text=text[start:end],
            masked=self.masked[start:end],
            start=start,
            end=end,
            line_starts=tuple(starts),
            truncated=truncated,
        )

    def done(self) -> tuple[Statement, ...]:
        self.out.sort(key=lambda s: (s.start, s.end))
        return tuple(self.out)


def _joining_newlines(text: str, result: LexResult) -> frozenset[int]:
    """Line breaks right before a delimiter-less string body (heredoc, block scalar)."""
    joins: set[int] = set()
    for span in result.spans:
        if (
            isinstance(span, StringSpan)
            and span.start == span.content_start
            and span.start > 0
            and text[span.start - 1] == "\n"
        ):
            joins.add(span.start - 1)
    return frozenset(joins)


def _flat(code: str, result: LexResult) -> str:
    """``code`` with every top-level string turned into one opaque token.

    Each string becomes a run of ``_`` (line breaks included), so brackets,
    operators and line breaks inside it never split or join statements, and
    a statement that is only a string is not empty.
    """
    out: list[str] = []
    last = 0
    for span in result.spans:
        if not isinstance(span, StringSpan) or span.end <= last:
            continue
        a = max(span.start, last)
        out.append(code[last:a])
        out.append("_" * (span.end - a))
        last = span.end
    out.append(code[last:])
    return "".join(out)


# --- Line-oriented families --------------------------------------------------------------


def _lines(
    b: _Builder,
    flat: str,
    *,
    joins: frozenset[int] = frozenset(),
    brackets: bool = False,
    shell_esc: str | None = None,
    pipes: bool = False,
    skip_blank_continuations: bool = False,
) -> None:
    """Physical lines of ``flat``, joined where the statement goes on.

    Every character is visited a bounded number of times: the last
    non-blank character of the statement is tracked while walking forward,
    so a long run of blank lines after an escape costs linear time.
    """
    n = len(flat)
    start = 0
    depth = 0
    i = 0
    last_sig = -1  # last non-blank index of the current statement
    esc_parity: tuple[int, bool] = (-1, False)
    while i < n:
        nl = flat.find("\n", i)
        if nl < 0:
            nl = n
        if brackets:
            for c in flat[i:nl]:
                if c in "([{":
                    depth += 1
                elif c in ")]}" and depth:
                    depth -= 1
        k = nl - 1
        while k >= i and flat[k] in _BLANK:
            k -= 1
        line_sig = k if k >= i else -1
        if line_sig >= 0:
            last_sig = line_sig
        if nl >= n:
            break
        join = nl in joins or (brackets and depth > 0)
        if not join and shell_esc is not None:
            if skip_blank_continuations:
                # Dockerfile: whitespace may follow the escape, and blank and
                # comment lines inside a continuation are skipped.
                k = last_sig if last_sig >= start else -1
            else:
                k = nl - 1
                if k >= i and flat[k] == "\r":
                    k -= 1
                if k < i:
                    k = -1
            if k >= 0 and flat[k] == shell_esc:
                if esc_parity[0] != k:
                    esc_parity = (k, _odd_run(flat, k, start, shell_esc))
                join = esc_parity[1]
            elif pipes and line_sig >= 0:
                c = flat[line_sig]
                join = c == "|" or (c == "&" and line_sig > i and flat[line_sig - 1] == "&")
        if not join:
            b.add(start, nl)
            start = nl + 1
            last_sig = -1
        i = nl + 1
    b.add(start, n)


_BLANK = " \t\r\f\v"


def _odd_run(flat: str, k: int, floor: int, esc: str) -> bool:
    """Is the escape at ``k`` the last of an odd run (so not itself escaped)?"""
    run = 0
    while k - run >= floor and flat[k - run] == esc:
        run += 1
    return run % 2 == 1


# --- Script family ----------------------------------------------------------------------

_SCRIPT = frozenset({"ruby", "perl", "lua", "r", "elixir", "powershell", "hcl"})
# Languages where a "{" can open a block closed by "}" (Lua and Elixir braces
# are always table, tuple or map literals).
_BRACE_BLOCKS = frozenset({"ruby", "perl", "r", "powershell", "hcl"})
# After these words a "{" is a literal even in a brace-block language.
_BRACE_LITERAL_WORDS = {
    "ruby": frozenset({"return", "and", "or", "not", "when", "in", "then", "else"}),
    "perl": frozenset({"return"}),
}
# Words opening a block that "end" closes; only these are tracked, so a
# callback inside brackets ("Enum.map(xs, fn x ->", "pcall(function()",
# "foo(xs.map do |x|") splits into lines instead of joining up to ")".
_END_OPENERS = {
    "lua": frozenset({"function", "if", "do"}),
    "elixir": frozenset({"do", "fn"}),
    "ruby": frozenset({"do"}),
}
_TRAILING_OPS = {
    # Ruby: not "|" (block parameters "do |x|"), "&", "?" or "!" (method names).
    "ruby": frozenset("=+-*/%<>,.:^~"),
    "lua": frozenset("=+-*/%^<>,.~&|"),
    "r": frozenset("+-*/^<>=&|!~,$@:%?"),
    "elixir": frozenset("=+-*/<>|&,.:"),
    "powershell": frozenset("|,=+"),
}
_TRAILING_WORDS = {
    "ruby": frozenset({"and", "or", "not"}),
    "lua": frozenset({"and", "or", "not"}),
    "elixir": frozenset({"and", "or", "not", "in", "when"}),
}
# PowerShell operators written "-name"; other trailing "-name" words are
# parameters ("Get-ChildItem -Recurse") and end the statement.
_PS_OPERATORS = frozenset(
    {
        "and",
        "or",
        "xor",
        "not",
        "band",
        "bor",
        "bxor",
        "eq",
        "ne",
        "gt",
        "ge",
        "lt",
        "le",
        "like",
        "notlike",
        "match",
        "notmatch",
        "replace",
        "contains",
        "notcontains",
        "in",
        "notin",
        "join",
        "split",
    }
)
_LINE_ESCAPES = {"ruby": "\\", "powershell": "`"}
_CLOSERS = {")": "(", "]": "[", "}": "{K"}


def _bodies(text: str, result: LexResult) -> tuple[list[int], list[int]]:
    """Start and end offsets of the heredoc bodies (see :func:`_joining_newlines`)."""
    starts: list[int] = []
    ends: list[int] = []
    for span in result.spans:
        if (
            isinstance(span, StringSpan)
            and span.start == span.content_start
            and span.start > 0
            and text[span.start - 1] == "\n"
        ):
            starts.append(span.start)
            ends.append(span.end)
    return starts, ends


def _script(
    b: _Builder,
    flat: str,
    language: str,
    joins: frozenset[int],
    bodies: tuple[list[int], list[int]],
) -> None:
    """Ruby, Perl, Lua, R, Elixir, PowerShell and HCL: lines joined where the statement goes on.

    A stack of open frames decides bracket joining: ``(``, ``[`` and a literal
    ``{`` join lines while innermost; a block ``{`` (``K``) or a keyword block
    closed by ``end`` (``E``) does not, so the lines of a block body stay
    statements of their own, as do ``end`` and a closing ``}``.
    """
    n = len(flat)
    openers = _END_OPENERS.get(language)
    brace_blocks = language in _BRACE_BLOCKS
    esc = _LINE_ESCAPES.get(language)
    stack: list[str] = []
    start = 0
    last_sig = -1  # last non-blank index of the current statement
    next_sig = -1  # first non-blank index after the latest line break looked at
    esc_parity: tuple[int, bool] = (-1, False)
    i = 0
    while i < n:
        nl = flat.find("\n", i)
        if nl < 0:
            nl = n
        j = i
        while j < nl:
            c = flat[j]
            if c in _BLANK:
                j += 1
                continue
            if c in "([":
                stack.append(c)
            elif c == "{":
                block = brace_blocks and _script_block(flat, last_sig, start, language)
                stack.append("K" if block else "{")
            elif c in _CLOSERS:
                _script_close(stack, _CLOSERS[c])
            elif openers is not None and "a" <= c <= "z" and (j == 0 or not _is_word(flat[j - 1])):
                m = _WORD.match(flat, j)
                if m is not None:
                    e = m.end()
                    word = m.group()
                    if (
                        (word == "end" or word in openers)
                        and (j == 0 or flat[j - 1] not in ".:")
                        and flat[e : e + 1] not in (":", "?", "!")
                    ):
                        if word != "end":
                            stack.append("E")
                        elif stack and stack[-1] == "E":
                            stack.pop()
                    last_sig = e - 1
                    j = e
                    continue
            last_sig = j
            j += 1
        if nl >= n:
            break
        join = nl in joins or (bool(stack) and stack[-1] in "([{")
        if not join and last_sig >= start:
            if esc is not None:
                k = nl - 1
                if k >= i and flat[k] == "\r":
                    k -= 1
                if k >= i and flat[k] == esc:
                    if esc_parity[0] != k:
                        esc_parity = (k, _odd_run(flat, k, start, esc))
                    join = esc_parity[1]
            if not join:
                if next_sig <= nl:
                    k = nl + 1
                    while k < n and flat[k] in _WS:
                        k += 1
                    next_sig = k
                k = _outside_bodies(flat, last_sig, bodies)
                join = k >= start and _script_continues(flat, language, k, next_sig)
        if not join:
            b.add(start, nl)
            start = nl + 1
            last_sig = -1
        i = nl + 1
    b.add(start, n)


def _script_block(flat: str, k: int, start: int, language: str) -> bool:
    """Does a ``{`` whose previous non-blank index is ``k`` open a block?"""
    if k < start:
        return language != "ruby"  # a Ruby statement may be a hash literal
    c = flat[k]
    if c in ")}" or (language == "powershell" and c in "%?"):
        return True  # "if (x) {", "} else {", "| % {"
    if not _is_word(c):
        return False  # "= {", "( {", ", {", "=> {", "@{"
    literal = _BRACE_LITERAL_WORDS.get(language)
    if literal is None:
        return True
    s = k
    while s > start and k - s < 8 and _is_word(flat[s - 1]):
        s -= 1
    return flat[s : k + 1] not in literal


def _script_close(stack: list[str], opens: str) -> None:
    """Pop the frame a closing bracket matches, dropping unclosed keyword blocks above it."""
    k = len(stack) - 1
    floor = max(-1, k - 16)
    while k > floor and stack[k] == "E":
        k -= 1
    if k > floor and stack[k] in opens:
        del stack[k:]


def _outside_bodies(flat: str, k: int, bodies: tuple[list[int], list[int]]) -> int:
    """``k``, or the last non-blank index before the heredoc bodies it sits in."""
    starts, ends = bodies
    while k >= 0 and starts:
        idx = bisect.bisect_right(starts, k) - 1
        if idx < 0 or k >= ends[idx]:
            return k
        k = starts[idx] - 1
        while k >= 0 and flat[k] in _WS:
            k -= 1
    return k


def _script_continues(flat: str, language: str, k: int, j: int) -> bool:
    """Does a statement whose last non-blank index is ``k`` go on past its line?

    ``j`` is the first non-blank index after the line break.
    """
    c = flat[k]
    if language == "perl":
        return c not in ";{}"  # a Perl statement runs to its ";"
    if language == "hcl":
        return False
    prev = flat[k - 1] if k > 0 else ""
    if c in _TRAILING_OPS[language]:
        if c == "." and k > 1 and flat[k - 2 : k] == "..":
            return False  # "return ...", "bar(...)"
        # Elixir "fn x ->" and "pattern ->" open a clause body; ">>" closes a binary.
        return not (language == "elixir" and c == ">" and prev != "" and prev in "->")
    if c in "&|" and prev == c and language in ("ruby", "powershell"):
        return True  # "&&", "||"
    if _is_word(c) and (language in _TRAILING_WORDS or language == "powershell"):
        s = k
        while s > 0 and k - s < 12 and _is_word(flat[s - 1]):
            s -= 1
        word = flat[s : k + 1]
        before = flat[s - 1] if s > 0 else ""
        if language == "powershell":
            if before == "-" and word.lower() in _PS_OPERATORS:
                return True
        elif word in _TRAILING_WORDS[language] and before not in (".", ":"):
            return True
    if j >= len(flat):
        return False
    nxt = flat[j]
    if language == "ruby":
        return (nxt == "." and not flat.startswith("..", j)) or flat.startswith("&.", j)
    if language == "lua":
        return (nxt == "." and not flat.startswith("...", j)) or (
            nxt == ":" and not flat.startswith("::", j)
        )
    if language == "elixir":
        return flat.startswith("|>", j)
    if language == "powershell":
        return nxt == "|"
    return False


def _sql(b: _Builder, flat: str) -> None:
    start = 0
    i = flat.find(";")
    while i >= 0:
        b.add(start, i + 1)
        start = i + 1
        i = flat.find(";", start)
    b.add(start, len(flat))


# --- C family -------------------------------------------------------------------------

_JS_KEYWORD_EXPR = frozenset(
    {"return", "yield", "await", "case", "typeof", "in", "of", "new", "delete", "void", "throw"}
)
_LINE_END_OPS = frozenset("=+-*%&|^<>?,.!~")
_ASI_LANGUAGES = frozenset({"javascript", "typescript", "go", "kotlin", "swift", "scala", "groovy"})
_PREPROCESSED = frozenset({"c", "cpp", "objc", "csharp"})
_C_LIKE = frozenset({"c", "cpp", "objc"})
# No brace literals: "= {" opens a method body, block expression or closure.
_EQ_BLOCK = frozenset({"swift", "scala", "groovy"})


def _is_word(c: str) -> bool:
    return (c.isascii() and (c.isalnum() or c in "_$")) or c >= "\x80"


# Go and Rust write struct literals as ``Name{`` / ``Name {``; a brace after a
# name opens a block only in a statement led by one of these keywords.
_BLOCK_KEYWORDS = {
    "go": frozenset(
        {"if", "for", "switch", "select", "func", "else", "type", "struct", "interface"}
    ),
    "rust": frozenset(
        {
            "fn",
            "impl",
            "if",
            "else",
            "match",
            "loop",
            "while",
            "for",
            "struct",
            "enum",
            "mod",
            "trait",
            "unsafe",
            "union",
            "extern",
            "async",
            "macro_rules",
            "where",
            "move",
        }
    ),
}
# C, C++ and Objective-C write brace initialization as ``T v{...}`` and
# ``return {...}``; a brace after a name opens a block only after one of
# these words, in a statement led by one of the leading keywords, in an
# Objective-C method definition or after a trailing return type.
_C_BLOCK_WORDS = frozenset(
    {
        "else",
        "do",
        "try",
        "const",
        "override",
        "final",
        "noexcept",
        "mutable",
        "volatile",
        "struct",
        "class",
        "union",
        "enum",
        "namespace",
    }
)
_C_LEADING = frozenset(
    {
        "class",
        "struct",
        "union",
        "enum",
        "namespace",
        "extern",
        "template",
        "interface",
        "implementation",
        "protocol",
    }
)
# C#: a statement holding one of these words (or "=" or "=>") at its own
# level is an expression, so a "{" in it starts an object or collection
# initializer, a switch expression or a "with" expression, not a block.
_CS_EXPR_WORDS = frozenset({"new", "return", "yield", "throw", "await", "with"})
_OBJC_LINE = re.compile(r"@(?:interface|implementation|protocol|end)(?![A-Za-z0-9_])")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _Leading:
    """Cache of "does the statement at ``start`` begin with a block keyword?"."""

    def __init__(self, flat: str, language: str) -> None:
        self.flat = flat
        self.keywords = _BLOCK_KEYWORDS.get(language) or (
            _C_LEADING if language in _C_LIKE else frozenset()
        )
        self.start = -1
        self.value = False

    def __call__(self, start: int, stop: int) -> bool:
        if start != self.start:
            self.start = start
            self.value = False
            for count, m in enumerate(_WORD.finditer(self.flat, start, stop)):
                if m.group() in self.keywords:
                    self.value = True
                    break
                if count >= 5:
                    break
        return self.value


_GO_HEADERS = frozenset({"if", "for", "switch", "select", "else"})


def _go_header(flat: str, start: int, stop: int) -> bool:
    # In Go, ";" mostly separates the parts of an if/for/switch header,
    # which stays one statement up to its "{".
    m = _WORD.search(flat, start, stop)
    return m is not None and m.group() in _GO_HEADERS


def _block_brace(
    flat: str,
    i: int,
    k: int,
    floor: int,
    language: str,
    leading: _Leading,
    *,
    expr: bool = False,
    inside: bool = False,
) -> bool:
    """Does the ``{`` at ``i`` open a block (rather than an object or struct literal)?

    ``k`` is the last non-blank index before it in the statement (or ``-1``);
    ``expr`` (C#) says the statement is an expression so far and ``inside``
    that the brace sits inside brackets.
    """
    if k < floor:
        return True
    c = flat[k]
    arrow = c == ">" and k > floor and flat[k - 1] == "="
    if language == "csharp":
        if arrow:
            return True  # a lambda body
        if expr or inside:
            return False  # an initializer, switch or with expression
        return c in ")]>:;}" or _is_word(c)
    if c == ")" or arrow or (c == "=" and language in _EQ_BLOCK):
        return True
    if language in _C_LIKE:
        if c == ":":
            return True  # case 1: {
        if not _is_word(c):
            return c in ";}"
        s = k
        while s > floor and _is_word(flat[s - 1]):
            s -= 1
        return (
            flat[s : k + 1] in _C_BLOCK_WORDS
            or leading(floor, i)
            or (language == "objc" and flat[floor] in "-+")
            or flat.find("->", max(floor, i - 256), i) >= 0
        )
    if language in _BLOCK_KEYWORDS:
        # Go and Rust: a statement led by a block keyword opens a block
        # ("for i := 0; i < n; i++ {", "if v[0] {"), unless the brace sits
        # where a value goes; otherwise "Name{" is a struct literal.
        if c in "=,(:":
            return False
        if language == "rust" and c == "|":
            return True  # a closure body: |x| { ... }
        return leading(floor, i)
    if _is_word(c):
        s = k
        while s > floor and _is_word(flat[s - 1]):
            s -= 1
        word = flat[s : k + 1]
        if language in ("javascript", "typescript"):
            return word not in _JS_KEYWORD_EXPR
        return True
    return c in ";}"


def _c_family(b: _Builder, flat: str, language: str, stops: frozenset[int] = frozenset()) -> None:
    """Bracket-balanced statements; ``stops`` are offsets that end one (PHP ``?>``)."""
    n = len(flat)
    asi = language in _ASI_LANGUAGES
    directives = language in _PREPROCESSED
    csharp = language == "csharp"
    objc = language == "objc"
    leading = _Leading(flat, language)
    scopes: list[list[str]] = [[]]
    start: int | None = None
    last_sig = -1  # last non-blank index of the current statement
    next_sig = -1  # first non-blank index after the latest line break looked at
    expr = False  # C#: the statement is an expression so far
    line_stmt = False  # an Objective-C @interface/@implementation/@end line
    i = 0
    while i < n:
        c = flat[i]
        if stops and start is not None and i in stops:
            b.add(start, i)
            start = None
        if start is None:
            if c in _WS:
                i += 1
                continue
            if directives and c == "#" and _line_start(flat, i):
                # A preprocessor directive is its own statement, to the end of
                # its line (C: after line splices).
                e = _directive_end(flat, i, splices=not csharp)
                b.add(i, e)
                i = e
                continue
            start = i
            last_sig = -1
            expr = False
            line_stmt = objc and _OBJC_LINE.match(flat, i) is not None
        cur = scopes[-1]
        if c in "([":
            cur.append(c)
        elif c in ")]":
            if cur:
                cur.pop()
        elif c == "{":
            if _block_brace(
                flat, i, last_sig, start, language, leading, expr=expr, inside=bool(cur)
            ):
                b.add(start, i + 1)
                start = None
                scopes.append([])
            else:
                cur.append("{")
        elif c == "}":
            if cur and cur[-1] == "{":
                cur.pop()
            elif not cur and len(scopes) > 1:
                b.add(start, i)
                scopes.pop()
                # "}" alone on its line is a statement; "});" or "} else {" go on.
                j = i + 1
                while j < n and flat[j] in " \t\r":
                    j += 1
                if j >= n or flat[j] == "\n":
                    b.add(i, i + 1)
                    start = None
                else:
                    start = i
                    last_sig = i
                i += 1
                continue
        elif c == ";" and not cur and not (language == "go" and _go_header(flat, start, i)):
            b.add(start, i + 1)
            start = None
            i += 1
            continue
        elif c == "\n" and not cur and (asi or line_stmt):
            if not line_stmt and next_sig <= i:
                j = i + 1
                while j < n and flat[j] in _WS:
                    j += 1
                next_sig = j
            if line_stmt or not _continues(flat, start, last_sig, next_sig):
                b.add(start, i)
                start = None
                i += 1
                continue
        elif csharp and not cur and not expr:
            expr = _cs_expression(flat, i, c)
        if c not in _WS:
            last_sig = i
        i += 1
    if start is not None:
        b.add(start, n)


def _line_start(flat: str, i: int) -> bool:
    k = i - 1
    while k >= 0 and flat[k] in " \t\f\v":
        k -= 1
    return k < 0 or flat[k] == "\n"


def _directive_end(flat: str, i: int, *, splices: bool) -> int:
    """The line break ending the directive at ``i`` (or the end of ``flat``)."""
    n = len(flat)
    e = flat.find("\n", i)
    while splices and e >= 0:
        k = e - 1
        if k >= i and flat[k] == "\r":
            k -= 1
        if k < i or flat[k] != "\\":
            break
        e = flat.find("\n", e + 1)
    return n if e < 0 else e


def _cs_expression(flat: str, i: int, c: str) -> bool:
    """Does the character at ``i`` make a C# statement an expression?"""
    if c == "=":
        # "=", "+=", "??=" and "=>", not "==", "!=", "<=" or ">=".
        return flat[i + 1 : i + 2] != "=" and (i == 0 or flat[i - 1] not in "=!<>")
    if not ("a" <= c <= "z") or (i > 0 and _is_word(flat[i - 1])):
        return False
    m = _WORD.match(flat, i)
    if m is None or m.group() not in _CS_EXPR_WORDS:
        return False
    # "where T : new()" is a constraint, not an object creation.
    return not (m.group() == "new" and flat.startswith("()", m.end()))


def _continues(flat: str, start: int, k: int, j: int) -> bool:
    """Does the statement go on past a line break?

    ``k`` is its last non-blank index (or ``-1``); ``j`` is the first
    non-blank index after the break.
    """
    if k < start:
        return False
    c = flat[k]
    if c in _LINE_END_OPS:
        # An operator at the end of the line continues it, except x++ / x--.
        return not (c in "+-" and k > start and flat[k - 1] == c)
    if j >= len(flat):
        return False
    nxt = flat[j]
    if nxt == "." and not flat.startswith("...", j):
        return True
    return flat.startswith(("?.", "?:", "??", "&&", "||"), j)


# --- Python ---------------------------------------------------------------------------


class _PyOffsets:
    """AST (line, UTF-8 byte column) to ``str`` offsets."""

    def __init__(self, text: str, index: LineIndex) -> None:
        self.text = text
        self.index = index
        self.lines = text.split("\n")
        self.cache: dict[int, bool] = {}

    def at(self, line: int, col: int) -> int:
        base = self.index.line_start(line)
        if line == 1 and self.text.startswith("\ufeff"):
            base += 1  # the AST was parsed without the byte order mark
        row = self.lines[line - 1]
        if line == 1:
            row = row.removeprefix("\ufeff")
        ascii_row = self.cache.get(line)
        if ascii_row is None:
            ascii_row = row.isascii()
            self.cache[line] = ascii_row
        if ascii_row:
            return base + col
        return base + len(row.encode("utf-8", "surrogateescape")[:col].decode("utf-8", "ignore"))


def _blocks(node: ast.AST) -> list[list[ast.stmt]]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.body]
    if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)):
        return [node.body, node.orelse]
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return [node.body]
    if isinstance(node, (ast.Try, ast.TryStar)):
        return [node.body, *[h.body for h in node.handlers], node.orelse, node.finalbody]
    if isinstance(node, ast.Match):
        return [c.body for c in node.cases]
    return []


def _python(b: _Builder, tree: ast.Module, text: str, index: LineIndex) -> None:
    pos = _PyOffsets(text, index)

    def start_of(node: ast.stmt) -> int:
        decorators = getattr(node, "decorator_list", None)
        if decorators:
            first = decorators[0]
            line_start = index.line_start(first.lineno)
            at = text.rfind("@", line_start, pos.at(first.lineno, first.col_offset))
            return at if at >= 0 else pos.at(first.lineno, first.col_offset)
        return pos.at(node.lineno, node.col_offset)

    def end_of(node: ast.stmt) -> int:
        line = node.end_lineno or node.lineno
        col = node.end_col_offset if node.end_col_offset is not None else 0
        return pos.at(line, col)

    # Explicit work stack: deep nesting cannot overflow the interpreter stack.
    work: list[ast.stmt] = list(reversed(tree.body))
    while work:
        node = work.pop()
        blocks = [blk for blk in _blocks(node) if blk]
        start = start_of(node)
        if not blocks:
            b.add(start, end_of(node))
            continue
        if isinstance(node, ast.Match):
            header_end = index.line_start(node.cases[0].pattern.lineno)
        else:
            header_end = start_of(blocks[0][0])
        b.add(start, header_end)
        cursor = header_end
        children: list[ast.stmt] = []
        for k, block in enumerate(blocks):
            first = start_of(block[0])
            if k > 0 or isinstance(node, ast.Match):
                b.add(cursor, first)  # "else:", "except E:", "case x:" and the like
            children.extend(block)
            cursor = end_of(block[-1])
        work.extend(reversed(children))


# --- Entry point ----------------------------------------------------------------------


def split(
    text: str | None,
    language: str,
    result: LexResult,
    masked: str,
    *,
    python_ast: ast.Module | None = None,
    path: str | None = None,
) -> tuple[Statement, ...]:
    """The logical statements of ``text`` (see the module docstring)."""
    if not text:
        return ()
    index = LineIndex(text)
    flat = _flat(lexers.code_only(text, result), result)
    if text.startswith("\ufeff"):
        flat = " " + flat[1:]  # a byte order mark is whitespace, never statement text
    b = _Builder(text, masked, flat, index)
    fam = lexers.family(language, path)
    if language == "python" and fam == "python":
        lone_cr = "\r" in text and text.replace("\r\n", "").count("\r") > 0
        if python_ast is not None and not lone_cr:
            _python(b, python_ast, text, index)
        else:
            _lines(b, flat, brackets=True, shell_esc="\\")
        return b.done()
    if fam == "c" or (fam == "sfc" and language in ("javascript", "typescript")):
        _c_family(b, flat, language)
    elif fam == "php":
        # Code regions only (markup is blank); "?>" ends a statement.
        _c_family(b, flat, language, frozenset(end for _, end in result.regions or ()))
    elif fam == "shell":
        _lines(b, flat, joins=_joining_newlines(text, result), shell_esc="\\", pipes=True)
    elif fam == "dockerfile":
        _lines(
            b,
            flat,
            joins=_joining_newlines(text, result),
            shell_esc=lexers.docker_escape(text),
            skip_blank_continuations=True,
        )
    elif fam == "yaml":
        _lines(b, flat, joins=_joining_newlines(text, result))
    elif fam == "toml":
        _lines(b, flat, brackets=True)
    elif fam == "sql":
        _sql(b, flat)
    elif fam in _SCRIPT:
        _script(b, flat, fam, _joining_newlines(text, result), _bodies(text, result))
    else:
        _lines(b, flat)
    return b.done()
