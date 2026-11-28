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
  ``fn`` or ``struct``). JavaScript, TypeScript, Go and Kotlin also end a
  statement at a line break unless the line ends with an operator or the next
  line starts with ``.``, ``?.``, ``&&`` or ``||``; Java and Rust do not.
- Shell and Dockerfile: physical lines joined by line continuations, trailing
  ``|``/``&&``/``||``, multi-line strings and heredoc bodies.
- YAML: physical lines joined by multi-line strings and block scalar bodies.
- TOML: lines joined by multi-line strings and open brackets.
- SQL: ``;``-separated.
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
    n = len(flat)
    start = 0
    depth = 0
    i = 0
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
        if nl >= n:
            break
        join = nl in joins or (brackets and depth > 0)
        if not join and shell_esc is not None:
            join = _shell_continues(
                flat, start, nl, shell_esc, pipes=pipes, skip_blank=skip_blank_continuations
            )
        if not join:
            b.add(start, nl)
            start = nl + 1
        i = nl + 1
    b.add(start, n)


def _shell_continues(
    flat: str, start: int, nl: int, esc: str, *, pipes: bool, skip_blank: bool
) -> bool:
    """Does the statement go on past the line break at ``nl``?"""
    k = nl - 1
    if k >= start and flat[k] == "\r":
        k -= 1
    if skip_blank:
        # Dockerfile: whitespace may follow the escape, and blank and comment
        # lines inside a continuation are skipped.
        while k >= start and flat[k] in _WS:
            k -= 1
    if k < start:
        return False
    if flat[k] == esc:
        run = 0
        while k - run >= start and flat[k - run] == esc:
            run += 1
        return run % 2 == 1
    if not pipes:
        return False
    while k >= start and flat[k] in " \t":
        k -= 1
    if k < start:
        return False
    if flat[k] == "|":
        return True
    return flat[k] == "&" and k > start and flat[k - 1] == "&"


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
_ASI_LANGUAGES = frozenset({"javascript", "typescript", "go", "kotlin"})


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
        }
    ),
}
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _Leading:
    """Cache of "does the statement at ``start`` begin with a block keyword?"."""

    def __init__(self, flat: str, language: str) -> None:
        self.flat = flat
        self.keywords = _BLOCK_KEYWORDS.get(language, frozenset())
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


def _block_brace(flat: str, i: int, floor: int, language: str, leading: _Leading) -> bool:
    """Does the ``{`` at ``i`` open a block (rather than an object or struct literal)?"""
    k = i - 1
    while k >= floor and flat[k] in _WS:
        k -= 1
    if k < floor:
        return True
    c = flat[k]
    if c == ")":
        return True
    if c == ">" and k > floor and flat[k - 1] == "=":
        return True
    if language in _BLOCK_KEYWORDS and (_is_word(c) or c == ">"):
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


def _c_family(b: _Builder, flat: str, language: str) -> None:
    n = len(flat)
    asi = language in _ASI_LANGUAGES
    leading = _Leading(flat, language)
    scopes: list[list[str]] = [[]]
    start: int | None = None
    i = 0
    while i < n:
        c = flat[i]
        if start is None:
            if c in _WS:
                i += 1
                continue
            start = i
        cur = scopes[-1]
        if c in "([":
            cur.append(c)
        elif c in ")]":
            if cur:
                cur.pop()
        elif c == "{":
            if _block_brace(flat, i, start, language, leading):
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
        elif c == ";" and not cur and not (language == "go" and _go_header(flat, start, i)):
            b.add(start, i + 1)
            start = None
        elif c == "\n" and not cur and asi and not _continues(flat, start, i):
            b.add(start, i)
            start = None
        i += 1
    if start is not None:
        b.add(start, n)


def _continues(flat: str, start: int, nl: int) -> bool:
    k = nl - 1
    while k >= start and flat[k] in " \t\r\f\v":
        k -= 1
    if k < start:
        return False
    c = flat[k]
    if c in _LINE_END_OPS:
        # An operator at the end of the line continues it, except x++ / x--.
        return not (c in "+-" and k > start and flat[k - 1] == c)
    j = nl + 1
    n = len(flat)
    while j < n and flat[j] in _WS:
        j += 1
    if j >= n:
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
        row = self.lines[line - 1]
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
    elif fam == "shell":
        _lines(b, flat, joins=_joining_newlines(text, result), shell_esc="\\", pipes=True)
    elif fam == "dockerfile":
        _lines(
            b,
            flat,
            joins=_joining_newlines(text, result),
            shell_esc=lexers.docker_escape(text),
            pipes=True,
            skip_blank_continuations=True,
        )
    elif fam == "yaml":
        _lines(b, flat, joins=_joining_newlines(text, result))
    elif fam == "toml":
        _lines(b, flat, brackets=True)
    elif fam == "sql":
        _sql(b, flat)
    else:
        _lines(b, flat)
    return b.done()
