"""String and comment span lexers per language family (SPEC 5.5).

:func:`lex` returns a :class:`LexResult`: the top-level :class:`StringSpan` and
:class:`CommentSpan` values of a text in source order. Offsets are absolute
``str`` indices into the text (``end`` exclusive); :class:`LineIndex` maps them
to 1-based ``(line, column)`` in Git line numbering. A string's
``interpolations`` are code ranges (f-string fields, template ``${}``, shell
``$(...)``) that may hold nested spans of their own.

Every lexer is a hand-written, single-pass scanner with an explicit frame
stack: it never recurses on input nesting, never raises, and runs in time
linear in the input. Nesting deeper than :data:`MAX_DEPTH` stops the lexer.
Any unterminated construct or desync sets ``partial`` with an issue naming the
line, so a caller never masks text silently. Output depends only on the input
text (identifier characters are ASCII word characters plus every non-ASCII
code point, never the interpreter's Unicode tables), so it is identical on
every supported Python version.

Families: Python; C-family (JavaScript/TypeScript with regex literals and JSX,
Go, Rust, Java, Kotlin); shell and Dockerfile; YAML, TOML and
requirements-style hash comments; SQL; JSON and JSONC; Vue/Svelte ``<script>``
blocks. Markdown and plain text have no spans.

Conventions:

- JavaScript regex literals, JSX text and SQL quoted identifiers are code, not
  spans; they are only recognised so that quotes and comment markers inside
  them are skipped. JSX is recognised in every JavaScript file and in
  ``.tsx``, at expression start only.
- An interpolation range is the code alone; its ``${``/``{``/``$(`` and closing
  delimiters, a Python ``!r`` conversion and a format spec are string content.
- A heredoc or YAML block scalar has no opening delimiter: its span is the
  body (``start == content_start``); a heredoc's span ends with its
  delimiter line. Dockerfile ``RUN <<EOF`` bodies are heredoc spans too.
- Comment spans never include the line break or a CR before it.
"""

from __future__ import annotations

import bisect
import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal, NamedTuple, cast

__all__ = [
    "MAX_DEPTH",
    "CommentKind",
    "CommentSpan",
    "Interp",
    "LexResult",
    "LineIndex",
    "ScriptBlock",
    "Span",
    "StringKind",
    "StringSpan",
    "code_only",
    "docker_escape",
    "family",
    "flatten",
    "lex",
    "mask",
    "position",
    "script_blocks",
]

MAX_DEPTH = 64
"""Deepest nesting of strings inside interpolations (and of JSX elements)."""

_MAX_ISSUES = 20

StringKind = Literal["plain", "raw", "template", "fstring", "tstring", "heredoc", "char", "regex"]
CommentKind = Literal["line", "block", "doc"]


# --- Span types ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Interp:
    """A code range inside a string (``start``/``end`` exclude the delimiters)."""

    start: int
    end: int
    spans: tuple[StringSpan | CommentSpan, ...] = ()


@dataclass(frozen=True, slots=True)
class StringSpan:
    """A string literal: ``start..end`` with prefix and delimiters, content inside."""

    kind: StringKind
    start: int
    end: int
    content_start: int
    content_end: int
    interpolations: tuple[Interp, ...] = ()


@dataclass(frozen=True, slots=True)
class CommentSpan:
    """A comment: ``start..end`` with its markers (never the line break)."""

    kind: CommentKind
    start: int
    end: int
    content_start: int
    content_end: int


Span = StringSpan | CommentSpan


@dataclass(frozen=True, slots=True)
class LexResult:
    """Top-level spans in source order.

    ``regions`` lists the code ranges of a file that is mostly markup (Vue and
    Svelte ``<script>`` contents); ``None`` means the whole text is code.
    """

    spans: tuple[Span, ...] = ()
    partial: bool = False
    issues: tuple[str, ...] = ()
    regions: tuple[tuple[int, int], ...] | None = None


_EMPTY = LexResult()


class LineIndex:
    """Maps ``str`` offsets to 1-based ``(line, column)`` in Git line numbering.

    Lines split on LF; a CR before LF belongs to its line, and a final LF does
    not start a new line. Offsets past the end map to the last line.
    """

    __slots__ = ("_length", "_starts")

    def __init__(self, text: str) -> None:
        starts = [0]
        find = text.find
        i = find("\n")
        while i >= 0:
            starts.append(i + 1)
            i = find("\n", i + 1)
        if len(starts) > 1 and starts[-1] == len(text):
            starts.pop()
        self._starts = starts
        self._length = len(text)

    @property
    def line_count(self) -> int:
        return len(self._starts) if self._length else 0

    def line_of(self, offset: int) -> int:
        """1-based line holding ``offset``."""
        return bisect.bisect_right(self._starts, offset)

    def position(self, offset: int) -> tuple[int, int]:
        """1-based ``(line, column)`` of ``offset``."""
        line = bisect.bisect_right(self._starts, offset)
        return line, offset - self._starts[line - 1] + 1

    def line_start(self, line: int) -> int:
        """Offset of the first character of 1-based ``line``."""
        return self._starts[line - 1]

    def offset(self, line: int, column: int) -> int:
        """Offset of 1-based ``(line, column)``."""
        return self._starts[line - 1] + column - 1


def position(text: str, offset: int) -> tuple[int, int]:
    """1-based ``(line, column)`` of ``offset`` in ``text`` (Git numbering)."""
    return LineIndex(text).position(offset)


# --- Shared scanning helpers -------------------------------------------------------


def _is_word(c: str) -> bool:
    # Deliberately independent of the Unicode database (stable across Pythons).
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c == "_" or c >= "\x80"


_JS_WORD_RUN = re.compile(r"[A-Za-z0-9_$\x80-\U0010ffff]+")
_HSPACE = re.compile(r"[ \t]*")
_SPACE = re.compile(r"[ \t\r\n\f\v]*")
_NON_BREAK = re.compile(r"[^\r\n]")


class _Abort(Exception):
    """Nesting limit reached; the lexer stops at ``pos``."""

    def __init__(self, pos: int) -> None:
        super().__init__(pos)
        self.pos = pos


class _Base:
    # Characters besides LF that end a line comment in the language (Python,
    # JavaScript, C and others also break lines at a lone CR, JavaScript at
    # U+2028/U+2029), and ones some readers of the language may take as a
    # line break: a line comment holding one of those is ``partial``.
    breaks = ""
    unsure_breaks = ""

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        self.text = text
        self.start = start
        self.end = end
        self.out: list[Span] = []
        self.issues: list[str] = []
        self.partial = False
        self._index = index

    @property
    def index(self) -> LineIndex:
        if self._index is None:
            self._index = LineIndex(self.text)
        return self._index

    def issue(self, offset: int, message: str) -> None:
        self.partial = True
        if len(self.issues) < _MAX_ISSUES:
            self.issues.append(f"line {self.index.line_of(offset)}: {message}")
        elif len(self.issues) == _MAX_ISSUES:
            self.issues.append("further lexer issues omitted")

    def eol(self, pos: int) -> int:
        e = self.text.find("\n", pos, self.end)
        return self.end if e < 0 else e

    def trim_cr(self, lo: int, e: int) -> int:
        return e - 1 if e > lo and self.text[e - 1] == "\r" else e

    def esc_skip(self, j: int) -> int:
        # A backslash escapes one character; before CRLF it escapes both.
        return j + 3 if self.text.startswith("\r\n", j + 1) else j + 2

    def line_comment(self, pos: int, marker: int, kind: CommentKind = "line") -> CommentSpan:
        e = self.comment_break(pos + marker, self.trim_cr(pos, self.eol(pos)))
        return CommentSpan(kind, pos, e, min(pos + marker, e), e)

    def comment_break(self, lo: int, e: int) -> int:
        """Where a line comment running from ``lo`` to the line end ``e`` really ends."""
        chars = self.breaks + self.unsure_breaks
        if not chars or lo >= e:
            return e
        m = _rx(chars).search(self.text, lo, e)
        if m is None:
            return e
        if m.group() in self.breaks:
            return m.start()
        self.issue(
            m.start(), f"line break U+{ord(m.group()):04X} inside a comment: readers disagree"
        )
        return e

    def result(self) -> LexResult:
        return LexResult(tuple(self.out), self.partial, tuple(self.issues))


_RX_CACHE: dict[str, re.Pattern[str]] = {}


def _rx(chars: str) -> re.Pattern[str]:
    pattern = _RX_CACHE.get(chars)
    if pattern is None:
        pattern = re.compile("[" + "".join(re.escape(c) for c in chars) + "]")
        _RX_CACHE[chars] = pattern
    return pattern


def _scan_quoted(
    lx: _Base,
    pos: int,
    quote: str,
    *,
    escapes: bool,
    multiline: bool,
    limit: int | None = None,
    breaks: str = "",
) -> tuple[int, int, bool]:
    """Scan a simple quoted body starting after the opening quote.

    Returns ``(content_end, end, terminated)``; nothing past ``limit``.
    ``breaks`` are characters besides LF that end a single-line body.
    """
    text = lx.text
    end = lx.end if limit is None else limit
    rx = _rx(quote + ("\\" if escapes else "") + ("" if multiline else "\n" + breaks))
    i = pos
    while True:
        m = rx.search(text, i, end)
        if m is None:
            return end, end, False
        j = m.start()
        c = text[j]
        if c == "\\":
            i = lx.esc_skip(j)
            continue
        if c == "\n":
            e = lx.trim_cr(pos, j)
            return e, e, False
        if c != quote[0]:
            return j, j, False  # a line break in ``breaks``
        return j, j + len(quote), True


# --- Python ----------------------------------------------------------------------

_PY_PREFIX_KIND: dict[str, StringKind] = {
    "r": "raw",
    "u": "plain",
    "b": "plain",
    "br": "raw",
    "rb": "raw",
    "f": "fstring",
    "fr": "fstring",
    "rf": "fstring",
    "t": "tstring",
    "tr": "tstring",
    "rt": "tstring",
}
_PY_TOP = _rx("#'\"\\")
_PY_INTERP = _rx("#'\"\\(){}[]!:")


class _PyCode:
    __slots__ = ("depth", "interp_start", "spans")

    def __init__(self, interp_start: int | None, spans: list[Span]) -> None:
        self.interp_start = interp_start
        self.spans = spans
        self.depth = 0


class _PyStr:
    __slots__ = ("cstart", "fields", "fmt", "interps", "kind", "quote", "raw", "start", "triple")

    def __init__(
        self, kind: StringKind, start: int, cstart: int, quote: str, triple: bool, raw: bool
    ) -> None:
        self.kind = kind
        self.start = start
        self.cstart = cstart
        self.quote = quote
        self.triple = triple
        self.raw = raw
        self.fmt = kind in ("fstring", "tstring")
        self.interps: list[Interp] = []
        # Open replacement fields, innermost last: "expr" (code frame above),
        # "tail" (after a !conversion) or "spec" (in the format spec).
        self.fields: list[str] = []


# PEP 263 cookie; names Python reads like UTF-8 or Latin-1 are allowed.
_COOKIE = re.compile(r"[ \t\f]*#[^\r\n]*?coding[:=][ \t]*([-A-Za-z0-9_.]+)")
_COOKIE_BLANK = re.compile(r"[ \t\f]*(?:#[^\r\n]*)?\r?(?:\n|$)")
_SAFE_ENCODINGS = frozenset(
    {
        "utf-8",
        "utf8",
        "u8",
        "utf",
        "cp65001",
        "iso-8859-1",
        "iso8859-1",
        "8859",
        "latin1",
        "l1",
        "cp819",
        "ascii",
        "us-ascii",
        "us",
        "646",
        "cp367",
        "cp1252",
        "windows-1252",
    }
)


def _normal_encoding(name: str) -> str:
    # As the tokenizer's get_normal_name: utf-8* and latin-1* spellings.
    name = name.lower().replace("_", "-")
    if name == "utf-8" or name.startswith("utf-8-"):
        return "utf-8"
    for latin in ("latin-1", "iso-8859-1", "iso-latin-1"):
        if name == latin or name.startswith(latin + "-"):
            return "iso-8859-1"
    return name


def _cookie_issue(text: str, start: int) -> tuple[int, str] | None:
    """An encoding cookie on line 1 or 2 that is not ASCII-compatible."""
    pos = start
    for _line in range(2):
        nl = text.find("\n", pos, pos + 4096)
        stop = len(text) if nl < 0 else nl
        m = _COOKIE.match(text, pos, min(stop, pos + 4096))
        if m is not None:
            name = _normal_encoding(m.group(1))
            if name not in _SAFE_ENCODINGS:
                return pos, m.group(1)
            return None
        if nl < 0 or _COOKIE_BLANK.match(text, pos, nl + 1) is None:
            return None  # a code line ends the search for a cookie
        pos = nl + 1
    return None


class _PythonLexer(_Base):
    breaks = "\r"

    def run(self) -> LexResult:
        stack: list[_PyCode | _PyStr] = [_PyCode(None, self.out)]
        pos = self.start
        cookie = _cookie_issue(self.text, self.start)
        if cookie is not None:
            self.issue(
                cookie[0],
                f"encoding cookie {cookie[1][:40]!r}: Python decodes this file differently",
            )
        try:
            pos = self._loop(stack, pos)
            self._finish(stack, self.end, report=True)
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._finish(stack, stop.pos, report=False)
        return self.result()

    def _prefix(self, pos: int, floor: int) -> tuple[int, StringKind, bool]:
        text = self.text
        for size in (2, 1):
            s = pos - size
            if s < floor:
                continue
            word = text[s:pos]
            if not word.isascii():
                continue
            kind = _PY_PREFIX_KIND.get(word.lower())
            if kind is not None and (s == floor or not _is_word(text[s - 1])):
                return s, kind, "r" in word.lower()
        return pos, "plain", False

    def _loop(self, stack: list[_PyCode | _PyStr], pos: int) -> int:
        text, end = self.text, self.end
        while pos < end:
            fr = stack[-1]
            if isinstance(fr, _PyCode):
                interp = fr.interp_start is not None
                m = (_PY_INTERP if interp else _PY_TOP).search(text, pos, end)
                if m is None:
                    return end
                pos = m.start()
                c = text[pos]
                if c == "#":
                    span = self.line_comment(pos, 1)
                    fr.spans.append(span)
                    pos = span.end
                elif c == "\\":
                    pos = self.esc_skip(pos)
                elif c in "'\"":
                    start, kind, raw = self._prefix(pos, self.start)
                    triple = text.startswith(c * 3, pos)
                    width = 3 if triple else 1
                    stack.append(_PyStr(kind, start, pos + width, c, triple, raw))
                    if len(stack) > 2 * MAX_DEPTH + 1:
                        raise _Abort(pos)
                    pos += width
                elif c in "([{":
                    fr.depth += 1
                    pos += 1
                elif c in ")]":
                    fr.depth = max(fr.depth - 1, 0)
                    pos += 1
                elif c == "}":
                    if fr.depth:
                        fr.depth -= 1
                    else:
                        owner = self._close_interp(stack, pos)
                        owner.fields.pop()
                    pos += 1
                elif c == "!":
                    if fr.depth == 0 and not text.startswith("=", pos + 1):
                        self._close_interp(stack, pos).fields[-1] = "tail"
                        pos += 1
                    else:
                        pos += 2 if text.startswith("=", pos + 1) else 1
                else:  # ":"
                    if fr.depth == 0:
                        self._close_interp(stack, pos).fields[-1] = "spec"
                    pos += 1
                continue
            pos = self._string(stack, fr, pos)
        return pos

    def _string(self, stack: list[_PyCode | _PyStr], s: _PyStr, pos: int) -> int:
        text, end = self.text, self.end
        mode = s.fields[-1] if s.fields else "content"
        chars = s.quote + "\\\n"
        if s.fmt:
            chars += "{}"
            if mode == "tail":
                chars += ":"
        m = _rx(chars).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\\":
            if s.fmt and text[pos + 1 : pos + 2] in ("{", "}"):
                return pos + 1  # a backslash never escapes a brace: f"\{x}" has a field
            if not s.raw and text.startswith("N{", pos + 1):
                close = text.find("}", pos + 3, min(end, pos + 200))
                if close >= 0 and "\n" not in text[pos:close]:
                    return close + 1
            return self.esc_skip(pos)
        if c == "\n":
            if s.triple:
                return pos + 1
            self.issue(s.start, "unterminated string")
            e = self.trim_cr(s.cstart, pos)
            self._close_string(stack, e, e)
            return pos
        if c == s.quote:
            if not s.triple:
                self._close_string(stack, pos, pos + 1)
                return pos + 1
            if text.startswith(c * 3, pos):
                if s.fields:
                    self.issue(s.start, "unterminated replacement field")
                self._close_string(stack, pos, pos + 3)
                return pos + 3
            return pos + 1
        if c == "{":
            if mode == "content" and text.startswith("{{", pos):
                return pos + 2
            s.fields.append("expr")
            stack.append(_PyCode(pos + 1, []))
            if len(stack) > 2 * MAX_DEPTH + 1:
                raise _Abort(pos)
            return pos + 1
        if c == "}":
            if mode == "content":
                return pos + 2 if text.startswith("}}", pos) else pos + 1
            s.fields.pop()
            return pos + 1
        # ":" after a conversion starts the format spec.
        s.fields[-1] = "spec"
        return pos + 1

    def _close_interp(self, stack: list[_PyCode | _PyStr], pos: int) -> _PyStr:
        fr = cast("_PyCode", stack.pop())
        owner = cast("_PyStr", stack[-1])
        owner.interps.append(Interp(fr.interp_start or 0, pos, tuple(fr.spans)))
        return owner

    def _close_string(self, stack: list[_PyCode | _PyStr], cend: int, end: int) -> None:
        s = cast("_PyStr", stack.pop())
        parent = cast("_PyCode", stack[-1])
        parent.spans.append(StringSpan(s.kind, s.start, end, s.cstart, cend, tuple(s.interps)))

    def _finish(self, stack: list[_PyCode | _PyStr], at: int, *, report: bool) -> None:
        while len(stack) > 1:
            fr = stack[-1]
            if isinstance(fr, _PyStr):
                if report:
                    self.issue(fr.start, "unterminated string")
                self._close_string(stack, max(at, fr.cstart), max(at, fr.cstart))
            else:
                if report:
                    self.issue(fr.interp_start or at, "unterminated replacement field")
                self._close_interp(stack, at)


# --- C family: JavaScript/TypeScript, Go, Rust, Java, Kotlin -------------------------

_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "instanceof",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "case",
        "do",
        "else",
        "yield",
        "await",
    }
)
_JS_LINE_BREAK = re.compile("[\r\n\u2028\u2029]")
_JSX_NAME = re.compile(r"[A-Za-z0-9_$.:\-\x80-\U0010ffff]+")
_NESTED_COMMENT = re.compile(r"/\*|\*/")
_REGEX_BODY = re.compile("[\\\\/\\[\\]\n\r\u2028\u2029]")
_CONTEXTUAL_KEYWORDS = frozenset({"of", "await", "yield"})
_KOTLIN_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HEX = frozenset("0123456789abcdefABCDEF")


_CONTROL_HEADS = frozenset({"if", "while", "for", "with"})
# Groovy \u escapes that move a boundary, by region (see _groovy_regions):
# code (any escape is partial anyway), a comment, a '...' string, a GString
# ("$" starts an interpolation) and a slashy or dollar-slashy string.
_GROOVY_UNSAFE_ESCAPES = ("", "\n\r\"'*/\\", "\n\r\"'\\", "\n\r\"'\\$", "\n\r\"'\\$/")
# Line comment ends besides LF, per language (javac, tsc, clang, Roslyn and
# the others read a lone CR as a line break; Go and Rust do not). Kotlin
# reads sources through IntelliJ's text loading: not certain, so partial.
_JS_BREAKS = "\r\u2028\u2029"
_COMMENT_BREAKS = {
    "javascript": _JS_BREAKS,
    "typescript": _JS_BREAKS,
    "java": "\r",
    "c": "\r",
    "cpp": "\r",
    "objc": "\r",
    "csharp": "\r\x85\u2028\u2029",
    "swift": "\r",
    "dart": "\r",
    "scala": "\r",
    "groovy": "\r",
}
_UNSURE_BREAKS = {"kotlin": "\r"}
_BLOCK_WORDS = frozenset({"else", "do"})
_DOLLAR_RUN = re.compile(r"\$+")


class _CCode:
    __slots__ = (
        "braces",
        "ctrl_close",
        "depth",
        "fence",
        "fence_prev",
        "interp_start",
        "kind",
        "obj_close",
        "parens",
        "spans",
    )

    def __init__(self, kind: str, spans: list[Span], start: int) -> None:
        self.kind = kind  # "top" | "interp" | "jsx"
        self.spans = spans
        self.depth = 0
        self.fence = start
        self.fence_prev = "start"
        self.interp_start = start if kind == "interp" else None
        # For each open "(": does it start an if/while/for/with header? A "/"
        # after the ")" closing such a header starts a regex.
        self.parens: list[bool] = []
        self.ctrl_close = -1
        # For each open "{": does it open an object literal? A "/" after its
        # "}" is a division; after a block's "}" it starts a regex.
        self.braces: list[bool] = []
        self.obj_close = -1


class _CStr:
    __slots__ = ("cstart", "dollars", "interps", "kind", "start", "style")

    def __init__(
        self, kind: StringKind, start: int, cstart: int, style: str, dollars: int = 1
    ) -> None:
        self.kind = kind
        self.start = start
        self.cstart = cstart
        self.style = style  # "js" | "kt" | "kt-raw"
        self.dollars = dollars  # Kotlin multi-dollar strings: "$$" opens a template
        self.interps: list[Interp] = []


class _JsxTag:
    __slots__ = ("spans", "start")

    def __init__(self, start: int, spans: list[Span]) -> None:
        self.start = start
        self.spans = spans


class _JsxKids(_JsxTag):
    __slots__ = ()


_CFrame = _CCode | _CStr | _JsxTag


class _CLexer(_Base):
    def __init__(
        self,
        text: str,
        start: int,
        end: int,
        index: LineIndex | None,
        lang: str,
        *,
        jsx: bool = False,
        module: bool | None = None,
    ) -> None:
        super().__init__(text, start, end, index)
        self.lang = lang
        # A script (not a module) reads "<!--" as a line comment (ECMAScript
        # Annex B); None: either one (.js files run as both).
        self.module = module
        self.breaks = _COMMENT_BREAKS.get(lang, "")
        self.unsure_breaks = _UNSURE_BREAKS.get(lang, "")
        self.js = lang in ("javascript", "typescript")
        self.ts = lang == "typescript"
        self.jsx = jsx and self.js
        self.nested = lang in ("rust", "kotlin")
        self.no_regex_before = 0
        code = "/'\"{}"
        if lang in ("javascript", "typescript", "go", "kotlin"):
            code += "`"
        if self.js:
            code += "()<-"
        self.code_rx = _rx(code)

    def run(self) -> LexResult:
        stack: list[_CFrame] = [_CCode("top", self.out, self.start)]
        begin = self.start
        if self.js and self.text.startswith("#!", begin):
            # A hashbang line is a comment to JavaScript engines.
            span = self.line_comment(begin, 2)
            self.out.append(span)
            begin = span.end
            stack[0].fence = begin
        try:
            self._loop(stack, begin)
            self._finish(stack, self.end, report=True)
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._finish(stack, stop.pos, report=False)
        if self.lang in ("java", "kotlin"):
            self._unicode_escapes()
        return self.result()

    def _push(self, stack: list[_CFrame], frame: _CFrame, pos: int) -> None:
        stack.append(frame)
        if len(stack) > 2 * MAX_DEPTH + 1:
            raise _Abort(pos)

    # The token before ``pos`` decides whether "/" starts a regex and "<" JSX.
    def _prev(self, fr: _CCode, pos: int, *, inner: bool = False) -> str:
        text = self.text
        k = pos - 1
        fence = fr.fence
        while k >= fence and text[k] in " \t\r\n\f\v":
            k -= 1
        if k < fence:
            return fr.fence_prev
        c = text[k]
        if _is_word(c) or c == "$":
            s = k
            while s > fence and (_is_word(text[s - 1]) or text[s - 1] == "$"):
                s -= 1
            if s > fence and text[s - 1] == ".":
                return "value"  # a property name: obj.return, a.of
            return "op" if text[s : k + 1] in _REGEX_KEYWORDS else "value"
        if c == ")":
            return "op" if k == fr.ctrl_close else "value"
        if c == "]":
            return "value"
        if c == "}":
            return "value" if k == fr.obj_close else "op"
        if c in "+-" and k - 1 >= fence and text[k - 1] == c and not inner:
            # Postfix after a value on the same line; prefix otherwise
            # (a line break before "++" makes it prefix, by ASI).
            before = k - 2
            while before >= fence and text[before] in " \t\f\v":
                before -= 1
            if before >= fence and text[before] in "\r\n":
                return "op"
            return "value" if self._prev(fr, k - 1, inner=True) == "value" else "op"
        return "op"

    def _object_brace(self, fr: _CCode, pos: int) -> bool:
        # A "{" where a value goes opens an object literal; after ")", "=>",
        # a statement end or a block keyword it opens a block.
        text = self.text
        k = pos - 1
        while k >= fr.fence and text[k] in " \t\r\n\f\v":
            k -= 1
        if k < fr.fence:
            if fr.fence_prev == "start":
                return fr.kind != "top"  # "${ {a: 1} }" or "{ {a: 1} }" in JSX
            return fr.fence_prev == "op"
        c = text[k]
        if c in ")};{" or (c == ">" and k > fr.fence and text[k - 1] == "="):
            return False
        if _is_word(c) or c == "$":
            return self._word_before(fr, pos) in _REGEX_KEYWORDS - _BLOCK_WORDS
        return True

    def _word_before(self, fr: _CCode, pos: int) -> str:
        text = self.text
        k = pos - 1
        while k >= fr.fence and text[k] in " \t\r\n\f\v":
            k -= 1
        s = k
        while s >= fr.fence and (_is_word(text[s]) or text[s] == "$"):
            s -= 1
        return text[s + 1 : k + 1]

    def _emit(self, fr: _CCode, span: Span, *, value: bool = True) -> int:
        if value:
            fr.fence = span.end
            fr.fence_prev = "value"
        fr.spans.append(span)
        return span.end

    def _loop(self, stack: list[_CFrame], pos: int) -> None:
        end = self.end
        while pos < end:
            fr = stack[-1]
            if isinstance(fr, _CCode):
                pos = self._code(stack, fr, pos)
            elif isinstance(fr, _CStr):
                pos = self._template(stack, fr, pos)
            elif isinstance(fr, _JsxKids):
                pos = self._jsx_kids(stack, fr, pos)
            else:
                pos = self._jsx_tag(stack, fr, pos)

    def _code(self, stack: list[_CFrame], fr: _CCode, pos: int) -> int:
        text, end = self.text, self.end
        m = self.code_rx.search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "/":
            return self._slash(fr, pos)
        if c == '"':
            return self._dquote(stack, fr, pos)
        if c == "'":
            return self._squote(fr, pos)
        if c == "`":
            if self.lang == "kotlin":
                return self._kt_backtick(pos)
            if self.lang == "go":
                close = text.find("`", pos + 1, end)
                if close < 0:
                    self.issue(pos, "unterminated raw string")
                    return self._emit(fr, StringSpan("raw", pos, end, pos + 1, end))
                return self._emit(fr, StringSpan("raw", pos, close + 1, pos + 1, close))
            self._push(stack, _CStr("template", pos, pos + 1, "js"), pos)
            return pos + 1
        if c == "(":
            fr.parens.append(self._word_before(fr, pos) in _CONTROL_HEADS)
            return pos + 1
        if c == ")":
            if fr.parens and fr.parens.pop():
                fr.ctrl_close = pos
            return pos + 1
        if c == "{":
            if self.js:
                fr.braces.append(self._object_brace(fr, pos))
            if fr.kind != "top":
                fr.depth += 1
            return pos + 1
        if c == "}":
            if fr.kind == "top" or fr.depth:
                if fr.braces and fr.braces.pop():
                    fr.obj_close = pos
                if fr.depth:
                    fr.depth -= 1
                return pos + 1
            stack.pop()
            if fr.kind == "interp":
                owner = cast("_CStr", stack[-1])
                owner.interps.append(Interp(fr.interp_start or 0, pos, tuple(fr.spans)))
            return pos + 1
        if c == "-":
            if text.startswith("-->", pos) and self._html_close(fr, pos):
                # Annex B: "-->" at the start of a line is a line comment
                # (in a module it is a syntax error).
                return self._comment(fr, self.line_comment(pos, 3))
            return pos + 1
        # "<": an Annex B "<!--" comment, or JSX at expression start.
        if text.startswith("<!--", pos) and self.module is not True:
            if self.module is None:
                self.issue(pos, "<!-- is a comment in a script and code in a module")
            return self._comment(fr, self.line_comment(pos, 4))
        if not self.jsx:
            return pos + 1
        return self._jsx_open(stack, fr, pos)

    def _html_close(self, fr: _CCode, pos: int) -> bool:
        """Does only blank space or comments come before ``pos`` on its line?"""
        text = self.text
        spans = fr.spans
        si = len(spans) - 1
        k = pos - 1
        while k >= self.start:
            c = text[k]
            if c in "\n\r\u2028\u2029":
                return True
            if c in " \t\f\v\xa0\ufeff":
                k -= 1
                continue
            while si >= 0 and spans[si].end > k + 1:
                si -= 1
            span = spans[si] if si >= 0 else None
            if not (isinstance(span, CommentSpan) and span.end == k + 1 and span.kind != "line"):
                return False
            if _JS_LINE_BREAK.search(text, span.start, span.end):
                return True  # a comment holding a line break counts as one
            k = span.start - 1
            si -= 1
        return True

    def _slash(self, fr: _CCode, pos: int) -> int:
        text, end = self.text, self.end
        nxt = text[pos + 1 : pos + 2]
        if nxt == "/":
            kind: CommentKind = "line"
            marker = 2
            if self.lang == "rust" and (
                (text.startswith("///", pos) and not text.startswith("////", pos))
                or text.startswith("//!", pos)
            ):
                kind, marker = "doc", 3
            span = self.line_comment(pos, marker, kind)
            return self._comment(fr, span)
        if nxt == "*":
            kind = "block"
            marker = 2
            if (
                self.lang != "go"
                and text.startswith("/**", pos)
                and not text.startswith("/**/", pos)
            ):
                if not (self.lang == "rust" and text.startswith("/***", pos)):
                    kind, marker = "doc", 3
            elif self.lang == "rust" and text.startswith("/*!", pos):
                kind, marker = "doc", 3
            close = self._block_end(pos)
            if close is None:
                self.issue(pos, "unterminated block comment")
                span = CommentSpan(kind, pos, end, min(pos + marker, end), end)
            else:
                span = CommentSpan(kind, pos, close + 2, pos + marker, close)
            return self._comment(fr, span)
        if self.js and pos >= self.no_regex_before and self._prev(fr, pos) != "value":
            close = self._regex_end(pos)
            if close is None:
                # No regex closes on this line: later slashes on it are not
                # tried again, which keeps a line of "/[" linear.
                self.no_regex_before = self.eol(pos)
            else:
                e = close + 1
                m = _JS_WORD_RUN.match(text, e, end)
                if m is not None:
                    e = m.end()
                unsure = self._regex_unsure(fr, pos)
                if unsure:
                    self.issue(pos, f"/ after {unsure} may be a regex or a division")
                return self._emit(fr, StringSpan("regex", pos, e, pos + 1, close))
        return pos + 1

    def _regex_unsure(self, fr: _CCode, pos: int) -> str:
        """The token before a regex at ``pos`` when it may end a value instead.

        ``of``, ``await`` and ``yield`` are names outside for-of heads, async
        functions and generators, and a block's ``}`` ends a value when the
        block is a function or class expression body: ``f = function(){} / x``.
        """
        text = self.text
        k = pos - 1
        while k >= fr.fence and text[k] in " \t\r\n\f\v":
            k -= 1
        if k < fr.fence:
            return ""
        if text[k] == "}":
            return "}"
        word = self._word_before(fr, k + 1)
        return word if word in _CONTEXTUAL_KEYWORDS else ""

    def _comment(self, fr: _CCode, span: CommentSpan) -> int:
        # Comments are transparent to the regex/JSX decision: the token before
        # the comment still decides what follows it.
        if self.js:
            fr.fence_prev = self._prev(fr, span.start)
        fr.fence = span.end
        fr.spans.append(span)
        return span.end

    def _block_end(self, pos: int) -> int | None:
        text, end = self.text, self.end
        if not self.nested:
            close = text.find("*/", pos + 2, end)
            return None if close < 0 else close
        depth = 1
        i = pos + 2
        while True:
            m = _NESTED_COMMENT.search(text, i, end)
            if m is None:
                return None
            if m.group() == "/*":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    return m.start()
            i = m.end()

    def _regex_end(self, pos: int) -> int | None:
        text, end = self.text, self.end
        i = pos + 1
        in_class = False
        while True:
            m = _REGEX_BODY.search(text, i, end)
            if m is None:
                return None
            j = m.start()
            c = text[j]
            if c == "\\":
                if text[j + 1 : j + 2] in ("\n", "\r", "\u2028", "\u2029", ""):
                    return None
                i = j + 2
            elif c in "\n\r\u2028\u2029":
                return None  # a regex never holds a line terminator
            elif c == "[":
                in_class = True
                i = j + 1
            elif c == "]":
                in_class = False
                i = j + 1
            elif in_class:
                i = j + 1
            else:
                return j

    def _rust_prefix(self, pos: int) -> tuple[str, int]:
        # Letters right before ``pos`` that form a Rust string prefix.
        text = self.text
        for size in (2, 1):
            s = pos - size
            if s < self.start:
                continue
            word = text[s:pos]
            if word in ("br", "cr", "r", "b", "c") and (
                s == self.start or not _is_word(text[s - 1])
            ):
                return word, s
        return "", pos

    def _kt_backtick(self, pos: int) -> int:
        # A Kotlin backtick name is code; it ends at the next backtick on the line.
        close = self.text.find("`", pos + 1, self.eol(pos))
        return pos + 1 if close < 0 else close + 1

    def _dquote(self, stack: list[_CFrame], fr: _CCode, pos: int) -> int:
        text, end = self.text, self.end
        lang = self.lang
        if lang == "rust":
            k = pos
            while k > self.start and text[k - 1] == "#":
                k -= 1
            hashes = pos - k
            prefix, pstart = self._rust_prefix(k)
            if prefix in ("r", "br", "cr"):
                delim = '"' + "#" * hashes
                close = text.find(delim, pos + 1, end)
                if close < 0:
                    self.issue(pstart, "unterminated raw string")
                    return self._emit(fr, StringSpan("raw", pstart, end, pos + 1, end))
                return self._emit(fr, StringSpan("raw", pstart, close + len(delim), pos + 1, close))
            start = pstart if hashes == 0 and prefix in ("b", "c") else pos
            cend, e, ok = _scan_quoted(self, pos + 1, '"', escapes=True, multiline=True)
            if not ok:
                self.issue(start, "unterminated string")
            return self._emit(fr, StringSpan("plain", start, e, pos + 1, cend))
        if lang == "kotlin":
            # A multi-dollar prefix ($$"...") makes "$$" the template opener.
            k = pos
            while k > self.start and text[k - 1] == "$":
                k -= 1
            dollars = pos - k if pos - k >= 2 else 1
            start = k if dollars > 1 else pos
            if text.startswith('"""', pos):
                self._push(stack, _CStr("raw", start, pos + 3, "kt-raw", dollars), pos)
                return pos + 3
            self._push(stack, _CStr("plain", start, pos + 1, "kt", dollars), pos)
            return pos + 1
        if lang == "java" and text.startswith('"""', pos):
            close = self._text_block_end(pos + 3)
            if close is None:
                self.issue(pos, "unterminated text block")
                return self._emit(fr, StringSpan("plain", pos, end, pos + 3, end))
            return self._emit(fr, StringSpan("plain", pos, close + 3, pos + 3, close))
        cend, e, ok = _scan_quoted(self, pos + 1, '"', escapes=True, multiline=False)
        if not ok:
            self.issue(pos, "unterminated string")
        return self._emit(fr, StringSpan("plain", pos, e, pos + 1, cend))

    def _text_block_end(self, i: int) -> int | None:
        text, end = self.text, self.end
        rx = _rx('"\\')
        while True:
            m = rx.search(text, i, end)
            if m is None:
                return None
            j = m.start()
            if text[j] == "\\":
                i = self.esc_skip(j)
            elif text.startswith('"""', j):
                return j
            else:
                i = j + 1

    def _squote(self, fr: _CCode, pos: int) -> int:
        text, end = self.text, self.end
        if self.js:
            cend, e, ok = _scan_quoted(self, pos + 1, "'", escapes=True, multiline=False)
            if not ok:
                self.issue(pos, "unterminated string")
            return self._emit(fr, StringSpan("plain", pos, e, pos + 1, cend))
        start = pos
        if self.lang == "rust":
            prefix, pstart = self._rust_prefix(pos)
            if prefix == "b":
                start = pstart
            nxt = text[pos + 1 : pos + 2]
            if nxt != "\\" and not (
                pos + 2 < end and text[pos + 2] == "'" and nxt not in ("\n", "\r", "")
            ):
                return pos + 1  # a lifetime or loop label
        cend, e, ok = _scan_quoted(self, pos + 1, "'", escapes=True, multiline=False)
        if not ok:
            self.issue(pos, "unterminated character literal")
        return self._emit(fr, StringSpan("char", start, e, pos + 1, cend))

    def _template(self, stack: list[_CFrame], s: _CStr, pos: int) -> int:
        text, end = self.text, self.end
        style = s.style
        if style == "js":
            chars = "`\\$"
        elif style == "kt":
            chars = '"\\$\n'
        else:
            chars = '"$'
        m = _rx(chars).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\\":
            return self.esc_skip(pos)
        if c == "$":
            if style == "js":
                if text.startswith("{", pos + 1):
                    self._push(stack, _CCode("interp", [], pos + 2), pos)
                    return pos + 2
                return pos + 1
            run = _DOLLAR_RUN.match(text, pos, end)
            after = pos + 1 if run is None else run.end()
            if after - pos < s.dollars:
                return after
            if text.startswith("{", after):
                self._push(stack, _CCode("interp", [], after + 1), pos)
                return after + 1
            m2 = _KOTLIN_IDENT.match(text, after, end)
            if m2 is not None:
                s.interps.append(Interp(after, m2.end()))
                return m2.end()
            return after
        if c == "\n":
            self.issue(s.start, "unterminated string")
            e = self.trim_cr(s.cstart, pos)
            self._close_str(stack, e, e)
            return pos
        if style == "kt-raw":
            if not text.startswith('"""', pos):
                return pos + 1
            run = pos + 3
            while run < end and text[run] == '"':
                run += 1
            self._close_str(stack, run - 3, run)
            return run
        self._close_str(stack, pos, pos + 1)
        return pos + 1

    def _close_str(self, stack: list[_CFrame], cend: int, end: int) -> None:
        s = cast("_CStr", stack.pop())
        parent = cast("_CCode", stack[-1])
        self._emit(parent, StringSpan(s.kind, s.start, end, s.cstart, cend, tuple(s.interps)))

    def _jsx_open(self, stack: list[_CFrame], fr: _CCode, pos: int) -> int:
        text, end = self.text, self.end
        if self._prev(fr, pos) == "value":
            return pos + 1
        nxt = text[pos + 1 : pos + 2]
        if nxt == ">":
            self._push(stack, _JsxKids(pos, fr.spans), pos)
            return pos + 2
        if not nxt or not (_is_word(nxt) or nxt == "$") or "0" <= nxt <= "9":
            return pos + 1
        m = _JSX_NAME.match(text, pos + 1, end)
        if m is None:
            return pos + 1
        f = _SPACE.match(text, m.end(), end).end()  # type: ignore[union-attr]
        c2 = text[f : f + 1]
        if not c2 or not (c2 in ">/{" or _is_word(c2) or c2 == "$"):
            return pos + 1
        if self.ts and text.startswith("extends", f) and not _is_word(text[f + 7 : f + 8] or " "):
            return pos + 1
        self._push(stack, _JsxTag(pos, fr.spans), pos)
        return m.end()

    def _jsx_done(self, stack: list[_CFrame], e: int) -> None:
        top = stack[-1]
        if isinstance(top, _CCode):
            top.fence = e
            top.fence_prev = "value"

    def _jsx_tag(self, stack: list[_CFrame], fr: _JsxTag, pos: int) -> int:
        text, end = self.text, self.end
        m = _rx("{\"'/>").search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "{":
            self._push(stack, _CCode("jsx", fr.spans, pos + 1), pos)
            return pos + 1
        if c in "\"'":
            close = text.find(c, pos + 1, end)
            if close < 0:
                self.issue(pos, "unterminated JSX attribute string")
                fr.spans.append(StringSpan("plain", pos, end, pos + 1, end))
                return end
            fr.spans.append(StringSpan("plain", pos, close + 1, pos + 1, close))
            return close + 1
        if c == "/":
            if text.startswith("/>", pos):
                stack.pop()
                self._jsx_done(stack, pos + 2)
                return pos + 2
            return pos + 1
        stack.pop()
        stack.append(_JsxKids(fr.start, fr.spans))
        return pos + 1

    def _jsx_kids(self, stack: list[_CFrame], fr: _JsxKids, pos: int) -> int:
        text, end = self.text, self.end
        m = _rx("{<").search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        if text[pos] == "{":
            self._push(stack, _CCode("jsx", fr.spans, pos + 1), pos)
            return pos + 1
        nxt = text[pos + 1 : pos + 2]
        if nxt == "/":
            close = text.find(">", pos + 2, end)
            if close < 0:
                return end
            stack.pop()
            self._jsx_done(stack, close + 1)
            return close + 1
        if nxt == ">":
            self._push(stack, _JsxKids(pos, fr.spans), pos)
            return pos + 2
        if nxt and (_is_word(nxt) or nxt == "$"):
            m2 = _JSX_NAME.match(text, pos + 1, end)
            self._push(stack, _JsxTag(pos, fr.spans), pos)
            return pos + 1 if m2 is None else m2.end()
        return pos + 1

    def _unicode_escapes(self, *, groovy: bool = False) -> None:
        """Java (and Kotlin) read ``\\uXXXX`` escapes the lexer does not decode.

        One outside a string or comment, or one decoding to a line break,
        quote, ``*``, ``/`` or backslash, can move a comment or string boundary
        the compiler sees, so the result is partial. Groovy 2 decodes them
        before lexing too, Groovy 3 only outside strings: inside a string, only
        an escape decoding to a quote, backslash or line break (and ``$`` where
        the string interpolates, ``/`` in a slashy one) is partial.
        """
        text, end = self.text, self.end
        pos = text.find("\\u", self.start, end)
        if pos < 0:
            return
        masked = mask(text, LexResult(tuple(self.out)))
        regions = self._groovy_regions() if groovy else None
        reported = 0
        while pos >= 0 and reported < 3:
            run = 1
            while pos - run >= self.start and text[pos - run] == "\\":
                run += 1
            u = pos + 1
            while u < end and text[u] == "u":
                u += 1
            digits = text[u : u + 4]
            if run % 2 == 1 and len(digits) == 4 and all(c in _HEX for c in digits):
                decoded = chr(int(digits, 16))
                unsafe = "\n\r\"'*/\\"
                if regions is not None:
                    unsafe = _GROOVY_UNSAFE_ESCAPES[regions[pos]]
                if masked[pos] != " " or decoded in unsafe:
                    self.issue(pos, f"\\u{digits} escape the compiler decodes before lexing")
                    reported += 1
            pos = text.find("\\u", u, end)

    def _groovy_regions(self) -> bytearray:
        """Per offset: 0 outside spans, 1 comment, else the innermost string's style."""
        text = self.text
        regions = bytearray(len(text))
        strings, comments = flatten(LexResult(tuple(self.out)))
        # Outer spans come first, so the innermost one (a string or comment
        # inside an interpolation) wins.
        for span in sorted((*strings, *comments), key=lambda sp: sp.start):
            if isinstance(span, CommentSpan):
                style = 1
            else:
                style = {"'": 2, '"': 3, "/": 4, "$": 4}.get(text[span.start : span.start + 1], 3)
            n = span.content_end - span.content_start
            regions[span.content_start : span.content_end] = bytes((style,)) * n
        return regions

    def _finish(self, stack: list[_CFrame], at: int, *, report: bool) -> None:
        while len(stack) > 1:
            fr = stack[-1]
            if isinstance(fr, _CStr):
                if report:
                    self.issue(fr.start, "unterminated string")
                e = max(at, fr.cstart)
                self._close_str(stack, e, e)
            elif isinstance(fr, _CCode):
                stack.pop()
                if fr.kind == "interp":
                    if report:
                        self.issue(fr.interp_start or at, "unterminated interpolation")
                    owner = cast("_CStr", stack[-1])
                    owner.interps.append(Interp(fr.interp_start or 0, at, tuple(fr.spans)))
                elif report:
                    self.issue(fr.fence, "unterminated JSX expression")
            else:
                stack.pop()
                if report:
                    self.issue(fr.start, "unterminated JSX element")


# --- C family (0.2.0): C, C++, Objective-C, C#, Swift, Dart, Scala, Groovy ----------------

_CX_LANGUAGES = frozenset({"c", "cpp", "objc", "csharp", "swift", "dart", "scala", "groovy"})
_PREPROCESSED = frozenset({"c", "cpp", "objc"})
_SHEBANG_LANGUAGES = frozenset({"csharp", "swift", "dart", "scala", "groovy"})
_TRIPLE_SLASH_DOC = frozenset({"c", "cpp", "objc", "csharp", "swift", "dart"})
_C_PREFIXES = frozenset({"u8", "u", "U", "L"})
_C_RAW_PREFIXES = frozenset({"R", "u8R", "uR", "UR", "LR"})
_C_RAW_DELIM = re.compile(r'[^ ()\\\t\v\f\r\n"]{0,16}\(')
# A line splice: a backslash, optional blanks (GCC and Clang accept them) and
# a line break, where a lone CR is one too.
_C_SPLICE = r"\\[ \t\f\v]*(?:\r\n?|\n)"
_C_BLOCK_END = re.compile(r"\*(?:" + _C_SPLICE + r")*/")
_C_SPLICES = re.compile(r"(?:" + _C_SPLICE + r")+")
_C_BREAK = re.compile(r"[\r\n]")
_BLANK_SPLICE = re.compile(r"\\[ \t\f\v]")
_PP_NUMBER_REST = re.compile(
    r"(?:'[A-Za-z0-9_\x80-\U0010ffff]|[A-Za-z0-9_.\x80-\U0010ffff]|(?<=[eEpP])[+-])*"
)
_PP_NAME = re.compile(r"[ \t]*([A-Za-z_]+)")
_HEADER_DIRECTIVES = frozenset({"include", "include_next", "import"})
_CS_MESSAGE_DIRECTIVES = frozenset({"region", "endregion", "error", "warning"})
# A directive starts a line: after LF, or after a CR, NEL, LS or PS (Roslyn).
_CS_CONDITIONAL = re.compile(
    "(?:^|(?<=[\r\x85\u2028\u2029]))[ \t]*#[ \t]*(if|elif|else|endif)(?![A-Za-z0-9_])",
    re.MULTILINE,
)
_CS_NEWLINE = re.compile("[\n\r\x85\u2028\u2029]")
_HASH_RUN = re.compile(r"#+")
_QUOTE_RUN = re.compile(r'"+')
_OPEN_RUN = re.compile(r"\{+")
_CLOSE_RUN = re.compile(r"\}+")
_WORD_IDENT = re.compile(r"[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*")
_GSTRING_PATH = re.compile(_WORD_IDENT.pattern + r"(?:\." + _WORD_IDENT.pattern + r")*")
_SWIFT_REGEX_BODY = re.compile(r"[\\/\n]")
_SWIFT_PARENS = re.compile(r"[\\()]")
# A custom operator declared with a "/" in it: "/x/" may then be operator calls.
_SWIFT_SLASH_OPERATOR = re.compile(
    "(?<![A-Za-z0-9_\x80-\U0010ffff])(?:prefix|postfix|infix)[ \t\r\n\f\v]+"
    "operator[ \t\r\n\f\v]+[^ \t\r\n\f\v/]{0,64}/"
)
_SLASHY_SCAN = re.compile(r"[\\/$]")
_SWIFT_UNBOUND = frozenset(" \t\r\n\f\v([{,;:")
# Words after which a Swift "/" or a Groovy "/" starts a regex or slashy string.
_SWIFT_EXPR_WORDS = frozenset(
    {
        "return",
        "case",
        "in",
        "try",
        "await",
        "throw",
        "where",
        "if",
        "guard",
        "while",
        "else",
        "repeat",
        "switch",
        "for",
        "do",
        "is",
        "as",
        "yield",
        "some",
        "any",
        "defer",
    }
)
# Groovy's lexer allows a slashy string after every keyword but "this" and the
# null and boolean literals (GroovyLexer.isRegexAllowed).
_GROOVY_KEYWORDS = frozenset(
    {
        "abstract",
        "as",
        "assert",
        "boolean",
        "break",
        "byte",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "continue",
        "def",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extends",
        "final",
        "finally",
        "float",
        "for",
        "goto",
        "if",
        "implements",
        "import",
        "in",
        "instanceof",
        "int",
        "interface",
        "long",
        "native",
        "new",
        "package",
        "permits",
        "private",
        "protected",
        "public",
        "record",
        "return",
        "sealed",
        "short",
        "static",
        "strictfp",
        "super",
        "switch",
        "synchronized",
        "throw",
        "throws",
        "trait",
        "transient",
        "try",
        "var",
        "void",
        "volatile",
        "while",
        "yield",
    }
)
# A keyword right before a quote is not a Scala interpolator.
_SCALA_KEYWORDS = frozenset(
    {
        "case",
        "do",
        "else",
        "if",
        "match",
        "return",
        "then",
        "throw",
        "with",
        "yield",
    }
)
_CX_CODE_CHARS = {
    "c": "/'\"#",
    "cpp": "/'\"#",
    "objc": "/'\"#",
    "csharp": "/'\"#",
    "swift": '/"#`',
    "dart": "/'\"",
    "scala": "/'\"`",
    "groovy": "/'\"$()[]{}",
}


class _XCode(_CCode):
    __slots__ = ("brackets", "closer", "nbraces")

    def __init__(
        self, kind: str, spans: list[Span], start: int, closer: str = "}", nbraces: int = 1
    ) -> None:
        super().__init__(kind, spans, start)
        # An interpolation ends at "}" (C# also at a ":" format clause, a raw
        # string at ``nbraces`` braces) or, in Swift, at ")", once the brackets
        # opened inside it are closed.
        self.closer = closer
        self.nbraces = nbraces
        self.brackets: list[str] = []


class _XStr(_CStr):
    __slots__ = ("fmt", "hashes", "line", "q", "quotes")

    def __init__(
        self,
        kind: StringKind,
        start: int,
        cstart: int,
        style: str,
        *,
        dollars: int = 1,
        hashes: str = "",
        quotes: int = 1,
        q: str = '"',
        line: bool = False,
    ) -> None:
        super().__init__(kind, start, cstart, style, dollars)
        self.hashes = hashes  # Swift extended delimiter ("#", "##", ...)
        self.quotes = quotes  # C# raw string: the closing quote count
        self.q = q  # Dart: the quote character
        self.line = line  # C# raw string that must close on its first line
        self.fmt = False  # C#: inside a format clause


class _CxLexer(_CLexer):
    """C, C++, Objective-C, C#, Swift, Dart, Scala and Groovy (SPEC 14.2).

    String styles of :class:`_XStr`: ``cs`` (C# ``$"..."``), ``csv`` (``$@"..."``),
    ``csr`` (interpolated raw strings), ``sw``/``sw3`` (Swift single- and
    multi-line), ``da``/``da3`` (Dart), ``sc``/``sc3`` (Scala interpolators),
    ``gr``/``gr3`` (Groovy GStrings), ``grs`` (slashy) and ``grd`` (dollar-slashy).

    Known limitation (Swift): a bare ``/.../`` regex literal is operator calls
    in Swift 5 mode without bare-slash regex when a custom operator holding
    ``/`` is declared. A declaration in a file with a bare regex literal makes
    the result partial; one in another file of the module is not seen, and
    the regex reading stands.
    """

    def __init__(
        self,
        text: str,
        start: int,
        end: int,
        index: LineIndex | None,
        lang: str,
        *,
        cxx: bool = False,
    ) -> None:
        super().__init__(text, start, end, index, lang)
        self.cpp = lang in _PREPROCESSED
        # ISO C (and Objective-C) without GNU extensions has no raw strings;
        # C++ (and Objective-C++) has them.
        self.plain_c = self.cpp and not (lang == "cpp" or cxx)
        self.separator_seen = False
        self.bare_regex = -1  # Swift: the first bare /.../ regex literal
        self.nested = lang in ("swift", "dart", "scala")
        self.slashy = lang in ("swift", "groovy")
        code = _CX_CODE_CHARS[lang]
        self.code_rx = _rx(code)
        self.interp_rx = _rx(code + "()[]{}" + (":" if lang == "csharp" else ""))
        self.op_words = _SWIFT_EXPR_WORDS if lang == "swift" else _GROOVY_KEYWORDS
        self._eol_from = 0
        self._eol_at = -1

    def _line_end(self, pos: int) -> int:
        """:meth:`eol`, cached for the line of the last call (scanning only moves on)."""
        if not self._eol_from <= pos <= self._eol_at:
            self._eol_from, self._eol_at = pos, self.eol(pos)
        return self._eol_at

    def _ends_line(self, pos: int) -> bool:
        """Is the rest of the line from ``pos`` blank?"""
        k = _HSPACE.match(self.text, pos, self.end).end()  # type: ignore[union-attr]
        return k >= self.end or self.text[k] in "\r\n"

    def run(self) -> LexResult:
        top = _XCode("top", self.out, self.start)
        stack: list[_CFrame] = [top]
        begin = self.start
        if self.lang in _SHEBANG_LANGUAGES and self.text.startswith("#!", begin):
            span = self.line_comment(begin, 2)
            self.out.append(span)
            begin = top.fence = span.end
        try:
            self._loop(stack, begin)
            self._finish(stack, self.end, report=True)
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._finish(stack, stop.pos, report=False)
        if self.cpp:
            self._trigraphs()
        elif self.lang == "csharp":
            self._cs_conditionals()
        elif self.lang == "scala":
            self._unicode_escapes()
        elif self.lang == "groovy":
            self._unicode_escapes(groovy=True)
        elif (
            self.lang == "swift"
            and self.bare_regex >= 0
            and _SWIFT_SLASH_OPERATOR.search(self.text, self.start, self.end) is not None
        ):
            msg = "'/.../' with a custom '/' operator: may be operator calls"
            self.issue(self.bare_regex, msg)
        return self.result()

    # --- Code -------------------------------------------------------------------------

    def _code(self, stack: list[_CFrame], fr: _CCode, pos: int) -> int:
        xf = cast("_XCode", fr)
        text, end = self.text, self.end
        m = (self.code_rx if xf.kind == "top" else self.interp_rx).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "/":
            return self._x_slash(stack, xf, pos)
        if c == '"':
            return self._x_dquote(stack, xf, pos)
        if c == "'":
            return self._x_squote(stack, xf, pos)
        if c == "#":
            return self._x_hash(stack, xf, pos)
        if c == "`":
            return self._backtick(pos)
        if c == "$":
            return self._dollar_slashy(stack, pos)
        if c in "([{":
            xf.brackets.append(c)
            return pos + 1
        return self._x_close(stack, xf, pos)

    def _xpush(self, stack: list[_CFrame], frame: _XCode | _XStr) -> None:
        # The nesting limit stops at the frame's own start, so every frame
        # closed by _finish ends at or after the code it holds.
        at = frame.cstart if isinstance(frame, _XStr) else (frame.interp_start or 0)
        self._push(stack, frame, at)

    def _x_close(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        """``)``, ``]``, ``}`` or a C# ``:``: close a bracket or the interpolation."""
        text = self.text
        c = text[pos]
        if fr.kind != "interp" or fr.brackets:
            if fr.brackets and c != ":":
                fr.brackets.pop()
            return pos + 1
        if c == ":":
            if text.startswith("::", pos):
                return pos + 2  # global::Name
            self._close_interp(stack, fr, pos)
            cast("_XStr", stack[-1]).fmt = True
            return pos + 1
        if c != fr.closer[0]:
            return pos + 1  # a stray closing bracket
        n = 1
        if fr.nbraces > 1:
            run = _CLOSE_RUN.match(text, pos, self.end)
            n = min(run.end() - pos, fr.nbraces) if run is not None else 1
            if n < fr.nbraces:
                self.issue(pos, "interpolation closed by fewer braces than opened it")
        self._close_interp(stack, fr, pos)
        return pos + n

    def _close_interp(self, stack: list[_CFrame], fr: _XCode, pos: int) -> None:
        stack.pop()
        owner = cast("_CStr", stack[-1])
        owner.interps.append(Interp(fr.interp_start or 0, pos, tuple(fr.spans)))

    def _x_comment(self, fr: _XCode, span: CommentSpan) -> int:
        # Comments are transparent to the regex and slashy-string decision.
        if self.slashy:
            fr.fence_prev = self._xprev(fr, span.start)
        fr.fence = span.end
        fr.spans.append(span)
        return span.end

    def _x_slash(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        nxt = text[pos + 1 : pos + 2]
        if nxt == "/":
            kind: CommentKind = "line"
            marker = 2
            if (
                self.lang in _TRIPLE_SLASH_DOC
                and text.startswith("///", pos)
                and not text.startswith("////", pos)
            ):
                kind, marker = "doc", 3
            if self.cpp:
                # A backslash at the end of the line splices the next one in.
                e = self.trim_cr(pos, self._c_line_end(pos, pos + 2))
                return self._x_comment(fr, CommentSpan(kind, pos, e, pos + marker, e))
            return self._x_comment(fr, self.line_comment(pos, marker, kind))
        if nxt == "*":
            kind = "block"
            marker = 2
            if text.startswith("/**", pos) and not text.startswith("/**/", pos):
                kind, marker = "doc", 3
            close: tuple[int, int] | None = None
            if self.cpp:
                m = _C_BLOCK_END.search(text, pos + 2, end)
                if m is not None:
                    close = (m.start(), m.end())
                    if m.end() - m.start() > 2 and _BLANK_SPLICE.search(m.group()):
                        self.issue(m.start(), "backslash and line break separated by whitespace")
            else:
                b = self._block_end(pos)
                if b is not None:
                    close = (b, b + 2)
            if close is None:
                self.issue(pos, "unterminated block comment")
                span = CommentSpan(kind, pos, end, min(pos + marker, end), end)
            else:
                span = CommentSpan(kind, pos, close[1], pos + marker, close[0])
            return self._x_comment(fr, span)
        if self.cpp:
            if nxt == "\\":
                m = _C_SPLICES.match(text, pos + 1, end)
                if m is not None and text[m.end() : m.end() + 1] in ("/", "*"):
                    self.issue(pos, "line splice inside a comment marker")
            return pos + 1
        if self.lang == "swift":
            return self._swift_slash(fr, pos)
        if self.lang == "groovy":
            return self._slashy(stack, fr, pos)
        return pos + 1

    def _xprev(self, fr: _XCode, pos: int) -> str:
        """``"op"`` where a Swift regex or a Groovy slashy string may start, else ``"value"``."""
        text = self.text
        k = pos - 1
        fence = fr.fence
        newline = False
        while k >= fence and text[k] in " \t\r\n\f\v":
            newline = newline or text[k] == "\n"
            k -= 1
        if newline and (self.lang == "swift" or not fr.brackets or fr.brackets[-1] == "{"):
            # A new statement (Groovy: a newline token, which ( and [ hide).
            return "op"
        if k < fence:
            return fr.fence_prev
        c = text[k]
        if _is_word(c) or c == "$":
            s = k
            while s > fence and (_is_word(text[s - 1]) or text[s - 1] == "$"):
                s -= 1
            if s > fence and text[s - 1] == ".":
                return "value"
            return "op" if text[s : k + 1] in self.op_words else "value"
        if c in ")]}":
            return "value"
        if c in "+-" and k > fence and text[k - 1] == c:
            return "value"
        return "op"

    def _backtick(self, pos: int) -> int:
        # Swift and Scala backtick identifiers are code; skip to the closing one.
        text = self.text
        close = text.find("`", pos + 1, self.end)
        if close < 0 or text.find("\n", pos + 1, close) >= 0:
            return pos + 1
        return close + 1

    def _scan_line(self, pos: int, quote: str) -> tuple[int, int, bool]:
        """A single-line string body: a backslash cannot continue it on the next line.

        Any line break of the language ends it (C# also takes CR, NEL, LS and PS).
        """
        text, end = self.text, self.end
        rx = _rx(quote + "\\\n" + self.breaks)
        i = pos
        while True:
            m = rx.search(text, i, end)
            if m is None:
                return end, end, False
            j = m.start()
            c = text[j]
            if c == "\\":
                nxt = text[j + 1 : j + 2]
                i = j + 1 if nxt and nxt in "\n\r" + self.breaks else j + 2
                continue
            if c == "\n":
                e = self.trim_cr(pos, j)
                return e, e, False
            if c != quote:
                return j, j, False  # another line break
            return j, j + len(quote), True

    def _unterminated_line(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        self.issue(s.start, "unterminated string")
        e = self.trim_cr(s.cstart, pos)
        self._close_str(stack, e, e)
        return pos

    def _x_dquote(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        lang = self.lang
        if self.cpp:
            return self._c_dquote(fr, pos)
        if lang == "csharp":
            return self._cs_dquote(stack, fr, pos)
        if lang == "swift":
            return self._swift_string(stack, pos, pos, "")
        if lang == "dart":
            return self._dart_quote(stack, fr, pos)
        if lang == "scala":
            return self._scala_dquote(stack, fr, pos)
        # Groovy GStrings.
        if self.text.startswith('"""', pos):
            self._xpush(stack, _XStr("plain", pos, pos + 3, "gr3"))
            return pos + 3
        self._xpush(stack, _XStr("plain", pos, pos + 1, "gr"))
        return pos + 1

    def _x_squote(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        if self.cpp:
            return self._c_squote(fr, pos)
        lang = self.lang
        if lang == "dart":
            return self._dart_quote(stack, fr, pos)
        if lang == "scala":
            return self._scala_squote(fr, pos)
        if lang == "groovy":
            if self.text.startswith("'''", pos):
                return self._triple(fr, pos, pos + 3, "'''", escapes=True)
            cend, e, ok = _scan_quoted(self, pos + 1, "'", escapes=True, multiline=False)
            if not ok:
                self.issue(pos, "unterminated string")
            return self._emit(fr, StringSpan("plain", pos, e, pos + 1, cend))
        cend, e, ok = self._scan_line(pos + 1, "'")  # C#
        if not ok:
            self.issue(pos, "unterminated character literal")
        return self._emit(fr, StringSpan("char", pos, e, pos + 1, cend))

    def _triple(self, fr: _XCode, start: int, cstart: int, delim: str, *, escapes: bool) -> int:
        """A triple-quoted string without interpolation."""
        text, end = self.text, self.end
        rx = _rx(delim[0] + ("\\" if escapes else ""))
        kind: StringKind = "plain" if escapes else "raw"
        i = cstart
        while True:
            m = rx.search(text, i, end)
            if m is None:
                self.issue(start, "unterminated string")
                return self._emit(fr, StringSpan(kind, start, end, cstart, end))
            j = m.start()
            if text[j] == "\\":
                i = self.esc_skip(j)
            elif text.startswith(delim, j):
                return self._emit(fr, StringSpan(kind, start, j + 3, cstart, j))
            else:
                i = j + 1

    def _x_hash(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        if self.lang == "swift":
            run = _HASH_RUN.match(text, pos, end)
            stop = pos + 1 if run is None else run.end()
            nxt = text[stop : stop + 1]
            if nxt == '"':
                return self._swift_string(stack, stop, pos, text[pos:stop])
            if nxt == "/":
                return self._swift_hash_regex(fr, pos, stop + 1, text[pos:stop])
            return stop
        if not self._at_line_start(pos):
            return pos + 1
        m = _PP_NAME.match(text, pos + 1, end)
        if m is None:
            return pos + 1
        name = m.group(1)
        if self.lang == "csharp":
            if name in _CS_MESSAGE_DIRECTIVES:
                return self.eol(pos)  # #region, #error and the like take message text
            return m.end()
        if name in _HEADER_DIRECTIVES:
            j = _HSPACE.match(text, m.end(), end).end()  # type: ignore[union-attr]
            if text.startswith("<", j):
                close = text.find(">", j + 1, self.eol(j))
                if close >= 0:
                    return close + 1  # a header name is not a string
        return m.end()

    def _at_line_start(self, pos: int) -> bool:
        text = self.text
        k = pos - 1
        while k >= self.start and text[k] in " \t\f\v":
            k -= 1
        return k < self.start or text[k] == "\n"

    # --- C, C++, Objective-C --------------------------------------------------------------

    def _c_line_end(self, pos: int, floor: int) -> int:
        """The line break ending the logical line at ``pos`` (after line splices).

        Compilers take a lone CR as a line break, so this is the first CR or LF.
        """
        text, end = self.text, self.end
        m = _C_BREAK.search(text, pos, end)
        e = end if m is None else m.start()
        while e < end:
            j = e - 1
            while j >= floor and text[j] in " \t\f\v":
                j -= 1
            if j < floor or text[j] != "\\":
                break
            if j != e - 1:
                self.issue(j, "backslash and line break separated by whitespace")
            floor = e + 2 if text.startswith("\r\n", e) else e + 1
            m = _C_BREAK.search(text, floor, end)
            e = end if m is None else m.start()
        return e

    def _c_dquote(self, fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        s = pos
        while s > self.start and _is_word(text[s - 1]):
            s -= 1
        word = text[s:pos]
        if word in _C_RAW_PREFIXES:
            m = _C_RAW_DELIM.match(text, pos + 1, end)
            if m is not None:
                closer = ")" + text[pos + 1 : m.end() - 1] + '"'
                close = text.find(closer, m.end(), end)
                if close < 0:
                    self.issue(s, "unterminated raw string")
                    return self._emit(fr, StringSpan("raw", s, end, m.end(), end))
                e = close + len(closer)
                if self.plain_c:
                    # ISO C reads a name and an ordinary string here.
                    _c, plain_end, _ok = _scan_quoted(
                        self, pos + 1, '"', escapes=True, multiline=False, breaks="\r"
                    )
                    if plain_end != e:
                        self.issue(s, "raw string: C without GNU extensions reads a plain string")
                return self._emit(fr, StringSpan("raw", s, e, m.end(), close))
            self.issue(s, "raw string without a valid delimiter")
        start = s if word in _C_PREFIXES else pos
        if start == pos and self.lang == "objc" and pos > self.start and text[pos - 1] == "@":
            start = pos - 1
        # A lone CR ends a line for C compilers, inside a literal too.
        cend, e, ok = _scan_quoted(self, pos + 1, '"', escapes=True, multiline=False, breaks="\r")
        if not ok:
            self.issue(start, "unterminated string")
        return self._emit(fr, StringSpan("plain", start, e, pos + 1, cend))

    def _c_squote(self, fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        s = pos
        while s > self.start and (_is_word(text[s - 1]) or text[s - 1] == "."):
            s -= 1
        kind, tok = self._pp_last_token(s, pos)
        if kind == "num" and pos + 1 < end and _is_word(text[pos + 1]):
            # A digit separator (C++14, C23): 1'000'000, 0x1'FF. C before C23
            # (gnu17, Objective-C) reads a character literal there instead.
            if self.plain_c and not self.separator_seen:
                self.separator_seen = True
                self.issue(pos, "digit separator: C before C23 reads a character literal")
            m = _PP_NUMBER_REST.match(text, pos, end)
            return pos + 1 if m is None else max(m.end(), pos + 1)
        start = tok if kind == "ident" and text[tok:pos] in _C_PREFIXES else pos
        cend, e, ok = _scan_quoted(self, pos + 1, "'", escapes=True, multiline=False, breaks="\r")
        if ok:
            return self._emit(fr, StringSpan("char", start, e, pos + 1, cend))
        # GCC and Clang read a ' without a closing quote on its line as one
        # stray token up to the line break (prose in #if 0 blocks and #error
        # lines), so it is not a span and the rest of the line is skipped.
        if text.find("/*", pos, e) >= 0:
            self.issue(pos, "unclosed ' before /* on the line: compilers may disagree")
        return e

    def _pp_last_token(self, s: int, pos: int) -> tuple[str, int]:
        """Kind (``num``, ``ident``, ``dot`` or empty) and start of the token ending at ``pos``."""
        text = self.text
        i = s
        kind = ""
        tok = s
        while i < pos:
            c = text[i]
            tok = i
            i += 1
            if "0" <= c <= "9" or (c == "." and i < pos and "0" <= text[i] <= "9"):
                while i < pos and (_is_word(text[i]) or text[i] == "."):
                    i += 1
                kind = "num"
            elif c == ".":
                kind = "dot"
            else:
                while i < pos and _is_word(text[i]):
                    i += 1
                kind = "ident"
        return kind, tok

    def _trigraphs(self) -> None:
        """``??/`` is a backslash where trigraphs are on (C before C23, ``-trigraphs``)."""
        text = self.text
        i = text.find("??/", self.start, self.end)
        reported = 0
        while i >= 0 and reported < 3:
            # Blanks may stand between it and a line break (a splice), and
            # before a quote or backslash it changes how a literal ends.
            k = _HSPACE.match(text, i + 3, self.end).end()  # type: ignore[union-attr]
            nxt = text[k : k + 1]
            if nxt in ("\n", "\r") or (k == i + 3 and nxt in ('"', "'", "\\")):
                self.issue(i, "trigraph ??/ is a backslash where trigraphs are enabled")
                reported += 1
            i = text.find("??/", i + 3, self.end)

    # --- C# -------------------------------------------------------------------------------

    def _cs_dquote(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        k = pos
        while k > self.start and text[k - 1] in "$@":
            k -= 1
        prefix = text[k:pos]
        dollars = prefix.count("$")
        if "@" in prefix:
            if dollars:
                self._xpush(stack, _XStr("template", k, pos + 1, "csv"))
                return pos + 1
            return self._cs_verbatim(fr, k, pos + 1)
        run = _QUOTE_RUN.match(text, pos, end)
        quotes = 1 if run is None else run.end() - pos
        if quotes >= 3:
            cstart = pos + quotes
            single = not self._ends_line(cstart)
            if dollars:
                frame = _XStr(
                    "template", k, cstart, "csr", dollars=dollars, quotes=quotes, line=single
                )
                self._xpush(stack, frame)
                return cstart
            cend, e, ok = self._cs_raw_end(cstart, quotes, single)
            if not ok:
                self.issue(k, "unterminated raw string")
            return self._emit(fr, StringSpan("raw", k, e, cstart, cend))
        if dollars:
            self._xpush(stack, _XStr("template", k, pos + 1, "cs"))
            return pos + 1
        cend, e, ok = self._scan_line(pos + 1, '"')
        if not ok:
            self.issue(pos, "unterminated string")
        return self._emit(fr, StringSpan("plain", pos, e, pos + 1, cend))

    def _cs_verbatim(self, fr: _XCode, start: int, cstart: int) -> int:
        text, end = self.text, self.end
        i = cstart
        while True:
            j = text.find('"', i, end)
            if j < 0:
                self.issue(start, "unterminated verbatim string")
                return self._emit(fr, StringSpan("raw", start, end, cstart, end))
            if text.startswith('""', j):
                i = j + 2
                continue
            return self._emit(fr, StringSpan("raw", start, j + 1, cstart, j))

    def _cs_raw_end(self, i: int, quotes: int, single: bool) -> tuple[int, int, bool]:
        text, end = self.text, self.end
        rx = _rx('"\n') if single else _rx('"')
        lo = i
        while True:
            m = rx.search(text, i, end)
            if m is None:
                return end, end, False
            j = m.start()
            if text[j] == "\n":
                e = self.trim_cr(lo, j)
                return e, e, False
            run = _QUOTE_RUN.match(text, j, end)
            n = 1 if run is None else run.end() - j
            if n >= quotes:
                if n > quotes:
                    self.issue(j, "raw string closed by more quotes than opened it")
                return j, j + n, True
            i = j + n

    def _cs_template(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        text, end = self.text, self.end
        style = s.style
        if s.fmt:
            chars = "}" + ("\\\n" if style == "cs" else "\n" if s.line else "")
        elif style == "cs":
            chars = '"\\{}\n'
        elif style == "csv":
            chars = '"{}'
        else:
            chars = '"{' + ("\n" if s.line else "")
        m = _rx(chars).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\\":
            return pos + 1 if text[pos + 1 : pos + 2] in ("\n", "\r") else self.esc_skip(pos)
        if c == "\n":
            return self._unterminated_line(stack, s, pos)
        if c == "}":
            if s.fmt:
                s.fmt = False
                if style == "csr":
                    run = _CLOSE_RUN.match(text, pos, end)
                    return pos + (1 if run is None else min(run.end() - pos, s.dollars))
                return pos + 1
            return pos + 2 if text.startswith("}}", pos) else pos + 1
        if c == "{":
            if style == "csr":
                run = _OPEN_RUN.match(text, pos, end)
                n = 1 if run is None else run.end() - pos
                if n < s.dollars:
                    return pos + n
                if n >= 2 * s.dollars:
                    self.issue(pos, "more braces than the raw string's $ count allows")
                    return pos + n
                hole = pos + n
                self._xpush(stack, _XCode("interp", [], hole, "}:", s.dollars))
                return hole
            if text.startswith("{{", pos):
                return pos + 2
            self._xpush(stack, _XCode("interp", [], pos + 1, "}:"))
            return pos + 1
        if style == "csv":
            if text.startswith('""', pos):
                return pos + 2
        elif style == "csr":
            run = _QUOTE_RUN.match(text, pos, end)
            n = 1 if run is None else run.end() - pos
            if n < s.quotes:
                return pos + n
            if n > s.quotes:
                self.issue(pos, "raw string closed by more quotes than opened it")
            self._close_str(stack, pos, pos + n)
            return pos + n
        self._close_str(stack, pos, pos + 1)
        return pos + 1

    def _cs_conditionals(self) -> None:
        """Roslyn skips disabled ``#if`` sections as plain text, comments included.

        A multi-line comment or string that crosses an ``#else``, ``#elif`` or
        ``#endif`` of its own level therefore ends where the build's symbols
        decide, which the lexer cannot know.
        """
        text = self.text
        for span in self.out:
            nl = _CS_NEWLINE.search(text, span.start, span.end)
            if nl is None:
                continue
            depth = 0
            crossed: re.Match[str] | None = None
            for m in _CS_CONDITIONAL.finditer(text, nl.end(), span.end):
                name = m.group(1)
                if name == "if":
                    depth += 1
                elif depth and name == "endif":
                    depth -= 1
                elif not depth:
                    crossed = m
                    break
            if crossed is not None or depth:
                at = crossed.start(1) if crossed is not None else span.start
                self.issue(at, "a comment or string crosses an #if section boundary")

    # --- Swift ----------------------------------------------------------------------------

    def _swift_string(self, stack: list[_CFrame], qpos: int, start: int, hashes: str) -> int:
        kind: StringKind = "raw" if hashes else "plain"
        if self.text.startswith('"""', qpos):
            self._xpush(stack, _XStr(kind, start, qpos + 3, "sw3", hashes=hashes))
            return qpos + 3
        self._xpush(stack, _XStr(kind, start, qpos + 1, "sw", hashes=hashes))
        return qpos + 1

    def _swift_template(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        text, end = self.text, self.end
        single = s.style == "sw"
        m = _rx('"\\\n' if single else '"\\').search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\n":
            return self._unterminated_line(stack, s, pos)
        h = s.hashes
        if c == "\\":
            j = pos + 1
            if h:
                if not text.startswith(h, j):
                    return j  # a plain backslash in an extended string
                j += len(h)
            if text.startswith("(", j):
                self._xpush(stack, _XCode("interp", [], j + 1, ")"))
                return j + 1
            nxt = text[j : j + 1]
            if not nxt or (single and nxt in "\r\n"):
                return j
            return j + 2 if text.startswith("\r\n", j) else j + 1
        if single:
            close = pos + 1
        elif text.startswith('"""', pos):
            close = pos + 3
        else:
            return pos + 1
        if h:
            if not text.startswith(h, close):
                return pos + 1
            close += len(h)
        self._close_str(stack, pos, close)
        return close

    def _swift_hash_regex(self, fr: _XCode, start: int, body: int, hashes: str) -> int:
        """An extended regex literal ``#/.../#``; multi-line when ``#/`` ends its line."""
        text, end = self.text, self.end
        delim = "/" + hashes
        stop = end if self._ends_line(body) else self._line_end(body)
        close = text.find(delim, body, stop)
        if close < 0:
            self.issue(start, "unterminated regex literal")
            stop = self.trim_cr(body, stop)
            return self._emit(fr, StringSpan("regex", start, stop, body, stop))
        return self._emit(fr, StringSpan("regex", start, close + len(delim), body, close))

    def _swift_slash(self, fr: _XCode, pos: int) -> int:
        """A bare ``/.../`` regex literal, where Swift's lexer would try one."""
        text = self.text
        if pos > self.start and text[pos - 1] not in _SWIFT_UNBOUND:
            return pos + 1  # left-bound: an infix or postfix operator
        nxt = text[pos + 1 : pos + 2]
        if nxt in ("", " ", "\t", "\r", "\n", "\f", "\v") or pos < self.no_regex_before:
            return pos + 1
        close = self._swift_regex_end(pos)
        if close is None:
            self.no_regex_before = self.eol(pos)
            return pos + 1
        if text[close - 1] in " \t" or not self._balanced(pos + 1, close):
            return pos + 1  # Swift reads these as operators
        if self._xprev(fr, pos) == "value":
            self.issue(pos, "'/' after a value: regex literal or operator")
            return pos + 1
        if self.bare_regex < 0:
            self.bare_regex = pos
        return self._emit(fr, StringSpan("regex", pos, close + 1, pos + 1, close))

    def _swift_regex_end(self, pos: int) -> int | None:
        text, end = self.text, self.end
        i = pos + 1
        while True:
            m = _SWIFT_REGEX_BODY.search(text, i, end)
            if m is None:
                return None
            j = m.start()
            c = text[j]
            if c == "\\":
                if text[j + 1 : j + 2] in ("\n", "\r", ""):
                    return None
                i = j + 2
            elif c == "\n":
                return None
            else:
                return j

    def _balanced(self, a: int, b: int) -> bool:
        """No unbalanced ``)`` in a regex candidate (Swift then reads an operator)."""
        text = self.text
        depth = 0
        i = a
        while True:
            m = _SWIFT_PARENS.search(text, i, b)
            if m is None:
                return True
            j = m.start()
            c = text[j]
            if c == "\\":
                i = j + 2
                continue
            if c == "(":
                depth += 1
            elif depth:
                depth -= 1
            else:
                return False
            i = j + 1

    # --- Dart -----------------------------------------------------------------------------

    def _dart_quote(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        q = text[pos]
        raw = (
            pos > self.start
            and text[pos - 1] == "r"
            and (pos - 1 == self.start or not (_is_word(text[pos - 2]) or text[pos - 2] == "$"))
        )
        start = pos - 1 if raw else pos
        triple = text.startswith(q * 3, pos)
        cstart = pos + (3 if triple else 1)
        if raw:
            if triple:
                close = text.find(q * 3, cstart, end)
                if close < 0:
                    self.issue(start, "unterminated string")
                    return self._emit(fr, StringSpan("raw", start, end, cstart, end))
                return self._emit(fr, StringSpan("raw", start, close + 3, cstart, close))
            cend, e, ok = _scan_quoted(self, cstart, q, escapes=False, multiline=False)
            if not ok:
                self.issue(start, "unterminated string")
            return self._emit(fr, StringSpan("raw", start, e, cstart, cend))
        frame = _XStr("plain", start, cstart, "da3" if triple else "da", q=q)
        self._xpush(stack, frame)
        return cstart

    def _dart_template(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        text, end = self.text, self.end
        q = s.q
        triple = s.style == "da3"
        m = _rx(q + "\\$" + ("" if triple else "\n")).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\n":
            return self._unterminated_line(stack, s, pos)
        if c == "\\":
            if not triple and text[pos + 1 : pos + 2] in ("\n", "\r"):
                return pos + 1
            return self.esc_skip(pos)
        if c == "$":
            if text.startswith("{", pos + 1):
                self._xpush(stack, _XCode("interp", [], pos + 2))
                return pos + 2
            m2 = _KOTLIN_IDENT.match(text, pos + 1, end)
            if m2 is not None:
                s.interps.append(Interp(pos + 1, m2.end()))
                return m2.end()
            return pos + 1
        if triple:
            if not text.startswith(q * 3, pos):
                return pos + 1
            self._close_str(stack, pos, pos + 3)
            return pos + 3
        self._close_str(stack, pos, pos + 1)
        return pos + 1

    # --- Scala ----------------------------------------------------------------------------

    def _scala_dquote(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        text, end = self.text, self.end
        k = pos
        while k > self.start and _is_word(text[k - 1]):
            k -= 1
        word = text[k:pos]
        interpolator = bool(word) and not ("0" <= word[0] <= "9") and word not in _SCALA_KEYWORDS
        triple = text.startswith('"""', pos)
        cstart = pos + (3 if triple else 1)
        if interpolator:
            frame = _XStr("template", k, cstart, "sc3" if triple else "sc")
            self._xpush(stack, frame)
            return cstart
        if triple:
            close = text.find('"""', cstart, end)
            if close < 0:
                self.issue(pos, "unterminated string")
                return self._emit(fr, StringSpan("raw", pos, end, cstart, end))
            run = _QUOTE_RUN.match(text, close, end)
            stop = close + 3 if run is None else run.end()
            return self._emit(fr, StringSpan("raw", pos, stop, cstart, stop - 3))
        cend, e, ok = self._scan_line(cstart, '"')
        if not ok:
            self.issue(pos, "unterminated string")
        return self._emit(fr, StringSpan("plain", pos, e, cstart, cend))

    def _scala_squote(self, fr: _XCode, pos: int) -> int:
        text = self.text
        nxt = text[pos + 1 : pos + 2]
        if nxt not in ("\\", "", "\n", "\r") and text[pos + 2 : pos + 3] == "'":
            return self._emit(fr, StringSpan("char", pos, pos + 3, pos + 1, pos + 2))
        if nxt in ("{", "[") or (nxt and _is_word(nxt) and not "0" <= nxt <= "9"):
            return pos + 1  # a Scala 2 symbol ('name) or a Scala 3 quote ('{...}, 'x)
        cend, e, ok = self._scan_line(pos + 1, "'")
        if not ok:
            self.issue(pos, "unterminated character literal")
        return self._emit(fr, StringSpan("char", pos, e, pos + 1, cend))

    def _scala_template(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        text, end = self.text, self.end
        triple = s.style == "sc3"
        m = _rx('"$' if triple else '"$\\\n').search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\n":
            return self._unterminated_line(stack, s, pos)
        if c == "\\":
            # Only \" and \\ are read as a pair by the scanner of interpolations.
            return pos + 2 if text[pos + 1 : pos + 2] in ('"', "\\") else pos + 1
        if c == "$":
            nxt = text[pos + 1 : pos + 2]
            if nxt in ("$", '"'):
                return pos + 2
            if nxt == "{":
                self._xpush(stack, _XCode("interp", [], pos + 2))
                return pos + 2
            m2 = _WORD_IDENT.match(text, pos + 1, end)
            if m2 is not None:
                s.interps.append(Interp(pos + 1, m2.end()))
                return m2.end()
            return pos + 1
        if not triple:
            self._close_str(stack, pos, pos + 1)
            return pos + 1
        if not text.startswith('"""', pos):
            return pos + 1
        run = _QUOTE_RUN.match(text, pos, end)
        stop = pos + 3 if run is None else run.end()
        self._close_str(stack, stop - 3, stop)
        return stop

    # --- Groovy ---------------------------------------------------------------------------

    def _slashy(self, stack: list[_CFrame], fr: _XCode, pos: int) -> int:
        """A slashy string ``/.../`` where Groovy's lexer allows one, else division."""
        if pos < self.no_regex_before or self._xprev(fr, pos) == "value":
            return pos + 1
        if not self._slashy_closes(pos + 1):
            # The lexer falls back to division when no slashy string can
            # close; none can from here on.
            self.no_regex_before = self.end
            return pos + 1
        self._xpush(stack, _XStr("raw", pos, pos + 1, "grs"))
        return pos + 1

    def _slashy_closes(self, i: int) -> bool:
        text, end = self.text, self.end
        while True:
            m = _SLASHY_SCAN.search(text, i, end)
            if m is None:
                return False
            j = m.start()
            c = text[j]
            if c == "/":
                return True
            if c == "\\":
                i = j + 2 if text.startswith("/", j + 1) else j + 1
            elif text.startswith("{", j + 1) or _WORD_IDENT.match(text, j + 1, end):
                return True  # an interpolation commits the lexer to the string
            else:
                i = j + 1

    def _dollar_slashy(self, stack: list[_CFrame], pos: int) -> int:
        text = self.text
        if text.startswith("/", pos + 1) and (
            pos == self.start or not (_is_word(text[pos - 1]) or text[pos - 1] == "$")
        ):
            self._xpush(stack, _XStr("raw", pos, pos + 2, "grd"))
            return pos + 2
        return pos + 1

    def _groovy_template(self, stack: list[_CFrame], s: _XStr, pos: int) -> int:
        text, end = self.text, self.end
        style = s.style
        if style == "gr":
            chars = '"\\$\n'
        elif style == "gr3":
            chars = '"\\$'
        elif style == "grs":
            chars = "/\\$"
        else:
            chars = "/$"
        m = _rx(chars).search(text, pos, end)
        if m is None:
            return end
        pos = m.start()
        c = text[pos]
        if c == "\n":
            return self._unterminated_line(stack, s, pos)
        if c == "\\":
            if style == "grs":
                return pos + 2 if text.startswith("/", pos + 1) else pos + 1
            return self.esc_skip(pos)
        if c == "$":
            if style == "grd" and text[pos + 1 : pos + 2] in ("$", "/"):
                return pos + 2
            if text.startswith("{", pos + 1):
                self._xpush(stack, _XCode("interp", [], pos + 2))
                return pos + 2
            m2 = _GSTRING_PATH.match(text, pos + 1, end)
            if m2 is not None:
                s.interps.append(Interp(pos + 1, m2.end()))
                return m2.end()
            return pos + 1
        if c == "/":
            if style == "grs":
                self._close_str(stack, pos, pos + 1)
                return pos + 1
            if text.startswith("$", pos + 1):
                self._close_str(stack, pos, pos + 2)
                return pos + 2
            return pos + 1
        if style == "gr3":
            if not text.startswith('"""', pos):
                return pos + 1
            self._close_str(stack, pos, pos + 3)
            return pos + 3
        self._close_str(stack, pos, pos + 1)
        return pos + 1

    # --- Strings ----------------------------------------------------------------------------

    def _template(self, stack: list[_CFrame], s: _CStr, pos: int) -> int:
        xs = cast("_XStr", s)
        style = xs.style
        if style.startswith("cs"):
            return self._cs_template(stack, xs, pos)
        if style.startswith("sw"):
            return self._swift_template(stack, xs, pos)
        if style.startswith("da"):
            return self._dart_template(stack, xs, pos)
        if style.startswith("sc"):
            return self._scala_template(stack, xs, pos)
        return self._groovy_template(stack, xs, pos)


# --- PHP -------------------------------------------------------------------------------

_PHP_OPEN = re.compile(r"<\?(?:[Pp][Hh][Pp](?=[ \t\r\n]|\Z)|=|(?=[ \t\r\n]))")
_PHP_LABEL = r"[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*"
_PHP_NAME = re.compile(_PHP_LABEL)
_PHP_NAME_CHAR = re.compile(r"[A-Za-z0-9_\x80-\U0010ffff]")
_PHP_HEREDOC = re.compile(
    r"<<<[ \t]*(?:(" + _PHP_LABEL + r")|\"(" + _PHP_LABEL + r")\"|'(" + _PHP_LABEL + r")')\r?\n"
)
_PHP_OFFSET = re.compile(r"(?:-?[0-9]+|" + _PHP_LABEL + r"|\$" + _PHP_LABEL + r")\]")
_PHP_PROPERTY = re.compile(r"\??->" + _PHP_LABEL)
_PHP_HALT = re.compile(r"__halt_compiler", re.IGNORECASE | re.ASCII)
_PHP_HALT_END = re.compile(r"[ \t\r\n]*\([ \t\r\n]*\)[ \t\r\n]*(?:;|\?>)")
_PHP_COMMENT_END = re.compile(r"[\r\n]|\?>")  # PHP ends a line comment at a lone CR too


class _PCode:
    __slots__ = ("depth", "interp_start", "kind", "limit", "spans")

    def __init__(self, kind: str, spans: list[Span], start: int, limit: int) -> None:
        self.kind = kind  # "top" | "interp"
        self.spans = spans
        self.interp_start = start
        self.limit = limit  # scanning stops here (the end of a heredoc body)
        self.depth = 0


class _PStr:
    __slots__ = ("close_at", "cstart", "interps", "kind", "limit", "quote", "start")

    def __init__(
        self,
        kind: StringKind,
        start: int,
        cstart: int,
        quote: str,
        limit: int,
        close_at: int = -1,
    ) -> None:
        self.kind = kind
        self.start = start
        self.cstart = cstart
        self.quote = quote  # '"', "`" or "" for a heredoc body
        self.limit = limit  # a heredoc body ends here, before its closing line
        self.close_at = close_at  # a heredoc span ends here, after its closing marker
        self.interps: list[Interp] = []


_PFrame = _PCode | _PStr


class _PhpLexer(_Base):
    """PHP: code inside ``<?php ... ?>`` and ``<?= ... ?>``; everything else is markup.

    The result's ``regions`` are the code ranges, so masking blanks the markup.
    A ``//`` or ``#`` comment ends at ``?>``; ``#[`` starts an attribute.
    Interpolations in ``"..."``, backticks and heredocs are ``$name`` with one
    ``->prop`` or ``[offset]`` (the ``$`` included), ``{$expr}`` and ``${expr}``.
    """

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        super().__init__(text, start, end, index)
        halt = _PHP_HALT.search(text, start, end) is not None
        self.top_rx = _rx("?#/'\"`<" + ("_" if halt else ""))
        self.interp_rx = _rx("?#/'\"`<{}")
        self.halted = False

    def run(self) -> LexResult:
        text, end = self.text, self.end
        regions: list[tuple[int, int]] = []
        pos = self.start
        while pos < end and not self.halted:
            m = _PHP_OPEN.search(text, pos, end)
            if m is None:
                break
            if m.group() == "<?":
                self.issue(m.start(), "short open tag <? is code only where short_open_tag is on")
            stop = self._region(m.end())
            regions.append((m.end(), stop))
            pos = stop + 2  # past "?>"
        return LexResult(tuple(self.out), self.partial, tuple(self.issues), tuple(regions))

    def _push(self, stack: list[_PFrame], frame: _PFrame, at: int) -> None:
        stack.append(frame)
        if len(stack) > 2 * MAX_DEPTH + 1:
            raise _Abort(at)

    def _region(self, begin: int) -> int:
        """Lex one code region from ``begin``; return where it ends (at ``?>`` or the end)."""
        stack: list[_PFrame] = [_PCode("top", self.out, begin, self.end)]
        pos = begin
        try:
            while True:
                fr = stack[-1]
                if isinstance(fr, _PStr):
                    pos = self._string(stack, fr, pos)
                    continue
                pos, stop = self._code(stack, fr, pos)
                if stop >= 0:
                    if len(stack) > 1:
                        self.issue(stop, "?> inside an interpolation ends the PHP code")
                        self._finish(stack, stop, report=False)
                    return stop
        except _Abort as abort:
            self.issue(abort.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._finish(stack, abort.pos, report=False)
            self.halted = True
            return abort.pos

    def _code(self, stack: list[_PFrame], fr: _PCode, pos: int) -> tuple[int, int]:
        """Scan code; the second value is the end of the region, or -1."""
        text = self.text
        lim = fr.limit
        m = (self.top_rx if fr.kind == "top" else self.interp_rx).search(text, pos, lim)
        if m is None:
            if fr.kind == "top":
                return lim, lim
            self.issue(fr.interp_start, "unterminated interpolation")
            self._close_interp(stack, fr, lim)
            return lim, -1
        pos = m.start()
        c = text[pos]
        if c == "?":
            if text.startswith("?>", pos):
                return pos, pos
            return pos + 1, -1
        if c == "#":
            if text.startswith("#[", pos):
                return pos + 2, -1  # a PHP 8 attribute
            return self._line_comment(fr, pos, 1), -1
        if c == "/":
            nxt = text[pos + 1 : pos + 2]
            if nxt == "/":
                return self._line_comment(fr, pos, 2), -1
            if nxt == "*":
                return self._block_comment(fr, pos), -1
            return pos + 1, -1
        if c == "'":
            cend, e, ok = _scan_quoted(self, pos + 1, "'", escapes=True, multiline=True, limit=lim)
            if not ok:
                self.issue(pos, "unterminated string")
            fr.spans.append(StringSpan("plain", pos, e, pos + 1, cend))
            return e, -1
        if c in '"`':
            kind: StringKind = "plain" if c == '"' else "template"
            self._push(stack, _PStr(kind, pos, pos + 1, c, lim), pos + 1)
            return pos + 1, -1
        if c == "<":
            return self._heredoc(stack, fr, pos), -1
        if c == "{":
            fr.depth += 1
            return pos + 1, -1
        if c == "}":
            if fr.depth:
                fr.depth -= 1
            else:
                self._close_interp(stack, fr, pos)
            return pos + 1, -1
        return self._halt(pos)

    def _halt(self, pos: int) -> tuple[int, int]:
        # Everything after "__halt_compiler();" is data, not code.
        text = self.text
        m = _PHP_HALT.match(text, pos, self.end)
        if m is None or (pos > self.start and (_is_word(text[pos - 1]) or text[pos - 1] in "$>:")):
            return pos + 1, -1
        stop = _PHP_HALT_END.match(text, m.end(), self.end)
        if stop is None or _PHP_NAME_CHAR.match(text, m.end(), self.end):
            return m.end(), -1
        self.halted = True
        return stop.end(), stop.end()

    def _line_comment(self, fr: _PCode, pos: int, marker: int) -> int:
        # The comment ends at the line break or at "?>", whichever comes first.
        m = _PHP_COMMENT_END.search(self.text, pos, fr.limit)
        e = fr.limit if m is None else m.start()
        if m is None:
            e = self.trim_cr(pos, e)
        fr.spans.append(CommentSpan("line", pos, e, pos + marker, e))
        return e

    def _block_comment(self, fr: _PCode, pos: int) -> int:
        text, lim = self.text, fr.limit
        kind: CommentKind = "block"
        marker = 2
        if text.startswith("/**", pos) and not text.startswith("/**/", pos):
            kind, marker = "doc", 3
        close = text.find("*/", pos + 2, lim)
        if close < 0:
            self.issue(pos, "unterminated block comment")
            fr.spans.append(CommentSpan(kind, pos, lim, min(pos + marker, lim), lim))
            return lim
        fr.spans.append(CommentSpan(kind, pos, close + 2, pos + marker, close))
        return close + 2

    def _heredoc(self, stack: list[_PFrame], fr: _PCode, pos: int) -> int:
        text = self.text
        m = _PHP_HEREDOC.match(text, pos, fr.limit)
        if m is None:
            return pos + 1
        label = m.group(1) or m.group(2) or m.group(3)
        body = m.end()
        found = self._heredoc_close(body, label, fr.limit)
        if found is None:
            self.issue(pos, "unterminated heredoc")
            content_end = close_at = fr.limit
        else:
            content_end, close_at = found
        if m.group(3) is not None:  # nowdoc: no interpolation
            fr.spans.append(StringSpan("heredoc", body, close_at, body, content_end))
            return close_at
        self._push(stack, _PStr("heredoc", body, body, "", content_end, close_at), body)
        return body

    def _heredoc_close(self, body: int, label: str, lim: int) -> tuple[int, int] | None:
        """The closing line (PHP 7.3: indented, followed by any non-label character)."""
        text = self.text
        size = len(label)
        line = body
        while line < lim:
            k = line
            while k < lim and text[k] in " \t":
                k += 1
            if (
                text.startswith(label, k)
                and k + size <= lim
                and _PHP_NAME_CHAR.match(text, k + size, self.end) is None
            ):
                return line, k + size
            nl = text.find("\n", k, lim)
            if nl < 0:
                return None
            line = nl + 1
        return None

    def _string(self, stack: list[_PFrame], s: _PStr, pos: int) -> int:
        text = self.text
        lim = s.limit
        m = _rx("\\${" + s.quote).search(text, pos, lim)
        if m is None:
            if s.kind == "heredoc":
                self._close_string(stack, lim, s.close_at)
                return s.close_at
            self.issue(s.start, "unterminated string")
            self._close_string(stack, lim, lim)
            return lim
        pos = m.start()
        c = text[pos]
        if c == "\\":
            return min(self.esc_skip(pos), lim)
        if c == "$":
            if text.startswith("{", pos + 1):
                self._push(stack, _PCode("interp", [], pos + 2, lim), pos + 2)
                return pos + 2
            name = _PHP_NAME.match(text, pos + 1, lim)
            if name is None:
                return pos + 1
            e = name.end()
            if text.startswith("[", e):
                offset = _PHP_OFFSET.match(text, e + 1, lim)
                if offset is not None:
                    e = offset.end()
            else:
                prop = _PHP_PROPERTY.match(text, e, lim)
                if prop is not None:
                    e = prop.end()
            s.interps.append(Interp(pos, e))
            return e
        if c == "{":
            if text.startswith("{$", pos):
                self._push(stack, _PCode("interp", [], pos + 1, lim), pos + 1)
            return pos + 1
        self._close_string(stack, pos, pos + 1)
        return pos + 1

    def _close_string(self, stack: list[_PFrame], cend: int, end: int) -> None:
        s = cast("_PStr", stack.pop())
        parent = cast("_PCode", stack[-1])
        parent.spans.append(StringSpan(s.kind, s.start, end, s.cstart, cend, tuple(s.interps)))

    def _close_interp(self, stack: list[_PFrame], fr: _PCode, at: int) -> None:
        stack.pop()
        owner = cast("_PStr", stack[-1])
        owner.interps.append(Interp(fr.interp_start, at, tuple(fr.spans)))

    def _finish(self, stack: list[_PFrame], at: int, *, report: bool) -> None:
        while len(stack) > 1:
            fr = stack[-1]
            if isinstance(fr, _PStr):
                if report:
                    self.issue(fr.start, "unterminated string")
                e = max(at, fr.cstart)
                self._close_string(stack, e, e)
            else:
                if report:
                    self.issue(fr.interp_start, "unterminated interpolation")
                self._close_interp(stack, fr, max(at, fr.interp_start))


# --- Shell and Dockerfile ---------------------------------------------------------

_HEREDOC_STOP = frozenset(" \t\r\n;&|<>()")
_SHELL_WORD_START = frozenset(" \t\n;&|()<>`")
_SHELL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]|[@*#?$!\-]")


_CASE_WORD = re.compile(r"(?<![A-Za-z0-9_$])(?:case|esac)(?![A-Za-z0-9_])")


class _SCode:
    __slots__ = (
        "case_open",
        "case_scan",
        "depth",
        "docker",
        "interp_start",
        "kind",
        "limit",
        "shell",
        "spans",
    )

    def __init__(
        self,
        kind: str,
        spans: list[Span],
        limit: int,
        *,
        interp_start: int | None = None,
        docker: bool = False,
        shell: bool = True,
    ) -> None:
        self.kind = kind  # "top" | "cmd" | "arith" | "param" | "tick"
        self.spans = spans
        self.limit = limit
        self.interp_start = interp_start
        self.docker = docker
        self.shell = shell
        self.depth = 0
        # Inside $( ... ): open "case" statements, whose "pat)" does not close
        # the substitution, and how far the text was scanned for them.
        self.case_open = 0
        self.case_scan = -1


class _SStr:
    __slots__ = ("close_at", "cstart", "docker", "interps", "kind", "limit", "shell", "start")

    def __init__(
        self,
        kind: str,
        start: int,
        cstart: int,
        limit: int,
        *,
        close_at: int | None = None,
        docker: bool = False,
        shell: bool = True,
    ) -> None:
        self.kind = kind  # "dq" | "heredoc"
        self.start = start
        self.cstart = cstart
        self.limit = limit  # for a heredoc body: the start of its delimiter line
        self.close_at = close_at  # for a heredoc body: the end of its delimiter line
        self.docker = docker
        self.shell = shell
        self.interps: list[Interp] = []


_SFrame = _SCode | _SStr


def _sink(fr: _SFrame) -> list[Span]:
    # Spans found in a shell frame go to the nearest code frame's list.
    if not isinstance(fr, _SCode):
        raise TypeError("a string frame holds interpolations, not spans")
    return fr.spans


class _ShellLexer(_Base):
    """POSIX shell. :meth:`instruction` lexes one Dockerfile instruction body.

    In Dockerfile mode (frames with ``docker`` set) an escape character before
    a line break continues the instruction, blank and comment lines inside a
    continuation are skipped, any other line break ends the instruction, and
    without ``shell`` (exec form, non-RUN instructions, non-POSIX shells) only
    quotes, ``$`` expansions in double quotes and heredocs are recognised.
    """

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        super().__init__(text, start, end, index)
        self.pending: deque[tuple[str, bool, bool, int]] = deque()
        self.esc = "\\"
        self._eol_cache = (-1, -2)

    def run(self) -> LexResult:
        stack: list[_SFrame] = [_SCode("top", self.out, self.end)]
        try:
            pos = self._loop(stack, self.start)
            self._close_above(stack, pos, report=True)
            self._report_pending()
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._close_above(stack, stop.pos, report=False)
        return self.result()

    def instruction(self, pos: int, *, shell: bool) -> int:
        """Lex one Dockerfile instruction body from ``pos``; return where the next starts."""
        stack: list[_SFrame] = [_SCode("top", self.out, self.end, docker=True, shell=shell)]
        try:
            pos = self._loop(stack, pos)
            self._close_above(stack, pos, report=True)
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._close_above(stack, stop.pos, report=False)
            return self.end
        return pos

    def _report_pending(self) -> None:
        for _delim, _strip, _quoted, op in self.pending:
            self.issue(op, "heredoc without a body")
        self.pending.clear()

    def _push(self, stack: list[_SFrame], frame: _SFrame, pos: int) -> None:
        stack.append(frame)
        if len(stack) > 2 * MAX_DEPTH + 1:
            raise _Abort(pos)

    def _chars(self, fr: _SFrame) -> str:
        esc = self.esc if fr.docker else "\\"
        if isinstance(fr, _SStr):
            if fr.kind == "heredoc":
                return "\\$`"
            chars = '"$' + esc + ("`" if fr.shell else "")
        elif fr.kind == "param":
            chars = "'\"${}" + esc + ("`" if fr.shell else "")
        elif fr.kind == "arith":
            chars = "'\"$`()" + esc
        elif not fr.shell:
            chars = "'\"<" + esc
        else:
            chars = "#'\"$`()<\n" + esc
        if fr.docker:
            chars += "\n"
        return chars

    def _loop(self, stack: list[_SFrame], pos: int) -> int:
        text = self.text
        while True:
            fr = stack[-1]
            limit = fr.limit
            if pos >= limit:
                if len(stack) == 1:
                    return pos
                pos = limit
                if isinstance(fr, _SStr) and fr.kind == "heredoc":
                    pos = self._close_heredoc(stack, fr)
                    continue
                if limit < self.end:
                    # An expansion left open at the end of a heredoc body.
                    self.issue(pos, "unterminated expansion in heredoc")
                    self._close_one(stack, pos, pos)
                    continue
                return pos
            m = _rx(self._chars(fr)).search(text, pos, limit)
            if m is None:
                pos = limit
                continue
            pos = m.start()
            c = text[pos]
            if fr.docker:
                if c == "\n":
                    pos, done = self._docker_newline(stack, pos)
                    if done:
                        return pos
                    continue
                if c == self.esc:
                    sink = fr.spans if isinstance(fr, _SCode) else None
                    cont = self._continuation(pos, sink)
                    pos = self.esc_skip(pos) if cont is None else cont
                    continue
            if isinstance(fr, _SStr):
                pos = self._dq(stack, fr, pos, c)
            else:
                pos = self._code(stack, fr, pos, c)

    def _docker_newline(self, stack: list[_SFrame], pos: int) -> tuple[int, bool]:
        # A line break that is not continued ends the instruction; heredoc
        # bodies introduced on it follow.
        self._close_above(stack, self.trim_cr(self.start, pos), report=True)
        if self.pending:
            return self._heredoc(stack, pos), False
        return pos + 1, True

    def _continuation(self, pos: int, sink: list[Span] | None) -> int | None:
        # ``sink`` receives the comment lines skipped; inside a quoted string
        # (``None``) they are part of the string's range.
        text, end = self.text, self.end
        m = _HSPACE.match(text, pos + 1, end)
        j = m.end() if m is not None else pos + 1
        if text.startswith("\r\n", j):
            j += 1
        if j >= end:
            return end
        if text[j] != "\n":
            return None
        return self._skip_continued(j + 1, sink)

    def _skip_continued(self, p: int, sink: list[Span] | None) -> int:
        # Blank and comment lines inside a continuation are dropped by Docker.
        text, end = self.text, self.end
        while p < end:
            m = _HSPACE.match(text, p, end)
            j = m.end() if m is not None else p
            if text.startswith("\r\n", j):
                p = j + 2
            elif j < end and text[j] == "\n":
                p = j + 1
            elif j < end and text[j] == "#":
                if sink is not None:
                    sink.append(self.line_comment(j, 1))
                p = min(self.eol(j) + 1, end)
            else:
                return p
        return p

    def _in_case(self, fr: _SCode, pos: int) -> bool:
        """Is the ``)`` at ``pos`` a case pattern end inside this ``$( ... )``?

        The frame's text is scanned once, incrementally, for ``case``/``esac``.
        """
        for m in _CASE_WORD.finditer(self.text, fr.case_scan, pos):
            fr.case_open += 1 if m.group() == "case" else -1
            fr.case_open = max(fr.case_open, 0)
        fr.case_scan = pos
        return fr.case_open > 0

    def _child(self, fr: _SFrame, kind: str, interp_start: int | None) -> _SCode:
        spans: list[Span] = [] if interp_start is not None else _sink(fr)
        return _SCode(
            kind,
            spans,
            fr.limit,
            interp_start=interp_start,
            docker=fr.docker,
            shell=fr.shell,
        )

    def _code(self, stack: list[_SFrame], fr: _SCode, pos: int, c: str) -> int:
        text = self.text
        if c == "\\":
            return self.esc_skip(pos)
        if c == "'":
            return self._single(fr, pos)
        if c == '"':
            frame = _SStr("dq", pos, pos + 1, fr.limit, docker=fr.docker, shell=fr.shell)
            self._push(stack, frame, pos)
            return pos + 1
        if c == "#":
            if pos == self.start or text[pos - 1] in _SHELL_WORD_START:
                span = self.line_comment(pos, 1)
                fr.spans.append(span)
                return span.end
            return pos + 1
        if c == "$":
            return self._dollar(stack, fr, pos)
        if c == "`":
            if fr.kind == "tick":
                self._close_one(stack, pos, pos + 1)
            else:
                self._push(stack, self._child(fr, "tick", None), pos)
            return pos + 1
        if c == "(":
            if fr.kind == "arith":
                fr.depth += 1
                return pos + 1
            if text.startswith("((", pos):
                self._push(stack, self._child(fr, "arith", None), pos)
                return pos + 2
            if fr.kind == "cmd":
                fr.depth += 1
            return pos + 1
        if c == ")":
            if fr.kind not in ("cmd", "arith"):
                return pos + 1
            if fr.depth:
                fr.depth -= 1
                return pos + 1
            if fr.kind == "cmd" and self._in_case(fr, pos):
                return pos + 1
            if fr.kind == "cmd":
                self._close_one(stack, pos, pos + 1)
                return pos + 1
            if text.startswith("))", pos):
                self._close_one(stack, pos, pos + 2)
                return pos + 2
            return pos + 1
        if c == "{":
            fr.depth += 1
            return pos + 1
        if c == "}":
            if fr.depth:
                fr.depth -= 1
            else:
                self._close_one(stack, pos, pos + 1)
            return pos + 1
        if c == "<":
            if not text.startswith("<<", pos):
                return pos + 1
            if text.startswith("<<<", pos):
                return pos + 3
            return self._heredoc_op(pos)
        # A line break: heredoc bodies start after the line that introduced them.
        if self.pending:
            return self._heredoc(stack, pos)
        return pos + 1

    def _dollar(self, stack: list[_SFrame], fr: _SFrame, pos: int) -> int:
        text = self.text
        interp = isinstance(fr, _SStr)
        nxt = text[pos + 1 : pos + 2]
        if nxt == "(" and fr.shell:
            if text.startswith("((", pos + 1):
                self._push(stack, self._child(fr, "arith", pos + 3 if interp else None), pos)
                return pos + 3
            frame = self._child(fr, "cmd", pos + 2 if interp else None)
            frame.case_scan = pos + 2
            self._push(stack, frame, pos)
            return pos + 2
        if nxt == "{":
            self._push(stack, self._child(fr, "param", pos + 2 if interp else None), pos)
            return pos + 2
        if isinstance(fr, _SStr):
            m = _SHELL_NAME.match(text, pos + 1, fr.limit)
            if m is None:
                return pos + 1
            fr.interps.append(Interp(pos + 1, m.end()))
            return m.end()
        if nxt == "'" and fr.shell:
            cend, e, ok = _scan_quoted(
                self, pos + 2, "'", escapes=True, multiline=not fr.docker, limit=fr.limit
            )
            if not ok:
                self.issue(pos, "unterminated $'...' string")
            fr.spans.append(StringSpan("plain", pos, e, pos + 2, cend))
            return e
        if nxt == '"' and fr.shell:
            frame = _SStr("dq", pos, pos + 2, fr.limit, docker=fr.docker, shell=fr.shell)
            self._push(stack, frame, pos)
            return pos + 2
        return pos + 1

    def _single(self, fr: _SCode, pos: int) -> int:
        text = self.text
        limit = fr.limit
        if not fr.docker:
            close = text.find("'", pos + 1, limit)
            if close < 0:
                self.issue(pos, "unterminated string")
                fr.spans.append(StringSpan("raw", pos, limit, pos + 1, limit))
                return limit
            fr.spans.append(StringSpan("raw", pos, close + 1, pos + 1, close))
            return close + 1
        # In a Dockerfile a quote cannot run past the end of its instruction.
        rx = _rx("'\n" + self.esc)
        i = pos + 1
        while True:
            m = rx.search(text, i, limit)
            if m is None:
                self.issue(pos, "unterminated string")
                fr.spans.append(StringSpan("raw", pos, limit, pos + 1, limit))
                return limit
            j = m.start()
            ch = text[j]
            if ch == "'":
                fr.spans.append(StringSpan("raw", pos, j + 1, pos + 1, j))
                return j + 1
            if ch == self.esc:
                cont = self._continuation(j, None)
                i = j + 1 if cont is None else cont
                continue
            self.issue(pos, "unterminated string")
            e = self.trim_cr(pos, j)
            fr.spans.append(StringSpan("raw", pos, e, pos + 1, e))
            return j

    def _dq(self, stack: list[_SFrame], fr: _SStr, pos: int, c: str) -> int:
        if c == "\\":
            return self.esc_skip(pos)
        if c == '"':
            self._close_one(stack, pos, pos + 1)
            return pos + 1
        if c == "$":
            return self._dollar(stack, fr, pos)
        # "`" (command substitution).
        self._push(stack, self._child(fr, "tick", pos + 1), pos)
        return pos + 1

    def _line_end(self, i: int) -> int:
        # The end of the line holding ``i``, cached so that many heredoc
        # operators on one long line cost linear time.
        lo, hi = self._eol_cache
        if not lo <= i <= hi:
            hi = self.eol(i)
            self._eol_cache = (i, hi)
        return hi

    def _heredoc_op(self, pos: int) -> int:
        text, end = self.text, self.end
        i = pos + 2
        strip = text.startswith("-", i)
        if strip:
            i += 1
        m = _HSPACE.match(text, i, end)
        if m is not None:
            i = m.end()
        parts: list[str] = []
        quoted = False
        while i < end:
            c = text[i]
            if c in _HEREDOC_STOP:
                break
            if c in "'\"":
                close = text.find(c, i + 1, self._line_end(i))
                if close < 0:
                    break
                parts.append(text[i + 1 : close])
                quoted = True
                i = close + 1
            elif c == "\\":
                if i + 1 < end and text[i + 1] not in "\r\n":
                    parts.append(text[i + 1])
                quoted = True
                i += 2
            else:
                parts.append(c)
                i += 1
        word = "".join(parts)
        if word:
            self.pending.append((word, strip, quoted, pos))
        return i

    def _heredoc(self, stack: list[_SFrame], pos: int) -> int:
        """At the line break ``pos``: lay out the next pending heredoc body."""
        text = self.text
        delim, strip, quoted, op = self.pending.popleft()
        fr = stack[-1]
        limit = fr.limit
        body = pos + 1
        p = body
        found: tuple[int, int] | None = None
        while p <= limit:
            e = text.find("\n", p, limit)
            if e < 0:
                e = limit
            line_end = self.trim_cr(p, e)
            line = text[p:line_end]
            if strip:
                line = line.lstrip("\t")
            if line == delim:
                found = (p, line_end)
                break
            if e >= limit:
                break
            p = e + 1
        if found is None:
            self.issue(op, "unterminated heredoc")
            content_end = close = limit
        else:
            content_end, close = found
        body = min(body, close)
        if quoted:
            _sink(fr).append(StringSpan("heredoc", body, close, body, content_end))
            return close
        frame = _SStr("heredoc", body, body, content_end, close_at=close)
        self._push(stack, frame, pos)
        return body

    def _close_heredoc(self, stack: list[_SFrame], fr: _SStr) -> int:
        stack.pop()
        close = fr.limit if fr.close_at is None else fr.close_at
        span = StringSpan("heredoc", fr.start, close, fr.cstart, fr.limit, tuple(fr.interps))
        _sink(stack[-1]).append(span)
        return close

    def _close_one(self, stack: list[_SFrame], at: int, after: int) -> None:
        fr = stack.pop()
        parent = stack[-1]
        if isinstance(fr, _SStr):
            if fr.kind == "heredoc":
                close = at if fr.close_at is None else fr.close_at
                span = StringSpan(
                    "heredoc", fr.start, close, fr.cstart, min(at, close), tuple(fr.interps)
                )
            else:
                span = StringSpan("plain", fr.start, after, fr.cstart, at, tuple(fr.interps))
            _sink(parent).append(span)
        elif fr.interp_start is not None:
            end = max(at, fr.interp_start)
            cast("_SStr", parent).interps.append(Interp(fr.interp_start, end, tuple(fr.spans)))

    def _close_above(self, stack: list[_SFrame], at: int, *, report: bool) -> None:
        while len(stack) > 1:
            fr = stack[-1]
            if isinstance(fr, _SStr):
                if report:
                    what = "heredoc" if fr.kind == "heredoc" else "string"
                    self.issue(fr.start, f"unterminated {what}")
                at = max(at, fr.cstart)
            else:
                if report:
                    self.issue(fr.interp_start or at, "unterminated expansion")
                at = max(at, fr.interp_start or 0)
            self._close_one(stack, at, at)


_DIRECTIVE = re.compile(r"#[ \t]*([A-Za-z]+)[ \t]*=[ \t]*([^ \t\r\n]*)")
_DOCKER_WORD = re.compile(r"[A-Za-z]+")
_DOCKER_SHELL_ARG = re.compile(r'[ \t]*\[[ \t]*"([^"\r\n]*)"')
_POSIX_SHELLS = frozenset({"sh", "bash", "ash", "dash", "zsh", "ksh", "mksh", "busybox"})
_SHELL_FORM = frozenset({"RUN", "CMD", "ENTRYPOINT", "HEALTHCHECK"})


def docker_escape(text: str) -> str:
    """The Dockerfile escape character set by an ``# escape=`` directive (default ``\\``)."""
    esc = "\\"
    pos = 0
    while pos < len(text):
        m = _HSPACE.match(text, pos)
        j = m.end() if m is not None else pos
        if j >= len(text) or text[j] != "#":
            break
        d = _DIRECTIVE.match(text, j)
        if d is None:
            break
        if d.group(1).lower() == "escape" and d.group(2) in ("\\", "`"):
            esc = d.group(2)
        e = text.find("\n", j)
        if e < 0:
            break
        pos = e + 1
    return esc


class _DockerLexer(_Base):
    def run(self) -> LexResult:
        text, end = self.text, self.end
        sh = _ShellLexer(text, self.start, end, self.index)
        sh.out = self.out
        directives = True
        posix = True
        pos = self.start
        while pos < end:
            m = _HSPACE.match(text, pos, end)
            j = m.end() if m is not None else pos
            if j >= end:
                break
            c = text[j]
            if c == "\n" or text.startswith("\r\n", j):
                directives = False
                nl = text.find("\n", j, end)
                pos = end if nl < 0 else nl + 1
                continue
            if c == "#":
                span = self.line_comment(j, 1)
                if directives:
                    d = _DIRECTIVE.match(text, j, span.end)
                    if d is None:
                        directives = False
                    elif d.group(1).lower() == "escape" and d.group(2) in ("\\", "`"):
                        sh.esc = d.group(2)
                self.out.append(span)
                pos = min(self.eol(j) + 1, end)
                continue
            directives = False
            w = _DOCKER_WORD.match(text, j, end)
            word = w.group().upper() if w is not None else ""
            k = w.end() if w is not None else j
            if word == "ONBUILD":
                m2 = _HSPACE.match(text, k, end)
                k2 = m2.end() if m2 is not None else k
                w2 = _DOCKER_WORD.match(text, k2, end)
                if w2 is not None:
                    word, k = w2.group().upper(), w2.end()
            m3 = _HSPACE.match(text, k, end)
            first = m3.end() if m3 is not None else k
            exec_form = text.startswith("[", first)
            if word == "SHELL":
                q = _DOCKER_SHELL_ARG.match(text, k, self.eol(k))
                if q is not None:
                    name = q.group(1).replace("\\", "/").rsplit("/", 1)[-1].lower()
                    posix = name.removesuffix(".exe") in _POSIX_SHELLS
            shell = word in _SHELL_FORM and not exec_form and posix and sh.esc == "\\"
            pos = max(sh.instruction(k, shell=shell), k + 1)
        sh._report_pending()
        self.partial = sh.partial
        self.issues = sh.issues
        self.out.sort(key=lambda s: s.start)
        return self.result()


# --- Hash-comment formats, SQL, JSON ------------------------------------------------


class _RequirementsLexer(_Base):
    """``#`` comments at line start or after whitespace; no strings."""

    # pip splits requirement files with str.splitlines().
    breaks = "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"

    def run(self) -> LexResult:
        text, end = self.text, self.end
        pos = self.start
        while True:
            j = text.find("#", pos, end)
            if j < 0:
                break
            if j == self.start or text[j - 1] in " \t\n":
                span = self.line_comment(j, 1)
                self.out.append(span)
                pos = span.end
            else:
                pos = j + 1
        return self.result()


class _TomlLexer(_Base):
    def run(self) -> LexResult:
        text, end = self.text, self.end
        rx = _rx("#\"'")
        pos = self.start
        while True:
            m = rx.search(text, pos, end)
            if m is None:
                break
            pos = m.start()
            c = text[pos]
            if c == "#":
                span = self.line_comment(pos, 1)
                self.out.append(span)
                pos = span.end
                continue
            if text.startswith(c * 3, pos):
                pos = self._multiline(pos, c)
                continue
            cend, e, ok = _scan_quoted(self, pos + 1, c, escapes=c == '"', multiline=False)
            if not ok:
                self.issue(pos, "unterminated string")
            self.out.append(StringSpan("plain" if c == '"' else "raw", pos, e, pos + 1, cend))
            pos = e
        return self.result()

    def _multiline(self, pos: int, q: str) -> int:
        text, end = self.text, self.end
        rx = _rx(q + ("\\" if q == '"' else ""))
        i = pos + 3
        kind: StringKind = "plain" if q == '"' else "raw"
        while True:
            m = rx.search(text, i, end)
            if m is None:
                self.issue(pos, "unterminated multi-line string")
                self.out.append(StringSpan(kind, pos, end, pos + 3, end))
                return end
            j = m.start()
            if text[j] == "\\":
                i = self.esc_skip(j)
                continue
            if not text.startswith(q * 3, j):
                i = j + 1
                continue
            run = j + 3
            # Up to two quotes may sit right before the closing delimiter.
            while run < end and run - j < 5 and text[run] == q:
                run += 1
            self.out.append(StringSpan(kind, pos, run, pos + 3, run - 3))
            return run


_SPACES = re.compile(r" *")


_YAML_ODD_BREAK = re.compile("\r(?!\n)|[\x85\u2028\u2029]")


class _YamlLexer(_Base):
    """YAML ``#`` comments (at line start or after whitespace), quoted scalars
    (only where a scalar may start, so ``key: don't`` is plain text) and block
    scalar bodies (``|``/``>``), whose interiors hold no comments.
    """

    def run(self) -> LexResult:
        pos = self.start
        flow = 0
        plain: int | None = None
        odd = _YAML_ODD_BREAK.search(self.text, self.start, self.end)
        if odd is not None:
            # PyYAML, libyaml and YamlDotNet break lines there (YAML 1.1), the
            # yaml npm package does not: a comment may end early for a runner.
            self.issue(odd.start(), "line break other than LF: YAML readers disagree")
        while pos < self.end:
            pos, flow, block, plain = self._line(pos, flow, plain)
            if block is not None:
                pos = self._block_scalar(pos, *block)
        return self.result()

    def _line(
        self, pos: int, flow: int, plain: int | None
    ) -> tuple[int, int, tuple[int, int] | None, int | None]:
        """Lex one line; ``plain`` is the parent indentation of a plain scalar
        the previous line left open (its more-indented continuation lines are
        plain text, so a quote there starts no string)."""
        text, end = self.text, self.end
        line_start = pos
        e = self.eol(pos)
        line_end = self.trim_cr(pos, e)
        k = _HSPACE.match(text, pos, line_end).end()  # type: ignore[union-attr]
        indent = k - line_start
        if k >= line_end:  # a blank line keeps a plain scalar open
            return (end if e >= end else e + 1), flow, None, plain
        marker = k == line_start and text.startswith(("---", "..."), k)
        continued = (
            flow == 0 and plain is not None and indent > plain and text[k] != "#" and not marker
        )
        value = not continued
        indicator = ""
        key_col = seq_col = token_col = -1
        last_plain = continued
        block: tuple[int, int] | None = None
        if (
            flow == 0
            and k == line_start
            and text.startswith(("---", "..."), k)
            and (k + 3 >= line_end or text[k + 3] in " \t")
        ):
            indicator = "doc"
            k += 3
        while k < line_end:
            c = text[k]
            if c in " \t":
                k += 1
                continue
            if c == "#" and (k == line_start or text[k - 1] in " \t"):
                self.out.append(CommentSpan("line", k, line_end, k + 1, line_end))
                break
            if value:
                last_plain = False
                if c in "'\"":
                    token_col = k - line_start
                    k = self._quoted(k, c)
                    value = False
                    if k > line_end:
                        # The scalar ran over lines: go on with the line it ended on.
                        line_start = text.rfind("\n", 0, k) + 1
                        e = self.eol(k)
                        line_end = self.trim_cr(line_start, e)
                    continue
                if c in "|>" and flow == 0:
                    if indicator == ":":
                        parent = key_col
                    elif indicator == "-":
                        parent = seq_col
                    elif indicator == "doc":
                        parent = -1
                    else:
                        parent = indent - 1
                    explicit = 0
                    k += 1
                    while k < line_end and text[k] in "+-123456789":
                        if text[k] != "+" and text[k] != "-":
                            explicit = int(text[k])
                        k += 1
                    block = (parent, explicit)
                    value = False
                    continue
                if c in "-?:" and flow == 0 and (k + 1 >= line_end or text[k + 1] in " \t"):
                    if c == "-":
                        seq_col = k - line_start
                        indicator = "-"
                    elif c == ":":  # the value of an explicit "? key"
                        key_col = k - line_start
                        indicator = ":"
                    k += 1
                    continue
                if c in "[{":
                    flow += 1
                    k += 1
                    continue
                if c in "&!":
                    while k < line_end and text[k] not in " \t,[]{}":
                        k += 1
                    continue
                if flow and c in "]}":
                    flow -= 1
                    value = False
                    k += 1
                    continue
                if flow and c == ",":
                    k += 1
                    continue
                token_col = k - line_start
                value = False
                last_plain = flow == 0
                k += 1
                continue
            if c == ":" and (
                k + 1 >= line_end
                or text[k + 1] in " \t"
                or (flow and text[k + 1] in ",[]{}")
                or text[k - 1] in "'\""
            ):
                value = True
                indicator = ":"
                key_col = token_col
                k += 1
                continue
            if flow:
                if c == ",":
                    value = True
                elif c in "[{":
                    flow += 1
                    value = True
                elif c in "]}":
                    flow -= 1
            k += 1
        nxt = end if e >= end else e + 1
        if continued:
            keep = plain
        elif last_plain and not value and flow == 0:
            if indicator == ":":
                keep = key_col
            elif indicator == "-":
                keep = seq_col
            else:
                keep = indent - 1
        else:
            keep = None
        return nxt, flow, (block if flow == 0 else None), keep

    def _quoted(self, k: int, q: str) -> int:
        text, end = self.text, self.end
        if q == '"':
            cend, e, ok = _scan_quoted(self, k + 1, '"', escapes=True, multiline=True)
            if not ok:
                self.issue(k, "unterminated quoted scalar")
            self.out.append(StringSpan("plain", k, e, k + 1, cend))
            return e
        i = k + 1
        while True:
            close = text.find("'", i, end)
            if close < 0:
                self.issue(k, "unterminated quoted scalar")
                self.out.append(StringSpan("raw", k, end, k + 1, end))
                return end
            if text.startswith("''", close):
                i = close + 2
                continue
            self.out.append(StringSpan("raw", k, close + 1, k + 1, close))
            return close + 1

    def _block_scalar(self, pos: int, parent: int, explicit: int) -> int:
        """The body of a block scalar whose first line starts at ``pos``."""
        text, end = self.text, self.end
        content_indent = parent + explicit if explicit else -1
        p = pos
        last_end: int | None = None
        while p < end:
            e = self.eol(p)
            line_end = self.trim_cr(p, e)
            j = _SPACES.match(text, p, line_end).end()  # type: ignore[union-attr]
            if _HSPACE.match(text, j, line_end).end() == line_end:  # type: ignore[union-attr]
                p = e + 1
                continue
            indent = j - p
            if content_indent < 0:
                if indent <= parent:
                    break
                content_indent = indent
            if indent < content_indent:
                break
            last_end = line_end
            p = e + 1
        if last_end is None:
            return pos
        self.out.append(StringSpan("raw", pos, last_end, pos, last_end))
        nl = text.find("\n", last_end, end)
        return end if nl < 0 else nl + 1


_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$")


class _SqlLexer(_Base):
    unsure_breaks = "\r"  # PostgreSQL ends "--" comments at a CR, SQLite does not

    def run(self) -> LexResult:
        text, end = self.text, self.end
        rx = _rx("-/'\"`$")
        pos = self.start
        while True:
            m = rx.search(text, pos, end)
            if m is None:
                break
            pos = m.start()
            c = text[pos]
            if c == "-":
                if text.startswith("--", pos):
                    span = self.line_comment(pos, 2)
                    self.out.append(span)
                    pos = span.end
                else:
                    pos += 1
            elif c == "/":
                if text.startswith("/*", pos):
                    pos = self._block(pos)
                else:
                    pos += 1
            elif c == "'":
                prefix = pos
                escapes = False
                if (
                    pos > self.start
                    and text[pos - 1] in "Ee"
                    and (pos - 1 == self.start or not _is_word(text[pos - 2]))
                ):
                    prefix = pos - 1
                    escapes = True
                pos = self._quoted(prefix, pos, escapes)
            elif c in '"`':
                close = self._doubled(pos + 1, c)
                if close is None:
                    self.issue(pos, "unterminated quoted identifier")
                    pos = end
                else:
                    pos = close + 1
            else:
                pos = self._dollar(pos)
        return self.result()

    def _doubled(self, i: int, q: str) -> int | None:
        text, end = self.text, self.end
        while True:
            close = text.find(q, i, end)
            if close < 0:
                return None
            if text.startswith(q * 2, close):
                i = close + 2
                continue
            return close

    def _quoted(self, start: int, pos: int, escapes: bool) -> int:
        text, end = self.text, self.end
        rx = _rx("'\\" if escapes else "'")
        i = pos + 1
        flagged = False
        while True:
            m = rx.search(text, i, end)
            if m is None:
                self.issue(start, "unterminated string")
                self.out.append(StringSpan("plain", start, end, pos + 1, end))
                return end
            j = m.start()
            if text[j] == "\\":
                i = self.esc_skip(j)
                continue
            if not escapes and not flagged and text[j - 1] == "\\":
                run = 1
                while j - 1 - run > pos and text[j - 1 - run] == "\\":
                    run += 1
                if run % 2 == 1:
                    # MySQL reads \' as an escaped quote, standard SQL does not.
                    self.issue(start, "backslash before a quote in a string; dialects differ")
                    flagged = True
            if text.startswith("''", j):
                i = j + 2
            else:
                self.out.append(StringSpan("plain", start, j + 1, pos + 1, j))
                return j + 1

    def _block(self, pos: int) -> int:
        text, end = self.text, self.end
        depth = 1
        i = pos + 2
        while True:
            m = _NESTED_COMMENT.search(text, i, end)
            if m is None:
                self.issue(pos, "unterminated block comment")
                self.out.append(CommentSpan("block", pos, end, pos + 2, end))
                return end
            if m.group() == "/*":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    self.out.append(CommentSpan("block", pos, m.end(), pos + 2, m.start()))
                    return m.end()
            i = m.end()

    def _dollar(self, pos: int) -> int:
        text, end = self.text, self.end
        if pos > self.start and (_is_word(text[pos - 1]) or text[pos - 1] == "$"):
            return pos + 1
        m = _DOLLAR_TAG.match(text, pos, end)
        if m is None:
            return pos + 1
        tag = m.group()
        close = text.find(tag, m.end(), end)
        if close < 0:
            self.issue(pos, "unterminated dollar-quoted string")
            self.out.append(StringSpan("raw", pos, end, m.end(), end))
            return end
        self.out.append(StringSpan("raw", pos, close + len(tag), m.end(), close))
        return close + len(tag)


class _JsonLexer(_Base):
    breaks = "\r"  # JSONC readers (jsonc-parser) end "//" comments at a CR

    def __init__(
        self, text: str, start: int, end: int, index: LineIndex | None, *, comments: bool
    ) -> None:
        super().__init__(text, start, end, index)
        self.comments = comments

    def run(self) -> LexResult:
        text, end = self.text, self.end
        rx = _rx('"/' if self.comments else '"')
        pos = self.start
        while True:
            m = rx.search(text, pos, end)
            if m is None:
                break
            pos = m.start()
            if text[pos] == '"':
                cend, e, ok = _scan_quoted(self, pos + 1, '"', escapes=True, multiline=False)
                if not ok:
                    self.issue(pos, "unterminated string")
                self.out.append(StringSpan("plain", pos, e, pos + 1, cend))
                pos = e
            elif text.startswith("//", pos):
                span = self.line_comment(pos, 2)
                self.out.append(span)
                pos = span.end
            elif text.startswith("/*", pos):
                close = text.find("*/", pos + 2, end)
                if close < 0:
                    self.issue(pos, "unterminated block comment")
                    self.out.append(CommentSpan("block", pos, end, pos + 2, end))
                    pos = end
                else:
                    self.out.append(CommentSpan("block", pos, close + 2, pos + 2, close))
                    pos = close + 2
            else:
                pos += 1
        return self.result()


# --- Vue and Svelte ------------------------------------------------------------------

_SFC_OPEN = re.compile(r"<!--|<script(?=[\s>/])", re.IGNORECASE)
_SFC_CLOSE = re.compile(r"</script[ \t\r\n\f]*>", re.IGNORECASE)
_ATTR_NAME = re.compile(r"[^\s=/>\"']+")
_ATTR_VALUE = re.compile(r"[^\s>\"']+")
_JS_LANGS = {"": "javascript", "js": "javascript", "javascript": "javascript", "jsx": "jsx"}
_TS_LANGS = {"ts": "typescript", "typescript": "typescript", "tsx": "tsx"}


def _script_tag(text: str, i: int) -> tuple[dict[str, str], int]:
    """Attributes of a ``<script`` tag from ``i``; return them and the index of ``>``.

    The index is ``len(text)`` for an unterminated tag and points at ``/`` for
    a self-closing one.
    """
    end = len(text)
    attrs: dict[str, str] = {}
    while i < end:
        i = _SPACE.match(text, i).end()  # type: ignore[union-attr]
        if i >= end or text[i] == ">" or text.startswith("/>", i):
            return attrs, i
        name = _ATTR_NAME.match(text, i)
        if name is None:
            i += 1
            continue
        i = _SPACE.match(text, name.end()).end()  # type: ignore[union-attr]
        value = ""
        if text.startswith("=", i):
            i = _SPACE.match(text, i + 1).end()  # type: ignore[union-attr]
            if i < end and text[i] in "\"'":
                close = text.find(text[i], i + 1)
                if close < 0:
                    return attrs, end
                value = text[i + 1 : close]
                i = close + 1
            else:
                v = _ATTR_VALUE.match(text, i)
                if v is not None:
                    value = v.group()
                    i = v.end()
        attrs[name.group().lower()] = value
    return attrs, end


class ScriptBlock(NamedTuple):
    """One ``<script>`` block of a Vue/Svelte file.

    ``lang`` and ``type`` are the lower-cased attributes (``""`` when absent);
    ``content_end`` is ``-1`` for an unterminated block.
    """

    content_start: int
    content_end: int
    lang: str
    tag_start: int
    type: str = ""

    @property
    def is_code(self) -> bool:
        """Is the block JavaScript (no ``type``, or a JavaScript/module type)?"""
        return self.type.split(";", 1)[0].strip() in _JS_TYPES


_JS_TYPES = frozenset(
    {
        "",
        "module",
        "text/javascript",
        "application/javascript",
        "text/ecmascript",
        "application/ecmascript",
        "text/jsx",
        "text/babel",
        "text/typescript",
        "application/typescript",
    }
)


def script_blocks(text: str) -> tuple[ScriptBlock, ...]:
    """Each ``<script>`` block; one inside an HTML comment does not count."""
    blocks: list[ScriptBlock] = []
    pos = 0
    end = len(text)
    while True:
        m = _SFC_OPEN.search(text, pos)
        if m is None:
            break
        if m.group() == "<!--":
            close = text.find("-->", m.end())
            if close < 0:
                break
            pos = close + 3
            continue
        attrs, i = _script_tag(text, m.end())
        lang = attrs.get("lang", "").lower()
        kind = attrs.get("type", "").lower()
        if i >= end:
            blocks.append(ScriptBlock(end, -1, lang, m.start(), kind))
            break
        if text.startswith("/>", i):
            pos = i + 2
            continue
        content = i + 1
        close_m = _SFC_CLOSE.search(text, content)
        if close_m is None:
            blocks.append(ScriptBlock(content, -1, lang, m.start(), kind))
            break
        blocks.append(ScriptBlock(content, close_m.start(), lang, m.start(), kind))
        pos = close_m.end()
    return tuple(blocks)


_SHOWN_LANG = re.compile(r"[a-z0-9][a-z0-9+._-]{0,23}")


_ASTRO_FENCE = re.compile(r"[ \t]*---[ \t]*\r?(?:\n|\Z)")


def _lex_sfc(text: str, index: LineIndex, markup: str = "sfc") -> LexResult:
    """``<script>`` blocks of Vue/Svelte (``sfc``), HTML (``html``) or Astro files.

    Vue and Svelte compile their scripts as ES modules; an HTML script is a
    classic script unless ``type="module"``; Astro's ``---`` frontmatter is
    TypeScript that runs on the server, and its scripts may be either.
    """
    spans: list[Span] = []
    issues: list[str] = []
    partial = False
    regions: list[tuple[int, int]] = []
    if markup == "astro":
        begin = 1 if text.startswith("\ufeff") else 0
        begin = _SPACE.match(text, begin).end()  # type: ignore[union-attr]
        fence = _ASTRO_FENCE.match(text, begin)
        if fence is not None:
            close = fence.end()
            stop = -1
            while close < len(text):
                m = _ASTRO_FENCE.match(text, close)
                if m is not None:
                    stop = close
                    break
                nl = text.find("\n", close)
                close = len(text) if nl < 0 else nl + 1
            end = len(text) if stop < 0 else stop
            if stop < 0:
                partial = True
                issues.append(f"line {index.line_of(begin)}: unterminated --- frontmatter")
            sub = _CLexer(text, fence.end(), end, index, "typescript", module=True).run()
            spans.extend(sub.spans)
            issues.extend(sub.issues)
            partial = partial or sub.partial
            regions.append((fence.end(), end))
    for block in script_blocks(text):
        start, stop, lang, tag = block[:4]
        if not block.is_code:
            continue  # <script type="text/template"> and the like are markup
        end = len(text) if stop < 0 else stop
        if stop < 0:
            partial = True
            issues.append(f"line {index.line_of(tag)}: unterminated <script> block")
        flavour = _JS_LANGS.get(lang) or _TS_LANGS.get(lang)
        if flavour is None:
            partial = True
            # The attribute is file text: show it only when it is a short plain name.
            shown = repr(lang) if _SHOWN_LANG.fullmatch(lang) else "an unsupported value"
            issues.append(f"line {index.line_of(tag)}: <script lang={shown}> is not lexed")
            continue
        language = "typescript" if lang in _TS_LANGS else "javascript"
        jsx = flavour in ("jsx", "tsx") or language == "javascript"
        module: bool | None = True  # Vue and Svelte compile scripts as ES modules
        if markup == "html":
            module = block.type.split(";", 1)[0].strip() == "module"
        elif markup == "astro":
            module = None
        sub = _CLexer(text, start, end, index, language, jsx=jsx, module=module).run()
        spans.extend(sub.spans)
        issues.extend(sub.issues)
        partial = partial or sub.partial
        regions.append((start, end))
    return LexResult(tuple(spans), partial, tuple(issues[: _MAX_ISSUES + 1]), tuple(regions))


# --- Script family: Ruby, Perl, Lua, R, Elixir, PowerShell, HCL ---------------------
#
# Conventions of this family (SPEC 14.2):
#
# - Interpolating strings (Ruby and Elixir ``#{}``, PowerShell ``$(...)``,
#   HCL ``${}`` and ``%{}``) are frames on the stack; their code ranges are
#   interpolations. PowerShell ``$name`` and ``${name}`` are interpolations
#   too. Perl delimits a string before it reads what is inside, so a Perl
#   string is one span without interpolations.
# - ``<<ID`` heredocs (Ruby, Perl, HCL) follow the shell convention: the
#   span is the body and ends with the delimiter line. Heredocs and here-
#   strings with opening delimiters of their own (Elixir ``"""``,
#   PowerShell ``@"``) are ordinary strings.
# - Regex literals (Ruby, Perl, Elixir ``~r``) are ``regex`` spans,
#   character literals (Ruby and Elixir ``?a``) are ``char`` spans, Ruby
#   ``=begin`` blocks and the data after ``__END__``/``__DATA__`` are
#   ``block`` comments, Perl POD and PowerShell comment-based help are
#   ``doc`` comments.
# - Where the language decides a token by what it knows at run or compile
#   time (a Ruby local variable before ``/``, a Perl bareword before ``/``),
#   the lexer follows the language's own rule and reports ``partial`` when
#   that rule needs knowledge it does not have.

_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}


class _QCode:
    """A code frame: the top level, or the code of an interpolation."""

    __slots__ = ("close", "depth", "fence", "fence_prev", "interp_start", "limit", "spans")

    def __init__(
        self,
        spans: list[Span],
        limit: int,
        start: int,
        *,
        interp_start: int | None = None,
        close: str = "}",
        prev: str = "beg",
    ) -> None:
        self.spans = spans
        self.limit = limit
        self.interp_start = interp_start
        self.close = close  # what ends the interpolation ("}" or ")")
        self.depth = 0
        # The token before a position is read back to the fence (the end of
        # the last span); before it, ``fence_prev`` holds what came there.
        self.fence = start
        self.fence_prev = prev


class _QStr:
    """A string frame whose body may hold interpolations (or a heredoc body)."""

    __slots__ = (
        "alts",
        "close",
        "close_at",
        "cstart",
        "depth",
        "double",
        "esc",
        "interp",
        "interps",
        "kind",
        "limit",
        "line_close",
        "line_start",
        "line_ws",
        "multiline",
        "nest",
        "rx",
        "start",
        "suffix",
    )

    def __init__(
        self,
        kind: StringKind,
        start: int,
        cstart: int,
        limit: int,
        *,
        close: str = "",
        alts: str | None = None,
        nest: str = "",
        esc: str = "\\",
        interp: str = "",
        multiline: bool = True,
        double: bool = False,
        line_close: str = "",
        suffix: re.Pattern[str] | None = None,
        close_at: int | None = None,
    ) -> None:
        self.kind = kind
        self.start = start
        self.cstart = cstart
        self.limit = limit  # a heredoc body ends here (its delimiter line starts)
        self.close_at = close_at  # a heredoc's delimiter line ends here
        self.close = close
        # Characters that act as the first character of ``close`` (PowerShell
        # reads typographic quotes as quotes).
        self.alts = close[:1] if alts is None else alts
        self.nest = nest  # an opening bracket that nests inside the body
        self.depth = 0
        self.esc = esc
        self.interp = interp  # "ruby" | "ps" | "hcl" | ""
        self.multiline = multiline
        self.double = double  # a doubled quote is an escaped quote
        self.line_close = line_close  # "" | "col0" | "indent"
        self.line_start = cstart
        self.line_ws = cstart
        self.suffix = suffix
        self.interps: list[Interp] = []
        chars = self.alts + nest + esc + "\n"
        if interp == "ruby":
            chars += "#"
        elif interp == "ps":
            chars += "$"
        elif interp == "hcl":
            chars += "$%"
        self.rx = _rx(chars)


_QFrame = _QCode | _QStr
_PEND = tuple[str, bool, bool, int, str]  # (delimiter, indented, interpolating, operator, style)


class _ScriptLexer(_Base):
    """Shared machinery: the frame stack, generic strings and heredoc bodies."""

    style = ""  # the interpolation style of the language's strings
    first_prev = "beg"

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        super().__init__(text, start, end, index)
        self.pending: deque[_PEND] = deque()

    def run(self) -> LexResult:
        stack: list[_QFrame] = [_QCode(self.out, self.end, self.start, prev=self.first_prev)]
        try:
            pos = self.begin(stack)
            pos = self._loop(stack, pos)
            self._finish(stack, pos, report=True)
            for _delim, _indent, _interp, op, _style in self.pending:
                self.issue(op, "heredoc without a body")
            self.pending.clear()
        except _Abort as stop:
            self.issue(stop.pos, f"nesting deeper than {MAX_DEPTH}; lexing stopped")
            self._finish(stack, stop.pos, report=False)
        return self.result()

    def begin(self, stack: list[_QFrame]) -> int:
        return self.start

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        raise NotImplementedError

    def _push(self, stack: list[_QFrame], frame: _QFrame, pos: int) -> None:
        stack.append(frame)
        if len(stack) > 2 * MAX_DEPTH + 1:
            raise _Abort(pos)

    def _loop(self, stack: list[_QFrame], pos: int) -> int:
        while True:
            fr = stack[-1]
            if pos >= fr.limit:
                if len(stack) == 1:
                    return fr.limit
                pos = fr.limit
                if isinstance(fr, _QStr) and fr.close_at is not None:
                    pos = self._close_heredoc(stack, fr)
                    continue
                if pos >= self.end:
                    return pos
                # A string or interpolation left open at the end of a heredoc body.
                self.issue(pos, "unterminated construct in a heredoc body")
                if isinstance(fr, _QStr):
                    self._close_str(stack, pos, pos)
                else:
                    self._close_interp(stack, pos)
                continue
            if isinstance(fr, _QCode):
                pos = self.code(stack, fr, pos)
            else:
                pos = self._string(stack, fr, pos)

    def emit(self, fr: _QCode, span: Span, prev: str = "end") -> int:
        fr.spans.append(span)
        fr.fence = span.end
        fr.fence_prev = prev
        return span.end

    def string(
        self,
        stack: list[_QFrame],
        fr: _QCode,
        kind: StringKind,
        start: int,
        cstart: int,
        **kw: object,
    ) -> int:
        """Push a string frame whose body starts at ``cstart``."""
        frame = _QStr(kind, start, cstart, fr.limit, **kw)  # type: ignore[arg-type]
        if frame.line_close:
            frame.line_ws = _HSPACE.match(self.text, cstart, fr.limit).end()  # type: ignore[union-attr]
        self._push(stack, frame, start)
        return cstart

    def interp_code(self, stack: list[_QFrame], s: _QStr, start: int, close: str = "}") -> int:
        self._push(stack, _QCode([], s.limit, start, interp_start=start, close=close), start)
        return start

    def _string(self, stack: list[_QFrame], s: _QStr, pos: int) -> int:
        text = self.text
        m = s.rx.search(text, pos, s.limit)
        if m is None:
            return s.limit
        j = m.start()
        c = text[j]
        if c == "\n":
            if not s.multiline:
                self.issue(s.start, "unterminated string")
                e = self.trim_cr(s.cstart, j)
                self._close_str(stack, e, e)
                return j
            # A heredoc introduced before this string (or inside it) would
            # take its body from here; sibling bodies wait their turn.
            if self.pending and (s.close_at is None or self.pending[-1][3] > s.start):
                self.issue(j, "string runs on past a line with a pending heredoc")
            s.line_start = j + 1
            if s.line_close:
                s.line_ws = _HSPACE.match(text, j + 1, s.limit).end()  # type: ignore[union-attr]
            return j + 1
        if c == s.esc:
            e = self.esc_skip(j)
            if text[e - 1 : e] == "\n":
                # An escaped line break still starts a line for a closing
                # delimiter that must begin one.
                s.line_start = e
                if s.line_close:
                    s.line_ws = _HSPACE.match(text, e, s.limit).end()  # type: ignore[union-attr]
            return e
        if c in s.alts:
            if not text.startswith(s.close[1:], j + 1):
                return j + 1
            if s.line_close == "col0" and j != s.line_start:
                return j + 1
            if s.line_close == "indent" and j != s.line_ws:
                return j + 1
            if s.double and j + 1 < s.limit and text[j + 1] in s.alts:
                return j + 2
            if s.depth:
                s.depth -= 1
                return j + 1
            end = j + len(s.close)
            if s.suffix is not None:
                end = s.suffix.match(text, end, self.end).end()  # type: ignore[union-attr]
            self._close_str(stack, j, end)
            return end
        if c == s.nest:
            s.depth += 1
            return j + 1
        return self.interp_at(stack, s, j)

    def interp_at(self, stack: list[_QFrame], s: _QStr, j: int) -> int:
        text = self.text
        style = s.interp
        if style == "ruby":
            if text.startswith("#{", j):
                return self.interp_code(stack, s, j + 2)
            return j + 1
        if style == "hcl":
            if text.startswith(("$${", "%%{"), j):
                return j + 3
            if text.startswith("{", j + 1):
                return self.interp_code(stack, s, j + 2)
            return j + 1
        return self.ps_dollar(stack, s, j)

    def ps_dollar(self, stack: list[_QFrame], s: _QStr, j: int) -> int:
        return j + 1

    def close_or_nest(self, stack: list[_QFrame], fr: _QCode, c: str, pos: int) -> int:
        """An interpolation's own brackets: ``c`` opens or closes one level."""
        if fr.interp_start is None:
            return pos + 1
        if c != fr.close:
            fr.depth += 1
        elif fr.depth:
            fr.depth -= 1
        else:
            self._close_interp(stack, pos)
        return pos + 1

    def _close_interp(self, stack: list[_QFrame], at: int) -> None:
        fr = cast("_QCode", stack.pop())
        owner = cast("_QStr", stack[-1])
        start = fr.interp_start or 0
        owner.interps.append(Interp(start, max(at, start), tuple(fr.spans)))

    def _close_str(self, stack: list[_QFrame], cend: int, end: int) -> None:
        s = cast("_QStr", stack.pop())
        parent = cast("_QCode", stack[-1])
        self.emit(parent, StringSpan(s.kind, s.start, end, s.cstart, cend, tuple(s.interps)))

    def _close_heredoc(self, stack: list[_QFrame], s: _QStr) -> int:
        stack.pop()
        close = s.limit if s.close_at is None else s.close_at
        span = StringSpan("heredoc", s.start, close, s.cstart, s.limit, tuple(s.interps))
        self.emit(cast("_QCode", stack[-1]), span, "beg")
        return close

    def _finish(self, stack: list[_QFrame], at: int, *, report: bool) -> None:
        while len(stack) > 1:
            fr = stack[-1]
            if isinstance(fr, _QStr):
                if report:
                    what = "heredoc" if fr.close_at is not None else "string"
                    self.issue(fr.start, f"unterminated {what}")
                e = max(at, fr.cstart)
                self._close_str(stack, e, e)
            else:
                if report:
                    self.issue(fr.interp_start or at, "unterminated interpolation")
                self._close_interp(stack, at)

    # Heredoc bodies ---------------------------------------------------------------

    def body_end(self, body: int, limit: int, delim: str, indent: str) -> tuple[int, int] | None:
        """``(start, end)`` of the delimiter line of a body starting at ``body``.

        ``indent`` is ``""`` (the line is the delimiter), ``"lead"`` (leading
        blanks allowed) or ``"trim"`` (blanks allowed on both sides).
        """
        text = self.text
        p = body
        while p < limit:
            e = text.find("\n", p, limit)
            if e < 0:
                e = limit
            line_end = self.trim_cr(p, e)
            q = p
            if indent:
                q = _HSPACE.match(text, p, line_end).end()  # type: ignore[union-attr]
            r = line_end
            if indent == "trim":
                while r > q and text[r - 1] in " \t":
                    r -= 1
            if r - q == len(delim) and text.startswith(delim, q):
                return p, line_end
            if e >= limit:
                break
            p = e + 1
        return None

    def layout(self, stack: list[_QFrame], fr: _QCode, nl: int, prev: str = "beg") -> int:
        """At the line break ``nl``: lay out the next pending heredoc body."""
        delim, indent, interp, op, style = self.pending.popleft()
        body = nl + 1
        found = self.body_end(body, fr.limit, delim, "lead" if indent else "")
        if found is None:
            self.issue(op, "unterminated heredoc")
            cend = close = fr.limit
        else:
            cend, close = found
        body = min(body, close)
        cend = max(cend, body)
        if not interp:
            return self.emit(fr, StringSpan("heredoc", body, close, body, cend), prev)
        frame = _QStr("heredoc", body, body, cend, close_at=close, interp=style)
        self._push(stack, frame, nl)
        fr.fence_prev = prev
        return body


# Lua ------------------------------------------------------------------------------------

_LUA_CODE = _rx("-'\"[")
_LUA_LONG = re.compile(r"\[(=*)\[")


class _LuaLexer(_ScriptLexer):
    breaks = "\r"

    def begin(self, stack: list[_QFrame]) -> int:
        if self.text.startswith("#", self.start):
            # Lua skips a first line starting with "#" (a shebang).
            return self.emit(cast("_QCode", stack[0]), self.line_comment(self.start, 1))
        return self.start

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text, end = self.text, self.end
        m = _LUA_CODE.search(text, pos, end)
        if m is None:
            return end
        j = m.start()
        c = text[j]
        if c == "-":
            if not text.startswith("--", j):
                return j + 1
            long = _LUA_LONG.match(text, j + 2, end)
            if long is None:
                return self.emit(fr, self.line_comment(j, 2))
            closer = "]" + long.group(1) + "]"
            close = text.find(closer, long.end(), end)
            if close < 0:
                self.issue(j, "unterminated block comment")
                return self.emit(fr, CommentSpan("block", j, end, long.end(), end))
            return self.emit(fr, CommentSpan("block", j, close + len(closer), long.end(), close))
        if c == "[":
            long = _LUA_LONG.match(text, j, end)
            if long is None:
                return j + 1
            closer = "]" + long.group(1) + "]"
            close = text.find(closer, long.end(), end)
            if close < 0:
                self.issue(j, "unterminated long string")
                return self.emit(fr, StringSpan("raw", j, end, long.end(), end))
            return self.emit(fr, StringSpan("raw", j, close + len(closer), long.end(), close))
        return self._quoted(fr, j, c)

    def _quoted(self, fr: _QCode, pos: int, quote: str) -> int:
        text, end = self.text, self.end
        rx = _rx(quote + "\\\n")
        i = pos + 1
        while True:
            m = rx.search(text, i, end)
            if m is None:
                self.issue(pos, "unterminated string")
                return self.emit(fr, StringSpan("plain", pos, end, pos + 1, end))
            j = m.start()
            c = text[j]
            if c == "\\":
                if text.startswith("z", j + 1):
                    i = _SPACE.match(text, j + 2, end).end()  # type: ignore[union-attr]
                else:
                    i = self.esc_skip(j)
                continue
            if c == "\n":
                self.issue(pos, "unterminated string")
                e = self.trim_cr(pos, j)
                return self.emit(fr, StringSpan("plain", pos, e, pos + 1, e))
            return self.emit(fr, StringSpan("plain", pos, j + 1, pos + 1, j))


# R --------------------------------------------------------------------------------------

_R_CODE = _rx("#'\"`%")
_R_RAW_OPEN = re.compile(r"(-*)([(\[{])")


class _RLexer(_ScriptLexer):
    unsure_breaks = "\r"  # readLines() and source() take a lone CR as a line end

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text, end = self.text, self.end
        m = _R_CODE.search(text, pos, end)
        if m is None:
            return end
        j = m.start()
        c = text[j]
        if c == "#":
            return self.emit(fr, self.line_comment(j, 1))
        if c == "%":
            # A user operator such as %in% or %>% runs to the next "%" on its line.
            close = _rx("%\n").search(text, j + 1, end)
            if close is None or text[close.start()] != "%":
                self.issue(j, "unterminated %operator%")
                return j + 1
            return close.start() + 1
        if c == "`":
            # A backtick name is an identifier, not a string.
            cend, e, ok = _scan_quoted(self, j + 1, "`", escapes=True, multiline=True)
            if not ok:
                self.issue(j, "unterminated backtick name")
            return e
        p = j - 1
        if (
            p >= self.start
            and text[p] in "rR"
            and (p == self.start or not (_is_word(text[p - 1]) or text[p - 1] == "."))
        ):
            raw = self._raw(fr, p, j, c)
            if raw is not None:
                return raw
        cend, e, ok = _scan_quoted(self, j + 1, c, escapes=True, multiline=True)
        if not ok:
            self.issue(j, "unterminated string")
        return self.emit(fr, StringSpan("plain", j, e, j + 1, cend))

    def _raw(self, fr: _QCode, start: int, quote_at: int, quote: str) -> int | None:
        text, end = self.text, self.end
        m = _R_RAW_OPEN.match(text, quote_at + 1, end)
        if m is None:
            self.issue(start, "malformed raw string")
            return None
        closer = _PAIRS[m.group(2)] + m.group(1) + quote
        close = text.find(closer, m.end(), end)
        if close < 0:
            self.issue(start, "unterminated raw string")
            return self.emit(fr, StringSpan("raw", start, end, m.end(), end))
        return self.emit(fr, StringSpan("raw", start, close + len(closer), m.end(), close))


# HCL ------------------------------------------------------------------------------------

_HCL_CODE = _rx('#/"<{}')
_HCL_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")


class _HclLexer(_ScriptLexer):
    style = "hcl"
    unsure_breaks = "\r"

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text = self.text
        limit = fr.limit
        m = _HCL_CODE.search(text, pos, limit)
        if m is None:
            return limit
        j = m.start()
        c = text[j]
        if c == "#":
            return self.emit(fr, self.line_comment(j, 1))
        if c == "/":
            if text.startswith("//", j):
                return self.emit(fr, self.line_comment(j, 2))
            if text.startswith("/*", j):
                close = text.find("*/", j + 2, limit)
                if close < 0:
                    self.issue(j, "unterminated block comment")
                    return self.emit(fr, CommentSpan("block", j, limit, j + 2, limit))
                return self.emit(fr, CommentSpan("block", j, close + 2, j + 2, close))
            return j + 1
        if c == '"':
            return self.string(
                stack, fr, "plain", j, j + 1, close='"', interp="hcl", multiline=False
            )
        if c == "<":
            h = _HCL_HEREDOC.match(text, j, limit)
            if h is None:
                return j + 1
            body = h.end()
            found = self.body_end(body, limit, h.group(2), "trim")
            if found is None:
                self.issue(j, "unterminated heredoc")
                cend = close = limit
            else:
                cend, close = found
            frame = _QStr("heredoc", body, body, cend, close_at=close, esc="", interp="hcl")
            self._push(stack, frame, j)
            return body
        return self.close_or_nest(stack, fr, c, j)


# PowerShell -------------------------------------------------------------------------------

# PowerShell reads typographic quotes as quotes.
_PS_SQ = "'\u2018\u2019\u201a\u201b"
_PS_DQ = '"\u201c\u201d\u201e'
_PS_CODE = _rx("#<`$()@" + _PS_SQ + _PS_DQ)
_PS_VAR = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*:(?=[A-Za-z0-9_]))?[A-Za-z0-9_]+|[$^?]")
_PS_HELP = re.compile(
    r"^[ \t]*\.(?:synopsis|description|parameter|example|inputs|outputs|notes|link|component"
    r"|role|functionality|forwardhelptargetname|forwardhelpcategory|remotehelprunspace"
    r"|externalhelp)\b",
    re.ASCII | re.IGNORECASE | re.MULTILINE,
)


class _PowerShellLexer(_ScriptLexer):
    style = "ps"
    unsure_breaks = "\r\x85\u2028\u2029"

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text = self.text
        limit = fr.limit
        m = _PS_CODE.search(text, pos, limit)
        if m is None:
            return limit
        j = m.start()
        c = text[j]
        if c == "`":
            return self.esc_skip(j)  # an escaped character, or a line continuation
        if c == "#":
            # Inside a bare word ("a#b", a URL fragment) "#" is not a comment.
            if j > self.start and (_is_word(text[j - 1]) or text[j - 1] in "-.:/\\"):
                return j + 1
            return self.emit(fr, self.line_comment(j, 1))
        if c == "<":
            if not text.startswith("<#", j):
                return j + 1
            close = text.find("#>", j + 2, limit)
            if close < 0:
                self.issue(j, "unterminated block comment")
                return self.emit(fr, CommentSpan("block", j, limit, j + 2, limit))
            kind: CommentKind = "doc" if _PS_HELP.search(text, j + 2, close) else "block"
            return self.emit(fr, CommentSpan(kind, j, close + 2, j + 2, close))
        if c == "$":
            if text.startswith("{", j + 1):
                return self._braced(j, limit)[1]
            return j + 1
        if c in "()":
            return self.close_or_nest(stack, fr, c, j)
        if c == "@":
            q = text[j + 1 : j + 2]
            if not q or q not in _PS_SQ + _PS_DQ:
                return j + 1
            h = _HSPACE.match(text, j + 2, limit).end()  # type: ignore[union-attr]
            if text.startswith("\r\n", h):
                h += 1
            if h >= limit or text[h] != "\n":
                self.issue(j, "here-string header does not end its line")
                return j + 1
            if q in _PS_DQ:
                return self.string(
                    stack,
                    fr,
                    "plain",
                    j,
                    h + 1,
                    close=q + "@",
                    alts=_PS_DQ,
                    esc="`",
                    interp="ps",
                    line_close="col0",
                )
            return self.string(
                stack, fr, "raw", j, h + 1, close=q + "@", alts=_PS_SQ, esc="", line_close="col0"
            )
        if c in _PS_DQ:
            return self.string(
                stack,
                fr,
                "plain",
                j,
                j + 1,
                close=c,
                alts=_PS_DQ,
                esc="`",
                interp="ps",
                double=True,
            )
        return self.string(stack, fr, "raw", j, j + 1, close=c, alts=_PS_SQ, esc="", double=True)

    def _braced(self, j: int, limit: int) -> tuple[int, int]:
        """``${name}``: the name runs to ``}`` (a backtick escapes one character)."""
        text = self.text
        rx = _rx("}`")
        i = j + 2
        while True:
            m = rx.search(text, i, limit)
            if m is None:
                self.issue(j, "unterminated ${...} variable")
                return limit, limit
            k = m.start()
            if text[k] == "`":
                i = self.esc_skip(k)
                continue
            return k, k + 1

    def ps_dollar(self, stack: list[_QFrame], s: _QStr, j: int) -> int:
        text = self.text
        nxt = text[j + 1 : j + 2]
        if nxt == "(":
            return self.interp_code(stack, s, j + 2, ")")
        if nxt == "{":
            close, after = self._braced(j, s.limit)
            s.interps.append(Interp(j + 2, max(close, j + 2)))
            return after
        m = _PS_VAR.match(text, j + 1, s.limit)
        if m is None:
            return j + 1
        s.interps.append(Interp(j + 1, m.end()))
        return m.end()


# Elixir -----------------------------------------------------------------------------------

_EX_CODE = _rx("#\"'~?{}")
_EX_SIGIL = re.compile(r"~([a-z]|[A-Z][A-Z0-9]*)")
_EX_MODIFIERS = re.compile(r"[A-Za-z0-9]*")


class _ElixirLexer(_ScriptLexer):
    style = "ruby"
    unsure_breaks = "\r"

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text = self.text
        limit = fr.limit
        m = _EX_CODE.search(text, pos, limit)
        if m is None:
            return limit
        j = m.start()
        c = text[j]
        if c == "#":
            return self.emit(fr, self.line_comment(j, 1))
        if c in "{}":
            return self.close_or_nest(stack, fr, c, j)
        if c == "?":
            # "valid?" is a name; anywhere else "?" starts a character literal.
            if (
                j > self.start and (_is_word(text[j - 1]) or text[j - 1] in "?!")
            ) or j + 1 >= limit:
                return j + 1
            e = self.esc_skip(j + 1) if text[j + 1] == "\\" else j + 2
            e = min(e, limit)
            return self.emit(fr, StringSpan("char", j, e, j + 1, e))
        if c == "~":
            return self._sigil(stack, fr, j)
        return self._quote(stack, fr, j, j, c, "ruby", "plain", None)

    def _quote(
        self,
        stack: list[_QFrame],
        fr: _QCode,
        start: int,
        at: int,
        q: str,
        interp: str,
        kind: StringKind,
        suffix: re.Pattern[str] | None,
    ) -> int:
        text = self.text
        if text.startswith(q * 3, at):
            h = _HSPACE.match(text, at + 3, fr.limit).end()  # type: ignore[union-attr]
            if text.startswith("\r\n", h):
                h += 1
            if h < fr.limit and text[h] == "\n":
                return self.string(
                    stack,
                    fr,
                    kind,
                    start,
                    h + 1,
                    close=q * 3,
                    interp=interp,
                    line_close="indent",
                    suffix=suffix,
                )
            self.issue(at, "heredoc opening does not end its line")
        return self.string(stack, fr, kind, start, at + 1, close=q, interp=interp, suffix=suffix)

    def _sigil(self, stack: list[_QFrame], fr: _QCode, j: int) -> int:
        text = self.text
        m = _EX_SIGIL.match(text, j, fr.limit)
        if m is None or m.end() >= fr.limit:
            return j + 1
        at = m.end()
        d = text[at]
        name = m.group(1)
        lower = "a" <= name[0] <= "z"
        interp = "ruby" if lower else ""
        kind: StringKind = "regex" if name in ("r", "R") else ("plain" if lower else "raw")
        if d in "\"'":
            return self._quote(stack, fr, j, at, d, interp, kind, _EX_MODIFIERS)
        if d in "/|":
            close = d
        elif d in "([{<":
            close = _PAIRS[d]
        else:
            return j + 1
        return self.string(
            stack, fr, kind, j, at + 1, close=close, interp=interp, suffix=_EX_MODIFIERS
        )


# Ruby -------------------------------------------------------------------------------------

_NW = r"(?<![A-Za-z0-9_\x80-\U0010ffff])"  # not after an identifier character
_NWA = r"(?![A-Za-z0-9_\x80-\U0010ffff])"  # not before one
_RB_CODE = _rx("#'\"`/%?:<${}\n")
_RB_FLAGS = re.compile(r"[a-z]*")
_RB_IDENT = re.compile(r"[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*")
_RB_OPSYM = re.compile(r"\[\]=?|<=>|===?|=~|!=|!~|\*\*|<<|>>|<=|>=|[-+]@|[-+*/%<>!~^&|`]")
_RB_GVAR_PUNCT = frozenset("'\"`/\\;,.<>~=*$?:!@&+")
# "#@ivar", "#@@cvar" and "#$gvar" interpolate a variable without braces; a
# punctuation global such as $" takes the quote that would end the string.
_RB_DVAR = re.compile(
    r"#(?:@@?|\$)[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*"
    r"|#\$(?:[0-9]+|-[A-Za-z0-9_]|[~*$?!@/\\;,.=:<>\"&`'+])"
)
_RB_CHAR_ESC = re.compile(
    r"\\(?:u\{[0-9A-Fa-f \t]{1,64}\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{1,2}|[0-7]{1,3}"
    r"|(?:(?:[CM]-|c)\\?)+.|.)",
    re.DOTALL,
)
_RB_BEGIN_DOC = re.compile(r"=begin(?![^ \t\r\n])")
_RB_END_DOC = re.compile(r"^=end(?![^ \t\r\n])", re.MULTILINE)
_RB_PERCENT: dict[str, tuple[StringKind, str]] = {
    "q": ("raw", ""),
    "Q": ("plain", "ruby"),
    "w": ("raw", ""),
    "W": ("plain", "ruby"),
    "i": ("raw", ""),
    "I": ("plain", "ruby"),
    "s": ("raw", ""),
    "x": ("plain", "ruby"),
    "r": ("regex", "ruby"),
}
# Keywords after which Ruby expects an expression (EXPR_BEG/EXPR_MID), and
# keywords that are values (EXPR_END).
_RB_BEG = frozenset(
    {
        "and",
        "begin",
        "break",
        "case",
        "do",
        "else",
        "elsif",
        "ensure",
        "for",
        "if",
        "in",
        "module",
        "next",
        "or",
        "rescue",
        "return",
        "then",
        "unless",
        "until",
        "when",
        "while",
    }
)
_RB_END = frozenset(
    {"end", "self", "nil", "true", "false", "__FILE__", "__LINE__", "__ENCODING__", "redo", "retry"}
)
_RB_FNAME = frozenset({"def", "alias", "undef"})
# Names a file may use as local variables: assigned, block or method
# parameters, rescue targets, loop variables, named regex captures.
_RB_LVAR_PATTERNS = (
    re.compile(
        r"(?<![A-Za-z0-9_@$:.\x80-\U0010ffff])([a-z_][A-Za-z0-9_]*)[ \t]*"
        r"(?:\|\||&&|\*\*|<<|>>|[-+*/%|&^])?=(?![=~>])"
    ),
    re.compile(
        r"^[ \t]*([a-z_][A-Za-z0-9_]*(?:[ \t]*,[ \t]*\*?[a-z_][A-Za-z0-9_]*)+)[ \t]*=(?![=~>])",
        re.MULTILINE,
    ),
    re.compile(r"\|([^|\r\n]{1,300})\|"),
    re.compile(_NW + r"def[ \t]+(?:self\.)?[A-Za-z0-9_]+[?!=]?[ \t]*\(([^)\r\n]{0,300})\)"),
    re.compile(_NW + r"def[ \t]+(?:self\.)?[A-Za-z0-9_]+[?!]?[ \t]+([a-z_*&][^\r\n;]{0,300})"),
    re.compile(r"=>[ \t]*([a-z_][A-Za-z0-9_]*)"),
    re.compile(_NW + r"for[ \t]+([a-z_][A-Za-z0-9_, \t]{0,200})[ \t]in" + _NWA),
    re.compile(r"\(\?<([a-z_][A-Za-z0-9_]*)>"),
)
# A one-line "def name(params)" ending at the search end (single-level parens).
_RB_DEF_PARAMS = re.compile(
    r"(?:^|[;\n])[ \t]*def[ \t]+(?:[A-Za-z_][A-Za-z0-9_]*\.)?"
    r"(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*[?!=]?|"
    + _RB_OPSYM.pattern
    + r")[ \t]*\([^()\n]*\)\Z"
)
_RB_LOWER_WORD = re.compile(r"[a-z_][A-Za-z0-9_]*")


class _RubyLexer(_ScriptLexer):
    style = "ruby"

    def interp_at(self, stack: list[_QFrame], s: _QStr, j: int) -> int:
        if s.interp == "ruby":
            m = _RB_DVAR.match(self.text, j, s.limit)
            if m is not None:
                s.interps.append(Interp(j + 1, m.end()))
                return m.end()
        return super().interp_at(stack, s, j)

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        super().__init__(text, start, end, index)
        self._lvars: frozenset[str] | None = None

    def lvars(self) -> frozenset[str]:
        if self._lvars is None:
            names: set[str] = set()
            for rx in _RB_LVAR_PATTERNS:
                for m in rx.finditer(self.text, self.start, self.end):
                    names.update(_RB_LOWER_WORD.findall(m.group(1)))
            self._lvars = frozenset(names)
        return self._lvars

    def begin(self, stack: list[_QFrame]) -> int:
        return self._line_start(stack, cast("_QCode", stack[0]), self.start)

    def state(self, fr: _QCode, pos: int) -> tuple[str, bool]:
        """What the token before ``pos`` leaves Ruby expecting, and whether a blank precedes.

        ``beg`` (an expression), ``end`` (an operator), ``arg`` (after a method
        name: a blank before and none after makes an argument), ``lvar`` (a
        name the file also uses as a local variable: ambiguous), ``fname``
        (a method name follows: ``def /``), ``class`` (``class <<``).
        """
        text = self.text
        fence = fr.fence
        k = pos - 1
        space = False
        while k >= fence:
            c = text[k]
            if c in " \t\f\v":
                space = True
                k -= 1
                continue
            if c in "\r\n":
                b = k - 1 if c == "\r" or text[k - 1 : k] != "\r" else k - 2
                if b >= fence and text[b] == "\\":  # a continued line
                    space = True
                    k = b - 1
                    continue
                return "beg", True
            break
        if k < fence:
            return fr.fence_prev, space
        c = text[k]
        if c == "." and not (k > fence and text[k - 1] == "."):
            return "fname", space
        if _is_word(c) or (c in "?!" and k > fence and _is_word(text[k - 1])):
            e = k + 1
            if not _is_word(c):
                k -= 1
            s = k
            while s > fence and _is_word(text[s - 1]):
                s -= 1
            word = text[s:e]
            b = text[s - 1] if s > fence else ""
            if "0" <= word[0] <= "9" or b in ("@", "$"):
                return "end", space
            if b == ":":
                return ("arg" if s - 2 >= fence and text[s - 2] == ":" else "end"), space
            if b == "." and not (s - 2 >= fence and text[s - 2] == "."):
                return "arg", space
            if word in _RB_BEG:
                return "beg", space
            if word in _RB_END:
                return "end", space
            if word in _RB_FNAME:
                return "fname", space
            if word == "class":
                return "class", space
            if "A" <= word[0] <= "Z" or word[-1] in "?!" or word not in self.lvars():
                return "arg", space
            return "lvar", space
        if c == ")" and _RB_DEF_PARAMS.search(text, max(fence, k - 512), k + 1):
            return "beg", space  # after "def name(params)" the body begins
        if c in ")]}":
            return "end", space
        return "beg", space

    def _ambiguous(self, pos: int, what: str) -> None:
        self.issue(pos, f"ambiguous {what}: the name before it may be a local variable")

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text = self.text
        limit = fr.limit
        m = _RB_CODE.search(text, pos, limit)
        if m is None:
            return limit
        j = m.start()
        c = text[j]
        if c == "\n":
            if self.pending:
                return self.layout(stack, fr, j)
            return self._line_start(stack, fr, j + 1)
        if c == "#":
            return self.emit(fr, self.line_comment(j, 1), "beg")
        if c == "'":
            return self.string(stack, fr, "raw", j, j + 1, close="'")
        if c == '"':
            return self.string(stack, fr, "plain", j, j + 1, close='"', interp="ruby")
        if c in "{}":
            return self.close_or_nest(stack, fr, c, j)
        if c == "$":
            if j + 1 < limit and text[j + 1] in _RB_GVAR_PUNCT:
                fr.fence = j + 2  # $' $" $/ ... are global variables
                fr.fence_prev = "end"
                return j + 2
            return j + 1
        if c == "?" and j > self.start and _is_word(text[j - 1]):
            return j + 1  # a method name such as "empty?"
        st, space = self.state(fr, j)
        nxt = text[j + 1 : j + 2]
        blank_after = not nxt or nxt in " \t\r\n\f\v"
        # After a method name, a blank before and none after makes an argument.
        spaced = space and not blank_after
        if c == "`":
            if st == "fname":
                return j + 1
            return self.string(stack, fr, "plain", j, j + 1, close="`", interp="ruby")
        if c == "/":
            if st in ("beg", "class") or (st == "arg" and spaced and nxt != "="):
                return self.string(
                    stack, fr, "regex", j, j + 1, close="/", interp="ruby", suffix=_RB_FLAGS
                )
            if st == "lvar" and spaced and nxt != "=":
                self._ambiguous(j, "/")
            return j + 1
        if c == "%":
            return self._percent(stack, fr, j, st, spaced and nxt != "=")
        if c == "?":
            if st in ("end", "fname") or blank_after:
                return j + 1
            e = self._char_end(j)
            if e is None:
                return j + 1
            if st == "lvar" and space:
                self._ambiguous(j, "?")
                return j + 1
            return self.emit(fr, StringSpan("char", j, e, j + 1, e))
        if c == ":":
            return self._colon(stack, fr, j, st, nxt)
        # "<": a heredoc or a shift.
        if not text.startswith("<<", j):
            return j + 1
        if st in ("end", "class", "fname") or (st in ("arg", "lvar") and not space):
            return j + 2
        head = self._heredoc_head(j)
        if head is None:
            return j + 2
        if st == "lvar":
            self._ambiguous(j, "<<")
            return j + 2
        delim, indent, interp, after = head
        self.pending.append((delim, indent, interp, j, "ruby"))
        fr.fence = after
        fr.fence_prev = "end"
        return after

    def _line_start(self, stack: list[_QFrame], fr: _QCode, p: int) -> int:
        text = self.text
        if text.startswith("=begin", p) and _RB_BEGIN_DOC.match(text, p):
            m = _RB_END_DOC.search(text, p + 6, fr.limit)
            if m is None:
                self.issue(p, "unterminated =begin comment")
                return self.emit(fr, CommentSpan("block", p, fr.limit, p + 6, fr.limit), "beg")
            e = text.find("\n", m.start(), fr.limit)
            e = self.trim_cr(m.start(), fr.limit if e < 0 else e)
            return self.emit(fr, CommentSpan("block", p, e, p + 6, m.start()), "beg")
        if len(stack) == 1 and text.startswith("__END__", p):
            q = p + 7
            if text.startswith("\r", q):
                q += 1
            if q >= self.end or text[q] == "\n":
                return self.emit(fr, _data_span(self, p, p + 7), "beg")
        return p

    def _percent(self, stack: list[_QFrame], fr: _QCode, j: int, st: str, spaced: bool) -> int:
        text = self.text
        if not (st in ("beg", "class") or (st in ("arg", "lvar") and spaced)):
            return j + 1  # the modulo operator
        t = text[j + 1 : j + 2]
        if t and t in _RB_PERCENT:
            d = text[j + 2 : j + 3]
            body = j + 3
            kind, interp = _RB_PERCENT[t]
        else:
            d, body = t, j + 2
            kind, interp = "plain", "ruby"
        if not d or _is_word(d) or d in " \t\r\n\f\v":
            if st in ("beg", "class") and d in (" ", "\t"):
                self.issue(j, "% literal with a blank delimiter")
            return j + 1
        if st == "lvar":
            self._ambiguous(j, "%")
            return j + 1
        close = _PAIRS.get(d, d)
        return self.string(
            stack,
            fr,
            kind,
            j,
            body,
            close=close,
            nest=d if close != d else "",
            interp=interp,
            suffix=_RB_FLAGS if kind == "regex" else None,
        )

    def _char_end(self, j: int) -> int | None:
        """End of the ``?x`` character literal at ``j`` (``None`` for ``?ab``: a ternary)."""
        text = self.text
        nxt = text[j + 1]
        if nxt == "\\":
            m = _RB_CHAR_ESC.match(text, j + 1, self.end)
            return j + 2 if m is None else m.end()
        if _is_word(nxt) and j + 2 < self.end and _is_word(text[j + 2]):
            return None
        return j + 2

    def _colon(self, stack: list[_QFrame], fr: _QCode, j: int, st: str, nxt: str) -> int:
        text = self.text
        if nxt == ":":
            return j + 2
        if st in ("end", "lvar") or not nxt or nxt in " \t\r\n\f\v#":
            return j + 1  # a ternary or label colon
        if nxt == '"':
            return self.string(stack, fr, "plain", j, j + 2, close='"', interp="ruby")
        if nxt == "'":
            return self.string(stack, fr, "raw", j, j + 2, close="'")
        m = _RB_OPSYM.match(text, j + 1, fr.limit)
        if m is None:
            return j + 1
        fr.fence = m.end()  # an operator symbol such as :/ or :<<
        fr.fence_prev = "end"
        return m.end()

    def _heredoc_head(self, j: int) -> tuple[str, bool, bool, int] | None:
        text = self.text
        i = j + 2
        indent = text[i : i + 1] in ("~", "-")
        if indent:
            i += 1
        q = text[i : i + 1]
        if q in ("'", '"', "`"):
            close = text.find(q, i + 1, min(self.end, i + 258))
            if close < 0 or "\n" in text[i + 1 : close]:
                return None
            return text[i + 1 : close], indent, q != "'", close + 1
        m = _RB_IDENT.match(text, i, self.end)
        if m is None:
            return None
        return m.group(), indent, True, m.end()


def _data_span(lx: _Base, start: int, marker_end: int) -> CommentSpan:
    """The rest of the file after ``__END__``/``__DATA__``: data, a block comment."""
    text = lx.text
    e = lx.end
    if e > marker_end and text[e - 1] == "\n":
        e -= 1
    if e > marker_end and text[e - 1] == "\r":
        e -= 1
    e = max(e, marker_end)
    return CommentSpan("block", start, e, marker_end, e)


# Perl -------------------------------------------------------------------------------------

_PL_CODE = re.compile(r"[#'\"`/$*<{}\n]|" + _NW + r"(?:q[qwrx]?|m|s|tr|y)" + _NWA)
_PL_KIND: dict[str, StringKind] = {
    "q": "raw",
    "qw": "raw",
    "qq": "plain",
    "qx": "plain",
    "m": "regex",
    "qr": "regex",
    "s": "regex",
    "tr": "plain",
    "y": "plain",
}
_PL_FLAGS = re.compile(r"[A-Za-z]*")
_PL_HEREDOC = re.compile(r"<<(~?)(?:[ \t]*([\"'`])|\\?([A-Za-z_][A-Za-z0-9_]*))")
_PL_POD = re.compile(r"=[A-Za-z]")
_PL_CUT = re.compile(r"^=cut(?![A-Za-z])", re.MULTILINE)
_PL_DATA = re.compile(r"[ \t]*__(?:END|DATA)__" + _NWA)
_PL_FORMAT = re.compile(r"[ \t]*format(?:[ \t]+[A-Za-z0-9_:]+)?[ \t]*=[ \t]*\r?\n")
_PL_FORMAT_END = re.compile(r"^\.[ \t]*\r?$", re.MULTILINE)
_PL_SPECIAL = frozenset("'\"`/\\;,.!@&+<>()[]^:?-=~%|0")
# Words after which Perl expects a term (so "/" starts a regex), words after
# which "//" is defined-or and "/" a regex, and words that are values.
_PL_TERM = frozenset(
    {
        "and",
        "or",
        "not",
        "xor",
        "if",
        "elsif",
        "unless",
        "while",
        "until",
        "foreach",
        "for",
        "return",
        "split",
        "grep",
        "map",
        "join",
        "push",
        "unshift",
        "print",
        "printf",
        "say",
        "die",
        "warn",
        "eq",
        "ne",
        "lt",
        "gt",
        "le",
        "ge",
        "cmp",
        "x",
        "when",
        "sort",
        "reverse",
        "defined",
        "ref",
        "scalar",
        "lc",
        "uc",
        "lcfirst",
        "ucfirst",
        "length",
        "chomp",
        "chop",
        "chr",
        "ord",
        "hex",
        "oct",
        "int",
        "abs",
        "sqrt",
        "exists",
        "delete",
        "each",
        "keys",
        "values",
        "my",
        "our",
        "local",
        "exec",
        "system",
        "open",
        "close",
        "unlink",
        "mkdir",
        "rmdir",
        "sprintf",
        "substr",
        "index",
        "rindex",
        "pack",
        "unpack",
        "splice",
        "eval",
        "do",
        "require",
        "use",
        "no",
        "package",
        "croak",
        "confess",
        "carp",
        "cluck",
        "else",
        "last",
        "next",
        "redo",
        "goto",
        "wait",
    }
)
_PL_ORDOR = frozenset({"shift", "pop", "getc", "umask"})
_PL_VALUE = frozenset({"time", "wantarray", "__LINE__", "__FILE__", "__PACKAGE__", "__SUB__"})


def _all_caps(word: str) -> bool:
    return any("A" <= c <= "Z" for c in word) and all(
        "A" <= c <= "Z" or "0" <= c <= "9" or c == "_" for c in word
    )


class _PerlLexer(_ScriptLexer):
    """Perl: every quote-like construct is delimited before its body is read."""

    first_prev = "stmt"

    def __init__(self, text: str, start: int, end: int, index: LineIndex | None) -> None:
        super().__init__(text, start, end, index)
        # For each open "{": is it a subscript or dereference ($h{...}, @{...})?
        self.braces: list[bool] = []
        self.sub_close = -1
        self._crossed = -1

    def begin(self, stack: list[_QFrame]) -> int:
        return self._line_start(cast("_QCode", stack[0]), self.start)

    def prev(self, fr: _QCode, pos: int) -> str:
        """What the token before ``pos`` leaves Perl expecting.

        ``stmt`` (a statement), ``beg`` (a term), ``end`` (an operator),
        ``ordor`` (a term, but ``//`` is defined-or), ``const`` (an
        all-capitals bareword) or ``bare`` (another bareword: Perl decides by
        whether a subroutine of that name is known).
        """
        text = self.text
        fence = fr.fence
        k = pos - 1
        while k >= fence and text[k] in " \t\r\n\f\v":
            k -= 1
        if k < fence:
            return fr.fence_prev
        c = text[k]
        if _is_word(c):
            s = k
            while s > fence and _is_word(text[s - 1]):
                s -= 1
            word = text[s : k + 1]
            # A package-qualified name: Foo::Bar::baz.
            while s - 2 > fence and text[s - 2 : s] == "::" and _is_word(text[s - 3]):
                s -= 2
                while s > fence and _is_word(text[s - 1]):
                    s -= 1
            b = text[s - 1] if s > fence else ""
            if b in ("$", "@", "%", "&", "*") or (b == "#" and text[s - 2 : s - 1] == "$"):
                return "end"  # a variable
            if b == ">" and text[s - 2 : s - 1] == "-":
                return "end"  # a method call
            if "0" <= word[0] <= "9":
                return "end"
            if word in _PL_TERM:
                return "beg"
            if word in _PL_ORDOR:
                return "ordor"
            if word in _PL_VALUE:
                return "end"
            return "const" if _all_caps(word) else "bare"
        if c in ")]":
            return "end"
        if c == "}":
            return "end" if k == self.sub_close else "stmt"
        if c in ";{":
            return "stmt"
        return "beg"

    def code(self, stack: list[_QFrame], fr: _QCode, pos: int) -> int:
        text, end = self.text, self.end
        m = _PL_CODE.search(text, pos, end)
        if m is None:
            return end
        j = m.start()
        c = text[j]
        if _is_word(c):
            return self._quote_op(fr, j, m.group())
        if c == "\n":
            if self.pending:
                return self.layout(stack, fr, j, self.prev(fr, j))
            return self._line_start(fr, j + 1)
        if c == "#":
            return self.emit(fr, self.line_comment(j, 1), self.prev(fr, j))
        if c == "$":
            nxt = text[j + 1 : j + 2]
            if nxt == "#":
                return j + 2  # $#array, $#{expr}, $#$ref: never a comment
            if nxt and nxt in _PL_SPECIAL:
                fr.fence = j + 2  # $' $" $/ ... are variables
                fr.fence_prev = "end"
                return j + 2
            return j + 1
        if c == "*":
            nxt = text[j + 1 : j + 2]
            if (
                nxt
                and nxt in _PL_SPECIAL
                and nxt not in "*="
                and self.prev(fr, j) in ("beg", "stmt")
            ):
                fr.fence = j + 2  # *" *; ... globs of punctuation variables
                fr.fence_prev = "end"
                return j + 2
            return j + 1
        if c == "{":
            self.braces.append(self._subscript(j))
            return j + 1
        if c == "}":
            if self.braces and self.braces.pop():
                self.sub_close = j
            return j + 1
        if c == "/":
            return self._slash(fr, j)
        if c == "<":
            return self._angle(fr, j)
        if c == "'" and j > self.start and _is_word(text[j - 1]) and _is_word(text[j + 1 : j + 2]):
            self.issue(j, "' as a package separator")
            return j + 1
        return self._quoted(fr, j, j, c, "raw" if c == "'" else "plain")

    def _subscript(self, j: int) -> bool:
        text = self.text
        p = text[j - 1] if j > self.start else ""
        if p in ("}", "]", "$", "@", "%", "&", "*") or (p == ">" and text[j - 2 : j - 1] == "-"):
            return True
        if p == "#":
            return text[j - 2 : j - 1] == "$"
        if not p or not _is_word(p):
            return False
        s = j - 1
        while s > self.start and _is_word(text[s - 1]):
            s -= 1
        return s > self.start and text[s - 1] in "$@%"

    def _scan(self, i: int, d: str) -> tuple[int, bool]:
        """The delimiter closing a body that starts at ``i`` (nested pairs counted)."""
        text, end = self.text, self.end
        close = _PAIRS.get(d, d)
        nest = d if close != d else ""
        esc = "\\" if d != "\\" else ""
        rx = _rx(close + nest + esc + "\n")
        depth = 0
        while True:
            m = rx.search(text, i, end)
            if m is None:
                return end, False
            k = m.start()
            c = text[k]
            if c == "\n":
                if self.pending and self._crossed != k:
                    self._crossed = k
                    self.issue(k, "string runs on past a line with a pending heredoc")
                i = k + 1
            elif c == esc:
                i = self.esc_skip(k)
            elif c == nest:
                depth += 1
                i = k + 1
            elif depth:
                depth -= 1
                i = k + 1
            else:
                return k, True

    def _quoted(self, fr: _QCode, start: int, at: int, d: str, kind: StringKind) -> int:
        close, ok = self._scan(at + 1, d)
        if not ok:
            self.issue(start, "unterminated string")
            return self.emit(fr, StringSpan(kind, start, close, at + 1, close))
        e = close + 1
        if kind == "regex":
            e = _PL_FLAGS.match(self.text, e, self.end).end()  # type: ignore[union-attr]
        return self.emit(fr, StringSpan(kind, start, e, at + 1, close))

    def _skip_blank(self, p: int) -> int:
        # Blanks and comments may separate an operator's parts.
        text, end = self.text, self.end
        p = _SPACE.match(text, p, end).end()  # type: ignore[union-attr]
        while p < end and text[p] == "#":
            p = _SPACE.match(text, self.eol(p), end).end()  # type: ignore[union-attr]
        return p

    def _quote_op(self, fr: _QCode, j: int, word: str) -> int:
        text, end = self.text, self.end
        k = j + len(word)
        b = text[j - 1] if j > self.start else ""
        # After a sigil, "->", "::" or "-" (a file test) the word is a name.
        if b and b in "$@%&*:#'-":
            return k
        if b == ">" and text[j - 2 : j - 1] == "-":
            return k
        if text.startswith("::", k):
            return k
        p = self._skip_blank(k) if text[k : k + 1] != "#" else k
        if p >= end:
            return k
        d = text[p]
        if _is_word(d) or text.startswith("=>", p) or d in " \t\r\n\f\v":
            return k  # a bareword: a hash key before "=>", a name
        if d == "}":
            q = j - 1
            while q >= self.start and text[q] in " \t":
                q -= 1
            if q >= self.start and text[q] == "{":
                return k  # a hash key: $h{s}
        q = j - 1
        while q >= self.start and text[q] in " \t":
            q -= 1
        if text[max(q - 2, self.start) : q + 1] == "sub" and (
            q - 3 < self.start or not _is_word(text[q - 3])
        ):
            return k  # sub s { ... }
        kind = _PL_KIND[word]
        close, ok = self._scan(p + 1, d)
        if ok and word in ("s", "tr", "y"):
            if d in _PAIRS:
                p2 = self._skip_blank(close + 1)
                if p2 >= end or _is_word(text[p2]):
                    ok = False
                else:
                    close, ok = self._scan(p2 + 1, text[p2])
            else:
                close, ok = self._scan(close + 1, d)
        if not ok:
            self.issue(j, f"unterminated {word} operator")
            return self.emit(fr, StringSpan(kind, j, end, min(p + 1, end), end))
        e = close + 1
        if word not in ("q", "qq", "qw", "qx"):
            e = _PL_FLAGS.match(text, e, end).end()  # type: ignore[union-attr]
        return self.emit(fr, StringSpan(kind, j, e, p + 1, close))

    def _slash(self, fr: _QCode, j: int) -> int:
        text = self.text
        st = self.prev(fr, j)
        nxt = text[j + 1 : j + 2]
        if st in ("end", "const"):
            return j + 2 if nxt == "/" else j + 1  # division or defined-or
        if st == "ordor" and nxt == "/":
            return j + 2
        if st == "bare":
            # A known subroutine takes "/" as a regex, an unknown bareword as
            # division: the lexer cannot know which.
            if not nxt or nxt in " \t\r\n=/":
                return j + 2 if nxt == "/" else j + 1
            self.issue(j, "ambiguous /: a bareword before it")
            return j + 1
        return self._quoted(fr, j, j, "/", "regex")

    def _angle(self, fr: _QCode, j: int) -> int:
        text, end = self.text, self.end
        st = self.prev(fr, j)
        if text.startswith("<<", j):
            m = _PL_HEREDOC.match(text, j, end)
            if m is None or (st == "end" and not self._handle_heredoc(j, m)):
                return j + 2  # a shift
            indent = m.group(1) == "~"
            if m.group(2):
                q = m.group(2)
                i = m.end()
                close = text.find(q, i, min(end, i + 256))
                if close < 0 or "\n" in text[i:close]:
                    return j + 2
                delim, after = text[i:close], close + 1
            else:
                delim, after = m.group(3), m.end()
            self.pending.append((delim, indent, False, j, ""))
            fr.fence = after
            fr.fence_prev = "end"
            return after
        if st in ("beg", "stmt", "ordor"):
            # <STDIN>, <$fh>, <*.c>: a readline or glob runs to ">" on its line.
            nxt = text[j + 1 : j + 2]
            if nxt and nxt not in " \t\r\n=<":
                close = text.find(">", j + 1, min(end, j + 257))
                if close >= 0 and "\n" not in text[j + 1 : close]:
                    fr.fence = close + 1
                    fr.fence_prev = "end"
                    return close + 1
        return j + 1

    def _handle_heredoc(self, j: int, m: re.Match[str]) -> bool:
        """After a value, is ``<<`` a heredoc anyway?

        Shifting by a quoted string means nothing, and in ``print $fh <<EOF``
        the variable is a filehandle.
        """
        text = self.text
        if m.group(2) and text[j + 2 + len(m.group(1))] == m.group(2):
            return True
        k = j - 1
        while k >= self.start and text[k] in " \t":
            k -= 1
        s = k
        while s >= self.start and _is_word(text[s]):
            s -= 1
        if s == k or s < self.start or text[s] != "$":
            return False
        k = s - 1
        while k >= self.start and text[k] in " \t":
            k -= 1
        e = k + 1
        while k >= self.start and _is_word(text[k]):
            k -= 1
        return text[k + 1 : e] in ("print", "printf", "say")

    def _line_start(self, fr: _QCode, p: int) -> int:
        text, end = self.text, self.end
        if p >= end:
            return p
        if text[p] == "=" and _PL_POD.match(text, p):
            prev = self.prev(fr, p)
            if prev != "stmt":
                self.issue(p, "POD where a statement cannot start")
            m = _PL_CUT.match(text, p) or _PL_CUT.search(text, p + 1, end)
            e = end if m is None else self.trim_cr(m.start(), self.eol(m.start()))
            return self.emit(fr, CommentSpan("doc", p, e, p, e), prev)
        m = _PL_DATA.match(text, p, end)
        if m is not None:
            return self.emit(fr, _data_span(self, p, m.end()), "stmt")
        m = _PL_FORMAT.match(text, p, end)
        if m is not None and self.prev(fr, p) == "stmt":
            body = m.end()
            f = _PL_FORMAT_END.search(text, body, end)
            if f is None:
                self.issue(p, "unterminated format")
                return self.emit(fr, StringSpan("heredoc", body, end, body, end), "stmt")
            close = self.trim_cr(f.start(), self.eol(f.start()))
            return self.emit(fr, StringSpan("heredoc", body, close, body, f.start()), "stmt")
        return p


_SCRIPT_LEXERS: dict[str, type[_ScriptLexer]] = {
    "ruby": _RubyLexer,
    "perl": _PerlLexer,
    "lua": _LuaLexer,
    "r": _RLexer,
    "elixir": _ElixirLexer,
    "powershell": _PowerShellLexer,
    "hcl": _HclLexer,
}


# --- Dispatch ------------------------------------------------------------------------

_REQUIREMENTS = re.compile(r"(?:requirements|constraints)[^/]*\.txt")
# Markup files whose <script> blocks (and Astro frontmatter) are code.
_SFC_SUFFIXES = (".vue", ".svelte", ".html", ".htm", ".astro")


def family(language: str, path: str | None = None) -> str:
    """The lexer family used for ``language`` (and ``path``, when it matters)."""
    name = path.rsplit("/", 1)[-1] if path else ""
    if name.endswith(_SFC_SUFFIXES):
        return "sfc"
    if language == "text":
        return "requirements" if _REQUIREMENTS.fullmatch(name) else "none"
    return {
        "python": "python",
        "javascript": "c",
        "typescript": "c",
        "go": "c",
        "rust": "c",
        "java": "c",
        "kotlin": "c",
        "c": "c",
        "cpp": "c",
        "objc": "c",
        "csharp": "c",
        "swift": "c",
        "dart": "c",
        "scala": "c",
        "groovy": "c",
        "php": "php",
        "shell": "shell",
        "dockerfile": "dockerfile",
        "sql": "sql",
        "yaml": "yaml",
        "toml": "toml",
        "json": "json",
        "jsonc": "jsonc",
        "ruby": "ruby",
        "perl": "perl",
        "lua": "lua",
        "r": "r",
        "elixir": "elixir",
        "powershell": "powershell",
        "hcl": "hcl",
    }.get(language, "none")


def lex(text: str, language: str, *, path: str | None = None) -> LexResult:
    """Lex ``text`` as ``language``; ``path`` selects JSX, Vue/Svelte and requirements.

    Never raises: an internal failure is reported as a partial result.
    """
    if not text:
        return _EMPTY
    fam = family(language, path)
    if fam == "none":
        return _EMPTY
    index = LineIndex(text)
    end = len(text)
    # A leading byte order mark is whitespace: lexing starts after it.
    begin = 1 if text.startswith("\ufeff") else 0
    try:
        if fam == "sfc":
            name = (path or "").rsplit("/", 1)[-1]
            markup = "html" if name.endswith((".html", ".htm")) else "sfc"
            if name.endswith(".astro"):
                markup = "astro"
            return _lex_sfc(text, index, markup)
        if fam == "python":
            return _PythonLexer(text, begin, end, index).run()
        if fam == "c" and language in _CX_LANGUAGES:
            cxx = bool(path and path.endswith(".mm"))
            return _CxLexer(text, begin, end, index, language, cxx=cxx).run()
        if fam == "php":
            return _PhpLexer(text, begin, end, index).run()
        if fam == "c":
            jsx = language == "javascript" or bool(path and path.endswith(".tsx"))
            module = None
            if path and path.endswith((".mjs", ".mts")):
                module = True
            elif path and path.endswith((".cjs", ".cts")):
                module = False
            return _CLexer(text, begin, end, index, language, jsx=jsx, module=module).run()
        if fam == "shell":
            return _ShellLexer(text, begin, end, index).run()
        if fam == "dockerfile":
            return _DockerLexer(text, begin, end, index).run()
        if fam == "sql":
            return _SqlLexer(text, begin, end, index).run()
        if fam == "yaml":
            return _YamlLexer(text, begin, end, index).run()
        if fam == "toml":
            return _TomlLexer(text, begin, end, index).run()
        if fam == "requirements":
            return _RequirementsLexer(text, begin, end, index).run()
        if fam in _SCRIPT_LEXERS:
            return _SCRIPT_LEXERS[fam](text, begin, end, index).run()
        return _JsonLexer(text, begin, end, index, comments=fam == "jsonc").run()
    except Exception as exc:  # the lexer must never raise on input
        return LexResult((), True, (f"internal lexer error ({type(exc).__name__}); not lexed",))


# --- Consumers -----------------------------------------------------------------------


def flatten(result: LexResult) -> tuple[tuple[StringSpan, ...], tuple[CommentSpan, ...]]:
    """Every string and comment span, nested ones included, each sorted by start."""
    strings: list[StringSpan] = []
    comments: list[CommentSpan] = []
    pending: list[Span] = list(result.spans)
    while pending:
        span = pending.pop()
        if isinstance(span, StringSpan):
            strings.append(span)
            for interp in span.interpolations:
                pending.extend(interp.spans)
        else:
            comments.append(span)
    strings.sort(key=lambda s: (s.start, s.end))
    comments.sort(key=lambda s: (s.start, s.end))
    return tuple(strings), tuple(comments)


def _blank_ranges(
    spans: tuple[Span, ...], *, comments_whole: bool = False
) -> Iterator[tuple[int, int]]:
    """Sorted, disjoint ranges to blank: span contents minus interpolations.

    Recursion depth is bounded by :data:`MAX_DEPTH`.
    """
    for span in spans:
        if isinstance(span, CommentSpan):
            if comments_whole:
                yield span.start, span.end
            else:
                yield span.content_start, span.content_end
            continue
        cursor = span.content_start
        for interp in span.interpolations:
            if interp.start > cursor:
                yield cursor, min(interp.start, span.content_end)
            yield from _blank_ranges(interp.spans, comments_whole=comments_whole)
            cursor = max(cursor, interp.end)
        if span.content_end > cursor:
            yield cursor, span.content_end


def _apply_blanks(text: str, ranges: Iterator[tuple[int, int]]) -> str:
    out: list[str] = []
    last = 0
    for a, b in ranges:
        a = max(a, last)
        if b <= a:
            continue
        out.append(text[last:a])
        out.append(_NON_BREAK.sub(" ", text[a:b]))
        last = b
    out.append(text[last:])
    return "".join(out)


def _outside(regions: tuple[tuple[int, int], ...], length: int) -> Iterator[tuple[int, int]]:
    cursor = 0
    for a, b in sorted(regions):
        if a > cursor:
            yield cursor, a
        cursor = max(cursor, b)
    if cursor < length:
        yield cursor, length


def _merge(*iters: Iterator[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    items = sorted(r for it in iters for r in it)
    yield from items


def mask(text: str, result: LexResult) -> str:
    """``text`` with string and comment interiors blanked (newlines kept).

    Delimiters stay, interpolation code stays visible (its own strings and
    comments blanked), and for markup files everything outside ``regions``
    is blanked. The result has the same length as ``text``.
    """
    ranges = _blank_ranges(result.spans)
    if result.regions is not None:
        ranges = _merge(ranges, _outside(result.regions, len(text)))
    return _apply_blanks(text, ranges)


def code_only(text: str, result: LexResult) -> str:
    """Like :func:`mask`, but comments are blanked whole, markers included."""
    ranges = _blank_ranges(result.spans, comments_whole=True)
    if result.regions is not None:
        ranges = _merge(ranges, _outside(result.regions, len(text)))
    return _apply_blanks(text, ranges)
