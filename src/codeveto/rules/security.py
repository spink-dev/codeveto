"""Security pack (SPEC 6.1): cross-language injection sinks and unsafe calls.

Every rule here looks at whole logical statements (``ctx.statements()``) so a
call split over several lines is seen as one, and matches code patterns on the
masked view so text inside strings and comments never counts as code. Python
calls and arguments are read from the AST where it matters for an ``error``
rule (SQL, shell, eval, deserialization, TLS, JWT, permissions); without an
AST (a syntax error) those rules fall back to the statement text and only
report the shapes they can tell without it.

Scope shared by all rules:

- Languages: Python, JavaScript/TypeScript (Vue/Svelte script blocks
  included), Go, Java and Kotlin. Shell commands are read by
  ``world-writable``, ``tls-verification-disabled``,
  ``host-key-verification-disabled`` and ``model-remote-code``, in shell
  files and in Dockerfile ``RUN`` and workflow ``run:`` scripts (one
  finding source; the ``ci``, ``docker`` and ``shell`` packs do not report
  these). A few configuration rules read their own files (Firebase rules,
  Spring Boot ``application`` properties, ``package.json`` scripts).
  Markdown is not read (fenced examples are documentation).
- File classes: every class (SPEC 5.4), since a test helper, ``conftest.py``
  or vendored library runs as much as source does. In ``test`` and ``docs``
  files and inside in-file test regions (Go test functions) every hit is
  capped at ``warning``: tests deserialize their own fixtures, build
  throwaway SQL and disable TLS against local servers on purpose, and docs
  show vulnerable code to explain it. Generated, vendored and minified files
  keep full severity.
- A finding is reported at the first changed line of its statement at or
  after the construct, or, when only a binding the sink reads changed, at
  that binding (the message then names the sink's line). The injection
  rules' evidence names the sink, the shape and the sink's argument
  (whitespace collapsed, comments dropped, secret-looking runs hashed), so a
  changed argument reports again while re-indenting does not.
- A sink call whose arguments cannot be read (it does not close inside its
  statement) makes the file partial rather than passing silently.
"""

from __future__ import annotations

import ast
import bisect
import hashlib
import itertools
import re
import warnings
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import cache, cached_property, lru_cache
from re import _constants as _sre
from re import _parser as _sre_parse

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, PartialCoverage, Severity, rule
from codeveto.statements import Statement

_CAPPED_CLASSES = frozenset({"test", "docs"})
"""File classes whose hits are capped at ``warning`` (as are in-file test regions)."""
_PY = frozenset({"python"})
_JS = frozenset({"javascript", "typescript"})
_GO = frozenset({"go"})
_JVM = frozenset({"java", "kotlin"})
_CODE = _PY | _JS | _GO | _JVM
_SHELL = frozenset({"shell"})

# Languages added in 0.2.0 (SPEC 14). One set per language so each rule's
# ``languages=`` names exactly the languages it reads; the per-language sink
# and pattern tables live with each rule, under a "new languages" heading.
_CS = frozenset({"csharp"})
_SCALA = frozenset({"scala"})
_GROOVY = frozenset({"groovy"})
_JVM_ALL = _JVM | _SCALA | _GROOVY
"""JVM languages that share the Java/Kotlin API tables."""
_SWIFT = frozenset({"swift"})
_OBJC = frozenset({"objc"})
_C_FAMILY = frozenset({"c", "cpp", "objc"})
_DART = frozenset({"dart"})
_PHP = frozenset({"php"})
_RUBY = frozenset({"ruby"})
_PERL = frozenset({"perl"})
_LUA = frozenset({"lua"})
_R = frozenset({"r"})
_ELIXIR = frozenset({"elixir"})
_PS = frozenset({"powershell"})
_NEW_LANGS = (
    _CS
    | _SCALA
    | _GROOVY
    | _SWIFT
    | _C_FAMILY
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS
)
"""Every 0.2.0 language: value shapes and bindings read them with their own syntax."""

_S, _I, _T = "\x01", "\x02", "\x03"
"""Sentinels standing in for a literal string, an interpolated one and a tagged template."""


def _norm(text: str) -> str:
    return " ".join(text.split())[:200]


# --- Changed lines, views and hits ---------------------------------------------------------------


@dataclass(slots=True)
class _View:
    """One statement: masked code, text with comments blanked, top-level strings."""

    stmt: Statement
    code: str
    text: str
    strings: tuple[StringSpan, ...]


class _File:
    """Per-call helpers over one ``FileContext`` (nothing survives the call)."""

    def __init__(self, ctx: FileContext) -> None:
        self.ctx = ctx
        self.lang = ctx.language
        self.source = ctx.new_text or ""
        self.changed = sorted(ctx.added_lines | ctx.deletion_points)
        self._strings = ctx.strings()
        self._string_starts = [s.start for s in self._strings]
        self._comments = ctx.comments()
        self._comment_starts = [c.start for c in self._comments]
        self._views: dict[int, _View] = {}
        self._lowered: dict[str, str] = {}
        self.incomplete = False

    # Changed lines.

    def first_changed(self, lo: int, hi: int) -> int | None:
        i = bisect.bisect_left(self.changed, lo)
        if i < len(self.changed) and self.changed[i] <= hi:
            return self.changed[i]
        return None

    def touched(self, stmt: Statement) -> bool:
        return self.first_changed(stmt.start_line, stmt.end_line) is not None

    def statements(self) -> Iterator[Statement]:
        for stmt in self.ctx.statements():
            if self.touched(stmt):
                yield stmt

    # Views.

    def view(self, stmt: Statement) -> _View:
        cached = self._views.get(stmt.start)
        if cached is not None and cached.stmt is stmt:
            return cached
        lo, hi = stmt.start, stmt.end
        text = stmt.text
        k = max(bisect.bisect_right(self._comment_starts, lo) - 1, 0)
        while k < len(self._comments) and self._comments[k].start < hi:
            c = self._comments[k]
            a, b = max(c.start, lo) - lo, min(c.end, hi) - lo
            if a < b:
                text = text[:a] + re.sub(r"[^\r\n]", " ", text[a:b]) + text[b:]
            k += 1
        top: list[StringSpan] = []
        last_end = lo
        i = bisect.bisect_left(self._string_starts, lo)
        while i < len(self._strings) and self._strings[i].start < hi:
            s = self._strings[i]
            if s.start >= last_end and s.end <= hi:
                top.append(s)
                last_end = s.end
            i += 1
        view = _View(stmt, stmt.masked, text, tuple(top))
        self._views[stmt.start] = view
        return view

    def lowered(self, view: str) -> str:
        """The masked code (``view`` ``code``) or the text, lower-cased (kept for this call)."""
        low = self._lowered.get(view)
        if low is None:
            low = (self.ctx.masked_code if view == "code" else self.source).lower()
            self._lowered[view] = low
        return low

    def interps(self, span: StringSpan) -> list[tuple[int, int]]:
        """``(start, end)`` of each interpolated value in ``span``.

        The lexer records them for every language but Perl, whose
        double-quoted strings interpolate variables without delimiters; those
        are found here (``$name``, ``${name}``, ``$h{k}``, ``$o->[0]``).
        """
        if span.interpolations:
            return [(i.start, i.end) for i in span.interpolations]
        if self.lang != "perl" or span.kind != "plain":
            return []
        prefix = self.source[span.start : span.content_start]
        if not (prefix[:1] in ('"', "`") or prefix[:2] in ("qq", "qx")):
            return []
        base = span.content_start
        text = self.source[base : span.content_end]
        return [(base + m.start(), base + m.end()) for m in _PERL_VAR.finditer(text)]

    def content(self, span: StringSpan) -> str:
        """A string's literal content with its interpolations blanked."""
        text = self.source[span.content_start : span.content_end]
        interps = self.interps(span)
        if not interps:
            return text
        chars = list(text)
        for start, end in interps:
            for i in range(max(start, span.content_start), min(end, span.content_end)):
                chars[i - span.content_start] = " "
        return "".join(chars)

    def interp_codes(self, span: StringSpan) -> list[str]:
        return [self.source[a:b] for a, b in self.interps(span)]

    # Hits.

    def anchor(self, line: int, ranges: list[tuple[int, int]]) -> int | None:
        """First changed line at or after ``line`` in the first range, else anywhere."""
        lo, hi = ranges[0]
        at = self.first_changed(line, hi)
        if at is None:
            at = self.first_changed(lo, line - 1)
        for lo2, hi2 in ranges[1:]:
            if at is not None:
                break
            at = self.first_changed(lo2, hi2)
        return at

    def hit(
        self,
        offset: int,
        ranges: list[tuple[int, int]],
        message: str,
        evidence: str,
        *,
        weak: bool = False,
        name_sink: bool = False,
    ) -> Hit | None:
        """A hit at the first changed line of ``ranges`` (the sink's range first).

        With ``name_sink``, a hit anchored outside the sink's own range (on a
        changed binding the sink reads) says on which line the sink is.
        """
        line, column = self.ctx.line_index.position(offset)
        at = self.anchor(line, ranges)
        if at is None:
            return None
        col = column if at == line else None
        lo, hi = ranges[0]
        if name_sink and not lo <= at <= hi:
            message = f"{message} (sink on line {line})"
        if self.ctx.file_class in _CAPPED_CLASSES or self.ctx.in_test_region(at):
            weak = True
        return Hit(
            at,
            column=col,
            message=message,
            evidence=_norm(evidence),
            severity=Severity.WARNING if weak else None,
        )

    def stmt_hit(
        self, view: _View, rel: int, message: str, evidence: str, *, weak: bool = False
    ) -> Hit | None:
        stmt = view.stmt
        return self.hit(
            stmt.start + rel, [(stmt.start_line, stmt.end_line)], message, evidence, weak=weak
        )


def _code_start(view: _View, index: int) -> bool:
    """Does a text-view match at ``index`` start in code (not inside a string)?"""
    if index >= len(view.code):
        return False
    c = view.code[index]
    return c == view.text[index] and not c.isspace()


# --- Calls and argument shapes -------------------------------------------------------------------


def _close(code: str, i: int) -> int | None:
    """Index of the bracket closing ``code[i]``, or ``None`` within the text."""
    depth = 0
    for j in range(i, len(code)):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return j
    return None


def _split(code: str, lo: int, hi: int) -> list[tuple[int, int]]:
    """Top-level comma-separated ranges of ``code[lo:hi]`` (empty ones dropped)."""
    out: list[tuple[int, int]] = []
    depth = 0
    start = lo
    for j in range(lo, hi):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, j))
            start = j + 1
    out.append((start, hi))
    return [(a, b) for a, b in out if code[a:b].strip()]


def _call_args(
    f: _File, view: _View, open_index: int, *, strict: bool = True
) -> tuple[int, list[tuple[int, int]]] | None:
    """``(close, args)`` of the call whose ``(`` is at ``open_index`` in the view.

    A sink call that does not close inside its statement (a statement split
    at 64 lines, or at a block the splitter could not keep inside the call)
    cannot be read, so it sets ``f.incomplete`` (unless ``strict`` is off, for
    an unchanged statement read only for its bindings): the rule then reports
    the file as partly checked instead of passing it silently.
    """
    close = _close(view.code, open_index)
    if close is None:
        if not view.stmt.truncated:
            head = _callback_head(view.code, open_index)
            if head is not None:
                return head
        if strict or view.stmt.truncated:
            f.incomplete = True
        return None
    return close, _split(view.code, open_index + 1, close)


_CALLBACK = re.compile(
    r"\s*(?:(?:async\b\s*)?(?:function\b[^(){};]{0,80}\([^()]{0,400}\)|\([^()]{0,400}\)|"
    r"[A-Za-z_$][\w$]{0,63}|func\s*\([^()]{0,400}\)(?:\s*\([^()]{0,400}\))?)"
    r"\s*(?::\s*[^(){};=]{1,80}?\s*)?(?:(?:=>|->)\s*)?[^(){};=]{0,80}|"
    r"(?:\[\d{0,8}\]|map\[[\w.*\[\]]{1,64}\])[\w.*\[\]]{1,64})\{\s*\Z"
)
"""A callback (JS function or arrow, Java lambda, Go func literal) or a Go composite
literal (``[]byte{``) whose block ends the statement."""


def _callback_head(code: str, open_index: int) -> tuple[int, list[tuple[int, int]]] | None:
    """A call whose last argument ends in a callback block that ends the statement.

    ``exec(cmd, (err, out) => {`` ends its statement at the block, so the call
    does not close there; the arguments before the callback are all known,
    and the callback's body cannot hold them. The callback may also sit in a
    call inside the last argument (``Promise.all(paths.map((p) => {``): that
    argument is then read up to the callback (``paths.map(``, a call result).
    Returns the character before the callback as the "close", and the
    arguments.
    """
    args = _split(code, open_index + 1, len(code))
    if not args:
        return None
    last = args[-1][0]
    depth = 0
    for i in range(last, len(code)):
        c = code[i]
        at_start = i == last or (depth > 0 and code[i - 1] in "(,[")
        if at_start and _CALLBACK.match(code, i):
            if i == last:
                return last - 1, args[:-1]
            return i - 1, [*args[:-1], (last, i)]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return None
    return None


@dataclass(slots=True)
class _Expr:
    rest: str
    """The code with each top-level string replaced by a sentinel."""
    literal: str
    """Literal contents of the top-level strings, interpolations blanked."""
    strings: list[StringSpan]
    contexts: list[str]
    """For each non-literal value, the literal text right before it (its SQL position)."""


_CONST_PATH = re.compile(
    r"\A\s*(?:[A-Za-z_$][\w$]{0,63}\s*\.\s*){0,6}_{0,2}[A-Z][A-Z0-9_]{1,63}\s*\Z"
)
_INPUT_ROOT = re.compile(
    r"\A\s*(?:this\s*\.\s*)?(?:req|request|ctx|context|params|query|body|args|argv|opts|options|"
    r"input|inputs|event|evt|payload|form|headers|cookies|data|props|r|c|call)\s*\??\."
)


def _const_path(path: str) -> bool:
    """An upper-case name or attribute (``CONFIG.DIR``), not one of input (``req.query.DIR``)."""
    return bool(_CONST_PATH.match(path)) and not _INPUT_ROOT.match(path)


_NUMERIC_EXPR = re.compile(
    r"\A\s*(?:\d{1,20}|(?:int|float|len|bool|Number|parseInt|parseFloat|BigInt)\s*\(.{0,300}\))\s*\Z",
    re.S,
)
_PLACEHOLDER_EXPR = re.compile(
    r"placeholder|[\"'`]\s{0,2}(?:\?|%s|\$\d{1,3})\s{0,2},?\s{0,2}[\"'`]", re.I
)


def _safe_interp(code: str) -> bool:
    """An interpolated value that cannot inject: a constant, a number, placeholders."""
    return bool(_const_path(code) or _NUMERIC_EXPR.match(code) or _PLACEHOLDER_EXPR.search(code))


def _expr(f: _File, view: _View, a: int, b: int) -> _Expr:
    """The shape of ``view.code[a:b]``."""
    base = view.stmt.start
    parts: list[str] = []
    literal: list[str] = []
    strings: list[StringSpan] = []
    contexts: list[str] = []
    seen = ""
    pos = a
    for span in view.strings:
        rs, re_ = span.start - base, span.end - base
        if rs < a or re_ > b:
            continue
        gap = view.code[pos:rs]
        parts.append(gap)
        if _value_names(gap):
            contexts.append(_context(seen))
        before = view.code[rs - 1] if rs > 0 else " "
        interps = f.interps(span)
        if (
            f.lang in _JS and span.kind == "template" and (before.isalnum() or before in "_$)]")
        ) or (f.lang == "scala" and _scala_tagged(f, span)):
            parts.append(_T)
        elif any(not _interp_safe(f, c) for c in f.interp_codes(span)):
            parts.append(_I)
            cursor = span.content_start
            for start, end in interps:
                seen += f.source[cursor:start]
                cursor = end
                if not _interp_safe(f, f.source[start:end]):
                    contexts.append(_context(seen))
            seen += f.source[cursor : span.content_end]
        else:
            parts.append(_S)
        if not interps or parts[-1] != _I:
            seen += f.content(span)
        literal.append(f.content(span))
        strings.append(span)
        pos = re_
    tail = view.code[pos:b]
    parts.append(tail)
    if _value_names(tail) and strings:
        contexts.append(_context(seen))
    rest = "".join(parts)
    if f.lang in _JS:
        rest = _strip_ts(rest, f.lang == "typescript" and not f.ctx.path.endswith("x"))
    return _Expr(rest, " ".join(literal), strings, contexts)


_TS_AS = re.compile(
    r"\s(?:as|satisfies)\s+(?:const\b|[A-Za-z_$][\w$.]{0,63}(?:\s{0,4}<[^<>()\n]{0,80}>)?"
    r"(?:\s{0,4}\[\s{0,4}\]){0,2})"
)
_TS_BANG = re.compile(r"(?<=[\w$\])])!(?!=)")
_TS_PREFIX = re.compile(r"\A\s*<[A-Za-z_$][\w$.]{0,63}(?:\[\])?>\s*")


def _strip_ts(rest: str, angle: bool) -> str:
    """TypeScript type assertions dropped: ``x as string``, ``x!``, ``<string>x``."""
    rest = _TS_BANG.sub("", _TS_AS.sub("", rest))
    return _TS_PREFIX.sub("", rest) if angle else rest


_SQL_VALUE_POSITION = re.compile(
    r"(?:[=<>(,'%+*/|-]|\b(?:like|ilike|in|is|between|and|or|not|where|on|by|limit|offset|"
    r"values|set|then|when|else|select|having|returning|case|any|all|default|top|regexp)\b)"
    r"\s{0,8}[\"'`]?[%]?\Z",
    re.I,
)
_SQL_FIELD = re.compile(
    r"%(?:\(\w{1,64}\))?[-#0 +]{0,4}\d{0,3}(?:\.\d{1,3})?[srvq]|\{[^{}]{0,64}\}"
)


def _structural_only(contexts: list[str]) -> bool:
    """Do all values sit where SQL expects a name or a clause, none where it expects a value?

    A value position follows an operator, a quote, ``(``, ``,`` or a keyword
    such as ``WHERE``, ``AND``, ``LIKE``, ``LIMIT``, ``VALUES``, ``SET`` or
    ``ORDER BY``. Anything else (``FROM {table}``, ``"DELETE FROM t " + where``)
    is a table name or a clause the program composes from its own parts.
    """
    return bool(contexts) and not any(_SQL_VALUE_POSITION.search(c) for c in contexts)


def _context(seen: str) -> str:
    """The last literal text before a value, without an interpolation's opening delimiter."""
    return _OPEN_INTERP.sub("", seen[-84:])[-80:]


_OPEN_INTERP = re.compile(r"(?:[$#]?\{|\$)\Z")


def _format_contexts(literal: str) -> list[str]:
    return [literal[: m.start()][-80:] for m in _SQL_FIELD.finditer(literal)]


_NUMBER = re.compile(r"(?<![\w$])\d[\w.]{0,40}")
_PATH = re.compile(
    r"[A-Za-z_$][\w$]{0,63}(?:\s{0,4}(?:\?\.|\.|::|->)\s{0,4}[A-Za-z_$][\w$]{0,63}){0,8}"
)
_NOT_VALUES = frozenset(
    {
        "null",
        "nil",
        "None",
        "True",
        "False",
        "true",
        "false",
        "undefined",
        "new",
        "this",
        "self",
        "it",
        "await",
        "and",
        "or",
        "not",
        "in",
        "is",
        "if",
        "else",
        "lambda",
        "for",
        "typeof",
        "as",
        "String",
        "fmt",
        "format",
        "formatted",
        "Sprintf",
        "sprintf",
        "Sprint",
        "join",
        "str",
        "strings",
        "valueOf",
        "trim",
        "strip",
        "concat",
        "Join",
    }
)


def _value_names(rest: str) -> list[str]:
    """Paths in ``rest`` that stand for values that are not constants."""
    rest = _NUMBER.sub("0", rest)
    names: list[str] = []
    for m in _PATH.finditer(rest):
        path = m.group(0)
        last = re.split(r"\s*(?:\?\.|\.|::|->)\s*", path)[-1]
        if _const_path(path) or path in _NOT_VALUES or last in _NOT_VALUES:
            continue
        before = rest[: m.start()].rstrip()
        if before.endswith(".") and before[:-1].rstrip()[-1:] in (_S, _I, _T, ")"):
            continue  # a method on a literal or a call result: "x".format(...), f().trim()
        names.append(path)
    return names


_SIMPLE_PATH = re.compile(
    r"\A\s*[A-Za-z_$][\w$]{0,63}(?:\s{0,4}(?:\?\.|\.|->)\s{0,4}[A-Za-z_$][\w$]{0,63}){0,8}\s*\Z"
)
_FORMAT_CALL = re.compile(r"(?:\bString\.format|\bfmt\.Sprintf|\bsprintf|\bformat)\s*\(\s*\x01")
_STR_VERB = re.compile(r"%(?:\(\w{1,64}\))?[-#0 +]{0,4}\d{0,3}(?:\.\d{1,3})?[srvq]")
_BRACE_FIELD = re.compile(r"\{[\w.\[\]]{0,64}(?:![rsa])?(?::[^{}]{0,32})?\}")


def _kind(e: _Expr) -> str | None:
    """How a non-literal value enters ``e``, or ``None`` when it is literal or constant."""
    rest = e.rest
    if _I in rest:
        return "interpolation"
    if not _value_names(rest):
        return None
    if _S in rest and _ARRAY_JOIN.match(rest):
        return "array join"
    if _S in rest:
        if re.search(r"\x01\s*%", rest):
            return "%-formatting" if _STR_VERB.search(e.literal) else None
        if re.search(r"\x01\s*\.\s*format(?:ted)?\s*\(", rest):
            return (
                ".format()"
                if (_BRACE_FIELD.search(e.literal) or _STR_VERB.search(e.literal))
                else None
            )
        if _FORMAT_CALL.search(rest):
            return "format call" if _STR_VERB.search(e.literal) else None
        if "+" in rest:
            return "concatenation"
        return "expression"
    if _SIMPLE_PATH.match(rest):
        return "variable"
    if _CALL_RESULT.match(rest):
        return "call result"
    return "expression"


_ARRAY_JOIN = re.compile(r"\A\s*\[[^;]{0,4000}\]\s*\.\s*join\s*\(")
_CALL_RESULT = re.compile(
    r"\A\s*(?:new\s+)?[A-Za-z_$][\w$]{0,63}(?:\s{0,4}\??\.\s{0,4}[A-Za-z_$][\w$]{0,63}){0,8}\s*\("
)
_BUILT = frozenset(
    {"interpolation", "concatenation", "%-formatting", ".format()", "format call", "array join"}
)
_COMPUTED = frozenset({"call result", "expression"})
"""Non-literal values that are neither built strings nor plain variables."""


_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_.~-]{20,400}")


def _short_hash(text: str) -> str:
    return "#" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:10]


_BRACKET_PAD = re.compile(r"(?<=[(\[{]) | (?=[)\]}])")
"""A space just inside a bracket, as a formatter adds it (after whitespace is collapsed)."""


def _arg_key(text: str) -> str:
    """A sink argument as evidence: whitespace collapsed, secret-looking runs hashed, bounded.

    Evidence is a finding's identity for the introduced-only filter, so a
    changed argument reports again while re-indenting, or padding brackets
    with spaces (``f(a)`` as ``f( a )``), does not. Long runs
    holding letters and digits (tokens, keys) are replaced by a short hash
    so no secret reaches the evidence, and a long argument is cut at a space
    (never inside a word) with a hash of the whole.
    """
    text = _BRACKET_PAD.sub("", " ".join(text.split()))

    def token(m: re.Match[str]) -> str:
        run = m.group(0)
        mixed = any(c.isdigit() for c in run) and any(c.isalpha() for c in run)
        return _short_hash(run) if mixed or len(run) >= 40 else run

    text = _LONG_TOKEN.sub(token, text)
    if len(text) <= 120:
        return text
    cut = text.rfind(" ", 0, 100)
    head = text[:cut] if cut >= 20 else ""
    return f"{head} {_short_hash(text)}".strip()


def _evidence(name: str, kind: str, arg: str) -> str:
    return f"{name}({kind}): {_arg_key(arg)}"


# --- Value shapes in the new languages -----------------------------------------------------------
#
# ``_kind`` reads the Python/C-family shapes (``+``, ``%``, ``.format``). The
# 0.2.0 languages join strings with their own operators and have their own
# escaping calls; ``_lkind`` rewrites those into the shapes ``_kind`` knows,
# so the existing languages keep exactly their old behaviour.

_PERL_VAR = re.compile(
    r"(?<![\\$@])\$(?:\{\w{1,64}\}|[A-Za-z_]\w{0,63}(?:::\w{1,64}){0,4})"
    r"(?:(?:->)?(?:\[[^\]\n]{0,64}\]|\{[^}\n]{0,64}\})){0,4}"
)
"""A variable interpolated into a Perl double-quoted string."""

_SCALA_STRING_INTERPOLATORS = frozenset({"s", "f", "raw"})


def _scala_tagged(f: _File, span: StringSpan) -> bool:
    """A Scala ``sql"..."``-style literal: its interpolator turns values into parameters."""
    if span.kind != "template":
        return False
    m = re.match(r"[A-Za-z_]\w{0,63}", f.source[span.start : span.content_start])
    return m is not None and m.group(0) not in _SCALA_STRING_INTERPOLATORS


_INTERP_SAFE_NEW = {
    "ruby": re.compile(
        r"\A\s*(?:[\w:.]{1,80}\.)?(?:quote|quote_table_name|quote_column_name|quoted_table_name|"
        r"quote_string|sanitize_sql\w{0,24})\b|\.to_[if]\s*\Z|\A\s*Integer\s*\(|"
        r"\A\s*(?:[A-Z]\w{0,63}::){1,6}[A-Z][A-Z0-9_]{1,63}\s*\Z"
    ),
    "php": re.compile(
        r"\A\s*(?:\(\s*(?:int|integer|float|double|bool)\s*\)|(?:intval|absint|floatval|esc_sql|"
        r"sanitize_key)\s*\(|\$wpdb\s*->\s*\w{1,64}\s*\Z|\$\w{1,64}\s*->\s*(?:quote|escape|"
        r"real_escape_string|escape_string|esc_like|quoteIdentifier|quoteName)\s*\()"
    ),
}
"""Interpolated values that cannot inject, per language (escapers, casts, wpdb table names)."""


def _interp_safe(f: _File, code: str) -> bool:
    if _safe_interp(code):
        return True
    safe = _INTERP_SAFE_NEW.get(f.lang)
    return safe is not None and safe.search(code) is not None


_SAFE_CALLS_NEW = {
    "ruby": re.compile(
        r"(?:[\w:.]{1,80}\.)?(?:quote|quote_table_name|quote_column_name|sanitize_sql\w{0,24})\s*\(|"
        r"(?<![\w.:])Integer\s*\("
    ),
    "php": re.compile(
        r"(?<![\w$>:\\])(?:intval|absint|floatval|esc_sql|addslashes|mysqli_real_escape_string|"
        r"pg_escape_string|pg_escape_literal|pg_escape_identifier|sanitize_key|escapeshellarg|"
        r"escapeshellcmd|var_export)\s*\(|\$\w{1,64}(?:\s*->\s*\w{1,64}){0,3}\s*->\s*(?:quote|escape|"
        r"real_escape_string|escape_string|"
        r"esc_like|quoteIdentifier|quoteName)\s*\(|\(\s*(?:int|integer|float|double|bool)\s*\)\s*\("
    ),
    "perl": re.compile(
        r"\$\w{1,64}(?:\s*->\s*(?:\w{1,64}|\{\s*\w{1,64}\s*\})){0,3}\s*->\s*"
        r"(?:quote|quote_identifier)\s*\(|"
        r"\bquotemeta\s*\("
    ),
    "lua": re.compile(
        r"(?:\bngx\s*\.\s*)?\bquote_sql_str\s*\(|(?<![\w.:])tonumber\s*\(|"
        r"(?:[\w.]{1,64}\s*)?[:.]\s*(?:escape_literal|escape_identifier)\s*\("
    ),
    "r": re.compile(
        r"(?:\bDBI::)?\b(?:dbQuoteString|dbQuoteIdentifier|dbQuoteLiteral|sqlInterpolate|"
        r"as\.integer|as\.numeric|shQuote)\s*\("
    ),
}
"""Escaping and casting calls whose result is reduced to a safe value, per language."""
_PHP_CAST = re.compile(
    r"\(\s*(?:int|integer|float|double|bool)\s*\)\s*\$\w{1,64}"
    r"(?:\s{0,4}->\s{0,4}\w{1,64}|\s{0,4}\[[^\[\]\n]{0,64}\]){0,4}"
)
_CONST_MEMBER = {
    "dot": re.compile(
        r"(?<![\w$])(?:[A-Za-z_\\][\w\\]{0,63}\s{0,4}(?:::|\.)\s{0,4}){1,4}"
        r"[A-Z][A-Z0-9_]{1,63}\b(?!\s*[(\[])"
    ),
    "arrow": re.compile(
        r"(?<![\w$])(?:[A-Za-z_\\][\w\\]{0,63}\s{0,4}::\s{0,4}){1,4}[A-Z][A-Z0-9_]{1,63}\b(?!\s*[(\[])"
    ),
}
"""``Class::CONSTANT`` and ``Module.CONSTANT`` paths (PHP and Perl: ``::`` only)."""
_CONCAT_NEW = {
    "php": re.compile(r"(?<![.\d])\.(?![.\d=])"),
    "perl": re.compile(r"(?<![.\d])\.(?![.\d=])"),
    "lua": re.compile(r"\.\.(?!\.)"),
    "elixir": re.compile(r"<>"),
}
"""String concatenation operators other than ``+``."""
_FORMAT_NEW = {
    "csharp": re.compile(r"\b[Ss]tring\s*\.\s*Format\s*\(\s*(?:[\w.]{1,64}\s*,\s*)?\x01"),
    "powershell": re.compile(r"\x01\s*-[fF]\b"),
    "swift": re.compile(r"\bString\s*\(\s*format\s*:\s*\x01"),
    "objc": re.compile(r"\bstringWithFormat\s*:\s*\x01"),
    "lua": re.compile(r"\x01\s*\)\s*:\s*format\s*\("),
}
"""Format calls whose fields ``_kind`` does not read (``{0}``, ``-f``, ``%@``)."""
_FORMAT_FIELD_NEW = re.compile(r"\{\d{1,2}(?:[,:][^{}]{0,32})?\}|%@|" + _STR_VERB.pattern)
_R_PASTE = re.compile(r"(?:\bbase::|\bstringr::)?\b(?:paste0?|str_c)\s*\(")
_R_GLUE = re.compile(r"(?:\bglue::)?(?<![\w.])glue\s*\(\s*\x01")
_R_NAMED = re.compile(r"\b(?:sep|collapse|fmt)\s*=\s*\x01")
_PS_LITERALS = re.compile(r"\$(?:null|true|false)\b", re.I)


def _strip_calls(rest: str, heads: re.Pattern[str]) -> str:
    """``rest`` with each call matched by ``heads`` (ending at its ``(``) replaced by ``0``."""
    for _ in range(32):
        m = heads.search(rest)
        if m is None:
            break
        close = _close(rest, m.end() - 1)
        if close is None:
            break
        rest = rest[: m.start()] + "0" + rest[close + 1 :]
    return rest


_PHP_LIST_CALL = re.compile(r"(?<![\w$>:\\])(array_map|array_fill)\s*\(")
_PHP_SAFE_MAP = frozenset({"intval", "absint", "floatval", "esc_sql"})
"""``array_map`` callbacks whose results cannot inject."""
_PHP_SAFE_IMPLODE = re.compile(r"(?<![\w$>:\\])(?:implode|join)\s*\(\s*\x01\s*,\s*0\s*\)")
"""``implode(',', x)`` of a safe array (``x`` already reduced to ``0``)."""


def _php_safe_lists(f: _File, e: _Expr) -> str:
    """``e.rest`` with each array of safe values replaced by ``0``.

    ``array_map('intval', $ids)`` casts every element; ``array_fill(0, $n, '%s')``
    is a list of placeholders. Read right to left, so the sentinels before a call
    still line up with ``e.strings``.
    """
    rest = e.rest
    sentinels = (_S, _I, _T)
    for m in reversed(list(_PHP_LIST_CALL.finditer(rest))):
        close = _close(rest, m.end() - 1)
        if close is None:
            continue
        args = [rest[a:b].strip() for a, b in _split(rest, m.end(), close)]
        if m.group(1) == "array_map":
            k = sum(rest.count(c, 0, m.end()) for c in sentinels)
            ok = (
                len(args) >= 2
                and args[0] == _S
                and k < len(e.strings)
                and f.content(e.strings[k]).strip() in _PHP_SAFE_MAP
            )
        else:
            ok = len(args) == 3 and args[2] == _S
        if ok:
            rest = rest[: m.start()] + "0" + rest[close + 1 :]
    return rest


def _lkind(f: _File, e: _Expr) -> str | None:
    """``_kind`` read with the syntax of ``f``'s language."""
    lang = f.lang
    if lang not in _NEW_LANGS:
        return _kind(e)
    rest = _php_safe_lists(f, e) if lang == "php" else e.rest
    safe = _SAFE_CALLS_NEW.get(lang)
    if safe is not None:
        rest = _strip_calls(rest, safe)
    if lang == "php":
        rest = _PHP_CAST.sub("0", rest)
        rest = _PHP_SAFE_IMPLODE.sub("0", rest)
    if lang == "powershell":
        rest = _PS_LITERALS.sub("0", rest)
    rest = _CONST_MEMBER["arrow" if lang in ("php", "perl") else "dot"].sub("0", rest)
    fmt = _FORMAT_NEW.get(lang)
    if fmt is not None and fmt.search(rest) and _value_names(rest):
        return "format call" if _FORMAT_FIELD_NEW.search(e.literal) else None
    if lang == "r":
        if _R_GLUE.search(rest) and _BRACE_FIELD.search(e.literal):
            return "format call"  # glue("... {x}"); glue_sql() binds its values
        if _R_PASTE.search(rest):
            rest = _R_NAMED.sub("", _R_PASTE.sub("(", rest)).replace(",", " + ")
    concat = _CONCAT_NEW.get(lang)
    if concat is not None:
        rest = concat.sub(" + ", rest)
    return _kind(_Expr(rest, e.literal, e.strings, e.contexts))


# --- Statement walk with simple bindings ---------------------------------------------------------


@dataclass(slots=True)
class _Piece:
    stmt: Statement
    start: int
    end: int


_C_ASSIGN = re.compile(
    r"\A\s*(?:(?:export|const|let|var|val|final|private|public|protected|static|readonly|"
    r"String|string|CharSequence|auto)\s+){0,4}([A-Za-z_$][\w$]{0,63})\s*"
    r"(?::\s*[\w$.<>\[\]?]{1,64}\s*)?(\+=|:=|=)(?![=>])"
)
_C_DECL = re.compile(r"\A\s*(?:let|var|String|string)\s+([A-Za-z_$][\w$]{0,63})\s*(?:;\s*)?\Z")
_NEW_ASSIGN = re.compile(
    r"\A\s*(?:(?:export|const|let|var|val|final|private|public|protected|static|readonly|"
    r"String|string|auto|my|our|local|def|lazy)\s+){0,4}([A-Za-z_$][\w$]{0,63})\s*"
    r"(?::\s*[\w$.<>\[\]?]{1,64}\s*)?(\+=|\.=|<<(?![-~\w])|:=|<-|=)(?![=>~])"
)
"""An assignment in a 0.2.0 language: also ``my``/``local``/``def``, ``.=``, ``<<``, ``<-``."""
_C_TYPED_ASSIGN = re.compile(
    r"\A\s*(?:(?:const|static|volatile|register|extern|unsigned|signed|long|short|struct|"
    r"enum|union|constexpr|inline|thread_local|mutable)\s{1,8}){0,6}"
    r"(?:[A-Za-z_]\w{0,63}\s{0,4}::\s{0,4}){0,6}[A-Za-z_]\w{0,63}(?:\s{0,4}<[^;={}()]{0,200}>)?"
    r"(?:\s{0,4}(?:\*{1,3}|&{1,2})\s{0,4}(?:const\s{1,4})?|\s{1,8})"
    r"([A-Za-z_]\w{0,63})\s{0,4}(?:\[[^\]=;]{0,64}\]\s{0,4})?(=)(?![=>])"
)
"""A typed C/C++/Objective-C declaration with an initializer: ``const char *q = ...``,
``std::string s = ...``, ``char buf[64] = ...``."""
_C_DECLARERS = frozenset({"const", "let", "var", "val", "final"})
_DECLARERS = _C_DECLARERS | {"my", "our", "local", "def"}
_DEF_SCOPED = frozenset({"ruby", "elixir", "lua"})
"""Languages whose functions end with ``end``, not a brace: a ``def`` line starts a new scope."""
_DEF_HEAD = re.compile(
    r"\A\s*(?:local\s+)?(?:def|defp|function)\s+(?:self\s*\.\s*)?([\w.:?!]{1,128})"
)
_PY_ASSIGN = re.compile(r"\A\s*([A-Za-z_]\w{0,63})\s*(?::[^=\n]{1,80}?)?(\+=|=)(?!=)")
_CONTROL = re.compile(
    r"\A\s*(?:\}\s*)?(?:if|for|while|switch|catch|else|do|try|synchronized|with|return|when)\b"
)
_FUNC_HEAD = re.compile(
    r"\b(?:function|func|fun)\b|=>\s*\{\s*\Z|\)\s*(?::\s*[\w$.<>\[\]?, ]{1,80}\s*)?"
    r"(?:throws\s+[\w$., ]{1,200})?\{\s*\Z"
)
_WORD = re.compile(r"[A-Za-z_$][\w$]{0,127}")
_SUB_HEAD = re.compile(r"\A\s*sub\s+[\w:]{1,128}\s*\{\s*\Z")
"""A Perl ``sub name {`` head (no parameter list)."""


class _Env:
    """Bindings visible at one statement, and the enclosing function headers' names."""

    def __init__(self) -> None:
        self.scopes: list[dict[str, list[_Piece]]] = [{}]
        self.funcs: list[tuple[int, tuple[str, ...]]] = []

    def lookup(self, name: str) -> list[_Piece] | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def bind(self, name: str, piece: _Piece | None, augment: bool, declare: bool) -> None:
        if declare:
            self.scopes[-1][name] = [piece] if piece else []
            return
        for scope in reversed(self.scopes):
            if name in scope:
                if augment and piece:
                    scope[name] = [*scope[name], piece]
                else:
                    scope[name] = [piece] if piece else []
                return
        self.scopes[-1][name] = [piece] if piece else []

    @property
    def func_words(self) -> tuple[str, ...]:
        return tuple(w for _, words in self.funcs for w in words)


def _walk(f: _File) -> Iterator[tuple[Statement, _Env]]:
    """Every statement in order with the bindings made before it.

    C family: block scopes follow brace depth; a binding made inside a block
    is forgotten when the block closes. Python: one scope per function (from
    the AST when there is one). Branches are read in source order.
    """
    env = _Env()
    if f.lang == "python":
        yield from _walk_python(f, env)
        return
    depth = 0
    new = f.lang in _NEW_LANGS
    assign = _NEW_ASSIGN if new else _C_ASSIGN
    pattern: list[str] | None = None  # names of a destructuring pattern split over statements
    for stmt in f.ctx.statements():
        code = stmt.masked
        if f.lang in _DEF_SCOPED:
            head = _DEF_HEAD.match(code)
            if head:  # a method body: bindings of the previous one are gone
                env.scopes = [{}]
                env.funcs = [(depth, tuple(_WORD.findall(head.group(1))))]
        yield stmt, env
        closing = None
        if pattern is not None:
            closing = _DESTRUCTURE_END.match(code)
            if closing is None:
                pattern.extend(_pattern_names(code)[:64])
                pattern = pattern if len(pattern) < 256 else None
        m = assign.match(code)
        typed = False
        if m is None and f.lang in _C_FAMILY:
            m = _C_TYPED_ASSIGN.match(code)
            typed = m is not None
        if m and not _CONTROL.match(code):
            end = len(code.rstrip().rstrip(";"))
            piece = _Piece(stmt, m.end(), max(end, m.end()))
            declared = typed or (
                code.lstrip().split(None, 1)[0] in (_DECLARERS if new else _C_DECLARERS)
            )
            env.bind(
                m.group(1),
                piece,
                m.group(2) in ("+=", ".=", "<<"),
                declared or m.group(2) == ":=",
            )
        elif not _bind_destructured(env, stmt) and not _bind_builder(f, env, stmt):
            d = _C_DECL.match(code)
            if d:
                env.bind(d.group(1), None, False, True)
        delta = code.count("{") - code.count("}")
        new_depth = max(depth + delta, 0)
        while len(env.scopes) - 1 > new_depth:
            env.scopes.pop()
        while len(env.scopes) - 1 < new_depth:
            env.scopes.append({})
        while env.funcs and env.funcs[-1][0] > new_depth:
            env.funcs.pop()
        if (
            delta > 0
            and (_FUNC_HEAD.search(code) or (new and _SUB_HEAD.search(code)))
            and not _CONTROL.match(code)
        ):
            head = code.split("(", 1)[0]
            env.funcs.append((new_depth, tuple(_WORD.findall(head))))
        depth = new_depth
        if closing is not None and pattern is not None:
            # const {\n a,\n b\n} = src: the splitter reads a block; bind once it closes.
            end = max(len(code.rstrip().rstrip(";")), closing.end())
            piece = _Piece(stmt, closing.end(), end)
            for name in pattern:
                env.bind(name, piece, False, True)
            pattern = None
        elif _DESTRUCTURE_OPEN.match(code):
            pattern = []


def _any_statement(f: _File, test: Callable[[Statement], object]) -> bool:
    """Does some statement of the file pass ``test``?

    The prefilter of a loop over :func:`_walk` that skips every statement
    failing ``test`` before it reads the bindings: without such a statement
    the loop has nothing to do, and the walk is its costly part.
    """
    return any(test(stmt) for stmt in f.ctx.statements())


_C_DESTRUCTURE = re.compile(r"\A\s*(?:export\s+)?(?:const|let|var)\s+(?=[{\[])")
_BUILDER_WRITE = re.compile(r"\A\s*([A-Za-z_]\w{0,63})\s*\.\s*WriteString\s*\(")


_DESTRUCTURE_OPEN = re.compile(r"\A\s*(?:export\s+)?(?:const|let|var)\s+\{\s*\Z")
_DESTRUCTURE_END = re.compile(r"\A\s*\}\s*(?::\s*[^=]{1,200}?)?=(?![=>])")


def _pattern_names(code: str) -> list[str]:
    """Local names in a slice of a destructuring pattern (``a``, ``b: c``, ``d = 1``, ``...e``)."""
    names = []
    for part in code.split(","):
        part = part.strip().removeprefix("...")
        if ":" in part:
            part = part.split(":", 1)[1]
        part = part.split("=", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", part):
            names.append(part)
    return names


def _bind_destructured(env: _Env, stmt: Statement) -> bool:
    """``const { a, b: c } = src`` / ``const [a, b] = src``: each local name holds ``src``."""
    code = stmt.masked
    m = _C_DESTRUCTURE.match(code)
    if not m:
        return False
    close = _close(code, m.end())
    if close is None:
        return False
    eq = re.match(r"\s*(?::\s*[^=]{1,200}?)?=(?![=>])", code[close + 1 :])
    if eq is None:
        return False
    start = close + 1 + eq.end()
    end = max(len(code.rstrip().rstrip(";")), start)
    piece = _Piece(stmt, start, end)
    for a, b in _split(code, m.end() + 1, close)[:64]:
        part = code[a:b].strip().removeprefix("...")
        if ":" in part:
            part = part.split(":", 1)[1]
        part = part.split("=", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", part):
            env.bind(part, piece, False, True)
    return True


def _bind_builder(f: _File, env: _Env, stmt: Statement) -> bool:
    """Go ``b.WriteString(x)``: ``b.String()`` holds every piece written, in order."""
    if f.lang != "go":
        return False
    m = _BUILDER_WRITE.match(stmt.masked)
    if not m:
        return False
    close = _close(stmt.masked, m.end() - 1)
    if close is None:
        return False
    env.bind(f"{m.group(1)}.String()", _Piece(stmt, m.end(), close), True, False)
    return True


def _python_functions(f: _File) -> list[tuple[int, int, str]]:
    return _py_facts(f).functions


def _walk_python(f: _File, env: _Env) -> Iterator[tuple[Statement, _Env]]:
    funcs = _python_functions(f)
    scopes: dict[int, dict[str, list[_Piece]]] = {0: {}}
    active: list[tuple[int, int, str]] = []
    k = 0
    for stmt in f.ctx.statements():
        line = stmt.start_line
        while active and active[-1][1] < line:
            active.pop()
        while k < len(funcs) and funcs[k][0] < line:
            if funcs[k][1] >= line:
                active.append(funcs[k])
            k += 1
        while active and active[-1][1] < line:
            active.pop()
        key = active[-1][0] if active else 0
        env.scopes = [scopes.setdefault(key, {})]
        env.funcs = [(0, (name,)) for _, _, name in active]
        yield stmt, env
        m = _PY_ASSIGN.match(stmt.masked)
        if m:
            piece = _Piece(stmt, m.end(), len(stmt.masked.rstrip()))
            env.bind(m.group(1), piece, m.group(2) == "+=", False)


def _binding_exprs(f: _File, pieces: list[_Piece]) -> list[_Expr]:
    return [_expr(f, f.view(p.stmt), p.start, p.end) for p in pieces[:16]]


# --- Python AST helpers --------------------------------------------------------------------------


def _py_tree(f: _File) -> ast.Module | None:
    """The new side's AST with Git's line numbers, or ``None`` when it does not parse.

    Python reads a lone CR as a line break, Git does not: in a file holding
    one, the AST is parsed again and every position mapped back to Git's
    lines, so code after a lone CR (hidden in a comment) is still read. One
    tree per file, shared by every rule (:class:`_PyFacts`).
    """
    return _py_facts(f).tree


def _py_facts(f: _File) -> _PyFacts:
    return f.ctx.memo(_py_facts_of)


def _py_facts_of(ctx: FileContext) -> _PyFacts:
    tree = ctx.python_ast
    source = ctx.new_text or ""
    if tree is not None and source.count("\r") != source.count("\r\n"):
        tree = _py_reparse_lone_cr(source)
    return _PyFacts(tree)


_PY_NAME_FIELDS: dict[type[ast.AST], tuple[str, ...]] = {
    ast.Name: ("id",),
    ast.Attribute: ("attr",),
    ast.keyword: ("arg",),
    ast.alias: ("name", "asname"),
    ast.ImportFrom: ("module",),
    ast.FunctionDef: ("name",),
    ast.AsyncFunctionDef: ("name",),
    ast.ClassDef: ("name",),
    ast.arg: ("arg",),
    ast.ExceptHandler: ("name",),
    ast.Global: ("names",),
    ast.Nonlocal: ("names",),
    ast.MatchAs: ("name",),
    ast.MatchStar: ("name",),
    ast.MatchMapping: ("rest",),
    ast.MatchClass: ("kwd_attrs",),
    **{
        getattr(ast, name): ("name",)
        for name in ("TypeVar", "ParamSpec", "TypeVarTuple")
        if hasattr(ast, name)  # Python 3.12+
    },
}
"""Every field of an AST node that holds an identifier (or a list of them)."""


class _PyFacts:
    """One file's AST and the tables the Python rules read from all of it, built once.

    Every rule that reads a Python file's AST gets it here (``FileContext.memo``),
    so each walk below runs once per file instead of once per rule: ``nodes``
    is the tree in ``ast.walk`` order, ``words`` every identifier and string
    constant in it (what the rules' prefilters look for), and ``imports``,
    ``stars``, ``alts``, ``module`` and ``scopes`` are what
    :func:`_py_imports`, :func:`_py_star_imports`, :func:`_py_import_alts`,
    :func:`_py_module_values` and :func:`_py_scope_events` give for the tree.
    Readers must not change any of them.
    """

    def __init__(self, tree: ast.Module | None) -> None:
        self.tree = tree

    @cached_property
    def nodes(self) -> tuple[ast.AST, ...]:
        return () if self.tree is None else tuple(ast.walk(self.tree))

    @cached_property
    def words(self) -> str:
        """Every identifier and string constant of the tree, one per line."""
        parts: list[str] = []
        fields = _PY_NAME_FIELDS
        for node in self.nodes:
            kind = type(node)
            if kind is ast.Constant:
                value = node.value  # type: ignore[attr-defined]
                if isinstance(value, str):
                    parts.append(value)
                continue
            names = fields.get(kind)
            if names is None:
                continue
            for name in names:
                value = getattr(node, name, None)
                if isinstance(value, str):
                    parts.append(value)
                elif isinstance(value, list):
                    parts.extend(v for v in value if isinstance(v, str))
        return "\n".join(parts)

    @cached_property
    def imports(self) -> dict[str, str]:
        return _py_imports(self.nodes)

    @cached_property
    def stars(self) -> tuple[str, ...]:
        return _py_star_imports(self.nodes)

    @cached_property
    def alts(self) -> dict[str, frozenset[str]]:
        return _py_import_alts(self.nodes)

    @cached_property
    def module(self) -> _PyModule:
        return _PyModule() if self.tree is None else _py_module_values(self.tree, self.nodes)

    @cached_property
    def scopes(self) -> tuple[_PyScope, ...]:
        return () if self.tree is None else _py_scope_events(self.tree)

    @cached_property
    def functions(self) -> list[tuple[int, int, str]]:
        """``(first line, last line, name)`` of every function, sorted."""
        out = [
            (n.lineno, n.end_lineno or n.lineno, n.name)
            for n in self.nodes
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        out.sort()
        return out

    def mentions(self, *needles: str) -> bool:
        """Does an identifier or string constant of the tree contain one of ``needles``?"""
        words = self.words
        return any(n in words for n in needles)

    def mentions_any_case(self, *needles: str) -> bool:
        """:meth:`mentions` in any case, as ``re.I`` compares letters."""
        return _holds_any_case(self.words, needles)


@lru_cache(maxsize=256)
def _any_case(needles: tuple[str, ...]) -> re.Pattern[str]:
    """A regex for "holds one of ``needles`` in any case" (``re.I``)."""
    return re.compile("|".join(map(re.escape, needles)), re.IGNORECASE)


def _holds_any_case(
    text: str, needles: tuple[str, ...], lowered: Callable[[], str] | None = None
) -> bool:
    """Does ``text`` hold one of ``needles`` in any case, as ``re.I`` compares letters?

    In ASCII text ``re.I`` matches an ASCII letter to its two cases only, so
    the lower-cased text (``lowered()`` when given) is searched; otherwise
    the needles are searched with ``re.I``.
    """
    if text.isascii() and all(n.isascii() for n in needles):
        low = text.lower() if lowered is None else lowered()
        return any(n.lower() in low for n in needles)
    return _any_case(needles).search(text) is not None


def _py_reparse_lone_cr(source: str) -> ast.Module | None:
    text = source.removeprefix("\ufeff")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    py_starts = [0]
    git_starts = [0]
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            py_starts.append(i + 1)
            git_starts.append(i + 1)
        elif c == "\r" and not text.startswith("\n", i + 1):
            py_starts.append(i + 1)
        i += 1

    def remap(line: int, col: int) -> tuple[int, int]:
        if not 0 < line <= len(py_starts):
            return line, col
        start = py_starts[line - 1]
        g = bisect.bisect_right(git_starts, start) - 1
        prefix = text[git_starts[g] : start].encode("utf-8", "surrogatepass")
        return g + 1, len(prefix) + col

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", None)
        if lineno is None:
            continue
        node.lineno, node.col_offset = remap(lineno, node.col_offset)  # type: ignore[attr-defined]
        end = getattr(node, "end_lineno", None)
        if end is not None:
            node.end_lineno, node.end_col_offset = remap(end, node.end_col_offset or 0)  # type: ignore[attr-defined]
    return tree


_PY_IMPORTERS = frozenset({"__import__", "importlib.import_module", "import_module"})


def _py_dotted(node: ast.AST) -> str | None:
    """``a.b.c`` of a name or attribute chain; module lookups by a literal name resolved.

    ``__import__("os")``, ``importlib.import_module("os")`` and
    ``getattr(os, "system")`` read as ``os`` and ``os.system``.
    """
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = _py_dotted(node.func)
        if inner is not None:
            literal = _py_str(node.args[0]) if node.args else None
            if inner in _PY_IMPORTERS and literal and len(node.args) == 1:
                module = literal.split(".", 1)[0] if inner == "__import__" else literal
                parts.append(module)
            elif inner == "getattr" and len(node.args) == 2:
                attr = _py_str(node.args[1])
                owner = _py_dotted(node.args[0])
                if attr is None or owner is None or not attr.isidentifier():
                    return None
                parts.append(f"{owner}.{attr}")
            else:
                parts.append(inner + "()")
            return ".".join(reversed(parts))
    return None


def _py_imports(nodes: Iterable[ast.AST]) -> dict[str, str]:
    """Local name to qualified name for every import in the module (``nodes``: its walk)."""
    names: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    names[a.asname] = a.name
                else:
                    top = a.name.split(".", 1)[0]
                    names.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def _py_star_imports(nodes: Iterable[ast.AST]) -> tuple[str, ...]:
    """Modules imported with ``from m import *``, in order (``nodes``: the module's walk)."""
    return tuple(
        node.module
        for node in nodes
        if isinstance(node, ast.ImportFrom)
        and node.module
        and not node.level
        and any(a.name == "*" for a in node.names)
    )


def _py_quals(
    func: ast.AST, imports: dict[str, str], env: _PyEnv, stars: tuple[str, ...] = ()
) -> list[str]:
    """Qualified names a callee may stand for: imports, a name bound to a module attribute
    (``run = subprocess.run``, ``evaluate = eval``) and star imports."""
    if isinstance(func, ast.Name):
        values = env.get(func.id) or []
        if len(values) == 1 and isinstance(values[0], (ast.Name, ast.Attribute, ast.Call)):
            target = values[0]
            if not (isinstance(target, ast.Name) and target.id == func.id):
                aliased = _py_qual(target, imports)
                if aliased is not None and not aliased.endswith(")"):
                    return [aliased]
    qual = _py_qual(func, imports)
    if qual is None:
        return []
    head = qual.split(".", 1)[0]
    if head in imports or not stars:
        return [qual]
    return [qual, *(f"{m}.{qual}" for m in stars)]


def _py_qual(func: ast.AST, imports: dict[str, str]) -> str | None:
    dotted = _py_dotted(func)
    if dotted is None:
        return None
    head, _, tail = dotted.partition(".")
    resolved = imports.get(head, head)
    return f"{resolved}.{tail}" if tail else resolved


def _py_offset(f: _File, node: ast.AST) -> int:
    line = getattr(node, "lineno", 1)
    col = getattr(node, "col_offset", 0)
    lines = f.ctx.lines
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    chars = len(text.encode("utf-8", "surrogatepass")[:col].decode("utf-8", "ignore"))
    if line == 1 and text.startswith("\ufeff"):
        chars += 1
    return f.ctx.line_index.line_start(line) + chars


def _py_range(node: ast.AST) -> tuple[int, int]:
    line = getattr(node, "lineno", 1)
    return line, getattr(node, "end_lineno", None) or line


def _py_hit(
    f: _File, node: ast.AST, message: str, evidence: str, *also: ast.AST, weak: bool = False
) -> Hit | None:
    ranges = [_py_range(node), *(_py_range(n) for n in also)]
    return f.hit(_py_offset(f, node), ranges, message, evidence, weak=weak)


def _py_touches(f: _File, node: ast.AST) -> bool:
    lo, hi = _py_range(node)
    return f.first_changed(lo, hi) is not None


def _py_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _py_arg(call: ast.Call, index: int, *names: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    if len(call.args) > index and not any(
        isinstance(a, ast.Starred) for a in call.args[: index + 1]
    ):
        return call.args[index]
    return None


def _py_kw(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _py_is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_PyEnv = dict[str, list[ast.expr]]


def _py_params(scope: ast.AST) -> set[str]:
    args = getattr(scope, "args", None)
    if not isinstance(args, ast.arguments):
        return set()
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names.update(a.arg for a in (args.vararg, args.kwarg) if a is not None)
    return names


@dataclass(frozen=True, slots=True)
class _PyScope:
    """One scope's binding and call events in source order (see :func:`_py_scoped_calls`)."""

    node: ast.AST
    local: frozenset[str]
    """Names the scope binds itself (it does not see the module's values for them)."""
    events: tuple[ast.AST, ...]
    kinds: bytes
    """Per event: 0 a call, 1 an assignment, 2 a name bound otherwise (forgets it)."""


def _py_scope_events(tree: ast.Module) -> tuple[_PyScope, ...]:
    """Every scope of ``tree`` with its events, in the order :func:`_py_scoped_calls` reads
    them (the module first)."""
    out: list[_PyScope] = []
    pending: list[ast.AST] = [tree]
    while pending:
        scope = pending.pop()
        events: list[tuple[tuple[int, int], int, ast.AST]] = []
        targets: set[int] = set()
        local = _py_params(scope)
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            node = stack.pop()
            if isinstance(node, _SCOPE_NODES):
                pending.append(node)
                if not isinstance(node, ast.Lambda):
                    local.add(node.name)
                continue
            stack.extend(ast.iter_child_nodes(node))
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                local.add(node.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                local.update((a.asname or a.name).split(".", 1)[0] for a in node.names)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                end = (node.end_lineno or node.lineno, node.end_col_offset or 0)
                events.append((end, 1, node))
                tgts = node.targets if isinstance(node, ast.Assign) else [node.target]
                targets.update(id(t) for t in tgts if isinstance(t, ast.Name))
            elif isinstance(node, ast.Call):
                events.append(((node.lineno, node.col_offset), 0, node))
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                events.append(((node.lineno, node.col_offset), 2, node))
        events.sort(key=lambda e: (e[0], e[1]))
        # A name stored as an assignment's own target is that assignment's event, not a
        # forgetting one.
        kept = [e for e in events if e[1] != 2 or id(e[2]) not in targets]
        out.append(
            _PyScope(
                scope,
                frozenset(local),
                tuple(e[2] for e in kept),
                bytes(e[1] for e in kept),
            )
        )
    return tuple(out)


def _py_scoped_calls(facts: _PyFacts) -> Iterator[tuple[ast.Call, _PyEnv]]:
    """Every call with the simple-name bindings made before it in its scope.

    A scope is the module, a function, a lambda or a class body. Assignments
    are read in source order (branches are not told apart); ``x += y`` adds
    ``y`` to ``x``'s values; any other binding of a name (loop targets,
    ``with ... as``, tuple unpacking) forgets it. A function, lambda or class
    body also sees the module's bindings (their final values) for every name
    it does not bind itself, as Python resolves globals. The events come from
    ``facts.scopes``; only the bindings are rebuilt for each reader.
    """
    tree = facts.tree
    module: _PyEnv = {}
    for scope in facts.scopes:
        local = scope.local
        env: _PyEnv = (
            {} if scope.node is tree else {k: v for k, v in module.items() if k not in local}
        )
        for kind, node in zip(scope.kinds, scope.events, strict=True):
            if kind == 0:
                yield node, env  # type: ignore[misc]
            elif kind == 2:
                env.pop(node.id, None)  # type: ignore[attr-defined]
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        env[t.id] = [node.value]
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                if isinstance(node.target, ast.Name) and node.value is not None:
                    env[node.target.id] = [node.value]
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                name = node.target.id
                if isinstance(node.op, ast.Add) and name in env:
                    env[name] = [*env[name][:15], node.value]
                else:
                    env.pop(name, None)
        if scope.node is tree:
            module = dict(env)


_PY_NUMERIC_CALLS = frozenset({"int", "float", "len", "bool", "abs", "round"})


def _py_name_is_constant(name: str) -> bool:
    return bool(re.fullmatch(r"_{0,2}[A-Z][A-Z0-9_]{1,63}", name))


def _py_literal(node: ast.AST, env: _PyEnv | None, depth: int = 0) -> bool:
    """Is ``node`` built only from literals and constants?"""
    if depth > 6:
        return False
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(
            _py_safe_value(v.value, env, depth + 1)
            for v in node.values
            if isinstance(v, ast.FormattedValue)
        )
    if isinstance(node, ast.BinOp):
        return _py_literal(node.left, env, depth + 1) and _py_literal(node.right, env, depth + 1)
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_py_literal(e, env, depth + 1) for e in node.elts)
    if isinstance(node, ast.Name):
        if _py_name_is_constant(node.id):
            return True
        values = env.get(node.id) if env is not None else None
        return bool(values) and all(_py_literal(v, None, depth + 1) for v in values)
    if isinstance(node, ast.Attribute):
        return _py_name_is_constant(node.attr)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("format", "join")
    ):
        return _py_literal(node.func.value, env, depth + 1) and all(
            _py_literal(a, env, depth + 1) for a in (*node.args, *(k.value for k in node.keywords))
        )
    return False


def _py_template(node: ast.AST, env: _PyEnv | None) -> str | None:
    """A string literal, or a name whose only binding in scope (or module) is one."""
    text = _py_str(node)
    if text is not None or not isinstance(node, ast.Name) or env is None:
        return text
    values = env.get(node.id) or []
    return _py_str(values[0]) if len(values) == 1 else None


def _py_safe_value(node: ast.AST, env: _PyEnv | None, depth: int = 0) -> bool:
    """A value that cannot inject: a literal, a constant, a number cast, placeholders."""
    if _py_literal(node, env, depth):
        return True
    if isinstance(node, ast.Call):
        name = _py_dotted(node.func) or ""
        if name in _PY_NUMERIC_CALLS:
            return True
    if isinstance(node, ast.Name):
        if "placeholder" in node.id.lower():
            return True
        values = env.get(node.id) if env is not None else None
        if values and depth < 3 and all(_py_safe_value(v, None, depth + 1) for v in values):
            return True
    for sub in _bounded_walk(node, 200):
        if (
            isinstance(sub, ast.Constant)
            and isinstance(sub.value, str)
            and (sub.value.strip(" ,") in ("?", "%s") or re.fullmatch(r"\$\d{1,3}", sub.value))
        ):
            return True
    return False


def _bounded_walk(node: ast.AST, limit: int) -> Iterator[ast.AST]:
    stack = [node]
    seen = 0
    while stack and seen < limit:
        n = stack.pop()
        seen += 1
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _py_add_parts(node: ast.AST, limit: int = 64) -> list[ast.expr]:
    parts: list[ast.expr] = []
    stack = [node]
    while stack and len(parts) < limit:
        n = stack.pop()
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            stack.append(n.right)
            stack.append(n.left)
        else:
            parts.append(n)  # type: ignore[arg-type]
    return parts


def _py_text(node: ast.AST, env: _PyEnv | None = None) -> str:
    """Literal text of a string-ish expression (placeholders for values)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return _py_template(node, env) or ""
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else " ? "
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.op, ast.Mod):
            return _py_text(node.left, env)
        return " ".join(_py_text(p) for p in _py_add_parts(node))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _py_text(node.func.value, env)
    return ""


def _py_built(node: ast.AST, env: _PyEnv | None, *, quote_safe: bool = False) -> str | None:
    """How a non-literal value enters a string expression, or ``None``."""
    if quote_safe and _py_quoted(node):
        return None
    if isinstance(node, ast.JoinedStr):
        unsafe = [
            v
            for v in node.values
            if isinstance(v, ast.FormattedValue) and not _py_safe_value(v.value, env)
        ]
        return "f-string" if unsafe else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = _py_add_parts(node)
        if any(not _py_safe_value(p, env) for p in parts):
            return "concatenation"
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left = _py_template(node.left, env)
        if left is not None and _STR_VERB.search(left) and not _py_safe_value(node.right, env):
            return "%-formatting"
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _py_template(node.func.value, env) is not None
    ):
        values = [*node.args, *(k.value for k in node.keywords)]
        return ".format()" if any(not _py_safe_value(v, env) for v in values) else None
    return None


def _py_quoted(node: ast.AST) -> bool:
    """Does the expression quote its values for a shell (``shlex.quote``/``shlex.join``)?"""
    for sub in _bounded_walk(node, 400):
        if isinstance(sub, ast.Call):
            name = _py_dotted(sub.func) or ""
            if name.rsplit(".", 1)[-1] in ("quote", "join") and (
                "shlex" in name or "pipes" in name or name in ("quote",)
            ):
                return True
    return False


def _py_value_kind(node: ast.AST, env: _PyEnv, *, quote_safe: bool) -> str | None:
    """How a non-literal command or code value is built: shape, variable or call."""
    if quote_safe and _py_quoted(node):
        return None
    built = _py_built(node, env, quote_safe=quote_safe)
    if built is not None:
        return built
    if _py_literal(node, env):
        return None
    if isinstance(node, ast.Name):
        values = env.get(node.id)
        if values:
            for v in values:
                inner = _py_built(v, None, quote_safe=quote_safe)
                if inner is not None:
                    return f"{inner} via a variable"
            if quote_safe and all(_py_quoted(v) for v in values):
                return None
        return "variable"
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return "variable"
    if isinstance(node, ast.Call):
        return "call result"
    if isinstance(node, (ast.BinOp, ast.IfExp, ast.BoolOp)):
        return "expression"
    return None


# --- Shared word lists ---------------------------------------------------------------------------


_SECURITY_WORDS = frozenset(
    {
        "password",
        "passwords",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "secrets",
        "token",
        "tokens",
        "nonce",
        "salt",
        "otp",
        "totp",
        "hotp",
        "signature",
        "sign",
        "signing",
        "signed",
        "credential",
        "credentials",
        "apikey",
        "session",
        "sessionid",
        "sid",
        "csrf",
        "xsrf",
        "jwt",
        "verifier",
        "verification",
        "reset",
        "invite",
        "magic",
        "cookie",
    }
)
_KEY_QUALIFIERS = frozenset(
    {
        "api",
        "secret",
        "private",
        "encryption",
        "encrypt",
        "crypto",
        "aes",
        "hmac",
        "signing",
        "access",
        "master",
        "session",
        "auth",
    }
)
_CAMEL = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z]|\b|_|\d)|[A-Z]?[a-z]{1,64}|[A-Z]{1,64}|\d{1,20}")


def _words(identifier: str) -> list[str]:
    return [w.lower() for w in _CAMEL.findall(identifier)]


def _security_named(identifiers: list[str] | tuple[str, ...]) -> str | None:
    """The secret word (token, password, key, nonce, session...) the first matching name holds."""
    for ident in identifiers:
        words = _words(ident)
        for i, w in enumerate(words):
            if w in _SECURITY_WORDS:
                return w
            if w == "key" and i > 0 and words[i - 1] in _KEY_QUALIFIERS:
                return f"{words[i - 1]} key"
    return None


def _statement_names(f: _File, view: _View) -> list[str]:
    """Identifiers in the statement's code plus short identifier-like string contents."""
    names = _WORD.findall(view.code)
    for span in view.strings:
        content = f.content(span).strip()
        if 0 < len(content) <= 40 and re.fullmatch(r"[\w.-]{1,40}", content):
            names.append(content)
    return names


# --- Pattern tables ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Pat:
    langs: frozenset[str]
    regex: re.Pattern[str]
    message: str
    view: str = "code"
    """``code`` (strings blanked) or ``text`` (comments blanked, strings kept)."""
    requires: re.Pattern[str] | None = None
    """Must also match the statement's text view."""
    unless: re.Pattern[str] | None = None
    """Must not match the statement's text view."""
    file_has: tuple[str, ...] = ()
    """The file must contain one of these substrings."""
    file_lacks: tuple[str, ...] = ()
    """The file must contain none of these substrings."""
    extend: int = 0
    """Characters of following code the match may reach into (block bodies)."""
    check: Callable[[_File, _View, re.Match[str]], bool] | None = None
    weak: bool = False
    """Report at warning severity under an error rule."""
    evidence: Callable[[_File, _View, re.Match[str]], str] | None = None
    """The hit's evidence; the match's text when ``None``."""


# --- Literal prefilters ----------------------------------------------------------------------


_Needles = frozenset[str]


@lru_cache(maxsize=4096)
def _literals(pattern: re.Pattern[str]) -> tuple[tuple[str, ...], re.Pattern[str] | None] | None:
    """Strings one of which every match of ``pattern`` holds; ``None`` when it names none.

    Read from the parsed pattern: a run of literal characters in a sequence is
    in every match, so is what a group or a repeat of at least one holds, and
    an alternation needs what one of its branches needs. Everything else
    (classes, lookarounds, anchors, backreferences) needs nothing; of several
    candidates the most selective is kept. When ``re.I`` applies anywhere in
    the pattern the strings are looked for with ``re.I`` too (the second
    item, a regex of them), so they match where the pattern's own letters do.
    """
    try:
        tree = _sre_parse.parse(pattern.pattern, pattern.flags)
    except Exception:  # an unreadable pattern gets no prefilter
        return None
    found = _required(tree.data)
    if not found:
        return None
    needles = tuple(sorted(found))
    if tree.state.flags & re.IGNORECASE or _scoped_ignorecase(tree.data):
        return needles, re.compile("|".join(map(re.escape, needles)), re.IGNORECASE)
    return needles, None


def _scoped_ignorecase(items: list[tuple[object, object]]) -> bool:
    """Does any group of the parsed pattern turn ``re.I`` on (``(?i:...)``)?"""
    for op, av in items:
        if op is _sre.SUBPATTERN and av[1] & re.IGNORECASE:  # type: ignore[index, operator]
            return True
        for sub in _sre_children(op, av):
            if _scoped_ignorecase(sub):
                return True
    return False


def _sre_children(op: object, av: object) -> list[list[tuple[object, object]]]:
    if op is _sre.SUBPATTERN:
        return [av[3].data]  # type: ignore[index]
    if op is _sre.ATOMIC_GROUP:
        return [av.data]  # type: ignore[attr-defined]
    if op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT):
        return [av[2].data]  # type: ignore[index]
    if op is _sre.BRANCH:
        return [b.data for b in av[1]]  # type: ignore[index]
    if op in (_sre.ASSERT, _sre.ASSERT_NOT):
        return [av[1].data]  # type: ignore[index]
    if op is _sre.GROUPREF_EXISTS:
        return [b.data for b in av[1:] if b is not None]  # type: ignore[index]
    return []


def _required(items: list[tuple[object, object]]) -> _Needles | None:
    """What every match of the sequence ``items`` holds one of (see :func:`_literals`)."""
    best: _Needles | None = None

    def consider(found: _Needles | None) -> None:
        nonlocal best
        if found and (best is None or _selectivity(found) > _selectivity(best)):
            best = found

    run: list[str] = []
    for op, av in items:
        if op is _sre.LITERAL:
            run.append(chr(av))  # type: ignore[arg-type]
            continue
        if run:
            consider(frozenset(("".join(run),)))
            run = []
        if op is _sre.SUBPATTERN:
            consider(_required(av[3].data))  # type: ignore[index]
        elif op is _sre.ATOMIC_GROUP:
            consider(_required(av.data))  # type: ignore[attr-defined]
        elif op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT):
            if av[0] >= 1:  # type: ignore[index, operator]
                consider(_required(av[2].data))  # type: ignore[index]
        elif op is _sre.BRANCH:
            union: set[str] = set()
            for branch in av[1]:  # type: ignore[index]
                need = _required(branch.data)
                if not need:
                    union.clear()
                    break
                union |= need
            consider(frozenset(union) if union else None)
    if run:
        consider(frozenset(("".join(run),)))
    return best


def _selectivity(needles: _Needles) -> tuple[int, int]:
    return min(len(n) for n in needles), -len(needles)


def _may_occur(f: _File, pattern: re.Pattern[str], view: str) -> bool:
    """Prefilter: could ``pattern`` match a statement of the file?

    A statement's code is a slice of the masked file and its text a slice of
    the file, so a match needs one of :func:`_literals` in the whole of it.
    """
    found = _literals(pattern)
    if found is None:
        return True
    needles, ignorecase = found
    text = f.ctx.masked_code if view == "code" else f.source
    if ignorecase is None:
        return any(n in text for n in needles)
    return _holds_any_case(text, needles, lambda: f.lowered(view))


class _AnyOf:
    """Does one of several regexes match a text? One search where they can be joined.

    Regexes without groups (so no backreference or group name depends on
    their place) and with no flag but ``re.I`` (kept as a scoped ``(?i:...)``)
    are joined into one alternation, which matches a text exactly when one of
    them does; the others are tried one by one.
    """

    def __init__(self, patterns: tuple[re.Pattern[str], ...]) -> None:
        joinable = [p for p in patterns if not p.groups and not p.flags & ~_JOIN_FLAGS]
        parts = [f"(?i:{p.pattern})" if p.flags & re.I else f"(?:{p.pattern})" for p in joinable]
        try:
            self.joined = re.compile("|".join(parts)) if parts else None
        except re.error:  # an inline global flag cannot sit inside a group
            self.joined, joinable = None, []
        self.rest = tuple(p for p in patterns if p not in joinable)

    def search(self, text: str) -> bool:
        if self.joined is not None and self.joined.search(text):
            return True
        return any(p.search(text) for p in self.rest)


_JOIN_FLAGS = re.UNICODE | re.IGNORECASE


@cache
def _any_of(patterns: tuple[re.Pattern[str], ...]) -> _AnyOf:
    return _AnyOf(patterns)


def _scan(f: _File, pats: tuple[_Pat, ...]) -> Iterator[Hit]:
    pats = tuple(p for p in pats if f.lang in p.langs)
    if not pats:
        return
    pats = tuple(
        p
        for p in pats
        if (not p.file_has or any(s in f.source for s in p.file_has))
        and not any(s in f.source for s in p.file_lacks)
        and _may_occur(f, p.regex, p.view)
    )
    if not pats:
        return
    # A statement no pattern matches is skipped: one joined search per subject first.
    subjects: dict[tuple[str, int], list[re.Pattern[str]]] = {}
    for p in pats:
        subjects.setdefault((p.view, p.extend if p.view == "code" else 0), []).append(p.regex)
    tests = [(view, extend, _any_of(tuple(rs))) for (view, extend), rs in subjects.items()]
    masked = f.ctx.masked_code
    for stmt in f.statements():
        if not any(
            test.search(
                (stmt.masked + masked[stmt.end : stmt.end + extend])
                if view == "code"
                else stmt.text
            )
            for view, extend, test in tests
        ):
            continue
        candidates = [
            p
            for p in pats
            if p.regex.search(
                (stmt.masked + f.ctx.masked_code[stmt.end : stmt.end + p.extend])
                if p.view == "code"
                else stmt.text
            )
        ]
        if not candidates:
            continue
        view = f.view(stmt)
        for p in candidates:
            subject = view.code if p.view == "code" else view.text
            if p.extend:
                subject = subject + f.ctx.masked_code[stmt.end : stmt.end + p.extend]
            if p.requires is not None and not p.requires.search(view.text):
                continue
            if p.unless is not None and p.unless.search(view.text):
                continue
            for m in p.regex.finditer(subject):
                if m.start() >= len(view.code):
                    break
                if p.view == "text" and not _code_start(view, m.start()):
                    continue
                if p.check is not None and not p.check(f, view, m):
                    continue
                evidence = m.group(0) if p.evidence is None else p.evidence(f, view, m)
                hit = f.stmt_hit(view, m.start(), p.message, evidence, weak=p.weak)
                if hit is not None:
                    yield hit
                break


def _not_import(_f: _File, view: _View, _m: re.Match[str]) -> bool:
    return not re.match(r"\s*import\b", view.code)


# --- security/sql-interpolation ------------------------------------------------------------------


_SQL_START = re.compile(
    r"\A[\s(]{0,20}(?:select|insert|update|delete|replace|merge|with|upsert)\b", re.I
)
_SQL_CALL = re.compile(r"\A[\s(]{0,20}(?:call|exec|execute)\s+[\w.$\[\]\"`]{1,128}\s*\(", re.I)
_SQL_STRUCT = re.compile(
    r"\b(?:select\b.{0,2000}?\bfrom|insert\s+(?:or\s+\w{1,16}\s+|ignore\s+)?into|"
    r"update\s+\S{1,128}\s+set|delete\s+from|replace\s+into|merge\s+into|with\s+\w{1,64}\s+as\s*\()\b",
    re.I | re.S,
)
_SQL_UPPER = re.compile(
    r"\b(?:SELECT\b.{0,2000}?\bFROM|INSERT\s+INTO|UPDATE\s+\S{1,128}\s+SET|DELETE\s+FROM|WHERE|"
    r"ORDER\s+BY|GROUP\s+BY|HAVING|VALUES|LIMIT|OFFSET|JOIN|AND|OR|IN)\b",
    re.S,
)


def _sql_lead(text: str) -> str:
    """``text`` without its leading whitespace and SQL comments (a written ``\\n`` ends one)."""
    for _ in range(16):
        text = text.lstrip()
        if text.startswith("\\n"):
            text = text[2:]
        elif text.startswith("--"):
            ends = [i for i in (text.find("\n"), text.find("\\n")) if i >= 0]
            text = text[min(ends) :] if ends else ""
        elif text.startswith("/*"):
            end = text.find("*/", 2)
            text = "" if end < 0 else text[end + 2 :]
        else:
            break
    return text


def _sql_shaped(text: str) -> bool:
    """Does literal text read as SQL: a statement, a procedure call, or upper-case keywords?"""
    lead = _sql_lead(text)
    if _SQL_CALL.match(lead):
        return True
    if _SQL_START.search(lead) and _SQL_STRUCT.search(lead):
        return True
    return (
        bool(_SQL_UPPER.search(text))
        and not text.isupper()
        and bool(re.search(r"[=<>(?:]|\bFROM\b", text))
    )


# Type arguments of a generic call, two levels deep: TypeScript and Kotlin put them
# after the method name (db.query<Row>(...)), Java before it (jdbc.<Row>query(...)).
_TYPE_ARG = r"[^<>()\n]{0,200}"
_TYPE_ARGS = f"<{_TYPE_ARG}(?:<{_TYPE_ARG}(?:<{_TYPE_ARG}>{_TYPE_ARG})?>{_TYPE_ARG})?>"
_SQL_SINKS = {
    "python": re.compile(
        r"(?:\.\s*(execute|executemany|executescript|raw|read_sql|read_sql_query|exec_driver_sql|"
        r"fetch|fetchrow|fetchval|sql|query|execute_sql)"
        r"|(?<![\w.])(text|RawSQL|read_sql|read_sql_query))\s*\("
    ),
    "javascript": re.compile(
        r"\.\s*(query|execute|exec|raw|prepare|run|all|get|each|unsafe|\$queryRawUnsafe|"
        r"\$executeRawUnsafe|queryRawUnsafe|executeRawUnsafe|whereRaw|orderByRaw|havingRaw|"
        r"joinRaw|fromRaw|selectRaw|literal)\s*(?:" + _TYPE_ARGS + r"\s*)?\("
    ),
    "go": re.compile(
        r"\.\s*(Exec|ExecContext|Query|QueryContext|QueryRow|QueryRowContext|Prepare|"
        r"PrepareContext|Raw|Select|Get|MustExec|Queryx|QueryRowx|NamedExec|NamedQuery)\s*\("
    ),
    "java": re.compile(
        r"\.\s*(?:" + _TYPE_ARGS + r"\s*)?"
        r"(executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|"
        r"prepareCall|createQuery|createNativeQuery|createSQLQuery|query|queryForObject|"
        r"queryForList|queryForMap|queryForRowSet|queryForStream|update|batchUpdate|rawQuery|"
        r"execSQL)\s*(?:" + _TYPE_ARGS + r"\s*)?\("
    ),
}
_SQL_SINKS["typescript"] = _SQL_SINKS["javascript"]
_SQL_SINKS["kotlin"] = _SQL_SINKS["java"]
_SQL_FRAGMENT_SINKS = {
    "javascript": re.compile(
        r"\.\s*(where|andWhere|orWhere|having|andHaving|orHaving)\s*(?:" + _TYPE_ARGS + r"\s*)?\("
    ),
    "go": re.compile(r"\.\s*(Where|Or|Not|Having|Joins|First|Find|Last|Take)\s*\("),
}
"""ORM methods that take a raw SQL condition (TypeORM/knex ``where``, GORM ``Where``)."""
_SQL_FRAGMENT_SINKS["typescript"] = _SQL_FRAGMENT_SINKS["javascript"]
_SQL_CONDITION = re.compile(
    r"(?:[\w.\"`\]]\s{0,8}(?:=|<>|!=|<=|>=|<|>)|\b(?:like|ilike|in|between)\b)\s{0,8}[\"'`(]?\s{0,8}%?\Z",
    re.I,
)
"""A value right after a comparison inside a condition fragment (``name = '...``)."""
_MYBATIS = re.compile(r"@(Select|Update|Delete|Insert)\s*\(")
_MYBATIS_SUBST = re.compile(r"\$\{[\w.]{1,64}\}")

# New languages: SQL sinks. The first group that matched names the sink.
_SQL_SINKS_NEW = {
    "csharp": re.compile(
        r"(?:\bnew\s+(SqlCommand|SqliteCommand|SQLiteCommand|NpgsqlCommand|MySqlCommand|"
        r"OracleCommand|OleDbCommand|OdbcCommand|SqlDataAdapter)|\.\s*(ExecuteSqlRaw|"
        r"ExecuteSqlRawAsync|FromSqlRaw|SqlQueryRaw|Query|QueryAsync|QueryFirst|QueryFirstAsync|"
        r"QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|"
        r"QuerySingleOrDefault|QuerySingleOrDefaultAsync|QueryMultiple|QueryMultipleAsync|Execute|"
        r"ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|ExecuteReader|ExecuteReaderAsync))\s*"
        r"(?:" + _TYPE_ARGS + r"\s*)?\(|\.\s*(CommandText)\s*=(?!=)"
    ),
    "scala": re.compile(_SQL_SINKS["java"].pattern + r"|(?<![\w.])(SQL)\s*\("),
    "groovy": re.compile(
        _SQL_SINKS["java"].pattern + r"|\.\s*(rows|firstRow|eachRow|executeInsert)\s*\("
    ),
    "swift": re.compile(
        r"(?:(?<![\w.])(sqlite3_exec|sqlite3_prepare(?:_v2|_v3|16_v2)?)|\.\s*(execute|fetchAll|"
        r"fetchOne|fetchCursor|fetchSet|makeStatement|cachedStatement|prepare|run|scalar))\s*\("
    ),
    "dart": re.compile(
        r"\.\s*(rawQuery|rawInsert|rawUpdate|rawDelete|execute|query|customSelect|"
        r"customStatement|customUpdate|customInsert|mappedResultsQuery)\s*\("
    ),
    "php": re.compile(
        r"(?:->|::)\s*(query|exec|prepare|get_results|get_var|get_row|get_col|unprepared|"
        r"statement|select|selectOne|raw|whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|"
        r"selectRaw|groupByRaw|executeQuery|executeStatement|executeUpdate|fetchAllAssociative|"
        r"fetchAssociative|fetchOne|multi_query|real_query)\s*\(|(?<![\w$>:\\])\\?(mysqli_query|"
        r"mysqli_multi_query|mysqli_real_query|mysql_query|mysql_unbuffered_query|pg_query|"
        r"pg_send_query|sqlite_query|odbc_exec|sqlsrv_query|oci_parse|db2_exec)\s*\("
    ),
    "ruby": re.compile(
        r"(?:\.\s*|(?<![\w.:@$]))(where|rewhere|having|find_by_sql|count_by_sql|execute|"
        r"exec_query|exec_update|exec_delete|exec_insert|select_all|select_one|select_value|"
        r"select_values|select_rows|update_all|delete_all|exec|async_exec|query|run|fetch)\s*\("
        r"|\.\s*(not|joins)\s*\("
    ),
    "perl": re.compile(
        r"->\s*(do|prepare|prepare_cached|selectall_arrayref|selectall_hashref|selectall_array|"
        r"selectcol_arrayref|selectrow_array|selectrow_arrayref|selectrow_hashref|query)\s*\("
    ),
    "lua": re.compile(r"[:.]\s*(exec|execute|query|prepare|urows|nrows|rows)\s*\("),
    "r": re.compile(
        r"(?:\b(?:DBI|RODBC|sqldf)::|(?<![\w.:]))(dbGetQuery|dbExecute|dbSendQuery|"
        r"dbSendStatement|sqldf|sqlQuery)\s*\("
    ),
    "elixir": re.compile(
        r"(?:\bEcto\.Adapters\.SQL\.|\bRepo\.|\bPostgrex\.|\bMyXQL\.|(?<![\w.])SQL\.)"
        r"(query!?|query_many!?)\s*\("
    ),
    "powershell": re.compile(
        r"(?<![\w-])-(Query)\s+(?=[\"'@$])|\.\s*(Query|ExecuteNonQuery|ExecuteWithResults|"
        r"ExecuteScalar|ExecuteReader)\s*\(|\.\s*(CommandText)\s*=(?!=)",
        re.I,
    ),
}
_SQL_SINKS.update(_SQL_SINKS_NEW)
_SQL_FRAGMENT_NAMES = frozenset(
    {
        "where",
        "rewhere",
        "not",
        "having",
        "joins",
        "whereRaw",
        "orWhereRaw",
        "havingRaw",
        "orHavingRaw",
        "orderByRaw",
        "selectRaw",
        "groupByRaw",
    }
)
"""New-language sinks that take a SQL fragment, so the text need not read as a whole statement."""
_GROOVY_GSTRING_SQL = frozenset(
    {"rows", "firstRow", "eachRow", "execute", "executeUpdate", "executeInsert", "query"}
)
"""groovy.sql.Sql methods that turn a GString's values into bind parameters."""
_SWIFT_SAFE_LABEL = re.compile(r"\A\s*(?:literal|arguments)\s*:")
"""GRDB ``literal:`` (an SQL literal with bound values) and ``arguments:``."""


_SQL_RECEIVER = re.compile(
    r"(?:(?:\$[A-Za-z_]\w{0,63}|[A-Za-z_\\][\w\\]{0,127})"
    r"(?:\s{0,8}(?:->|::)\s{0,8}[A-Za-z_]\w{0,63}(?:\s{0,8}\([^()]{0,200}\))?){0,8}\s{0,8})?"
)
"""The receiver of a PHP or Perl method sink (``$wpdb``, ``$this->db``, ``DB::connection('x')``)."""
_SQL_NESTED_LANGS = frozenset({"php", "perl"})


def _whole_sql_call(f: _File, code: str, a: int, b: int) -> bool:
    """``code[a:b]`` is one call of another SQL sink (``get_var($wpdb->prepare(...))``).

    That sink reads its own arguments and reports them, so the outer one need not.
    """
    if f.lang not in _SQL_NESTED_LANGS:
        return False
    end = len(code[:b].rstrip())
    a += len(code[a:end]) - len(code[a:end].lstrip())
    for m in _SQL_SINKS[f.lang].finditer(code, a, end):
        if not _SQL_RECEIVER.fullmatch(code, a, m.start()):
            continue
        close = _close(code, m.end() - 1)
        return close is not None and close + 1 == end
    return False


def _sql_args(
    f: _File, view: _View, m: re.Match[str], *, strict: bool = True
) -> tuple[str, int, list[tuple[int, int]]] | None:
    """``(sink name, its offset in the view, argument ranges)`` for one sink match."""
    gi = next((i for i in range(1, (m.lastindex or 0) + 1) if m.group(i)), 0)
    if gi == 0:
        return None
    name = m.group(gi)
    head = m.group(0)
    if head.rstrip().endswith("=") and not head.rstrip().endswith("=="):
        end = len(view.code.rstrip().rstrip(";"))
        return name, m.start(gi), [(m.end(), max(end, m.end()))]
    if f.lang == "powershell" and head.lstrip().startswith("-"):  # a -Query parameter
        j = m.end()
        base = view.stmt.start
        span = next((s for s in view.strings if s.start - base == j), None)
        if span is not None:
            return name, m.start(gi), [(j, span.end - base)]
        var = re.match(r"\$[\w:.]{1,128}", view.code[j:])
        return (name, m.start(gi), [(j, j + var.end())]) if var else None
    parsed = _call_args(f, view, m.end() - 1, strict=strict)
    if parsed is None:
        return None
    return name, m.start(gi), parsed[1]


def _sql_expr_kind(
    e: _Expr, f: _File | None = None, fragment: bool = False
) -> tuple[str, bool] | None:
    """``(kind, structural_only)`` when ``e`` is SQL built from non-literal values."""
    kind = _kind(e) if f is None else _lkind(f, e)
    if kind not in _BUILT or not (fragment or _sql_shaped(e.literal)):
        return None
    return kind, _structural_only(_expr_contexts(e, kind))


def _expr_contexts(e: _Expr, kind: str) -> list[str]:
    if kind in ("%-formatting", ".format()", "format call"):
        return _format_contexts(e.literal)
    return e.contexts


def _sql_fragment_kind(e: _Expr) -> tuple[str, bool] | None:
    """A condition fragment with a value compared inline (``u.name = '${name}'``)."""
    kind = _kind(e)
    if kind not in _BUILT:
        return None
    if any(_SQL_CONDITION.search(c) for c in _expr_contexts(e, kind)):
        return kind, False
    return None


def _binding_text(f: _File, pieces: list[_Piece]) -> str:
    p = pieces[0]
    return f.view(p.stmt).text[p.start : p.end]


_PROMISE_RECEIVER = re.compile(r"(?<![\w$.])Promise\s{0,4}\Z")
"""``Promise.all(...)`` takes promises, not SQL (sqlite's ``db.all(sql)`` does)."""
_SQLITE_NAMES = frozenset({"all", "each", "get", "run"})
_JS_NOT_SQL_FIRST = re.compile(
    r"\s*(?:\{|\[|(?:async\s+)?function\b|(?:\(\s*)?[\w$]{1,64}\s*=>|\([^()]{0,400}\)\s*=>)"
)
"""A first argument that is an object, array or function: no SQL string. sqlite's
``each``/``get``/``all``/``run`` take the SQL first, so an unreadable ``jQuery.each({...``
or ``list.each((x) => {`` there is no SQL call left unread."""


def _sql_text(f: _File) -> Iterator[Hit]:
    sink = _SQL_SINKS[f.lang]
    new = f.lang in _NEW_LANGS
    fragment = _SQL_FRAGMENT_SINKS.get(f.lang)
    java = f.lang == "java"
    if not (
        _may_occur(f, sink, "code")
        or (fragment is not None and _may_occur(f, fragment, "code"))
        or (java and "@" in f.ctx.masked_code)
    ) or not _any_statement(
        f,
        lambda s: (
            sink.search(s.masked)
            or (fragment is not None and fragment.search(s.masked))
            or (java and "@" in s.masked)
        ),
    ):
        return
    for stmt, env in _walk(f):
        matches = [(m, False) for m in sink.finditer(stmt.masked)]
        if fragment is not None:
            matches += [(m, True) for m in fragment.finditer(stmt.masked)]
        if f.lang == "java" and "@" in stmt.masked:
            yield from _sql_mybatis(f, stmt)
        if not matches:
            continue
        matches.sort(key=lambda pair: pair[0].start())
        view = f.view(stmt)
        touched = f.touched(stmt)
        for m, is_fragment in matches:
            group = next((i for i in range(1, (m.lastindex or 0) + 1) if m.group(i)), 0)
            if group == 0:
                continue
            name = m.group(group)
            if name == "all" and _PROMISE_RECEIVER.search(
                stmt.masked, max(0, m.start() - 40), m.start()
            ):
                continue
            strict = touched and not (
                f.lang in _JS
                and name in _SQLITE_NAMES
                and _JS_NOT_SQL_FIRST.match(stmt.masked, m.end())
            )
            parsed = _sql_args(f, view, m, strict=strict)
            if parsed is None:
                continue
            name, at, args = parsed
            # New languages: a sink that takes a SQL fragment (Rails ``where``,
            # Laravel ``whereRaw``) need not read as a whole statement.
            loose = new and name in _SQL_FRAGMENT_NAMES
            found = None
            for a, b in args:
                if f.lang == "swift" and _SWIFT_SAFE_LABEL.match(view.code[a:b]):
                    continue
                if _whole_sql_call(f, view.code, a, b):
                    continue
                found = _sql_arg(f, view, env, a, b, fragment=is_fragment, loose=loose)
                if (
                    found is not None
                    and f.lang == "groovy"
                    and name in _GROOVY_GSTRING_SQL
                    and found[0].startswith("interpolation")
                ):
                    found = None  # a GString: groovy.sql binds its values
                    continue
                if found is not None:
                    break
            if found is None:
                continue
            kind, structural, arg, pieces = found
            extra = [(p.stmt.start_line, p.stmt.end_line) for p in pieces]
            hit = _sql_hit(
                f,
                stmt.start + at,
                [(stmt.start_line, stmt.end_line), *extra],
                name,
                kind,
                structural,
                arg,
            )
            if hit is not None:
                yield hit


def _sql_arg(
    f: _File, view: _View, env: _Env, a: int, b: int, *, fragment: bool, loose: bool = False
) -> tuple[str, bool, str, list[_Piece]] | None:
    """``(kind, structural, argument text, bindings)`` of one argument of a SQL sink.

    ``fragment``: a condition fragment of an ORM method (``_SQL_FRAGMENT_SINKS``);
    ``loose``: a new-language sink that takes SQL fragments (``_SQL_FRAGMENT_NAMES``).
    """
    e = _expr(f, view, a, b)
    arg = view.text[a:b]
    found = _sql_fragment_kind(e) if fragment else _sql_expr_kind(e, f, loose)
    if found is not None:
        return *found, arg, []
    if f.lang == "python":
        return None
    key = e.rest.strip()
    if f.lang == "go":
        built = re.fullmatch(r"([A-Za-z_]\w{0,63})\s*\.\s*String\s*\(\s*\)", key)
        if built:
            key = f"{built.group(1)}.String()"
    elif not _SIMPLE_PATH.match(e.rest):
        return None
    pieces = env.lookup(key)
    if not pieces or all(_whole_sql_call(f, p.stmt.masked, p.start, p.end) for p in pieces):
        return None
    if fragment:
        exprs = _binding_exprs(f, pieces)
        kinds = [k for k in map(_sql_fragment_kind, exprs) if k is not None]
        found = (f"{kinds[0][0]} via a variable", False) if kinds else None
    else:
        found = _sql_binding_kind(f, pieces, loose)
    if found is None:
        return None
    return *found, f"{arg} = {_binding_text(f, pieces)}", pieces


def _sql_mybatis(f: _File, stmt: Statement) -> Iterator[Hit]:
    """MyBatis ``${...}`` (pasted as text, unlike ``#{...}``) inside an annotation's SQL."""
    view = f.view(stmt)
    for m in _MYBATIS.finditer(view.code):
        parsed = _call_args(f, view, m.end() - 1, strict=f.touched(stmt))
        if parsed is None:
            continue
        base = stmt.start
        contexts: list[str] = []
        text = ""
        for span in view.strings:
            if not m.end() <= span.start - base < parsed[0]:
                continue
            content = f.content(span)
            for sub in _MYBATIS_SUBST.finditer(content):
                contexts.append(_context(text + content[: sub.start()]))
            text += content
        if not contexts or not _sql_shaped(text):
            continue
        structural = _structural_only(contexts)
        hit = _sql_hit(
            f,
            stmt.start + m.start(1),
            [(stmt.start_line, stmt.end_line)],
            "@" + m.group(1),
            "${} substitution",
            structural,
            view.text[m.end() : parsed[0]],
        )
        if hit is not None:
            yield hit


def _sql_hit(
    f: _File,
    offset: int,
    ranges: list[tuple[int, int]],
    name: str,
    kind: str,
    structural: bool,
    arg: str = "",
) -> Hit | None:
    if structural:
        return f.hit(
            offset,
            ranges,
            f"SQL name or clause built by {kind} reaches {name}()",
            _evidence(name, f"{kind}, structural", arg),
            weak=True,
            name_sink=True,
        )
    return f.hit(
        offset,
        ranges,
        f"SQL built by {kind} reaches {name}()",
        _evidence(name, kind, arg),
        name_sink=True,
    )


def _sql_binding_kind(
    f: _File, pieces: list[_Piece], fragment: bool = False
) -> tuple[str, bool] | None:
    exprs = _binding_exprs(f, pieces)
    found = [k for k in (_sql_expr_kind(e, f, fragment) for e in exprs) if k is not None]
    if found:
        return f"{found[0][0]} via a variable", all(ident for _, ident in found)
    if any(_sql_shaped(e.literal) for e in exprs):
        added = [e for e in exprs[1:] if _lkind(f, e) in _BUILT]
        if added:
            contexts = [c for e in added for c in e.contexts]
            return "concatenation via a variable", _structural_only(contexts)
        seen = ""
        for e in exprs:
            lone = not e.strings and _kind(e) is not None
            if lone and seen and _SQL_VALUE_POSITION.search(_context(seen)):
                return "concatenation via a variable", False
            seen += e.literal
    return None


_PY_SQL_ATTRS = frozenset(
    {
        "execute",
        "executemany",
        "executescript",
        "raw",
        "read_sql",
        "read_sql_query",
        "exec_driver_sql",
        "text",
        "fetch",
        "fetchrow",
        "fetchval",
        "sql",
        "query",
        "execute_sql",
    }
)
_PY_SQL_FUNCS = frozenset({"text", "RawSQL", "read_sql", "read_sql_query"})


def _py_unwrap(node: ast.AST) -> ast.AST:
    """The string inside ``dedent(...)``, ``cleandoc(...)`` and ``.strip()``-style calls."""
    for _ in range(4):
        if not isinstance(node, ast.Call):
            break
        name = _py_dotted(node.func) or ""
        if (
            len(node.args) == 1
            and not node.keywords
            and name.rsplit(".", 1)[-1]
            in (
                "dedent",
                "cleandoc",
            )
        ):
            node = node.args[0]
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("strip", "lstrip", "rstrip")
            and not node.args
        ):
            node = node.func.value
        else:
            break
    return node


def _py_sql_kind(node: ast.AST, env: _PyEnv, depth: int = 0) -> tuple[str, bool] | None:
    """``(kind, structural_only)`` when ``node`` is SQL built from non-literal values."""
    node = _py_unwrap(node)
    built = _py_built(node, env)
    if built is not None:
        if not _sql_shaped(_py_text(node, env)):
            return None
        return built, _structural_only(_py_contexts(node, env))
    if isinstance(node, ast.Name) and depth < 2:
        values = env.get(node.id) or []
        for v in values:
            inner = _py_sql_kind(v, env, depth + 1)
            if inner is not None:
                kind = (
                    inner[0]
                    if inner[0].endswith("via a variable")
                    else f"{inner[0]} via a variable"
                )
                return kind, inner[1]
        if len(values) > 1 and _sql_shaped(_py_text(values[0], env)):
            added = [v for v in values[1:] if not _py_safe_value(v, env)]
            if added:
                contexts = [
                    c for v in added for c in _py_contexts(v, env, prefix=_py_text(values[0], env))
                ]
                return "concatenation via a variable", _structural_only(contexts)
    return None


def _py_contexts(node: ast.AST, env: _PyEnv, prefix: str = "") -> list[str]:
    """The literal text right before each non-literal value of a string expression."""
    contexts: list[str] = []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _format_contexts(_py_text(node.left, env))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _format_contexts(_py_text(node.func.value, env))
    seen = prefix
    parts = _py_add_parts(node) if isinstance(node, ast.BinOp) else [node]
    for part in parts:
        if isinstance(part, ast.Constant) and isinstance(part.value, str):
            seen += part.value
        elif isinstance(part, ast.JoinedStr):
            for v in part.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    seen += v.value
                elif isinstance(v, ast.FormattedValue) and not _py_safe_value(v.value, env):
                    contexts.append(_context(seen))
        elif not _py_safe_value(part, env):
            contexts.append(_context(seen))
    return contexts


def _py_source(node: ast.AST) -> str:
    """Normalized source of an expression (comments and layout dropped) for evidence."""
    try:
        return ast.unparse(node)
    except (RecursionError, ValueError, AttributeError, TypeError):
        return ""


def _py_binding_nodes(arg: ast.AST, env: _PyEnv) -> list[ast.expr]:
    """The values a name argument was bound to in scope (empty for anything else)."""
    if isinstance(arg, ast.Name):
        return list(env.get(arg.id, ()))[:16]
    return []


def _py_arg_text(arg: ast.AST, bindings: list[ast.expr]) -> str:
    text = _py_source(arg)
    if bindings:
        text = f"{text} = {_py_source(bindings[0])}"
    return text


def _py_extra_where(call: ast.Call, env: _PyEnv) -> tuple[str, ast.AST] | None:
    """Django ``QuerySet.extra(where=[...])``: a fragment with a value compared inline."""
    where = _py_kw(call, "where")
    if not isinstance(where, (ast.List, ast.Tuple)):
        return None
    for elt in where.elts:
        built = _py_built(elt, env)
        if built is not None and any(_SQL_CONDITION.search(c) for c in _py_contexts(elt, env)):
            return built, elt
    return None


def _sql_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    for call, env in _py_scoped_calls(_py_facts(f)):
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr == "extra":
            extra = _py_extra_where(call, env)
            if extra is not None:
                hit = _sql_hit(
                    f,
                    _py_offset(f, call),
                    [_py_range(call)],
                    "extra",
                    extra[0],
                    False,
                    _py_source(extra[1]),
                )
                if hit is not None:
                    yield hit
            continue
        if isinstance(func, ast.Attribute) and func.attr in _PY_SQL_ATTRS:
            name = func.attr
        elif isinstance(func, ast.Name) and func.id in _PY_SQL_FUNCS:
            name = func.id
        else:
            continue
        arg = _py_arg(call, 0, "sql", "query", "statement", "stmt", "operation")
        if arg is None:
            continue
        found = _py_sql_kind(arg, env)
        if found is None:
            continue
        also = _py_binding_nodes(arg, env)
        ranges = [_py_range(call), *(_py_range(n) for n in also)]
        hit = _sql_hit(f, _py_offset(f, call), ranges, name, *found, _py_arg_text(arg, also))
        if hit is not None:
            yield hit


@rule(
    id="security/sql-interpolation",
    severity="error",
    title="SQL built by string interpolation",
    languages=_CODE
    | _CS
    | _SCALA
    | _GROOVY
    | _SWIFT
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "Values interpolated or concatenated into SQL text become part of the statement, so a "
        "crafted value can change what the query does (SQL injection)."
    ),
    hint="Pass values as query parameters (placeholders) or use the query builder.",
    tags={"security", "cwe-89"},
)
def sql_interpolation(ctx: FileContext) -> Iterator[Hit]:
    """SQL-shaped text built from non-literal values reaches an execute or query call.

    Shapes: f-strings, template literals and Kotlin templates with a value,
    ``+`` with a non-literal operand, ``%`` / ``.format()`` / ``String.format``
    / ``fmt.Sprintf`` with a ``%s``-style verb or ``{}`` field (the template
    may be a constant or a variable), ``[...].join()``, either as the call's
    argument or through a variable assigned (or ``+=``-extended, or written
    to a Go ``strings.Builder``) earlier in the same scope; ``dedent`` and
    ``.strip()`` wrappers are looked through. SQL text: a statement (also
    after leading comments), a ``CALL``/``EXEC`` of a procedure, or
    upper-case clause keywords. Sinks: ``execute``/``executemany``/``raw``/
    ``text()``/``read_sql``/asyncpg ``fetch*``/``spark.sql``/BigQuery
    ``query``/peewee ``execute_sql`` and Django ``extra(where=[...])``
    (Python), ``query``/``execute``/``raw``/``prepare``/``*RawUnsafe``/
    Sequelize ``literal`` (JS/TS), ``Exec``/``Query``/``QueryRow``/``Prepare``
    and their ``Context`` forms (Go), ``executeQuery``/``prepareStatement``/
    ``createQuery``/``createNativeQuery``/JdbcTemplate methods (Java/Kotlin),
    also as generic calls (``db.query<Row>(...)``, ``jdbc.<Row>query(...)``).
    Condition fragments with a value compared inline reach TypeORM/knex
    ``where``/``having`` and GORM ``Where``/``Or``/``Not``/``Having``/``Joins``
    and inline ``First``/``Find`` conditions; MyBatis ``${...}`` inside
    ``@Select``/``@Update``/``@Delete``/``@Insert`` (Java).

    New languages: ADO.NET commands, ``CommandText =``, EF Core ``*Raw`` and
    Dapper (C#); the JDBC sinks plus Anorm ``SQL(...)`` (Scala) and
    groovy.sql (Groovy, concatenation only: a GString passed to it is bound);
    ``sqlite3_exec``/GRDB (Swift); sqflite ``raw*``/``execute`` (Dart); PDO,
    mysqli, ``$wpdb`` and Laravel ``DB::``/``*Raw`` (PHP); ActiveRecord
    ``where``/``find_by_sql``/``execute`` and pg/sqlite3 (Ruby); DBI ``do``/
    ``prepare``/``select*`` (Perl); ``exec``/``query`` (Lua); DBI
    ``dbGetQuery``/``dbExecute`` (R); Ecto ``query`` (Elixir);
    ``-Query`` and ``.Query()``/``CommandText`` (PowerShell). Joining by
    ``.`` (PHP, Perl), ``..`` (Lua), ``<>`` (Elixir), ``paste``/``glue`` (R),
    ``-f`` and ``String.Format`` count like ``+`` and ``%``; Perl
    double-quoted strings, Ruby/Elixir ``#{}``, PHP ``$x``/``{$x}``, C#
    ``$"{x}"``, Swift ``\\(x)``, Scala ``s"$x"`` (not ``sql"..."``) count as
    interpolation. Fragment sinks (``where``, ``having``, ``*Raw``) need no
    full statement. Escapers and casts (``quote``, ``esc_sql``, ``(int)``,
    ``intval``, ``$wpdb->table``, ``dbQuoteString``) are safe values.

    Error when a value lands where SQL expects a value (after an operator, a
    quote, ``(``, ``,`` or ``WHERE``/``AND``/``LIKE``/``LIMIT``/``VALUES``/
    ``SET``/``ORDER BY``...); warning when every value is a name or clause the
    program composes (``FROM {table}``, ``"DELETE FROM t " + where``). When
    only the binding changed, the finding is reported there and names the
    sink's line.

    Ignores: parameterised calls (the SQL itself constant), tagged templates
    (``sql`...```, Prisma ``$queryRaw``), query builders, constant strings,
    upper-case constants and numeric casts (``int(x)``) as values, generated
    placeholder lists (``",".join("?" * n)``, names containing
    ``placeholder``), ``%d``-only formatting, text that does not read as SQL,
    fragments whose values are only names (``.where(`${col} = :v`)``), MyBatis
    ``#{...}`` parameters, and ``StringBuilder`` chains.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _sql_python(f, tree)
            return
    yield from _sql_text(f)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/shell-injection --------------------------------------------------------------------


_SHELLS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ash",
        "mksh",
        "cmd",
        "powershell",
        "pwsh",
    }
)
"""Shells by base name: ``/usr/local/bin/bash`` and ``cmd.exe`` count as ``bash`` and ``cmd``."""
_SHELL_FLAG = re.compile(r"\A(?:-[a-z]{0,4}c|/[cC]|-[cC]ommand)\Z")


def _is_shell(program: str) -> bool:
    base = program.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base.removesuffix(".exe") in _SHELLS


_PY_SHELL_ALWAYS = frozenset(
    {
        "os.system",
        "os.popen",
        "commands.getoutput",
        "commands.getstatusoutput",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "asyncio.create_subprocess_shell",
        "platform.popen",
    }
)
_PY_SUBPROCESS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_PY_EXEC_FAMILY = frozenset(
    {
        "asyncio.create_subprocess_exec",
        *(f"os.exec{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
        *(f"os.spawn{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
        "os.posix_spawn",
        "os.posix_spawnp",
        "pty.spawn",
    }
)
"""Calls that run a program from positional arguments: a shell there runs its ``-c`` text."""
_PY_TASK_RUNNERS = frozenset({"run", "sudo", "local"})
"""Fabric/Invoke ``c.run(...)``: the command runs through a shell (built strings only)."""
_PY_BUILT_KINDS = frozenset({"f-string", "concatenation", "%-formatting", ".format()"})
_QUOTED_TEXT = re.compile(
    r"\b(?:shlex\.(?:quote|join)|pipes\.quote|escapeshellarg|shellescape|shell-quote|shellQuote|quote)\s*\("
)


def _py_elements(args: list[ast.expr], env: _PyEnv) -> list[ast.expr]:
    """Positional arguments with list and tuple displays (or a name bound to one) opened."""
    out: list[ast.expr] = []
    for a in args[:64]:
        if isinstance(a, ast.Starred):
            a = a.value
        if isinstance(a, ast.Name):
            values = env.get(a.id) or []
            if len(values) == 1 and isinstance(values[0], (ast.List, ast.Tuple)):
                a = values[0]
        if isinstance(a, (ast.List, ast.Tuple)):
            out.extend(a.elts[:64])
        else:
            out.append(a)
    return out


def _py_shell_seq(elts: list[ast.expr], env: _PyEnv) -> tuple[str, ast.expr] | None:
    """``(kind, command)`` when a shell, ``-c`` and a non-literal command follow each other."""
    for i in range(len(elts) - 2):
        shell, flag = _py_template(elts[i], env), _py_template(elts[i + 1], env)
        if shell and _is_shell(shell) and flag is not None and _SHELL_FLAG.match(flag):
            kind = _py_value_kind(elts[i + 2], env, quote_safe=True)
            if kind is not None:
                return kind, elts[i + 2]
    return None


def _py_shell_list(node: ast.AST, env: _PyEnv) -> str | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    found = _py_shell_seq(list(node.elts), env)
    return None if found is None else found[0]


def _py_truthy(node: ast.AST, env: _PyEnv, depth: int = 0) -> list[ast.expr] | None:
    """The bindings that make ``node`` a true constant (``[]`` for a literal), else ``None``."""
    if isinstance(node, ast.Constant):
        ok = isinstance(node.value, (bool, int, str)) and bool(node.value)
        return [] if ok else None
    if isinstance(node, ast.Name) and depth < 2:
        values = env.get(node.id) or []
        if values and all(_py_truthy(v, env, depth + 1) is not None for v in values):
            return list(values)
    return None


def _py_shell_kw(call: ast.Call, env: _PyEnv) -> list[ast.expr] | None:
    """Bindings behind a true ``shell=`` (keyword, name, ``**{...}``, ``**opts``), else ``None``."""
    shell = _py_kw(call, "shell")
    if shell is not None:
        return _py_truthy(shell, env)
    for kw in call.keywords:
        if kw.arg is not None:
            continue
        value: ast.AST = kw.value
        via: list[ast.expr] = []
        if isinstance(value, ast.Name):
            values = env.get(value.id) or []
            if len(values) != 1:
                continue
            via, value = [values[0]], values[0]
        if isinstance(value, ast.Dict):
            for k, v in zip(value.keys, value.values, strict=False):
                if k is not None and _py_str(k) == "shell":
                    truthy = _py_truthy(v, env)
                    if truthy is not None:
                        return via + truthy
        elif isinstance(value, ast.Call) and _py_dotted(value.func) == "dict":
            v = _py_kw(value, "shell")
            truthy = None if v is None else _py_truthy(v, env)
            if truthy is not None:
                return via + truthy
    return None


def _py_shell_call(
    call: ast.Call, env: _PyEnv, quals: list[str], imports: dict[str, str], runner: bool
) -> tuple[str, str, ast.expr, list[ast.expr]] | None:
    """``(sink name, kind, command, extra bindings)`` of a shell sink call, else ``None``."""
    for qual in quals:
        name = qual.rsplit(".", 1)[-1]
        if qual in _PY_SHELL_ALWAYS:
            cmd = _py_arg(call, 0, "cmd", "command")
            kind = None if cmd is None else _py_value_kind(cmd, env, quote_safe=True)
            return None if kind is None or cmd is None else (name, kind, cmd, [])
        if qual in _PY_SUBPROCESS:
            cmd = _py_arg(call, 0, "args")
            if cmd is None:
                return None
            via = _py_shell_kw(call, env)
            elts = _py_elements([cmd], env)
            if elts == [cmd]:
                kind = None if via is None else _py_value_kind(cmd, env, quote_safe=True)
                return None if kind is None else (name, kind, cmd, via)
            seq = _py_shell_seq(elts, env)
            return None if seq is None else (name, seq[0], seq[1], [])
        if qual in _PY_EXEC_FAMILY:
            seq = _py_shell_seq(_py_elements(list(call.args), env), env)
            return None if seq is None else (name, seq[0], seq[1], [])
    func = call.func
    if not isinstance(func, ast.Attribute) and not (
        runner and quals and quals[0] in ("invoke.run", "invoke.sudo")
    ):
        return None
    if isinstance(func, ast.Attribute):
        receiver = (_py_dotted(func.value) or "").split(".", 1)[0]
        remote = func.attr == "exec_command"
        if not remote and not (
            runner and func.attr in _PY_TASK_RUNNERS and receiver not in imports
        ):
            return None
        name = func.attr
    else:
        name = quals[0].rsplit(".", 1)[-1]
    cmd = _py_arg(call, 0, "command", "cmd")
    kind = None if cmd is None else _py_value_kind(cmd, env, quote_safe=True)
    if cmd is None or kind is None:
        return None
    if kind in _PY_BUILT_KINDS or kind.endswith("via a variable"):
        return name, kind, cmd, []
    return None


def _shell_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_facts(f).imports
    stars = _py_facts(f).stars
    runner = any(q.split(".", 1)[0] in ("fabric", "invoke") for q in imports.values())
    for call, env in _py_scoped_calls(_py_facts(f)):
        quals = _py_quals(call.func, imports, env, stars)
        found = _py_shell_call(call, env, quals, imports, runner)
        if found is None:
            continue
        name, kind, cmd, via = found
        bindings = _py_binding_nodes(cmd, env)
        ranges = [_py_range(call), *(_py_range(n) for n in (*bindings, *via))]
        hit = f.hit(
            _py_offset(f, call),
            ranges,
            f"Shell command built by {kind} reaches {name}()",
            _evidence(name, kind, _py_arg_text(cmd, bindings)),
            name_sink=True,
        )
        if hit is not None:
            yield hit


_SHELL_KINDS = _BUILT | {"variable"}


@dataclass(frozen=True, slots=True)
class _JsModule:
    """How a file binds one Node module: whole-module names and imported members."""

    modules: frozenset[str]
    members: dict[str, str]
    """Local name to the member it stands for (``{ exec: run }`` makes ``run`` -> ``exec``)."""


def _js_module(f: _File, spec: str, word: str) -> _JsModule:
    """Names bound to the module whose specifier matches ``spec`` (a regex of the quoted name).

    Reads ``import * as m``, default imports, ``const m = require(...)``,
    ``{ a, b: c } = require(...)`` and ``import { a as c }``; ``word`` is a
    substring of every such specifier: only the text around it is read.
    """
    modules: set[str] = set()
    members: dict[str, str] = {}
    if word not in f.source:
        return _JsModule(frozenset(), members)
    quoted = r"[\"'`](?:node:)?(?:" + spec + r")[\"'`]"
    whole = re.compile(
        r"\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]{0,63})\s+from\s+" + quoted + r"|"
        r"\bimport\s+([A-Za-z_$][\w$]{0,63})\s*(?:,\s*\{[^{}]{0,400}\}\s*)?from\s+" + quoted + r"|"
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,63})\s*=\s*(?:await\s+)?require\s*\(\s*"
        + quoted
        + r"\s*\)(?!\s*\??\.)"
    )
    picked = re.compile(
        r"\{([^{}]{0,400})\}\s*(?:=\s*(?:await\s+)?require\s*\(\s*"
        + quoted
        + r"|from\s+"
        + quoted
        + r")"
    )
    src = f.source
    pos = src.find(word)
    windows = 0
    while pos >= 0 and windows < 200:
        text = src[max(0, pos - 600) : pos + len(word) + 40]
        pos = src.find(word, pos + 1)
        windows += 1
        for m in whole.finditer(text):
            modules.add(m.group(1) or m.group(2) or m.group(3))
        for m in picked.finditer(text):
            for part in m.group(1).split(","):
                part = part.strip()
                if " as " in part:
                    orig, local = (x.strip() for x in part.split(" as ", 1))
                elif ":" in part:
                    orig, local = (x.strip() for x in part.split(":", 1))
                else:
                    orig = local = part
                if re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", local or ""):
                    members[local] = orig
    return _JsModule(frozenset(modules), members)


_CP_EXEC = frozenset({"exec", "execSync"})
_CP_SPAWN = frozenset({"spawn", "spawnSync", "execFile", "execFileSync"})
_CP_RECEIVERS = ("child_process", "childProcess", "cp", "shell", "shelljs")
_CP_PROMISIFY = re.compile(
    r"\b([A-Za-z_$][\w$]{0,63})\s*=\s*(?:[\w$]{1,32}\s*\.\s*)?promisify\s*\(\s*"
    r"(?:require\s*\(\s*[\"'`](?:node:)?child_process[\"'`]\s*\)\s*\.\s*|"
    r"([A-Za-z_$][\w$]{0,63})\s*\??\.\s*)?([A-Za-z_$][\w$]{0,63})\s*\)"
)
_CP_MEMBER_ALIAS = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,63})\s*=\s*"
    r"(?:require\s*\(\s*[\"'`](?:node:)?child_process[\"'`]\s*\)|([A-Za-z_$][\w$]{0,63}))"
    r"\s*\??\.\s*(exec|execSync|spawn|spawnSync|execFile|execFileSync)\b(?!\s*[(.\w$])"
)


def _child_process_names(f: _File) -> frozenset[str]:
    """Bare names that run ``child_process.exec``/``execSync`` (imported, renamed, promisified)."""
    return _js_shell_names(f)[0]


def _js_shell_names(f: _File) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """``(exec-like names, spawn-like names, module names)`` bound to ``child_process``."""
    if "child_process" not in f.source:
        return frozenset(), frozenset(), frozenset()
    cp = _js_module(f, "child_process", "child_process")
    modules = set(cp.modules)
    execs = {local for local, orig in cp.members.items() if orig in _CP_EXEC}
    spawns = {local for local, orig in cp.members.items() if orig in _CP_SPAWN}
    receivers = modules | set(_CP_RECEIVERS)
    for stmt in f.ctx.statements():
        text = stmt.text
        if len(text) > 2000 or (
            "promisify" not in text and ".exec" not in text and ".spawn" not in text
        ):
            continue
        for m in _CP_PROMISIFY.finditer(text):
            recv, member = m.group(2), m.group(3)
            if (recv is None and "require" in m.group(0)) or recv in receivers:
                if member in _CP_EXEC:
                    execs.add(m.group(1))
            elif recv is None and member in execs:
                execs.add(m.group(1))
        m = _CP_MEMBER_ALIAS.search(text)
        if m and (m.group(2) is None or m.group(2) in receivers):
            (execs if m.group(3) in _CP_EXEC else spawns).add(m.group(1))
    return frozenset(execs), frozenset(spawns), frozenset(modules)


def _alternation(names: frozenset[str] | set[str]) -> str:
    return "|".join(re.escape(n) for n in sorted(names, key=lambda n: (-len(n), n))[:64])


def _shell_sink(f: _File) -> re.Pattern[str]:
    """The shell sinks of this file's language, with the names the file binds them to."""
    if f.lang in _JS:
        execs, spawns, modules = _js_shell_names(f)
        receivers = _alternation({*_CP_RECEIVERS, *modules})
        alts = [
            r"(?<![\w$])(?:" + receivers + r")\s*\??\.\s*(?P<member>exec|execSync)",
            r"\brequire\s*\(\s*(?P<q>[\"'`])[^\"'`\n]{0,40}(?P=q)\s*\)\s*\??\.\s*"
            r"(?P<inline>exec|execSync|spawn|spawnSync|execFile|execFileSync)",
            r"(?<![\w$])(?P<spawn>spawn|spawnSync|execFile|execFileSync)",
        ]
        if execs:
            alts.append(r"(?<![\w$.])(?P<bare>" + _alternation(execs) + r")")
        if spawns - _CP_SPAWN:
            alts.append(r"(?<![\w$.])(?P<spawn2>" + _alternation(spawns - _CP_SPAWN) + r")")
        if "execa" in f.source:
            alts.append(r"(?<![\w$.])(?P<execa>execa|execaSync|execaCommand|execaCommandSync)")
        return re.compile(r"(?:" + "|".join(alts) + r")\s*\(")
    if f.lang == "go":
        aliases = {"exec"}
        for stmt in f.ctx.statements():
            if '"os/exec"' in stmt.text and len(stmt.text) < 4000:
                aliases.update(re.findall(r"\b([A-Za-z_]\w{0,31})\s+\"os/exec\"", stmt.text))
        return re.compile(
            r"(?<![\w.])(?:"
            + _alternation(aliases)
            + r")\.(?P<seq>Command|CommandContext)\s*\(|\bsyscall\.(?P<seq2>Exec)\s*\("
        )
    if f.lang in _JVM:
        runtimes: set[str] = set()
        for stmt in f.ctx.statements():
            if "getRuntime" in stmt.masked:
                runtimes.update(
                    re.findall(
                        r"\b([A-Za-z_$][\w$]{0,63})\s*=\s*Runtime\s*\.\s*getRuntime\s*\(\s*\)",
                        stmt.masked,
                    )
                )
        alts = [
            r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(?P<rt>exec)",
            r"(?<![\w.])(?:new\s+)?(?P<seq>ProcessBuilder)",
        ]
        if runtimes:
            alts.append(r"(?<![\w$.])(?:" + _alternation(runtimes) + r")\s*\.\s*(?P<rt2>exec)")
        if "ProcessBuilder" in f.source:
            alts.append(r"\.\s*(?P<seq2>command)")
        return re.compile(r"(?:" + "|".join(alts) + r")\s*\(")
    return re.compile(
        r"\b(?:(?P<always>os\.system|os\.popen|subprocess\.getoutput|subprocess\.getstatusoutput|"
        r"commands\.getoutput|asyncio\.create_subprocess_shell)|"
        r"(?P<sub>subprocess\.(?:run|call|check_call|check_output|Popen)))\s*\("
    )


def _shell_value(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, list[_Piece]] | None:
    """Kind of a non-literal command value at ``view.code[a:b]`` and the bindings it came from."""
    if _QUOTED_TEXT.search(view.code[a:b]):
        return None
    e = _expr(f, view, a, b)
    kind = _kind(e)
    if kind == "variable":
        if f.lang == "python":
            return None  # no AST: a variable's value is unknown
        pieces = env.lookup(e.rest.strip())
        if pieces:
            exprs = _binding_exprs(f, pieces)
            built = [k for k in map(_kind, exprs) if k is not None]
            if not built:
                return None
            quoted = all(_QUOTED_TEXT.search(f.view(p.stmt).code[p.start : p.end]) for p in pieces)
            return None if quoted else (f"{built[0]} via a variable", pieces)
        return "variable", []
    if kind in _SHELL_KINDS:
        return kind, []
    if kind in _COMPUTED and f.lang in _JS | _GO:
        return kind, []
    return None


def _quoted_names(f: _File, view: _View, env: _Env, e: _Expr) -> bool:
    """Every variable in ``e`` is bound, only to shell-quoted values."""
    concat = _CONCAT_NEW.get(f.lang)
    rest = concat.sub(" + ", e.rest) if concat is not None else e.rest
    names = [n for n in _value_names(rest) if _SIMPLE_PATH.match(n)]
    if not names:
        return False
    for name in names:
        pieces = env.lookup(name.strip())
        if not pieces:
            return False
        for p in pieces:
            pv = f.view(p.stmt)
            if not (
                _QUOTED_TEXT.search(pv.code[p.start : p.end])
                or _QUOTED_NEW.search(pv.text[p.start : p.end])
            ):
                return False
    return True


def _shell_c_kind(f: _File, view: _View, env: _Env, a: int, b: int) -> str | None:
    """Kind of a non-literal command value at ``view.code[a:b]`` (C family, Python text)."""
    found = _shell_value(f, view, env, a, b)
    return None if found is None else found[0]


_LIST_OPEN = re.compile(
    r"\s*(?:\[\]string\s*\{|\[|new\s+String\s*\[\s*\]\s*\{|"
    r"(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|arrayOf|mutableListOf)\s*\()"
)


def _elements(code: str, lo: int, hi: int) -> list[tuple[int, int]]:
    """Top-level arguments in ``code[lo:hi]`` with array and list literals opened."""
    out: list[tuple[int, int]] = []
    for a, b in _split(code, lo, hi)[:64]:
        m = _LIST_OPEN.match(code, a)
        if m and m.end() <= b:
            close = _close(code, m.end() - 1)
            if close is not None and close < b and not code[close + 1 : b].strip():
                out.extend(_split(code, m.end(), close)[:64])
                continue
        out.append((a, b))
    return out


def _literal_at(f: _File, view: _View, env: _Env | None, a: int, b: int) -> str | None:
    """The text of a plain string literal at ``view.code[a:b]`` (or a name bound to one)."""
    base = view.stmt.start
    spans = [s for s in view.strings if a <= s.start - base and s.end - base <= b]
    if len(spans) == 1:
        s = spans[0]
        outside = view.code[a : s.start - base] + view.code[s.end - base : b]
        return f.content(s) if not s.interpolations and not outside.strip() else None
    name = view.code[a:b].strip()
    if spans or env is None or not _SIMPLE_PATH.match(name):
        return None
    pieces = env.lookup(name)
    if not pieces or len(pieces) != 1:
        return None
    p = pieces[0]
    return _literal_at(f, f.view(p.stmt), None, p.start, p.end)


def _shell_flag_arg(
    f: _File, view: _View, lo: int, hi: int, env: _Env | None = None
) -> tuple[int, int] | None:
    """The command after a shell (``sh``, ``/usr/bin/bash``, ``cmd``) and ``-c`` in ``code[lo:hi]``.

    Arguments and the elements of array or list literals among them are read
    as one sequence, so ``spawn("sh", ["-c", cmd])`` and Go
    ``syscall.Exec("/bin/sh", []string{"sh", "-c", cmd}, env)`` count.
    """
    els = _elements(view.code, lo, hi)
    for i in range(len(els) - 2):
        shell = _literal_at(f, view, env, *els[i])
        if shell is None or not _is_shell(shell):
            continue
        flag = _literal_at(f, view, env, *els[i + 1])
        if flag is not None and _SHELL_FLAG.match(flag):
            return els[i + 2]
    return None


_SHELL_OPTION = re.compile(r"[{,]\s*shell\s*(?::\s*(?P<value>[^,}\n]{1,120})|(?=[,}]))")
_FALSY = frozenset({"false", "undefined", "null", "0", "void 0", "''", '""', "``"})


def _shell_option(f: _File, view: _View, env: _Env, lo: int, hi: int) -> list[_Piece] | None:
    """Bindings behind a ``shell:`` option that turns a shell on, else ``None``.

    On: ``true``, a non-empty string (``'/bin/bash'``), a number other than 0,
    or the shorthand ``{ shell }`` for a name bound to one of those. Values
    computed at run time (``process.platform === "win32"``) are not counted.
    """
    for m in _SHELL_OPTION.finditer(view.code, lo, hi):
        value = m.group("value")
        if value is not None:
            if _option_on(f, view, m.start("value"), m.end("value")):
                return []
            continue
        pieces = env.lookup("shell")
        if pieces and len(pieces) == 1:
            p = pieces[0]
            if _option_on(f, f.view(p.stmt), p.start, p.end):
                return pieces
    return None


def _option_on(f: _File, view: _View, a: int, b: int) -> bool:
    code = view.code[a:b].strip()
    if code in _FALSY:
        return False
    if code == "true" or re.fullmatch(r"[1-9]\d{0,8}", code):
        return True
    text = _literal_at(f, view, None, a, b)
    return bool(text)


def _shell_text(f: _File) -> Iterator[Hit]:
    sink = _shell_sink(f)
    if not _may_occur(f, sink, "code") or not _any_statement(f, lambda s: sink.search(s.masked)):
        return
    for stmt, env in _walk(f):
        if not sink.search(stmt.masked):
            continue
        view = f.view(stmt)
        touched = f.touched(stmt)
        for m in sink.finditer(stmt.masked):
            role = next(k for k, v in m.groupdict().items() if v is not None and k != "q")
            name = m.group(role)
            if role == "inline" and "child_process" not in view.text[m.start() : m.end()]:
                continue
            parsed = _call_args(f, view, m.end() - 1, strict=touched)
            if parsed is None:
                continue
            close, args = parsed
            if not args:
                continue
            found = _shell_call(f, view, env, role, name, m.end(), close, args[0])
            if found is None:
                continue
            kind, arg, pieces = found
            extra = [(p.stmt.start_line, p.stmt.end_line) for p in pieces]
            text = view.text[arg[0] : arg[1]]
            bound = [p for p in pieces if p.stmt is not stmt]
            if bound and kind.endswith("via a variable"):
                text = f"{text} = {_binding_text(f, bound)}"
            hit = f.hit(
                stmt.start + m.start(role),
                [(stmt.start_line, stmt.end_line), *extra],
                f"Shell command built by {kind} reaches {name}()",
                _evidence(name, kind, text),
                name_sink=True,
            )
            if hit is not None:
                yield hit
            break


def _shell_call(
    f: _File,
    view: _View,
    env: _Env,
    role: str,
    name: str,
    lo: int,
    close: int,
    target: tuple[int, int],
) -> tuple[str, tuple[int, int], list[_Piece]] | None:
    """``(kind, command range, bindings)`` of one shell sink call, else ``None``."""
    exec_like = role in ("member", "bare", "always", "rt", "rt2") or (
        role == "inline" and name in _CP_EXEC
    )
    if role in ("member", "bare") and re.match(r"\s*[{:]", view.code[close + 1 :]):
        return None  # a method definition
    if role == "sub" and re.search(r"\bshell\s*=\s*True\b", view.code[lo:close]):
        if view.code[target[0] : target[1]].lstrip()[:1] in "[(":
            return None
        exec_like = True
    if not exec_like:
        inner = _shell_flag_arg(f, view, lo, close, env)
        if inner is not None:
            found = _shell_value(f, view, env, *inner)
            return None if found is None else (found[0], inner, found[1])
        if role in ("spawn", "spawn2", "execa", "inline"):
            via = _shell_option(f, view, env, lo, close)
            if via is not None:
                found = _shell_value(f, view, env, *target)
                return None if found is None else (found[0], target, found[1] + via)
        return None
    if role in ("rt", "rt2"):
        inner = _shell_flag_arg(f, view, lo, close, env)
        if inner is not None:
            found = _shell_value(f, view, env, *inner)
            return None if found is None else (found[0], inner, found[1])
        if view.code[target[0] : target[1]].lstrip().startswith("new"):
            return None
    found = _shell_value(f, view, env, *target)
    return None if found is None else (found[0], target, found[1])


# New languages: shell sinks. Each regex ends at the call's ``(`` (or a Groovy
# list's ``[``) with the sink's name in its first matched group. Modes:
# ``first`` - the first argument is a command line for the shell; ``only`` -
# a lone string argument goes to the shell, several are an argument vector
# (Ruby and Perl ``system``); ``flag`` - an argument list running ``sh -c``
# (``nested``: the flag opens a list of its own; ``_shell_flag_arg`` reads the
# elements of list literals either way); ``pair`` - a literal shell and a built
# ``/c``/``-c`` argument (.NET ``Process.Start``).


@dataclass(frozen=True, slots=True)
class _ShellSink:
    regex: re.Pattern[str]
    mode: str


_JVM_SHELL_TEXT = re.compile(
    r"(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(exec)|(?<![\w.])(?:new\s+)?(ProcessBuilder))\s*\("
)
"""The Java shell sinks, for Groovy (Java and Kotlin read theirs from ``_shell_sink``)."""
_SHELL_NEW: dict[str, tuple[_ShellSink, ...]] = {
    "php": (
        _ShellSink(
            re.compile(r"(?<![\w$>:\\])\\?(exec|shell_exec|system|passthru|popen|proc_open)\s*\("),
            "first",
        ),
    ),
    "ruby": (
        _ShellSink(
            re.compile(r"(?:(?<![\w.:@$])|\bKernel\s*\.\s*)(system|exec|spawn)\s*\("), "only"
        ),
        _ShellSink(re.compile(r"\bIO\s*\.\s*(popen)\s*\("), "first"),
        _ShellSink(
            re.compile(
                r"\bOpen3\s*\.\s*(capture2e?|capture3|popen2e?|popen3|pipeline_r|pipeline_w)\s*\("
            ),
            "only",
        ),
    ),
    "perl": (
        _ShellSink(re.compile(r"(?<![\w$>:&@%])(system|exec)\s*\("), "only"),
        _ShellSink(re.compile(r"(?<![\w$>:&@%])(system|exec)[ \t]{1,8}(?=[\"'$`q])"), "bare"),
    ),
    "lua": (
        _ShellSink(re.compile(r"\bos\s*\.\s*(execute)\s*\(|\bio\s*\.\s*(popen)\s*\("), "first"),
    ),
    "r": (_ShellSink(re.compile(r"(?:\bbase::|(?<![\w.:]))(system|system2|shell)\s*\("), "first"),),
    "elixir": (
        _ShellSink(re.compile(r":os\s*\.\s*(cmd)\s*\(|\bSystem\s*\.\s*(shell)\s*\("), "first"),
        _ShellSink(re.compile(r"\bSystem\s*\.\s*(cmd)\s*\("), "nested"),
    ),
    "dart": (_ShellSink(re.compile(r"\bProcess\s*\.\s*(run|start|runSync)\s*\("), "nested"),),
    "csharp": (
        _ShellSink(
            re.compile(r"\bProcess\s*\.\s*(Start)\s*\(|\bnew\s+(ProcessStartInfo)\s*\("), "pair"
        ),
    ),
    "scala": (
        _ShellSink(
            re.compile(
                r"(?:Runtime\s*\.\s*getRuntime(?:\s*\(\s*\))?\s*\.\s*(exec)|"
                r"(?<![\w.])(?:new\s+)?(ProcessBuilder))\s*\("
            ),
            "jvm",
        ),
        _ShellSink(re.compile(r"(?<![\w.])(Seq|List|Process)\s*\("), "flag"),
    ),
    "groovy": (
        _ShellSink(_JVM_SHELL_TEXT, "jvm"),
        _ShellSink(re.compile(r"(?<![\w)\]])(\[)(?=\s*[\"'])"), "groovy-list"),
    ),
    "c": (
        _ShellSink(re.compile(r"(?<![\w.>])(?:std\s*::\s*|::\s*)?(system|popen)\s*\("), "first"),
    ),
}
_SHELL_NEW["cpp"] = _SHELL_NEW["c"]
_SHELL_NEW["objc"] = _SHELL_NEW["c"]
_QUOTED_NEW = re.compile(
    r"\b(?:Shellwords\s*\.\s*(?:escape|join)|shellescape|shelljoin|shell_quote|shQuote|"
    r"escapeshellarg|escapeshellcmd|quotemeta)\b"
)
"""Shell quoting in the new languages (Ruby Shellwords, PHP, R, Perl)."""
_SHELL_PAIR_FLAG = re.compile(r"\A\s*(?:/[cCkK]|-c|-Command|-command)\b")
_C_DECLARATION = re.compile(r"(?<![\w$])(?!return\b|else\b|case\b)[A-Za-z_]\w{0,63}[\s*&]{0,8}\Z")
_SHELL_BACKTICK_LANGS = frozenset({"php", "ruby", "perl"})
_SHELL_ARRAY_OK = frozenset(
    {"popen", "capture2", "capture2e", "capture3", "popen2", "popen2e", "popen3", "spawn"}
)
"""Ruby calls that take an argument array as readily as a command string."""
_RUBY_WORDS = re.compile(r"\s*%[wWiI][^\w\s]")
"""A Ruby word array (``%W[git log #{ref}]``): an argument vector, never a shell line."""


_CPP_C_STR = re.compile(
    r"\s{0,8}([A-Za-z_]\w{0,63})\s{0,4}\.\s{0,4}(?:c_str|data)\s{0,4}\(\s{0,4}\)\s{0,8}"
)
"""``s.c_str()``: the text of the ``std::string`` bound to ``s``."""


def _shell_value_kind(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, list[_Piece]] | None:
    """Kind of a non-literal command value in a new language and the bindings it came from.

    ``None``: a literal, a quoted value or a variable bound only to those.
    """
    code = view.code[a:b]
    if _QUOTED_TEXT.search(code) or _QUOTED_NEW.search(view.text[a:b]):
        return None
    if f.lang == "ruby" and _RUBY_WORDS.match(view.text[a:b]):
        return None
    e = _expr(f, view, a, b)
    kind = _lkind(f, e)
    name = e.rest.strip()
    c_str = _CPP_C_STR.fullmatch(e.rest) if f.lang == "cpp" else None
    if c_str is not None and env.lookup(c_str.group(1)):
        kind, name = "variable", c_str.group(1)  # std::string s = ...; system(s.c_str())
    if kind == "variable":
        pieces = env.lookup(name)
        if pieces and f.lang == "ruby":
            pieces = [
                p for p in pieces if not _RUBY_WORDS.match(f.view(p.stmt).text[p.start : p.end])
            ]
            if not pieces:
                return None
        if pieces:
            built = [k for k in (_lkind(f, x) for x in _binding_exprs(f, pieces)) if k is not None]
            if not built:
                return None
            quoted = all(
                _QUOTED_TEXT.search(f.view(p.stmt).code[p.start : p.end])
                or _QUOTED_NEW.search(f.view(p.stmt).text[p.start : p.end])
                for p in pieces
            )
            return None if quoted else (f"{built[0]} via a variable", pieces)
        return "variable", []
    if kind in _BUILT and _quoted_names(f, view, env, e):
        return None  # every value joined in was quoted when it was bound
    return (kind, []) if kind in _SHELL_KINDS else None


def _bound_text(f: _File, view: _View, a: int, b: int, pieces: list[_Piece]) -> str:
    """A sink argument as written, followed by the binding it came through (for evidence)."""
    text = view.text[a:b]
    bound = [p for p in pieces if p.stmt is not view.stmt]
    return f"{text} = {_binding_text(f, bound)}" if bound else text


def _piece_ranges(stmt: Statement, pieces: list[_Piece]) -> list[tuple[int, int]]:
    """The sink statement's lines, then each binding's: where a hit may be anchored."""
    return [
        (stmt.start_line, stmt.end_line),
        *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
    ]


def _bare_end(code: str, start: int) -> int:
    """End of a call without parentheses (Perl ``system "..."``): ``;``, ``or``, ``||``, ``if``."""
    depth = 0
    for j in range(start, len(code)):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif depth == 0 and (
            c == ";" or re.match(r"\s(?:or|and|if|unless)\b|\|\||&&|//", code[j : j + 8])
        ):
            return j
    return len(code)


def _shell_only_arg(view: _View, args: list[tuple[int, int]]) -> tuple[int, int] | None:
    """The lone command argument, after an env hash and before keyword options (Ruby, Perl)."""
    rest = list(args)
    if rest and view.code[rest[0][0] : rest[0][1]].lstrip().startswith("{"):
        rest = rest[1:]
    while rest and re.match(
        r"\s*(?:\w{1,32}:\s|:\w{1,32}\s*=>)", view.code[rest[-1][0] : rest[-1][1]]
    ):
        rest = rest[:-1]
    return rest[0] if len(rest) == 1 else None


def _safe_bindings(f: _File, pieces: list[_Piece]) -> bool:
    """Is every binding a literal, or every one quoted for the shell?"""
    if all(_lkind(f, x) is None for x in _binding_exprs(f, pieces)):
        return True
    return all(
        _QUOTED_TEXT.search(f.view(p.stmt).code[p.start : p.end])
        or _QUOTED_NEW.search(f.view(p.stmt).text[p.start : p.end])
        for p in pieces
    )


_BACKTICK_HINT = re.compile(r"`|%x|\bqx\b")
"""A backtick, ``%x`` or ``qx`` command may be in the statement (masked code keeps them)."""


def _backtick_hits(f: _File, view: _View, env: _Env) -> Iterator[Hit]:
    """Backtick, ``%x`` and ``qx`` commands with an interpolated value (Ruby, Perl, PHP).

    An interpolated name bound in scope only to literals or quoted values is
    safe; when the command is unchanged and such a binding changed, the
    finding is reported at the binding.
    """
    base = view.stmt.start
    for span in view.strings:
        prefix = f.source[span.start : span.content_start]
        if not (prefix[:1] == "`" or prefix[:2] in ("%x", "qx")):
            continue
        codes = f.interp_codes(span)
        if any(_QUOTED_NEW.search(c) or _QUOTED_TEXT.search(c) for c in codes):
            continue
        pieces: list[_Piece] = []
        unsafe = False
        for code in (c for c in codes if not _interp_safe(f, c)):
            bound = env.lookup(code.strip()) if _SIMPLE_PATH.match(code) else None
            if bound and _safe_bindings(f, bound):
                continue
            unsafe = True
            pieces += bound or []
        if not unsafe:
            continue
        a, b = span.start - base, span.end - base
        hit = f.hit(
            span.start,
            _piece_ranges(view.stmt, pieces),
            "Shell command built by interpolation runs in backticks",
            _evidence("backticks", "interpolation", _bound_text(f, view, a, b, pieces)),
            name_sink=True,
        )
        if hit is not None:
            yield hit
        return


_PS_SHELL_CALL = re.compile(
    r"(?:^|(?<=[&;=|({]))\s*(?:&\s*)?(cmd(?:\.exe)?|bash|sh|powershell(?:\.exe)?|pwsh)\s+"
    r"(?:/[cCkK]|-c|-Command)\s+(?=[\"'@$])",
    re.I,
)
"""``cmd /c`` and friends; ``\\s*(?:&\\s*)?``, not ``\\s*&?\\s*``, which backtracks
quadratically over the long blank runs that masked here-strings leave."""
_PS_START_PROCESS = re.compile(
    r"\bStart-Process\s+(?:-FilePath\s+)?[\"']?(cmd(?:\.exe)?|bash|sh|powershell(?:\.exe)?|"
    r"pwsh)\b[\"']?[^|;\n]{0,200}?-ArgumentList\s+(?=[\"'@$])",
    re.I,
)


def _ps_value(view: _View, j: int) -> tuple[int, int] | None:
    """The PowerShell argument starting at ``j``: a string literal or a ``$variable``."""
    base = view.stmt.start
    span = next((s for s in view.strings if s.start - base == j), None)
    if span is not None:
        return j, span.end - base
    var = re.match(r"\$[\w:.]{1,128}", view.code[j:])
    return (j, j + var.end()) if var else None


def _shell_powershell(f: _File) -> Iterator[Hit]:
    """``cmd /c``, ``bash -c`` or ``Start-Process cmd -ArgumentList`` with a built command."""
    regexes = (_PS_SHELL_CALL, _PS_START_PROCESS)
    for stmt, env in _walk(f):
        if not f.touched(stmt) and not any(r.search(stmt.masked) for r in regexes):
            continue
        view = f.view(stmt)
        for regex in regexes:
            m = regex.search(view.code)
            if m is None:
                continue
            value = _ps_value(view, m.end())
            if value is None:
                continue
            found = _shell_value_kind(f, view, env, *value)
            if (
                regex is _PS_START_PROCESS
                and found is not None
                and not _SHELL_PAIR_FLAG.match(_expr(f, view, *value).literal)
            ):
                found = None
            if found is None:
                continue
            kind, pieces = found
            name = m.group(1)
            hit = f.hit(
                stmt.start + m.start(1),
                _piece_ranges(stmt, pieces),
                f"Shell command built by {kind} reaches {name}",
                _evidence(name, kind, _bound_text(f, view, *value, pieces)),
                name_sink=True,
            )
            if hit is not None:
                yield hit
            break


def _shell_new_target(
    f: _File,
    view: _View,
    env: _Env,
    sink: _ShellSink,
    m: re.Match[str],
    name: str,
    close: int,
    args: list[tuple[int, int]],
) -> tuple[int, int] | None:
    """The command argument of one new-language shell sink call, by the sink's mode."""
    if sink.mode == "first":
        return args[0]
    if sink.mode in ("only", "bare"):
        return _shell_only_arg(view, args)
    if sink.mode in ("flag", "nested"):
        inner = _shell_flag_arg(f, view, m.end(), close, env)
        if (
            inner is None
            and f.lang == "dart"
            and re.search(r"\brunInShell\s*:\s*true\b", view.code[m.end() : close])
        ):
            return args[0]
        return inner
    if sink.mode == "groovy-list":
        if not re.match(r"\s*\.\s*execute\s*\(", view.code[close + 1 :]):
            return None
        return _shell_flag_arg(f, view, m.end(), close, env)
    if sink.mode == "pair":
        if len(args) < 2:
            return None
        base = view.stmt.start
        first = [
            s for s in view.strings if args[0][0] <= s.start - base and s.end - base <= args[0][1]
        ]
        shell = f.content(first[0]).lower().removesuffix(".exe") if first else ""
        second = _expr(f, view, *args[1])
        if shell in _SHELLS and _SHELL_PAIR_FLAG.match(second.literal):
            return args[1]
        return None
    # jvm: Runtime.exec(String) or sh -c in a list
    inner = _shell_flag_arg(f, view, m.end(), close, env)
    if (
        inner is None
        and name == "exec"
        and not view.code[args[0][0] : args[0][1]].lstrip().startswith("new")
    ):
        return args[0]
    return inner


def _shell_new(f: _File) -> Iterator[Hit]:
    sinks = _SHELL_NEW.get(f.lang, ())
    backticks = f.lang in _SHELL_BACKTICK_LANGS
    for stmt, env in _walk(f):
        touched = f.touched(stmt)
        if not touched and not (
            any(s.regex.search(stmt.masked) for s in sinks)
            or (backticks and _BACKTICK_HINT.search(stmt.masked))
        ):
            continue
        view = f.view(stmt)
        found = False
        for sink in sinks:
            for m in sink.regex.finditer(stmt.masked):
                gi = next(i for i in range(1, (m.lastindex or 1) + 1) if m.group(i))
                name = m.group(gi)
                if f.lang in _C_FAMILY and (
                    _C_DECLARATION.search(stmt.masked[: m.start()])
                    or stmt.masked.lstrip().startswith("#")
                ):
                    continue  # a declaration (int system(const char *)) or a macro
                if re.search(r"\b(?:def|function|sub|fun|func)\s*\Z", stmt.masked[: m.start()]):
                    continue
                if sink.mode == "bare":
                    close = _bare_end(view.code, m.end())
                    args = _split(view.code, m.end(), close)
                else:
                    parsed = _call_args(f, view, m.end() - 1, strict=touched)
                    if parsed is None:
                        continue
                    close, args = parsed
                if not args:
                    continue
                target = _shell_new_target(f, view, env, sink, m, name, close, args)
                value = None if target is None else _shell_value_kind(f, view, env, *target)
                if value is None or target is None:
                    continue
                kind, pieces = value
                if kind == "variable" and (sink.mode == "pair" or name in _SHELL_ARRAY_OK):
                    continue  # an unknown variable here is as likely an argument array
                shown = "list" if name == "[" else name
                hit = f.hit(
                    stmt.start + m.start(gi),
                    _piece_ranges(stmt, pieces),
                    f"Shell command built by {kind} reaches {shown}()",
                    _evidence(shown, kind, _bound_text(f, view, *target, pieces)),
                    name_sink=True,
                )
                if hit is not None:
                    yield hit
                    found = True
                break
            if found:
                break
        if not found and backticks:
            yield from _backtick_hits(f, view, env)


@rule(
    id="security/shell-injection",
    severity="error",
    title="Shell command built from non-literal values",
    languages=_CODE
    | _CS
    | _SCALA
    | _GROOVY
    | _C_FAMILY
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "A command line handed to a shell is parsed again, so a value inserted into it can add "
        "arguments or whole commands (command injection)."
    ),
    hint="Pass an argument list without a shell, or quote every value (shlex.quote).",
    tags={"security", "cwe-78"},
)
def shell_injection(ctx: FileContext) -> Iterator[Hit]:
    """A non-literal command line reaches a shell.

    Sinks: ``os.system``, ``os.popen``, ``subprocess.getoutput``,
    ``asyncio.create_subprocess_shell`` and ``subprocess.*(..., shell=...)``
    with a true ``shell`` (a literal, a constant, ``**{"shell": True}``),
    paramiko ``exec_command`` and, in files importing Fabric or Invoke,
    ``c.run``/``c.sudo``/``c.local`` with a built string (Python, also through
    ``import ... as``, ``run = subprocess.run``, ``from m import *``,
    ``__import__``/``importlib``/``getattr``); ``child_process.exec``/
    ``execSync`` under any name it is imported, required, destructured,
    renamed or promisified as, shelljs ``exec``, and ``spawn``/``execFile``/
    execa with a ``shell`` option that turns a shell on (JS/TS);
    ``Runtime.getRuntime().exec(String)`` (also through a variable) (Java/
    Kotlin); and in every language a call that runs a shell (by base name:
    ``sh``, ``/usr/local/bin/bash``, ``cmd``, ``pwsh``) with ``-c`` and a
    non-literal command, in its arguments or an array or list literal among
    them (``spawn("sh", ["-c", cmd])``, ``os.execvp``, ``pty.spawn``,
    ``asyncio.create_subprocess_exec``, Go ``exec.Command`` under any import
    name and ``syscall.Exec``, ``ProcessBuilder``/``pb.command``).
    Non-literal: an f-string or template with a value, concatenation, ``%`` or
    ``.format()`` with a string field (also of a constant template), an array
    joined into a string, a variable, and (JS/TS/Go, and with the Python AST)
    a call result or other computed value. When only the binding of the
    command changed, the finding is reported there and names the sink's line.

    Ignores: literal commands and upper-case constants, argument lists
    without a shell (``subprocess.run(["git", ref])``, ``exec.Command(name,
    arg)``, ``execFile``), values passed through ``shlex.quote``/``shlex.join``,
    ``%d``-only formatting, ``RegExp.prototype.exec``, bare ``exec`` in files
    that do not use ``child_process``, ``shell`` options computed at run time,
    and (without a Python AST) variables.

    New languages: ``exec``/``shell_exec``/``system``/``passthru``/``popen``
    and backticks (PHP); ``system``/``exec``/``spawn``/``Open3.*`` with one
    command string, ``IO.popen``, backticks and ``%x`` (Ruby); ``system``/
    ``exec`` with one command string, backticks and ``qx`` (Perl);
    ``os.execute``/``io.popen`` (Lua); ``system``/``system2``/``shell`` (R);
    ``:os.cmd``/``System.shell`` and ``System.cmd("sh", ["-c", x])``
    (Elixir); ``Process.run('sh', ['-c', x])`` or ``runInShell: true`` (Dart);
    ``Process.Start``/``ProcessStartInfo`` with a shell and a built ``/c``
    argument (C#); the Java sinks, ``Seq("sh", "-c", x)`` (Scala) and
    ``["sh", "-c", x].execute()`` (Groovy); ``system``/``popen`` (C, C++,
    Objective-C). Quoting with ``escapeshellarg``, ``Shellwords.escape``,
    ``shQuote`` or ``shell_quote`` makes a value safe, as does binding a
    name only to literals (also a name interpolated into backticks).
    PowerShell: ``cmd /c``, ``bash -c``,
    ``powershell -Command`` and ``Start-Process cmd -ArgumentList "/c ..."``
    with a built command. PowerShell's
    ``Invoke-Expression`` and Jenkins ``sh`` steps belong to the
    ``powershell`` and ``groovy`` packs; Groovy ``"cmd".execute()`` splits
    on spaces without a shell and is not reported.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _shell_python(f, tree)
            return
    if f.lang in _NEW_LANGS:
        yield from _shell_powershell(f) if f.lang == "powershell" else _shell_new(f)
        if f.incomplete:
            raise PartialCoverage("a call too long to read whole")
        return
    yield from _shell_text(f)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/eval -------------------------------------------------------------------------------


_PY_EVAL = frozenset({"eval", "exec"})
_PY_EVAL_QUALS = {
    "eval": "eval",
    "exec": "exec",
    "builtins.eval": "eval",
    "builtins.exec": "exec",
    "__builtins__.eval": "eval",
    "__builtins__.exec": "exec",
}


def _py_builtin_ref(node: ast.AST) -> bool:
    """``eval``, ``exec`` or ``builtins.eval``: the builtin itself, not a replacement."""
    return (_py_dotted(node) or "") in _PY_EVAL_QUALS


def _py_shadowed(tree: ast.Module, names: frozenset[str]) -> frozenset[str]:
    """Builtin names the module rebinds (defines, imports or assigns at top level).

    Re-binding the builtin itself (``from builtins import exec``,
    ``exec = exec``, ``exec = builtins.eval``) does not count.
    """
    found: set[str] = set()
    for node in tree.body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name in names
        ):
            found.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.ImportFrom) and node.module == "builtins":
                continue
            found.update(a.asname or a.name for a in node.names if (a.asname or a.name) in names)
        elif isinstance(node, ast.Assign) and not _py_builtin_ref(node.value):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name) and t.id in names)
    return frozenset(found)


def _eval_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_facts(f).imports
    shadowed = _py_shadowed(tree, _PY_EVAL)
    for call, env in _py_scoped_calls(_py_facts(f)):
        func = call.func
        name = None
        for qual in _py_quals(func, imports, env):
            if qual in _PY_EVAL_QUALS:
                name = _PY_EVAL_QUALS[qual]
                if isinstance(func, ast.Name) and func.id == qual and qual in shadowed:
                    name = None
                break
        if name is None:
            continue
        arg = _py_arg(call, 0, "source")
        if arg is None:
            continue
        kind = _py_value_kind(arg, env, quote_safe=False)
        if kind is None:
            continue
        bindings = _py_binding_nodes(arg, env)
        hit = f.hit(
            _py_offset(f, call),
            [_py_range(call), *(_py_range(n) for n in bindings)],
            f"{name}() runs code built by {kind}",
            _evidence(name, kind, _py_arg_text(arg, bindings)),
            name_sink=True,
        )
        if hit is not None:
            yield hit


_EVAL_TEXT = {
    "python": re.compile(r"(?<![\w.])(?P<eval>eval|exec)\s*\("),
    "javascript": re.compile(
        r"(?:(?<![\w$.])(?P<eval>eval|(?:new\s+)?Function)"
        r"|(?<![\w$.])(?:globalThis|window|self|global)\s*\??\.\s*(?P<global>eval|Function)"
        r"|\(\s*0\s*,\s*(?P<indirect>eval)\s*\)"
        r"|(?<![\w$.])(?:(?:window|globalThis)\s*\.\s*)?(?P<timer>setTimeout|setInterval)"
        r"|(?<![\w$.])vm\s*\??\.\s*(?P<vm>runInThisContext|runInNewContext|runInContext|"
        r"compileFunction)|\bnew\s+vm\s*\.\s*(?P<vmnew>Script))\s*\("
    ),
}
_EVAL_TEXT["typescript"] = _EVAL_TEXT["javascript"]
_JS_FUNCTION_ARG = re.compile(
    r"\s*(?:async\b\s*)?(?:function\b|\([^()]{0,400}\)\s*(?::[^()=]{1,80})?=>|[A-Za-z_$][\w$]{0,63}\s*=>)"
)
"""A function expression: ``setTimeout(() => reject(new Error(`...${x}`)))`` runs no string."""


def _eval_value(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, list[_Piece]] | None:
    """Kind of a non-literal code value at ``view.code[a:b]`` and the bindings it came from."""
    kind = _kind(_expr(f, view, a, b))
    if kind == "variable":
        if f.lang == "python":
            return None  # no AST: a variable's value is unknown
        pieces = env.lookup(_expr(f, view, a, b).rest.strip())
        if not pieces:
            return "variable", []
        kinds = [k for k in map(_kind, _binding_exprs(f, pieces)) if k is not None]
        if not kinds:
            return None
        return ("variable" if kinds[0] == "variable" else f"{kinds[0]} via a variable"), pieces
    if kind in _BUILT or (kind in _COMPUTED and f.lang in _JS):
        return kind, []
    return None


def _eval_text(f: _File) -> Iterator[Hit]:
    sink = _EVAL_TEXT.get(f.lang)
    if sink is None:
        return
    vm = any(s in f.source for s in ("'vm'", '"vm"', "`vm`", "node:vm"))
    if not _may_occur(f, sink, "code") or not _any_statement(f, lambda s: sink.search(s.masked)):
        return
    for stmt, env in _walk(f):
        if not sink.search(stmt.masked):
            continue
        view = f.view(stmt)
        touched = f.touched(stmt)
        for m in sink.finditer(stmt.masked):
            role = next(k for k, v in m.groupdict().items() if v is not None)
            if role in ("vm", "vmnew") and not vm:
                continue
            before = stmt.masked[: m.start()].rstrip()
            if re.search(r"\b(?:def|function|fun|func|async|get|set|static)\Z", before):
                continue
            parsed = _call_args(f, view, m.end() - 1, strict=touched)
            if parsed is None:
                continue
            close, args = parsed
            if not args or re.match(r"\s*[{:]", view.code[close + 1 :]):
                continue  # a method definition (JS/TS)
            name = m.group(role).replace("new", "").strip()
            a, b = args[-1] if name == "Function" else args[0]
            if f.lang != "python" and _JS_FUNCTION_ARG.match(view.code, a, b):
                continue
            found = _eval_value(f, view, env, a, b)
            if found is None or (role == "timer" and found[0] not in _BUILT):
                continue
            kind, pieces = found
            text = view.text[a:b]
            bound = [p for p in pieces if p.stmt is not stmt]
            if bound:
                text = f"{text} = {_binding_text(f, bound)}"
            label = f"vm.{name}" if role == "vm" else "vm.Script" if role == "vmnew" else name
            hit = f.hit(
                stmt.start + m.start(role),
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                f"{label}() runs code built by {kind}",
                _evidence(label, kind, text),
                weak=role in ("vm", "vmnew"),
                name_sink=True,
            )
            if hit is not None:
                yield hit
            break


# New languages: code-evaluation sinks. ``arg`` picks the code argument:
# ``first``, ``last`` (``create_function``, Groovy ``Eval.x``), ``bare`` (Perl
# ``eval $code`` without parentheses) or ``r-parse`` (R ``eval(parse(text =
# x))``: the ``text`` of the inner call).


@dataclass(frozen=True, slots=True)
class _EvalSink:
    regex: re.Pattern[str]
    arg: str = "first"
    file_has: str = ""


_EVAL_NEW: dict[str, tuple[_EvalSink, ...]] = {
    "php": (
        _EvalSink(re.compile(r"(?<![\w$>:\\])\\?(eval)\s*\(")),
        _EvalSink(re.compile(r"(?<![\w$>:\\])\\?(create_function)\s*\("), "last"),
    ),
    "ruby": (
        _EvalSink(re.compile(r"(?:(?<![\w.:@$])|\bKernel\s*\.\s*|\bbinding\s*\.\s*)(eval)\s*\(")),
        _EvalSink(
            re.compile(r"(?:(?<![\w.:@$])|\.\s*)(instance_eval|class_eval|module_eval)\s*\(")
        ),
    ),
    "perl": (
        _EvalSink(re.compile(r"(?<![\w$>:&@%])(eval)\s*\(")),
        _EvalSink(re.compile(r"(?<![\w$>:&@%])(eval)[ \t]{1,8}(?=[\"'$q])"), "bare"),
    ),
    "lua": (_EvalSink(re.compile(r"(?<![\w.:])(load|loadstring)\s*\(")),),
    "r": (
        _EvalSink(
            re.compile(
                r"(?<![\w.:])(?:base::)?(?:eval|evalq)\s*\(\s*(?:base::)?"
                r"(parse|str2lang|str2expression)\s*\("
            ),
            "r-parse",
        ),
    ),
    "elixir": (_EvalSink(re.compile(r"\bCode\s*\.\s*(eval_string|compile_string)\s*\(")),),
    "groovy": (
        _EvalSink(re.compile(r"\bEval\s*\.\s*(me|x|xy|xyz)\s*\("), "last"),
        _EvalSink(re.compile(r"(?<![\w.])(evaluate)\s*\(")),
        _EvalSink(re.compile(r"\.\s*(evaluate|parse)\s*\("), file_has="GroovyShell"),
    ),
    "powershell": (
        _EvalSink(
            re.compile(
                r"\[\s*(?:System\.Management\.Automation\.)?ScriptBlock\s*\]\s*::\s*(Create)\s*\(|"
                r"\$ExecutionContext\s*\.\s*InvokeCommand\s*\.\s*(InvokeScript|NewScriptBlock)\s*\(",
                re.I,
            )
        ),
    ),
    "csharp": (
        _EvalSink(re.compile(r"\bCSharpScript\s*\.\s*(EvaluateAsync|RunAsync|Create)\s*\(")),
    ),
}
_EVAL_METAPROGRAMMING = frozenset({"perl", "powershell"})
"""String ``eval`` (Perl) and ``[ScriptBlock]::Create`` (PowerShell) are how these languages
generate code, load modules and ship code to runspaces; on the real-code corpora every hit was
such a template, so they are warnings."""
_RUBY_CODE_TEMPLATES = frozenset({"instance_eval", "class_eval", "module_eval"})
"""Ruby metaprogramming with a code string: a warning (bare ``eval`` stays an error)."""


def _eval_new(f: _File) -> Iterator[Hit]:
    sinks = tuple(s for s in _EVAL_NEW.get(f.lang, ()) if not s.file_has or s.file_has in f.source)
    for stmt, env in _walk(f):
        touched = f.touched(stmt)
        if not touched and not any(s.regex.search(stmt.masked) for s in sinks):
            continue
        view = f.view(stmt)
        done = False
        for sink in sinks:
            for m in sink.regex.finditer(stmt.masked):
                gi = next(i for i in range(1, (m.lastindex or 1) + 1) if m.group(i))
                name = m.group(gi)
                if re.search(r"\b(?:def|function|sub|fun|func)\s*\Z", stmt.masked[: m.start()]):
                    continue
                if sink.arg == "bare":
                    args = _split(view.code, m.end(), _bare_end(view.code, m.end()))
                else:
                    parsed = _call_args(f, view, m.end() - 1, strict=touched)
                    if parsed is None:
                        continue
                    args = parsed[1]
                if sink.arg == "r-parse":
                    named = [r for r in args if re.match(r"\s*text\s*=", view.code[r[0] : r[1]])]
                    pick = named[0] if named else (args[0] if name != "parse" and args else None)
                    if pick is None:
                        continue
                    eq = view.code.find("=", pick[0], pick[1]) if named else -1
                    a, b = (eq + 1, pick[1]) if eq >= 0 else pick
                elif not args:
                    continue
                else:
                    a, b = args[-1] if sink.arg == "last" else args[0]
                if view.code[a:b].lstrip().startswith("{"):
                    continue  # Perl eval { ... }: a block, not a string
                e = _expr(f, view, a, b)
                kind = _lkind(f, e)
                pieces: list[_Piece] = []
                if kind == "variable":
                    pieces = env.lookup(e.rest.strip()) or []
                    if pieces and all(_lkind(f, x) is None for x in _binding_exprs(f, pieces)):
                        continue
                elif kind not in _BUILT:
                    continue
                weak = (
                    f.lang in _EVAL_METAPROGRAMMING
                    or name in _RUBY_CODE_TEMPLATES
                    or (f.lang == "lua" and len(args) >= 4)  # load(code, name, mode, env)
                )
                hit = f.hit(
                    stmt.start + m.start(gi),
                    _piece_ranges(stmt, pieces),
                    f"{name}() runs code built by {kind}",
                    _evidence(name, kind, _bound_text(f, view, a, b, pieces)),
                    weak=weak,
                    name_sink=True,
                )
                if hit is not None:
                    yield hit
                    done = True
                break
            if done:
                break


_EVAL_JVM: tuple[tuple[tuple[str, ...], re.Pattern[str], int], ...] = (
    (
        ("ExpressionParser", "org.springframework.expression"),
        re.compile(r"\.\s*(?:parseExpression|parseRaw)\s*\("),
        1,
    ),
    ((), re.compile(r"(?<![\w.])Ognl\s*\.\s*(?:getValue|setValue|parseExpression)\s*\("), 1),
    (
        (),
        re.compile(
            r"(?<![\w.])MVEL\s*\.\s*(?:eval|evalToString|evalToBoolean|compileExpression)\s*\("
        ),
        1,
    ),
    (("ScriptEngine",), re.compile(r"\.\s*eval\s*\("), 1),
    (("GroovyShell",), re.compile(r"(?<!elocity)\.\s*evaluate\s*\("), 3),
)
"""JVM expression and script engines: ``(file needles, sink, most arguments)``.

The argument limit keeps Velocity's four-argument ``evaluate`` with
``security/template-injection``, which owns it."""


def _eval_jvm(f: _File) -> Iterator[Hit]:
    sinks = tuple(
        (regex, _max_args(limit, _pos(0)))
        for needles, regex, limit in _EVAL_JVM
        if not needles or any(n in f.source for n in needles)
    )
    if sinks:
        yield from _code_hits(
            f, _call_sinks(sinks), _prefilter(sinks), "{label}() evaluates {what}"
        )


def _max_args(count: int, pick: _Pick) -> _Pick:
    def wrapped(
        view: _View, lo: int, hi: int, args: list[tuple[int, int]]
    ) -> tuple[int, int] | None:
        if len(args) > count and count > 1:
            return None
        return pick(view, lo, hi, args)

    return wrapped


@rule(
    id="security/eval",
    severity="error",
    title="eval of a non-literal value",
    languages=_PY | _JS | _JVM | _CS | _GROOVY | _PHP | _RUBY | _PERL | _LUA | _R | _ELIXIR | _PS,
    rationale="Code built from data and then evaluated runs whatever that data says.",
    hint="Parse the data instead (json.loads, ast.literal_eval, a lookup table).",
    tags={"security", "cwe-95"},
)
def eval_(ctx: FileContext) -> Iterator[Hit]:
    """The builtin ``eval``/``exec`` (Python) or ``eval``/``Function`` (JS/TS) gets a non-literal.

    Python: ``eval``/``exec`` called by name, as ``builtins.eval``, through
    ``getattr(builtins, "eval")``, ``from builtins import exec`` or a name
    bound to the builtin (``evaluate = eval``). JS/TS: ``eval``,
    ``Function``/``new Function`` (the body argument), ``globalThis.eval``/
    ``window.eval``, the indirect ``(0, eval)(...)``, and
    ``setTimeout``/``setInterval`` with a built string; Node ``vm``
    (``runInThisContext``, ``runInNewContext``, ``new vm.Script``...) is a
    warning, since it is not a sandbox but is often used as one on purpose.
    Non-literal: built strings, variables (unless every assignment in scope
    is a literal) and, in JS/TS and with the Python AST, call results and
    other computed values (``eval(atob(p))``, ``eval(code as string)``).
    When only the binding changed, the finding is reported there and names
    the sink's line.

    Ignores: ``ast.literal_eval``, other attribute calls (``model.eval()``,
    ``engine.eval``), literal and upper-case constant arguments, variables
    whose every assignment in scope is a literal, method definitions named
    ``eval``, ``setTimeout`` with a function, and modules that define or
    import their own ``eval``/``exec``. Without a Python AST, variables are
    not reported.

    Java/Kotlin: SpEL ``parseExpression``/``parseRaw`` (in files that use an
    ``ExpressionParser``), OGNL ``Ognl.getValue|setValue|parseExpression``,
    MVEL ``MVEL.eval|compileExpression``, ``ScriptEngine.eval`` and
    ``GroovyShell.evaluate``: an error for a request value or a string built
    from a non-literal (directly or through a variable), a warning for any
    other variable with no literal binding in scope; literals, constants and
    call results are not reported. Velocity ``evaluate`` belongs to
    ``security/template-injection``.

    New languages: ``eval``/``create_function`` (PHP); ``eval``,
    ``instance_eval``/``class_eval``/``module_eval`` with a string (Ruby);
    string ``eval`` (Perl, warning: ``eval { ... }`` blocks are fine);
    ``load``/``loadstring`` (Lua; a warning when ``load`` gets its own
    environment, a sandbox);
    ``eval(parse(text = x))``/``str2lang`` (R); ``Code.eval_string``/
    ``compile_string`` (Elixir); ``Eval.me``/``x``, ``evaluate`` and
    ``GroovyShell`` (Groovy); ``[ScriptBlock]::Create`` and
    ``InvokeScript`` (PowerShell, warning; ``Invoke-Expression`` is the
    ``powershell`` pack's); ``CSharpScript.EvaluateAsync`` (C#). Ruby
    ``class_eval``/``module_eval``/``instance_eval`` with a built string are
    warnings (metaprogramming); heredoc method templates (``class_eval
    <<~RUBY``) and blocks are not reported. PHP ``var_export`` output is a
    literal.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _eval_python(f, tree)
            return
    if f.lang in _NEW_LANGS:
        yield from _eval_new(f)
    elif f.lang in _JVM:
        yield from _eval_jvm(f)
    else:
        yield from _eval_text(f)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/unsafe-deserialization -------------------------------------------------------------


def _py_import_alts(nodes: Iterable[ast.AST]) -> dict[str, frozenset[str]]:
    """Local name to every qualified name an import binds it to (``try``/``except`` imports);
    ``nodes`` is the module's walk."""
    names: dict[str, set[str]] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    names.setdefault(a.asname, set()).add(a.name)
                else:
                    top = a.name.split(".", 1)[0]
                    names.setdefault(top, set()).add(top)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names.setdefault(a.asname or a.name, set()).add(f"{node.module}.{a.name}")
    return {k: frozenset(v) for k, v in names.items()}


class _PyModule(dict[str, ast.expr]):
    """Module constants, plus the values of assignments that run unconditionally."""

    straight: frozenset[int] = frozenset()


def _py_module_values(tree: ast.Module, nodes: Iterable[ast.AST]) -> _PyModule:
    """Module-level names bound once by a plain assignment and never rebound or shadowed.

    ``straight`` holds the value nodes of assignments made directly in a
    module or function body (not under ``if``, ``try``, loops or ``with``):
    only those are trusted when a scope binding is followed. ``nodes`` is the
    tree's walk.
    """
    stores: dict[str, int] = {}
    params: set[str] = set()
    straight: set[int] = set()
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            stores[node.id] = stores.get(node.id, 0) + 1
        elif isinstance(node, ast.arg):
            params.add(node.arg)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            params.update(node.names)
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            for stmt in node.body:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                    straight.add(id(stmt.value))
    out = _PyModule()
    out.straight = frozenset(straight)
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name) and stores.get(target.id) == 1 and target.id not in params:
            out[target.id] = value
    return out


def _py_values(
    node: ast.AST, env: _PyEnv | None, module: dict[str, ast.expr], depth: int = 0
) -> list[ast.AST]:
    """What a name holds: its scope binding if made unconditionally, else a module constant.

    Returns ``[node]`` when the name cannot be followed (a parameter, a
    binding made under a branch or loop, or anything not a name).
    """
    if isinstance(node, ast.Name) and depth < 3:
        values = env.get(node.id) if env is not None else None
        straight = getattr(module, "straight", None)
        if values and straight is not None and not all(id(v) in straight for v in values):
            return [node]
        if not values and node.id in module:
            values = [module[node.id]]
        if values:
            out: list[ast.AST] = []
            for v in values[:8]:
                out.extend(_py_values(v, None, module, depth + 1))
            return out
    return [node]


def _py_is_false(node: ast.AST, env: _PyEnv | None, module: dict[str, ast.expr]) -> bool:
    values = _py_values(node, env, module)
    return all(_py_is_const(v, False) for v in values)


_PY_UNPICKLE = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "pickle.Unpickler",
        "cPickle.load",
        "cPickle.loads",
        "cPickle.Unpickler",
        "_pickle.load",
        "_pickle.loads",
        "_pickle.Unpickler",
        "marshal.load",
        "marshal.loads",
        "yaml.unsafe_load",
        "yaml.unsafe_load_all",
    }
)
_PY_WEAK_DESER = frozenset(
    {
        "dill.load",
        "dill.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "joblib.load",
        "pandas.read_pickle",
        "torch.load",
        "shelve.open",
        "jsonpickle.decode",
        "jsonpickle.loads",
    }
)
_YAML_SAFE = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_YAML_UNSAFE = frozenset({"Loader", "UnsafeLoader", "CLoader", "CUnsafeLoader"})


def _py_roundtrip(arg: ast.AST | None) -> bool:
    if isinstance(arg, ast.Constant):
        return True
    if isinstance(arg, ast.Call):
        name = _py_dotted(arg.func) or ""
        return name.endswith(("dumps", "dump"))
    return False


def _yaml_loader_names(
    node: ast.AST,
    alts: dict[str, frozenset[str]],
    env: _PyEnv | None,
    module: dict[str, ast.expr],
    depth: int = 0,
) -> set[str] | None:
    """Class names a ``Loader=`` value may stand for; ``None`` when it cannot be told."""
    if depth > 4:
        return None
    if isinstance(node, ast.Attribute):
        return {node.attr}
    if isinstance(node, ast.Call) and _py_dotted(node.func) == "getattr" and len(node.args) >= 2:
        attr = _py_str(node.args[1])
        if attr is None:
            return None
        names = {attr}
        if len(node.args) >= 3:
            other = _yaml_loader_names(node.args[2], alts, env, module, depth + 1)
            if other is None:
                return None
            names |= other
        return names
    if isinstance(node, ast.Name):
        values = _py_values(node, env, module)
        if values != [node]:
            out: set[str] = set()
            for v in values:
                names = _yaml_loader_names(v, alts, None, module, depth + 1)
                if names is None:
                    return None
                out |= names
            return out
        if node.id in alts:
            return {q.rsplit(".", 1)[-1] for q in alts[node.id]}
        return {node.id}
    return None


def _ruamel_unsafe(call: ast.Call, qual: str) -> bool:
    if not (qual == "ruamel.yaml.YAML" or qual.endswith("ruamel.yaml.YAML")):
        return False
    typ = _py_kw(call, "typ")
    values = typ.elts if isinstance(typ, (ast.List, ast.Tuple)) else [typ]
    return any(_py_str(v) == "unsafe" for v in values if v is not None)


_DESER_PY_NEEDLES = (
    "pickle",
    "Pickle",
    "marshal",
    "yaml",
    "keras",
    "torch",
    "dill",
    "joblib",
    "shelve",
    "allow_dangerous_deserialization",
    "secrets_from_env",
)
"""Prefilter of :func:`_deser_python`: every finding's callee or keyword holds one of these
(``pickle`` also stands for ``cloudpickle``, ``jsonpickle``, ``read_pickle`` and
``allow_pickle``, ``Pickle`` for ``cPickle``, ``yaml`` for PyYAML and ruamel)."""


def _deser_py_may_hit(f: _File) -> bool:
    return _py_facts(f).mentions(*_DESER_PY_NEEDLES)


def _deser_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _deser_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    alts = _py_facts(f).alts
    module = _py_facts(f).module
    for node, env in _py_scoped_calls(_py_facts(f)):
        if not _py_touches(f, node):
            continue
        qual = _py_qual(node.func, imports) or ""
        hit: Hit | None
        if qual in _PY_UNPICKLE:
            if _py_roundtrip(_py_arg(node, 0, "file", "data", "stream")):
                continue
            hit = _py_hit(f, node, f"{qual}() can run code while it reads untrusted data", qual)
        elif qual in ("yaml.load", "yaml.load_all"):
            loader = _py_arg(node, 1, "Loader")
            names = {"Loader"} if loader is None else _yaml_loader_names(loader, alts, env, module)
            if names is None:
                continue
            if names & _YAML_UNSAFE:
                hit = _py_hit(
                    f, node, f"{qual}() without a safe loader can construct any object", qual
                )
            elif "FullLoader" in names:
                hit = _py_hit(
                    f, node, f"{qual}() with FullLoader constructs Python objects", qual, weak=True
                )
            else:
                continue
        elif qual in ("yaml.full_load", "yaml.full_load_all"):
            hit = _py_hit(f, node, f"{qual}() constructs Python objects", qual, weak=True)
        elif _ruamel_unsafe(node, qual):
            hit = _py_hit(
                f, node, "ruamel YAML(typ='unsafe') constructs any Python object", "ruamel unsafe"
            )
        elif "keras" in qual and qual.endswith("load_model"):
            safe_mode = _py_kw(node, "safe_mode")
            if safe_mode is None or not _py_is_false(safe_mode, env, module):
                continue
            hit = _py_hit(
                f, node, "load_model(safe_mode=False) runs Lambda-layer code", "keras unsafe"
            )
        elif "keras" in qual and qual.endswith("enable_unsafe_deserialization"):
            hit = _py_hit(
                f, node, "Keras unsafe deserialization turned on for the process", "keras unsafe"
            )
        elif qual == "torch.load" and (
            (w := _py_kw(node, "weights_only")) is not None and _py_is_false(w, env, module)
        ):
            hit = _py_hit(f, node, "torch.load(weights_only=False) unpickles its input", qual)
        elif qual in _PY_WEAK_DESER or (
            qual == "numpy.load" and _py_is_const(_py_kw(node, "allow_pickle"), True)
        ):
            if qual == "torch.load" and _py_is_const(_py_kw(node, "weights_only"), True):
                continue
            hit = _py_hit(f, node, f"{qual}() unpickles its input", qual, weak=True)
        elif _py_is_const(_py_kw(node, "allow_dangerous_deserialization"), True):
            hit = _py_hit(
                f,
                node,
                "Index loaded with allow_dangerous_deserialization=True unpickles its file",
                "allow_dangerous_deserialization",
                weak=True,
            )
        elif (
            qual.startswith(("langchain_core.load.", "langchain.load."))
            and qual.rsplit(".", 1)[-1] in ("load", "loads")
            and _py_is_const(_py_kw(node, "secrets_from_env"), True)
        ):
            hit = _py_hit(
                f,
                node,
                "LangChain load with secrets_from_env=True lets the data read environment secrets",
                "langchain secrets_from_env",
                weak=True,
            )
        else:
            continue
        if hit is not None:
            yield hit


_DESER_PATS = (
    _Pat(
        _PY,
        re.compile(
            r"\b(?:c?[Pp]ickle|_pickle|marshal)\.(?:loads?|Unpickler)\s*\(|\byaml\.unsafe_load(?:_all)?\s*\("
        ),
        "Deserializer that can run code while it reads untrusted data",
        unless=re.compile(r"\bdumps?\s*\("),
    ),
    _Pat(
        _PY,
        re.compile(r"\byaml\.load(?:_all)?\s*\("),
        "yaml.load() without a safe loader can construct any object",
        unless=re.compile(
            r"Loader\s*=\s*(?:yaml\.)?(?!(?:C?Unsafe)?C?Loader\b)\w|SafeLoader|BaseLoader"
        ),
    ),
    _Pat(
        frozenset({"java"}),
        re.compile(r"\bnew\s+ObjectInputStream\s*\("),
        "ObjectInputStream deserializes any class on the classpath",
        unless=re.compile(r"\bnew\s+ObjectInputStream\s*\([^;]{0,400}\)\s*\{"),
        file_lacks=("ObjectInputFilter", "setObjectInputFilter"),
    ),
    _Pat(
        frozenset({"kotlin"}),
        re.compile(r"(?<![\w.:])(?<!:\s)ObjectInputStream\s*\("),
        "ObjectInputStream deserializes any class on the classpath",
        unless=re.compile(r"\bclass\b|:\s*ObjectInputStream\s*\(|\bobject\s*:"),
        file_lacks=("ObjectInputFilter", "setObjectInputFilter"),
        check=_not_import,
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\.\s*enableDefaultTyping(?:AsProperty)?\s*\(|\.\s*activateDefaultTyping(?:AsProperty)?\s*\([^;]{0,400}?\bLaissezFaireSubTypeValidator\b"
        ),
        "Jackson default typing lets the JSON name any class to build",
    ),
    _Pat(
        _JS,
        re.compile(r"\bload(?:All)?\s*\([^;]{0,400}?\bDEFAULT_FULL_SCHEMA\b"),
        "js-yaml load with the full schema can build functions from the document",
    ),
    _Pat(
        _PY,
        re.compile(r"\btorch\.load\s*\([^;]{0,400}?\bweights_only\s*=\s*False\b"),
        "torch.load(weights_only=False) unpickles its input",
    ),
    _Pat(
        _PY,
        re.compile(r"\bload_model\s*\([^;]{0,400}?\bsafe_mode\s*=\s*False\b"),
        "load_model(safe_mode=False) runs Lambda-layer code",
        file_has=("keras",),
    ),
)

_WEAK_DESER_PATS = (
    _Pat(
        _JVM_ALL,
        re.compile(r"\bnew\s+XMLDecoder\s*\(|(?<![\w.])XMLDecoder\s*\(|\.fromXML\s*\("),
        "XMLDecoder and XStream build arbitrary objects",
        check=_not_import,
        weak=True,
    ),
    _Pat(
        _JS,
        re.compile(r"(?<![\w$.])unserialize\s*\(|\bserialize\s*\.\s*unserialize\s*\("),
        "node-serialize unserialize() evaluates functions in its input",
        file_has=("node-serialize",),
        weak=True,
    ),
    _Pat(
        _PY,
        re.compile(
            r"\b(?:dill|cloudpickle|jsonpickle)\.(?:loads?|decode)\s*\(|\b(?:joblib|torch)\.load\s*\(|\bpd\.read_pickle\s*\(|\bshelve\.open\s*\("
        ),
        "Loader that unpickles its input",
        unless=re.compile(r"\bweights_only\s*=\s*(?:False|True)\b"),
        weak=True,
    ),
    _Pat(
        _PY,
        re.compile(
            r"\byaml\.full_load(?:_all)?\s*\(|\ballow_dangerous_deserialization\s*=\s*True\b"
        ),
        "Loader that constructs Python objects or unpickles its input",
        weak=True,
    ),
    _Pat(
        _JVM,
        re.compile(r"\.\s*activateDefaultTyping(?:AsProperty)?\s*\("),
        "Jackson default typing lets the JSON name classes; check the validator",
        unless=re.compile(r"\bLaissezFaireSubTypeValidator\b"),
        weak=True,
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\bJsonTypeInfo\s*\.\s*Id\s*\.\s*(?:MINIMAL_)?CLASS\b|\buse\s*=\s*Id\s*\.\s*(?:MINIMAL_)?CLASS\b"
        ),
        "@JsonTypeInfo with a class id lets the JSON name the class to build",
        check=_not_import,
        weak=True,
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\.\s*setRegistrationRequired\s*\(\s*false\s*\)|\bisRegistrationRequired\s*=\s*false\b"
        ),
        "Kryo without required registration builds any class named in the data",
        weak=True,
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\bnew\s+(?:Hessian2?Input|BurlapInput)\s*\(|(?<![\w.])(?:Hessian2?Input|BurlapInput)\s*\("
        ),
        "Hessian and Burlap build any class named in the data",
        unless=re.compile(r"\bclass\b"),
        check=_not_import,
        weak=True,
    ),
    _Pat(
        _JVM,
        re.compile(r"\bnew\s+Yaml\s*\(\s*\)|(?<![\w.])Yaml\s*\(\s*\)"),
        "SnakeYAML Yaml() without SafeConstructor can build classes named by tags",
        file_lacks=("SafeConstructor",),
        check=_not_import,
        weak=True,
    ),
)


# New languages: deserializers that build arbitrary objects.


def _arg_built(index: int) -> Callable[[_File, _View, re.Match[str]], bool]:
    """The call's argument ``index`` is not a literal (in the language's own syntax)."""

    def check(f: _File, view: _View, m: re.Match[str]) -> bool:
        parsed = _call_args(f, view, m.end() - 1)
        if parsed is None or len(parsed[1]) <= index:
            return False
        a, b = parsed[1][index]
        return _lkind(f, _expr(f, view, a, b)) is not None

    return check


def _binary_to_term_unsafe(f: _File, view: _View, m: re.Match[str]) -> bool:
    """No options, or a literal option list without ``:safe`` (options in a variable: unknown)."""
    parsed = _call_args(f, view, m.end() - 1)
    if parsed is None:
        return False
    args = parsed[1]
    return len(args) < 2 or view.code[args[1][0] : args[1][1]].lstrip().startswith("[")


_PHP_INPUT = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$HTTP_(?:GET|POST|COOKIE)_VARS\b|php://input"
)
_PHP_ALLOWED_CLASSES = re.compile(r"[\"']allowed_classes[\"']\s*=>\s*(?:false|\[)", re.I)

_DESER_NEW = (
    # C#
    _Pat(
        _CS,
        re.compile(
            r"\bnew\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|"
            r"ObjectStateFormatter)\s*\("
        ),
        "BinaryFormatter-style serializers construct any type the data names",
    ),
    _Pat(
        _CS,
        re.compile(r"\bnew\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver\b"),
        "JavaScriptSerializer with SimpleTypeResolver constructs any type the data names",
    ),
    _Pat(
        _CS,
        re.compile(r"\bTypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b"),
        "Json.NET TypeNameHandling lets the data choose which type to construct",
        weak=True,
    ),
    # Scala, Groovy: as Java
    _Pat(
        _SCALA | _GROOVY,
        re.compile(r"\bnew\s+ObjectInputStream\s*\("),
        "ObjectInputStream deserializes any class on the classpath",
        unless=re.compile(r"\bnew\s+ObjectInputStream\s*\([^;]{0,400}\)\s*\{"),
        file_lacks=("ObjectInputFilter", "setObjectInputFilter", "resolveClass"),
    ),
    # PHP
    _Pat(
        _PHP,
        re.compile(r"(?<![\w$>:\\])\\?unserialize\s*\("),
        "unserialize() of request data can instantiate any class",
        requires=_PHP_INPUT,
        unless=_PHP_ALLOWED_CLASSES,
    ),
    _Pat(
        _PHP,
        re.compile(r"(?<![\w$>:\\])\\?unserialize\s*\("),
        "unserialize() without allowed_classes can instantiate any class",
        unless=re.compile(_PHP_INPUT.pattern + "|" + _PHP_ALLOWED_CLASSES.pattern, re.I),
        check=_arg_built(0),
        weak=True,
    ),
    # Ruby
    _Pat(
        _RUBY,
        re.compile(r"\bMarshal\s*\.\s*(?:load|restore)\s*\("),
        "Marshal.load can instantiate any class and run code while it reads",
        unless=re.compile(r"\bMarshal\s*\.\s*dump\s*\("),
    ),
    _Pat(
        _RUBY,
        re.compile(r"\b(?:YAML|Psych)\s*\.\s*(?:unsafe_load|unsafe_load_file)\s*\("),
        "YAML.unsafe_load constructs any Ruby object",
    ),
    _Pat(
        _RUBY,
        re.compile(r"\b(?:YAML|Psych)\s*\.\s*(?:load|load_file|load_stream)\s*\("),
        "YAML.load constructs arbitrary Ruby objects before Psych 4",
        unless=re.compile(r"\bpermitted_classes\s*:|\bsafe_load\b"),
        weak=True,
    ),
    # Elixir
    _Pat(
        _ELIXIR,
        re.compile(r":erlang\s*\.\s*binary_to_term\s*\("),
        "binary_to_term without [:safe] creates atoms and functions from the data",
        unless=re.compile(r"\[\s*:safe\s*\]"),
        check=_binary_to_term_unsafe,
    ),
    # Swift, Objective-C
    _Pat(
        _SWIFT | _OBJC,
        re.compile(r"\bunarchive(?:TopLevel)?Object(?:WithData|WithFile)?\s*[(:]"),
        "NSKeyedUnarchiver without secure coding decodes any class",
        weak=True,
    ),
)


@rule(
    id="security/unsafe-deserialization",
    severity="error",
    title="Unsafe deserialization",
    languages=_CODE | _CS | _SCALA | _GROOVY | _SWIFT | _OBJC | _PHP | _RUBY | _ELIXIR,
    rationale=(
        "Formats that rebuild arbitrary objects (pickle, marshal, full YAML tags, Java "
        "serialization) run code chosen by whoever wrote the data."
    ),
    hint="Use a data-only format (JSON, yaml.safe_load) or restrict the classes that may load.",
    tags={"security", "cwe-502"},
)
def unsafe_deserialization(ctx: FileContext) -> Iterator[Hit]:
    """Deserializers that can construct arbitrary objects.

    Error: ``pickle``/``cPickle``/``_pickle``/``marshal`` ``load``/``loads``/
    ``Unpickler``, ``yaml.unsafe_load`` and ``yaml.load``/``load_all`` with no
    loader or an unsafe one (``Loader``, ``UnsafeLoader``, ``CLoader``; the
    loader is followed through import aliases, variables, module constants
    and ``getattr(yaml, ..., default)``), ruamel ``YAML(typ='unsafe')``,
    Keras ``load_model(..., safe_mode=False)`` and
    ``enable_unsafe_deserialization()``, ``torch.load(...,
    weights_only=False)``, Java ``new ObjectInputStream`` and Kotlin
    ``ObjectInputStream(...)``, Jackson ``enableDefaultTyping`` and
    ``activateDefaultTyping`` with ``LaissezFaireSubTypeValidator``, js-yaml
    ``load`` with ``DEFAULT_FULL_SCHEMA``.
    Warning: ``yaml.load`` with ``FullLoader`` and ``yaml.full_load``,
    ``dill``/``cloudpickle``/``joblib``/``torch.load`` (without
    ``weights_only``)/``pandas.read_pickle``/``shelve``/``jsonpickle``,
    ``numpy.load`` with ``allow_pickle=True``, LangChain loaders with
    ``allow_dangerous_deserialization=True`` or ``secrets_from_env=True``,
    ``XMLDecoder``/XStream ``fromXML``, ``node-serialize``, other Jackson
    default typing, ``@JsonTypeInfo(use = Id.CLASS)``, Kryo without
    required registration, Hessian/Burlap input and SnakeYAML ``Yaml()``
    without ``SafeConstructor``.

    Ignores: safe YAML loaders (``SafeLoader``, ``CSafeLoader``,
    ``BaseLoader``) and custom loader names, pickle round trips
    (``loads(dumps(x))``) and literal bytes, ``ObjectInputStream`` subclasses
    and anonymous subclasses (they override ``resolveClass``), and Java files
    that install an ``ObjectInputFilter``.

    New languages, error: ``BinaryFormatter``, ``SoapFormatter``,
    ``NetDataContractSerializer``, ``LosFormatter``, ``ObjectStateFormatter``
    and ``JavaScriptSerializer(new SimpleTypeResolver())`` (C#),
    ``ObjectInputStream`` (Scala, Groovy), ``unserialize`` of request data
    (PHP), ``Marshal.load`` and ``YAML.unsafe_load`` (Ruby),
    ``:erlang.binary_to_term`` without ``[:safe]`` (Elixir). Warning: Json.NET
    ``TypeNameHandling`` other than ``None``, ``unserialize`` of other
    non-literal values without ``allowed_classes``, ``YAML.load`` (safe only
    from Psych 4), ``NSKeyedUnarchiver.unarchiveObject`` (Swift,
    Objective-C), ``XMLDecoder``/``fromXML`` (Scala, Groovy as Java).
    Ignores ``Marshal.load(Marshal.dump(x))`` deep copies.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _deser_python(f, tree)
            return
    yield from _scan(f, _DESER_PATS + _WEAK_DESER_PATS + _DESER_NEW)


# --- security/tls-verification-disabled ----------------------------------------------------------

_HTTP_ATTRS = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "send",
        "stream",
        "Client",
        "AsyncClient",
        "Session",
        "ClientSession",
        "TCPConnector",
        "urlopen",
        "PoolManager",
        "ProxyManager",
        "client",
        "resource",
        "ws_connect",
        "HTTPAdapter",
        "fetch",
    }
)
_HTTP_ROOTS = (
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "boto3",
    "botocore",
    "grequests",
    "niquests",
)


def _py_http_call(call: ast.Call, imports: dict[str, str]) -> bool:
    qual = _py_qual(call.func, imports) or ""
    if qual.split(".", 1)[0] in ("jwt", "jose", "jws"):
        return False
    if qual.split(".", 1)[0] in _HTTP_ROOTS:
        return True
    return isinstance(call.func, ast.Attribute) and call.func.attr in _HTTP_ATTRS


_TLS_ENV_PY = {
    "CURL_CA_BUNDLE": ("",),
    "REQUESTS_CA_BUNDLE": ("",),
    "PYTHONHTTPSVERIFY": ("0",),
    "GIT_SSL_NO_VERIFY": ("1", "true", "True", "TRUE"),
    "NODE_TLS_REJECT_UNAUTHORIZED": ("0",),
}


def _py_cert_none(node: ast.AST, env: _PyEnv | None, module: dict[str, ast.expr]) -> bool:
    """``ssl.CERT_NONE`` written as an attribute, an imported name, its value 0 or its name."""
    for v in _py_values(node, env, module):
        if isinstance(v, ast.Attribute) and v.attr == "CERT_NONE":
            continue
        if isinstance(v, ast.Name) and v.id == "CERT_NONE":
            continue
        if _py_str(v) in ("CERT_NONE", "none"):
            continue
        if isinstance(v, ast.Constant) and v.value == 0 and not isinstance(v.value, bool):
            continue
        return False
    return True


def _py_env_write(node: ast.AST, imports: dict[str, str]) -> tuple[ast.AST, str] | None:
    """An ``os.environ`` write (item, ``update``, ``setdefault``, ``putenv``) turning TLS off."""
    pairs: list[tuple[ast.AST | None, ast.AST | None]] = []
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        t = node.targets[0]
        if isinstance(t, ast.Subscript) and _py_qual(t.value, imports) == "os.environ":
            pairs.append((t.slice, node.value))
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        qual = _py_qual(node.func, imports) or ""
        if qual in ("os.environ.setdefault", "os.putenv") and len(node.args) >= 2:
            pairs.append((node.args[0], node.args[1]))
        elif qual == "os.environ.update":
            for arg in node.args[:1]:
                if isinstance(arg, ast.Dict):
                    pairs.extend(zip(arg.keys, arg.values, strict=True))
            pairs.extend((ast.Constant(kw.arg), kw.value) for kw in node.keywords if kw.arg)
    for key, value in pairs:
        name = _py_str(key) if key is not None else None
        if name in _TLS_ENV_PY and value is not None and _py_str(value) in _TLS_ENV_PY[name]:
            return node, f"{name}={_py_str(value)!r}"
    return None


def _py_kwargs_dicts(
    call: ast.Call, env: _PyEnv | None, module: dict[str, ast.expr]
) -> Iterator[ast.Dict]:
    for kw in call.keywords:
        if kw.arg is None:
            for v in _py_values(kw.value, env, module):
                if isinstance(v, ast.Dict):
                    yield v


def _tls_python_call(
    call: ast.Call,
    env: _PyEnv,
    imports: dict[str, str],
    module: dict[str, ast.expr],
) -> tuple[ast.AST, str] | None:
    for kw in call.keywords:
        if kw.arg in ("verify", "verify_ssl") and _py_is_false(kw.value, env, module):
            if _py_http_call(call, imports):
                return kw, f"{kw.arg}=False"
        elif kw.arg == "ssl" and _py_is_const(kw.value, False):
            qual = _py_qual(call.func, imports) or ""
            if qual.startswith("aiohttp") or (
                isinstance(call.func, ast.Attribute) and call.func.attr in _HTTP_ATTRS
            ):
                return kw, "ssl=False"
        elif kw.arg == "cert_reqs" and _py_cert_none(kw.value, env, module):
            return kw, "cert_reqs=CERT_NONE"
    if _py_http_call(call, imports):
        for d in _py_kwargs_dicts(call, env, module):
            for k, v in zip(d.keys, d.values, strict=True):
                if _py_str(k) in ("verify", "verify_ssl") and _py_is_const(v, False):
                    return call, f"{_py_str(k)}=False"
    return _py_env_write(call, imports)


_TLS_PY_NEEDLES = (
    "verify",
    "ssl",
    "cert_reqs",
    "check_hostname",
    "_create_unverified_context",
    *_TLS_ENV_PY,
)
"""Prefilter of :func:`_tls_python`: every finding needs one of these keywords, attributes or
dict keys (``verify`` also stands for ``verify_ssl`` and ``verify_mode``) or the name of an
environment variable that turns verification off."""


def _tls_py_may_hit(f: _File) -> bool:
    return _py_facts(f).mentions(*_TLS_PY_NEEDLES)


def _tls_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _tls_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    module = _py_facts(f).module
    http_module = any(v.split(".", 1)[0] in _HTTP_ROOTS for v in imports.values())
    found: list[tuple[ast.AST, str, bool]] = []
    for call, env in _py_scoped_calls(_py_facts(f)):
        if _py_touches(f, call):
            got = _tls_python_call(call, env, imports, module)
            if got is not None:
                found.append((*got, False))
    for node in _py_facts(f).nodes:
        if isinstance(node, ast.Call) or not _py_touches(f, node):
            continue
        if isinstance(node, ast.Attribute) and node.attr == "_create_unverified_context":
            found.append((node, "ssl._create_unverified_context", False))
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            env_write = _py_env_write(node, imports)
            if env_write is not None:
                found.append((*env_write, False))
            elif isinstance(t, ast.Attribute):
                if t.attr == "check_hostname" and _py_is_const(node.value, False):
                    found.append((node, "check_hostname = False", True))
                elif t.attr == "verify_mode" and _py_cert_none(node.value, None, module):
                    found.append((node, "verify_mode = CERT_NONE", False))
                elif t.attr == "verify" and _py_is_false(node.value, None, module):
                    receiver = (_py_dotted(t.value) or "").lower()
                    if http_module or any(w in receiver for w in ("session", "client", "http")):
                        found.append((node, "verify = False", False))
    for at, evidence, weak in found:
        what = "Host name verification" if weak else "TLS certificate verification"
        hit = _py_hit(f, at, f"{what} is disabled ({evidence})", evidence, weak=weak)
        if hit is not None:
            yield hit


_RUST = frozenset({"rust"})
_GO_OWN_VERIFY = ("VerifyPeerCertificate", "VerifyConnection")
_TLS_PATS = (
    _Pat(
        _PY,
        re.compile(r"\bverify(?:_ssl)?\s*=\s*False\b"),
        "TLS certificate verification is disabled",
        requires=re.compile(r"\b(?:requests|httpx|aiohttp|urllib3|boto3|[Ss]ession|[Cc]lient)\b"),
        unless=re.compile(r"\bjwt\b|\bjose\b"),
    ),
    _Pat(
        _PY,
        re.compile(
            r"\bssl\._create_unverified_context\b|\bverify_mode\s*=\s*ssl\.CERT_NONE\b|\bcert_reqs\s*=\s*ssl\.CERT_NONE\b"
        ),
        "TLS certificate verification is disabled",
    ),
    _Pat(
        _PY,
        re.compile(r"\bcheck_hostname\s*=\s*False\b"),
        "Host name verification is disabled",
        weak=True,
    ),
    _Pat(
        _JS,
        re.compile(
            r"[\"'`]?\b(?:rejectUnauthorized|strictSSL)[\"'`]?\s*:\s*(?:false\b|!1\b|!!0\b|0(?![\w.]))"
        ),
        "TLS certificate verification is disabled",
        view="text",
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bcheckServerIdentity\s*:\s*(?:(?:async\s+)?(?:\(\s*[\w$\s,]{0,80}\)|[\w$]{1,40})\s*=>\s*(?:undefined\b|null\b|void\s+0\b|\{\s*(?:return\s*(?:(?:undefined|null)\s*)?(?:;\s*)?)?\})|function\s*(?:[\w$]{1,40}\s*)?\([\w$\s,]{0,80}\)\s*\{\s*(?:return\s*(?:(?:undefined|null)\s*)?(?:;\s*)?)?\})"
        ),
        "Host name verification accepts every certificate name",
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bprocess\.env(?:\.NODE_TLS_REJECT_UNAUTHORIZED|\[\s*[\"'`]NODE_TLS_REJECT_UNAUTHORIZED[\"'`]\s*\])\s*=\s*(?:[\"'`]0[\"'`]|0\b)|[\"'`]?\bNODE_TLS_REJECT_UNAUTHORIZED[\"'`]?\s*:\s*(?:[\"'`]0[\"'`]|0(?![\w.]))"
        ),
        "TLS certificate verification is disabled for the whole process",
        view="text",
    ),
    _Pat(
        _GO,
        re.compile(r"\bInsecureSkipVerify\s*(?::|=)\s*true\b"),
        "TLS certificate verification is disabled",
        file_lacks=_GO_OWN_VERIFY,
    ),
    _Pat(
        _GO,
        re.compile(r"\bInsecureSkipVerify\s*(?::|=)\s*true\b"),
        "Default certificate verification is replaced; check the custom verifier",
        file_has=_GO_OWN_VERIFY,
        weak=True,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\bNoopHostnameVerifier\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bTrustAllStrategy\b|\bInsecureTrustManagerFactory\s*\.\s*INSTANCE\b"
        ),
        "TLS certificate or host name verification is disabled",
        check=_not_import,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*(?:\(\s*)?(?:\(\s*\w+\s*,\s*\w+\s*\)\s*->|\{\s*(?:\w+\s*)?,\s*(?:\w+\s*)?->)\s*(?:\{\s*return\s+)?true\b"
        ),
        "Host name verification accepts every host",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\bcheckServerTrusted\s*\([^)]{0,300}\)\s*(?::\s*Unit\s*)?(?:throws\s+[\w.,\s]{1,200})?\{[\s/*]{0,300}\}"
        ),
        "Trust manager accepts every certificate",
        extend=400,
    ),
    _Pat(
        _RUST,
        re.compile(
            r"\.\s*danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)|\bSslVerifyMode\s*::\s*NONE\b"
        ),
        "TLS certificate or host name verification is disabled",
        unless=re.compile(r"\A\s*(?:pub\s+)?use\b"),
    ),
    _Pat(
        _RUST,
        re.compile(
            r"\.\s*dangerous\s*\(\s*\)\s*\.\s*set_certificate_verifier\s*\(|\bwith_custom_certificate_verifier\s*\("
        ),
        "Default certificate verification is replaced; check the custom verifier",
        weak=True,
    ),
)

_SHELL_TLS = re.compile(
    r"\bhttp\.sslVerify(?:=|\s+)[\"']?false\b|\bGIT_SSL_NO_VERIFY=[\"']?(?:1|true)\b|"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED=[\"']?0\b|\bPYTHONHTTPSVERIFY=[\"']?0\b|"
    r"--insecure-skip-tls-verify(?:=true)?(?![=\w-])|\bstrict-ssl(?:\s+|=)[\"']?false\b|"
    r"--no-check-certificate\b|\bNPM_CONFIG_STRICT_SSL=[\"']?false\b|"
    r"--trusted-host(?:=|\s+)[\"']?[\w.$-]|\bglobal\.trusted-host\b|\bPIP_TRUSTED_HOST=[\"']?[\w.$-]|"
    r"--no-verify-ssl\b|\bssl_verify\s+[\"']?(?:false|no)\b|--tls-verify=false\b|"
    r"\bauth/disable_ssl_validation\s+[\"']?true\b",
    re.I,
)
_SHELL_LOCAL = re.compile(r"\blocalhost\b|\b127\.0\.0\.1\b|\[::1\]")
_SHELL_COMMAND = re.compile(
    r"(?<![\w./-])(?:\.{0,2}/(?:[\w.+-]{1,64}/){0,8})?(curl|chmod|mkdir|install|umask)(?=[ \t])"
)
_SHELL_END = re.compile(r"[;&|\n)`]")
_URL_HOST = re.compile(
    r"\b[A-Za-z][\w+.-]{0,15}://(?:[^\s/@'\"]{0,200}@)?(\[[0-9A-Fa-f:.]{2,45}\]|[^\s/:'\"?#\]]{1,253})"
)
_LOOPBACK = re.compile(
    r"\A(?:localhost|[\w.-]{1,200}\.localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)\Z", re.I
)


def _local_only(text: str) -> bool:
    """Does the command only talk to this machine? Judged by its URLs' hosts when it has URLs."""
    hosts = [m.group(1) for m in _URL_HOST.finditer(text)]
    if hosts:
        return all(_LOOPBACK.match(h) for h in hosts)
    return bool(_SHELL_LOCAL.search(text))


def _shell_tokens(code: str, start: int) -> list[tuple[int, str]]:
    end = _SHELL_END.search(code, start)
    stop = end.start() if end else len(code)
    stop = min(stop, start + 1000)
    return [(m.start(), m.group(0)) for m in _SHELL_TOKEN.finditer(code, start, stop)]


_SHELL_TOKEN = re.compile(r"\S{1,400}")


@dataclass(slots=True)
class _ShUnit:
    """One shell statement: masked code, text (comments blanked) and its file lines.

    ``view`` is set for a statement of the file itself (exact columns);
    statements of embedded scripts map offsets to lines with ``line_of``.
    """

    code: str
    text: str
    lo: int
    hi: int
    line_of: Callable[[int], int]
    view: _View | None = None

    def code_start(self, index: int) -> bool:
        if index >= len(self.code):
            return False
        c = self.code[index]
        return c == self.text[index] and not c.isspace()

    def words(self, start: int) -> list[tuple[int, str]]:
        """Words of the command from ``start`` (strings kept whole and unquoted)."""
        end = _SHELL_END.search(self.code, start)
        stop = min(end.start() if end else len(self.code), start + 1000)
        out: list[tuple[int, str]] = []
        for m in _SHELL_TOKEN.finditer(self.text, start, stop):
            word = m.group(0)
            if len(word) >= 2 and word[0] == word[-1] and word[0] in "'\"":
                word = word[1:-1]
            out.append((m.start(), word))
        return out


_GH_EXPR = re.compile(r"\$\{\{[^}\n]{0,500}\}\}")


def _sh_lexed(text: str) -> tuple[str, str, object]:
    """Masked code and the comment-blanked text of a shell script, and its lexing."""
    from codeveto import lexers

    work = _GH_EXPR.sub(lambda m: "Q" * len(m.group(0)), text)
    lexed = lexers.lex(work, "shell")
    masked = lexers.mask(work, lexed)
    _, comments = lexers.flatten(lexed)
    chars = list(work)
    for c in comments:
        for i in range(c.start, min(c.end, len(chars))):
            if chars[i] not in "\r\n":
                chars[i] = " "
    return masked, "".join(chars), lexed


def _sh_units(f: _File) -> Iterator[_ShUnit]:
    """Touched shell statements of a shell file, or of workflow ``run:`` and Dockerfile ``RUN``."""
    if f.lang == "shell":
        index = f.ctx.line_index
        for stmt in f.statements():
            view = f.view(stmt)
            yield _ShUnit(
                view.code,
                view.text,
                stmt.start_line,
                stmt.end_line,
                lambda i, base=stmt.start: index.position(base + i)[0],
                view,
            )
        return
    from codeveto.statements import split

    for e in f.ctx.embedded_scripts():
        if e.language != "shell" or not e.text:
            continue
        if f.first_changed(e.start_line, e.end_line) is None:
            continue
        masked, text, lexed = _sh_lexed(e.text)
        work = _GH_EXPR.sub(lambda m: "Q" * len(m.group(0)), e.text)
        for stmt in split(work, "shell", lexed, masked):  # type: ignore[arg-type]
            lo, hi = e.line_of(stmt.start), e.line_of(max(stmt.end - 1, stmt.start))
            if f.first_changed(lo, hi) is None:
                continue
            yield _ShUnit(
                masked[stmt.start : stmt.end],
                text[stmt.start : stmt.end],
                lo,
                hi,
                lambda i, base=stmt.start, e=e: e.line_of(base + i),
            )


def _sh_hit(
    f: _File, u: _ShUnit, pos: int, message: str, evidence: str, *, weak: bool = False
) -> Hit | None:
    if u.view is not None:
        return f.stmt_hit(u.view, pos, message, evidence, weak=weak)
    line = u.line_of(pos)
    at = f.first_changed(line, u.hi) or f.first_changed(u.lo, line - 1)
    if at is None:
        return None
    if f.ctx.file_class in _CAPPED_CLASSES:
        weak = True
    return Hit(
        at, message=message, evidence=_norm(evidence), severity=Severity.WARNING if weak else None
    )


def _text_unit(text: str, line: int) -> _ShUnit:
    masked, view_text, _ = _sh_lexed(text)
    return _ShUnit(masked, view_text, line, line, lambda _i: line)


_CURLRC_WRITE = re.compile(r"(?<![\w-])(?:--)?insecure(?![\w-])|(?<![\w-])-k(?![\w-])")


def _tls_unit(f: _File, u: _ShUnit) -> Iterator[Hit]:
    if _local_only(u.text):
        return
    m = _SHELL_TLS.search(u.text)
    while m and not u.code_start(m.start()):
        m = _SHELL_TLS.search(u.text, m.end())
    if m:
        hit = _sh_hit(f, u, m.start(), "TLS certificate verification is disabled", m.group(0))
        if hit is not None:
            yield hit
        return
    if ".curlrc" in u.text and re.search(r"\b(?:echo|printf|tee)\b", u.code):
        w = _CURLRC_WRITE.search(u.text)
        if w:
            hit = _sh_hit(f, u, w.start(), "curl configured to skip TLS verification", ".curlrc")
            if hit is not None:
                yield hit
            return
    for c in _SHELL_COMMAND.finditer(u.code):
        if c.group(1) != "curl":
            continue
        for pos, tok in _shell_tokens(u.code, c.end()):
            if tok == "--insecure" or re.fullmatch(r"-[A-Za-z]{0,12}k[A-Za-z]{0,12}", tok):
                hit = _sh_hit(
                    f, u, pos, "curl skips TLS certificate verification", "curl --insecure"
                )
                if hit is not None:
                    yield hit
                return


_DOCKER_ENV_LINE = re.compile(r"\A\s*(?:ENV|ARG)\s", re.I)
_TLS_ENV_VALUES = {
    "NODE_TLS_REJECT_UNAUTHORIZED": re.compile(r"0"),
    "PYTHONHTTPSVERIFY": re.compile(r"0"),
    "GIT_SSL_NO_VERIFY": re.compile(r"1|true", re.I),
    "NPM_CONFIG_STRICT_SSL": re.compile(r"false", re.I),
    "PIP_TRUSTED_HOST": re.compile(r"[\w.$-]{1,253}(?:\s{1,4}[\w.$-]{1,253}){0,8}"),
}
_DOCKER_TLS_ENV = re.compile(
    r"\b(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY|GIT_SSL_NO_VERIFY|NPM_CONFIG_STRICT_SSL|"
    r"PIP_TRUSTED_HOST)(?:=|\s+)[\"']?([^\s\"']{1,253})",
    re.I,
)


def _tls_dockerfile_env(f: _File) -> Iterator[Hit]:
    for stmt in f.statements():
        if not _DOCKER_ENV_LINE.match(stmt.masked):
            continue
        view = f.view(stmt)
        for m in _DOCKER_TLS_ENV.finditer(view.text):
            name = m.group(1).upper()
            if _TLS_ENV_VALUES[name].fullmatch(m.group(2)):
                hit = f.stmt_hit(
                    view, m.start(), "TLS certificate verification is disabled", m.group(0)
                )
                if hit is not None:
                    yield hit
                break


def _yaml_maps(node: object, limit: int = 20000) -> Iterator[object]:
    from codeveto.yamlish import YamlMap, YamlSeq

    stack = [node]
    seen = 0
    while stack and seen < limit:
        n = stack.pop()
        seen += 1
        if isinstance(n, YamlMap):
            yield n
            stack.extend(e.value for e in n.entries if e.value is not None)
        elif isinstance(n, YamlSeq):
            stack.extend(i for i in n.items if i is not None)


def _tls_workflow_env(f: _File) -> Iterator[Hit]:
    from codeveto.yamlish import YamlMap, YamlScalar

    result = f.ctx.yaml
    if result is None:
        return
    for doc in result.documents:
        for owner in _yaml_maps(doc.root):
            env = owner.get("env") if isinstance(owner, YamlMap) else None
            if not isinstance(env, YamlMap):
                continue
            for entry in env.entries:
                name = entry.key_text.upper()
                value = entry.value
                if name not in _TLS_ENV_VALUES or not isinstance(value, YamlScalar):
                    continue
                if not _TLS_ENV_VALUES[name].fullmatch(value.value.strip()):
                    continue
                at = f.first_changed(entry.key_line, value.end_line)
                if at is not None:
                    yield Hit(
                        at,
                        message="TLS certificate verification is disabled",
                        evidence=f"{name}={value.value.strip()}",
                    )


_JSON_PAIR = re.compile(r"\A\s*\"((?:[^\"\\]|\\.){1,200})\"\s*:\s*\"((?:[^\"\\]|\\.){1,4000})\"")


def _package_scripts(f: _File) -> Iterator[tuple[int, str]]:
    """``(line, command)`` of each changed ``package.json`` script."""
    import json

    data = f.ctx.json
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    values = {v for v in scripts.values() if isinstance(v, str)}
    for number, text in f.ctx.changed_lines():
        m = _JSON_PAIR.match(text)
        if not m:
            continue
        try:
            value = json.loads(f'"{m.group(2)}"')
        except ValueError:
            continue
        if value in values:
            yield number, value


_CURLRC_LINE = re.compile(r"\A\s*(?:--)?insecure\b|\A\s*-k\b")


def _tls_curlrc(f: _File) -> Iterator[Hit]:
    for number, text in f.ctx.changed_lines():
        if text.at_line_start and _CURLRC_LINE.match(text):
            yield Hit(
                number, message="curl configured to skip TLS verification", evidence="insecure"
            )


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


# New languages: TLS verification switched off.

_TLS_NEW = (
    # C#
    _Pat(
        _CS,
        re.compile(
            r"\b(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback|"
            r"RemoteCertificateValidationCallback)\s*\+?=\s*(?:delegate\s*)?(?:(?:\([^()]{0,300}\)|"
            r"_|\w{1,32})\s*)?(?:=>\s*)?(?:\{\s*)?(?:return\s+)?true\b"
        ),
        "Certificate validation callback accepts every certificate",
    ),
    _Pat(
        _CS,
        re.compile(r"\bDangerousAcceptAnyServerCertificateValidator\b"),
        "Certificate validation callback accepts every certificate",
    ),
    # Scala: the Java tables, plus Scala's own syntax
    _Pat(
        _SCALA,
        re.compile(
            r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*\(\s*"
            r"\(\s*(?:\w+\s*)?(?::\s*\w{1,32}\s*)?,\s*(?:\w+\s*)?(?::\s*\w{1,32}\s*)?\)\s*=>\s*true\b"
        ),
        "Host name verification accepts every host",
    ),
    _Pat(
        _SCALA,
        re.compile(
            r"\bcheckServerTrusted\s*\([^)]{0,300}\)\s*(?::\s*Unit\s*)?=\s*(?:\{[\s/*]{0,300}\}|"
            r"\(\s*\))"
        ),
        "Trust manager accepts every certificate",
        extend=400,
    ),
    # Swift, Objective-C
    _Pat(
        _SWIFT,
        re.compile(r"\bDisabled(?:Trust)?Evaluator\s*\("),
        "Server trust evaluation is disabled",
    ),
    _Pat(
        _SWIFT,
        re.compile(
            r"\bcompletionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\s*\(\s*trust\s*:"
        ),
        "Delegate trusts every server certificate without evaluating it",
        file_lacks=("SecTrustEvaluate", ".evaluate(", "SecTrustCopy", "SecCertificate", "pinn"),
    ),
    _Pat(
        _SWIFT | _OBJC,
        re.compile(r"\ballowInvalidCertificates\s*=\s*(?:YES|true)\b"),
        "Invalid TLS certificates are accepted",
    ),
    _Pat(
        _SWIFT | _OBJC,
        re.compile(r"\bvalidatesDomainName\s*=\s*(?:NO|false)\b"),
        "Host name verification is disabled",
        weak=True,
    ),
    _Pat(
        _OBJC,
        re.compile(
            r"\bsetAllowsAnyHTTPSCertificate\s*:\s*YES\b|"
            r"\bkCFStreamSSLValidatesCertificateChain\s*:\s*@?(?:NO|kCFBooleanFalse)\b"
        ),
        "TLS certificate verification is disabled",
    ),
    # C, C++, Objective-C, PHP: libcurl and OpenSSL
    _Pat(
        _C_FAMILY | _PHP,
        re.compile(r"\bCURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:0L?|FALSE|false)\b", re.I),
        "libcurl skips TLS certificate verification",
    ),
    _Pat(
        _C_FAMILY | _PHP,
        re.compile(r"\bCURLOPT_SSL_VERIFYHOST\s*(?:,|=>)\s*(?:0L?|FALSE|false)\b", re.I),
        "libcurl skips host name verification",
        weak=True,
    ),
    _Pat(
        _C_FAMILY,
        re.compile(r"\bSSL_(?:CTX_)?set_verify\s*\(\s*[\w>.-]{1,64}\s*,\s*SSL_VERIFY_NONE\b"),
        "OpenSSL peer verification is disabled",
        weak=True,  # also a server's normal setting when it asks for no client certificate
    ),
    # PHP streams, Guzzle, WordPress
    _Pat(
        _PHP,
        re.compile(r"[\"'](?:verify_peer|sslverify)[\"']\s*=>\s*(?:false|0)\b", re.I),
        "TLS certificate verification is disabled",
        view="text",
    ),
    _Pat(
        _PHP,
        re.compile(r"[\"']verify[\"']\s*=>\s*false\b", re.I),
        "TLS certificate verification is disabled",
        view="text",
        file_has=("GuzzleHttp", "Guzzle", "->request(", "Client("),
    ),
    _Pat(
        _PHP,
        re.compile(
            r"[\"']verify_peer_name[\"']\s*=>\s*(?:false|0)\b|"
            r"[\"']allow_self_signed[\"']\s*=>\s*(?:true|1)\b",
            re.I,
        ),
        "Host name verification is disabled",
        view="text",
        weak=True,
    ),
    # Dart
    _Pat(
        _DART,
        re.compile(
            r"\b(?:badCertificateCallback\s*=|onBadCertificate\s*:)\s*(?:\(\s*)?\([^()]{0,200}\)\s*"
            r"(?:=>\s*true\b|\{\s*return\s+true\s*;)"
        ),
        "Bad certificate callback accepts every certificate",
    ),
    # Ruby
    _Pat(
        _RUBY,
        re.compile(
            r"\b(?:verify_mode|verify_ssl|ssl_verify_mode)\s*(?:=|:|=>)\s*"
            r"(?:OpenSSL\s*::\s*SSL\s*::\s*VERIFY_NONE\b|:none\b|false\b)"
        ),
        "TLS certificate verification is disabled",
    ),
    _Pat(
        _RUBY,
        re.compile(r"\bopenssl_verify_mode\s*(?:=|:|=>)\s*[\"']none[\"']"),
        "TLS certificate verification is disabled",
        view="text",
    ),
    _Pat(
        _RUBY,
        re.compile(r"\bverify\s*(?::|=>)\s*false\b"),
        "TLS certificate verification is disabled",
        requires=re.compile(r"\bssl\b|SSL|https|Faraday|HTTParty|Excon", re.I),
    ),
    # Perl
    _Pat(
        _PERL,
        re.compile(
            r"\bSSL_verify_mode\s*=>\s*(?:0x0{1,2}|0|SSL_VERIFY_NONE|"
            r"IO::Socket::SSL::SSL_VERIFY_NONE)\b|\bverify_hostname\s*=>\s*0\b"
        ),
        "TLS certificate verification is disabled",
    ),
    _Pat(
        _PERL,
        re.compile(r"\$ENV\s*\{\s*[\"']?PERL_LWP_SSL_VERIFY_HOSTNAME[\"']?\s*\}\s*=\s*[\"']?0"),
        "TLS certificate verification is disabled for the whole process",
        view="text",
    ),
    _Pat(
        _PERL,
        re.compile(r"->\s*insecure\s*\(\s*1\s*\)|\binsecure\s*=>\s*1\b"),
        "Mojo::UserAgent skips TLS certificate verification",
    ),
    # Lua
    _Pat(
        _LUA,
        re.compile(r"\bssl_verify\s*=\s*false\b"),
        "TLS certificate verification is disabled",
    ),
    _Pat(
        _LUA,
        re.compile(r"\bverify\s*=\s*[\"']none[\"']"),
        "TLS certificate verification is disabled",
        view="text",
    ),
    # R
    _Pat(
        _R,
        re.compile(r"\bssl_verifypeer\s*=\s*(?:0L?|FALSE|F)\b"),
        "libcurl skips TLS certificate verification",
    ),
    _Pat(
        _R,
        re.compile(r"\bssl_verifyhost\s*=\s*(?:0L?|FALSE|F)\b"),
        "libcurl skips host name verification",
        weak=True,
    ),
    # Elixir
    _Pat(
        _ELIXIR,
        re.compile(r"\bverify\s*:\s*:verify_none\b|\bhackney\s*:\s*\[[^\]]{0,200}:insecure\b"),
        "TLS certificate verification is disabled",
    ),
    # PowerShell
    _Pat(
        _PS,
        re.compile(
            r"\bServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}|"
            r"\bCertificatePolicy\s*=\s*New-Object\s+(?:-TypeName\s+)?TrustAll\w{0,32}",
            re.I,
        ),
        "Certificate validation accepts every certificate",
    ),
    _Pat(
        _PS,
        re.compile(r"(?<![\w-])-SkipCertificateCheck\b(?!\s*:\s*\$false)", re.I),
        "TLS certificate verification is skipped",
    ),
)


@rule(
    id="security/tls-verification-disabled",
    severity="error",
    title="TLS certificate verification disabled",
    languages=_CODE
    | _SHELL
    | _RUST
    | {"dockerfile", "yaml", "json", "text"}
    | _CS
    | _SCALA
    | _GROOVY
    | _SWIFT
    | _C_FAMILY
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "Without certificate and host name checks anyone on the network path can impersonate "
        "the server and read or change the traffic."
    ),
    hint="Keep verification on; trust a private CA by passing its bundle instead.",
    tags={"security", "cwe-295"},
)
def tls_verification_disabled(ctx: FileContext) -> Iterator[Hit]:
    """Code or commands that turn off TLS certificate or host name verification.

    Python: ``verify=False``/``verify_ssl=False`` on HTTP clients (requests,
    httpx, aiohttp, urllib3, boto3, any ``.get``/``.post``/``Session``-like
    call; also through a variable, a module constant or a ``**`` dict),
    aiohttp ``ssl=False``, ``cert_reqs=CERT_NONE``,
    ``ssl._create_unverified_context``, ``check_hostname = False``,
    ``verify_mode = CERT_NONE`` (or ``0``), ``session.verify = False``, and
    ``os.environ`` writes of ``CURL_CA_BUNDLE``/``REQUESTS_CA_BUNDLE`` to
    empty or ``PYTHONHTTPSVERIFY`` to ``0``. JS/TS: ``rejectUnauthorized:
    false`` (quoted key, ``0`` or ``!1`` too), ``strictSSL: false``,
    ``checkServerIdentity`` returning nothing, ``NODE_TLS_REJECT_UNAUTHORIZED
    = "0"`` (also as an env object key). Go: ``InsecureSkipVerify: true``.
    Java/Kotlin: ``NoopHostnameVerifier``, ``ALLOW_ALL_HOSTNAME_VERIFIER``,
    ``TrustAllStrategy``, ``InsecureTrustManagerFactory``, host name
    verifiers returning ``true``, empty ``checkServerTrusted``. Rust:
    ``danger_accept_invalid_certs(true)``/``hostnames``,
    ``SslVerifyMode::NONE``; a custom rustls verifier is a warning. Shell
    (shell files, Dockerfile ``RUN``, workflow ``run:`` and ``package.json``
    scripts): ``curl -k``/``--insecure`` (any path to curl), ``wget
    --no-check-certificate``, ``http.sslVerify false``,
    ``GIT_SSL_NO_VERIFY``, ``--insecure-skip-tls-verify``, npm/yarn
    ``strict-ssl false``, pip ``--trusted-host``, ``aws --no-verify-ssl``,
    conda ``ssl_verify false``, ``--tls-verify=false``, gcloud
    ``disable_ssl_validation``, ``insecure`` written to ``.curlrc``.
    Dockerfile ``ENV``/``ARG`` and workflow ``env:`` setting
    ``NODE_TLS_REJECT_UNAUTHORIZED=0``, ``PYTHONHTTPSVERIFY=0``,
    ``GIT_SSL_NO_VERIFY``, ``NPM_CONFIG_STRICT_SSL=false`` or
    ``PIP_TRUSTED_HOST``; ``insecure`` in a ``.curlrc``.

    Ignores: ``verify=False`` on non-HTTP calls (``jwt.decode`` is the JWT
    rule's), ``ssl=False`` on database drivers (that disables TLS, not
    verification), shell commands whose URLs all point at
    ``localhost``/``127.0.0.1`` (or that only mention it when they have no
    URL), ``import`` lines, and ``urllib3.disable_warnings``.

    New languages: C# certificate callbacks returning ``true`` and
    ``DangerousAcceptAnyServerCertificateValidator``; the Java patterns in
    Scala and Groovy; Alamofire ``DisabledTrustEvaluator`` and delegates that
    answer ``.useCredential`` without evaluating the trust (Swift);
    AFNetworking ``allowInvalidCertificates`` (Objective-C, Swift); libcurl
    ``CURLOPT_SSL_VERIFYPEER`` off and OpenSSL ``SSL_VERIFY_NONE`` (C family,
    PHP); PHP stream ``verify_peer``, Guzzle ``verify`` and WordPress
    ``sslverify`` false; Dart ``badCertificateCallback`` returning ``true``;
    Ruby ``VERIFY_NONE``/``verify: false``; Perl ``SSL_verify_mode`` 0,
    ``verify_hostname`` 0 and Mojo ``insecure``; Lua ``ssl_verify = false``;
    R ``ssl_verifypeer = 0``; Elixir ``verify: :verify_none``; PowerShell
    callbacks returning ``$true`` and ``-SkipCertificateCheck``. Host name
    only switches (``CURLOPT_SSL_VERIFYHOST``, ``validatesDomainName``,
    ``verify_peer_name``) are warnings, and so is OpenSSL ``SSL_VERIFY_NONE``,
    which is also a server's normal setting when it requests no client
    certificate.
    """
    f = _File(ctx)
    if f.lang in ("shell", "dockerfile") or (f.lang == "yaml" and ctx.file_class == "workflow"):
        for u in _sh_units(f):
            yield from _tls_unit(f, u)
        if f.lang == "dockerfile":
            yield from _tls_dockerfile_env(f)
        elif f.lang == "yaml":
            yield from _tls_workflow_env(f)
        return
    if f.lang in ("yaml", "json", "text"):
        name = _basename(ctx.path)
        if f.lang == "json" and name == "package.json":
            for number, command in _package_scripts(f):
                yield from _tls_unit(f, _text_unit(command, number))
        elif f.lang == "text" and name in (".curlrc", "_curlrc"):
            yield from _tls_curlrc(f)
        return
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _tls_python(f, tree)
            return
    yield from _scan(f, _TLS_PATS + _TLS_NEW)


# --- security/jwt-verification-disabled ----------------------------------------------------------


_JWT_DECODERS = frozenset(
    {"jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode", "jwt.api_jws.decode"}
)
_JWT_CLASSES = frozenset({"PyJWT", "PyJWS"})


def _py_resolved(node: ast.AST | None, env: _PyEnv) -> tuple[ast.AST | None, list[ast.expr]]:
    """``node``, or the single value a name is bound to in scope (and that binding)."""
    if isinstance(node, ast.Name):
        values = env.get(node.id) or []
        if len(values) == 1:
            return values[0], [values[0]]
    return node, []


def _jwt_options_off(options: ast.AST | None) -> bool:
    """``{"verify_signature": False}`` or ``dict(verify_signature=False)``."""
    if isinstance(options, ast.Dict):
        return any(
            k is not None and _py_str(k) == "verify_signature" and _py_is_const(v, False)
            for k, v in zip(options.keys, options.values, strict=False)
        )
    if isinstance(options, ast.Call) and _py_dotted(options.func) == "dict":
        return _py_is_const(_py_kw(options, "verify_signature"), False)
    return False


def _jwt_decoder(call: ast.Call, env: _PyEnv, imports: dict[str, str]) -> list[ast.expr] | None:
    """Bindings that make ``call`` a JWT decode (``[]`` when it is one by name), else ``None``."""
    func = call.func
    if isinstance(func, ast.Name):
        return [] if imports.get(func.id) in _JWT_DECODERS else None
    if not isinstance(func, ast.Attribute) or func.attr != "decode":
        return None
    receiver = (_py_dotted(func.value) or "").lower()
    if "jwt" in receiver or "jws" in receiver or "jose" in receiver:
        return []
    value, via = _py_resolved(func.value, env)
    if isinstance(value, ast.Call):
        cls = (_py_qual(value.func, imports) or "").rsplit(".", 1)[-1]
        if cls in _JWT_CLASSES:
            return via
    return None


_JWT_PY_NEEDLES = ("jwt", "jws", "jose")
"""Prefilter of :func:`_jwt_python` (in any case): a decoder is ``jwt``/``jose`` by name, a
``decode`` on a receiver named so, or a ``PyJWT``/``PyJWS`` object."""


def _jwt_py_may_hit(f: _File) -> bool:
    return _py_facts(f).mentions_any_case(*_JWT_PY_NEEDLES)


def _jwt_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _jwt_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    for node, env in _py_scoped_calls(_py_facts(f)):
        via = _jwt_decoder(node, env, imports)
        if via is None:
            continue
        evidence = None
        options, via_options = _py_resolved(_py_kw(node, "options"), env)
        algorithms, via_algorithms = _py_resolved(_py_kw(node, "algorithms"), env)
        if _py_is_const(_py_kw(node, "verify"), False):
            evidence = "verify=False"
        elif _jwt_options_off(options):
            evidence = "verify_signature: False"
            via = via + via_options
        if (
            evidence is None
            and isinstance(algorithms, (ast.List, ast.Tuple, ast.Set))
            and any((_py_str(e) or "").lower() == "none" for e in algorithms.elts)
        ):
            evidence = 'algorithms=["none"]'
            via = via + via_algorithms
        if evidence is None:
            continue
        hit = f.hit(
            _py_offset(f, node),
            [_py_range(node), *(_py_range(n) for n in via)],
            f"JWT accepted without verifying its signature ({evidence})",
            evidence,
            name_sink=True,
        )
        if hit is not None:
            yield hit


def _jwt_js(f: _File) -> Iterator[Hit]:
    """jsonwebtoken ``verify`` (also imported by name) allowing ``"none"`` (inline or bound)."""
    jw = _js_module(f, "jsonwebtoken", "jsonwebtoken")
    receivers = {"jwt", "jsonwebtoken", "jws", *jw.modules}
    bare = {k for k, v in jw.members.items() if v == "verify"}
    alts = [r"(?<![\w$])(?:" + _alternation(receivers) + r")\s*\??\.\s*verify"]
    if bare:
        alts.append(r"(?<![\w$.])(?:" + _alternation(bare) + r")")
    sink = re.compile(r"(?:" + "|".join(alts) + r")\s*\(")
    if not _may_occur(f, sink, "code") or not _any_statement(f, lambda s: sink.search(s.masked)):
        return
    for stmt, env in _walk(f):
        if not sink.search(stmt.masked):
            continue
        view = f.view(stmt)
        for m in sink.finditer(view.code):
            parsed = _call_args(f, view, m.end() - 1, strict=f.touched(stmt))
            if parsed is None:
                continue
            close, args = parsed
            pieces: list[_Piece] = []
            if not _ALG_NONE.search(view.text[m.end() : close]):
                if len(args) < 3:
                    continue
                name = view.code[args[2][0] : args[2][1]].strip()
                found = env.lookup(name) if _SIMPLE_PATH.match(name) else None
                if not found or not any(
                    _ALG_NONE.search(f.view(p.stmt).text[p.start : p.end]) for p in found
                ):
                    continue
                pieces = found
            hit = f.hit(
                stmt.start + m.start(),
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                "JWT verification allows the 'none' algorithm",
                "verify(algorithms: none)",
                name_sink=True,
            )
            if hit is not None:
                yield hit
            break


_ALG_NONE = re.compile(r"algorithms?\s*[:=]\s*\[?[^\]\n]{0,100}?[\"'`]none[\"'`]", re.I)

_JWT_PATS = (
    _Pat(
        _PY,
        re.compile(r"[\"']verify_signature[\"']\s*:\s*False\b"),
        "JWT accepted without verifying its signature",
        view="text",
    ),
    _Pat(
        _PY,
        re.compile(r"\bjwt\.decode\s*\("),
        "JWT accepted without verifying its signature",
        requires=re.compile(
            r"\bverify\s*=\s*False\b|algorithms\s*=\s*\[[^\]]{0,100}[\"']none[\"']", re.I
        ),
    ),
    _Pat(
        _JS, re.compile(r"\bUnsecuredJWT\s*\.\s*decode\s*\("), "Unsecured (unsigned) JWT accepted"
    ),
    _Pat(
        _GO,
        re.compile(r"\bjwt\.UnsafeAllowNoneSignatureType\b"),
        "JWT verification allows the 'none' algorithm",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\.\s*(?:parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims|parseUnsecuredContent)\s*\(|\.\s*unsecured\s*\(\s*\)|\bAlgorithm\s*\.\s*none\s*\(\s*\)"
        ),
        "Unsigned JWT accepted",
    ),
)


# New languages: JWTs accepted unsigned.


def _ruby_jwt_unverified(f: _File, view: _View, m: re.Match[str]) -> bool:
    """``JWT.decode(token, key, false)``: the third argument turns verification off."""
    parsed = _call_args(f, view, m.end() - 1)
    if parsed is None or len(parsed[1]) < 3:
        return False
    a, b = parsed[1][2]
    return view.code[a:b].strip() == "false"


_JWT_NEW = (
    _Pat(
        _CS,
        re.compile(
            r"\bRequireSignedTokens\s*=\s*false\b|\bSignatureValidator\s*=\s*\([^()]{0,200}\)\s*"
            r"=>\s*new\s+(?:JwtSecurityToken|JsonWebToken)\s*\("
        ),
        "JWT accepted without verifying its signature",
    ),
    _Pat(
        _RUBY,
        re.compile(r"\bJWT\s*\.\s*decode\s*\("),
        "JWT accepted without verifying its signature",
        check=_ruby_jwt_unverified,
    ),
    _Pat(
        _RUBY,
        re.compile(r"\bJWT\s*\.\s*decode\s*\("),
        "JWT verification allows the 'none' algorithm",
        requires=re.compile(r"algorithms?[\"']?\s*(?::|=>|,|\()\s*(?:\[\s*)?[\"']none[\"']", re.I),
    ),
    _Pat(
        _PHP,
        re.compile(r"\bJWT\s*::\s*decode\s*\("),
        "JWT verification allows the 'none' algorithm",
        requires=re.compile(r"\[[^\]\n]{0,100}[\"']none[\"']", re.I),
    ),
)


@rule(
    id="security/jwt-verification-disabled",
    severity="error",
    title="JWT signature verification disabled",
    languages=_CODE | _CS | _SCALA | _GROOVY | _RUBY | _PHP,
    rationale="A token whose signature is not checked can be forged by anyone.",
    hint="Verify the signature with the expected key and a fixed list of real algorithms.",
    tags={"security", "cwe-347"},
)
def jwt_verification_disabled(ctx: FileContext) -> Iterator[Hit]:
    """JWTs decoded or parsed without signature verification.

    Python: ``jwt.decode`` (PyJWT, python-jose) with ``verify=False``,
    ``options={"verify_signature": False}`` or ``"none"`` in ``algorithms``.
    JS/TS: ``jwt.verify`` allowing ``"none"``, jose ``UnsecuredJWT.decode``.
    Go: ``jwt.UnsafeAllowNoneSignatureType``. Java/Kotlin: jjwt
    ``parseClaimsJwt``/``parsePlaintextJwt``/``unsecured()``, auth0
    ``Algorithm.none()``.

    Ignores: reading headers or claims on purpose before verifying
    (``jwt.get_unverified_header``, jsonwebtoken ``jwt.decode``,
    ``ParseUnverified``, auth0 ``JWT.decode``), expiry options such as
    ``ignoreExpiration``, and issuing tokens.

    New languages: ``RequireSignedTokens = false`` and a ``SignatureValidator``
    that returns the token unchecked (C#); the Java patterns in Scala and
    Groovy; ruby-jwt ``JWT.decode(token, key, false)``; ``"none"`` among the
    algorithms of ``JWT.decode`` (Ruby, PHP).
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _jwt_python(f, tree)
            return
    if f.lang in _JS:
        yield from _jwt_js(f)
    yield from _scan(f, _JWT_PATS + _JWT_NEW)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/xml-external-entities --------------------------------------------------------------

_XXE_GUARDS = (
    "disallow-doctype-decl",
    "external-general-entities",
    "external-parameter-entities",
    "load-external-dtd",
    "ACCESS_EXTERNAL_DTD",
    "ACCESS_EXTERNAL_SCHEMA",
    "ACCESS_EXTERNAL_STYLESHEET",
    "SUPPORT_DTD",
    "IS_SUPPORTING_EXTERNAL_ENTITIES",
)
"""Settings that turn DTDs or external entities off; a file using one configures its parsers."""


def _not_definition(_f: _File, view: _View, m: re.Match[str]) -> bool:
    """Not the constant's own definition (``XML_PARSE_NOENT = 1<<1``, ``#define``)."""
    after = view.code[m.end() : m.end() + 8]
    return not re.match(r"\s*=(?!=)", after) and not re.match(r"\s*#\s*define\b", view.code)


_XXE_PATS = (
    # Java, Kotlin, Scala, Groovy: parser factories in files that never disable DTDs
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|"
            r"SAXTransformerFactory|SchemaFactory|XMLReaderFactory)\s*\.\s*(?:newInstance|"
            r"newFactory|newDefaultInstance|newDefaultFactory|createXMLReader)\s*\(|"
            r"(?:\bnew\s+|(?<![\w.]))(?:SAXReader|SAXBuilder)\s*\("
        ),
        "XML parser created without disabling DTDs and external entities",
        file_lacks=_XXE_GUARDS,
        check=_not_import,
    ),
    # C#
    _Pat(
        _CS,
        re.compile(
            r"\bDtdProcessing\s*=\s*DtdProcessing\s*\.\s*Parse\b|"
            r"\bXmlResolver\s*=\s*new\s+XmlUrlResolver\s*\(|\bProhibitDtd\s*=\s*false\b"
        ),
        "XML reader parses DTDs and resolves external entities",
    ),
    # PHP
    _Pat(
        _PHP,
        re.compile(
            r"\bLIBXML_(?:NOENT|DTDLOAD)\b|\blibxml_disable_entity_loader\s*\(\s*false\s*\)"
        ),
        "libxml substitutes entities or loads external DTDs",
        check=_not_definition,
    ),
    # Python (lxml, xml.sax)
    _Pat(
        _PY,
        re.compile(
            r"\bresolve_entities\s*=\s*True\b|\bfeature_external_(?:ges|pes)\s*,\s*(?:True|1)\b"
        ),
        "XML parser resolves external entities",
    ),
    # Ruby (Nokogiri)
    _Pat(
        _RUBY,
        re.compile(r"\bParseOptions\s*::\s*(?:NOENT|DTDLOAD)\b|\.\s*(?:noent|dtdload)\b(?!\s*\?)"),
        "Nokogiri substitutes entities or loads external DTDs",
        file_has=("Nokogiri", "nokogiri"),
    ),
    # C, C++, Objective-C (libxml2)
    _Pat(
        _C_FAMILY,
        re.compile(r"\bXML_PARSE_(?:NOENT|DTDLOAD)\b|\bxmlSubstituteEntitiesDefault\s*\(\s*1\s*\)"),
        "libxml2 substitutes entities or loads external DTDs",
        check=_not_definition,
    ),
    # Swift, Objective-C (NSXMLParser)
    _Pat(
        _SWIFT | _OBJC,
        re.compile(
            r"\bshouldResolveExternalEntities\s*=\s*(?:true|YES)\b|"
            r"\bsetShouldResolveExternalEntities\s*:\s*YES\b"
        ),
        "XMLParser resolves external entities",
    ),
)


@rule(
    id="security/xml-external-entities",
    severity="warning",
    title="XML parser resolves external entities",
    languages=_PY | _JVM_ALL | _CS | _PHP | _RUBY | _C_FAMILY | _SWIFT,
    rationale=(
        "A parser that reads DTDs and resolves external entities lets the XML document read "
        "local files, reach internal URLs or exhaust memory (XXE)."
    ),
    hint=(
        "Disable DTDs (disallow-doctype-decl, DtdProcessing.Prohibit) or at least external "
        "entities, and do not ask the parser to substitute entities."
    ),
    tags={"security", "cwe-611"},
)
def xml_external_entities(ctx: FileContext) -> Iterator[Hit]:
    """XML parsers configured, or left, to resolve external entities.

    Java, Kotlin, Scala, Groovy: ``DocumentBuilderFactory``,
    ``SAXParserFactory``, ``XMLInputFactory``, ``TransformerFactory``,
    ``SchemaFactory``, ``XMLReaderFactory`` and dom4j/JDOM readers created in
    a file that never sets ``disallow-doctype-decl``, the external-entity
    features, ``ACCESS_EXTERNAL_DTD`` or ``SUPPORT_DTD``. C#:
    ``DtdProcessing.Parse``, an ``XmlUrlResolver``, ``ProhibitDtd = false``.
    PHP: ``LIBXML_NOENT``/``LIBXML_DTDLOAD`` and
    ``libxml_disable_entity_loader(false)``. Python: lxml
    ``resolve_entities=True`` and SAX external-entity features. Ruby:
    Nokogiri ``NOENT``/``noent``. C family: libxml2 ``XML_PARSE_NOENT``.
    Swift, Objective-C: ``shouldResolveExternalEntities``.

    Ignores: parsers in files that switch DTDs or external entities off
    (the check is per file: a factory configured by a helper elsewhere is
    reported), XML writers (``XMLOutputFactory``), ``import`` lines and the
    libxml constants' own definitions.
    """
    yield from _scan(_File(ctx), _XXE_PATS)


# --- security/world-writable ---------------------------------------------------------------------

_STAT_BITS = {
    "S_ISUID": 0o4000,
    "S_ISGID": 0o2000,
    "S_ISVTX": 0o1000,
    "S_IRWXU": 0o700,
    "S_IRUSR": 0o400,
    "S_IWUSR": 0o200,
    "S_IXUSR": 0o100,
    "S_IREAD": 0o400,
    "S_IWRITE": 0o200,
    "S_IEXEC": 0o100,
    "S_IRWXG": 0o70,
    "S_IRGRP": 0o40,
    "S_IWGRP": 0o20,
    "S_IXGRP": 0o10,
    "S_IRWXO": 0o7,
    "S_IROTH": 0o4,
    "S_IWOTH": 0o2,
    "S_IXOTH": 0o1,
    "ModePerm": 0o777,
    "ModeSticky": 0o1000,
}


def _world_writable(mode: int) -> bool:
    """Others may write and the sticky bit is not set (a shared ``/tmp``-style directory)."""
    return bool(mode & 0o002) and not mode & 0o1000


def _py_mode(
    node: ast.AST | None,
    depth: int = 0,
    env: _PyEnv | None = None,
    module: dict[str, ast.expr] | None = None,
) -> int | None:
    if node is None or depth > 8:
        return None
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
        left = _py_mode(node.left, depth + 1, env, module)
        right = _py_mode(node.right, depth + 1, env, module)
        if left is None or right is None:
            return None
        return left | right
    if (
        isinstance(node, ast.Call)
        and _py_dotted(node.func) == "int"
        and len(node.args) == 2
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == 8
    ):
        text = _py_str(node.args[0])
        if text is not None and re.fullmatch(r"0?[0-7]{1,4}", text.strip()):
            return int(text.strip(), 8)
        return None
    name = (
        node.attr
        if isinstance(node, ast.Attribute)
        else node.id
        if isinstance(node, ast.Name)
        else None
    )
    if name in _STAT_BITS:
        return _STAT_BITS[name]
    if isinstance(node, ast.Name) and module is not None:
        values = _py_values(node, env, module)
        if values != [node]:
            modes = [_py_mode(v, depth + 1, None, module) for v in values]
            ww = [m for m in modes if m is not None and _world_writable(m)]
            return ww[0] if ww else next((m for m in modes if m is not None), None)
    return None


_PY_RUNNERS = frozenset({"run", "call", "check_call", "check_output", "Popen", "spawnv", "execv"})


def _py_argv_chmod(call: ast.Call, imports: dict[str, str]) -> str | None:
    """The world-writable mode of ``subprocess.run(["chmod", mode, path])``-style argv."""
    qual = _py_qual(call.func, imports) or ""
    if not (
        qual.startswith(("subprocess.", "os.spawn", "os.exec", "asyncio.create_subprocess_exec"))
        or (isinstance(call.func, ast.Attribute) and call.func.attr in _PY_RUNNERS)
    ):
        return None
    if qual.startswith("asyncio.create_subprocess_exec"):
        items: list[ast.expr] = list(call.args)
    elif call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
        items = list(call.args[0].elts)
    elif len(call.args) > 1 and isinstance(call.args[1], (ast.List, ast.Tuple)):
        items = list(call.args[1].elts)  # os.spawnv(mode, path, args) / os.execv(path, args)
    else:
        return None
    words = [_py_str(i) for i in items[:16]]
    if not words or words[0] is None or words[0].rsplit("/", 1)[-1] != "chmod":
        return None
    for word in words[1:]:
        if word is None:
            return None
        if word.startswith("--") or re.fullmatch(r"-[Rvfch]{1,5}", word):
            continue
        return word if _shell_mode_ww(word) else None
    return None


def _umask_open(mask: int) -> bool:
    """A umask that leaves new files writable by others (the others-write bit is cleared)."""
    return not mask & 0o002


def _py_umask_reads(tree: ast.Module, imports: dict[str, str]) -> set[int]:
    """``os.umask(0)`` calls that only read the umask: ``m = os.umask(0)``, then ``os.umask(m)``.

    The idiom sets the umask and restores it in the very next statement, so nothing is
    created in between (``dbm.dumb``). Returns the ids of the reading calls.
    """
    reads: set[int] = set()
    for node in _bounded_walk(tree, 20000):
        body = getattr(node, "body", None)
        if not isinstance(body, list):
            continue
        for first, second in itertools.pairwise(body):
            if not (
                isinstance(first, ast.Assign)
                and len(first.targets) == 1
                and isinstance(first.targets[0], ast.Name)
                and isinstance(first.value, ast.Call)
                and _py_qual(first.value.func, imports) == "os.umask"
                and isinstance(second, ast.Expr)
                and isinstance(second.value, ast.Call)
                and _py_qual(second.value.func, imports) == "os.umask"
            ):
                continue
            args = second.value.args
            if (
                len(args) == 1
                and isinstance(args[0], ast.Name)
                and args[0].id == first.targets[0].id
            ):
                reads.add(id(first.value))
    return reads


_WW_PY_NEEDLES = ("chmod", "umask")
"""Prefilter of :func:`_ww_python`: every finding is a ``chmod``-like or ``umask`` call or a
``chmod`` command line."""


def _ww_py_may_hit(f: _File) -> bool:
    return _py_facts(f).mentions(*_WW_PY_NEEDLES)


def _ww_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _ww_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    module = _py_facts(f).module
    umask_reads = _py_umask_reads(tree, imports) if "umask" in f.source else set()
    for node, env in _py_scoped_calls(_py_facts(f)):
        if not _py_touches(f, node):
            continue
        qual = _py_qual(node.func, imports) or ""
        if qual == "os.umask":
            if id(node) in umask_reads:
                continue
            mask = _py_mode(_py_arg(node, 0, "mask"), 0, env, module)
            if mask is not None and _umask_open(mask):
                hit = _py_hit(
                    f,
                    node,
                    f"umask {mask:03o} lets files created later be world-writable",
                    f"umask {mask:o}",
                    weak=True,
                )
                if hit is not None:
                    yield hit
            continue
        argv_mode = _py_argv_chmod(node, imports)
        if argv_mode is not None:
            hit = _py_hit(f, node, f"chmod {argv_mode} lets every user write", f"chmod {argv_mode}")
            if hit is not None:
                yield hit
            continue
        if qual in ("os.chmod", "os.lchmod", "os.fchmod"):
            mode_node = _py_arg(node, 1, "mode")
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("chmod", "lchmod"):
            mode_node = _py_kw(node, "mode") or (node.args[-1] if node.args else None)
        else:
            continue
        mode = _py_mode(mode_node, 0, env, module)
        if mode is None or not _world_writable(mode):
            continue
        hit = _py_hit(
            f, node, f"chmod to {mode:o} lets every user write the file", f"chmod {mode:o}"
        )
        if hit is not None:
            yield hit


_WW_SINKS = {
    "python": re.compile(r"\b(?:os\.(?:l|f)?chmod|\.\s*l?chmod)\s*\("),
    "javascript": re.compile(
        r"(?:\bfs(?:\.promises)?\s*\.\s*|(?<![\w$.])|\.\s*)(?:l|f)?chmod(?:Sync)?\s*\("
    ),
    "go": re.compile(r"\bos\.Chmod\s*\(|\.\s*Chmod\s*\("),
}
_WW_SINKS["typescript"] = _WW_SINKS["javascript"]
# New languages: chmod-style calls whose mode argument ``_text_mode`` reads.
_WW_SINKS.update(
    {
        "c": re.compile(r"(?<![\w.>])(?:::\s*)?f?chmod(?:at)?\s*\("),
        "php": re.compile(r"(?<![\w$>:\\])\\?l?chmod\s*\("),
        "ruby": re.compile(
            r"\bFile\s*\.\s*l?chmod\s*\(|\bFileUtils\s*\.\s*chmod(?:_R)?\s*\(|\.\s*chmod\s*\("
        ),
        "elixir": re.compile(r"\bFile\s*\.\s*chmod!?\s*\("),
        "r": re.compile(r"\bSys\s*\.\s*chmod\s*\("),
    }
)
_WW_SINKS["cpp"] = _WW_SINKS["c"]
_WW_SINKS["objc"] = _WW_SINKS["c"]
_UMASK_SINKS = {
    "javascript": re.compile(r"\bprocess\s*\.\s*umask\s*\("),
    "go": re.compile(r"\b(?:syscall|unix)\s*\.\s*Umask\s*\("),
}
_UMASK_SINKS["typescript"] = _UMASK_SINKS["javascript"]
_MODE_NUMBER = re.compile(r"\A\s*(?:0[oO]([0-7]{1,6})|0([0-7]{1,6})|([1-9]\d{0,5}|0))\s*\Z")
_MODE_WRAP = re.compile(r"\A\s*(?:(?:os|fs)\s*\.\s*)?FileMode\s*\((.{1,80})\)\s*\Z", re.S)
_MODE_NAME = re.compile(r"\A\s*([A-Za-z_$][\w$]{0,63})\s*\Z")
_PARSE_OCTAL = re.compile(r"\A\s*(?:Number\s*\.\s*)?parseInt\s*\(\s*\x01\s*,\s*8\s*\)\s*\Z")


def _text_mode(
    f: _File,
    view: _View,
    a: int,
    b: int,
    env: _Env | None = None,
    depth: int = 0,
    used: list[_Piece] | None = None,
) -> int | None:
    """The permission bits at ``view.code[a:b]``; a name is read through its bindings in
    ``env``, which are added to ``used``."""
    code = view.code[a:b]
    wrap = _MODE_WRAP.match(code)
    if wrap and depth < 4:
        return _text_mode(f, view, a + wrap.start(1), a + wrap.end(1), env, depth + 1, used)
    e = _expr(f, view, a, b)
    if e.strings:
        literal = e.literal.strip()
        if re.fullmatch(r"0?[0-7]{3,4}", literal) and (
            e.rest.strip() == _S or _PARSE_OCTAL.match(e.rest)
        ):
            return int(literal, 8)
        return None
    name = _MODE_NAME.match(code)
    if name and env is not None and depth < 3 and name.group(1) not in _STAT_BITS:
        pieces = env.lookup(name.group(1))
        if not pieces:
            return None
        if used is not None:
            used.extend(pieces)
        modes = [_text_mode(f, f.view(p.stmt), p.start, p.end, None, depth + 1) for p in pieces]
        ww = [m for m in modes if m is not None and _world_writable(m)]
        return ww[0] if ww else next((m for m in modes if m is not None), None)
    total = 0
    for part in code.split("|"):
        part = part.strip()
        m = _MODE_NUMBER.match(part)
        if m:
            if m.group(1) or m.group(2):
                total |= int(m.group(1) or m.group(2), 8)
            else:
                total |= int(m.group(3))
            continue
        name_part = re.split(r"[.\s]", part)[-1] if part else ""
        if name_part in _STAT_BITS and re.fullmatch(r"[\w.]{1,64}", part):
            total |= _STAT_BITS[name_part]
            continue
        return None
    return total


_WW_JVM = (
    _Pat(
        _JVM_ALL,
        re.compile(r"\.\s*setWritable\s*\(\s*true\s*,\s*false\s*\)"),
        "File made writable by every user",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\bPosixFilePermissions\s*\.\s*fromString\s*\(\s*\"[r-][w-][xsS-][r-][w-][xsS-][r-]w[x-]\"\s*\)"
        ),
        "Permissions let every user write the file",
        view="text",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(r"\b(?:PosixFilePermission\s*\.\s*)?OTHERS_WRITE\b"),
        "Permissions let every user write the file",
        requires=re.compile(
            r"\b(?:add|addAll|of|asList|setOf|mutableSetOf|setPosixFilePermissions)\s*\("
        ),
        unless=re.compile(r"\b(?:remove|removeAll|contains|minus)\s*\(|-=|\bimport\b"),
    ),
)


def _shell_mode_ww(tok: str) -> bool:
    if re.fullmatch(r"[0-7]{1,4}", tok):
        return _world_writable(int(tok, 8))
    sticky = False
    writable = False
    for clause in tok.split(","):
        m = re.fullmatch(r"([ugoa]{0,4})((?:[-+=][rwxXstugo]{0,8}){1,4})", clause)
        if not m:
            return False
        who = m.group(1)
        for op in re.findall(r"[-+=][rwxXstugo]{0,8}", m.group(2)):
            if op[0] in "+=" and "t" in op:
                sticky = True
            if op[0] in "+=" and "w" in op and ("o" in who or "a" in who):
                writable = True
    return writable and not sticky


def _umask_word_open(word: str) -> bool:
    if re.fullmatch(r"[0-7]{1,4}", word):
        return _umask_open(int(word, 8))
    return _shell_mode_ww(word)


def _ww_unit(f: _File, u: _ShUnit) -> Iterator[Hit]:
    for c in _SHELL_COMMAND.finditer(u.code):
        command = c.group(1)
        if command == "curl":
            continue
        words = u.words(c.end())
        found: tuple[int, str] | None = None
        weak = False
        if command == "umask":
            args = [(pos, w) for pos, w in words if not w.startswith("-")]
            if args and _umask_word_open(args[0][1]):
                found, weak = args[0], True
        elif command == "chmod":
            for pos, word in words:
                if word.startswith("--") or re.fullmatch(r"-[Rvfch]{1,5}", word):
                    continue
                if _shell_mode_ww(word):
                    found = (pos, word)
                break
        else:
            for i, (pos, word) in enumerate(words):
                value = None
                if word in ("-m", "-pm", "-mp", "-Dm") and i + 1 < len(words):
                    pos, value = words[i + 1]
                elif word.startswith("--mode="):
                    value = word[7:]
                elif re.fullmatch(r"-m[0-7]{3,4}", word):
                    value = word[2:]
                if value is not None:
                    if _shell_mode_ww(value):
                        found = (pos, value)
                    break
        if found is not None:
            message = (
                f"umask {found[1]} lets files created later be world-writable"
                if command == "umask"
                else f"{command} mode {found[1]} lets every user write"
            )
            hit = _sh_hit(f, u, found[0], message, f"{command} {found[1]}", weak=weak)
            if hit is not None:
                yield hit
            return


def _ww_text(f: _File) -> Iterator[Hit]:
    sink = _WW_SINKS.get(f.lang)
    umask = _UMASK_SINKS.get(f.lang)
    if sink is None and umask is None:
        return

    def calls(stmt: Statement, touched: bool) -> bool:
        """Could the statement hold a call the loop reads (a umask one only if changed)?"""
        return bool(
            (sink is not None and sink.search(stmt.masked))
            or (touched and umask is not None and umask.search(stmt.masked))
        )

    if not (
        (sink is not None and _may_occur(f, sink, "code"))
        or (umask is not None and _may_occur(f, umask, "code"))
    ) or not _any_statement(f, lambda s: calls(s, f.touched(s))):
        return
    for stmt, env in _walk(f):
        touched = f.touched(stmt)
        if not calls(stmt, touched):
            continue
        view = f.view(stmt)
        if umask is not None and touched:
            for m in umask.finditer(view.code):
                parsed = _call_args(f, view, m.end() - 1)
                if parsed is None or len(parsed[1]) != 1:
                    continue
                a, b = parsed[1][0]
                mask = _text_mode(f, view, a, b, env)
                if mask is not None and _umask_open(mask):
                    hit = f.stmt_hit(
                        view,
                        m.start(),
                        f"umask {mask:03o} lets files created later be world-writable",
                        f"umask {mask:o}",
                        weak=True,
                    )
                    if hit is not None:
                        yield hit
        if sink is None:
            continue
        for m in sink.finditer(view.code):
            parsed = _call_args(f, view, m.end() - 1, strict=touched)
            if parsed is None:
                continue
            for a, b in reversed(parsed[1]):
                if f.lang in _NEW_LANGS:
                    named = re.match(r"\s*\w{1,16}\s*=(?![=>])", view.code[a:b])
                    if named:  # R: Sys.chmod(path, mode = "777")
                        a += named.end()
                used: list[_Piece] = []
                mode = _text_mode(f, view, a, b, env, used=used)
                shown = None if mode is None else f"{mode:o}"
                if mode is None and f.lang == "ruby":  # FileUtils.chmod("a+w", path)
                    e = _expr(f, view, a, b)
                    symbolic = e.literal.strip()
                    if e.rest.strip() == _S and re.fullmatch(r"[ugoa+=\-rwxXst,]{2,16}", symbolic):
                        mode, shown = (0o002 if _shell_mode_ww(symbolic) else 0), symbolic
                if not mode:
                    continue  # no mode, or 0: a flags argument (fchmodat(fd, p, 0666, 0))
                if _world_writable(mode):
                    text = ", ".join(_norm(view.text[x:y]) for x, y in parsed[1])
                    bound = [p for p in used if p.stmt is not stmt]
                    if bound:
                        text = f"{text} ({_norm(view.text[a:b])} = {_binding_text(f, bound)})"
                    hit = f.hit(
                        stmt.start + m.start(),
                        _piece_ranges(stmt, used),
                        f"chmod to {shown} lets every user write the file",
                        f"chmod {shown}: {_arg_key(text)}",
                        name_sink=True,
                    )
                    if hit is not None:
                        yield hit
                break


# New languages: permissions given to everyone.


def _mode_group_ww(_f: _File, _view: _View, m: re.Match[str]) -> bool:
    """The mode in the match's first group lets others write (octal, ``0o``, decimal)."""
    n = _MODE_NUMBER.match(m.group(1))
    if n is None:
        return False
    mode = int(n.group(1) or n.group(2), 8) if (n.group(1) or n.group(2)) else int(n.group(3))
    return _world_writable(mode)


def _perl_chmod_evidence(_f: _File, view: _View, m: re.Match[str]) -> str:
    """``chmod 777: 0777, $path`` for Perl's ``chmod MODE, LIST``: the mode and the targets,
    as the other languages' chmod evidence names its arguments."""
    n = _MODE_NUMBER.match(m.group(1))
    if n is None:
        return m.group(0)
    octal = n.group(1) or n.group(2)
    shown = f"{int(octal, 8) if octal else int(n.group(3)):o}"
    code = view.code
    head = m.group(0)[: m.start(1) - m.start()]
    if "(" in head:
        lo = m.start() + head.index("(") + 1
        close = _close(code, lo - 1)
        hi = close if close is not None else len(code)
    else:
        lo = m.start(1)
        hi = _bare_end(code, lo)
    text = ", ".join(_norm(view.text[x:y]) for x, y in _split(code, lo, hi))
    return f"chmod {shown}: {_arg_key(text)}"


_WW_NEW = (
    _Pat(
        _PERL,
        re.compile(r"(?<![\w$>:&])chmod\s*(?:\(\s*)?(0[0-7]{3,4}|0o[0-7]{3,4}|[1-9]\d{0,3})\b"),
        "chmod lets every user write the file",
        check=_mode_group_ww,
        evidence=_perl_chmod_evidence,
    ),
    _Pat(
        _SWIFT,
        re.compile(r"\bposixPermissions\s*:\s*(0o[0-7]{3,4}|\d{1,4})\b"),
        "Permissions let every user write the file",
        requires=re.compile(r"\bsetAttributes\s*\("),
        check=_mode_group_ww,
    ),
    _Pat(
        _CS,
        re.compile(r"\bUnixFileMode\s*\.\s*OtherWrite\b"),
        "Permissions let every user write the file",
        requires=re.compile(r"\bSetUnixFileMode\s*\(|\bUnixFileMode\s*=(?!=)"),
        unless=re.compile(r"&\s*~|\bHasFlag\s*\("),
    ),
    _Pat(
        _CS,
        re.compile(
            r"\bFileSystemAccessRule\s*\(\s*\"Everyone\"\s*,\s*FileSystemRights\s*\.\s*"
            r"(?:FullControl|Modify|Write)\b"
        ),
        "Everyone may write the file",
        view="text",
    ),
    _Pat(
        _PS,
        re.compile(
            r"\bicacls(?:\.exe)?\b[^|;\n]{0,300}?/grant(?::r)?\s+[\"']?(?:Everyone|\*S-1-1-0)\s*:"
            r"\s*(?:\([A-Z]{1,4}\)){0,3}\(?(?:F|M|W)\b|\bFileSystemAccessRule\b\s*(?:(?:\(|-ArgumentList)"
            r"\s*)?(?:\(\s*)?[\"']Everyone[\"']\s*,\s*[\"']?(?:FullControl|Modify|Write)\b",
            re.I,
        ),
        "Everyone may write the file",
        view="text",
    ),
    _Pat(
        frozenset({"cpp"}),
        re.compile(r"\bperms\s*::\s*(?:all|others_write|others_all)\b"),
        "Permissions let every user write the file",
        requires=re.compile(r"\bpermissions\s*\("),
        unless=re.compile(r"\bperm_options\s*::\s*remove\b"),
    ),
)


@rule(
    id="security/world-writable",
    severity="error",
    title="File or directory made world-writable",
    languages=_CODE
    | _SHELL
    | {"dockerfile", "yaml"}
    | _SCALA
    | _GROOVY
    | _CS
    | _C_FAMILY
    | _SWIFT
    | _PHP
    | _RUBY
    | _PERL
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "Any local user or process can replace or change a world-writable file, which turns a "
        "config, script or binary into a way to run code as its owner."
    ),
    hint="Grant write access to the owner (and group) only, e.g. 0o755 or 0o644.",
    tags={"security", "cwe-732"},
)
def world_writable(ctx: FileContext) -> Iterator[Hit]:
    """Explicit permission changes that give others write access.

    ``os.chmod``/``Path.chmod`` (Python), ``fs.chmod*`` (JS/TS), ``os.Chmod``
    and ``File.Chmod`` (Go) with a mode whose others-write bit is set (octal,
    decimal, ``stat`` constants combined with ``|``, ``os.ModePerm``, string
    modes, ``int('777', 8)``, ``parseInt('777', 8)``, ``os.FileMode(0777)``,
    or a variable or module constant holding one); ``chmod`` run through
    ``subprocess`` with an argv list; ``setWritable(true, false)``,
    ``PosixFilePermissions.fromString`` with others-write and
    ``OTHERS_WRITE`` added to a set (Java/Kotlin); shell ``chmod`` (any path
    to it) with an octal or symbolic mode, quoted or not (``o+w``, ``a+w``,
    ``a=rwx``), and ``mkdir -m``/``install -m``, in shell files, Dockerfile
    ``RUN`` and workflow ``run:`` scripts. Warning: a umask that clears the
    others-write bit (``umask 000``, ``os.umask(0)``, ``process.umask(0)``,
    ``syscall.Umask(0)``). Outside Python, the evidence of a ``chmod``-style
    call names its arguments, so a changed path reports again, and when only
    the variable holding the mode changed, the finding is reported there and
    names the sink's line.

    Ignores: modes with the sticky bit (``1777``: a shared ``/tmp``-style
    directory), creation modes the umask still applies to (``os.makedirs``,
    ``os.open``, ``os.WriteFile``, ``fs.mkdir``), ``chmod +w`` without a
    who-part (umask applies), modes held in variables it cannot resolve, and
    ``OTHERS_WRITE`` being removed or checked.

    New languages: ``chmod``/``fchmod`` (C family, PHP), ``File.chmod``/
    ``FileUtils.chmod`` with an octal or symbolic mode (Ruby), ``chmod``
    (Perl), ``File.chmod`` (Elixir), ``Sys.chmod`` (R), ``setAttributes`` with
    ``posixPermissions`` (Swift), ``UnixFileMode.OtherWrite`` and
    ``FileSystemAccessRule("Everyone", ...Write)`` (C#), ``icacls /grant
    Everyone:F`` and ``FileSystemAccessRule`` (PowerShell),
    ``std::filesystem::perms::all`` (C++), the Java patterns in Scala and
    Groovy. Creation modes (``mkdir``) stay ignored.
    """
    f = _File(ctx)
    if f.lang in ("shell", "dockerfile", "yaml"):
        if f.lang != "yaml" or ctx.file_class == "workflow":
            for u in _sh_units(f):
                yield from _ww_unit(f, u)
        return
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _ww_python(f, tree)
            return
    yield from _ww_text(f)
    yield from _scan(f, _WW_JVM + _WW_NEW)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/archive-extraction -----------------------------------------------------------------


def _archive_unguarded(f: _File, _view: _View, _m: re.Match[str]) -> bool:
    src = f.source
    if f.lang == "go":
        return not any(s in src for s in ("HasPrefix(", "IsLocal(", "filepath.Rel(", "securejoin"))
    if f.lang in _JVM_ALL:
        return not (
            "startsWith(" in src
            and any(
                s in src
                for s in ("normalize()", "canonicalPath", "getCanonicalPath", "toRealPath(")
            )
        )
    if f.lang in _JS:
        return not (
            "startsWith(" in src
            and any(s in src for s in ("path.resolve(", "path.normalize(", "resolve("))
        )
    if f.lang == "csharp":
        return not ("StartsWith(" in src and "GetFullPath(" in src)
    if f.lang == "ruby":
        return not ("start_with?" in src and ("expand_path" in src or "realpath" in src))
    return True


def _tar_receiver(_f: _File, view: _View, m: re.Match[str]) -> bool:
    receiver = view.code[max(0, m.start() - 64) : m.start()]
    return "zip" not in receiver.lower().rsplit(None, 1)[-1] if receiver.strip() else True


_ARCHIVE_PATS = (
    _Pat(
        _PY,
        re.compile(r"\.\s*extract(?:all)?\s*\("),
        "tar extraction without a filter can write outside the target directory",
        unless=re.compile(r"\bfilter\s*="),
        file_has=("tarfile",),
        check=_tar_receiver,
    ),
    _Pat(
        _PY,
        re.compile(r"\bshutil\.unpack_archive\s*\("),
        "unpack_archive without a filter can write outside the target directory",
        unless=re.compile(r"\bfilter\s*="),
    ),
    _Pat(
        _JS,
        re.compile(r"\.\s*extractAllTo\s*\("),
        "Archive extracted without checking entry paths (zip slip)",
        file_has=("adm-zip",),
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bpath\s*\.\s*(?:join|resolve)\s*\([^;]{0,300}?\b\w{1,32}\s*\.\s*(?:entryName|fileName|path)\b"
        ),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=(
            "adm-zip",
            "unzipper",
            "yauzl",
            "tar-stream",
            "jszip",
            "decompress",
            "node-stream-zip",
        ),
        check=_archive_unguarded,
    ),
    _Pat(
        _GO,
        re.compile(r"\b(?:filepath|path)\.Join\s*\([^;]{0,300}?\b\w{1,32}\.Name\b(?!\s*\()"),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=('"archive/zip"', '"archive/tar"'),
        check=_archive_unguarded,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"(?:\bnew\s+File(?:OutputStream)?\s*\(|(?<![\w.])File\s*\(|\bPaths\s*\.\s*get\s*\(|\bPath\s*\.\s*of\s*\(|\.\s*resolve\s*\()[^;]{0,300}?(?:\.\s*getName\s*\(\s*\)|\b\w{0,24}[eE]ntry\s*\.\s*name\b)"
        ),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=("ZipEntry", "ArchiveEntry", "JarEntry", "ZipInputStream", "ZipFile"),
        check=_archive_unguarded,
    ),
)


_ARCHIVE_NEW = (
    _Pat(
        _CS,
        re.compile(
            r"(?:\bPath\s*\.\s*Combine|\.\s*ExtractToFile)\s*\([^;]{0,300}?\b\w{0,24}[eE]ntry\s*\."
            r"\s*(?:FullName|Key)\b"
        ),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=("ZipArchive", "ZipFile", "TarEntry", "IArchiveEntry", "ZipEntry"),
        check=_archive_unguarded,
    ),
    _Pat(
        _RUBY,
        re.compile(
            r"\bFile\s*\.\s*join\s*\([^;]{0,300}?\b\w{0,24}entry\s*\.\s*(?:name|full_name)\b"
        ),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=("Zip::", "TarReader", "Gem::Package", "Archive::"),
        check=_archive_unguarded,
    ),
)


@rule(
    id="security/archive-extraction",
    severity="warning",
    title="Archive extracted without path checks",
    languages=_CODE | _SCALA | _GROOVY | _CS | _RUBY,
    rationale=(
        "Archive entries may be named ../../something or be absolute paths or links, so "
        "extracting them unchecked can overwrite files outside the target (zip slip)."
    ),
    hint=(
        "Use a safe extraction filter (tarfile filter='data') or check each resolved "
        "path stays inside the target."
    ),
    tags={"security", "cwe-22"},
)
def archive_extraction(ctx: FileContext) -> Iterator[Hit]:
    """Extraction or entry-name joins with no path containment.

    Python: ``tarfile`` ``extractall``/``extract`` and ``shutil.unpack_archive``
    without ``filter=``. JS/TS: adm-zip ``extractAllTo``, ``path.join`` with an
    entry's ``entryName``/``fileName``/``path``. Go: ``filepath.Join`` with an
    archive header's ``Name``. Java/Kotlin: ``new File``/``Paths.get``/
    ``resolve`` with an entry's ``getName()``.

    Python reads the receiver's origin (``tarfile.open``, ``TarFile`` or a
    ``zipfile`` object, assigned or bound by ``with``) and counts only the
    ``data`` and ``tar`` filters (and custom callables) as filters;
    ``filter=None`` and ``fully_trusted`` do not filter.

    Ignores: ``zipfile`` (it strips ``..`` and absolute paths), receivers of
    unknown origin named like zip files in modules that import ``zipfile``,
    and files that check the result (``HasPrefix``/``IsLocal``/
    ``filepath.Rel`` in Go, ``normalize`` or ``getCanonicalPath`` plus
    ``startsWith`` in Java, ``resolve`` plus ``startsWith`` in JS).

    New languages: ``Path.Combine``/``ExtractToFile`` with an entry's
    ``FullName`` (C#, unless the file checks ``GetFullPath`` plus
    ``StartsWith``), ``File.join`` with an entry's ``name`` (Ruby, unless
    ``expand_path`` plus ``start_with?``), the Java patterns in Scala and
    Groovy.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _archive_python(f, tree)
            return
    yield from _scan(f, _ARCHIVE_PATS + _ARCHIVE_NEW)


def _tar_filter_safe(node: ast.AST) -> bool:
    text = _py_str(node)
    if text is not None:
        return text in ("data", "tar")
    if isinstance(node, ast.Constant):
        return False
    name = (_py_dotted(node) or "").rsplit(".", 1)[-1]
    return name != "fully_trusted_filter"


def _archive_kind(qual: str) -> str | None:
    if qual.startswith("tarfile.") or qual.endswith(("TarFile", "TarFile.open")):
        return "tar"
    if "zipfile" in qual or qual.endswith("ZipFile"):
        return "zip"
    return None


_ARCHIVE_PY_NEEDLES = ("unpack_archive", "tarfile", "TarFile")
"""Prefilter of :func:`_archive_python`: a finding is ``shutil.unpack_archive`` or an
``extract``/``extractall`` that needs a ``tarfile`` import or a ``tarfile``/``TarFile``
receiver."""


def _archive_py_may_hit(f: _File) -> bool:
    return _py_facts(f).mentions(*_ARCHIVE_PY_NEEDLES)


def _archive_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _archive_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    quals = set(imports.values())
    has_tar = any(q.split(".", 1)[0] == "tarfile" for q in quals)
    has_zip = any(q.split(".", 1)[0] == "zipfile" for q in quals)
    origins: dict[str, set[str | None]] = {}
    for node in _py_facts(f).nodes:
        pairs: list[tuple[ast.AST, ast.AST]] = []
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            pairs.append((node.targets[0], node.value))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            pairs.extend((i.optional_vars, i.context_expr) for i in node.items if i.optional_vars)
        for target, value in pairs:
            if isinstance(target, ast.Name):
                kind = None
                if isinstance(value, ast.Call):
                    kind = _archive_kind(_py_qual(value.func, imports) or "")
                origins.setdefault(target.id, set()).add(kind)
    for node in _py_facts(f).nodes:
        if not isinstance(node, ast.Call) or not _py_touches(f, node):
            continue
        qual = _py_qual(node.func, imports) or ""
        if qual == "shutil.unpack_archive":
            flt = _py_kw(node, "filter")
            if flt is not None and _tar_filter_safe(flt):
                continue
            message = "unpack_archive without a filter can write outside the target directory"
            hit = _py_hit(f, node, message, "shutil.unpack_archive")
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("extract", "extractall"):
            flt = _py_kw(node, "filter")
            if flt is not None and _tar_filter_safe(flt):
                continue
            receiver = node.func.value
            kinds: set[str | None]
            if isinstance(receiver, ast.Call):
                kinds = {_archive_kind(_py_qual(receiver.func, imports) or "")}
            elif isinstance(receiver, ast.Name):
                kinds = origins.get(receiver.id, {None})
            else:
                kinds = {None}
            if "tar" not in kinds:
                if not has_tar or kinds == {"zip"}:
                    continue
                name = (_py_dotted(receiver) or "").lower()
                if has_zip and "zip" in name.rsplit(".", 1)[-1]:
                    continue
            message = "tar extraction without a filter can write outside the target directory"
            hit = _py_hit(f, node, message, f".{node.func.attr}(")
        else:
            continue
        if hit is not None:
            yield hit


# --- security/xss-sink ---------------------------------------------------------------------------

_REQUEST_SOURCES = {
    "python": re.compile(
        r"\brequest\s*\.\s*(?:args|form|values|GET|POST|query_params|path_params|files|json|cookies|data|match_info)\b"
        r"|\brequest\s*\.\s*get_json\s*\("
    ),
    "javascript": re.compile(
        r"\breq(?:uest)?\s*\.\s*(?:params|query|body|files?|cookies)\b|\bctx\s*\.\s*(?:params|query|request\s*\.\s*body)\b"
        r"|\breq(?:uest)?\s*\.\s*(?:param|json|formData|parseBody)\s*\("
        r"|\bsearchParams\s*\.\s*(?:get|getAll)\s*\("
    ),
    "go": re.compile(
        r"\br\s*\.\s*(?:URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*Get|FormValue|PostFormValue|PathValue)\s*\(|\bmux\s*\.\s*Vars\s*\(|\bc\s*\.\s*(?:Param|Query|PostForm|DefaultQuery|Params\s*\.\s*ByName)\s*\(|\bchi\s*\.\s*URLParam\s*\("
        r"|\bc\s*\.\s*(?:QueryParam|QueryParams|FormValue|GetQuery|GetPostForm|QueryArray|PostFormArray)\s*\("
        r"|\br\s*\.\s*(?:Form|PostForm)\s*\.\s*Get\s*\("
    ),
    "java": re.compile(
        r"\b\w{1,32}\s*\.\s*(?:getParameter|getHeader|getPathInfo|getQueryString)\s*\(|\bcall\s*\.\s*(?:parameters|request\s*\.\s*queryParameters)\s*\["
    ),
}
_REQUEST_SOURCES["typescript"] = _REQUEST_SOURCES["javascript"]
_REQUEST_SOURCES["kotlin"] = _REQUEST_SOURCES["java"]
"""Request values (shared with ``request-path-traversal`` and the request-flow rules):
Flask/Django/Starlette, Express/Koa/Fastify, Next.js route handlers (``searchParams``,
``request.json()``), Hono (``c.req.param``/``query``/``json``), Go net/http, gin, Echo,
chi and gorilla, servlets and Ktor."""
_SANITIZED = re.compile(
    r"\b(?:DOMPurify|sanitize\w{0,20}|escape\w{0,20}|purify|xss|filterXSS|encodeHTML|htmlEscape)"
    r"\s*[.(]|\b(?:textContent|innerText)\b",
    re.I,
)
"""A sanitizer or escaper *called* on the value (not a name that starts with ``sanitize``)."""
_HTML_SHAPE = re.compile(r"<[A-Za-z!/]")

_XssFound = tuple[int, int, list[_Piece]]
_XssCheck = Callable[[_File, _View, _Env, re.Match[str]], "_XssFound | None"]


def _xss_value(f: _File, view: _View, env: _Env, a: int, b: int) -> _XssFound | None:
    """A non-literal, unsanitized value at ``view.code[a:b]`` (and the bindings it came from)."""
    if a >= b or _SANITIZED.search(view.text[a:b]):
        return None
    if f.lang == "ruby" and _RUBY_ESCAPED.search(view.text[a:b]):
        return None
    e = _expr(f, view, a, b)
    kind = _lkind(f, e)
    if kind is None:
        return None
    if kind != "variable":
        return a, b, []
    pieces = env.lookup(e.rest.strip()) or []
    if pieces:
        texts = [f.view(p.stmt).text[p.start : p.end] for p in pieces]
        if any(_SANITIZED.search(t) for t in texts):
            return None
        if all(_lkind(f, x) is None for x in _binding_exprs(f, pieces)):
            return None
    return a, b, pieces


def _xss_rhs(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
    rest = view.code[m.end() :]
    end = len(rest.rstrip().rstrip(";"))
    return _xss_value(f, view, env, m.end(), m.end() + end)


def _xss_arg(index: int, *, html: bool = False) -> _XssCheck:
    """Argument ``index`` of the call; with ``html``, only a built string that holds markup."""

    def check(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
        parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
        if parsed is None or len(parsed[1]) <= index:
            return None
        a, b = parsed[1][index]
        if html:
            e = _expr(f, view, a, b)
            if _kind(e) not in _BUILT or not _HTML_SHAPE.search(e.literal):
                return None
        return _xss_value(f, view, env, a, b)

    return check


def _xss_html_prop(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
    rest = view.code[m.end() : m.end() + 400]
    close = re.search(r"\}", rest)
    end = m.end() + (close.start() if close else len(rest))
    return _xss_value(f, view, env, m.end(), end)


def _html_object(f: _File, view: _View, env: _Env, a: int, b: int) -> _XssFound | None:
    """The ``__html`` value of an object literal in ``view.code[a:b]``."""
    m = re.compile(r"\b__html\s*:").search(view.code, a, b)
    if m is None:
        return None
    end = m.end()
    depth = 0
    while end < b:
        c = view.code[end]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            break
        end += 1
    return _xss_value(f, view, env, m.end(), end)


def _xss_html_expr(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
    """``dangerouslySetInnerHTML={markup}`` or ``={createMarkup(html)}``."""
    close = _close(view.code, m.end() - 1)
    if close is None:
        return None
    a, b = m.end(), close
    if _SANITIZED.search(view.text[a:b]):
        return None
    e = _expr(f, view, a, b)
    kind = _kind(e)
    if kind == "call result":
        args = e.rest[e.rest.find("(") + 1 :]
        return (a, b, []) if _value_names(args) or _I in args else None
    if kind != "variable":
        return None
    pieces = env.lookup(e.rest.strip()) or []
    for p in pieces[:4]:
        found = _html_object(f, f.view(p.stmt), env, p.start, p.end)
        if found is not None:
            return a, b, pieces
    return None


def _xss_server(source: re.Pattern[str], index: int) -> _XssCheck:
    """A response body: a built string holding markup and a request value (V2)."""

    def check(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
        if m.group(0).lstrip().startswith("return"):
            rest = view.code[m.end() :]
            a, b = m.end(), m.end() + len(rest.rstrip().rstrip(";"))
        else:
            parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
            if parsed is None or len(parsed[1]) <= index:
                return None
            a, b = parsed[1][index][0], parsed[1][-1][1]
        if _SANITIZED.search(view.text[a:b]):
            return None
        e = _expr(f, view, a, b)
        texts, literal, pieces = [view.text[a:b]], e.literal, []
        kind = _kind(e)
        if kind == "variable":
            pieces = env.lookup(e.rest.strip()) or []
            exprs = _binding_exprs(f, pieces)
            texts = [f.view(p.stmt).text[p.start : p.end] for p in pieces]
            literal = " ".join(x.literal for x in exprs)
            kind = next((k for k in map(_kind, exprs) if k in _BUILT), None)
        elif kind not in _BUILT and not (kind and "%" in literal and f.lang == "go"):
            return None
        if kind is None or not _HTML_SHAPE.search(literal):
            return None
        if not any(source.search(t) for t in texts) or any(_SANITIZED.search(t) for t in texts):
            return None
        return a, b, pieces

    return check


def _xss_whole(_f: _File, _view: _View, _env: _Env, m: re.Match[str]) -> _XssFound | None:
    return m.start(), m.end(), []


_GO_IMPORT_BEFORE = re.compile(
    r"[ \t]*(?:import[ \t]*)?(?:\([ \t]*)?(?:[A-Za-z_]\w{0,31}[ \t]+|\.[ \t]*)?"
)
_GO_IMPORT_AFTER = re.compile(r"[ \t]*(?:\)|;|//|\n|\Z)")


def _xss_go_import(_f: _File, view: _View, _env: _Env, m: re.Match[str]) -> _XssFound | None:
    """An import path on its own (``import "x"``, a line of an import block, an alias).

    The same string elsewhere (a map key in a generated manifest) is no import.
    """
    text = view.text
    before = text[text.rfind("\n", 0, m.start()) + 1 : m.start()]
    if _GO_IMPORT_BEFORE.fullmatch(before) is None:
        return None
    if _GO_IMPORT_AFTER.match(text, m.end()) is None:
        return None
    return m.start(), m.end(), []


@dataclass(frozen=True, slots=True)
class _XssPat:
    langs: frozenset[str]
    regex: re.Pattern[str]
    message: str
    check: _XssCheck
    view: str = "code"
    file_has: tuple[str, ...] = ()
    file_lacks: tuple[str, ...] = ()


_XSS_DOM = "HTML built from a value is written to the DOM"
_XSS_RESPONSE = "HTML built from a request value is sent as the response"

_RUBY_ESCAPED = re.compile(
    r"\b(?:h|html_escape\w{0,8}|escape_once|json_escape|strip_tags|sanitize|safe_join|"
    r"content_tag|link_to)\s*\(|\bERB\s*::\s*Util\b|\btag\s*\."
)
"""Rails escaping and tag helpers: their output is already escaped."""
_PHP_ESCAPED = re.compile(
    r"\b(?:htmlspecialchars|htmlentities|esc_\w{1,20}|intval|absint|floatval|urlencode|"
    r"rawurlencode|json_encode|wp_kses\w{0,20}|strip_tags|filter_var|filter_input|sanitize_\w{1,30}|"
    r"number_format|count|is_numeric|e)\s*\(|\(\s*int\s*\)",
    re.I,
)
_PHP_ECHO_INPUT = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s*\[\s*[\"'](?:PHP_SELF|REQUEST_URI|QUERY_STRING|"
    r"PATH_INFO|HTTP_[A-Z_]{1,40})[\"']"
)
_PHP_GUARD_CALL = re.compile(
    r"\b(?:isset|empty|array_key_exists|is_array|is_string)\s*\([^()]{0,200}\)", re.I
)


def _open_before(code: str, i: int) -> int | None:
    """Index of the bracket opening the one closed at ``code[i]``, or ``None`` nearby."""
    depth = 0
    for j in range(i, max(i - 4000, -1), -1):
        c = code[j]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            depth -= 1
            if depth == 0:
                return j
    return None


def _receiver_start(code: str, end: int) -> int:
    """Start of the receiver ending at ``code[end]``: names, ``.``/``::`` paths, calls, indexes."""
    j = end
    floor = max(end - 400, 0)
    while j > floor:
        c = code[j - 1]
        if c in ")]}":
            opened = _open_before(code, j - 1)
            if opened is None:
                break
            j = opened
        elif c.isalnum() or c in "_@$?!.:":
            j -= 1
        else:
            break
    return j


def _xss_html_safe(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
    """``x.html_safe`` on a value that is not a plain literal and not escaped (Ruby).

    The value is the receiver: a string, or an expression whose bindings in
    scope are followed (a name bound only to literals or escaped values is safe).
    """
    base = view.stmt.start
    end = len(view.code[: m.start()].rstrip())
    span = next((s for s in view.strings if s.end - base == end), None)
    if span is not None:
        unsafe = any(
            not _interp_safe(f, c) and not _RUBY_ESCAPED.search(c) and not _SANITIZED.search(c)
            for c in f.interp_codes(span)
        )
        return (span.start - base, end, []) if unsafe else None
    before = view.code[:end]
    if not before or before.endswith(("(", ",", "=")):
        return None
    if _RUBY_ESCAPED.search(view.text) or _SANITIZED.search(view.text):
        return None
    start = _receiver_start(view.code, end)
    if start >= end:
        return m.start(), m.end(), []
    pieces = env.lookup(view.code[start:end].strip()) or []
    if pieces:
        texts = [f.view(p.stmt).text[p.start : p.end] for p in pieces]
        if any(_RUBY_ESCAPED.search(t) or _SANITIZED.search(t) for t in texts):
            return None
        if all(_lkind(f, x) is None for x in _binding_exprs(f, pieces)):
            return None
    return start, end, pieces


def _php_unescaped_input(text: str) -> bool:
    """Request input in ``text`` outside guard calls, with no escaping call (PHP)."""
    text = _PHP_GUARD_CALL.sub(" ", text)
    return _PHP_ECHO_INPUT.search(text) is not None and _PHP_ESCAPED.search(text) is None


_PHP_VAR = re.compile(r"\$[A-Za-z_]\w{0,63}")
_PHP_VAR_ONLY = re.compile(r"\{?\s{0,4}(\$[A-Za-z_]\w{0,63})\s{0,4}\}?")
_PHP_MEMBER_NEXT = re.compile(r"\s{0,8}(?:\[|->|::|\()")
_PHP_PASS_THROUGH = re.compile(
    r"(?<![\w$>:\\])(?:wp_unslash|stripslashes|stripcslashes|trim|ltrim|rtrim|urldecode|"
    r"rawurldecode|strval|strtolower|strtoupper|html_entity_decode|htmlspecialchars_decode)"
    r"\s{0,4}\Z",
    re.I,
)
"""Calls that return their argument's text: ``wp_unslash($_GET['q'])`` is still the input."""
_CALL_OR_INDEX_BEFORE = re.compile(r"[\w$\])]\s{0,4}\Z")


def _php_top_level(code: str, a: int, pos: int) -> bool:
    """``code[pos]`` is in no bracket opened after ``a`` but groupings and pass-through calls."""
    stack: list[bool] = []
    for j in range(a, pos):
        c = code[j]
        if c in "([{":
            before = code[max(a, j - 32) : j]
            stack.append(
                c == "("
                and (
                    _PHP_PASS_THROUGH.search(before) is not None
                    or _CALL_OR_INDEX_BEFORE.search(before) is None
                )
            )
        elif c in ")]}" and stack:
            stack.pop()
    return all(stack)


def _php_input_value(f: _File, p: _Piece) -> bool:
    """The value bound is request input itself, not escaped and not a call made with it."""
    v = f.view(p.stmt)
    text, code = v.text[p.start : p.end], v.code[p.start : p.end]
    for g in _PHP_GUARD_CALL.finditer(text):
        blank = " " * (g.end() - g.start())
        text = text[: g.start()] + blank + text[g.end() :]
        code = code[: g.start()] + blank + code[g.end() :]
    if _PHP_ESCAPED.search(text):
        return False
    return any(_php_top_level(code, 0, i.start()) for i in _PHP_ECHO_INPUT.finditer(text))


def _xss_php_echo(f: _File, view: _View, env: _Env, m: re.Match[str]) -> _XssFound | None:
    """Request input echoed in the statement without an escaping call (PHP); the value is
    what follows ``echo``, ``print``, ``printf`` or ``<?=``.

    A variable echoed whole (not an element, a property or a call argument) is followed
    to its bindings in scope: ``$q = $_GET['q']; echo $q;``. A binding counts when its
    value is the input itself, unescaped (``wp_unslash`` and the like pass it through).
    """
    rest = view.text[m.end() :].rstrip()
    rest = rest.removesuffix("?>").rstrip().rstrip(";")
    span = (m.end(), m.end() + max(len(rest), 0))
    if _php_unescaped_input(view.text[m.end() :]):
        return *span, []
    if _PHP_ESCAPED.search(_PHP_GUARD_CALL.sub(" ", view.text[m.end() :])):
        return None
    code, base = view.code, view.stmt.start
    names = [
        v.group(0)
        for v in _PHP_VAR.finditer(code, m.end())
        if _PHP_MEMBER_NEXT.match(code, v.end()) is None
        and _php_top_level(code, m.end(), v.start())
    ]
    for s in view.strings:
        if s.start - base >= m.end() and _php_top_level(code, m.end(), s.start - base):
            names += [v.group(1) for c in f.interp_codes(s) if (v := _PHP_VAR_ONLY.fullmatch(c))]
    pieces = [
        p
        for name in list(dict.fromkeys(names))[:16]
        for p in (env.lookup(name) or [])[:16]
        if _php_input_value(f, p)
    ]
    return (*span, pieces) if pieces else None


_XSS_NEW = (
    _XssPat(
        _RUBY,
        re.compile(r"\.\s*html_safe\b(?!\?)"),
        "Value marked html_safe skips escaping",
        _xss_html_safe,
    ),
    _XssPat(
        _RUBY,
        re.compile(r"(?<![\w.:@$])raw\s*\("),
        "Value rendered raw skips escaping",
        _xss_arg(0),
    ),
    _XssPat(
        _PHP,
        re.compile(r"<\?=|(?<![\w$>:\\])(?:echo|print)\b|(?<![\w$>:\\])printf\s*\("),
        "Request input echoed into the page without escaping",
        _xss_php_echo,
        view="text",
    ),
    _XssPat(
        _CS,
        re.compile(
            r"\b[Hh]tml\s*\.\s*Raw\s*\(|\bnew\s+(?:HtmlString|MvcHtmlString)\s*\(|"
            r"\bMvcHtmlString\s*\.\s*Create\s*\("
        ),
        "Value rendered as raw HTML skips encoding",
        _xss_arg(0),
    ),
    _XssPat(
        _ELIXIR,
        re.compile(r"(?:\bPhoenix\.HTML\.|(?<![\w.:]))raw\s*\("),
        "Value rendered raw skips escaping",
        _xss_arg(0),
    ),
)

_XSS_PATS = (
    _XssPat(_JS, re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)"), _XSS_DOM, _xss_rhs),
    _XssPat(
        _JS,
        re.compile(r"\[\s*[\"'`](?:innerHTML|outerHTML)[\"'`]\s*\]\s*\+?=(?!=)"),
        _XSS_DOM,
        _xss_rhs,
        view="text",
    ),
    _XssPat(_JS, re.compile(r"\.\s*insertAdjacentHTML\s*\("), _XSS_DOM, _xss_arg(1)),
    _XssPat(
        _JS,
        re.compile(r"\.\s*(?:setHTMLUnsafe|createContextualFragment)\s*\(|\bparseHTMLUnsafe\s*\("),
        _XSS_DOM,
        _xss_arg(0),
    ),
    _XssPat(
        _JS,
        re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
        "HTML built from a value is written to the document",
        _xss_arg(0),
    ),
    _XssPat(
        _JS,
        re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:"),
        "Raw HTML rendered from a value",
        _xss_html_prop,
    ),
    _XssPat(
        _JS,
        re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{(?!\s*\{)"),
        "Raw HTML rendered from a value",
        _xss_html_expr,
    ),
    _XssPat(
        _JS,
        re.compile(
            r"(?:(?:\$|\bjQuery)\s*\([^;]{0,200}?\)|(?<![\w$])\$[A-Za-z_][\w$]{0,63})"
            r"\s*\.\s*html\s*\("
        ),
        _XSS_DOM,
        _xss_arg(0),
    ),
    _XssPat(
        _JS,
        re.compile(
            r"(?:(?:\$|\bjQuery)\s*\([^;]{0,200}?\)|(?<![\w$])\$[A-Za-z_][\w$]{0,63})"
            r"\s*\.\s*(?:append|prepend|before|after|replaceWith)\s*\("
        ),
        _XSS_DOM,
        _xss_arg(0, html=True),
    ),
    _XssPat(
        _JS,
        re.compile(r"\.\s*bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\("),
        "Value marked as trusted skips Angular's sanitizer",
        _xss_arg(0),
    ),
    _XssPat(
        _JS,
        re.compile(r"(?<![\w$.])unsafeHTML\s*\("),
        "Raw HTML rendered from a value",
        _xss_arg(0),
        file_has=("unsafe-html", "unsafeHTML"),
    ),
    _XssPat(
        _JS,
        re.compile(r"\brehypePlugins\b[^;]{0,300}?\brehypeRaw\b"),
        "Markdown rendered with raw HTML and no sanitizer",
        _xss_whole,
        file_lacks=("rehypeSanitize", "rehype-sanitize"),
    ),
    _XssPat(
        _JS,
        re.compile(r"\bres\s*\.\s*(?:send|write|end)\s*\("),
        _XSS_RESPONSE,
        _xss_server(_REQUEST_SOURCES["javascript"], 0),
    ),
    _XssPat(
        _PY,
        re.compile(
            r"(?<![\w.])(?:make_response|HttpResponse|HTMLResponse)\s*\(|\breturn\b(?=\s*f?[\"'(])"
        ),
        _XSS_RESPONSE,
        _xss_server(_REQUEST_SOURCES["python"], 0),
        view="text",
    ),
    _XssPat(
        _GO,
        re.compile(r"\bfmt\s*\.\s*Fprintf\s*\(|\bio\s*\.\s*WriteString\s*\("),
        _XSS_RESPONSE,
        _xss_server(_REQUEST_SOURCES["go"], 1),
    ),
    _XssPat(
        _GO,
        re.compile(r"\b\w{1,32}\s*\.\s*Write\s*\(\s*\[\]byte\s*\("),
        _XSS_RESPONSE,
        _xss_server(_REQUEST_SOURCES["go"], 0),
    ),
    _XssPat(
        _GO,
        re.compile(r"\"text/template\""),
        "text/template does not escape HTML written to a response",
        _xss_go_import,
        view="text",
        file_has=("http.ResponseWriter",),
    ),
    _XssPat(
        _JVM,
        re.compile(
            r"\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|printf|format|append)\s*\("
        ),
        _XSS_RESPONSE,
        _xss_server(_REQUEST_SOURCES["java"], 0),
    ),
)
_TEMPLATE_RAW = re.compile(r"\bv-html\s*=|\{@html\s")


def _xss_trusted(f: _File) -> tuple[_XssPat, ...]:
    """Python ``mark_safe``/``Markup`` and Go ``template.HTML`` under the names the file imports."""
    if f.lang == "python":
        names = {"mark_safe", "Markup", "SafeString", "SafeText"}
        tree = _py_tree(f)
        if tree is not None:
            names.update(
                local
                for local, qual in _py_facts(f).imports.items()
                if qual.rsplit(".", 1)[-1] in names and local.isidentifier()
            )
        return (
            _XssPat(
                _PY,
                re.compile(
                    r"(?<![\w.])(?:" + _alternation(names) + r")\s*\(|\bmarkupsafe\.Markup\s*\("
                ),
                "Value marked safe HTML skips escaping",
                _xss_arg(0),
            ),
        )
    if f.lang == "go":
        aliases = {"template"}
        for stmt in f.ctx.statements():
            if '"html/template"' in stmt.text and len(stmt.text) < 4000:
                aliases.update(re.findall(r"\b([A-Za-z_]\w{0,31})\s+\"html/template\"", stmt.text))
        return (
            _XssPat(
                _GO,
                re.compile(
                    r"(?<![\w.])(?:"
                    + _alternation(aliases)
                    + r")\.(?:HTML|JS|HTMLAttr|JSStr|CSS|URL|Srcset)\s*\("
                ),
                "Value converted to trusted template content skips escaping",
                _xss_arg(0),
            ),
        )
    return ()


def _xss_scan(f: _File, pats: tuple[_XssPat, ...]) -> Iterator[Hit]:
    pats = tuple(
        p
        for p in pats
        if f.lang in p.langs
        and (not p.file_has or any(s in f.source for s in p.file_has))
        and not any(s in f.source for s in p.file_lacks)
        and _may_occur(f, p.regex, p.view)
    )
    if not pats:
        return
    in_code = _any_of(tuple(p.regex for p in pats if p.view == "code"))
    in_text = _any_of(tuple(p.regex for p in pats if p.view != "code"))

    def sink(stmt: Statement) -> bool:
        """Does a pattern match the statement (one joined search per view)?"""
        return in_code.search(stmt.masked) or in_text.search(stmt.text)

    if not _any_statement(f, sink):
        return
    for stmt, env in _walk(f):
        if not sink(stmt):
            continue
        candidates = [
            p for p in pats if p.regex.search(stmt.masked if p.view == "code" else stmt.text)
        ]
        if not candidates:
            continue
        view = f.view(stmt)
        for p in candidates:
            subject = view.code if p.view == "code" else view.text
            for m in p.regex.finditer(subject):
                if p.view == "text" and not _code_start(view, m.start()):
                    continue
                found = p.check(f, view, env, m)
                if found is None:
                    continue
                a, b, pieces = found
                text = view.text[a:b]
                bound = [q for q in pieces if q.stmt is not stmt]
                if bound:
                    text = f"{text} = {_binding_text(f, bound)}"
                ranges = [(stmt.start_line, stmt.end_line)]
                ranges += [(q.stmt.start_line, q.stmt.end_line) for q in pieces]
                hit = f.hit(
                    stmt.start + m.start(),
                    ranges,
                    p.message,
                    f"{_norm(m.group(0))}: {_arg_key(text)}",
                    name_sink=True,
                )
                if hit is not None:
                    yield hit
                break


@rule(
    id="security/xss-sink",
    severity="warning",
    title="Value written as raw HTML",
    languages=_PY | _JS | _GO | _JVM | _CS | _PHP | _RUBY | _ELIXIR,
    rationale=(
        "HTML built from data and inserted without escaping lets that data run script "
        "in the page (XSS)."
    ),
    hint="Insert text (textContent, template escaping) or sanitize the HTML first.",
    tags={"security", "cwe-79"},
)
def xss_sink(ctx: FileContext) -> Iterator[Hit]:
    """Raw-HTML sinks that receive a non-literal value.

    JS/TS: ``innerHTML``/``outerHTML`` assignments (also ``el["innerHTML"]``),
    ``insertAdjacentHTML``, ``setHTMLUnsafe``, ``createContextualFragment``,
    ``document.write``, React ``dangerouslySetInnerHTML`` (an inline
    ``{{ __html: ... }}``, a call, or a variable bound to such an object),
    jQuery ``.html(x)`` on ``$(...)`` or a ``$``-named receiver
    (``this.$el``) and ``.append``/``.prepend``/``.before``/``.after``/
    ``.replaceWith`` with built markup, Angular ``bypassSecurityTrust*``, Lit
    ``unsafeHTML``, ``rehypeRaw`` without ``rehypeSanitize``, Vue ``v-html``
    and Svelte ``{@html}`` in single-file components. Python: ``mark_safe``,
    ``Markup``, ``SafeString`` (also renamed on import). Go:
    ``template.HTML``/``JS``/``URL`` conversions (any import name of
    ``html/template``), and ``text/template`` imported where an
    ``http.ResponseWriter`` is in use. Responses whose body is markup built
    with a request value: Express ``res.send``/``write``/``end``, Flask/Django
    ``return f"<...{request...}"``/``make_response``/``HttpResponse``, Go
    ``fmt.Fprintf(w, "<...%s", r.FormValue(...))``/``io.WriteString``/
    ``w.Write([]byte(...))``, servlet ``getWriter().print(...)`` (Java/Kotlin).

    Ignores: literal markup and constants, variables only ever bound to
    literals, values passed through a sanitizer or escaper call (DOMPurify,
    ``sanitize*(...)``, ``escape*(...)``), ``format_html``, responses without
    markup or without a request value, and server templates.

    New languages: ``html_safe`` on a built or variable value (not one bound
    only to literals) and ``raw(x)`` (Ruby, unless Rails escaping helpers are
    applied); ``echo``/``print``/
    ``<?=`` of ``$_GET``/``$_POST``/``$_REQUEST``/``$_COOKIE`` or
    client-controlled ``$_SERVER`` keys (also through a variable bound to
    one) without ``htmlspecialchars``, ``esc_html`` and the like (PHP);
    ``Html.Raw``, ``HtmlString`` and ``MvcHtmlString`` (C#); Phoenix ``raw``
    (Elixir). Template files (``.erb``, ``.cshtml``, ``.heex``) are not read.
    """
    f = _File(ctx)
    yield from _xss_scan(f, _XSS_PATS + _XSS_NEW + _xss_trusted(f))
    if ctx.path.endswith((".vue", ".svelte")):
        for number, text in ctx.changed_lines():
            m = _TEMPLATE_RAW.search(text)
            if m:
                yield Hit(
                    number,
                    column=text.column(m.start()),
                    message="Raw HTML rendered from a value",
                    evidence=_norm(m.group(0)),
                )
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/autoescape-disabled ----------------------------------------------------------------


def _jinja_env_unescaped(f: _File, view: _View, m: re.Match[str]) -> bool:
    parsed = _call_args(f, view, m.end() - 1)
    if parsed is None:
        return False
    inside = view.code[m.end() : parsed[0]]
    return "autoescape" not in inside and "**" not in inside


_AUTOESCAPE_PATS = (
    _Pat(_PY, re.compile(r"\bautoescape\s*=\s*False\b"), "Template autoescaping is turned off"),
    _Pat(
        _PY,
        re.compile(r"[\"']autoescape[\"']\s*:\s*False\b"),
        "Template autoescaping is turned off",
        view="text",
    ),
    _Pat(
        _PY,
        re.compile(r"(?<![\w.])(?:jinja2\s*\.\s*)?Environment\s*\("),
        "Jinja Environment without autoescape renders HTML unescaped",
        file_has=("jinja2",),
        check=lambda f, v, m: (
            (".html" in f.source or '.htm"' in f.source) and _jinja_env_unescaped(f, v, m)
        ),
    ),
    _Pat(
        _JS,
        re.compile(r"\bautoescape\s*:\s*false\b|\bnoEscape\s*:\s*true\b"),
        "Template autoescaping is turned off",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(r"\bDISABLE_AUTO_ESCAPING_POLICY\b"),
        "Template autoescaping is turned off",
        check=_not_import,
    ),
)


@rule(
    id="security/autoescape-disabled",
    severity="warning",
    title="Template autoescaping disabled",
    languages=_PY | _JS | _JVM,
    rationale=(
        "With autoescaping off every value a template prints is raw HTML, so any "
        "unescaped value is an XSS."
    ),
    hint="Keep autoescaping on (select_autoescape) and mark trusted markup explicitly.",
    tags={"security", "cwe-79"},
)
def autoescape_disabled(ctx: FileContext) -> Iterator[Hit]:
    """Template engines configured not to escape.

    Python: ``autoescape=False``, ``"autoescape": False`` (Django
    ``TEMPLATES`` options), and a ``jinja2.Environment`` without
    ``autoescape`` in a module that loads ``.html`` templates. JS/TS:
    Nunjucks ``autoescape: false``, Handlebars ``noEscape: true``.
    Java/Kotlin: FreeMarker ``DISABLE_AUTO_ESCAPING_POLICY``.

    Ignores: Jinja environments for non-HTML output (no ``.html`` in the
    module), environments built from ``**options``, and template files
    themselves (``{% autoescape off %}``).
    """
    yield from _scan(_File(ctx), _AUTOESCAPE_PATS)


# --- security/csrf-disabled ----------------------------------------------------------------------

_CSRF_PATS = (
    _Pat(
        _PY,
        re.compile(
            r"@\s*csrf_exempt\b|@\s*csrf\s*\.\s*exempt\b|\bcsrf\s*\.\s*exempt\s*\(|\bmethod_decorator\s*\(\s*(?:\[\s*)?csrf_exempt\b"
        ),
        "CSRF protection is turned off for this view",
    ),
    _Pat(
        _PY,
        re.compile(r"\bWTF_CSRF_(?:ENABLED|CHECK_DEFAULT)\s*=\s*False\b"),
        "CSRF protection is turned off",
    ),
    _Pat(
        _PY,
        re.compile(
            r"\bconfig\s*\[\s*[\"']WTF_CSRF_(?:ENABLED|CHECK_DEFAULT)[\"']\s*\]\s*=\s*False\b"
        ),
        "CSRF protection is turned off",
        view="text",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\.\s*csrf\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|\bcsrf\s*\(\s*(?:\w{1,40}\s*::\s*disable|\w{1,20}\s*->\s*\w{1,20}\s*\.\s*disable\s*\(\s*\))\s*\)"
        ),
        "CSRF protection is turned off",
    ),
    _Pat(
        frozenset({"kotlin"}),
        re.compile(r"\bcsrf\s*\{[\s/*]{0,200}(?:it\s*\.\s*)?disable\s*(?:\(\s*\)|=\s*true)"),
        "CSRF protection is turned off",
        extend=240,
    ),
    _Pat(
        _JS,
        re.compile(r"\bcheckOrigin\s*:\s*false\b|\bcsrf\s*:\s*false\b"),
        "CSRF protection is turned off",
    ),
    _Pat(
        _GO,
        re.compile(r"\bcsrf\.UnsafeSkipCheck\s*\("),
        "CSRF protection is skipped for this request",
    ),
)


def _not_dev_path(f: _File, _view: _View, _m: re.Match[str]) -> bool:
    return not _DEV_PATH.search(f.ctx.path)


_CSRF_NEW = (
    _Pat(
        _RUBY,
        re.compile(
            r"\bskip_(?:before|around)_action\s*(?:\(\s*)?:verify_authenticity_token\b|"
            r"\bskip_forgery_protection\b"
        ),
        "CSRF protection is turned off for these actions",
    ),
    _Pat(
        _RUBY,
        re.compile(r"\ballow_forgery_protection\s*=\s*false\b"),
        "CSRF protection is turned off",
        check=_not_dev_path,
    ),
    _Pat(
        _PHP,
        re.compile(r"[\"']csrf_protection[\"']\s*=>\s*false\b", re.I),
        "CSRF protection is turned off for this form",
        view="text",
    ),
    _Pat(
        _PHP,
        re.compile(
            r"->\s*withoutMiddleware\s*\(\s*\\?(?:[\w\\]{0,120}\\)?(?:VerifyCsrfToken|"
            r"ValidateCsrfToken)\s*::\s*class"
        ),
        "CSRF protection is turned off for this route",
    ),
    _Pat(
        _PHP,
        re.compile(r"\$except\s*=\s*\[\s*[\"']\*[\"']"),
        "CSRF protection is turned off for every route",
        view="text",
        file_has=("VerifyCsrfToken", "ValidateCsrfToken"),
    ),
    _Pat(
        _CS,
        re.compile(
            r"\[\s*IgnoreAntiforgeryToken\b|\bIgnoreAntiforgeryTokenAttribute\s*\(|"
            r"\.\s*DisableAntiforgery\s*\(\s*\)"
        ),
        "Antiforgery validation is turned off",
    ),
)


@rule(
    id="security/csrf-disabled",
    severity="warning",
    title="CSRF protection disabled",
    languages=_CODE | _SCALA | _GROOVY | _CS | _PHP | _RUBY,
    rationale=(
        "Without CSRF checks another site can make a logged-in user's browser send "
        "state-changing requests."
    ),
    hint=(
        "Keep CSRF checks on for cookie-authenticated endpoints; disable them only for "
        "token-authenticated APIs."
    ),
    tags={"security", "cwe-352"},
)
def csrf_disabled(ctx: FileContext) -> Iterator[Hit]:
    """CSRF protection switched off.

    Django ``@csrf_exempt`` (also under an import alias or passed to
    ``method_decorator``), a ``MIDDLEWARE`` list without
    ``CsrfViewMiddleware`` when the old side had it or the list holds the
    session middleware, Flask-WTF ``@csrf.exempt`` and
    ``WTF_CSRF_ENABLED = False``; Spring Security ``csrf().disable()``,
    ``csrf(AbstractHttpConfigurer::disable)``, ``csrf { disable() }``;
    SvelteKit ``checkOrigin: false`` and ``csrf: false`` options; gorilla
    ``csrf.UnsafeSkipCheck``.

    Ignores: framework defaults, middleware lists without session
    middleware that never had the CSRF middleware, and ``CSRF_COOKIE_*``
    settings (``insecure-cookie``).

    New languages: Rails ``skip_before_action :verify_authenticity_token``,
    ``skip_forgery_protection`` and ``allow_forgery_protection = false``
    outside development and test settings (Ruby); Symfony ``csrf_protection
    => false``, Laravel ``withoutMiddleware(VerifyCsrfToken::class)`` and
    ``$except = ['*']`` (PHP); ``[IgnoreAntiforgeryToken]`` and
    ``DisableAntiforgery()`` (C#); the Spring patterns in Scala and Groovy.
    """
    f = _File(ctx)
    pats = _CSRF_PATS + _CSRF_NEW
    if f.lang == "python":
        aliases = sorted(set(_CSRF_ALIAS.findall(f.source)) - {"csrf_exempt"})[:16]
        if aliases:
            names = "|".join(re.escape(a) for a in aliases)
            pats = (
                *pats,
                _Pat(
                    _PY,
                    re.compile(_CSRF_ALIAS_DECORATOR.replace("{names}", names)),
                    "CSRF protection is turned off for this view",
                ),
            )
        yield from _csrf_middleware_removed(f)
    yield from _scan(f, pats)


_CSRF_ALIAS = re.compile(r"\bcsrf_exempt\s+as\s+([A-Za-z_]\w{0,63})")
_CSRF_ALIAS_DECORATOR = r"@\s*(?:{names})\b|\bmethod_decorator\s*\(\s*(?:\[\s*)?(?:{names})\b"
"""``csrf_exempt`` used under the names it is imported as; ``{names}`` is their alternation."""
_MIDDLEWARE = re.compile(r"\A\s*MIDDLEWARE(?:_CLASSES)?\s*(?::[^=\n]{1,80})?\+?=")
_CSRF_MIDDLEWARE = "django.middleware.csrf.CsrfViewMiddleware"
_SESSION_MIDDLEWARE = "django.contrib.sessions.middleware.SessionMiddleware"


def _csrf_middleware_removed(f: _File) -> Iterator[Hit]:
    """A Django ``MIDDLEWARE`` list without ``CsrfViewMiddleware``.

    Reported when the old side had it, or when the list holds the session
    middleware (cookie sessions, so CSRF matters).
    """
    if "CsrfViewMiddleware" in f.source:
        return
    old = f.ctx.old_text or ""
    removed = _CSRF_MIDDLEWARE in old
    if not removed and _SESSION_MIDDLEWARE in old:
        return  # the list already went without it: not introduced here
    for stmt in f.statements():
        if _MIDDLEWARE.match(stmt.masked) and (removed or _SESSION_MIDDLEWARE in stmt.text):
            hit = f.stmt_hit(
                f.view(stmt),
                0,
                "MIDDLEWARE has no CsrfViewMiddleware",
                "CsrfViewMiddleware missing",
            )
            if hit is not None:
                yield hit
            return


# --- security/insecure-cookie --------------------------------------------------------------------

_COOKIE_CONTEXT = re.compile(r"ookie", re.I)

_COOKIE_PATS = (
    _Pat(
        _PY,
        re.compile(r"\bset_cookie\s*\([^;]{0,600}?\b(?:secure|httponly)\s*=\s*False\b"),
        "Cookie set without Secure or HttpOnly",
    ),
    _Pat(
        _PY,
        re.compile(
            r"\b(?:SESSION|CSRF|REMEMBER|LANGUAGE)_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\b"
        ),
        "Session cookie sent without Secure or HttpOnly",
    ),
    _Pat(
        _PY,
        re.compile(
            r"\bconfig\s*\[\s*[\"'](?:SESSION|REMEMBER)_COOKIE_(?:SECURE|HTTPONLY)[\"']\s*\]\s*=\s*False\b"
        ),
        "Session cookie sent without Secure or HttpOnly",
        view="text",
    ),
    _Pat(
        _JS,
        re.compile(
            r"(?:(?<![\w$\"'`])(?:secure|httpOnly|httponly)|([\"'`])(?:secure|httpOnly|httponly)\1)"
            r"\s*:\s*false\b"
        ),
        "Cookie set without Secure or HttpOnly",
        view="text",
        requires=_COOKIE_CONTEXT,
    ),
    _Pat(
        _GO,
        re.compile(r"\b(?:Secure|HttpOnly)\s*(?::|=)\s*false\b"),
        "Cookie set without Secure or HttpOnly",
        requires=_COOKIE_CONTEXT,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\.\s*(?:setSecure|setHttpOnly|secure|httpOnly)\s*\(\s*false\s*\)|\b(?:isSecure|isHttpOnly)\s*=\s*false\b"
        ),
        "Cookie set without Secure or HttpOnly",
        requires=_COOKIE_CONTEXT,
    ),
)


def _php_setcookie_insecure(f: _File, view: _View, m: re.Match[str]) -> bool:
    """``setcookie(name, value, expires, path, domain, false, ...)``: positional flags off."""
    parsed = _call_args(f, view, m.end() - 1)
    if parsed is None:
        return False
    args = parsed[1]
    return any(
        len(args) > i and view.code[args[i][0] : args[i][1]].strip().lower() in ("false", "0")
        for i in (5, 6)
    )


_COOKIE_NEW = (
    _Pat(
        _PHP,
        re.compile(r"(?<![\w$>:\\])\\?setcookie\s*\("),
        "Cookie set without Secure or HttpOnly",
        check=_php_setcookie_insecure,
    ),
    _Pat(
        _PHP,
        re.compile(r"[\"'](?:secure|httponly)[\"']\s*=>\s*(?:false|0)\b", re.I),
        "Cookie set without Secure or HttpOnly",
        view="text",
        requires=_COOKIE_CONTEXT,
    ),
    _Pat(
        _PHP,
        re.compile(
            r"\bini_set\s*\(\s*[\"']session\.cookie_(?:secure|httponly)[\"']\s*,\s*[\"']?"
            r"(?:0|false|off)\b",
            re.I,
        ),
        "Session cookie sent without Secure or HttpOnly",
        view="text",
    ),
    _Pat(
        _CS,
        re.compile(r"\b(?:HttpOnly|Secure)\s*=\s*false\b|\bCookieSecurePolicy\s*\.\s*None\b"),
        "Cookie set without Secure or HttpOnly",
        requires=_COOKIE_CONTEXT,
    ),
    _Pat(
        _RUBY,
        re.compile(r"\b(?:secure|httponly)\s*(?::|=>)\s*false\b"),
        "Cookie set without Secure or HttpOnly",
        requires=re.compile(r"ookie|session_store|session_options", re.I),
    ),
    _Pat(
        _ELIXIR,
        re.compile(r"\b(?:secure|http_only)\s*:\s*false\b"),
        "Cookie set without Secure or HttpOnly",
        requires=re.compile(r"ookie|Plug\.Session", re.I),
    ),
    _Pat(
        _SCALA,
        re.compile(r"\b(?:secure|httpOnly)\s*=\s*false\b"),
        "Cookie set without Secure or HttpOnly",
        requires=_COOKIE_CONTEXT,
    ),
)


@rule(
    id="security/insecure-cookie",
    severity="warning",
    title="Cookie without Secure or HttpOnly",
    languages=_CODE | _SCALA | _GROOVY | _CS | _PHP | _RUBY | _ELIXIR,
    rationale=(
        "A cookie without Secure travels over plain HTTP, and one without HttpOnly can be read "
        "by any script on the page, so session cookies leak."
    ),
    hint="Set Secure and HttpOnly (and SameSite) on session and authentication cookies.",
    tags={"security", "cwe-614", "cwe-1004"},
)
def insecure_cookie(ctx: FileContext) -> Iterator[Hit]:
    """Cookies or cookie settings that explicitly turn Secure or HttpOnly off.

    ``set_cookie(..., secure=False)``, Django/Flask ``SESSION_COOKIE_SECURE``/
    ``HTTPONLY``, ``CSRF_COOKIE_SECURE`` and ``REMEMBER_COOKIE_*`` set to
    ``False``; ``secure: false``/``httpOnly: false`` in cookie options
    (JS/TS); ``Secure: false``/``HttpOnly: false`` on Go cookies;
    ``setSecure(false)``/``setHttpOnly(false)`` and Spring
    ``ResponseCookie.secure(false)`` (Java/Kotlin).

    Ignores: cookies that merely omit the flags (framework defaults differ),
    ``secure: false`` outside a cookie context (SMTP, database options) and
    values read from configuration.

    New languages: ``setcookie`` with ``false`` in the secure or httponly
    position, ``'secure' => false`` cookie options and
    ``ini_set('session.cookie_secure', 0)`` (PHP); ``Secure = false``/
    ``HttpOnly = false`` and ``CookieSecurePolicy.None`` (C#); ``secure:
    false``/``httponly: false`` in cookie or session-store options (Ruby);
    ``secure: false``/``http_only: false`` (Elixir); Play ``secure = false``
    (Scala) and the Java patterns in Groovy.
    """
    yield from _scan(_File(ctx), _COOKIE_PATS + _COOKIE_NEW)


# --- security/permissive-cors --------------------------------------------------------------------

_CREDENTIALS = re.compile(
    r"\b(?:(?:credentials\s*:\s*true|supports_credentials\s*=\s*True|allow_credentials\s*=\s*True|"
    r"AllowCredentials\s*:\s*true|allowCredentials\s*=\s*true)\b|"
    r"(?:set)?[aA]llowCredentials\s*\(\s*true\s*\)|allowCredentials\s*=\s*\"true\")"
)
"""Credentials switched on. Alternatives ending in ``)`` or ``"`` take no trailing ``\\b``, so
``allowCredentials(true);`` at a statement or line end matches."""
_JVM_CREDENTIALS = re.compile(r"\b(?:set)?[aA]llowCredentials\s*(?:\(\s*true\s*\)|=\s*true\b)")
"""Spring ``CorsConfiguration`` credentials, as a call or a Kotlin/Groovy property."""


def _jvm_file_credentials(f: _File, _view: _View, _m: re.Match[str]) -> bool:
    """The file switches credentials on somewhere (``CorsConfiguration`` is set up statement by
    statement)."""
    return _JVM_CREDENTIALS.search(f.ctx.masked_code) is not None


_REFLECT = re.compile(r"(?i:origin)")

_CORS_PATS = (
    _Pat(
        _PY,
        re.compile(r"\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b"),
        "CORS allows every origin",
    ),
    _Pat(
        _PY,
        re.compile(r"(?<![\w.])CORS\s*\("),
        "CORS allows every origin with credentials",
        requires=re.compile(r"\bsupports_credentials\s*=\s*True\b"),
        unless=re.compile(r"\b(?:origins|resources)\s*=\s*(?![\[\"' ]{0,3}\*)"),
    ),
    _Pat(
        _PY,
        re.compile(r"\ballow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]"),
        "CORS allows every origin with credentials",
        view="text",
        requires=_CREDENTIALS,
    ),
    _Pat(
        _PY,
        re.compile(r"\ballow_origin_regex\s*=\s*[rRuU]?[\"']\^?\.[*+]\$?[\"']"),
        "CORS allows every origin with credentials",
        view="text",
        requires=_CREDENTIALS,
    ),
    _Pat(
        _PY,
        re.compile(
            r"\bheaders\s*\[\s*[\"']Access-Control-Allow-Origin[\"']\s*\]\s*=\s*request\.headers(?:\.get\s*\(|\s*\[)\s*[\"']origin[\"']",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
    _Pat(
        _JS,
        re.compile(r"\b(?:cors|enableCors)\s*\("),
        "CORS reflects any origin with credentials",
        requires=re.compile(
            r"\borigin\s*:\s*(?:true|[\"'`]\*[\"'`]|\(\s*(?:\w{1,32}\s*)?,\s*(\w{1,32})\s*\)\s*=>\s*\1\s*\(\s*null\s*,\s*true\s*\))"
        ),
        unless=re.compile(r"\bcredentials\s*:\s*false\b"),
    ),
    _Pat(
        _JS,
        re.compile(
            r"\.\s*(?:set|setHeader|header|append)\s*\(\s*[\"'`]Access-Control-Allow-Origin[\"'`]\s*,\s*(?:req|request|ctx\.request)\s*\.\s*(?:headers\s*(?:\.\s*origin|\[\s*[\"'`]origin[\"'`]\s*\])|get\s*\(\s*[\"'`]origin[\"'`]\s*\)|header\s*\(\s*[\"'`]origin[\"'`]\s*\))",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
    _Pat(
        _GO,
        re.compile(
            r"\bAllowAllOrigins\s*:\s*true\b|\bAllowOriginFunc\s*:\s*func\s*\([^)]{0,80}\)\s*bool\s*\{\s*return\s+true\b"
        ),
        "CORS allows every origin",
    ),
    _Pat(
        _GO,
        re.compile(r"\bAllowedOrigins\s*:\s*\[\]string\s*\{\s*\"\*\"\s*\}"),
        "CORS allows every origin with credentials",
        view="text",
        requires=_CREDENTIALS,
    ),
    _Pat(
        _GO,
        re.compile(
            r"\.\s*(?:Set|Add)\s*\(\s*\"Access-Control-Allow-Origin\"\s*,\s*r\s*\.\s*Header\s*\.\s*Get\s*\(\s*\"Origin\"\s*\)",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(r"\ballowedOrigin(?:Pattern)?s\s*\(\s*\"\*\"\s*\)"),
        "CORS allows every origin with credentials",
        view="text",
        requires=_CREDENTIALS,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\baddAllowedOrigin(?:Pattern)?\s*\(\s*\"\*\"\s*\)|"
            r"\bsetAllowedOrigin(?:Pattern)?s\s*\(\s*(?:List\s*\.\s*of|Arrays\s*\.\s*asList|listOf|"
            r"mutableListOf|Collections\s*\.\s*singletonList|Seq|List)\s*\(\s*\"\*\"\s*\)\s*\)|"
            r"\ballowedOrigin(?:Pattern)?s\s*=\s*(?:listOf|mutableListOf|List\s*\.\s*of|Seq|List|\[)"
            r"\s*(?:\(\s*)?\"\*\"\s*[)\]]"
        ),
        "CORS allows every origin with credentials",
        view="text",
        check=_jvm_file_credentials,
    ),
    _Pat(
        _JVM_ALL,
        re.compile(r"@\s*CrossOrigin\b"),
        "CORS allows every origin with credentials",
        requires=re.compile(r"allowCredentials\s*=\s*\"true\""),
        unless=re.compile(
            r"\b(?:origins|value|originPatterns)\s*=\s*(?:\{\s*|Array\s*\(\s*)?\"(?!\*)"
        ),
    ),
    _Pat(
        _JVM_ALL,
        re.compile(
            r"\.\s*(?:setHeader|addHeader)\s*\(\s*\"Access-Control-Allow-Origin\"\s*,\s*\w{1,32}\s*\.\s*getHeader\s*\(\s*\"Origin\"\s*\)",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
)


_CORS_NEW = (
    _Pat(
        _PHP,
        re.compile(
            r"\bheader\s*\(\s*[\"']Access-Control-Allow-Origin:\s*(?:[\"']\s*\.\s*)?\{?"
            r"\$_SERVER\s*\[\s*[\"']HTTP_ORIGIN[\"']",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
    _Pat(
        _CS,
        re.compile(
            r"\.\s*SetIsOriginAllowed\s*\(\s*(?:\(\s*(?:\w{1,32}\s*)?\)|\w{1,32}|_)\s*=>\s*true\b|"
            r"\.\s*AllowAnyOrigin\s*\(\s*\)"
        ),
        "CORS allows every origin with credentials",
        requires=re.compile(r"\.\s*AllowCredentials\s*\("),
    ),
    _Pat(
        _CS,
        re.compile(
            r"(?:\.\s*(?:Add|Append|TryAdd)\s*\(\s*|\bHeaders\s*\[\s*)\"Access-Control-Allow-Origin\""
            r"\s*(?:,|\]\s*=)\s*[\w.]{1,64}\s*\.\s*Headers\s*\[\s*\"Origin\"\s*\]",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
    _Pat(
        _RUBY,
        re.compile(
            r"\bheaders\s*\[\s*[\"']Access-Control-Allow-Origin[\"']\s*\]\s*=\s*request\s*\.\s*"
            r"(?:origin\b|headers\s*\[\s*[\"'](?:HTTP_)?Origin[\"']|env\s*\[\s*[\"']HTTP_ORIGIN[\"'])",
            re.I,
        ),
        "CORS reflects the request's Origin",
        view="text",
    ),
)


@rule(
    id="security/permissive-cors",
    severity="warning",
    title="CORS open to every origin",
    languages=_CODE | _SCALA | _GROOVY | _CS | _PHP | _RUBY,
    rationale=(
        "A CORS policy that reflects any Origin or allows every origin with credentials lets "
        "any website read authenticated responses."
    ),
    hint="List the allowed origins explicitly.",
    tags={"security", "cwe-942"},
)
def permissive_cors(ctx: FileContext) -> Iterator[Hit]:
    """CORS that reflects the request's Origin, or allows any origin with credentials.

    Reflection: ``Access-Control-Allow-Origin`` set from the request's
    ``Origin`` header (Python, JS/TS, Go, Java/Kotlin), cors() with
    ``origin: true`` or a callback that accepts everything. Any origin plus
    credentials in one call: flask-cors ``supports_credentials=True`` without
    ``origins``, FastAPI ``allow_origins=["*"]`` with
    ``allow_credentials=True``, rs/cors, Spring ``allowedOrigins("*")`` with
    ``allowCredentials(true)`` in the same chain, ``CorsConfiguration``
    ``addAllowedOrigin("*")``/``setAllowedOrigins(List.of("*"))`` in a file
    that calls ``setAllowCredentials(true)`` (the configuration is built
    statement by statement), and ``@CrossOrigin(allowCredentials = "true")``
    without concrete origins (Java, Kotlin, Scala, Groovy), FastAPI
    ``allow_origin_regex=".*"`` with credentials. Global switches: Django
    ``CORS_ALLOW_ALL_ORIGINS = True``, gin ``AllowAllOrigins: true``.

    Ignores: a plain ``*`` without credentials (public APIs and assets),
    explicit origin lists, and header pairs set in separate statements.

    New languages: ``header("Access-Control-Allow-Origin: " .
    $_SERVER['HTTP_ORIGIN'])`` (PHP); ``SetIsOriginAllowed(_ => true)`` or
    ``AllowAnyOrigin()`` with ``AllowCredentials()`` and the Origin header
    copied into the response (C#); ``headers['Access-Control-Allow-Origin'] =
    request.origin`` (Ruby); the Spring patterns in Scala and Groovy.
    """
    yield from _scan(_File(ctx), _CORS_PATS + _CORS_NEW)


# --- security/debug-enabled ----------------------------------------------------------------------

_DEV_PATH = re.compile(
    r"(?:^|[/_.-])(?:dev|devel|development|local|debug|test|tests|testing|example|examples|sample)(?:[/_.-]|$)",
    re.I,
)


def _module_level(f: _File, view: _View, _m: re.Match[str]) -> bool:
    return f.ctx.line_index.position(view.stmt.start)[1] == 1 and not _DEV_PATH.search(f.ctx.path)


_DEBUG_PATS = (
    _Pat(
        _PY,
        re.compile(r"\A\s*DEBUG\s*=\s*True\b"),
        "DEBUG = True in settings exposes tracebacks and internals",
        check=_module_level,
    ),
    _Pat(
        _PY,
        re.compile(r"\b(?!asyncio\b)\w{1,40}\s*\.\s*run\s*\([^;]{0,600}?\bdebug\s*=\s*True\b"),
        "App runs with the debugger enabled",
    ),
    _Pat(
        _PY,
        re.compile(r"\b(?:app|application|server)\s*\.\s*debug\s*=\s*True\b"),
        "App runs with debug mode enabled",
    ),
    _Pat(
        _PY,
        re.compile(r"\bconfig\s*\[\s*[\"']DEBUG[\"']\s*\]\s*=\s*True\b"),
        "App runs with debug mode enabled",
        view="text",
    ),
    _Pat(_GO, re.compile(r"\bgin\.SetMode\s*\(\s*gin\.DebugMode\s*\)"), "gin runs in debug mode"),
    _Pat(
        _GO,
        re.compile(r"(?<![\w.])_\s+\"net/http/pprof\""),
        "net/http/pprof registers debug handlers on the default mux",
        view="text",
    ),
    _Pat(
        _JVM_ALL,
        re.compile(r"@\s*EnableWebSecurity\s*\(\s*debug\s*=\s*true\s*\)"),
        "Spring Security debug mode logs requests and security details",
    ),
    _Pat(
        _PY,
        re.compile(
            r"\bDebuggedApplication\s*\([^;]{0,600}?\bevalex\s*=\s*True\b|\brun_simple\s*\([^;]{0,600}?\buse_(?:debugger|evalex)\s*=\s*True\b"
        ),
        "Werkzeug interactive debugger lets anyone who reaches it run code",
    ),
    _Pat(
        _PY,
        re.compile(r"(?<![\w.])(?:FastAPI|Starlette)\s*\([^;]{0,600}?\bdebug\s*=\s*True\b"),
        "App runs with debug mode enabled",
    ),
)
_SPRING_CONFIG = re.compile(r"\A(?:application|bootstrap)(?:-[\w.-]{1,40})?\.(properties|ya?ml)\Z")
_SPRING_EXPOSE = re.compile(
    r"\A\s*management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?([^#!\n]{0,400})"
)
_SPRING_ENV = re.compile(
    r"\A\s*management\.endpoint\.env\.show-values\s*[=:]\s*[\"']?always\b", re.I
)
_NODE_INSPECT = re.compile(r"--inspect(?:-brk)?=(?:0\.0\.0\.0|\[::\]|::)(?::\d{1,5})?(?![\w.:])")


def _spring_exposes_all(value: str) -> bool:
    return any(part.strip().strip("\"'") == "*" for part in value.split(","))


def _debug_spring_yaml(f: _File) -> Iterator[Hit]:
    from codeveto.yamlish import YamlMap, YamlScalar, YamlSeq

    result = f.ctx.yaml
    if result is None:
        return
    for doc in result.documents:
        stack: list[tuple[str, object]] = [("", doc.root)]
        seen = 0
        while stack and seen < 20000:
            path, node = stack.pop()
            seen += 1
            if isinstance(node, YamlMap):
                for e in node.entries:
                    key = f"{path}.{e.key_text}" if path else e.key_text
                    if e.value is not None:
                        stack.append((key.lower(), e.value))
                continue
            lines: tuple[int, int] | None = None
            message = ""
            if path == "management.endpoints.web.exposure.include":
                values = node.items if isinstance(node, YamlSeq) else [node]
                if any(isinstance(v, YamlScalar) and _spring_exposes_all(v.value) for v in values):
                    lines = (node.start_line, node.end_line)  # type: ignore[attr-defined]
                    message = "Every actuator endpoint is exposed over HTTP"
            elif (
                path == "management.endpoint.env.show-values"
                and isinstance(node, YamlScalar)
                and node.value.strip().lower() == "always"
            ):
                lines = (node.start_line, node.end_line)
                message = "The env actuator endpoint shows secret values"
            if lines is not None:
                at = f.first_changed(*lines)
                if at is not None:
                    yield Hit(at, message=message, evidence=path)


def _debug_lines(f: _File, comment: str | None = None) -> Iterator[tuple[int, str]]:
    for number, text in f.ctx.changed_lines():
        if comment is not None and text.lstrip().startswith(comment):
            continue
        yield number, text


def _debug_config(f: _File) -> Iterator[Hit]:
    name = _basename(f.ctx.path)
    spring = _SPRING_CONFIG.match(name)
    if spring and not _DEV_PATH.search(f.ctx.path):
        if spring.group(1) == "properties":
            for number, text in _debug_lines(f, "#"):
                m = _SPRING_EXPOSE.match(text)
                if m and _spring_exposes_all(m.group(1)):
                    yield Hit(
                        number,
                        message="Every actuator endpoint is exposed over HTTP",
                        evidence="management.endpoints.web.exposure.include",
                    )
                elif _SPRING_ENV.match(text):
                    yield Hit(
                        number,
                        message="The env actuator endpoint shows secret values",
                        evidence="management.endpoint.env.show-values",
                    )
        elif f.lang == "yaml":
            yield from _debug_spring_yaml(f)
        return
    if f.lang == "dockerfile" or (f.lang == "json" and name == "package.json"):
        for number, text in _debug_lines(f, "#" if f.lang == "dockerfile" else None):
            m = _NODE_INSPECT.search(text)
            if m:
                yield Hit(
                    number,
                    column=text.column(m.start()),
                    message="Node inspector listens on every interface",
                    evidence="node --inspect=0.0.0.0",
                )
    elif f.lang == "shell":
        for stmt in f.statements():
            view = f.view(stmt)
            m = _NODE_INSPECT.search(view.text)
            if m:
                hit = f.stmt_hit(
                    view, m.start(), "Node inspector listens on every interface", "node --inspect"
                )
                if hit is not None:
                    yield hit


_DEBUG_NEW = (
    _Pat(
        _PHP,
        re.compile(
            r"\bini_set\s*\(\s*[\"']display_errors[\"']\s*,\s*(?:[\"'](?:1|on|true|stdout)[\"']|1|"
            r"true)\s*\)",
            re.I,
        ),
        "PHP shows errors and stack traces to visitors",
        view="text",
        check=_not_dev_path,
    ),
    _Pat(
        _PHP,
        re.compile(r"\bdefine\s*\(\s*[\"']WP_DEBUG(?:_DISPLAY)?[\"']\s*,\s*true\s*\)", re.I),
        "WordPress debug mode is on",
        view="text",
        check=_not_dev_path,
    ),
    _Pat(
        _PHP,
        re.compile(r"[\"']debug[\"']\s*=>\s*true\b", re.I),
        "Laravel debug mode is on",
        view="text",
        check=lambda f, _v, _m: f.ctx.path.endswith("config/app.php"),
    ),
    _Pat(
        _RUBY,
        re.compile(r"\bconsider_all_requests_local\s*=\s*true\b"),
        "Rails shows full error reports to every visitor",
        check=_not_dev_path,
    ),
    _Pat(
        _CS,
        re.compile(r"\.\s*Use(?:DeveloperExceptionPage|DatabaseErrorPage)\s*\(\s*\)"),
        "Developer exception page shown outside a development check",
        file_lacks=("IsDevelopment", "IsEnvironment", "IsStaging"),
        check=_not_dev_path,
    ),
    _Pat(
        _ELIXIR,
        re.compile(r"\bdebug_errors\s*:\s*true\b"),
        "Phoenix shows debug error pages",
        check=_not_dev_path,
    ),
)


@rule(
    id="security/debug-enabled",
    severity="warning",
    title="Debug mode enabled",
    languages=_PY
    | _GO
    | _JVM_ALL
    | _CS
    | _PHP
    | _RUBY
    | _ELIXIR
    | _SHELL
    | {"text", "yaml", "json", "dockerfile"},
    rationale=(
        "Debug modes show stack traces, settings and sometimes an interactive console to anyone "
        "who can reach the app."
    ),
    hint="Read debug settings from the environment and keep them off in production.",
    tags={"security", "cwe-489"},
)
def debug_enabled(ctx: FileContext) -> Iterator[Hit]:
    """Debug switches hard-coded on.

    Python: module-level ``DEBUG = True`` (Django settings),
    ``app.run(debug=True)``, ``app.debug = True``, ``app.config["DEBUG"] =
    True``, ``FastAPI(debug=True)``/``Starlette(debug=True)``, Werkzeug
    ``DebuggedApplication(..., evalex=True)`` and ``run_simple(...,
    use_debugger=True)``. Go: ``gin.SetMode(gin.DebugMode)`` and the
    ``net/http/pprof`` side-effect import. Java/Kotlin:
    ``@EnableWebSecurity(debug = true)``. Spring Boot ``application*``
    properties or YAML: ``management.endpoints.web.exposure.include=*`` and
    ``management.endpoint.env.show-values=ALWAYS``. Node
    ``--inspect=0.0.0.0`` in Dockerfiles, ``package.json`` scripts and shell.

    Ignores: paths for development, local, test or example settings,
    ``asyncio.run(..., debug=True)``, debug flags read from the environment,
    ``DEBUG`` inside functions or classes, ``--inspect`` on the default
    loopback address, and JS/TS sources (no common framework-level switch).

    New languages: ``ini_set('display_errors', '1')``, ``WP_DEBUG`` and
    Laravel ``'debug' => true`` in ``config/app.php`` (PHP);
    ``consider_all_requests_local = true`` (Ruby);
    ``UseDeveloperExceptionPage()`` in a file without an
    ``IsDevelopment()`` check (C#); Phoenix ``debug_errors: true`` (Elixir);
    the Spring pattern in Scala and Groovy. Development, test and example
    paths (``config/dev.exs``, ``development.rb``) are skipped.
    """
    f = _File(ctx)
    if f.lang in ("text", "yaml", "json", "dockerfile", "shell"):
        yield from _debug_config(f)
        return
    yield from _scan(f, _DEBUG_PATS + _DEBUG_NEW)


# --- security/weak-hash --------------------------------------------------------------------------

_WEAK_HASH = {
    "python": re.compile(
        r"\bhashlib\s*\.\s*(md5|sha1)\s*\(|\bhashlib\s*\.\s*new\s*\(\s*[\"']((?i:md5|sha-?1|md4|ripemd-?160))[\"']|\b(MD5|SHA|SHA1|MD4|RIPEMD|RIPEMD160)\s*\.\s*new\s*\("
    ),
    "javascript": re.compile(
        r"\bcreateHash\s*\(\s*[\"'`]((?i:md5|sha-?1|md4|ripemd-?160|rmd160))[\"'`]|\bCryptoJS\s*\.\s*(MD5|SHA1|RIPEMD160)\s*\(|(?<![\w$.])(md5|sha1)\s*\("
    ),
    "go": re.compile(
        r"\b(md5|sha1|md4|ripemd160)\s*\.\s*(?:New|Sum)\s*\(|\bcrypto\s*\.\s*(MD5|SHA1|MD4|RIPEMD160)\s*\.\s*New\s*\("
    ),
    "java": re.compile(
        r"\bMessageDigest\s*\.\s*getInstance\s*\(\s*\"((?i:MD5|SHA-?1|MD4|MD2|RIPEMD-?160))\"|\bDigestUtils\s*\.\s*(md5|sha1|md2)(?:Hex)?\s*\(|\bHashing\s*\.\s*(md5|sha1)\s*\("
    ),
}
_WEAK_HASH["typescript"] = _WEAK_HASH["javascript"]
_WEAK_HASH["kotlin"] = _WEAK_HASH["java"]
# New languages: MD5/SHA-1 constructors and helpers, the algorithm in a group.
_WEAK_HASH_C = re.compile(
    r"\bCC_(MD5|SHA1)\s*\(|(?<![\w.>])(MD5|SHA1)(?:_Init)?\s*\(|\bEVP_(md5|sha1)\s*\("
)
_WEAK_HASH.update(
    {
        "csharp": re.compile(
            r"\b(MD5|SHA1)\s*\.\s*(?:Create|HashData|HashDataAsync)\s*\(|"
            r"\bnew\s+(MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s*\("
        ),
        "scala": _WEAK_HASH["java"],
        "groovy": _WEAK_HASH["java"],
        "php": re.compile(
            r"(?<![\w$>:\\])\\?(md5|sha1)\s*\(|(?<![\w$>:\\])\\?hash\s*\(\s*[\"'](md5|sha1)[\"']",
            re.I,
        ),
        "ruby": re.compile(
            r"\bDigest\s*::\s*(MD5|SHA1)\b|\bOpenSSL\s*::\s*Digest\s*::\s*(MD5|SHA1)\b|"
            r"\bOpenSSL\s*::\s*Digest\s*\.\s*(?:new|digest|hexdigest)\s*\(\s*[\"'](md5|sha1)[\"']",
            re.I,
        ),
        "perl": re.compile(r"(?<![\w$>:&])(md5|sha1)(?:_hex|_base64)?\s*\(|\bDigest::(MD5|SHA1)\b"),
        "lua": re.compile(
            r"\bngx\s*\.\s*(md5|sha1)(?:_bin)?\s*\(|\b(md5)\s*\.\s*sumhexa\s*\(|"
            r"\bresty\s*\.\s*(md5|sha1)\b"
        ),
        "r": re.compile(
            r"\bdigest\s*\([^()]{0,200}\balgo\s*=\s*[\"'](md5|sha1)[\"']|\bopenssl::(md5|sha1)\s*\("
        ),
        "elixir": re.compile(r":crypto\s*\.\s*hash\s*\(\s*:(md5|sha)\b"),
        "powershell": re.compile(
            r"\[(?:System\.Security\.Cryptography\.)?(MD5|SHA1)(?:CryptoServiceProvider|Managed)?\]"
            r"\s*::\s*Create\s*\(|New-Object\s+(?:-TypeName\s+)?(?:System\.Security\.Cryptography\.)?"
            r"(MD5|SHA1)(?:CryptoServiceProvider|Managed)\b|-Algorithm\s+[\"']?(MD5|SHA1)\b",
            re.I,
        ),
        "swift": re.compile(r"\bInsecure\s*\.\s*(MD5|SHA1)\b|\bCC_(MD5|SHA1)\s*\("),
        "c": _WEAK_HASH_C,
        "cpp": _WEAK_HASH_C,
        "objc": _WEAK_HASH_C,
        "dart": re.compile(r"\b(md5|sha1)\s*\.\s*convert\s*\("),
    }
)
_ALGO_NAMES = {
    "md5": "md5",
    "sha1": "sha1",
    "sha": "sha1",
    "md4": "md4",
    "md2": "md2",
    "ripemd": "ripemd160",
    "ripemd160": "ripemd160",
    "rmd160": "ripemd160",
}


def _py_hash_aliases(f: _File, functions: frozenset[str]) -> tuple[list[str], dict[str, str]]:
    """``hashlib`` module aliases and local names bound to ``hashlib.<fn>`` for ``functions``."""
    tree = _py_tree(f)
    if tree is None:
        return [], {}
    modules: list[str] = []
    funcs: dict[str, str] = {}
    for local, quals in _py_facts(f).alts.items():
        for qual in quals:
            if qual == "hashlib" and local != "hashlib":
                modules.append(local)
            head, _, fn = qual.rpartition(".")
            if head in ("hashlib", "_hashlib") and fn in functions:
                funcs[local] = fn
            elif head == "Crypto.Hash" and fn.lower() in _ALGO_NAMES and local != fn:
                funcs[local] = fn.lower()
    return sorted(modules)[:8], dict(sorted(funcs.items())[:16])


def _py_alias_sink(
    base: re.Pattern[str], modules: list[str], funcs: dict[str, str], attrs: str
) -> re.Pattern[str]:
    """``base`` plus calls through module aliases (``h.md5(``) and imported names (``md5(``)."""
    parts = [base.pattern]
    if modules:
        names = "|".join(re.escape(m) for m in modules)
        parts.append(rf"(?<![\w.])(?:{names})\s*\.\s*({attrs})\s*\(")
    if funcs:
        names = "|".join(re.escape(n) for n in funcs)
        parts.append(rf"(?<![\w.])({names})\s*(?:\.\s*new\s*)?\(")
    return re.compile("|".join(parts))


@rule(
    id="security/weak-hash",
    severity="warning",
    title="MD5 or SHA-1 used for a secret",
    languages=_CODE
    | _CS
    | _SCALA
    | _GROOVY
    | _SWIFT
    | _C_FAMILY
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "MD5 and SHA-1 are broken for collision resistance and far too fast for passwords, so "
        "they must not protect passwords, tokens or signatures."
    ),
    hint=(
        "Use a password hash (argon2, bcrypt, scrypt) for passwords and SHA-256 or HMAC "
        "for tokens and signatures."
    ),
    tags={"security", "cwe-328"},
)
def weak_hash(ctx: FileContext) -> Iterator[Hit]:
    """MD5/SHA-1 (also MD4, MD2, RIPEMD-160) whose statement or enclosing function names a secret.

    A secret name contains password, passwd, passphrase, secret, token,
    nonce, salt, otp, signature/sign, credential, session, csrf, jwt, or an
    api/secret/private/signing key (camelCase and snake_case split into
    words). Algorithm names compare without case or ``-``; Python
    ``hashlib`` functions are found through import aliases
    (``from hashlib import md5``); Go also ``crypto.MD5.New()``.

    Ignores: ``usedforsecurity=False``, checksums, ETags, cache keys and
    other non-secret uses (no secret name in sight), HMAC constructions
    (``hmac.new(key, msg, hashlib.sha1)``), and SHA-2 or better.

    New languages: ``MD5.Create``/``SHA1.Create`` and the
    ``*CryptoServiceProvider`` classes (C#, PowerShell), ``md5``/``sha1``/
    ``hash('md5')`` (PHP), ``Digest::MD5``/``OpenSSL::Digest::SHA1`` (Ruby),
    ``md5_hex``/``Digest::MD5`` (Perl), ``ngx.md5`` (Lua), ``digest(algo =
    "md5")`` (R), ``:crypto.hash(:md5)`` (Elixir), ``Insecure.MD5`` and
    CommonCrypto ``CC_MD5`` (Swift, C family), OpenSSL ``MD5``/``EVP_md5``,
    ``md5.convert`` (Dart), the Java APIs in Scala and Groovy.
    """
    f = _File(ctx)
    sink = _WEAK_HASH[f.lang]
    aliases: dict[str, str] = {}
    if f.lang == "python":
        modules, aliases = _py_hash_aliases(f, frozenset({"md5", "sha1"}))
        if modules or aliases:
            sink = _py_alias_sink(sink, modules, aliases, "md5|sha1")
    if not _may_occur(f, sink, "text") or not _any_statement(
        f, lambda s: f.touched(s) and sink.search(s.text)
    ):
        return
    for stmt, env in _walk(f):
        if not f.touched(stmt) or not sink.search(stmt.text):
            continue
        view = f.view(stmt)
        m = None
        for cand in sink.finditer(view.text):
            if _code_start(view, cand.start()):
                m = cand
                break
        if m is None or re.search(
            r"\busedforsecurity\s*=\s*False\b|\bhmac\b|\bHmac\b|\bHMAC\b", view.code
        ):
            continue
        named = _security_named(_statement_names(f, view)) or _security_named(env.func_words)
        if named is None:
            continue
        raw = next(g for g in m.groups() if g)
        raw = aliases.get(raw, raw)
        algo = _ALGO_NAMES.get(raw.lower().replace("-", ""), raw.lower())
        hit = f.stmt_hit(
            view,
            m.start(),
            f"{algo.upper()} used for a {named}",
            f"{algo} for a secret",
        )
        if hit is not None:
            yield hit


# --- security/insecure-random --------------------------------------------------------------------

_RANDOM_FUNCS = (
    "random|randint|randrange|choice|choices|sample|getrandbits|randbytes|uniform|shuffle"
)
_RANDOM = {
    "python": re.compile(rf"\brandom\s*\.\s*(?:{_RANDOM_FUNCS})\s*\(|\buuid\s*\.\s*uuid1\s*\("),
    "javascript": re.compile(
        r"\bMath\s*\.\s*random\s*\(|\buuid\s*\.\s*v1\s*\(|(?<![\w$.])uuidv1\s*\(|\bcrypto\s*\.\s*pseudoRandomBytes\s*\("
    ),
    "java": re.compile(
        r"\bnew\s+Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\(|\bRandomStringUtils\s*\.\s*random\w{0,24}\s*\("
    ),
    "kotlin": re.compile(
        r"(?<![\w.])Random\s*\.\s*next\w{1,16}\s*\(|(?<![\w.])Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\(|\.\s*random\s*\(\s*\)|\bRandomStringUtils\s*\.\s*random\w{0,24}\s*\("
    ),
}
_RANDOM["typescript"] = _RANDOM["javascript"]
# New languages: general-purpose generators.
_RANDOM_C = re.compile(
    r"(?<![\w.>:])(?:rand|random|drand48|lrand48)\s*\(\s*\)|"
    r"\bstd\s*::\s*(?:rand\s*\(|mt19937|minstd_rand|default_random_engine)"
)
_RANDOM.update(
    {
        "csharp": re.compile(r"\bnew\s+Random\s*\(|\bRandom\s*\.\s*Shared\b"),
        "scala": re.compile(
            r"\bnew\s+(?:scala\.util\.)?Random\s*\(|(?<![\w.])Random\s*\.\s*(?:next\w{1,16}|"
            r"alphanumeric|shuffle)\b|\bMath\s*\.\s*random\s*\("
        ),
        "groovy": _RANDOM["java"],
        "php": re.compile(
            r"(?<![\w$>:\\])\\?(?:rand|mt_rand|uniqid|lcg_value|array_rand|str_shuffle|shuffle)\s*\("
        ),
        "ruby": re.compile(
            r"(?<![\w.:@$])rand\s*\(|\bRandom\s*\.\s*(?:rand|new)\b|\bKernel\s*\.\s*rand\b|"
            r"\.\s*(?:sample|shuffle)\b"
        ),
        "perl": re.compile(r"(?<![\w$>:&@%])rand\b(?!\s*=>)"),
        "lua": re.compile(r"\bmath\s*\.\s*random\s*\("),
        "r": re.compile(r"(?<![\w.:])(?:runif|sample|sample\.int)\s*\("),
        "elixir": re.compile(
            r":rand\s*\.\s*uniform\b|:random\s*\.\s*uniform\b|"
            r"\bEnum\s*\.\s*(?:random|shuffle|take_random)\s*\("
        ),
        "powershell": re.compile(
            r"(?<![\w-])Get-Random\b|\[(?:System\.)?Random\]|"
            r"New-Object\s+(?:-TypeName\s+)?(?:System\.)?Random\b",
            re.I,
        ),
        "c": _RANDOM_C,
        "cpp": _RANDOM_C,
        "objc": _RANDOM_C,
        "dart": re.compile(r"(?<![\w.])Random\s*\("),
    }
)
_SECURE_RANDOM_NEW = re.compile(
    r"\b(?:random_bytes|random_int|RandomNumberGenerator|SecureRandom|strong_rand_bytes|"
    r"openssl_random_pseudo_bytes|SecRandomCopyBytes|arc4random\w{0,8}|getrandom|RAND_bytes|"
    r"Crypt::URandom|Bytes::Random::Secure)\b|\bRandom\s*\.\s*secure\b"
)
"""A CSPRNG in the same statement: the predictable generator is not what makes the secret."""
_GO_RAND_IMPORT = re.compile(r"(?:^|[\s(])(?:(\w{1,32})\s+)?\"math/rand(?:/v2)?\"")
_UUID_V1_IMPORT = re.compile(
    r"\{[^}]{0,300}\bv1(?:\s+as\s+([\w$]{1,40}))?\b[^}]{0,300}\}\s*(?:from\s*|=\s*require\s*\(\s*)[\"']uuid[\"']"
)


def _go_random(f: _File) -> re.Pattern[str] | None:
    aliases: set[str] = set()
    for line in f.ctx.lines[:400]:
        m = _GO_RAND_IMPORT.search(line)
        if m:
            aliases.add(m.group(1) or "rand")
    aliases.discard("_")
    if not aliases:
        return None
    names = "|".join(sorted(re.escape(a) for a in aliases))
    return re.compile(
        rf"(?<![\w.])(?:{names})\s*\.\s*(?:Int\w{{0,8}}|Uint\w{{0,8}}|Read|Float\w{{0,4}}|Perm|Shuffle|N)\s*\("
    )


def _py_random(f: _File) -> re.Pattern[str]:
    """Python generators, through ``import random as r`` and ``from random import choice``."""
    tree = _py_tree(f)
    base = _RANDOM["python"]
    if tree is None:
        return base
    funcs = set(_RANDOM_FUNCS.split("|"))
    modules: set[str] = set()
    names: set[str] = set()
    for local, quals in _py_facts(f).alts.items():
        for qual in quals:
            if qual in ("random", "uuid") and local != qual:
                modules.add(local)
            head, _, fn = qual.rpartition(".")
            if (head == "random" and fn in funcs) or qual == "uuid.uuid1":
                names.add(local)
    parts = [base.pattern]
    if modules:
        alt = "|".join(re.escape(m) for m in sorted(modules)[:8])
        parts.append(rf"(?<![\w.])(?:{alt})\s*\.\s*(?:{_RANDOM_FUNCS}|uuid1)\s*\(")
    if names:
        alt = "|".join(re.escape(n) for n in sorted(names)[:16])
        parts.append(rf"(?<![\w.])(?:{alt})\s*\(")
    return re.compile("|".join(parts))


def _js_random(f: _File) -> re.Pattern[str]:
    base = _RANDOM[f.lang]
    m = _UUID_V1_IMPORT.search(f.source)
    if m is None:
        return base
    name = re.escape(m.group(1) or "v1")
    return re.compile(rf"{base.pattern}|(?<![\w$.]){name}\s*\(")


@rule(
    id="security/insecure-random",
    severity="warning",
    title="Non-cryptographic random value for a secret",
    languages=_CODE
    | _CS
    | _SCALA
    | _GROOVY
    | _C_FAMILY
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _R
    | _ELIXIR
    | _PS,
    rationale=(
        "General-purpose generators (random, Math.random, math/rand, java.util.Random) are "
        "predictable, so tokens, passwords, keys or nonces made from them can be guessed."
    ),
    hint=(
        "Use the platform's CSPRNG: secrets, crypto.randomBytes/getRandomValues, "
        "crypto/rand, SecureRandom."
    ),
    tags={"security", "cwe-338"},
)
def insecure_random(ctx: FileContext) -> Iterator[Hit]:
    """A predictable generator whose statement or enclosing function names a secret.

    Generators: Python ``random.*`` module functions (also through
    ``import random as r`` and ``from random import choice``) and
    ``uuid.uuid1()``, ``Math.random``, ``uuid.v1()``/``uuidv1()`` and
    ``crypto.pseudoRandomBytes``, Go ``math/rand`` (by its import name),
    ``java.util.Random``, ``ThreadLocalRandom``, ``RandomStringUtils``,
    Kotlin ``Random`` and ``.random()``. Secret names as in ``weak-hash``
    (token, password, key, nonce, session, otp, salt, ...).

    Ignores: ``secrets``, ``random.SystemRandom``, ``crypto.randomUUID``,
    ``crypto/rand``, ``SecureRandom``, seeded generators held in variables,
    and random values used for anything not named like a secret (jitter,
    sampling, shuffling, test data).

    New languages: ``new Random()``/``Random.Shared`` (C#, Groovy as Java),
    ``scala.util.Random``, ``rand``/``mt_rand``/``uniqid``/``str_shuffle``
    (PHP), ``rand``/``Random.rand``/``Array#sample`` (Ruby), ``rand``
    (Perl), ``math.random`` (Lua), ``runif``/``sample`` (R), ``:rand``/
    ``Enum.random`` (Elixir), ``Get-Random``/``System.Random``
    (PowerShell), ``rand()``/``random()``/``std::mt19937`` (C family) and
    ``Random()`` (Dart; not ``Random.secure()``). Swift is not read: its
    default generator is a CSPRNG.
    """
    f = _File(ctx)
    if f.lang == "go":
        sink = _go_random(f)
    elif f.lang == "python":
        sink = _py_random(f)
    elif f.lang in _JS:
        sink = _js_random(f)
    else:
        sink = _RANDOM[f.lang]
    if sink is None:
        return
    if not _may_occur(f, sink, "code") or not _any_statement(
        f, lambda s: f.touched(s) and sink.search(s.masked)
    ):
        return
    for stmt, env in _walk(f):
        if not f.touched(stmt) or not sink.search(stmt.masked):
            continue
        view = f.view(stmt)
        m = sink.search(view.code)
        if m is None or "SystemRandom" in view.code or "SecureRandom" in view.code:
            continue
        if f.lang in _NEW_LANGS and _SECURE_RANDOM_NEW.search(view.code):
            continue
        named = _security_named(_statement_names(f, view)) or _security_named(env.func_words)
        if named is None:
            continue
        hit = f.stmt_hit(
            view,
            m.start(),
            f"Predictable random value used for a {named}",
            "random for a secret",
        )
        if hit is not None:
            yield hit


# --- security/model-remote-code ------------------------------------------------------------------

_HUB_REPO_KWS = (
    "pretrained_model_name_or_path",
    "model_name_or_path",
    "model_name",
    "model",
    "path",
    "repo_id",
)
_TRC_DICT_KWS = frozenset(
    {"model_kwargs", "config_kwargs", "tokenizer_kwargs", "model_init_kwargs"}
)
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
_TRC_SHELL = re.compile(
    r"(?<![\w-])--trust[-_]remote[-_]code(?![\w-])(?!(?:=|\s{1,4})[\"']?(?:false|0|no)\b)|"
    r"\btrust_remote_code\s*=\s*[\"']?True\b",
    re.I,
)
_TRC_TEXT = re.compile(r"\btrust_remote_code\s*=\s*True\b")


def _remote_code_py_may_hit(f: _File) -> bool:
    """Prefilter of :func:`_remote_code_python`: every finding needs the keyword (or a dict
    key) ``trust_remote_code``."""
    return _py_facts(f).mentions("trust_remote_code")


def _remote_code_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _remote_code_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    module = _py_facts(f).module
    for call, env in _py_scoped_calls(_py_facts(f)):
        if not _py_touches(f, call):
            continue
        flag = _py_kw(call, "trust_remote_code")
        found = flag is not None and _py_is_const(flag, True)
        revisions = [_py_kw(call, "revision"), _py_kw(call, "code_revision")]
        for kw in call.keywords:
            if kw.arg not in _TRC_DICT_KWS:
                continue
            for d in _py_values(kw.value, env, module):
                if not isinstance(d, ast.Dict):
                    continue
                for k, v in zip(d.keys, d.values, strict=True):
                    key = _py_str(k) if k is not None else None
                    if key == "trust_remote_code" and _py_is_const(v, True):
                        found = True
                    elif key in ("revision", "code_revision"):
                        revisions.append(v)
        if not found:
            continue
        qual = _py_qual(call.func, imports) or ""
        if qual.rsplit(".", 1)[-1] == "pipeline":
            repo = _py_arg(call, 1, "model")
        else:
            repo = _py_arg(call, 0, *_HUB_REPO_KWS)
        pinned = any(
            (text := _py_str(v)) is not None and _COMMIT_SHA.fullmatch(text)
            for r in revisions
            if r is not None
            for v in _py_values(r, env, module)
        )
        literal = repo is not None and _py_literal(repo, env)
        if literal and pinned:
            continue
        if repo is None or literal:
            name = (_py_str(repo) if repo is not None else None) or "repository"
            hit = _py_hit(
                f,
                call,
                "trust_remote_code=True runs the hub repository's code; pin revision to a "
                "reviewed commit",
                f"trust_remote_code({name})",
                weak=True,
            )
        else:
            hit = _py_hit(
                f,
                call,
                "trust_remote_code=True runs code from a repository chosen at run time",
                "trust_remote_code(dynamic)",
            )
        if hit is not None:
            yield hit


@rule(
    id="security/model-remote-code",
    severity="error",
    title="Model loader runs code from the model hub",
    languages=_PY | _SHELL | {"dockerfile", "yaml"},
    rationale=(
        "trust_remote_code=True imports and runs the Python files of the model repository, so "
        "whoever controls the repository or an unpinned revision runs code in the app."
    ),
    hint=(
        "Avoid trust_remote_code, or load a fixed repository with revision= set to a reviewed "
        "commit SHA."
    ),
    tags={"security", "ml", "supply-chain", "cwe-494", "cwe-829"},
)
def model_remote_code(ctx: FileContext) -> Iterator[Hit]:
    """Model and dataset loaders told to run the repository's own code.

    Error: a call with ``trust_remote_code=True`` (or the key in a
    ``model_kwargs``/``config_kwargs``/``tokenizer_kwargs``/
    ``model_init_kwargs`` dict) whose repository argument is not a literal
    or constant (a variable, f-string, request value or CLI argument).
    Warning: the same with a literal repository and no ``revision=`` set to
    a 40-hex commit; ``--trust-remote-code`` or ``trust_remote_code=True`` on
    command lines in shell files, Dockerfile ``RUN`` and workflow ``run:``.

    Ignores: ``trust_remote_code=False`` and values held in variables
    (``trust_remote_code=args.trust``), and a literal repository pinned to
    a commit SHA.
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _remote_code_python(f, tree)
            return
        for stmt in f.statements():
            view = f.view(stmt)
            m = _TRC_TEXT.search(view.code)
            if m:
                hit = f.stmt_hit(
                    view,
                    m.start(),
                    "trust_remote_code=True runs the hub repository's code",
                    "trust_remote_code",
                    weak=True,
                )
                if hit is not None:
                    yield hit
        return
    if f.lang == "yaml" and ctx.file_class != "workflow":
        return
    for u in _sh_units(f):
        m = _TRC_SHELL.search(u.text)
        if m:
            hit = _sh_hit(
                f,
                u,
                m.start(),
                "--trust-remote-code runs the model repository's code",
                "--trust-remote-code",
                weak=True,
            )
            if hit is not None:
                yield hit


# --- security/host-key-verification-disabled -----------------------------------------------------

_SSH_NOCHECK = re.compile(
    r"\bStrictHostKeyChecking\s{0,4}[= ]\s{0,4}[\"']?(?:no|off|false)\b|"
    r"\bUserKnownHostsFile\s{0,4}[= ]\s{0,4}[\"']?/dev/null\b",
    re.I,
)
_HOSTKEY_POLICIES = frozenset({"AutoAddPolicy", "WarningPolicy"})
# Built from parts so this file does not match its own string-literal check.
_SSH_NOCHECK_EVIDENCE = "StrictHostKeyChecking" + "=no"


def _py_ssh_nocheck(call: ast.Call, env: _PyEnv, module: dict[str, ast.expr]) -> bool:
    """Does a string argument (or list element) of the call turn ssh host key checks off?"""
    values: list[ast.AST] = []
    for arg in [*call.args, *(k.value for k in call.keywords)][:16]:
        for v in _py_values(arg, env, module):
            values.extend(v.elts[:64] if isinstance(v, (ast.List, ast.Tuple)) else [v])
    texts = [t for t in (_py_str(v) for v in values) if t is not None]
    if not any(_SSH_NOCHECK.search(t) for t in texts):
        return False
    return not _local_only(" ".join(texts))


_HOSTKEY_PY_NEEDLES = ("set_missing_host_key_policy", "known_hosts", "hostkeys")
"""Prefilter of :func:`_hostkey_python`: paramiko's policy setter, asyncssh's keyword or
pysftp's attribute, unless a string constant holds an ``_SSH_NOCHECK`` option."""
_SSH_NOCHECK_OPTIONS = ("stricthostkeychecking", "userknownhostsfile")


def _hostkey_py_may_hit(f: _File) -> bool:
    facts = _py_facts(f)
    return facts.mentions(*_HOSTKEY_PY_NEEDLES) or facts.mentions_any_case(*_SSH_NOCHECK_OPTIONS)


def _hostkey_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    if not _hostkey_py_may_hit(f):
        return
    imports = _py_facts(f).imports
    module = _py_facts(f).module
    pysftp = "pysftp" in f.source
    found: list[tuple[ast.AST, str, str, bool]] = []
    for call, env in _py_scoped_calls(_py_facts(f)):
        if not _py_touches(f, call):
            continue
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr == "set_missing_host_key_policy":
            for arg in call.args[:1]:
                for v in _py_values(arg, env, module):
                    target = v.func if isinstance(v, ast.Call) else v
                    name = (_py_dotted(target) or "").rsplit(".", 1)[-1]
                    if name in _HOSTKEY_POLICIES:
                        found.append(
                            (call, f"SSH client accepts any host key ({name})", name, False)
                        )
                        break
            continue
        qual = _py_qual(func, imports) or ""
        known = _py_kw(call, "known_hosts")
        if qual.startswith("asyncssh.") and known is not None and _py_is_const(known, None):
            found.append(
                (call, "asyncssh connects without checking host keys", "known_hosts=None", False)
            )
            continue
        if _py_ssh_nocheck(call, env, module):
            found.append((call, "ssh runs without host key checks", _SSH_NOCHECK_EVIDENCE, True))
    for node in _py_facts(f).nodes:
        if (
            pysftp
            and isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Attribute)
            and node.targets[0].attr == "hostkeys"
            and _py_is_const(node.value, None)
            and _py_touches(f, node)
        ):
            found.append(
                (node, "pysftp connects without checking host keys", "hostkeys = None", False)
            )
    for at, message, evidence, weak in found:
        hit = _py_hit(f, at, message, evidence, weak=weak)
        if hit is not None:
            yield hit


_HOSTKEY_PATS = (
    _Pat(
        _PY,
        re.compile(
            r"\.\s*set_missing_host_key_policy\s*\(\s*(?:[\w.]{0,60}\.)?(?:AutoAddPolicy|WarningPolicy)\b"
        ),
        "SSH client accepts any host key",
    ),
    _Pat(
        _GO,
        re.compile(
            r"\bssh\s*\.\s*InsecureIgnoreHostKey\s*\(|\bHostKeyCallback\s*:\s*func\s*\([^)]{0,200}\)\s*error\s*\{\s*return\s+nil\s*(?:;\s*)?\}"
        ),
        "SSH client accepts any host key",
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\b(?:setConfig|put|setProperty)\s*\(\s*\"StrictHostKeyChecking\"\s*,\s*\"(?:no|off)\"\s*\)"
        ),
        "SSH client accepts any host key",
        view="text",
    ),
    _Pat(
        _JVM,
        re.compile(r"\bAcceptAllServerKeyVerifier\b|\bPromiscuousVerifier\s*\("),
        "SSH client accepts any host key",
        check=_not_import,
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bhostVerifier\s*:\s*(?:(?:async\s+)?(?:\([^)]{0,80}\)|[\w$]{1,40})\s*=>\s*(?:true\b|\{\s*return\s+true\s*(?:;\s*)?\})|function\s*(?:[\w$]{1,40}\s*)?\([^)]{0,80}\)\s*\{\s*return\s+true\s*(?:;\s*)?\})"
        ),
        "SSH client accepts any host key",
    ),
)


def _hostkey_strings_may_hit(f: _File) -> bool:
    """Prefilter of :func:`_hostkey_strings`: a string's content is a slice of the source
    (interpolations blanked), so an ``_SSH_NOCHECK`` match needs its option name there."""
    return _holds_any_case(f.source, _SSH_NOCHECK_OPTIONS)


def _hostkey_strings(f: _File) -> Iterator[Hit]:
    """``StrictHostKeyChecking=no`` in string literals of code (ssh argv, options)."""
    if not _hostkey_strings_may_hit(f):
        return
    for stmt in f.statements():
        view = f.view(stmt)
        if _local_only(view.text):
            continue
        for span in view.strings:
            content = f.content(span)
            m = _SSH_NOCHECK.search(content)
            if m:
                hit = f.stmt_hit(
                    view,
                    span.content_start - stmt.start + m.start(),
                    "ssh runs without host key checks",
                    _SSH_NOCHECK_EVIDENCE,
                    weak=True,
                )
                if hit is not None:
                    yield hit
                break


@rule(
    id="security/host-key-verification-disabled",
    severity="error",
    title="SSH host key verification disabled",
    languages=_CODE | _SHELL | {"dockerfile", "yaml"},
    rationale=(
        "An SSH client that accepts any host key lets anyone on the network path pose as the "
        "server and read the credentials and data sent to it."
    ),
    hint=(
        "Load known host keys (pinned with ssh-keyscan and a checked fingerprint) or use "
        "StrictHostKeyChecking=accept-new."
    ),
    tags={"security", "cwe-295", "cwe-322"},
)
def host_key_verification_disabled(ctx: FileContext) -> Iterator[Hit]:
    """SSH clients told to accept any host key.

    Error: paramiko ``set_missing_host_key_policy(AutoAddPolicy())`` or
    ``WarningPolicy`` (class or instance, also through a variable),
    ``asyncssh.connect(..., known_hosts=None)``, pysftp ``hostkeys = None``;
    Go ``ssh.InsecureIgnoreHostKey()`` and a ``HostKeyCallback`` that only
    returns ``nil``; JSch ``StrictHostKeyChecking`` set to ``no``, MINA
    ``AcceptAllServerKeyVerifier``, sshj ``PromiscuousVerifier``; ssh2
    ``hostVerifier`` that only returns ``true``. Warning:
    ``StrictHostKeyChecking=no`` or ``UserKnownHostsFile=/dev/null`` in
    shell files, Dockerfile ``RUN``, workflow ``run:`` scripts (also inside
    ``GIT_SSH_COMMAND`` or written to an ssh config) and in string literals
    of code (ssh argv lists).

    Ignores: ``RejectPolicy``, ``StrictHostKeyChecking=accept-new`` (trust on
    first use), commands aimed only at ``localhost``/``127.0.0.1``, and
    ``import`` lines.
    """
    f = _File(ctx)
    if f.lang in ("shell", "dockerfile", "yaml"):
        if f.lang == "yaml" and ctx.file_class != "workflow":
            return
        for u in _sh_units(f):
            if _local_only(u.text):
                continue
            m = _SSH_NOCHECK.search(u.text)
            if m:
                hit = _sh_hit(
                    f,
                    u,
                    m.start(),
                    "ssh runs without host key checks",
                    _SSH_NOCHECK_EVIDENCE,
                    weak=True,
                )
                if hit is not None:
                    yield hit
        return
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _hostkey_python(f, tree)
            return
    errors = list(_scan(f, _HOSTKEY_PATS))
    yield from errors
    done = {h.line for h in errors}
    for hit in _hostkey_strings(f):
        if hit.line not in done:
            yield hit


# --- security/open-database-rules ----------------------------------------------------------------

_FB_RULES_NAME = re.compile(r"(?:\A|/)(?:firestore|storage)\.rules\Z")
_FB_RULES_HEAD = re.compile(
    r"\A\s{0,2000}(?:rules_version\b|service\s+(?:cloud\.firestore|firebase\.storage)\b)"
)
_FB_TOKEN = re.compile(
    r"\bmatch\s+(/\S{0,300})\s*\{|"
    r"\ballow\s+([a-z][a-z,\s]{0,80}?)\s*(?::\s*if\b([^;]{0,4000}))?;|[{}]"
)
_FB_WRITES = frozenset({"write", "create", "update", "delete"})
_FB_DATE = re.compile(r"\A\(?\s*request\s*\.\s*time\s*<\s*timestamp\s*\.\s*date\s*\(")
_FB_AUTH_ONLY = re.compile(r"\A\(?\s*request\s*\.\s*auth\s*!=\s*null\s*\)?\Z")
_FB_RECURSIVE = re.compile(r"\A/\{\w{1,40}=\*\*\}\Z")
_RTDB_OPEN = re.compile(r"\"\.(read|write)\"\s*:\s*(?:true|\"\s*true\s*\")(?![\w.])")


def _blank_comments(text: str) -> str:
    """``//`` and ``/* */`` comments replaced by spaces (newlines kept)."""
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        j = text.find("/", i)
        if j < 0 or j + 1 >= n:
            break
        if text[j + 1] == "/":
            end = text.find("\n", j)
            end = n if end < 0 else end
        elif text[j + 1] == "*":
            end = text.find("*/", j + 2)
            end = n if end < 0 else end + 2
        else:
            i = j + 1
            continue
        for k in range(j, end):
            if out[k] != "\n":
                out[k] = " "
        i = end
    return "".join(out)


def _firebase_rules(f: _File) -> Iterator[Hit]:
    text = _blank_comments(f.source)
    stack: list[str | None] = []
    for m in _FB_TOKEN.finditer(text):
        lexeme = m.group(0)
        if m.group(1) is not None:
            stack.append(m.group(1))
            continue
        if lexeme == "{":
            stack.append(None)
            continue
        if lexeme == "}":
            if stack:
                stack.pop()
            continue
        perms = set(re.split(r"[\s,]+", m.group(2).strip()))
        cond = None if m.group(3) is None else " ".join(m.group(3).split())
        paths = [p for p in stack if p]
        public = any("/public/" in f"{p}/" for p in paths)
        severity: str | None
        writes = sorted(perms & _FB_WRITES)
        if cond is None or cond.strip("() ") == "true":
            if writes:
                severity, message = None, f"Security rules let anyone {'/'.join(writes)}"
            else:
                severity = "note" if public else "warning"
                message = "Security rules let anyone read"
        elif _FB_DATE.match(cond):
            severity, message = "warning", "Security rules are open to everyone until a date"
        elif _FB_AUTH_ONLY.match(cond) and paths and _FB_RECURSIVE.match(paths[-1]):
            severity, message = "warning", "Any signed-in user can read and change every document"
        else:
            continue
        lo = f.ctx.line_index.position(m.start())[0]
        hi = f.ctx.line_index.position(m.end() - 1)[0]
        at = f.first_changed(lo, hi)
        if at is None:
            continue
        if severity is None and f.ctx.file_class in _CAPPED_CLASSES:
            severity = "warning"
        yield Hit(at, message=message, evidence=_norm(m.group(0)), severity=severity)


def _rtdb_rules(f: _File) -> Iterator[Hit]:
    data = f.ctx.json
    if not isinstance(data, dict) or set(data) != {"rules"}:
        return
    for number, text in f.ctx.changed_lines():
        for m in _RTDB_OPEN.finditer(text):
            write = m.group(1) == "write"
            yield Hit(
                number,
                column=text.column(m.start()),
                message=f"Database rules let anyone {m.group(1)}",
                evidence=f".{m.group(1)}: true",
                severity=None if write and f.ctx.file_class not in _CAPPED_CLASSES else "warning",
            )


@rule(
    id="security/open-database-rules",
    severity="error",
    title="Firebase security rules open to everyone",
    languages={"text", "json"},
    rationale=(
        "Firebase databases and storage are reached straight from the browser, so rules that "
        "allow everyone let any visitor read or overwrite the data."
    ),
    hint="Require request.auth and check the user owns the document (auth.uid) in each rule.",
    tags={"security", "firebase", "cwe-284", "cwe-862"},
)
def open_database_rules(ctx: FileContext) -> Iterator[Hit]:
    """Firestore, Storage and Realtime Database rules that let everyone in.

    Rules files (``firestore.rules``, ``storage.rules``, or a ``*.rules``
    file starting with ``rules_version`` or ``service cloud.firestore``/
    ``firebase.storage``): an ``allow`` granting ``write``, ``create``,
    ``update`` or ``delete`` with ``if true`` or no condition is an error;
    the same for reads only is a warning (a note under a ``public`` path
    segment); "test mode" ``request.time < timestamp.date(...)`` and
    ``request.auth != null`` alone on a recursive ``{document=**}`` match
    are warnings. ``database.rules.json`` (a JSON file holding only
    ``rules``): ``".write": true`` is an error, ``".read": true`` a warning.

    Ignores: emulator rules (``*.emulator.rules``), test files, and
    conditions that check anything beyond these forms.
    """
    if ctx.file_class == "test":
        return
    f = _File(ctx)
    path = ctx.path
    if f.lang == "json":
        if path.endswith("rules.json"):
            yield from _rtdb_rules(f)
        return
    if not path.endswith(".rules") or path.endswith(".emulator.rules"):
        return
    if _FB_RULES_NAME.search(path) or _FB_RULES_HEAD.match(_blank_comments(f.source[:4000])):
        yield from _firebase_rules(f)


# --- security/llm-code-execution -----------------------------------------------------------------

_LLM_MODULES = ("langchain", "llama_index", "autogen", "crewai", "smolagents")
_LLM_TOOLS = frozenset(
    {
        "PythonREPLTool",
        "PythonAstREPLTool",
        "PythonREPL",
        "ShellTool",
        "BashProcess",
        "LocalCommandLineCodeExecutor",
    }
)
_LLM_TEXT = re.compile(
    r"\ballow_dangerous_(?:code|requests)\s*=\s*True\b|(?<![\w.])(?:PythonREPLTool|PythonAstREPLTool|PythonREPL|ShellTool|BashProcess|LocalCommandLineCodeExecutor)\s*\(|\bcode_execution_mode\s*=\s*[\"']unsafe[\"']"
)


def _llm_call(call: ast.Call, env: _PyEnv, module: dict[str, ast.expr]) -> str | None:
    """Why the call lets model output run on the host, or ``None``."""
    for kw in call.keywords:
        if kw.arg == "allow_dangerous_code" and _py_is_const(kw.value, True):
            return "allow_dangerous_code=True runs model-written code on the host"
        if kw.arg == "allow_dangerous_requests" and _py_is_const(kw.value, True):
            return "allow_dangerous_requests=True lets the model send requests anywhere"
        if kw.arg == "code_execution_mode" and _py_str(kw.value) == "unsafe":
            return 'code_execution_mode="unsafe" runs model-written code on the host'
        if kw.arg == "additional_authorized_imports":
            for v in _py_values(kw.value, env, module):
                elts = v.elts if isinstance(v, (ast.List, ast.Tuple, ast.Set)) else [v]
                if any(_py_str(e) == "*" for e in elts):
                    return "The code agent may import any module"
        if kw.arg == "code_execution_config":
            for v in _py_values(kw.value, env, module):
                if isinstance(v, ast.Dict) and any(
                    k is not None and _py_str(k) == "use_docker" and _py_is_const(val, False)
                    for k, val in zip(v.keys, v.values, strict=True)
                ):
                    return "Model-written code runs on the host (use_docker=False)"
    name = (_py_dotted(call.func) or "").rsplit(".", 1)[-1]
    if name in _LLM_TOOLS:
        return f"{name} runs model-written code or commands on the host"
    if name == "load_tools" and call.args:
        for v in _py_values(call.args[0], env, module):
            if isinstance(v, (ast.List, ast.Tuple)) and any(
                _py_str(e) in ("terminal", "python_repl") for e in v.elts
            ):
                return "load_tools gives the model a shell or Python REPL on the host"
    return None


@rule(
    id="security/llm-code-execution",
    severity="warning",
    title="Agent runs model-written code on the host",
    languages=_PY,
    rationale=(
        "Code or commands written by a model follow whatever the prompt, a retrieved document "
        "or a tool result told it, so running them on the host gives that text the app's "
        "rights."
    ),
    hint="Run model-written code in a sandbox (a container or remote executor), or drop the tool.",
    tags={"security", "llm", "cwe-94", "cwe-77"},
)
def llm_code_execution(ctx: FileContext) -> Iterator[Hit]:
    """Agent frameworks set up to execute model output on the host.

    In modules importing LangChain, LlamaIndex, AutoGen, CrewAI or
    smolagents: ``allow_dangerous_code=True``,
    ``allow_dangerous_requests=True``, ``PythonREPLTool``/
    ``PythonAstREPLTool``/``PythonREPL``/``ShellTool``/``BashProcess``,
    ``load_tools([...])`` with ``"terminal"`` or ``"python_repl"``, AutoGen
    ``LocalCommandLineCodeExecutor`` and ``code_execution_config`` with
    ``"use_docker": False``, CrewAI ``code_execution_mode="unsafe"``, and
    smolagents ``additional_authorized_imports`` holding ``"*"``.

    Ignores: Docker and remote executors (``DockerCommandLineCodeExecutor``,
    ``executor_type="e2b"``), ``allow_dangerous_code=False``, and modules
    that import none of these frameworks.
    """
    f = _File(ctx)
    if not any(m in f.source for m in _LLM_MODULES):
        return
    tree = _py_tree(f)
    if tree is None:
        for stmt in f.statements():
            view = f.view(stmt)
            m = _LLM_TEXT.search(view.code)
            if m:
                hit = f.stmt_hit(view, m.start(), "Model-written code runs on the host", m.group(0))
                if hit is not None:
                    yield hit
        return
    imported = any(
        q.split(".", 1)[0].startswith(_LLM_MODULES) for q in _py_facts(f).imports.values()
    )
    if not imported:
        return
    module = _py_facts(f).module
    for call, env in _py_scoped_calls(_py_facts(f)):
        if not _py_touches(f, call):
            continue
        why = _llm_call(call, env, module)
        if why is not None:
            evidence = (_py_dotted(call.func) or "call").rsplit(".", 1)[-1]
            hit = _py_hit(f, call, why, f"{evidence}: {why.split(' ', 1)[0]}")
            if hit is not None:
                yield hit


# --- security/weak-cipher ------------------------------------------------------------------------

_WEAK_CIPHER_PATS = (
    _Pat(
        _PY,
        re.compile(
            r"\bMODE_ECB\b|\bmodes\s*\.\s*ECB\s*\(|(?<![\w.])(?:DES|DES3|ARC4|ARC2|Blowfish|CAST)\s*\.\s*new\s*\(|\balgorithms\s*\.\s*(?:TripleDES|ARC4|Blowfish|IDEA|CAST5|SEED)\s*\("
        ),
        "Broken cipher or ECB mode",
        check=_not_import,
    ),
    _Pat(
        _JS,
        re.compile(r"\bcreate(?:Cipher|Decipher)\s*\("),
        "createCipher derives the key with MD5 and uses no IV",
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bcreate(?:Cipher|Decipher)iv\s*\(\s*[\"'`](?i:(?:des|rc2|rc4|bf|blowfish|cast|cast5|idea|seed)\b[\w-]{0,20}|[\w-]{1,30}-ecb\b)"
        ),
        "Broken cipher or ECB mode",
        view="text",
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bmode\s*:\s*CryptoJS\s*\.\s*mode\s*\.\s*ECB\b|\bCryptoJS\s*\.\s*(?:DES|TripleDES|RC4|RC4Drop)\s*\.\s*(?:en|de)crypt\s*\("
        ),
        "Broken cipher or ECB mode",
    ),
    _Pat(
        _GO,
        re.compile(
            r"\bdes\s*\.\s*New(?:TripleDES)?Cipher\s*\(|\brc4\s*\.\s*NewCipher\s*\(|\bblowfish\s*\.\s*NewCipher(?:WithSalt)?\s*\("
        ),
        "Broken cipher",
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\bCipher\s*\.\s*getInstance\s*\(\s*\"(?:(?i:des|desede|tripledes|rc2|rc4|arcfour|blowfish)(?:/[^\"]{0,40})?|[^\"/]{1,40}/ECB/[^\"]{0,40}|AES)\""
        ),
        "Broken cipher or ECB mode",
        view="text",
    ),
    _Pat(
        _JVM,
        re.compile(r"\bnew\s+NullCipher\s*\(|(?<![\w.])NullCipher\s*\(\s*\)"),
        "NullCipher does not encrypt",
        check=_not_import,
    ),
)


@rule(
    id="security/weak-cipher",
    severity="warning",
    title="Broken cipher or ECB mode",
    languages=_CODE,
    rationale=(
        "DES, 3DES, RC2, RC4 and Blowfish are broken or too weak, and ECB mode encrypts equal "
        "blocks to equal ciphertext, so the data's structure shows through."
    ),
    hint="Use an authenticated mode of AES (GCM) or ChaCha20-Poly1305 with a fresh nonce.",
    tags={"security", "crypto", "cwe-327"},
)
def weak_cipher(ctx: FileContext) -> Iterator[Hit]:
    """Broken ciphers and ECB mode.

    Python: PyCryptodome ``MODE_ECB``, ``DES``/``DES3``/``ARC4``/``ARC2``/
    ``Blowfish``/``CAST`` ``.new``; cryptography ``modes.ECB`` and
    ``algorithms.TripleDES``/``ARC4``/``Blowfish``/``IDEA``/``CAST5``/
    ``SEED``. JS/TS: ``crypto.createCipher``/``createDecipher``,
    ``createCipheriv`` with a DES, RC2, RC4, Blowfish or ``-ecb`` algorithm,
    CryptoJS ECB mode and ``DES``/``TripleDES``/``RC4``. Go:
    ``des.NewCipher``/``NewTripleDESCipher``, ``rc4.NewCipher``,
    ``blowfish.NewCipher``. Java/Kotlin: ``Cipher.getInstance`` with DES,
    DESede, RC2, RC4, Blowfish, an ``/ECB/`` transformation or bare ``"AES"``
    (the provider default is ECB); ``NullCipher``.

    Ignores: algorithm names held in variables, AES in other modes, and
    ``import`` lines.
    """
    yield from _scan(_File(ctx), _WEAK_CIPHER_PATS)


# --- security/insecure-tls-version ---------------------------------------------------------------

_OLD_TLS_PATS = (
    _Pat(
        _PY,
        re.compile(
            r"\bPROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)(?!\w)|\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_METHOD\b|\bssl\s*\.\s*wrap_socket\s*\("
        ),
        "Protocol version older than TLS 1.2 selected",
        check=_not_import,
    ),
    _Pat(
        _PY,
        re.compile(r"\bTLSVersion\s*\.\s*(?:SSLv3|TLSv1|TLSv1_1)(?!\w)"),
        "Protocol version older than TLS 1.2 allowed",
        requires=re.compile(r"\b(?:minimum|maximum)_version\b"),
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bsecureProtocol\s*:\s*[\"'`](?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method[\"'`]|\b(?:minVersion|maxVersion)\s*:\s*[\"'`](?:SSLv3|TLSv1|TLSv1\.1)[\"'`]|\btls\s*\.\s*DEFAULT_MIN_VERSION\s*=\s*[\"'`](?:SSLv3|TLSv1|TLSv1\.1)[\"'`]"
        ),
        "Protocol version older than TLS 1.2 allowed",
        view="text",
    ),
    _Pat(
        _GO,
        re.compile(
            r"\b(?:MinVersion|MaxVersion)\s*(?::|=)\s*tls\s*\.\s*Version(?:SSL30|TLS10|TLS11)\b"
        ),
        "Protocol version older than TLS 1.2 allowed",
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\bSSLContext\s*\.\s*getInstance\s*\(\s*\"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)\"|\bsetEnabledProtocols\s*\([^;]{0,400}?\"(?:SSLv2|SSLv3|TLSv1|TLSv1\.1)\"|\bTlsVersion\s*\.\s*(?:SSL_3_0|TLS_1_0|TLS_1_1)\b"
        ),
        "Protocol version older than TLS 1.2 allowed",
        view="text",
        check=_not_import,
    ),
)


@rule(
    id="security/insecure-tls-version",
    severity="warning",
    title="SSL 3.0, TLS 1.0 or TLS 1.1 selected",
    languages=_CODE,
    rationale=(
        "SSL 3.0, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and open to downgrade and "
        "padding attacks."
    ),
    hint="Require TLS 1.2 or newer (the default contexts of current libraries already do).",
    tags={"security", "crypto", "cwe-326", "cwe-757"},
)
def insecure_tls_version(ctx: FileContext) -> Iterator[Hit]:
    """Old protocol versions chosen explicitly.

    Python: ``ssl.PROTOCOL_SSLv2``/``SSLv3``/``TLSv1``/``TLSv1_1``,
    ``TLSVersion.SSLv3``/``TLSv1``/``TLSv1_1`` as a minimum or maximum
    version, pyOpenSSL ``*_METHOD`` of those versions, ``ssl.wrap_socket``.
    JS/TS: ``secureProtocol`` of an old method, ``minVersion``/
    ``maxVersion`` of ``TLSv1``/``TLSv1.1``, ``tls.DEFAULT_MIN_VERSION``.
    Go: ``MinVersion``/``MaxVersion`` of ``tls.VersionSSL30``/``TLS10``/
    ``TLS11``. Java/Kotlin: ``SSLContext.getInstance("SSL"|"TLSv1"|...)``,
    ``setEnabledProtocols`` with an old version, OkHttp ``TlsVersion``
    ``TLS_1_0``/``TLS_1_1``.

    Ignores: ``PROTOCOL_TLS_CLIENT``, ``create_default_context()``,
    ``SSLContext.getInstance("TLS")``, minimums of TLS 1.2 or higher, and
    ``import`` lines.
    """
    yield from _scan(_File(ctx), _OLD_TLS_PATS)


# --- security/fast-password-hash -----------------------------------------------------------------

_FAST_HASH = {
    "python": re.compile(
        r"\bhashlib\s*\.\s*(sha224|sha256|sha384|sha512|sha3_\d{3}|blake2[bs])\s*\(|\bhashlib\s*\.\s*new\s*\(\s*[\"']((?i:sha-?(?:224|256|384|512)|sha3[-_]\d{3}|blake2[bs]))[\"']"
    ),
    "javascript": re.compile(
        r"\bcreateHash\s*\(\s*[\"'`]((?i:sha-?(?:224|256|384|512)|sha3-\d{3}|sha512-256|blake2[bs]\d{0,3}))[\"'`]|\bCryptoJS\s*\.\s*(SHA224|SHA256|SHA384|SHA512|SHA3)\s*\("
    ),
    "go": re.compile(
        r"\b(sha256|sha512|sha3|blake2[bs])\s*\.\s*(?:Sum\d{0,3}(?:_\d{3})?|New\d{0,3}(?:_\d{3})?)\s*\("
    ),
    "java": re.compile(
        r"\bMessageDigest\s*\.\s*getInstance\s*\(\s*\"((?i:SHA-?(?:224|256|384|512)|SHA3-\d{3}|SHA-512/256))\"|\bDigestUtils\s*\.\s*(sha256|sha384|sha512|sha3_\d{3})(?:Hex)?\s*\(|\bHashing\s*\.\s*(sha256|sha384|sha512)\s*\("
    ),
}
_FAST_HASH["typescript"] = _FAST_HASH["javascript"]
_FAST_HASH["kotlin"] = _FAST_HASH["java"]
_PY_FAST_FUNCS = frozenset(
    {"sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512"}
    | {"blake2b", "blake2s"}
)
_PW_WORDS = frozenset({"password", "passwords", "passwd", "passphrase", "pwd"})
_PW_EXCLUDE = frozenset({"reset", "policy", "strength", "field", "label", "url", "hint"})
_KDF = re.compile(r"(?i:hmac|pbkdf2|scrypt|bcrypt|argon2)|\bcrypt\s*\(")


def _password_named(identifiers: list[str] | tuple[str, ...]) -> bool:
    for ident in identifiers:
        words = set(_words(ident))
        if words & _PW_WORDS and not words & _PW_EXCLUDE:
            return True
    return False


@rule(
    id="security/fast-password-hash",
    severity="warning",
    title="Password hashed with a fast hash",
    languages=_CODE,
    rationale=(
        "SHA-2, SHA-3 and BLAKE2 are built to be fast, so a leaked table of such password "
        "hashes can be guessed at billions of tries per second."
    ),
    hint="Hash passwords with argon2id, scrypt, bcrypt or PBKDF2 and a per-user salt.",
    tags={"security", "crypto", "cwe-916", "cwe-759"},
)
def fast_password_hash(ctx: FileContext) -> Iterator[Hit]:
    """SHA-2, SHA-3 or BLAKE2 applied where the statement or function names a password.

    Hashes: ``hashlib.sha256``/``sha512``/``sha3_*``/``blake2*`` (also through
    import aliases) and ``hashlib.new`` of them, ``createHash`` of SHA-2/3,
    Go ``sha256``/``sha512``/``sha3``/``blake2`` ``Sum``/``New``,
    ``MessageDigest.getInstance("SHA-256")``, ``DigestUtils.sha256Hex``,
    ``Hashing.sha256()``. A password name has the word password, passwd,
    passphrase or pwd (camelCase and snake_case split into words).

    Ignores: MD5 and SHA-1 (``weak-hash``), statements that also use HMAC,
    PBKDF2, scrypt, bcrypt, argon2 or crypt, and names that also hold reset,
    policy, strength, field, label, url or hint (a reset token is not a
    password).
    """
    f = _File(ctx)
    sink = _FAST_HASH[f.lang]
    aliases: dict[str, str] = {}
    if f.lang == "python":
        modules, aliases = _py_hash_aliases(f, _PY_FAST_FUNCS)
        aliases = {k: v for k, v in aliases.items() if v in _PY_FAST_FUNCS}
        if modules or aliases:
            sink = _py_alias_sink(sink, modules, aliases, "|".join(sorted(_PY_FAST_FUNCS)))
    if not _may_occur(f, sink, "text") or not _any_statement(
        f, lambda s: f.touched(s) and sink.search(s.text)
    ):
        return
    for stmt, env in _walk(f):
        if not f.touched(stmt) or not sink.search(stmt.text):
            continue
        view = f.view(stmt)
        m = next((c for c in sink.finditer(view.text) if _code_start(view, c.start())), None)
        if m is None or _KDF.search(view.code):
            continue
        if not (_password_named(_statement_names(f, view)) or _password_named(env.func_words)):
            continue
        raw = next((g for g in m.groups() if g), "sha")
        algo = aliases.get(raw, raw).lower().replace("_", "-")
        hit = f.stmt_hit(
            view,
            m.start(),
            f"Password hashed with {algo.upper()}, a fast hash",
            "fast hash for a password",
        )
        if hit is not None:
            yield hit


# --- security/electron-insecure-webpreferences ---------------------------------------------------

_ELECTRON_FILE = ("electron", "BrowserWindow", "webPreferences", "<webview")
_ELECTRON_NODE = re.compile(
    r"[\"'`]?\bnodeIntegration(?:InSubFrames|InWorker)?[\"'`]?\s*:\s*(?:true|!0)\b"
)
_ELECTRON_ISOLATION = re.compile(r"[\"'`]?\bcontextIsolation[\"'`]?\s*:\s*(?:false|!1)\b")
_ELECTRON_WEAK = re.compile(
    r"[\"'`]?\b(?:webSecurity[\"'`]?\s*:\s*(?:false|!1)|allowRunningInsecureContent[\"'`]?\s*:\s*(?:true|!0)|experimentalFeatures[\"'`]?\s*:\s*(?:true|!0)|enableBlinkFeatures[\"'`]?\s*:)"
)
_WEBVIEW = re.compile(r"<webview\b[^>]{0,600}?\b(nodeintegration|disablewebsecurity)\b", re.I)


@rule(
    id="security/electron-insecure-webpreferences",
    severity="error",
    title="Electron renderer can reach Node.js or bypass web security",
    languages=_JS,
    rationale=(
        "With Node.js integration and without context isolation, any script injected into a "
        "window's content can run programs on the user's machine; turning off web security "
        "lets remote content load anything."
    ),
    hint=(
        "Keep nodeIntegration off, contextIsolation and sandbox on, and expose only what the "
        "page needs through a preload script."
    ),
    tags={"security", "electron", "cwe-1188", "cwe-94"},
)
def electron_insecure_webpreferences(ctx: FileContext) -> Iterator[Hit]:
    """Insecure ``webPreferences`` of Electron windows.

    Error: ``nodeIntegration: true`` (or ``nodeIntegrationInSubFrames``/
    ``nodeIntegrationInWorker``) together with ``contextIsolation: false``
    in one statement. Warning: each of ``nodeIntegration: true``,
    ``contextIsolation: false``, ``webSecurity: false``,
    ``allowRunningInsecureContent: true``, ``experimentalFeatures: true``,
    ``enableBlinkFeatures``, and ``<webview nodeintegration>`` or
    ``disablewebsecurity`` in markup.

    Ignores: files that mention neither Electron, ``BrowserWindow``,
    ``webPreferences`` nor ``<webview``, test files, and the safe values.
    """
    if ctx.file_class == "test":
        return
    f = _File(ctx)
    if not any(s in f.source for s in _ELECTRON_FILE):
        return
    for stmt in f.statements():
        view = f.view(stmt)
        text = view.text
        node = next(
            (m for m in _ELECTRON_NODE.finditer(text) if _code_start(view, m.start())), None
        )
        isolation = next(
            (m for m in _ELECTRON_ISOLATION.finditer(text) if _code_start(view, m.start())), None
        )
        found: list[tuple[int, str, str, bool]] = []
        if node is not None and isolation is not None:
            found.append(
                (
                    node.start(),
                    "Renderer has Node.js without context isolation: any injected script runs "
                    "programs",
                    "nodeIntegration without contextIsolation",
                    False,
                )
            )
        else:
            if node is not None:
                found.append(
                    (
                        node.start(),
                        "Renderer has Node.js integration",
                        "nodeIntegration: true",
                        True,
                    )
                )
            if isolation is not None:
                found.append(
                    (
                        isolation.start(),
                        "Context isolation is off",
                        "contextIsolation: false",
                        True,
                    )
                )
        for m in _ELECTRON_WEAK.finditer(text):
            if _code_start(view, m.start()):
                key = re.sub(r"[\"'`\s]", "", m.group(0)).split(":", 1)[0]
                found.append((m.start(), f"Insecure web preference ({key})", key, True))
        for m in _WEBVIEW.finditer(text):
            attr = m.group(1).lower()
            found.append((m.start(1), f"<webview {attr}> weakens the guest page", attr, True))
        for pos, message, evidence, weak in found:
            hit = f.stmt_hit(view, pos, message, evidence, weak=weak)
            if hit is not None:
                yield hit


# --- security/insecure-tempfile ------------------------------------------------------------------

_TMP_SINKS = {
    "python": re.compile(
        r"(?<![\w.])(?:open|io\.open|codecs\.open|os\.open|Path|os\.path\.join|os\.makedirs|os\.mkdir|shutil\.\w{1,16})\s*\("
    ),
    "javascript": re.compile(
        r"\bfs(?:\.promises)?\s*\.\s*(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|open|openSync|mkdir|mkdirSync)\s*\(|\bpath\s*\.\s*join\s*\("
    ),
    "go": re.compile(
        r"\b(?:os\.(?:Create|WriteFile|OpenFile|Mkdir|MkdirAll)|ioutil\.WriteFile|filepath\.Join)\s*\("
    ),
    "java": re.compile(
        r"\bnew\s+(?:File|FileOutputStream|FileWriter|PrintWriter)\s*\(|\bPaths\s*\.\s*get\s*\(|\bPath\s*\.\s*of\s*\(|\bFiles\s*\.\s*(?:write|writeString|newOutputStream|newBufferedWriter|createFile|createDirectory|createDirectories)\s*\(|(?<![\w.])File\s*\("
    ),
}
_TMP_SINKS["typescript"] = _TMP_SINKS["javascript"]
_TMP_SINKS["kotlin"] = _TMP_SINKS["java"]
# New languages: file APIs that take a path.
_TMP_SINKS_C = re.compile(r"(?<![\w.>:])(?:fopen|open|creat|mkdir|freopen)\s*\(")
_TMP_SINKS.update(
    {
        "scala": _TMP_SINKS["java"],
        "groovy": _TMP_SINKS["java"],
        "csharp": re.compile(
            r"\bFile\s*\.\s*(?:WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|Create|"
            r"CreateText|Open|OpenWrite)\s*\(|\bnew\s+(?:FileStream|StreamWriter|FileInfo)\s*\(|"
            r"\bPath\s*\.\s*Combine\s*\(|\bDirectory\s*\.\s*CreateDirectory\s*\("
        ),
        "php": re.compile(
            r"(?<![\w$>:\\])\\?(?:file_put_contents|fopen|touch|mkdir|copy|rename|"
            r"move_uploaded_file)\s*\("
        ),
        "ruby": re.compile(
            r"\bFile\s*\.\s*(?:open|write|new|binwrite)\s*\(|\bDir\s*\.\s*mkdir\s*\(|"
            r"\bFileUtils\s*\.\s*(?:mkdir_p|touch|cp|mv)\s*\("
        ),
        "perl": re.compile(r"(?<![\w$>:&])(?:open|sysopen|mkdir)\s*\("),
        "lua": re.compile(r"\bio\s*\.\s*open\s*\("),
        "elixir": re.compile(r"\bFile\s*\.\s*(?:write|open|mkdir|mkdir_p|touch|cp)!?\s*\("),
        "dart": re.compile(r"(?<![\w.])(?:File|Directory)\s*\("),
        "swift": re.compile(r"\bURL\s*\(|\.\s*(?:createFile|createDirectory|write)\s*\("),
        "c": _TMP_SINKS_C,
        "cpp": _TMP_SINKS_C,
        "objc": _TMP_SINKS_C,
    }
)
_MKTEMP_NEW = {
    "c": re.compile(r"(?<![\w.>:])(?:std\s*::\s*)?(tmpnam|tempnam|mktemp)\s*\("),
    "perl": re.compile(r"(?<![\w$>:&])(mktemp)\s*\("),
}
_MKTEMP_NEW["cpp"] = _MKTEMP_NEW["c"]
_MKTEMP_NEW["objc"] = _MKTEMP_NEW["c"]
_TMP_PATH = re.compile(r"\A(?:/var)?/tmp(?:/|\Z)")
_MKTEMP = re.compile(r"\btempfile\s*\.\s*mktemp\s*\(|(?<![\w.])(?<!def )mktemp\s*\(")


@rule(
    id="security/insecure-tempfile",
    severity="warning",
    title="Predictable temporary file",
    languages=_CODE
    | _SCALA
    | _GROOVY
    | _CS
    | _C_FAMILY
    | _SWIFT
    | _DART
    | _PHP
    | _RUBY
    | _PERL
    | _LUA
    | _ELIXIR,
    rationale=(
        "A fixed or merely unique-looking name in a shared temporary directory can be created "
        "first by another user, who then reads or redirects what is written there."
    ),
    hint=(
        "Create temporary files atomically: tempfile.mkstemp/NamedTemporaryFile, "
        "fs.mkdtemp, os.CreateTemp, Files.createTempFile."
    ),
    tags={"security", "cwe-377"},
)
def insecure_tempfile(ctx: FileContext) -> Iterator[Hit]:
    """``tempfile.mktemp`` and file APIs handed a literal ``/tmp/...`` path.

    File APIs: ``open``/``Path``/``os.path.join`` (Python), ``fs.writeFile``/
    ``createWriteStream``/``open``/``path.join`` (JS/TS), ``os.Create``/
    ``WriteFile``/``OpenFile``/``filepath.Join`` (Go), ``new File``/
    ``Paths.get``/``Files.write`` (Java/Kotlin), with a string argument that
    starts with ``/tmp`` or ``/var/tmp``.

    Ignores: ``mkstemp``, ``NamedTemporaryFile``, ``mkdtemp``,
    ``os.CreateTemp``, ``createTempFile``, paths built from
    ``tempfile.gettempdir()``/``os.tmpdir()``, ``/tmp`` in strings that are
    not file arguments, and shell scripts.

    New languages: the same ``/tmp`` paths handed to ``File.WriteAllText``/
    ``FileStream``/``Path.Combine`` (C#), ``file_put_contents``/``fopen``
    (PHP), ``File.open``/``File.write`` (Ruby), ``open`` (Perl), ``io.open``
    (Lua), ``File.write`` (Elixir), ``File``/``Directory`` (Dart), ``URL``/
    ``createFile`` (Swift), ``fopen``/``open`` (C family) and the Java APIs in
    Scala and Groovy; ``tmpnam``/``tempnam``/``mktemp`` (C family) and
    ``File::Temp`` ``mktemp`` (Perl). ``mkstemp``, ``tmpfile``,
    ``Path.GetTempFileName`` and ``tempnam`` in PHP (it creates the file)
    are fine.
    """
    f = _File(ctx)
    sink = _TMP_SINKS[f.lang]
    for stmt in f.statements():
        view = f.view(stmt)
        if f.lang == "python":
            mk = _MKTEMP.search(view.code)
            if mk and ("tempfile" in f.source):
                hit = f.stmt_hit(
                    view,
                    mk.start(),
                    "tempfile.mktemp() returns a name another process can claim first",
                    "mktemp",
                )
                if hit is not None:
                    yield hit
                continue
        mk_new = _MKTEMP_NEW.get(f.lang)
        if mk_new is not None:
            mk = mk_new.search(view.code)
            if mk and not (f.lang in _C_FAMILY and _C_DECLARATION.search(view.code[: mk.start()])):
                hit = f.stmt_hit(
                    view,
                    mk.start(),
                    f"{mk.group(1)}() returns a name another process can claim first",
                    "mktemp",
                )
                if hit is not None:
                    yield hit
                continue
        for m in sink.finditer(view.code):
            parsed = _call_args(f, view, m.end() - 1)
            if parsed is None:
                continue
            close = parsed[0]
            base = stmt.start
            tmp = next(
                (
                    s
                    for s in view.strings
                    if m.end() <= s.start - base < close and _TMP_PATH.match(f.content(s))
                ),
                None,
            )
            if tmp is None:
                continue
            hit = f.stmt_hit(
                view,
                tmp.start - base,
                "File in a shared temporary directory at a predictable path",
                "fixed /tmp path",
            )
            if hit is not None:
                yield hit
            break


# --- security/request-path-traversal -------------------------------------------------------------

_PATH_SINKS = {
    "python": re.compile(
        r"(?<![\w.])(?:open|io\.open|send_file|FileResponse|Path|os\.path\.join|os\.remove|os\.unlink|os\.listdir|os\.rmdir|shutil\.rmtree|shutil\.copy\w{0,8})\s*\("
    ),
    "javascript": re.compile(
        r"\b(?:res\s*\.\s*(?:sendFile|download)|fs(?:\.promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|open|openSync)|path\s*\.\s*(?:join|resolve))\s*\("
    ),
    "go": re.compile(
        r"\b(?:os\.(?:Open|OpenFile|ReadFile|Create|WriteFile|Remove|RemoveAll|ReadDir)|ioutil\.ReadFile|http\.ServeFile|filepath\.Join|c\.(?:File|FileAttachment))\s*\("
    ),
    "java": re.compile(
        r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\(|\bPaths\s*\.\s*get\s*\(|\bPath\s*\.\s*of\s*\(|\bFiles\s*\.\s*\w{2,24}\s*\(|(?<![\w.])File\s*\("
    ),
}
_PATH_SINKS["typescript"] = _PATH_SINKS["javascript"]
_PATH_SINKS["kotlin"] = _PATH_SINKS["java"]
# New languages: file sinks and request sources.
_PATH_SINKS.update(
    {
        "scala": _PATH_SINKS["java"],
        "groovy": _PATH_SINKS["java"],
        "csharp": re.compile(
            r"\bFile\s*\.\s*(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|Open|"
            r"OpenText|Delete|WriteAllText|WriteAllBytes|Copy|Move)\s*\(|"
            r"\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)\s*\(|(?<![\w.])PhysicalFile\s*\(|"
            r"\bPath\s*\.\s*Combine\s*\(|\bDirectory\s*\.\s*(?:GetFiles|Delete|EnumerateFiles)\s*\("
        ),
        "php": re.compile(
            r"(?<![\w$>:\\])\\?(?:file_get_contents|file_put_contents|fopen|readfile|file|unlink|"
            r"opendir|scandir|copy|rename|rmdir|move_uploaded_file|highlight_file|show_source)\s*\("
        ),
        "ruby": re.compile(
            r"\b(?:File|IO)\s*\.\s*(?:read|open|write|binread|readlines|foreach|delete|unlink|new|"
            r"join)\s*\(|(?<![\w.:])send_file\s*\(|\bFileUtils\s*\.\s*(?:rm|rm_r|rm_rf|cp|mv)\s*\(|"
            r"\bRails\s*\.\s*root\s*\.\s*join\s*\(|\bPathname\s*\.\s*new\s*\("
        ),
        "elixir": re.compile(
            r"\bFile\s*\.\s*(?:read|write|rm|rm_rf|open|stream|cp|ls)!?\s*\(|"
            r"\bPath\s*\.\s*(?:join|expand)\s*\(|(?<![\w.:])send_(?:file|download)\s*\("
        ),
    }
)
_REQUEST_SOURCES.update(
    {
        "scala": _REQUEST_SOURCES["java"],
        "groovy": _REQUEST_SOURCES["java"],
        "csharp": re.compile(
            r"\bRequest\s*\.\s*(?:Query|Form|QueryString|Params|Cookies|RouteValues|Headers)\s*\[|"
            r"\b(?i:file|formFile|upload\w{0,16}|postedFile|attachment)\s*\.\s*FileName\b"
        ),
        "php": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b"),
        "ruby": re.compile(
            r"(?<![\w.:@$])params\s*(?:\[|\.\s*(?:fetch|require|permit|dig)\b)|"
            r"\brequest\s*\.\s*(?:params|query_parameters|request_parameters|path_parameters)\b|"
            r"(?<![\w.:@$])cookies\s*\["
        ),
        "elixir": re.compile(
            r"\b(?:conn\s*\.\s*)?(?:params|query_params|body_params|path_params)\s*\["
        ),
    }
)
_PATH_SAFE_NEW = re.compile(r"\bGetFileName\b|\bsanitize_filename\b|\bsafe_join\b")
_FS_FUNCS = frozenset(
    {
        "readFile",
        "readFileSync",
        "createReadStream",
        "createWriteStream",
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "unlink",
        "unlinkSync",
        "rm",
        "rmSync",
        "readdir",
        "readdirSync",
        "open",
        "openSync",
    }
)


def _path_sink(f: _File) -> re.Pattern[str]:
    """JS/TS: ``fs`` functions also under the names the file imports them as."""
    if f.lang not in _JS:
        return _PATH_SINKS[f.lang]
    fs = _js_module(f, r"fs|fs/promises", "fs")
    modules = {"fs", *fs.modules, *(k for k, v in fs.members.items() if v == "promises")}
    bare = {k for k, v in fs.members.items() if v in _FS_FUNCS}
    alts = [
        r"\bres\s*\.\s*(?:sendFile|download)",
        r"(?<![\w$.])(?:"
        + _alternation(modules)
        + r")(?:\s*\.\s*promises)?\s*\.\s*(?:"
        + _alternation(_FS_FUNCS)
        + r")",
        r"\bpath\s*\.\s*(?:join|resolve)",
    ]
    if bare:
        alts.append(r"(?<![\w$.])(?:" + _alternation(bare) + r")")
    return re.compile(r"(?:" + "|".join(alts) + r")\s*\(")


_PATH_SAFE = re.compile(
    r"\b(?:secure_filename|basename|safe_join|send_from_directory|filepath\s*\.\s*Base|path\s*\.\s*Base|getFileName|FilenameUtils\s*\.\s*getName|sanitize\w{0,16})\b|\broot\s*:"
)
_PATH_SAFE_ALL = re.compile(_PATH_SAFE.pattern + "|" + _PATH_SAFE_NEW.pattern)
"""``_PATH_SAFE`` plus the new languages' reducers (``Path.GetFileName``, ``sanitize_filename``)."""


# --- Request-value flow (shared by the request-flow rules) ---------------------------------------

_SinkArg = tuple[int, int, int, str]
"""A sink in a statement view: ``(sink offset, argument start, argument end, sink label)``."""
_Finder = Callable[[_File, _View], Iterator[_SinkArg]]
_Pick = Callable[[_View, int, int, list[tuple[int, int]]], "tuple[int, int] | None"]
"""Chooses the sink argument from ``(view, after the open bracket, close, arguments)``."""


@dataclass(slots=True)
class _Flow:
    """A request value reaching a sink argument, directly or through a binding in scope."""

    view: _View
    offset: int
    a: int
    b: int
    label: str
    name: str | None = None
    pieces: tuple[_Piece, ...] = ()

    def ranges(self) -> list[tuple[int, int]]:
        stmt = self.view.stmt
        return [
            (stmt.start_line, stmt.end_line),
            *((p.stmt.start_line, p.stmt.end_line) for p in self.pieces),
        ]

    def text(self, f: _File) -> str:
        """The argument as written, followed by the binding it came through."""
        text = self.view.text[self.a : self.b]
        if self.pieces:
            text = f"{text} ({self.name} = {_binding_text(f, list(self.pieces))})"
        return text


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)[:2000]


class _Checked:
    """What validator calls have checked so far, per binding scope (names and value texts)."""

    def __init__(self) -> None:
        self._scopes: dict[int, tuple[dict[str, list[_Piece]], set[str], list[str]]] = {}

    def add(self, env: _Env, view: _View) -> None:
        scope = env.scopes[-1]
        entry = self._scopes.setdefault(id(scope), (scope, set(), []))
        entry[1].update(_WORD.findall(view.code))
        if len(entry[2]) < 64:
            entry[2].append(_compact(view.text))

    def _entries(self, env: _Env) -> Iterator[tuple[dict[str, list[_Piece]], set[str], list[str]]]:
        for scope in env.scopes:
            entry = self._scopes.get(id(scope))
            if entry is not None and entry[0] is scope:
                yield entry

    def name(self, env: _Env, name: str) -> bool:
        return any(name in entry[1] for entry in self._entries(env))

    def value(self, env: _Env, text: str) -> bool:
        key = _compact(text)
        return bool(key) and any(key in t for entry in self._entries(env) for t in entry[2])


_MEMBER_BEFORE = re.compile(r"(?:\?\.|\.|->|::)\s{0,4}\Z")


def _names(code: str, *, heads: bool) -> list[str]:
    """Identifiers of ``code`` to look up; with ``heads``, not the members after a dot."""
    if not heads:
        return sorted(set(_WORD.findall(code)))
    return sorted(
        {
            m.group(0)
            for m in _WORD.finditer(code)
            if not _MEMBER_BEFORE.search(code, max(0, m.start() - 8), m.start())
        }
    )


def _flow_into(
    f: _File,
    view: _View,
    env: _Env,
    a: int,
    b: int,
    source: re.Pattern[str],
    *,
    safe: re.Pattern[str] | None,
    exempt: Callable[[_File, _View, int, int], bool] | None,
    checked: _Checked,
    heads: bool,
) -> tuple[str | None, tuple[_Piece, ...]] | None:
    """``(binding name, bindings)`` when a request value reaches ``view.code[a:b]``."""
    inside = view.code[a:b]
    if a >= b or (safe is not None and safe.search(inside)):
        return None
    if exempt is not None and exempt(f, view, a, b):
        return None
    if source.search(inside):
        return None if checked.value(env, view.text[a:b]) else (None, ())
    for name in _names(inside, heads=heads):
        if checked.name(env, name):
            continue
        pieces = env.lookup(name)
        if not pieces:
            continue
        flowing = False
        for p in pieces:
            pview = f.view(p.stmt)
            code = pview.code[p.start : p.end]
            if safe is not None and safe.search(code):
                flowing = False
                break
            if source.search(code) and not (
                exempt is not None and exempt(f, pview, p.start, p.end)
            ):
                flowing = True
        if flowing:
            return name, tuple(pieces)
    return None


def _request_flow(
    f: _File,
    find: _Finder,
    prefilter: re.Pattern[str],
    *,
    source: re.Pattern[str] | None = None,
    safe: re.Pattern[str] | None = None,
    exempt: Callable[[_File, _View, int, int], bool] | None = None,
    validator: re.Pattern[str] | None = None,
    heads: bool = True,
) -> Iterator[_Flow]:
    """Sink arguments a request value reaches, directly or through a binding in scope.

    ``find`` lists the sink arguments of a statement whose masked code matches
    ``prefilter``. The value is the argument itself when it holds a request
    source (``source``, default ``_REQUEST_SOURCES``), else a name in it whose
    binding in scope holds one. ``safe`` (a sanitizer or validator) in the
    argument or in any of the name's bindings clears it; ``exempt`` clears an
    argument or a binding by its shape (a URL whose host is fixed). A
    statement matching ``validator`` marks every name it mentions, and its
    text, as checked for later sinks in the same scope (``if not
    is_safe_url(nxt): ...``). With ``heads`` only names that are not members
    (``x`` in ``x.y``, not ``y``) are looked up.
    """
    source = source or _REQUEST_SOURCES.get(f.lang)
    if source is None or not _may_occur(f, prefilter, "code"):
        return
    if not _any_statement(f, lambda s: prefilter.search(s.masked)):
        return
    checked = _Checked()
    for stmt, env in _walk(f):
        if prefilter.search(stmt.masked):
            view = f.view(stmt)
            for offset, a, b, label in find(f, view):
                found = _flow_into(
                    f,
                    view,
                    env,
                    a,
                    b,
                    source,
                    safe=safe,
                    exempt=exempt,
                    checked=checked,
                    heads=heads,
                )
                if found is not None:
                    yield _Flow(view, offset, a, b, label, found[0], found[1])
        if validator is not None and validator.search(stmt.masked):
            checked.add(env, f.view(stmt))


def _flow_hits(f: _File, flows: Iterator[_Flow], message: Callable[[_Flow], str]) -> Iterator[Hit]:
    """One hit per statement: the first flow that lands on a changed line."""
    last: Statement | None = None
    for flow in flows:
        stmt = flow.view.stmt
        if stmt is last:
            continue
        hit = f.hit(
            stmt.start + flow.offset,
            flow.ranges(),
            message(flow),
            f"{flow.label}: {_arg_key(flow.text(f))}",
            name_sink=True,
        )
        if hit is not None:
            last = stmt
            yield hit


def _call_sinks(sinks: tuple[tuple[re.Pattern[str], _Pick], ...]) -> _Finder:
    """A finder for calls: each regex ends at the call's ``(``; its pick chooses the argument."""

    def find(f: _File, view: _View) -> Iterator[_SinkArg]:
        for regex, pick in sinks:
            for m in regex.finditer(view.code):
                parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
                if parsed is None:
                    continue
                close, args = parsed
                chosen = pick(view, m.end(), close, args)
                if chosen is not None:
                    yield m.start(), chosen[0], chosen[1], _norm(m.group(0).rstrip("( "))

    return find


def _prefilter(sinks: tuple[tuple[re.Pattern[str], _Pick], ...]) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{regex.pattern})" for regex, _ in sinks) or r"(?!)")


def _all_args(_view: _View, lo: int, hi: int, _args: list[tuple[int, int]]) -> tuple[int, int]:
    return lo, hi


_KW_ARG = re.compile(r"\s*([A-Za-z_]\w{0,63})\s*=(?!=)")


def _pos(index: int, *names: str) -> _Pick:
    """Positional argument ``index`` (keyword arguments skipped), or keyword ``names``."""

    def pick(
        view: _View, _lo: int, _hi: int, args: list[tuple[int, int]]
    ) -> tuple[int, int] | None:
        positional: list[tuple[int, int]] = []
        for a, b in args:
            kw = _KW_ARG.match(view.code, a, b)
            if kw is not None:
                if kw.group(1) in names:
                    return kw.end(), b
                continue
            positional.append((a, b))
        if len(positional) <= index:
            return None
        if any(view.code[a:b].lstrip().startswith("*") for a, b in positional[: index + 1]):
            return None
        return positional[index]

    return pick


_STATUS_ARG = re.compile(
    r"\A\s*(?:\d{3}|(?:http\s*\.\s*Status|HttpStatus\s*\.\s*|StatusCodes?\s*\.\s*)[\w.]{1,64})\s*\Z"
)


def _last_value(
    view: _View, _lo: int, _hi: int, args: list[tuple[int, int]]
) -> tuple[int, int] | None:
    """The last argument that is not a status code (``res.redirect(301, url)``)."""
    for a, b in reversed(args):
        if not _STATUS_ARG.match(view.code[a:b]):
            return a, b
    return None


_URL_KEY = re.compile(r"(?<![\w$])(?:url|uri|baseURL|baseUrl|href|host|hostname)\s*:")


def _url_arg(index: int) -> _Pick:
    """Argument ``index``; for an options object, its ``url``/``host`` value."""
    plain = _pos(index)

    def pick(view: _View, lo: int, hi: int, args: list[tuple[int, int]]) -> tuple[int, int] | None:
        chosen = plain(view, lo, hi, args)
        if chosen is None:
            return None
        a, b = chosen
        stripped = view.code[a:b].lstrip()
        if not stripped.startswith("{"):
            return chosen
        start = a + len(view.code[a:b]) - len(stripped)
        close = _close(view.code, start)
        if close is None:
            return None
        for key_a, key_b in _split(view.code, start + 1, close):
            m = _URL_KEY.match(view.code[key_a:key_b].lstrip())
            if m:
                return key_b - len(view.code[key_a:key_b].lstrip()) + m.end(), key_b
        return None

    return pick


_URL_FIXED = re.compile(
    r"\A(?:[A-Za-z][\w+.-]{0,20}://[^/?#\s\\]{1,253}[/?#]|/(?![/\\])|\.{1,2}/|[?#])"
)
_URL_LEAD = re.compile(
    r"\A\s*(?:(?:fmt\s*\.\s*Sprintf\s*\(|String\s*\.\s*format\s*\(|new\s+URL\s*\(|URL\s*\(|\()\s*)?\Z"
)
_URL_CONST_LEAD = re.compile(r"\A\s*([A-Za-z_$][\w$.]{0,127})\s*\+\s*\Z")
_CONST_HOST = "https://constant.invalid"


def _literal_lead(f: _File, span: StringSpan, prefix: str) -> str:
    """A string's literal text up to its first non-constant value or format placeholder.

    A constant interpolation (``${API_BASE}``) stands for a fixed host.
    """
    out = [prefix]
    cursor = span.content_start
    for interp in span.interpolations:
        seg = _OPEN_INTERP.sub("", f.source[cursor : interp.start])
        out.append(seg.removeprefix("}") if cursor != span.content_start else seg)
        if not _const_path(f.source[interp.start : interp.end]):
            break
        out.append(_CONST_HOST if not "".join(out).strip() else "constant.invalid")
        cursor = interp.end
    else:
        seg = f.source[cursor : span.content_end]
        out.append(seg.removeprefix("}") if cursor != span.content_start else seg)
    return re.split(r"[{%]", "".join(out), maxsplit=1)[0]


def _fixed_host(f: _File, view: _View, a: int, b: int) -> bool:
    """Does the URL at ``view.code[a:b]`` start with literal text that fixes scheme and host?

    ``f"https://api.github.com/users/{u}"``, `` `${API_BASE}/items/${id}` `` and
    ``"/next/" + id`` (a relative path) cannot be pointed at another host; a
    literal that ends right after ``://`` or after the host without a ``/`` can.
    """
    base = view.stmt.start
    for span in view.strings:
        s = span.start - base
        if s < a:
            continue
        if s >= b:
            return False
        head = view.code[a:s]
        prefix = ""
        if not _URL_LEAD.match(head):
            m = _URL_CONST_LEAD.match(head)
            if m is None or not _const_path(m.group(1)):
                return False
            prefix = _CONST_HOST
        return bool(_URL_FIXED.match(_literal_lead(f, span, prefix)))
    return False


def _flow_sinks(
    table: dict[str, tuple[tuple[re.Pattern[str], _Pick], ...]], f: _File
) -> tuple[tuple[re.Pattern[str], _Pick], ...]:
    return table.get(f.lang, ())


# --- security/request-path-traversal -------------------------------------------------------------


@rule(
    id="security/request-path-traversal",
    severity="warning",
    title="Request value used as a file path",
    languages=_CODE | _SCALA | _GROOVY | _CS | _PHP | _RUBY | _ELIXIR,
    rationale=(
        "A path taken from the request can contain ../ or be absolute and reach files "
        "outside the intended directory."
    ),
    hint=(
        "Reduce the value to a base name or resolve it and check it stays inside the "
        "intended directory."
    ),
    tags={"security", "cwe-22"},
)
def request_path_traversal(ctx: FileContext) -> Iterator[Hit]:
    """A request parameter reaches a file API, directly or through a variable.

    Sources: Flask/Django/Starlette ``request.args``/``form``/``GET``/
    ``files``..., Express/Koa/Fastify ``req.params``/``query``/``body``,
    Next.js ``searchParams.get``, Hono ``c.req.param``/``query``/``json``, Go
    ``r.URL.Query().Get``/``FormValue``/``PathValue``/``mux.Vars``/gin
    ``c.Param``/Echo ``c.QueryParam``, servlet ``getParameter``/``getPathInfo``
    and Ktor ``call.parameters``, also through a variable or a destructured
    name (``const { file } = req.query``). Sinks: ``open``/``send_file``/
    ``Path``/``os.path.join``, ``res.sendFile``/``fs.*`` (also ``fs/promises``
    and functions imported by name)/``path.join``, ``os.Open``/``ReadFile``/
    ``http.ServeFile``/``filepath.Join``, ``new File``/``Paths.get``/
    ``Files.*``. When only the binding changed, the finding is reported there
    and names the sink's line.

    Ignores: values reduced with ``secure_filename``/``basename``/
    ``filepath.Base``/``getFileName``, ``send_from_directory`` and
    ``safe_join``, ``res.sendFile`` with a ``root`` option, framework path
    parameters passed as function arguments (not traceable here), and
    ``http.ServeFile`` with ``r.URL.Path`` (it rejects ``..``).

    New languages: ``Request.Query``/``Form`` and uploaded ``FileName`` into
    ``File.*``/``Path.Combine``/``PhysicalFile`` (C#, not through
    ``Path.GetFileName``); ``$_GET``/``$_POST``/``$_REQUEST``/``$_COOKIE`` into
    ``file_get_contents``/``fopen``/``readfile``/``unlink`` (PHP);
    ``params[...]`` into ``File.*``/``send_file``/``Rails.root.join`` (Ruby);
    ``params[...]`` into ``File.*``/``Path.join``/``send_file`` (Elixir); the
    Java sources and sinks in Scala and Groovy.
    """
    f = _File(ctx)
    sink = _path_sink(f)
    safe = _PATH_SAFE_ALL if f.lang in _NEW_LANGS else _PATH_SAFE
    flows = _request_flow(f, _call_sinks(((sink, _all_args),)), sink, safe=safe, heads=False)
    yield from _flow_hits(f, flows, lambda _flow: "Request value used as a file path")
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/ssrf -------------------------------------------------------------------------------

_SSRF_VERBS = r"(?:get|post|put|patch|delete|head|options|stream)"
_SSRF_SINKS: dict[str, tuple[tuple[re.Pattern[str], _Pick], ...]] = {
    "python": (
        (
            re.compile(r"(?<![\w.])(?:requests|httpx)\s*\.\s*" + _SSRF_VERBS + r"\s*\("),
            _pos(0, "url"),
        ),
        (re.compile(r"(?<![\w.])(?:requests|httpx)\s*\.\s*request\s*\("), _pos(1, "url")),
        (
            re.compile(
                r"(?<![\w.])(?:urllib\s*\.\s*request\s*\.\s*)?urlopen\s*\("
                r"|(?<![\w.])urllib\s*\.\s*request\s*\.\s*Request\s*\("
            ),
            _pos(0, "url"),
        ),
    ),
    "javascript": (
        (
            re.compile(
                r"(?:(?<![\w$.])(?:window|globalThis|self)\s*\.\s*|(?<![\w$.]))"
                r"(?:fetch|axios|got|ky|\$fetch|ofetch)\s*\("
            ),
            _url_arg(0),
        ),
        (
            re.compile(
                r"(?<![\w$.])(?:axios|got|ky|superagent|undici|needle)\s*\.\s*"
                r"(?:get|post|put|patch|delete|head|options|request|stream|fetch)\s*\("
            ),
            _url_arg(0),
        ),
        (re.compile(r"(?<![\w$.])https?\s*\.\s*(?:get|request)\s*\("), _url_arg(0)),
    ),
    "go": (
        (re.compile(r"(?<![\w.])http\s*\.\s*(?:Get|Head|Post|PostForm)\s*\("), _pos(0)),
        (re.compile(r"(?<![\w.])http\s*\.\s*NewRequest\s*\("), _pos(1)),
        (re.compile(r"(?<![\w.])http\s*\.\s*NewRequestWithContext\s*\("), _pos(2)),
        (
            re.compile(
                r"(?<![\w.])(?:client|httpClient|hc|cli)\s*\.\s*(?:Get|Head|Post|PostForm)\s*\("
            ),
            _pos(0),
        ),
    ),
    "java": (
        (
            re.compile(
                r"\b\w{0,40}[Rr]estTemplate\s*\.\s*(?:getForObject|getForEntity|exchange|"
                r"postForObject|postForEntity|postForLocation|put|delete|patchForObject|"
                r"headForHeaders|optionsForAllow|execute)\s*\("
            ),
            _pos(0),
        ),
        (re.compile(r"\bJsoup\s*\.\s*connect\s*\("), _pos(0)),
        (re.compile(r"\bBuilder\s*\(\s*\)\s*\.\s*url\s*\("), _pos(0)),
        (re.compile(r"\bWebClient\s*\.\s*create\s*\("), _pos(0)),
        (
            re.compile(
                r"\.\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*\)\s*\.\s*uri\s*\("
            ),
            _pos(0),
        ),
        (re.compile(r"\bHttpRequest\s*\.\s*newBuilder\s*\("), _pos(0)),
    ),
}
_SSRF_SINKS["typescript"] = _SSRF_SINKS["javascript"]
_SSRF_SINKS["kotlin"] = _SSRF_SINKS["java"]
_SSRF_GATED: dict[str, tuple[tuple[tuple[str, ...], re.Pattern[str], _Pick], ...]] = {
    "python": (
        (
            ("ClientSession", "requests.Session", "httpx.Client", "httpx.AsyncClient"),
            re.compile(
                r"(?<![\w.])(?:self\s*\.\s*)?(?:client|http_client|http|sess|session)\s*\.\s*"
                + _SSRF_VERBS
                + r"\s*\("
            ),
            _pos(0, "url"),
        ),
        (
            ("urllib3",),
            re.compile(r"(?<![\w.])(?:self\s*\.\s*)?(?:http|pool|manager)\s*\.\s*request\s*\("),
            _pos(1, "url"),
        ),
    ),
    "java": (
        (
            ("openConnection", "openStream"),
            re.compile(r"\bnew\s+URL\s*\(|(?<![\w.])URL\s*\("),
            _all_args,
        ),
        (
            ("HttpRequest", "HttpClient", "HttpGet", "HttpPost"),
            re.compile(r"\bURI\s*\.\s*create\s*\(|\bnew\s+Http(?:Get|Post|Put|Delete|Head)\s*\("),
            _pos(0),
        ),
    ),
}
_SSRF_GATED["kotlin"] = _SSRF_GATED["java"]
_SSRF_SAFE = re.compile(
    r"\b(?:is_?safe_?url|is_?valid_?url|validate_?url|ssrf\w{0,20}|allow_?list\w{0,20}|"
    r"allowed_?(?:hosts?|domains?|urls?|origins?)\w{0,20}|white_?list\w{0,20}|is_?allowed\w{0,20}|"
    r"isSafeUrl|isValidUrl|validateUrl|isAllowed\w{0,20})\b"
    r"|\.\s*(?:hostname|host|netloc)\s*(?:not\s+)?in\b",
    re.I,
)
"""A URL validator or allowlist check (also clears a name it mentions for later sinks)."""


def _ssrf_sinks(f: _File) -> tuple[tuple[re.Pattern[str], _Pick], ...]:
    sinks = list(_SSRF_SINKS.get(f.lang, ()))
    for needles, regex, pick in _SSRF_GATED.get(f.lang, ()):
        if any(n in f.source for n in needles) and not (
            f.lang == "python" and "session" in regex.pattern and "flask" in f.source
        ):
            sinks.append((regex, pick))
    return tuple(sinks)


@rule(
    id="security/ssrf",
    severity="warning",
    title="Request value used as the URL of an outgoing request",
    languages=_CODE,
    rationale=(
        "A URL taken from the request lets the caller make the server fetch internal "
        "addresses, cloud metadata endpoints or other hosts (server-side request forgery)."
    ),
    hint=(
        "Fix scheme and host in code and put only path or query values from the request "
        "into the URL, or check the host against an allowlist first."
    ),
    tags={"security", "cwe-918"},
)
def ssrf(ctx: FileContext) -> Iterator[Hit]:
    """A request value is the URL (or its host) of an outgoing HTTP request.

    Sinks (the URL argument): Python ``requests``/``httpx`` verbs and
    ``request``, ``urllib.request.urlopen``/``Request``, ``aiohttp``/``httpx``
    client and session verbs, ``urllib3`` ``request``; JS/TS ``fetch``,
    ``axios``, ``got``, ``ky``, ``superagent``, ``undici``, ``needle``,
    ``http(s).get``/``request`` (an options object's ``url``/``host``); Go
    ``http.Get``/``Post``/``Head``/``PostForm``, ``http.NewRequest``
    (``WithContext``), ``client.Get``; Java/Kotlin ``RestTemplate``,
    ``WebClient``, ``Jsoup.connect``, OkHttp ``Request.Builder().url``,
    ``HttpRequest.newBuilder``, ``URI.create`` and ``new URL`` where the file
    sends requests. Sources and bindings as in ``request-path-traversal``.

    Ignores: URLs whose literal start fixes scheme and host
    (``f"https://api.github.com/users/{user}"``, `` `${API_BASE}/items/${id}` ``)
    or is a relative path; values that pass an allowlist or URL validator
    (``is_safe_url``, ``validate_url``, ``ALLOWED_HOSTS``, ``.hostname in``),
    in the call, in the binding, or in an earlier statement of the same scope
    that mentions the name.
    """
    f = _File(ctx)
    sinks = _ssrf_sinks(f)
    if not sinks:
        return
    flows = _request_flow(
        f,
        _call_sinks(sinks),
        _prefilter(sinks),
        safe=_SSRF_SAFE,
        exempt=_fixed_host,
        validator=_SSRF_SAFE,
    )
    yield from _flow_hits(f, flows, lambda flow: f"Request value used as the URL of {flow.label}()")
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/open-redirect ----------------------------------------------------------------------

_REDIRECT_SINKS: dict[str, tuple[tuple[re.Pattern[str], _Pick], ...]] = {
    "python": (
        (
            re.compile(
                r"(?<![\w.])(?:(?:flask|shortcuts|self)\s*\.\s*)?(?:redirect|HttpResponseRedirect|"
                r"HttpResponsePermanentRedirect|RedirectResponse)\s*\("
            ),
            _pos(0, "url", "to", "location", "redirect_to"),
        ),
    ),
    "javascript": (
        (
            re.compile(r"(?<![\w$.])(?:res|response|reply|ctx|context|c)\s*\.\s*redirect\s*\("),
            _last_value,
        ),
        (re.compile(r"(?<![\w$.])NextResponse\s*\.\s*redirect\s*\("), _pos(0)),
        (
            re.compile(
                r"(?<![\w$.])(?:(?:window|document|self|top)\s*\.\s*)?location\s*\.\s*"
                r"(?:assign|replace)\s*\("
            ),
            _pos(0),
        ),
    ),
    "go": (
        (re.compile(r"(?<![\w.])http\s*\.\s*Redirect\s*\("), _pos(2)),
        (re.compile(r"(?<![\w.])(?:c|ctx|context)\s*\.\s*Redirect\s*\("), _pos(1)),
    ),
    "java": (
        (re.compile(r"\.\s*sendRedirect\s*\("), _pos(0)),
        (re.compile(r"\bnew\s+RedirectView\s*\(|(?<![\w.])RedirectView\s*\("), _pos(0)),
    ),
}
_REDIRECT_SINKS["typescript"] = _REDIRECT_SINKS["javascript"]
_REDIRECT_SINKS["kotlin"] = _REDIRECT_SINKS["java"]
_REDIRECT_FRAMEWORKS = (
    "next/navigation",
    "@remix-run/",
    "react-router",
    "@sveltejs/kit",
    "@tanstack/react-router",
)
"""Modules whose bare ``redirect(...)`` sends a redirect response."""
_REDIRECT_BARE = re.compile(r"(?<![\w$.])(?:redirect|permanentRedirect)\s*\(")
_LOCATION_ASSIGN = re.compile(
    r"(?<![\w$.])(?:(?:window|document|self|top)\s*\.\s*location(?:\s*\.\s*href)?"
    r"|location\s*\.\s*href)\s*=(?![=>])"
)
_REDIRECT_CLIENT = re.compile(
    r"\blocation\s*\.\s*(?:search|hash)\b|\brouter\s*\.\s*query\b|\bsearchParams\s*\.\s*get\s*\("
)
"""Client-side redirect sources: the page's own query string and fragment."""
_REDIRECT_SAFE = re.compile(
    r"\b(?:url_has_allowed_host_and_scheme|is_?safe_?url|is_?safe_?redirect\w{0,20}|"
    r"safe_?redirect\w{0,20}|is_?local_?url|is_?relative\w{0,20}|validate_?redirect\w{0,20}|"
    r"allow_?list\w{0,20}|allowed_?(?:hosts?|domains?|urls?|origins?|redirects?)\w{0,20}|"
    r"white_?list\w{0,20}|startswith|isSafeRedirect\w{0,20}|isSafeUrl|isLocalUrl|"
    r"isRelative\w{0,20}|validateRedirect\w{0,20})\b",
    re.I,
)
"""A redirect-target validator (also clears a name it mentions for later sinks)."""
_SPRING_REDIRECT = re.compile(r"\A(?:redirect|forward):")
_ROUTE_BUILDER = re.compile(
    r"\s*(?:url_for|reverse|reverse_lazy|resolve_url|(?:request\s*\.\s*)?url_path_for|"
    r"(?:request\s*\.\s*)?url_for)\s*\("
)


def _redirect_finder(f: _File) -> _Finder:
    sinks = list(_REDIRECT_SINKS.get(f.lang, ()))
    if f.lang in _JS and any(m in f.source for m in _REDIRECT_FRAMEWORKS):
        sinks.append((_REDIRECT_BARE, _last_value))
    calls = _call_sinks(tuple(sinks))

    def find(f: _File, view: _View) -> Iterator[_SinkArg]:
        yield from calls(f, view)
        if f.lang in _JS:
            for m in _LOCATION_ASSIGN.finditer(view.code):
                end = len(view.code.rstrip().rstrip(";"))
                if end > m.end():
                    yield m.start(), m.end(), end, _norm(m.group(0).rstrip("= "))
        if f.lang in _JVM:
            yield from _spring_redirects(f, view)

    return find


def _expr_end(code: str, start: int) -> int:
    """End of the expression starting at ``start`` (a top-level ``,``, ``;`` or closing bracket)."""
    depth = 0
    for j in range(start, len(code)):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c in ",;" and depth == 0:
            return j
    return len(code.rstrip())


def _spring_redirects(f: _File, view: _View) -> Iterator[_SinkArg]:
    """``"redirect:" + url`` and ``"redirect:$url"`` view names (Spring MVC)."""
    base = view.stmt.start
    for span in view.strings:
        if not _SPRING_REDIRECT.match(f.source[span.content_start : span.content_end]):
            continue
        a = span.start - base
        after = view.code[span.end - base :]
        if span.interpolations or re.match(r"\s*\+", after):
            yield a, a, _expr_end(view.code, a), '"redirect:"'


def _redirect_relative(f: _File, view: _View, a: int, b: int) -> bool:
    """A relative or host-fixed target, a route built by the framework (``url_for``), or a
    Spring ``"redirect:/path/" + id`` view name."""
    if _fixed_host(f, view, a, b) or _ROUTE_BUILDER.match(view.code, a, b):
        return True
    base = view.stmt.start
    for span in view.strings:
        s = span.start - base
        if a <= s < b and s == a:
            content = f.source[span.content_start : span.content_end]
            m = _SPRING_REDIRECT.match(content)
            if m:
                rest = _literal_lead(f, span, "")[m.end() :]
                return bool(_URL_FIXED.match(rest))
        break
    return False


@rule(
    id="security/open-redirect",
    severity="warning",
    title="Request value used as a redirect target",
    languages=_CODE,
    rationale=(
        "Redirecting to a URL taken from the request sends users to any site an attacker "
        "puts in a link to yours (phishing, OAuth token theft)."
    ),
    hint=(
        "Redirect only to relative paths or allowlisted hosts (url_has_allowed_host_and_scheme, "
        "a startswith('/') and not '//' check), or map the value to a known route."
    ),
    tags={"security", "cwe-601"},
)
def open_redirect(ctx: FileContext) -> Iterator[Hit]:
    """A request value is the target of a redirect response or a page navigation.

    Sinks: Flask/Django/Starlette ``redirect``, ``HttpResponseRedirect``,
    ``HttpResponsePermanentRedirect``, ``RedirectResponse``, Tornado
    ``self.redirect``; Express/Fastify/Koa/Hono ``res|reply|ctx|c.redirect``
    (the last argument that is not a status), ``NextResponse.redirect``, a
    bare ``redirect`` from Next.js, Remix, React Router or SvelteKit,
    ``location.href =``/``window.location =``/``location.assign|replace``;
    Go ``http.Redirect`` and gin/Echo ``c.Redirect``; Java/Kotlin
    ``sendRedirect``, ``RedirectView`` and ``"redirect:" + value`` view names.
    Sources as in ``request-path-traversal``, plus ``location.search``/
    ``hash``, ``searchParams.get`` and ``router.query`` for page navigations.

    Ignores: relative targets and targets whose literal start fixes the host
    (``"/users/" + id``, ``f"https://example.com/{path}"``), values that pass
    a redirect validator (``url_has_allowed_host_and_scheme``,
    ``is_safe_url``, ``isSafeRedirect``, an allowlist, a ``startswith``
    check) in the call, in the binding or in an earlier statement of the same
    scope that mentions the name.
    """
    f = _File(ctx)
    source = _REQUEST_SOURCES.get(f.lang)
    if source is None:
        return
    if f.lang in _JS:
        source = re.compile(f"{source.pattern}|{_REDIRECT_CLIENT.pattern}")
    find = _redirect_finder(f)
    prefilter = re.compile(r"(?i:redirect)|\blocation\b" + ('|"' if f.lang in _JVM else ""))
    flows = _request_flow(
        f,
        find,
        prefilter,
        source=source,
        safe=_REDIRECT_SAFE,
        exempt=_redirect_relative,
        validator=_REDIRECT_SAFE,
    )
    yield from _flow_hits(
        f, flows, lambda flow: f"Request value used as the target of {flow.label}"
    )
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/nosql-injection --------------------------------------------------------------------

_NOSQL_QUERY = {
    "python": re.compile(
        r"\.\s*(?:find|find_one|find_one_and_update|find_one_and_delete|find_one_and_replace|"
        r"update_one|update_many|delete_one|delete_many|replace_one|count_documents|aggregate)\s*\("
    ),
    "javascript": re.compile(
        r"\.\s*(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|"
        r"findOneAndRemove|updateOne|updateMany|deleteOne|deleteMany|replaceOne|countDocuments|"
        r"exists|aggregate)\s*\("
    ),
}
_NOSQL_QUERY["typescript"] = _NOSQL_QUERY["javascript"]
_NOSQL_FIELD = {
    "python": re.compile(
        r"(?<![\w.])request\s*\.\s*(?:json|get_json\s*\([^()]{0,40}\)|data)"
        r"(?:\s*\[[^\[\]]{0,64}\]|\s*\.\s*get\s*\([^()]{0,80}\)){0,6}"
    ),
    "javascript": re.compile(
        r"(?<![\w$.])(?:ctx\s*\.\s*)?(?:req|request)\s*\.\s*(?:body|query)"
        r"(?:\s*\??\.\s*[A-Za-z_$][\w$]{0,63}|\s*\[[^\[\]]{0,64}\]){0,6}"
    ),
}
_NOSQL_FIELD["typescript"] = _NOSQL_FIELD["javascript"]
"""A request value parsed from JSON or a ``qs`` query string: it may be an object."""
_NOSQL_WHOLE = {
    "python": re.compile(
        r"\A\s*request\s*\.\s*(?:json|get_json\s*\([^()]{0,40}\)|data|args|form|values|GET|POST)"
        r"(?:\s*\.\s*(?:to_dict|dict|copy)\s*\(\s*\))?\s*\Z"
    ),
    "javascript": re.compile(r"\A\s*(?:ctx\s*\.\s*)?(?:req|request)\s*\.\s*(?:body|query)\s*\Z"),
}
_NOSQL_WHOLE["typescript"] = _NOSQL_WHOLE["javascript"]
_NOSQL_SAFE_KEY = re.compile(r"\A\$(?:eq|ne|in|nin|gt|gte|lt|lte)\Z")
"""Comparison operators compare against their value as a literal, even an object."""
_NOSQL_KEY = re.compile(r"([\"'`]?)(\$?[\w$]{1,64})\1\s*\Z")
_NOSQL_SANITIZED = ("sanitizeFilter", "mongo-sanitize", "mongoSanitize", "express-mongo-sanitize")
_NOSQL_JS_OPS = re.compile(r"([\"'`]?)\$(where|function|accumulator)\1\s*:")
_NOSQL_JS_BODY = re.compile(r"([\"'`]?)(?:body|init|accumulate|merge|finalize)\1\s*:")
_NOSQL_MAP_REDUCE = re.compile(r"\.\s*(?:mapReduce|map_reduce)\s*\(")
_NOSQL_CODE_WRAP = re.compile(r"\A\s*(?:new\s+)?(?:bson\s*\.\s*)?Code\s*\(")
_SQL_ORM_WHERE = re.compile(r"(?<![\w$])where\s*:")


def _value_end(code: str, start: int, end: int) -> int:
    """End of an object or dict value starting at ``start`` (a top-level ``,`` or close)."""
    depth = 0
    for j in range(start, end):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c == "," and depth == 0:
            return j
    return end


def _innermost(code: str, a: int, at: int) -> str:
    """The innermost open bracket of ``code[a:at]`` (``""`` at the top level)."""
    stack: list[str] = []
    for j in range(a, at):
        c = code[j]
        if c in "([{":
            stack.append(c)
        elif c in ")]}" and stack:
            stack.pop()
    return stack[-1] if stack else ""


def _nosql_built(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, list[_Piece]] | None:
    """A string built from a non-literal (or a variable bound to one), as server-side JS."""
    m = _NOSQL_CODE_WRAP.match(view.code, a, b)
    if m:
        parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
        if parsed is None or not parsed[1]:
            return None
        a, b = parsed[1][0]
    e = _expr(f, view, a, b)
    kind = _kind(e)
    if kind in _BUILT:
        return kind, []
    if kind == "variable":
        pieces = env.lookup(e.rest.strip()) or []
        for x in _binding_exprs(f, pieces):
            inner = _kind(x)
            if inner in _BUILT:
                return f"{inner} via a variable", pieces
    return None


def _nosql_code(f: _File, view: _View, env: _Env) -> Iterator[tuple[int, str, list[_Piece], str]]:
    """``$where``/``$function``/``$accumulator`` code and ``mapReduce`` functions from data."""
    for m in _NOSQL_JS_OPS.finditer(view.text):
        if not _code_start(view, m.start()):
            continue
        end = _value_end(view.code, m.end(), len(view.code))
        op = m.group(2)
        targets = [(m.end(), end)]
        if op != "where":
            targets = []
            for k in _NOSQL_JS_BODY.finditer(view.text, m.end(), end):
                if _code_start(view, k.start()):
                    targets.append((k.end(), _value_end(view.code, k.end(), end)))
        for a, b in targets:
            found = _nosql_built(f, view, env, a, b)
            if found is not None:
                yield m.start(), f"${op}", found[1], f"{found[0]}: {view.text[a:b]}"
                break
    for m in _NOSQL_MAP_REDUCE.finditer(view.code):
        parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
        if parsed is None:
            continue
        for a, b in parsed[1][:2]:
            found = _nosql_built(f, view, env, a, b)
            if found is not None:
                yield (
                    m.start(),
                    _norm(m.group(0).lstrip(". ").rstrip("( ")),
                    found[1],
                    (f"{found[0]}: {view.text[a:b]}"),
                )
                break


def _nosql_bound(f: _File, env: _Env, name: str, field: re.Pattern[str]) -> list[_Piece]:
    """Bindings of ``name`` that are a request value parsed from JSON (a field or the whole)."""
    pieces = env.lookup(name) or []
    out = []
    for p in pieces[:8]:
        code = f.view(p.stmt).code[p.start : p.end].strip().removeprefix("await ").strip()
        m = field.match(code)
        if m and m.end() == len(code):
            out.append(p)
    return out


_NOSQL_VALUE_NAME = re.compile(r"(?<=[{,:\[])\s*([A-Za-z_$][\w$]{0,63})\s*(?=[,}\]])")


def _nosql_filter(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, list[_Piece], str] | None:
    """A query filter that a request object (or one of its JSON values) reaches unconverted."""
    code = view.code
    field, whole = _NOSQL_FIELD[f.lang], _NOSQL_WHOLE[f.lang]
    arg = code[a:b]
    if whole.match(arg):
        return "the whole request object", [], view.text[a:b]
    stripped = arg.strip()
    if _SIMPLE_PATH.match(arg) and "." not in stripped:
        pieces = _nosql_bound(f, env, stripped, whole if f.lang == "python" else field)
        bound = [p for p in pieces if whole.match(f.view(p.stmt).code[p.start : p.end])]
        if bound:
            return "a request object", bound, view.text[a:b]
        return None
    if not stripped.startswith(("{", "[")):
        return None
    if f.lang in _JS and _SQL_ORM_WHERE.search(arg):
        return None  # a SQL ORM's options object (Sequelize, TypeORM, Prisma)
    for k, m in enumerate(field.finditer(code, a, b)):
        if k >= 32:
            break
        before = code[a : m.start()].rstrip()
        after = code[m.end() : b].lstrip()
        if not before or before[-1] not in ":[," or (after and after[0] not in ",}]"):
            continue
        if _innermost(code, a, m.start()) not in "{[":
            continue
        if before[-1] == ":":
            key = _NOSQL_KEY.search(view.text[a : a + len(before) - 1])
            if key and _NOSQL_SAFE_KEY.match(key.group(2)):
                continue
        return "a request value", [], view.text[m.start() : m.end()]
    for m in _NOSQL_VALUE_NAME.finditer(code, a, b):
        name = m.group(1)
        if _innermost(code, a, m.start(1)) not in "{[" or name in _NOT_VALUES:
            continue
        pieces = _nosql_bound(f, env, name, field)
        if pieces:
            return "a request value", pieces, name
    return None


@rule(
    id="security/nosql-injection",
    severity="error",
    title="MongoDB query operators or server-side JavaScript from data",
    languages=_PY | _JS,
    rationale=(
        'A JSON or query-string value can be an object such as {"$ne": null} that turns an '
        "equality test into an operator, and code given to $where or mapReduce runs on the "
        "database server."
    ),
    hint=(
        "Convert request values to the expected type (String(...), str(...)) or compare "
        "with {$eq: value}; never build $where or mapReduce code from data."
    ),
    tags={"security", "cwe-943"},
)
def nosql_injection(ctx: FileContext) -> Iterator[Hit]:
    """Request data reaches a MongoDB filter unconverted, or data is built into query code.

    Error: a ``$where``, ``$function`` (``body``) or ``$accumulator`` (its
    functions) value, or a ``mapReduce``/``map_reduce`` map or reduce
    function (also wrapped in ``Code(...)``), built by interpolation,
    concatenation or formatting with a non-literal, directly or through a
    variable.

    Warning: the filter of a query method (``find``, ``findOne``,
    ``updateOne``, ``deleteMany``, ``aggregate``...; pymongo ``find_one``,
    ``update_one``...) is a whole request object (``req.body``, ``req.query``,
    ``request.json``, ``request.get_json()``, ``request.args.to_dict()``), or
    an object or array literal holding a ``req.body``/``req.query``/
    ``request.json`` value as written, directly or through a variable
    (``const { email } = req.body``).

    Ignores: values converted or wrapped (``String(...)``, ``str(...)``,
    ``sanitize(...)``), values under a comparison operator (``{$eq: v}``),
    SQL ORM options objects (a ``where:`` key), files that enable
    ``sanitizeFilter`` or ``mongo-sanitize``, Flask ``request.args`` fields
    (always strings) and Express route ``params``.
    """
    f = _File(ctx)
    query = _NOSQL_QUERY.get(f.lang)
    if query is None:
        return
    sanitized = any(s in f.source for s in _NOSQL_SANITIZED)
    for stmt, env in _walk(f):
        code = stmt.masked
        has_query = query.search(code) is not None and not sanitized
        if not has_query and "$" not in stmt.text and not _NOSQL_MAP_REDUCE.search(code):
            continue
        view = f.view(stmt)
        reported = False
        for offset, label, pieces, text in _nosql_code(f, view, env):
            hit = f.hit(
                stmt.start + offset,
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                f"{label} runs JavaScript built from data on the database server",
                f"{label}: {_arg_key(text)}",
                name_sink=True,
            )
            if hit is not None:
                reported = True
                yield hit
                break
        if reported or not has_query:
            continue
        for m in query.finditer(code):
            parsed = _call_args(f, view, m.end() - 1, strict=f.touched(stmt))
            if parsed is None or not parsed[1]:
                continue
            a, b = parsed[1][0]
            found = _nosql_filter(f, view, env, a, b)
            if found is None:
                continue
            what, pieces, text = found
            label = _norm(m.group(0).lstrip(". ").rstrip("( "))
            if pieces:
                text = f"{text} = {_binding_text(f, pieces)}"
            hit = f.hit(
                stmt.start + m.start(),
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                f"{what.capitalize()} reaches the {label}() filter unconverted",
                f"{label}: {_arg_key(text)}",
                weak=True,
                name_sink=True,
            )
            if hit is not None:
                yield hit
                break
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/mass-assignment --------------------------------------------------------------------

_MA_BODY = {
    "python": re.compile(
        r"\A\s*(?:request\s*\.\s*(?:json|get_json\s*\([^()]{0,40}\)|form|data|POST|values)"
        r"(?:\s*\.\s*(?:to_dict|dict|copy)\s*\(\s*\))?"
        r"|json\s*\.\s*loads\s*\(\s*request\s*\.\s*(?:body|data)\s*\))\s*\Z"
    ),
    "javascript": re.compile(
        r"\A\s*(?:await\s+)?(?:ctx\s*\.\s*request\s*\.\s*body|(?:req|request)\s*\.\s*body"
        r"|(?:c\s*\.\s*)?(?:req|request)\s*\.\s*(?:json|parseBody|formData)\s*\(\s*\))\s*\Z"
    ),
}
_MA_BODY["typescript"] = _MA_BODY["javascript"]
"""The parsed request body itself (not one of its fields)."""
_MA_FILE_BODY = {
    "python": re.compile(r"\brequest\s*\.\s*(?:json|get_json|form|data|POST|values|body)\b"),
    "javascript": re.compile(
        r"(?<![\w$])(?:req|request)\s*\.\s*(?:body|json|parseBody|formData)(?![\w$])"
    ),
}
_MA_FILE_BODY["typescript"] = _MA_FILE_BODY["javascript"]
"""Raw-text prefilter, a superset of ``_MA_BODY``: a file without it writes no request body,
so a call there it cannot read does not make it partial (bundles are full of such calls)."""
_MA_SAFE = re.compile(
    r"\b(?:parse|safeParse|parseAsync|safeParseAsync|validate\w{0,20}|pick|omit|matchedData|"
    r"plainToInstance|plainToClass|model_validate|parse_obj|load|is_valid|sanitize\w{0,20}|"
    r"permit|only|whitelist|allowlist|cleaned_data|validated_data)\b",
    re.I,
)
"""A validator or field picker applied to the body (or a schema-cleaned value)."""
_MA_JS_SINKS = (
    (
        re.compile(
            r"\.\s*(?:create|insert|insertOne|insertMany|save|build|bulkCreate|createMany)\s*\("
        ),
        (0,),
    ),
    (
        re.compile(
            r"\.\s*(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|replaceOne|"
            r"findOneAndReplace|merge)\s*\("
        ),
        (1,),
    ),
    (re.compile(r"\.\s*(?:update|upsert)\s*\("), (0, 1)),
    (re.compile(r"(?<![\w$])Object\s*\.\s*assign\s*\("), (1, 2, 3)),
    (re.compile(r"\bnew\s+[A-Z][\w$]{0,63}\s*\("), (0,)),
    (re.compile(r"\.\s*set\s*\("), (0,)),
)
_MA_NOT_MODELS = re.compile(
    r"\bnew\s+(?:URLSearchParams|URL|Error|\w{0,40}Error|Map|Set|WeakMap|Date|Buffer|Response|Request|"
    r"Headers|FormData|Blob|File|Promise|Array|Object|String|Number|Proxy|Event|CustomEvent|"
    r"TextEncoder|TextDecoder|Uint8Array|DataView|Worker|Function|RegExp)\s*\("
)
_MA_HASHING = re.compile(
    r"(?i:\b(?:create(?:Hash|Hmac|Cipher\w{0,4}|Sign|Verify)|\w{0,20}(?:hash|hmac|cipher)\w{0,20}|"
    r"digest|signer|checksum)\b)"
)
"""A hash, HMAC or cipher whose ``update`` takes the body (webhook signatures)."""
_MA_SET_RECEIVER = re.compile(
    r"(?:\b(?:res|response|reply|headers|map|cache|params|searchParams|cookies|ctx|c)|\))\s*\.\s*set\s*\(\Z"
)
_MA_PY_STAR_CALL = re.compile(
    r"(?:(?<![\w.])(?:[A-Za-z_]\w{0,63}\s*\.\s*){0,4}[A-Z]\w{0,63}"
    r"|\.\s*(?:create|update|get_or_create|update_or_create|insert|insert_one|bulk_create))\s*\("
)
_MA_PY_UPDATE = re.compile(r"\.\s*update\s*\(")
_MA_PY_UPDATE_RECEIVER = re.compile(
    r"(?:\bquery|\bobjects|__dict__|\bfilter(?:_by)?\s*\([^()]{0,400}\)|\bwhere\s*\([^()]{0,400}\))"
    r"\s*\.\s*update\s*\(\Z"
)
_SPREAD = re.compile(r"\.\.\.\s*")
_MA_DATA_KEY = re.compile(r"([\"'`]?)(?:data|create|update|values|attributes)\1\s*:")


def _ma_bound(f: _File, env: _Env, name: str) -> list[_Piece]:
    """Bindings of ``name`` that hold the whole request body (a rest element counts)."""
    body = _MA_BODY[f.lang]
    out = []
    for p in (env.lookup(name) or [])[:8]:
        code = f.view(p.stmt).code
        if _MA_SAFE.search(f.view(p.stmt).text[p.start : p.end]):
            return []
        if not body.match(code[p.start : p.end].rstrip().rstrip(";")):
            continue
        if _C_DESTRUCTURE.match(code) and not re.search(
            r"\.\.\.\s*" + re.escape(name) + r"\b", code[: p.start]
        ):
            continue  # one field destructured from the body
        out.append(p)
    return out


def _ma_value(
    f: _File, view: _View, env: _Env, a: int, b: int, depth: int = 0
) -> tuple[list[_Piece], str] | None:
    """Does the whole request body reach ``view.code[a:b]``: as is, spread, or as ``data:``?"""
    code = view.code
    arg = code[a:b]
    if _MA_SAFE.search(view.text[a:b]):
        return None
    if _MA_BODY[f.lang].match(arg):
        return [], view.text[a:b]
    stripped = arg.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", stripped):
        pieces = _ma_bound(f, env, stripped)
        return (pieces, stripped) if pieces else None
    if f.lang == "python" or not stripped.startswith("{") or depth > 1:
        return None
    start = a + len(arg) - len(arg.lstrip())
    close = _close(code, start)
    if close is None:
        return None
    for ea, eb in _split(code, start + 1, close)[:64]:
        entry = code[ea:eb]
        lead = len(entry) - len(entry.lstrip())
        spread = _SPREAD.match(entry, lead)
        if spread:
            found = _ma_value(f, view, env, ea + spread.end(), eb, depth + 1)
            if found is not None:
                return found
            continue
        if entry.strip() in ("data", "create", "update", "values", "attributes"):
            found = _ma_value(f, view, env, ea, eb, depth + 1)  # { data } shorthand
            if found is not None:
                return found
            continue
        key = _MA_DATA_KEY.match(view.text, ea + lead, eb)
        if key and _code_start(view, ea + lead):
            found = _ma_value(f, view, env, key.end(), eb, depth + 1)
            if found is not None:
                return found
    return None


def _ma_js(f: _File, view: _View, env: _Env) -> Iterator[tuple[int, str, list[_Piece], str]]:
    code = view.code
    for regex, indices in _MA_JS_SINKS:
        for m in regex.finditer(code):
            label = _norm(m.group(0).lstrip(". ").rstrip("( "))
            if label.startswith("new") and _MA_NOT_MODELS.match(code, m.start()):
                continue
            if label in ("update", "upsert") and _MA_HASHING.search(code[: m.start()]):
                continue
            if label == "set" and _MA_SET_RECEIVER.search(code, 0, m.end()):
                continue
            parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
            if parsed is None:
                continue
            args = parsed[1]
            if label == "set" and len(args) != 1:
                continue
            if label == "Object.assign" and (
                not args or code[args[0][0] : args[0][1]].strip() == "{}"
            ):
                continue
            for i in indices:
                if i >= len(args):
                    break
                found = _ma_value(f, view, env, *args[i])
                if found is not None:
                    yield m.start(), label, found[0], found[1]
                    return


def _ma_python(f: _File, view: _View, env: _Env) -> Iterator[tuple[int, str, list[_Piece], str]]:
    code = view.code
    if "**" in code:
        for m in _MA_PY_STAR_CALL.finditer(code):
            parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
            if parsed is None:
                continue
            for a, b in parsed[1]:
                star = re.match(r"\s*\*\*", code[a:b])
                if star is None:
                    continue
                found = _ma_value(f, view, env, a + star.end(), b)
                if found is not None:
                    label = _norm(m.group(0).lstrip(". ").rstrip("( "))
                    yield m.start(), label, found[0], found[1]
                    return
    for m in _MA_PY_UPDATE.finditer(code):
        if not _MA_PY_UPDATE_RECEIVER.search(code, max(0, m.end() - 600), m.end()):
            continue
        parsed = _call_args(f, view, m.end() - 1, strict=f.touched(view.stmt))
        if parsed is None or not parsed[1]:
            continue
        found = _ma_value(f, view, env, *parsed[1][0])
        if found is not None:
            yield m.start(), "update", found[0], found[1]
            return


def _ma_setattr_loops(f: _File, tree: ast.Module) -> Iterator[Hit]:
    """``for k, v in request.json.items(): setattr(obj, k, v)`` (also through a variable)."""
    body = _MA_BODY["python"]
    scopes: list[ast.AST] = [tree]
    scopes.extend(
        n for n in _py_facts(f).nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    for scope in scopes:
        assigned: dict[str, list[tuple[int, ast.expr]]] = {}
        loops: list[ast.For | ast.AsyncFor] = []
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            stack.extend(ast.iter_child_nodes(node))
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                t = node.targets[0]
                if isinstance(t, ast.Name):
                    assigned.setdefault(t.id, []).append((node.lineno, node.value))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                loops.append(node)
        for loop in loops:
            it, target = loop.iter, loop.target
            if not (
                isinstance(it, ast.Call)
                and isinstance(it.func, ast.Attribute)
                and it.func.attr == "items"
                and isinstance(target, ast.Tuple)
                and len(target.elts) == 2
                and isinstance(target.elts[0], ast.Name)
            ):
                continue
            src = it.func.value
            also: list[ast.AST] = []
            if isinstance(src, ast.Name):
                earlier = [v for line, v in assigned.get(src.id, []) if line < loop.lineno]
                if not earlier:
                    continue
                also.append(earlier[-1])
                src = earlier[-1]
            text = ast.unparse(src)
            if not body.match(text) or _MA_SAFE.search(text):
                continue
            key = target.elts[0].id
            for sub in _bounded_walk(loop, 400):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "setattr"
                    and len(sub.args) >= 3
                    and isinstance(sub.args[1], ast.Name)
                    and sub.args[1].id == key
                ):
                    hit = f.hit(
                        _py_offset(f, sub),
                        [_py_range(sub), _py_range(loop), *(_py_range(n) for n in also)],
                        "setattr() copies every field of the request body onto an object",
                        f"setattr: {_arg_key(text)}",
                        name_sink=True,
                    )
                    if hit is not None:
                        yield hit
                    break


@rule(
    id="security/mass-assignment",
    severity="warning",
    title="Whole request body written into a model",
    languages=_PY | _JS,
    rationale=(
        "Writing every field the client sends lets it set fields it should not control "
        "(is_admin, owner_id, balance): OWASP API3 broken object property level authorization."
    ),
    hint="Copy the allowed fields one by one, or validate the body with a schema first.",
    tags={"security", "cwe-915"},
)
def mass_assignment(ctx: FileContext) -> Iterator[Hit]:
    """The request body itself (not one of its fields) reaches a model write.

    Bodies: ``req.body``, ``ctx.request.body``, ``await req.json()``, Hono
    ``c.req.json()``/``parseBody()``; ``request.json``,
    ``request.get_json()``, ``request.form``, ``request.data``,
    ``request.POST``, ``json.loads(request.body)``; directly, through a
    variable, a rest element (``const { id, ...rest } = req.body``) or a
    spread (``{ ...req.body }``). JS/TS writes: ``create``, ``insert*``,
    ``save``, ``build``, ``bulkCreate``, ``update``/``upsert``,
    ``findByIdAndUpdate``, ``findOneAndUpdate``, ``updateOne|Many``,
    ``replaceOne``, ``merge``, a one-argument ``.set``, ``Object.assign``
    onto an object, ``new Model(body)``, and the ``data``/``create``/
    ``update`` value of a Prisma call. Python: ``Model(**body)``,
    ``.create|update|get_or_create(**body)``, ``query|objects|filter(...)|
    __dict__.update(body)`` and ``setattr(obj, k, v)`` in a loop over
    ``body.items()``.

    Ignores: bodies passed through a validator or picker (``schema.parse``,
    ``safeParse``, ``validate``, ``pick``, ``matchedData``,
    ``plainToInstance``, ``model_validate``, ``Schema().load``,
    ``cleaned_data``), destructured fields, ``Object.assign({}, body)``, hash
    and HMAC ``update`` calls, ``res.set``/``headers.set`` and built-in
    constructors (``new URLSearchParams(body)``).
    """
    f = _File(ctx)
    if f.lang not in _MA_BODY or _MA_FILE_BODY[f.lang].search(f.source) is None:
        return
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None and "setattr" in f.source:
            yield from _ma_setattr_loops(f, tree)
    finder = _ma_python if f.lang == "python" else _ma_js
    for stmt, env in _walk(f):
        if not re.search(r"\(", stmt.masked):
            continue
        view = f.view(stmt)
        for offset, label, pieces, text in finder(f, view, env):
            if pieces:
                text = f"{text} = {_binding_text(f, pieces)}"
            hit = f.hit(
                stmt.start + offset,
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                f"The whole request body reaches {label}()",
                f"{label}: {_arg_key(text)}",
                name_sink=True,
            )
            if hit is not None:
                yield hit
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/template-injection -----------------------------------------------------------------


def _code_value(
    f: _File, view: _View, env: _Env, a: int, b: int
) -> tuple[str, bool, list[_Piece]] | None:
    """How a non-literal template or expression source enters ``view.code[a:b]``.

    Returns ``(what, weak, bindings)``: a request value or a string built from
    a non-literal (directly or through a variable) is strong; a variable with
    no binding in scope (a parameter, an attribute) is weak; literals,
    constants, variables bound only to literals or call results (a file read,
    a template loader) and other call results are ``None``.
    """
    source = _REQUEST_SOURCES.get(f.lang)
    e = _expr(f, view, a, b)
    kind = _kind(e)
    if kind is None:
        return None
    if source is not None and source.match(view.code[a:b].lstrip()):
        return "a request value", False, []
    if kind in _BUILT:
        if f.lang == "go" and all(
            _GO_EXPORTED.match(n) and not re.search(re.escape(n) + r"\s*\(", e.rest)
            for n in _value_names(e.rest)
        ):
            return None  # literals joined with package constants (traceviewer.CommonStyle)
        return f"a string built by {kind}", False, []
    if kind != "variable":
        return None
    name = e.rest.strip()
    pieces = env.lookup(name)
    if not pieces:
        if _literal_declared(f, name):
            return None
        return "a variable", True, []
    for p in pieces[:8]:
        code = f.view(p.stmt).code[p.start : p.end].strip()
        if source is not None and source.match(code.removeprefix("await").lstrip()):
            return "a request value via a variable", False, pieces
    for x in _binding_exprs(f, pieces):
        inner = _kind(x)
        if inner in _BUILT:
            return f"a string built by {inner} via a variable", False, pieces
    return None


_GO_EXPORTED = re.compile(r"\A[a-z]\w{0,63}\s*\.\s*[A-Z]\w{0,63}\Z")
"""A package-qualified exported name in Go (a constant or package variable)."""


def _literal_declared(f: _File, name: str) -> bool:
    """Is ``name`` assigned a string literal somewhere in the file (a package-level constant
    declared after its use, or in a ``const (...)`` block)?"""
    if not re.fullmatch(r"[A-Za-z_$][\w$]{0,63}", name):
        return False
    decl = re.compile(_LITERAL_DECL.replace("{name}", re.escape(name)))
    return any(decl.match(line) for line in f.ctx.lines if name in line)


_LITERAL_DECL = (
    r"\A\s*(?:(?:const|var|val|let|final|static|private|public)\s+){0,4}{name}"
    r"\s*(?:(?::\s*)?[\w.\[\]]{1,40}\s*)?:?=\s*[\"'`]"
)
"""A declaration of ``{name}`` (escaped) with a string literal, with an optional type."""


def _code_hits(f: _File, find: _Finder, prefilter: re.Pattern[str], message: str) -> Iterator[Hit]:
    """One hit per statement for sink arguments that hold code or a template from data."""
    if not _may_occur(f, prefilter, "code") or not _any_statement(
        f, lambda s: prefilter.search(s.masked)
    ):
        return
    for stmt, env in _walk(f):
        if not prefilter.search(stmt.masked):
            continue
        view = f.view(stmt)
        for offset, a, b, label in find(f, view):
            found = _code_value(f, view, env, a, b)
            if found is None:
                continue
            what, weak, pieces = found
            text = view.text[a:b]
            bound = [p for p in pieces if p.stmt is not stmt]
            if bound:
                text = f"{text} = {_binding_text(f, bound)}"
            hit = f.hit(
                stmt.start + offset,
                [
                    (stmt.start_line, stmt.end_line),
                    *((p.stmt.start_line, p.stmt.end_line) for p in pieces),
                ],
                message.format(label=label, what=what),
                _evidence(label, what, text),
                weak=weak,
                name_sink=True,
            )
            if hit is not None:
                yield hit
                break


def _reader_arg(index: int) -> _Pick:
    """Argument ``index``, or the text inside ``new StringReader(...)`` there (FreeMarker)."""
    plain = _pos(index)

    def pick(view: _View, lo: int, hi: int, args: list[tuple[int, int]]) -> tuple[int, int] | None:
        chosen = plain(view, lo, hi, args)
        if chosen is None:
            return None
        a, b = chosen
        m = re.compile(r"\s*(?:new\s+)?StringReader\s*\(").match(view.code, a, b)
        if m is None:
            return None
        close = _close(view.code, m.end() - 1)
        if close is None or close > b:
            return None
        inner = _split(view.code, m.end(), close)
        return inner[0] if inner else None

    return pick


def _min_args(count: int, pick: _Pick) -> _Pick:
    def wrapped(
        view: _View, lo: int, hi: int, args: list[tuple[int, int]]
    ) -> tuple[int, int] | None:
        return pick(view, lo, hi, args) if len(args) >= count else None

    return wrapped


_TEMPLATE_SINKS: dict[str, tuple[tuple[re.Pattern[str], _Pick], ...]] = {
    "python": (
        (
            re.compile(r"(?<![\w.])(?:flask\s*\.\s*)?render_template_string\s*\("),
            _pos(0, "source"),
        ),
        (
            re.compile(
                r"(?<![\w.])(?:jinja2|mako\s*\.\s*template|django\s*\.\s*template|"
                r"tornado\s*\.\s*template)\s*\.\s*Template\s*\("
            ),
            _pos(0, "source", "text", "template_string"),
        ),
    ),
    "javascript": (
        (re.compile(r"(?<![\w$.])(?:ejs|pug|jade)\s*\.\s*(?:render|compile)\s*\("), _pos(0)),
        (
            re.compile(
                r"(?<![\w$.])(?:Handlebars|handlebars|hbs)\s*\.\s*(?:compile|precompile)\s*\("
            ),
            _pos(0),
        ),
        (re.compile(r"(?<![\w$.])(?:nunjucks|env)\s*\.\s*renderString\s*\("), _pos(0)),
        (re.compile(r"(?<![\w$.])(?:_|lodash)\s*\.\s*template\s*\("), _pos(0)),
        (re.compile(r"(?<![\w$.])doT\s*\.\s*(?:template|compile)\s*\("), _pos(0)),
    ),
    "java": (
        (
            re.compile(r"\b\w{0,40}[Vv]elocity\w{0,20}\s*\.\s*evaluate\s*\("),
            _min_args(4, _pos(3)),
        ),
        (re.compile(r"\b\w{0,40}[Jj]injava\s*\.\s*render(?:ForResult)?\s*\("), _pos(0)),
    ),
}
_TEMPLATE_SINKS["typescript"] = _TEMPLATE_SINKS["javascript"]
_TEMPLATE_SINKS["kotlin"] = _TEMPLATE_SINKS["java"]
_PY_TEMPLATE_CLASSES = frozenset(
    {
        "jinja2.Template",
        "jinja2.environment.Template",
        "mako.template.Template",
        "django.template.Template",
        "django.template.base.Template",
        "tornado.template.Template",
    }
)
_GO_TEMPLATE_IMPORT = re.compile(r"(?:\b(\w{1,32})\s+)?\"(?:text|html)/template\"")
_PY_FROM_STRING = re.compile(r"\.\s*from_string\s*\(")


def _template_sinks(f: _File) -> tuple[tuple[re.Pattern[str], _Pick], ...]:
    sinks = list(_TEMPLATE_SINKS.get(f.lang, ()))
    if f.lang == "python":
        if "SandboxedEnvironment" not in f.source:
            sinks.append((_PY_FROM_STRING, _pos(0, "source")))
        tree = _py_tree(f)
        if tree is not None:
            imports = _py_facts(f).imports
            local = sorted(n for n, q in imports.items() if q in _PY_TEMPLATE_CLASSES)
            modules = sorted(
                n
                for n, q in imports.items()
                if q in ("django.template", "tornado.template", "mako.template")
            )
            names = [re.escape(n) for n in local] + [
                re.escape(m) + r"\s*\.\s*Template" for m in modules
            ]
            if names:
                sinks.append(
                    (
                        re.compile(r"(?<![\w.])(?:" + "|".join(names[:32]) + r")\s*\("),
                        _pos(0, "source", "text", "template_string"),
                    )
                )
    elif f.lang == "go" and '/template"' in f.source:
        names = {"template"}
        for line in f.ctx.lines[:400]:
            m = _GO_TEMPLATE_IMPORT.search(line)
            if m and m.group(1) and m.group(1) != "_":
                names.add(m.group(1))
        alt = "|".join(re.escape(n) for n in sorted(names)[:8])
        sinks.append(
            (
                re.compile(
                    r"(?<![\w.])(?:" + alt + r")\s*\.\s*New\s*\([^()]{0,200}\)"
                    r"(?:\s*\.\s*(?:Funcs|Delims|Option)\s*\([^()]{0,200}\)){0,4}\s*\.\s*Parse\s*\("
                ),
                _pos(0),
            )
        )
    elif f.lang in _JVM and "freemarker" in f.source:
        sinks.append((re.compile(r"\bnew\s+Template\s*\(|(?<![\w.])Template\s*\("), _reader_arg(1)))
    return tuple(sinks)


@rule(
    id="security/template-injection",
    severity="error",
    title="Template source built from data",
    languages=_PY | _JS | _GO | _JVM,
    rationale=(
        "Server-side template engines run expressions in the template text: a template "
        "built from data lets that data run code on the server (SSTI)."
    ),
    hint=(
        "Keep the template text fixed and pass values as template variables, or use a "
        "sandboxed engine for user-editable templates."
    ),
    tags={"security", "cwe-1336", "cwe-94"},
)
def template_injection(ctx: FileContext) -> Iterator[Hit]:
    """The *source* of a server-side template is built from data.

    Sinks: Flask ``render_template_string``, Jinja2/Mako/Django/Tornado
    ``Template(...)`` (also imported by name or through ``django.template``),
    ``<env>.from_string``; ``ejs``/``pug`` ``render``/``compile``,
    ``Handlebars.compile``, ``nunjucks.renderString``, lodash
    ``_.template``, ``doT.template``; Go ``template.New(...).Parse`` (text
    and html, any import name); Velocity ``evaluate`` (the template
    argument; this rule owns Velocity, ``security/eval`` does not report
    it), FreeMarker ``new Template(name, new StringReader(src), cfg)``,
    Jinjava ``render``.

    Error: a request value, or a string built by interpolation,
    concatenation or formatting with a non-literal (directly or through a
    variable). Warning: any other variable with no literal binding in scope
    (a parameter or attribute: admin-editable templates still need a
    sandbox).

    Ignores: literals and upper-case constants, variables bound only to
    literals, call results (file reads, ``get_template``, loaders),
    ``from_string`` in files that use ``SandboxedEnvironment``,
    ``string.Template`` and logic-less engines (Mustache, chevron).
    """
    f = _File(ctx)
    sinks = _template_sinks(f)
    if not sinks:
        return
    yield from _code_hits(
        f,
        _call_sinks(sinks),
        _prefilter(sinks),
        "{label}() compiles a template from {what}",
    )
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")
