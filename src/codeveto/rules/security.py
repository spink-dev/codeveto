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
  included), Go, Java and Kotlin; shell only for ``world-writable`` and
  ``tls-verification-disabled``. Markdown, YAML and other data files are not
  read (fenced examples are documentation). Workflow ``run:`` steps and
  Dockerfile ``RUN`` commands belong to the ``ci`` and ``docker`` packs.
- File classes: every class (SPEC 5.4), since a test helper, ``conftest.py``
  or vendored library runs as much as source does. In ``test`` and ``docs``
  files and inside in-file test regions (Go test functions) every hit is
  capped at ``warning``: tests deserialize their own fixtures, build
  throwaway SQL and disable TLS against local servers on purpose, and docs
  show vulnerable code to explain it. Generated, vendored and minified files
  keep full severity.
- A finding is reported at the first changed line of its statement at or
  after the construct; its evidence names the sink and the shape (never a
  variable name), so a renamed variable does not report old debt again.
"""

from __future__ import annotations

import ast
import bisect
import itertools
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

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
    ) -> Hit | None:
        line, column = self.ctx.line_index.position(offset)
        at = self.anchor(line, ranges)
        if at is None:
            return None
        col = column if at == line else None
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


def _call_args(f: _File, view: _View, open_index: int) -> tuple[int, list[tuple[int, int]]] | None:
    """``(close, args)`` of the call whose ``(`` is at ``open_index`` in the view."""
    close = _close(view.code, open_index)
    if close is None:
        if view.stmt.truncated:
            f.incomplete = True
        return None
    return close, _split(view.code, open_index + 1, close)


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
_NUMERIC_EXPR = re.compile(
    r"\A\s*(?:\d{1,20}|(?:int|float|len|bool|Number|parseInt|parseFloat|BigInt)\s*\(.{0,300}\))\s*\Z",
    re.S,
)
_PLACEHOLDER_EXPR = re.compile(
    r"placeholder|[\"'`]\s{0,2}(?:\?|%s|\$\d{1,3})\s{0,2},?\s{0,2}[\"'`]", re.I
)


def _safe_interp(code: str) -> bool:
    """An interpolated value that cannot inject: a constant, a number, placeholders."""
    return bool(
        _CONST_PATH.match(code) or _NUMERIC_EXPR.match(code) or _PLACEHOLDER_EXPR.search(code)
    )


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
    return _Expr("".join(parts), " ".join(literal), strings, contexts)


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
        if _CONST_PATH.match(path) or path in _NOT_VALUES or last in _NOT_VALUES:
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
    return "expression"


_BUILT = frozenset({"interpolation", "concatenation", "%-formatting", ".format()", "format call"})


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


def _lkind(f: _File, e: _Expr) -> str | None:
    """``_kind`` read with the syntax of ``f``'s language."""
    lang = f.lang
    if lang not in _NEW_LANGS:
        return _kind(e)
    rest = e.rest
    safe = _SAFE_CALLS_NEW.get(lang)
    if safe is not None:
        rest = _strip_calls(rest, safe)
    if lang == "php":
        rest = _PHP_CAST.sub("0", rest)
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
    for stmt in f.ctx.statements():
        code = stmt.masked
        if f.lang in _DEF_SCOPED:
            head = _DEF_HEAD.match(code)
            if head:  # a method body: bindings of the previous one are gone
                env.scopes = [{}]
                env.funcs = [(depth, tuple(_WORD.findall(head.group(1))))]
        yield stmt, env
        m = assign.match(code)
        if m and not _CONTROL.match(code):
            end = len(code.rstrip().rstrip(";"))
            piece = _Piece(stmt, m.end(), max(end, m.end()))
            declared = code.lstrip().split(None, 1)[0] in (_DECLARERS if new else _C_DECLARERS)
            env.bind(
                m.group(1),
                piece,
                m.group(2) in ("+=", ".=", "<<"),
                declared or m.group(2) == ":=",
            )
        else:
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


def _python_functions(f: _File) -> list[tuple[int, int, str]]:
    tree = _py_tree(f)
    if tree is None:
        return []
    out = [
        (n.lineno, n.end_lineno or n.lineno, n.name)
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    out.sort()
    return out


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


_LONE_CR = re.compile(r"\r(?!\n)")


def _py_tree(f: _File) -> ast.Module | None:
    """The new side's AST, or ``None`` when absent or its lines would not match Git's."""
    tree = f.ctx.python_ast
    if tree is None or _LONE_CR.search(f.source):
        return None
    return tree


def _py_dotted(node: ast.AST) -> str | None:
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
            parts.append(inner + "()")
            return ".".join(reversed(parts))
    return None


def _py_imports(tree: ast.Module) -> dict[str, str]:
    """Local name to qualified name for every import in the module."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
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
    if line == 1 and text.startswith("﻿"):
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


def _py_scoped_calls(tree: ast.Module) -> Iterator[tuple[ast.Call, _PyEnv]]:
    """Every call with the simple-name bindings made before it in its scope.

    A scope is the module, a function, a lambda or a class body. Assignments
    are read in source order (branches are not told apart); ``x += y`` adds
    ``y`` to ``x``'s values; any other binding of a name (loop targets,
    ``with ... as``, tuple unpacking) forgets it.
    """
    pending: list[ast.AST] = [tree]
    while pending:
        scope = pending.pop()
        events: list[tuple[tuple[int, int], int, ast.AST]] = []
        targets: set[int] = set()
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            node = stack.pop()
            if isinstance(node, _SCOPE_NODES):
                pending.append(node)
                continue
            stack.extend(ast.iter_child_nodes(node))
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
        env: _PyEnv = {}
        for _, kind, node in events:
            if kind == 0:
                yield node, env  # type: ignore[misc]
            elif kind == 2:
                if id(node) not in targets:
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
            _py_literal(a, env, depth + 1) for a in node.args
        )
    return False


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


def _py_text(node: ast.AST) -> str:
    """Literal text of a string-ish expression (placeholders for values)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else " ? "
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.op, ast.Mod):
            return _py_text(node.left)
        return " ".join(_py_text(p) for p in _py_add_parts(node))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _py_text(node.func.value)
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
        left = _py_str(node.left)
        if left is not None and _STR_VERB.search(left) and not _py_safe_value(node.right, env):
            return "%-formatting"
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _py_str(node.func.value) is not None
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


def _scan(f: _File, pats: tuple[_Pat, ...]) -> Iterator[Hit]:
    pats = tuple(p for p in pats if f.lang in p.langs)
    if not pats:
        return
    pats = tuple(
        p
        for p in pats
        if (not p.file_has or any(s in f.source for s in p.file_has))
        and not any(s in f.source for s in p.file_lacks)
    )
    if not pats:
        return
    for stmt in f.statements():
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
                hit = f.stmt_hit(view, m.start(), p.message, m.group(0), weak=p.weak)
                if hit is not None:
                    yield hit
                break


def _not_import(_f: _File, view: _View, _m: re.Match[str]) -> bool:
    return not re.match(r"\s*import\b", view.code)


# --- security/sql-interpolation ------------------------------------------------------------------


_SQL_START = re.compile(
    r"\A[\s(]{0,20}(?:select|insert|update|delete|replace|merge|with|upsert)\b", re.I
)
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


def _sql_shaped(text: str) -> bool:
    """Does literal text read as SQL: a statement, or upper-case clause keywords?"""
    if _SQL_START.search(text) and _SQL_STRUCT.search(text):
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
        r"(?:\.\s*(execute|executemany|executescript|raw|read_sql|read_sql_query|exec_driver_sql)"
        r"|(?<![\w.])(text|RawSQL|read_sql|read_sql_query))\s*\("
    ),
    "javascript": re.compile(
        r"\.\s*(query|execute|exec|raw|prepare|run|all|get|each|unsafe|\$queryRawUnsafe|"
        r"\$executeRawUnsafe|queryRawUnsafe|executeRawUnsafe|whereRaw|orderByRaw|havingRaw|"
        r"joinRaw|fromRaw|selectRaw)\s*(?:" + _TYPE_ARGS + r"\s*)?\("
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
_SQL_FRAGMENT_SINKS = frozenset(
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


def _sql_args(
    f: _File, view: _View, m: re.Match[str]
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
    if head.lstrip().startswith("-"):  # a PowerShell -Query parameter
        j = m.end()
        base = view.stmt.start
        span = next((s for s in view.strings if s.start - base == j), None)
        if span is not None:
            return name, m.start(gi), [(j, span.end - base)]
        var = re.match(r"\$[\w:.]{1,128}", view.code[j:])
        return (name, m.start(gi), [(j, j + var.end())]) if var else None
    parsed = _call_args(f, view, m.end() - 1)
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
    if kind in ("%-formatting", ".format()", "format call"):
        contexts = _format_contexts(e.literal)
    else:
        contexts = e.contexts
    return kind, _structural_only(contexts)


def _sql_text(f: _File) -> Iterator[Hit]:
    sink = _SQL_SINKS[f.lang]
    new = f.lang in _NEW_LANGS
    for stmt, env in _walk(f):
        for m in sink.finditer(stmt.masked):
            view = f.view(stmt)
            parsed = _sql_args(f, view, m)
            if parsed is None:
                continue
            name, at, args = parsed
            fragment = new and name in _SQL_FRAGMENT_SINKS
            for a, b in args:
                if f.lang == "swift" and _SWIFT_SAFE_LABEL.match(view.code[a:b]):
                    continue
                e = _expr(f, view, a, b)
                found = _sql_expr_kind(e, f, fragment)
                extra: list[tuple[int, int]] = []
                if found is None and _SIMPLE_PATH.match(e.rest) and f.lang != "python":
                    pieces = env.lookup(e.rest.strip())
                    if pieces:
                        found = _sql_binding_kind(f, pieces, fragment)
                        extra = [(p.stmt.start_line, p.stmt.end_line) for p in pieces]
                if found is None:
                    continue
                if (
                    f.lang == "groovy"
                    and name in _GROOVY_GSTRING_SQL
                    and found[0].startswith("interpolation")
                ):
                    continue  # a GString: groovy.sql binds its values
                hit = _sql_hit(
                    f,
                    stmt.start + at,
                    [(stmt.start_line, stmt.end_line), *extra],
                    name,
                    *found,
                )
                if hit is not None:
                    yield hit
                break


def _sql_hit(
    f: _File, offset: int, ranges: list[tuple[int, int]], name: str, kind: str, structural: bool
) -> Hit | None:
    if structural:
        return f.hit(
            offset,
            ranges,
            f"SQL name or clause built by {kind} reaches {name}()",
            f"{name}({kind}, structural)",
            weak=True,
        )
    return f.hit(offset, ranges, f"SQL built by {kind} reaches {name}()", f"{name}({kind})")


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
    }
)
_PY_SQL_FUNCS = frozenset({"text", "RawSQL", "read_sql", "read_sql_query"})


def _py_sql_kind(node: ast.AST, env: _PyEnv, depth: int = 0) -> tuple[str, bool] | None:
    """``(kind, structural_only)`` when ``node`` is SQL built from non-literal values."""
    built = _py_built(node, env)
    if built is not None:
        if not _sql_shaped(_py_text(node)):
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
        if len(values) > 1 and _sql_shaped(_py_text(values[0])):
            added = [v for v in values[1:] if not _py_safe_value(v, env)]
            if added:
                contexts = [
                    c for v in added for c in _py_contexts(v, env, prefix=_py_text(values[0]))
                ]
                return "concatenation via a variable", _structural_only(contexts)
    return None


def _py_contexts(node: ast.AST, env: _PyEnv, prefix: str = "") -> list[str]:
    """The literal text right before each non-literal value of a string expression."""
    contexts: list[str] = []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _format_contexts(_py_text(node.left))
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _format_contexts(_py_text(node.func.value))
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


def _sql_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    for call, env in _py_scoped_calls(tree):
        func = call.func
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
        also: list[ast.AST] = []
        if isinstance(arg, ast.Name):
            also = list(env.get(arg.id, ()))
        ranges = [_py_range(call), *(_py_range(n) for n in also)]
        hit = _sql_hit(f, _py_offset(f, call), ranges, name, *found)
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
    / ``fmt.Sprintf`` with a ``%s``-style verb or ``{}`` field, either as the
    call's argument or through a variable assigned (or ``+=``-extended) earlier
    in the same scope. Sinks: ``execute``/``executemany``/``raw``/``text()``/
    ``read_sql`` (Python), ``query``/``execute``/``raw``/``prepare``/``*RawUnsafe``
    (JS/TS), ``Exec``/``Query``/``QueryRow``/``Prepare`` and their ``Context``
    forms (Go), ``executeQuery``/``prepareStatement``/``createQuery``/
    ``createNativeQuery``/JdbcTemplate methods (Java/Kotlin), also as generic
    calls (``db.query<Row>(...)``, ``jdbc.<Row>query(...)``).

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
    program composes (``FROM {table}``, ``"DELETE FROM t " + where``).

    Ignores: parameterised calls (the SQL itself constant), tagged templates
    (``sql`...```, Prisma ``$queryRaw``), query builders, constant strings,
    upper-case constants and numeric casts (``int(x)``) as values, generated
    placeholder lists (``",".join("?" * n)``, names containing
    ``placeholder``), ``%d``-only formatting, text that does not read as SQL,
    and ``StringBuilder`` chains.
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
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/zsh",
        "cmd",
        "cmd.exe",
        "powershell",
        "pwsh",
    }
)
_SHELL_FLAG = re.compile(r"\A(?:-[a-z]{0,4}c|/c|-Command)\Z")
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
_QUOTED_TEXT = re.compile(
    r"\b(?:shlex\.(?:quote|join)|pipes\.quote|escapeshellarg|shellescape|shell-quote|shellQuote|quote)\s*\("
)


def _py_shell_list(node: ast.AST, env: _PyEnv) -> str | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    elts = node.elts
    for i in range(len(elts) - 2):
        shell, flag = _py_str(elts[i]), _py_str(elts[i + 1])
        if shell in _SHELLS and flag is not None and _SHELL_FLAG.match(flag):
            kind = _py_value_kind(elts[i + 2], env, quote_safe=True)
            if kind is not None:
                return kind
    return None


def _shell_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_imports(tree)
    for call, env in _py_scoped_calls(tree):
        qual = _py_qual(call.func, imports) or ""
        if qual in _PY_SHELL_ALWAYS:
            cmd = _py_arg(call, 0, "cmd", "command")
            kind = None if cmd is None else _py_value_kind(cmd, env, quote_safe=True)
        elif qual in _PY_SUBPROCESS:
            cmd = _py_arg(call, 0, "args")
            if cmd is None:
                continue
            shell = _py_kw(call, "shell")
            if (
                isinstance(shell, ast.Constant)
                and shell.value is True
                and not isinstance(cmd, (ast.List, ast.Tuple))
            ):
                kind = _py_value_kind(cmd, env, quote_safe=True)
            else:
                kind = _py_shell_list(cmd, env)
        else:
            continue
        if kind is None:
            continue
        name = qual.rsplit(".", 1)[-1]
        hit = _py_hit(f, call, f"Shell command built by {kind} reaches {name}()", f"{name}({kind})")
        if hit is not None:
            yield hit


_SHELL_TEXT: dict[str, re.Pattern[str]] = {
    "python": re.compile(
        r"\b(?:(os\.system|os\.popen|subprocess\.getoutput|subprocess\.getstatusoutput|"
        r"commands\.getoutput|asyncio\.create_subprocess_shell)|"
        r"(subprocess\.(?:run|call|check_call|check_output|Popen)))\s*\("
    ),
    "javascript": re.compile(
        r"(?:\b(?:child_process|childProcess|cp|shell)\s*\.\s*(exec|execSync)|(?<![\w$.])(exec|execSync)"
        r"|(?<![\w$])(spawn|spawnSync|execFile|execFileSync))\s*\("
    ),
    "go": re.compile(r"\bexec\.(Command|CommandContext)\s*\("),
    "java": re.compile(
        r"(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(exec)|(?<![\w.])(?:new\s+)?(ProcessBuilder))\s*\("
    ),
}
_SHELL_TEXT["typescript"] = _SHELL_TEXT["javascript"]
_SHELL_TEXT["kotlin"] = _SHELL_TEXT["java"]
_SHELL_KINDS = _BUILT | {"variable"}


def _shell_c_kind(f: _File, view: _View, env: _Env, a: int, b: int) -> str | None:
    """Kind of a non-literal command value at ``view.code[a:b]`` (C family, Python text)."""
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
            return None if quoted else f"{built[0]} via a variable"
        return "variable"
    return kind if kind in _SHELL_KINDS else None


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


def _shell_flag_arg(
    f: _File, view: _View, lo: int, hi: int, *, nested: bool = False
) -> tuple[int, int] | None:
    """The element after a literal ``sh``/``bash`` and ``-c`` inside ``view.code[lo:hi]``.

    ``nested``: the flag may open a list of its own (``Process.run('sh', ['-c', x])``).
    """
    base = view.stmt.start
    spans = [s for s in view.strings if lo <= s.start - base and s.end - base <= hi]
    for first, second in itertools.pairwise(spans):
        if f.content(first) in _SHELLS and _SHELL_FLAG.match(f.content(second)):
            between = view.code[first.end - base : second.start - base]
            if between.strip() != "," and not (nested and re.fullmatch(r"\s*,\s*@?\[\s*", between)):
                continue
            j = second.end - base
            rest = view.code[j:hi]
            k = len(rest) - len(rest.lstrip())
            if rest[k : k + 1] != ",":
                continue
            start = j + k + 1
            depth = 0
            for i in range(start, hi):
                c = view.code[i]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if depth == 0:
                        return start, i
                    depth -= 1
                elif c == "," and depth == 0:
                    return start, i
            return start, hi
    return None


_CP_IMPORT = re.compile(
    r"\{([^{}]{0,400})\}\s*(?:=\s*require\s*\(\s*[\"'`](?:node:)?child_process[\"'`]|"
    r"from\s+[\"'`](?:node:)?child_process[\"'`])"
)
_CP_ALIAS = re.compile(
    r"\b(exec|execSync)\s*=\s*(?:\w{1,32}\.)?(?:promisify\s*\(\s*)?(?:require\s*\(\s*[\"'`]"
    r"(?:node:)?child_process[\"'`]\s*\)|child_process|childProcess|cp)\s*\.\s*(?:exec|execSync)\b"
)

_CP_PROMISIFY = re.compile(
    r"\b(exec|execSync)\s*=\s*(?:\w{1,32}\.)?promisify\s*\(\s*\w{1,32}\s*\.\s*exec\b"
)


def _child_process_names(f: _File) -> frozenset[str]:
    """``exec``/``execSync`` imported from ``child_process`` under their own names."""
    if "child_process" not in f.source:
        return frozenset()
    names: set[str] = set()
    src = f.source
    pos = src.find("child_process")
    windows = 0
    while pos >= 0 and windows < 200:
        window = src[max(0, pos - 600) : pos + 40]
        for m in _CP_IMPORT.finditer(window):
            for part in m.group(1).split(","):
                name = part.strip().split(":")[0].strip()
                if name in ("exec", "execSync"):
                    names.add(name)
        names.update(m.group(1) for m in _CP_ALIAS.finditer(window))
        pos = src.find("child_process", pos + 1)
        windows += 1
    pos = src.find("promisify")
    while pos >= 0 and windows < 400:
        window = src[max(0, pos - 80) : pos + 80]
        names.update(m.group(1) for m in _CP_PROMISIFY.finditer(window))
        pos = src.find("promisify", pos + 1)
        windows += 1
    return frozenset(names)


def _shell_text(f: _File) -> Iterator[Hit]:
    sink = _SHELL_TEXT[f.lang]
    bare = _child_process_names(f) if f.lang in _JS else frozenset()
    for stmt, env in _walk(f):
        if not f.touched(stmt):
            continue
        view = f.view(stmt)
        for m in sink.finditer(stmt.masked):
            group = next(i for i in range(1, (m.lastindex or 1) + 1) if m.group(i))
            name = m.group(group)
            parsed = _call_args(f, view, m.end() - 1)
            if parsed is None:
                continue
            close, args = parsed
            if not args:
                continue
            kind: str | None = None
            target = args[0]
            if f.lang in _JS:
                if group == 2 and (
                    name not in bare or re.match(r"\s*[{:]", view.code[close + 1 :])
                ):
                    continue  # not child_process, or a method definition
                if group == 3:
                    inner = _shell_flag_arg(f, view, m.end(), close)
                    if inner is not None:
                        kind = _shell_c_kind(f, view, env, *inner)
                    elif re.search(r"\bshell\s*:\s*true\b", view.code[m.end() : close]):
                        kind = _shell_c_kind(f, view, env, *target)
                else:
                    kind = _shell_c_kind(f, view, env, *target)
            elif f.lang == "python":
                if group != 2:
                    kind = _shell_c_kind(f, view, env, *target)
                elif re.search(r"\bshell\s*=\s*True\b", view.code[m.end() : close]):
                    if view.code[target[0] : target[1]].lstrip()[:1] not in "[(":
                        kind = _shell_c_kind(f, view, env, *target)
                else:
                    inner = _shell_flag_arg(f, view, m.end(), close)
                    if inner is not None:
                        kind = _shell_c_kind(f, view, env, *inner)
            else:
                inner = _shell_flag_arg(f, view, m.end(), close)
                if inner is not None:
                    kind = _shell_c_kind(f, view, env, *inner)
                elif name == "exec" and not view.code[target[0] : target[1]].lstrip().startswith(
                    "new"
                ):
                    kind = _shell_c_kind(f, view, env, *target)
            if kind is None:
                continue
            hit = f.stmt_hit(
                view,
                m.start(group),
                f"Shell command built by {kind} reaches {name}()",
                f"{name}({kind})",
            )
            if hit is not None:
                yield hit
            break


# New languages: shell sinks. Each regex ends at the call's ``(`` (or a Groovy
# list's ``[``) with the sink's name in its first matched group. Modes:
# ``first`` - the first argument is a command line for the shell; ``only`` -
# a lone string argument goes to the shell, several are an argument vector
# (Ruby and Perl ``system``); ``flag`` - an argument list running ``sh -c``
# (``nested``: the flag opens a list of its own); ``pair`` - a literal shell
# and a built ``/c``/``-c`` argument (.NET ``Process.Start``).


@dataclass(frozen=True, slots=True)
class _ShellSink:
    regex: re.Pattern[str]
    mode: str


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
        _ShellSink(_SHELL_TEXT["java"], "jvm"),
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


def _shell_value_kind(f: _File, view: _View, env: _Env, a: int, b: int) -> str | None:
    """Kind of a non-literal command value in a new language (``None``: literal or quoted)."""
    code = view.code[a:b]
    if _QUOTED_TEXT.search(code) or _QUOTED_NEW.search(view.text[a:b]):
        return None
    if f.lang == "ruby" and _RUBY_WORDS.match(view.text[a:b]):
        return None
    e = _expr(f, view, a, b)
    kind = _lkind(f, e)
    if kind == "variable":
        pieces = env.lookup(e.rest.strip())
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
            return None if quoted else f"{built[0]} via a variable"
        return "variable"
    if kind in _BUILT and _quoted_names(f, view, env, e):
        return None  # every value joined in was quoted when it was bound
    return kind if kind in _SHELL_KINDS else None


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


def _backtick_hits(f: _File, view: _View) -> Iterator[Hit]:
    """Backtick, ``%x`` and ``qx`` commands with an interpolated value (Ruby, Perl, PHP)."""
    base = view.stmt.start
    for span in view.strings:
        prefix = f.source[span.start : span.content_start]
        if not (prefix[:1] == "`" or prefix[:2] in ("%x", "qx")):
            continue
        codes = f.interp_codes(span)
        if not any(not _interp_safe(f, c) for c in codes):
            continue
        if any(_QUOTED_NEW.search(c) or _QUOTED_TEXT.search(c) for c in codes):
            continue
        hit = f.stmt_hit(
            view,
            span.start - base,
            "Shell command built by interpolation runs in backticks",
            "backticks(interpolation)",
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
    for stmt, env in _walk(f):
        if not f.touched(stmt):
            continue
        view = f.view(stmt)
        for regex in (_PS_SHELL_CALL, _PS_START_PROCESS):
            m = regex.search(view.code)
            if m is None:
                continue
            value = _ps_value(view, m.end())
            if value is None:
                continue
            kind = _shell_value_kind(f, view, env, *value)
            if (
                regex is _PS_START_PROCESS
                and kind is not None
                and not _SHELL_PAIR_FLAG.match(_expr(f, view, *value).literal)
            ):
                kind = None
            if kind is None:
                continue
            name = m.group(1)
            hit = f.stmt_hit(
                view, m.start(1), f"Shell command built by {kind} reaches {name}", f"{name}({kind})"
            )
            if hit is not None:
                yield hit
            break


def _shell_new(f: _File) -> Iterator[Hit]:
    sinks = _SHELL_NEW.get(f.lang, ())
    for stmt, env in _walk(f):
        if not f.touched(stmt):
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
                    parsed = _call_args(f, view, m.end() - 1)
                    if parsed is None:
                        continue
                    close, args = parsed
                if not args:
                    continue
                kind: str | None = None
                if sink.mode == "first":
                    kind = _shell_value_kind(f, view, env, *args[0])
                elif sink.mode in ("only", "bare"):
                    only = _shell_only_arg(view, args)
                    if only is not None:
                        kind = _shell_value_kind(f, view, env, *only)
                elif sink.mode in ("flag", "nested"):
                    inner = _shell_flag_arg(f, view, m.end(), close, nested=sink.mode == "nested")
                    if inner is not None:
                        kind = _shell_value_kind(f, view, env, *inner)
                    elif f.lang == "dart" and re.search(
                        r"\brunInShell\s*:\s*true\b", view.code[m.end() : close]
                    ):
                        kind = _shell_value_kind(f, view, env, *args[0])
                elif sink.mode == "groovy-list":
                    if not re.match(r"\s*\.\s*execute\s*\(", view.code[close + 1 :]):
                        continue
                    inner = _shell_flag_arg(f, view, m.end(), close)
                    if inner is not None:
                        kind = _shell_value_kind(f, view, env, *inner)
                elif sink.mode == "pair":
                    if len(args) < 2:
                        continue
                    base = stmt.start
                    first = [
                        s
                        for s in view.strings
                        if args[0][0] <= s.start - base and s.end - base <= args[0][1]
                    ]
                    shell = f.content(first[0]).lower().removesuffix(".exe") if first else ""
                    second = _expr(f, view, *args[1])
                    if shell in _SHELLS and _SHELL_PAIR_FLAG.match(second.literal):
                        kind = _shell_value_kind(f, view, env, *args[1])
                        kind = kind if kind != "variable" else None
                else:  # jvm: Runtime.exec(String) or sh -c in a list
                    inner = _shell_flag_arg(f, view, m.end(), close)
                    if inner is not None:
                        kind = _shell_value_kind(f, view, env, *inner)
                    elif name == "exec" and not view.code[
                        args[0][0] : args[0][1]
                    ].lstrip().startswith("new"):
                        kind = _shell_value_kind(f, view, env, *args[0])
                if kind == "variable" and name in _SHELL_ARRAY_OK:
                    continue  # an unknown variable here is as likely an argument array
                if kind is None:
                    continue
                shown = "list" if name == "[" else name
                hit = f.stmt_hit(
                    view,
                    m.start(gi),
                    f"Shell command built by {kind} reaches {shown}()",
                    f"{shown}({kind})",
                )
                if hit is not None:
                    yield hit
                    found = True
                break
            if found:
                break
        if not found and f.lang in _SHELL_BACKTICK_LANGS:
            yield from _backtick_hits(f, view)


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
    ``asyncio.create_subprocess_shell`` and ``subprocess.*(..., shell=True)``
    (Python); ``child_process.exec``/``execSync`` and ``spawn``/``execFile``
    with ``shell: true`` (JS/TS); ``Runtime.getRuntime().exec(String)``
    (Java/Kotlin); and in every language an argument list that runs
    ``sh``/``bash``/``cmd`` with ``-c`` followed by a non-literal command.
    Non-literal: an f-string or template with a value, concatenation, ``%`` or
    ``.format()`` with a string field, or a variable (with the AST, a variable
    or call result whose value is not a literal).

    Ignores: literal commands and upper-case constants, argument lists
    without a shell (``subprocess.run(["git", ref])``, ``exec.Command(name,
    arg)``, ``execFile``), values passed through ``shlex.quote``/``shlex.join``,
    ``%d``-only formatting, ``RegExp.prototype.exec``, bare ``exec`` in files
    that do not use ``child_process``, and (without a Python AST) variables.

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
    ``shQuote`` or ``shell_quote`` makes a value safe. PowerShell: ``cmd /c``, ``bash -c``,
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


def _py_shadowed(tree: ast.Module, names: frozenset[str]) -> frozenset[str]:
    """Builtin names the module rebinds (defines, imports or assigns at top level)."""
    found: set[str] = set()
    for node in tree.body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name in names
        ):
            found.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            found.update(a.asname or a.name for a in node.names if (a.asname or a.name) in names)
        elif isinstance(node, ast.Assign):
            found.update(t.id for t in node.targets if isinstance(t, ast.Name) and t.id in names)
    return frozenset(found)


_PY_EVAL = frozenset({"eval", "exec"})


def _eval_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    live = _PY_EVAL - _py_shadowed(tree, _PY_EVAL)
    for call, env in _py_scoped_calls(tree):
        if not isinstance(call.func, ast.Name) or call.func.id not in live:
            continue
        arg = _py_arg(call, 0, "source")
        if arg is None:
            continue
        kind = _py_value_kind(arg, env, quote_safe=False)
        if kind is None:
            continue
        name = call.func.id
        hit = _py_hit(f, call, f"{name}() runs code built by {kind}", f"{name}({kind})")
        if hit is not None:
            yield hit


_EVAL_TEXT = {
    "python": re.compile(r"(?<![\w.])(eval|exec)\s*\("),
    "javascript": re.compile(r"(?<![\w$.])(eval|(?:new\s+)?Function)\s*\("),
}
_EVAL_TEXT["typescript"] = _EVAL_TEXT["javascript"]


def _eval_text(f: _File) -> Iterator[Hit]:
    sink = _EVAL_TEXT.get(f.lang)
    if sink is None:
        return
    for stmt, env in _walk(f):
        if not f.touched(stmt):
            continue
        view = f.view(stmt)
        for m in sink.finditer(stmt.masked):
            before = stmt.masked[: m.start()].rstrip()
            if re.search(r"\b(?:def|function|fun|func|async|get|set|static)\Z", before):
                continue
            parsed = _call_args(f, view, m.end() - 1)
            if parsed is None:
                continue
            close, args = parsed
            if not args or re.match(r"\s*[{:]", view.code[close + 1 :]):
                continue  # a method definition (JS/TS)
            name = m.group(1).replace("new", "").strip()
            a, b = args[-1] if name == "Function" else args[0]
            e = _expr(f, view, a, b)
            kind = _kind(e)
            if kind == "variable":
                if f.lang == "python":
                    continue
                pieces = env.lookup(e.rest.strip())
                if (
                    pieces is not None
                    and pieces
                    and all(_kind(x) is None for x in _binding_exprs(f, pieces))
                ):
                    continue
            elif kind not in _BUILT:
                continue
            hit = f.stmt_hit(
                view, m.start(), f"{name}() runs code built by {kind}", f"{name}({kind})"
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
        if not f.touched(stmt):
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
                    parsed = _call_args(f, view, m.end() - 1)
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
                if kind == "variable":
                    pieces = env.lookup(e.rest.strip())
                    if pieces and all(_lkind(f, x) is None for x in _binding_exprs(f, pieces)):
                        continue
                elif kind not in _BUILT:
                    continue
                weak = (
                    f.lang in _EVAL_METAPROGRAMMING
                    or name in _RUBY_CODE_TEMPLATES
                    or (f.lang == "lua" and len(args) >= 4)  # load(code, name, mode, env)
                )
                hit = f.stmt_hit(
                    view,
                    m.start(gi),
                    f"{name}() runs code built by {kind}",
                    f"{name}({kind})",
                    weak=weak,
                )
                if hit is not None:
                    yield hit
                    done = True
                break
            if done:
                break


@rule(
    id="security/eval",
    severity="error",
    title="eval of a non-literal value",
    languages=_PY | _JS | _CS | _GROOVY | _PHP | _RUBY | _PERL | _LUA | _R | _ELIXIR | _PS,
    rationale="Code built from data and then evaluated runs whatever that data says.",
    hint="Parse the data instead (json.loads, ast.literal_eval, a lookup table).",
    tags={"security", "cwe-95"},
)
def eval_(ctx: FileContext) -> Iterator[Hit]:
    """The builtin ``eval``/``exec`` (Python) or ``eval``/``Function`` (JS/TS) gets a non-literal.

    Only bare calls of the builtins count. Ignores: ``ast.literal_eval``,
    attribute calls (``model.eval()``, ``vm.runInContext``, ``engine.eval``,
    ``window.eval``), literal and upper-case constant arguments, variables
    whose every assignment in scope is a literal, method definitions named
    ``eval``, and modules that define or import their own ``eval``/``exec``.
    Without a Python AST, variables are not reported.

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
    else:
        yield from _eval_text(f)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/unsafe-deserialization -------------------------------------------------------------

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


def _deser_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_imports(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _py_touches(f, node):
            continue
        qual = _py_qual(node.func, imports) or ""
        if qual in _PY_UNPICKLE:
            if _py_roundtrip(_py_arg(node, 0, "file", "data", "stream")):
                continue
            hit = _py_hit(f, node, f"{qual}() can run code while it reads untrusted data", qual)
        elif qual in ("yaml.load", "yaml.load_all"):
            loader = _py_arg(node, 1, "Loader")
            loader_name = None if loader is None else (_py_dotted(loader) or "").rsplit(".", 1)[-1]
            if loader_name is None or loader_name in _YAML_UNSAFE:
                hit = _py_hit(
                    f, node, f"{qual}() without a safe loader can construct any object", qual
                )
            elif loader_name == "FullLoader":
                hit = _py_hit(
                    f, node, f"{qual}() with FullLoader constructs Python objects", qual, weak=True
                )
            else:
                continue
        elif qual in _PY_WEAK_DESER or (
            qual == "numpy.load" and _py_is_const(_py_kw(node, "allow_pickle"), True)
        ):
            if qual == "torch.load" and _py_is_const(_py_kw(node, "weights_only"), True):
                continue
            hit = _py_hit(f, node, f"{qual}() unpickles its input", qual, weak=True)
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
    loader or an unsafe one (``Loader``, ``UnsafeLoader``, ``CLoader``), Java
    ``new ObjectInputStream`` and Kotlin ``ObjectInputStream(...)``.
    Warning: ``yaml.load`` with ``FullLoader``, ``dill``/``cloudpickle``/
    ``joblib``/``torch.load`` (without ``weights_only=True``)/
    ``pandas.read_pickle``/``shelve``/``jsonpickle``, ``numpy.load`` with
    ``allow_pickle=True``, ``XMLDecoder``/XStream ``fromXML`` and
    ``node-serialize``.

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


def _tls_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_imports(tree)
    http_module = any(v.split(".", 1)[0] in _HTTP_ROOTS for v in imports.values())
    for node in ast.walk(tree):
        if not _py_touches(f, node):
            continue
        found: tuple[ast.AST, str] | None = None
        weak = False
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in ("verify", "verify_ssl") and _py_is_const(kw.value, False):
                    if _py_http_call(node, imports):
                        found = (kw, f"{kw.arg}=False")
                elif kw.arg == "ssl" and _py_is_const(kw.value, False):
                    qual = _py_qual(node.func, imports) or ""
                    if qual.startswith("aiohttp") or (
                        isinstance(node.func, ast.Attribute) and node.func.attr in _HTTP_ATTRS
                    ):
                        found = (kw, "ssl=False")
                elif kw.arg == "cert_reqs":
                    v = kw.value
                    if (isinstance(v, ast.Attribute) and v.attr == "CERT_NONE") or _py_str(v) in (
                        "CERT_NONE",
                        "none",
                    ):
                        found = (kw, "cert_reqs=CERT_NONE")
        elif isinstance(node, ast.Attribute) and node.attr == "_create_unverified_context":
            found = (node, "ssl._create_unverified_context")
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            if isinstance(t, ast.Attribute):
                if t.attr == "check_hostname" and _py_is_const(node.value, False):
                    found = (node, "check_hostname = False")
                    weak = True
                elif (
                    t.attr == "verify_mode"
                    and isinstance(node.value, ast.Attribute)
                    and node.value.attr == "CERT_NONE"
                ):
                    found = (node, "verify_mode = CERT_NONE")
                elif t.attr == "verify" and _py_is_const(node.value, False):
                    receiver = (_py_dotted(t.value) or "").lower()
                    if http_module or any(w in receiver for w in ("session", "client", "http")):
                        found = (node, "verify = False")
        if found is None:
            continue
        at, evidence = found
        what = "Host name verification" if weak else "TLS certificate verification"
        hit = _py_hit(f, at, f"{what} is disabled ({evidence})", evidence, weak=weak)
        if hit is not None:
            yield hit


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
        re.compile(r"\brejectUnauthorized\s*:\s*false\b|\bstrictSSL\s*:\s*false\b"),
        "TLS certificate verification is disabled",
    ),
    _Pat(
        _JS,
        re.compile(
            r"\bprocess\.env(?:\.NODE_TLS_REJECT_UNAUTHORIZED|\[\s*[\"'`]NODE_TLS_REJECT_UNAUTHORIZED[\"'`]\s*\])\s*=\s*(?:[\"'`]0[\"'`]|0\b)"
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
)

_SHELL_TLS = re.compile(
    r"\bhttp\.sslVerify(?:=|\s+)false\b|\bGIT_SSL_NO_VERIFY=[\"']?(?:1|true)\b|"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED=[\"']?0\b|\bPYTHONHTTPSVERIFY=[\"']?0\b|"
    r"--insecure-skip-tls-verify(?:=true)?(?![=\w-])|\bstrict-ssl\s+false\b|--no-check-certificate\b",
    re.I,
)
_SHELL_LOCAL = re.compile(r"\blocalhost\b|\b127\.0\.0\.1\b|\[::1\]")
_SHELL_COMMAND = re.compile(r"(?<![\w./-])(curl|chmod|mkdir|install)(?=[ \t])")
_SHELL_END = re.compile(r"[;&|\n)`]")


def _shell_tokens(code: str, start: int) -> list[tuple[int, str]]:
    end = _SHELL_END.search(code, start)
    stop = end.start() if end else len(code)
    stop = min(stop, start + 1000)
    return [(m.start(), m.group(0)) for m in _SHELL_TOKEN.finditer(code, start, stop)]


_SHELL_TOKEN = re.compile(r"\S{1,400}")


def _tls_shell(f: _File) -> Iterator[Hit]:
    for stmt in f.statements():
        view = f.view(stmt)
        if _SHELL_LOCAL.search(view.text):
            continue
        m = _SHELL_TLS.search(view.text)
        if m and _code_start(view, m.start()):
            hit = f.stmt_hit(
                view, m.start(), "TLS certificate verification is disabled", m.group(0)
            )
            if hit is not None:
                yield hit
            continue
        for c in _SHELL_COMMAND.finditer(view.code):
            if c.group(1) != "curl":
                continue
            for pos, tok in _shell_tokens(view.code, c.end()):
                if tok == "--insecure" or re.fullmatch(r"-[A-Za-z]{0,12}k[A-Za-z]{0,12}", tok):
                    hit = f.stmt_hit(
                        view, pos, "curl skips TLS certificate verification", "curl --insecure"
                    )
                    if hit is not None:
                        yield hit
                    break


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
    call), aiohttp ``ssl=False``, ``cert_reqs=CERT_NONE``,
    ``ssl._create_unverified_context``, ``check_hostname = False``,
    ``verify_mode = CERT_NONE``, ``session.verify = False``. JS/TS:
    ``rejectUnauthorized: false``, ``strictSSL: false``,
    ``NODE_TLS_REJECT_UNAUTHORIZED = "0"``. Go: ``InsecureSkipVerify: true``.
    Java/Kotlin: ``NoopHostnameVerifier``, ``ALLOW_ALL_HOSTNAME_VERIFIER``,
    ``TrustAllStrategy``, ``InsecureTrustManagerFactory``, host name
    verifiers returning ``true``, empty ``checkServerTrusted``. Shell: ``curl
    -k``/``--insecure``, ``wget --no-check-certificate``, ``http.sslVerify
    false``, ``GIT_SSL_NO_VERIFY``, ``--insecure-skip-tls-verify``, npm
    ``strict-ssl false``.

    Ignores: ``verify=False`` on non-HTTP calls (``jwt.decode`` is the JWT
    rule's), ``ssl=False`` on database drivers (that disables TLS, not
    verification), shell commands aimed at ``localhost``/``127.0.0.1``,
    ``import`` lines, and ``urllib3.disable_warnings``.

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
    if f.lang == "shell":
        yield from _tls_shell(f)
        return
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _tls_python(f, tree)
            return
    yield from _scan(f, _TLS_PATS + _TLS_NEW)


# --- security/jwt-verification-disabled ----------------------------------------------------------


def _jwt_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "decode" or not _py_touches(f, node):
            continue
        receiver = (_py_dotted(node.func.value) or "").lower()
        if "jwt" not in receiver and "jws" not in receiver and "jose" not in receiver:
            continue
        evidence = None
        verify = _py_kw(node, "verify")
        options = _py_kw(node, "options")
        algorithms = _py_kw(node, "algorithms")
        if _py_is_const(verify, False):
            evidence = "verify=False"
        elif isinstance(options, ast.Dict):
            for k, v in zip(options.keys, options.values, strict=False):
                if k is not None and _py_str(k) == "verify_signature" and _py_is_const(v, False):
                    evidence = "verify_signature: False"
        if (
            evidence is None
            and isinstance(algorithms, (ast.List, ast.Tuple, ast.Set))
            and any((_py_str(e) or "").lower() == "none" for e in algorithms.elts)
        ):
            evidence = 'algorithms=["none"]'
        if evidence is None:
            continue
        hit = _py_hit(
            f, node, f"JWT accepted without verifying its signature ({evidence})", evidence
        )
        if hit is not None:
            yield hit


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
        _JS,
        re.compile(r"\b(?:jwt|jsonwebtoken|jws)\s*\.\s*verify\s*\("),
        "JWT verification allows the 'none' algorithm",
        requires=_ALG_NONE,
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
    yield from _scan(f, _JWT_PATS + _JWT_NEW)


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


def _py_mode(node: ast.AST | None, depth: int = 0) -> int | None:
    if node is None or depth > 8:
        return None
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
        left, right = _py_mode(node.left, depth + 1), _py_mode(node.right, depth + 1)
        if left is None or right is None:
            return None
        return left | right
    name = (
        node.attr
        if isinstance(node, ast.Attribute)
        else node.id
        if isinstance(node, ast.Name)
        else None
    )
    return _STAT_BITS.get(name) if name else None


def _ww_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_imports(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _py_touches(f, node):
            continue
        qual = _py_qual(node.func, imports) or ""
        if qual in ("os.chmod", "os.lchmod", "os.fchmod"):
            mode_node = _py_arg(node, 1, "mode")
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("chmod", "lchmod"):
            mode_node = _py_kw(node, "mode") or (node.args[-1] if node.args else None)
        else:
            continue
        mode = _py_mode(mode_node)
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
_MODE_NUMBER = re.compile(r"\A\s*(?:0[oO]([0-7]{1,6})|0([0-7]{1,6})|([1-9]\d{0,5}))\s*\Z")


def _text_mode(f: _File, view: _View, a: int, b: int) -> int | None:
    code = view.code[a:b]
    e = _expr(f, view, a, b)
    if e.strings:
        if e.rest.strip() == _S and re.fullmatch(r"0?[0-7]{3,4}", e.literal.strip()):
            return int(e.literal.strip(), 8)
        return None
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
        name = re.split(r"[.\s]", part)[-1] if part else ""
        if name in _STAT_BITS and re.fullmatch(r"[\w.]{1,64}", part):
            total |= _STAT_BITS[name]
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


def _ww_shell(f: _File) -> Iterator[Hit]:
    for stmt in f.statements():
        view = f.view(stmt)
        for c in _SHELL_COMMAND.finditer(view.code):
            command = c.group(1)
            if command == "curl":
                continue
            tokens = _shell_tokens(view.code, c.end())
            found: tuple[int, str] | None = None
            if command == "chmod":
                for pos, tok in tokens:
                    if tok.startswith("--") or re.fullmatch(r"-[Rvfch]{1,5}", tok):
                        continue
                    if _shell_mode_ww(tok):
                        found = (pos, tok)
                    break
            else:
                for i, (pos, tok) in enumerate(tokens):
                    value = None
                    if tok in ("-m", "-pm", "-mp", "-Dm") and i + 1 < len(tokens):
                        pos, value = tokens[i + 1]
                    elif tok.startswith("--mode="):
                        value = tok[7:]
                    elif re.fullmatch(r"-m[0-7]{3,4}", tok):
                        value = tok[2:]
                    if value is not None:
                        if _shell_mode_ww(value):
                            found = (pos, value)
                        break
            if found is not None:
                hit = f.stmt_hit(
                    view,
                    found[0],
                    f"{command} mode {found[1]} lets every user write",
                    f"{command} {found[1]}",
                )
                if hit is not None:
                    yield hit
                break


def _ww_text(f: _File) -> Iterator[Hit]:
    sink = _WW_SINKS.get(f.lang)
    if sink is None:
        return
    for stmt in f.statements():
        view = f.view(stmt)
        for m in sink.finditer(view.code):
            parsed = _call_args(f, view, m.end() - 1)
            if parsed is None:
                continue
            for a, b in reversed(parsed[1]):
                if f.lang in _NEW_LANGS:
                    named = re.match(r"\s*\w{1,16}\s*=(?![=>])", view.code[a:b])
                    if named:  # R: Sys.chmod(path, mode = "777")
                        a += named.end()
                mode = _text_mode(f, view, a, b)
                shown = None if mode is None else f"{mode:o}"
                if mode is None and f.lang == "ruby":  # FileUtils.chmod("a+w", path)
                    e = _expr(f, view, a, b)
                    symbolic = e.literal.strip()
                    if e.rest.strip() == _S and re.fullmatch(r"[ugoa+=\-rwxXst,]{2,16}", symbolic):
                        mode, shown = (0o002 if _shell_mode_ww(symbolic) else 0), symbolic
                if mode is None:
                    continue
                if _world_writable(mode):
                    hit = f.stmt_hit(
                        view,
                        m.start(),
                        f"chmod to {shown} lets every user write the file",
                        f"chmod {shown}",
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


_WW_NEW = (
    _Pat(
        _PERL,
        re.compile(r"(?<![\w$>:&])chmod\s*(?:\(\s*)?(0[0-7]{3,4}|0o[0-7]{3,4}|[1-9]\d{0,3})\b"),
        "chmod lets every user write the file",
        check=_mode_group_ww,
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
    modes); ``setWritable(true, false)``, ``PosixFilePermissions.fromString``
    with others-write and ``OTHERS_WRITE`` added to a set (Java/Kotlin); shell
    ``chmod`` with an octal or symbolic mode (``o+w``, ``a+w``, ``a=rwx``) and
    ``mkdir -m``/``install -m``.

    Ignores: modes with the sticky bit (``1777``: a shared ``/tmp``-style
    directory), creation modes the umask still applies to (``os.makedirs``,
    ``os.open``, ``os.WriteFile``, ``fs.mkdir``), ``chmod +w`` without a
    who-part (umask applies), quoted or variable modes, ``OTHERS_WRITE`` being
    removed or checked, and chmod inside workflow or Dockerfile scripts (the
    ``ci`` and ``docker`` packs).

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
    if f.lang == "shell":
        yield from _ww_shell(f)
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

    Ignores: ``zipfile`` (it strips ``..`` and absolute paths), receivers
    named like zip files in tar-using modules, and files that check the
    result (``HasPrefix``/``IsLocal``/``filepath.Rel`` in Go, ``normalize``
    or ``getCanonicalPath`` plus ``startsWith`` in Java, ``resolve`` plus
    ``startsWith`` in JS).

    New languages: ``Path.Combine``/``ExtractToFile`` with an entry's
    ``FullName`` (C#, unless the file checks ``GetFullPath`` plus
    ``StartsWith``), ``File.join`` with an entry's ``name`` (Ruby, unless
    ``expand_path`` plus ``start_with?``), the Java patterns in Scala and
    Groovy.
    """
    yield from _scan(_File(ctx), _ARCHIVE_PATS + _ARCHIVE_NEW)


# --- security/xss-sink ---------------------------------------------------------------------------

_SANITIZED = re.compile(
    r"\b(?:DOMPurify|sanitize\w{0,20}|escape\w{0,20}|purify|xss|encodeHTML|htmlEscape|textContent)\b",
    re.I,
)


def _xss_rhs(f: _File, view: _View, m: re.Match[str]) -> bool:
    rest = view.code[m.end() :]
    end = len(rest.rstrip().rstrip(";"))
    if _SANITIZED.search(view.text[m.end() : m.end() + end]):
        return False
    e = _expr(f, view, m.end(), m.end() + end)
    return _lkind(f, e) is not None


def _xss_arg(index: int) -> Callable[[_File, _View, re.Match[str]], bool]:
    def check(f: _File, view: _View, m: re.Match[str]) -> bool:
        parsed = _call_args(f, view, m.end() - 1)
        if parsed is None or len(parsed[1]) <= index:
            return False
        a, b = parsed[1][index]
        if _SANITIZED.search(view.text[a:b]) or (
            f.lang == "ruby" and _RUBY_ESCAPED.search(view.text[a:b])
        ):
            return False
        return _lkind(f, _expr(f, view, a, b)) is not None

    return check


def _xss_html_prop(f: _File, view: _View, m: re.Match[str]) -> bool:
    rest = view.code[m.end() : m.end() + 400]
    close = re.search(r"\}", rest)
    end = m.end() + (close.start() if close else len(rest))
    if _SANITIZED.search(view.text[m.end() : end]):
        return False
    return _kind(_expr(f, view, m.end(), end)) is not None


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


def _ruby_html_safe(f: _File, view: _View, m: re.Match[str]) -> bool:
    """``x.html_safe`` on a value that is not a plain literal and not escaped."""
    base = view.stmt.start
    before = view.code[: m.start()].rstrip()
    span = next((s for s in view.strings if s.end - base == len(before)), None)
    if span is not None:
        codes = f.interp_codes(span)
        return any(
            not _interp_safe(f, c) and not _RUBY_ESCAPED.search(c) and not _SANITIZED.search(c)
            for c in codes
        )
    if not before or before.endswith(("(", ",", "=")):
        return False
    return not (_RUBY_ESCAPED.search(view.text) or _SANITIZED.search(view.text))


def _php_echo_input(_f: _File, view: _View, m: re.Match[str]) -> bool:
    """Request input echoed in the statement without an escaping call."""
    text = _PHP_GUARD_CALL.sub(" ", view.text[m.end() :])
    return bool(_PHP_ECHO_INPUT.search(text)) and not _PHP_ESCAPED.search(text)


_XSS_NEW = (
    _Pat(
        _RUBY,
        re.compile(r"\.\s*html_safe\b(?!\?)"),
        "Value marked html_safe skips escaping",
        check=_ruby_html_safe,
    ),
    _Pat(
        _RUBY,
        re.compile(r"(?<![\w.:@$])raw\s*\("),
        "Value rendered raw skips escaping",
        check=_xss_arg(0),
    ),
    _Pat(
        _PHP,
        re.compile(r"<\?=|(?<![\w$>:\\])(?:echo|print)\b|(?<![\w$>:\\])printf\s*\("),
        "Request input echoed into the page without escaping",
        view="text",
        check=_php_echo_input,
    ),
    _Pat(
        _CS,
        re.compile(
            r"\b[Hh]tml\s*\.\s*Raw\s*\(|\bnew\s+(?:HtmlString|MvcHtmlString)\s*\(|"
            r"\bMvcHtmlString\s*\.\s*Create\s*\("
        ),
        "Value rendered as raw HTML skips encoding",
        check=_xss_arg(0),
    ),
    _Pat(
        _ELIXIR,
        re.compile(r"(?:\bPhoenix\.HTML\.|(?<![\w.:]))raw\s*\("),
        "Value rendered raw skips escaping",
        check=_xss_arg(0),
    ),
)

_XSS_PATS = (
    _Pat(
        _JS,
        re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)"),
        "HTML built from a value is written to the DOM",
        check=_xss_rhs,
    ),
    _Pat(
        _JS,
        re.compile(r"\.\s*insertAdjacentHTML\s*\("),
        "HTML built from a value is written to the DOM",
        check=_xss_arg(1),
    ),
    _Pat(
        _JS,
        re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
        "HTML built from a value is written to the document",
        check=_xss_arg(0),
    ),
    _Pat(
        _JS,
        re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:"),
        "Raw HTML rendered from a value",
        check=_xss_html_prop,
    ),
    _Pat(
        _JS,
        re.compile(r"(?:\$|\bjQuery)\s*\([^;]{0,200}?\)\s*\.\s*html\s*\("),
        "HTML built from a value is written to the DOM",
        check=_xss_arg(0),
    ),
    _Pat(
        _PY,
        re.compile(
            r"(?<![\w.])(?:mark_safe|Markup|SafeString|SafeText)\s*\(|\bmarkupsafe\.Markup\s*\("
        ),
        "Value marked safe HTML skips escaping",
        check=_xss_arg(0),
    ),
    _Pat(
        _GO,
        re.compile(r"\btemplate\.(?:HTML|JS|HTMLAttr|JSStr|CSS|URL|Srcset)\s*\("),
        "Value converted to trusted template content skips escaping",
        check=_xss_arg(0),
    ),
)
_TEMPLATE_RAW = re.compile(r"\bv-html\s*=|\{@html\s")


@rule(
    id="security/xss-sink",
    severity="warning",
    title="Value written as raw HTML",
    languages=_PY | _JS | _GO | _CS | _PHP | _RUBY | _ELIXIR,
    rationale=(
        "HTML built from data and inserted without escaping lets that data run script "
        "in the page (XSS)."
    ),
    hint="Insert text (textContent, template escaping) or sanitize the HTML first.",
    tags={"security", "cwe-79"},
)
def xss_sink(ctx: FileContext) -> Iterator[Hit]:
    """Raw-HTML sinks that receive a non-literal value.

    JS/TS: ``innerHTML``/``outerHTML`` assignments, ``insertAdjacentHTML``,
    ``document.write``, React ``dangerouslySetInnerHTML``, jQuery ``.html(x)``,
    Vue ``v-html`` and Svelte ``{@html}`` in single-file components. Python:
    ``mark_safe``, ``Markup``, ``SafeString``. Go: ``template.HTML``/``JS``/
    ``URL`` conversions.

    Ignores: literal markup and constants, values passed through a
    sanitizer or escaper (DOMPurify, ``sanitize*``, ``escape*``),
    ``format_html``, and Java/Kotlin (server templates are not read).

    New languages: ``html_safe`` on a built or variable value and ``raw(x)``
    (Ruby, unless Rails escaping helpers are applied); ``echo``/``print``/
    ``<?=`` of ``$_GET``/``$_POST``/``$_REQUEST``/``$_COOKIE`` or
    client-controlled ``$_SERVER`` keys without ``htmlspecialchars``,
    ``esc_html`` and the like (PHP); ``Html.Raw``, ``HtmlString`` and
    ``MvcHtmlString`` (C#); Phoenix ``raw`` (Elixir). Template files
    (``.erb``, ``.cshtml``, ``.heex``) are not read.
    """
    f = _File(ctx)
    yield from _scan(f, _XSS_PATS + _XSS_NEW)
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
        re.compile(r"@\s*csrf_exempt\b|@\s*csrf\s*\.\s*exempt\b|\bcsrf\s*\.\s*exempt\s*\("),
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

    Django ``@csrf_exempt``, Flask-WTF ``@csrf.exempt`` and
    ``WTF_CSRF_ENABLED = False``; Spring Security ``csrf().disable()``,
    ``csrf(AbstractHttpConfigurer::disable)``, ``csrf { disable() }``;
    SvelteKit ``checkOrigin: false`` and ``csrf: false`` options; gorilla
    ``csrf.UnsafeSkipCheck``.

    Ignores: removed middleware (removals are not read), framework defaults,
    and ``CSRF_COOKIE_*`` settings (``insecure-cookie``).

    New languages: Rails ``skip_before_action :verify_authenticity_token``,
    ``skip_forgery_protection`` and ``allow_forgery_protection = false``
    outside development and test settings (Ruby); Symfony ``csrf_protection
    => false``, Laravel ``withoutMiddleware(VerifyCsrfToken::class)`` and
    ``$except = ['*']`` (PHP); ``[IgnoreAntiforgeryToken]`` and
    ``DisableAntiforgery()`` (C#); the Spring patterns in Scala and Groovy.
    """
    yield from _scan(_File(ctx), _CSRF_PATS + _CSRF_NEW)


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
        re.compile(r"\b(?:secure|httpOnly|httponly)\s*:\s*false\b"),
        "Cookie set without Secure or HttpOnly",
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
    without concrete origins (Java, Kotlin, Scala, Groovy). Global switches: Django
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
)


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
    languages=_PY | _GO | _JVM_ALL | _CS | _PHP | _RUBY | _ELIXIR,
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
    True``. Go: ``gin.SetMode(gin.DebugMode)`` and the ``net/http/pprof``
    side-effect import. Java/Kotlin: ``@EnableWebSecurity(debug = true)``.

    Ignores: paths for development, local, test or example settings,
    ``asyncio.run(..., debug=True)``, debug flags read from the environment,
    ``DEBUG`` inside functions or classes, and JS/TS (no common
    framework-level switch).

    New languages: ``ini_set('display_errors', '1')``, ``WP_DEBUG`` and
    Laravel ``'debug' => true`` in ``config/app.php`` (PHP);
    ``consider_all_requests_local = true`` (Ruby);
    ``UseDeveloperExceptionPage()`` in a file without an
    ``IsDevelopment()`` check (C#); Phoenix ``debug_errors: true`` (Elixir);
    the Spring pattern in Scala and Groovy. Development, test and example
    paths (``config/dev.exs``, ``development.rb``) are skipped.
    """
    yield from _scan(_File(ctx), _DEBUG_PATS + _DEBUG_NEW)


# --- security/weak-hash --------------------------------------------------------------------------

_WEAK_HASH = {
    "python": re.compile(
        r"\bhashlib\s*\.\s*(md5|sha1)\s*\(|\bhashlib\s*\.\s*new\s*\(\s*[\"'](md5|sha1)[\"']|\b(MD5|SHA)\s*\.\s*new\s*\("
    ),
    "javascript": re.compile(
        r"\bcreateHash\s*\(\s*[\"'`](md5|sha1)[\"'`]|\bCryptoJS\s*\.\s*(MD5|SHA1)\s*\(|(?<![\w$.])(md5|sha1)\s*\("
    ),
    "go": re.compile(r"\b(md5|sha1)\s*\.\s*(?:New|Sum)\s*\("),
    "java": re.compile(
        r"\bMessageDigest\s*\.\s*getInstance\s*\(\s*\"(MD5|SHA-?1)\"|\bDigestUtils\s*\.\s*(md5|sha1)(?:Hex)?\s*\(|\bHashing\s*\.\s*(md5|sha1)\s*\("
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
    """MD5/SHA-1 whose statement or enclosing function names a secret.

    A secret name contains password, passwd, passphrase, secret, token,
    nonce, salt, otp, signature/sign, credential, session, csrf, jwt, or an
    api/secret/private/signing key (camelCase and snake_case split into
    words).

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
        algo = next(g for g in m.groups() if g).lower().replace("-", "")
        algo = "sha1" if algo in ("sha", "sha1") else algo
        hit = f.stmt_hit(
            view,
            m.start(),
            f"{algo.upper()} used for a {named}",
            f"{algo} for a secret",
        )
        if hit is not None:
            yield hit


# --- security/insecure-random --------------------------------------------------------------------

_RANDOM = {
    "python": re.compile(
        r"\brandom\s*\.\s*(?:random|randint|randrange|choice|choices|sample|getrandbits|randbytes|uniform|shuffle)\s*\("
    ),
    "javascript": re.compile(r"\bMath\s*\.\s*random\s*\("),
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

    Generators: Python ``random.*`` module functions, ``Math.random``, Go
    ``math/rand`` (by its import name), ``java.util.Random``,
    ``ThreadLocalRandom``, ``RandomStringUtils``, Kotlin ``Random`` and
    ``.random()``. Secret names as in ``weak-hash`` (token, password, key,
    nonce, session, otp, salt, ...).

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
    sink = _go_random(f) if f.lang == "go" else _RANDOM[f.lang]
    if sink is None:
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
_REQUEST_SOURCES = {
    "python": re.compile(
        r"\brequest\s*\.\s*(?:args|form|values|GET|POST|query_params|path_params|files|json|cookies|data|match_info)\b"
    ),
    "javascript": re.compile(
        r"\breq(?:uest)?\s*\.\s*(?:params|query|body|files?|cookies)\b|\bctx\s*\.\s*(?:params|query|request\s*\.\s*body)\b"
    ),
    "go": re.compile(
        r"\br\s*\.\s*(?:URL\s*\.\s*Query\s*\(\s*\)\s*\.\s*Get|FormValue|PostFormValue|PathValue)\s*\(|\bmux\s*\.\s*Vars\s*\(|\bc\s*\.\s*(?:Param|Query|PostForm|DefaultQuery|Params\s*\.\s*ByName)\s*\(|\bchi\s*\.\s*URLParam\s*\("
    ),
    "java": re.compile(
        r"\b\w{1,32}\s*\.\s*(?:getParameter|getHeader|getPathInfo|getQueryString)\s*\(|\bcall\s*\.\s*(?:parameters|request\s*\.\s*queryParameters)\s*\["
    ),
}
_REQUEST_SOURCES["typescript"] = _REQUEST_SOURCES["javascript"]
_REQUEST_SOURCES["kotlin"] = _REQUEST_SOURCES["java"]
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
_PATH_SAFE = re.compile(
    r"\b(?:secure_filename|basename|safe_join|send_from_directory|filepath\s*\.\s*Base|path\s*\.\s*Base|getFileName|FilenameUtils\s*\.\s*getName|sanitize\w{0,16})\b|\broot\s*:"
)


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
    ``files``..., Express/Koa ``req.params``/``query``/``body``, Go
    ``r.URL.Query().Get``/``FormValue``/``PathValue``/``mux.Vars``/gin
    ``c.Param``, servlet ``getParameter``/``getPathInfo`` and Ktor
    ``call.parameters``. Sinks: ``open``/``send_file``/``Path``/
    ``os.path.join``, ``res.sendFile``/``fs.*``/``path.join``, ``os.Open``/
    ``ReadFile``/``http.ServeFile``/``filepath.Join``, ``new File``/
    ``Paths.get``/``Files.*``.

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
    sink, source = _PATH_SINKS[f.lang], _REQUEST_SOURCES[f.lang]
    new = f.lang in _NEW_LANGS
    for stmt, env in _walk(f):
        if not f.touched(stmt):
            continue
        view = f.view(stmt)
        for m in sink.finditer(view.code):
            parsed = _call_args(f, view, m.end() - 1)
            if parsed is None:
                continue
            close = parsed[0]
            inside = view.code[m.end() : close]
            if _PATH_SAFE.search(inside) or (new and _PATH_SAFE_NEW.search(inside)):
                continue
            extra: list[tuple[int, int]] = []
            via = source.search(inside)
            if via is None:
                for name in set(_WORD.findall(inside)):
                    pieces = env.lookup(name)
                    if not pieces:
                        continue
                    texts = [f.view(p.stmt).code[p.start : p.end] for p in pieces]
                    if any(source.search(t) for t in texts) and not any(
                        _PATH_SAFE.search(t) or (new and _PATH_SAFE_NEW.search(t)) for t in texts
                    ):
                        via = True  # type: ignore[assignment]
                        extra = [(p.stmt.start_line, p.stmt.end_line) for p in pieces]
                        break
            if via is None:
                continue
            ranges = [(stmt.start_line, stmt.end_line), *extra]
            hit = f.hit(
                stmt.start + m.start(),
                ranges,
                "Request value used as a file path",
                m.group(0).rstrip("( "),
            )
            if hit is not None:
                yield hit
            break
