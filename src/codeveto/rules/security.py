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
import re
import warnings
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

    def content(self, span: StringSpan) -> str:
        """A string's literal content with its interpolations blanked."""
        text = self.source[span.content_start : span.content_end]
        if not span.interpolations:
            return text
        chars = list(text)
        for interp in span.interpolations:
            for i in range(
                max(interp.start, span.content_start), min(interp.end, span.content_end)
            ):
                chars[i - span.content_start] = " "
        return "".join(chars)

    def interp_codes(self, span: StringSpan) -> list[str]:
        return [self.source[i.start : i.end] for i in span.interpolations]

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
    r"[A-Za-z_$][\w$]{0,63}|func\s*\([^()]{0,400}\)\s*(?:\([^()]{0,400}\))?)"
    r"\s*(?::\s*[^(){};=]{1,80}?\s*)?(?:=>|->)?\s*[^(){};=]{0,80}|"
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
        if f.lang in _JS and span.kind == "template" and (before.isalnum() or before in "_$)]"):
            parts.append(_T)
        elif any(not _safe_interp(c) for c in f.interp_codes(span)):
            parts.append(_I)
            cursor = span.content_start
            for interp in span.interpolations:
                seen += f.source[cursor : interp.start]
                cursor = interp.end
                if not _safe_interp(f.source[interp.start : interp.end]):
                    contexts.append(_context(seen))
            seen += f.source[cursor : span.content_end]
        else:
            parts.append(_S)
        if not span.interpolations or parts[-1] != _I:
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


def _arg_key(text: str) -> str:
    """A sink argument as evidence: whitespace collapsed, secret-looking runs hashed, bounded.

    Evidence is a finding's identity for the introduced-only filter, so a
    changed argument reports again while re-indenting does not. Long runs
    holding letters and digits (tokens, keys) are replaced by a short hash
    so no secret reaches the evidence, and a long argument is cut at a space
    (never inside a word) with a hash of the whole.
    """
    text = " ".join(text.split())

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
_C_DECL = re.compile(r"\A\s*(?:let|var|String|string)\s+([A-Za-z_$][\w$]{0,63})\s*;?\s*\Z")
_PY_ASSIGN = re.compile(r"\A\s*([A-Za-z_]\w{0,63})\s*(?::[^=\n]{1,80}?)?(\+=|=)(?!=)")
_CONTROL = re.compile(
    r"\A\s*(?:\}\s*)?(?:if|for|while|switch|catch|else|do|try|synchronized|with|return|when)\b"
)
_FUNC_HEAD = re.compile(
    r"\b(?:function|func|fun)\b|=>\s*\{\s*\Z|\)\s*(?::\s*[\w$.<>\[\]?, ]{1,80})?\s*"
    r"(?:throws\s+[\w$., ]{1,200})?\{\s*\Z"
)
_WORD = re.compile(r"[A-Za-z_$][\w$]{0,127}")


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
    pattern: list[str] | None = None  # names of a destructuring pattern split over statements
    for stmt in f.ctx.statements():
        yield stmt, env
        code = stmt.masked
        closing = None
        if pattern is not None:
            closing = _DESTRUCTURE_END.match(code)
            if closing is None:
                pattern.extend(_pattern_names(code)[:64])
                pattern = pattern if len(pattern) < 256 else None
        m = _C_ASSIGN.match(code)
        if m and not _CONTROL.match(code):
            end = len(code.rstrip().rstrip(";"))
            piece = _Piece(stmt, m.end(), max(end, m.end()))
            declared = code.lstrip().split(None, 1)[0] in ("const", "let", "var", "val", "final")
            env.bind(m.group(1), piece, m.group(2) == "+=", declared or m.group(2) == ":=")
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
        if delta > 0 and _FUNC_HEAD.search(code) and not _CONTROL.match(code):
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


def _py_tree(f: _File) -> ast.Module | None:
    """The new side's AST with Git's line numbers, or ``None`` when it does not parse.

    Python reads a lone CR as a line break, Git does not: in a file holding
    one, the AST is parsed again and every position mapped back to Git's
    lines, so code after a lone CR (hidden in a comment) is still read.
    """
    tree = f.ctx.python_ast
    if tree is None or f.source.count("\r") == f.source.count("\r\n"):
        return tree
    cached = f.__dict__.get("_lone_cr_tree", False)
    if cached is False:
        cached = _py_reparse_lone_cr(f.source)
        f.__dict__["_lone_cr_tree"] = cached
    return cached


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


def _py_star_imports(tree: ast.Module) -> tuple[str, ...]:
    """Modules imported with ``from m import *``, in order."""
    return tuple(
        node.module
        for node in ast.walk(tree)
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


def _py_params(scope: ast.AST) -> set[str]:
    args = getattr(scope, "args", None)
    if not isinstance(args, ast.arguments):
        return set()
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names.update(a.arg for a in (args.vararg, args.kwarg) if a is not None)
    return names


def _py_scoped_calls(tree: ast.Module) -> Iterator[tuple[ast.Call, _PyEnv]]:
    """Every call with the simple-name bindings made before it in its scope.

    A scope is the module, a function, a lambda or a class body. Assignments
    are read in source order (branches are not told apart); ``x += y`` adds
    ``y`` to ``x``'s values; any other binding of a name (loop targets,
    ``with ... as``, tuple unpacking) forgets it. A function, lambda or class
    body also sees the module's bindings (their final values) for every name
    it does not bind itself, as Python resolves globals.
    """
    pending: list[ast.AST] = [tree]
    module: _PyEnv = {}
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
        env: _PyEnv = {} if scope is tree else {k: v for k, v in module.items() if k not in local}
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
        if scope is tree:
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


def _sql_expr_kind(e: _Expr) -> tuple[str, bool] | None:
    """``(kind, structural_only)`` when ``e`` is SQL built from non-literal values."""
    kind = _kind(e)
    if kind not in _BUILT or not _sql_shaped(e.literal):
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


def _sql_text(f: _File) -> Iterator[Hit]:
    sink = _SQL_SINKS[f.lang]
    fragment = _SQL_FRAGMENT_SINKS.get(f.lang)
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
            group = 1 if m.group(1) else 2
            name = m.group(group)
            parsed = _call_args(f, view, m.end() - 1, strict=touched)
            if parsed is None:
                continue
            found = None
            for a, b in parsed[1]:
                found = _sql_arg(f, view, env, a, b, fragment=is_fragment)
                if found is not None:
                    break
            if found is None:
                continue
            kind, structural, arg, pieces = found
            extra = [(p.stmt.start_line, p.stmt.end_line) for p in pieces]
            hit = _sql_hit(
                f,
                stmt.start + m.start(group),
                [(stmt.start_line, stmt.end_line), *extra],
                name,
                kind,
                structural,
                arg,
            )
            if hit is not None:
                yield hit


def _sql_arg(
    f: _File, view: _View, env: _Env, a: int, b: int, *, fragment: bool
) -> tuple[str, bool, str, list[_Piece]] | None:
    """``(kind, structural, argument text, bindings)`` of one argument of a SQL sink."""
    e = _expr(f, view, a, b)
    arg = view.text[a:b]
    classify = _sql_fragment_kind if fragment else _sql_expr_kind
    found = classify(e)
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
    if not pieces:
        return None
    if fragment:
        exprs = _binding_exprs(f, pieces)
        kinds = [k for k in map(_sql_fragment_kind, exprs) if k is not None]
        found = (f"{kinds[0][0]} via a variable", False) if kinds else None
    else:
        found = _sql_binding_kind(f, pieces)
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


def _sql_binding_kind(f: _File, pieces: list[_Piece]) -> tuple[str, bool] | None:
    exprs = _binding_exprs(f, pieces)
    found = [k for k in map(_sql_expr_kind, exprs) if k is not None]
    if found:
        return f"{found[0][0]} via a variable", all(ident for _, ident in found)
    if any(_sql_shaped(e.literal) for e in exprs):
        added = [e for e in exprs[1:] if _kind(e) in _BUILT]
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
    for call, env in _py_scoped_calls(tree):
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
    languages=_CODE,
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
    imports = _py_imports(tree)
    stars = _py_star_imports(tree)
    runner = any(q.split(".", 1)[0] in ("fabric", "invoke") for q in imports.values())
    for call, env in _py_scoped_calls(tree):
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


@rule(
    id="security/shell-injection",
    severity="error",
    title="Shell command built from non-literal values",
    languages=_CODE,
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
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _shell_python(f, tree)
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
    imports = _py_imports(tree)
    shadowed = _py_shadowed(tree, _PY_EVAL)
    for call, env in _py_scoped_calls(tree):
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


@rule(
    id="security/eval",
    severity="error",
    title="eval of a non-literal value",
    languages=_PY | _JS,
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
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _eval_python(f, tree)
            return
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
        _JVM,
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


@rule(
    id="security/unsafe-deserialization",
    severity="error",
    title="Unsafe deserialization",
    languages=_CODE,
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
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _deser_python(f, tree)
            return
    yield from _scan(f, _DESER_PATS + _WEAK_DESER_PATS)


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
        _JVM,
        re.compile(
            r"\bNoopHostnameVerifier\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bTrustAllStrategy\b|\bInsecureTrustManagerFactory\s*\.\s*INSTANCE\b"
        ),
        "TLS certificate or host name verification is disabled",
        check=_not_import,
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s*(?:\(\s*)?(?:\(\s*\w+\s*,\s*\w+\s*\)\s*->|\{\s*_?\w*\s*,\s*_?\w*\s*->)\s*(?:\{\s*return\s+)?true\b"
        ),
        "Host name verification accepts every host",
    ),
    _Pat(
        _JVM,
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


@rule(
    id="security/tls-verification-disabled",
    severity="error",
    title="TLS certificate verification disabled",
    languages=_CODE | _SHELL,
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
    yield from _scan(f, _TLS_PATS)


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


def _jwt_python(f: _File, tree: ast.Module) -> Iterator[Hit]:
    imports = _py_imports(tree)
    for node, env in _py_scoped_calls(tree):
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
        _JVM,
        re.compile(
            r"\.\s*(?:parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims|parseUnsecuredContent)\s*\(|\.\s*unsecured\s*\(\s*\)|\bAlgorithm\s*\.\s*none\s*\(\s*\)"
        ),
        "Unsigned JWT accepted",
    ),
)


@rule(
    id="security/jwt-verification-disabled",
    severity="error",
    title="JWT signature verification disabled",
    languages=_CODE,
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
    """
    f = _File(ctx)
    if f.lang == "python":
        tree = _py_tree(f)
        if tree is not None:
            yield from _jwt_python(f, tree)
            return
    if f.lang in _JS:
        yield from _jwt_js(f)
    yield from _scan(f, _JWT_PATS)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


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
        _JVM,
        re.compile(r"\.\s*setWritable\s*\(\s*true\s*,\s*false\s*\)"),
        "File made writable by every user",
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\bPosixFilePermissions\s*\.\s*fromString\s*\(\s*\"[r-][w-][xsS-][r-][w-][xsS-][r-]w[x-]\"\s*\)"
        ),
        "Permissions let every user write the file",
        view="text",
    ),
    _Pat(
        _JVM,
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
                mode = _text_mode(f, view, a, b)
                if mode is None:
                    continue
                if _world_writable(mode):
                    hit = f.stmt_hit(
                        view,
                        m.start(),
                        f"chmod to {mode:o} lets every user write the file",
                        f"chmod {mode:o}",
                    )
                    if hit is not None:
                        yield hit
                break


@rule(
    id="security/world-writable",
    severity="error",
    title="File or directory made world-writable",
    languages=_CODE | _SHELL,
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
    yield from _scan(f, _WW_JVM)
    if f.incomplete:
        raise PartialCoverage("a call too long to read whole")


# --- security/archive-extraction -----------------------------------------------------------------


def _archive_unguarded(f: _File, _view: _View, _m: re.Match[str]) -> bool:
    src = f.source
    if f.lang == "go":
        return not any(s in src for s in ("HasPrefix(", "IsLocal(", "filepath.Rel(", "securejoin"))
    if f.lang in _JVM:
        return not (
            "startsWith(" in src
            and any(
                s in src
                for s in ("normalize()", "canonicalPath", "getCanonicalPath(", "toRealPath(")
            )
        )
    if f.lang in _JS:
        return not (
            "startsWith(" in src
            and any(s in src for s in ("path.resolve(", "path.normalize(", "resolve("))
        )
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
        _JVM,
        re.compile(
            r"(?:\bnew\s+File(?:OutputStream)?\s*\(|(?<![\w.])File\s*\(|\bPaths\s*\.\s*get\s*\(|\bPath\s*\.\s*of\s*\(|\.\s*resolve\s*\()[^;]{0,300}?(?:\.\s*getName\s*\(\s*\)|\b\w{0,24}[eE]ntry\s*\.\s*name\b)"
        ),
        "Archive entry name used as a path without a containment check (zip slip)",
        file_has=("ZipEntry", "ArchiveEntry", "JarEntry", "ZipInputStream", "ZipFile"),
        check=_archive_unguarded,
    ),
)


@rule(
    id="security/archive-extraction",
    severity="warning",
    title="Archive extracted without path checks",
    languages=_CODE,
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
    """
    yield from _scan(_File(ctx), _ARCHIVE_PATS)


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
    e = _expr(f, view, a, b)
    kind = _kind(e)
    if kind is None:
        return None
    if kind != "variable":
        return a, b, []
    pieces = env.lookup(e.rest.strip()) or []
    if pieces:
        texts = [f.view(p.stmt).text[p.start : p.end] for p in pieces]
        if any(_SANITIZED.search(t) for t in texts):
            return None
        if all(_kind(x) is None for x in _binding_exprs(f, pieces)):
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
        _xss_whole,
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
                for local, qual in _py_imports(tree).items()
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
    )
    if not pats:
        return
    for stmt, env in _walk(f):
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
    languages=_PY | _JS | _GO | _JVM,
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
    """
    f = _File(ctx)
    yield from _xss_scan(f, _XSS_PATS + _xss_trusted(f))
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
        _JVM,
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
        _JVM,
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


@rule(
    id="security/csrf-disabled",
    severity="warning",
    title="CSRF protection disabled",
    languages=_CODE,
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
    """
    yield from _scan(_File(ctx), _CSRF_PATS)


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
        _JVM,
        re.compile(
            r"\.\s*(?:setSecure|setHttpOnly|secure|httpOnly)\s*\(\s*false\s*\)|\b(?:isSecure|isHttpOnly)\s*=\s*false\b"
        ),
        "Cookie set without Secure or HttpOnly",
        requires=_COOKIE_CONTEXT,
    ),
)


@rule(
    id="security/insecure-cookie",
    severity="warning",
    title="Cookie without Secure or HttpOnly",
    languages=_CODE,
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
    """
    yield from _scan(_File(ctx), _COOKIE_PATS)


# --- security/permissive-cors --------------------------------------------------------------------

_CREDENTIALS = re.compile(
    r"\b(?:credentials\s*:\s*true|supports_credentials\s*=\s*True|allow_credentials\s*=\s*True|AllowCredentials\s*:\s*true|allowCredentials\s*\(\s*true\s*\)|allowCredentials\s*=\s*\"true\"|allowCredentials\s*=\s*true)\b"
)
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
            r"\borigin\s*:\s*(?:true|[\"'`]\*[\"'`]|\(\s*\w{0,32}\s*,\s*(\w{1,32})\s*\)\s*=>\s*\1\s*\(\s*null\s*,\s*true\s*\))"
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
        _JVM,
        re.compile(r"\ballowedOrigin(?:Pattern)?s\s*\(\s*\"\*\"\s*\)"),
        "CORS allows every origin with credentials",
        view="text",
        requires=_CREDENTIALS,
    ),
    _Pat(
        _JVM,
        re.compile(r"@\s*CrossOrigin\b"),
        "CORS allows every origin with credentials",
        requires=re.compile(r"allowCredentials\s*=\s*\"true\""),
        unless=re.compile(r"\b(?:origins|value|originPatterns)\s*=\s*(?:\{\s*)?\"(?!\*)"),
    ),
    _Pat(
        _JVM,
        re.compile(
            r"\.\s*(?:setHeader|addHeader)\s*\(\s*\"Access-Control-Allow-Origin\"\s*,\s*\w{1,32}\s*\.\s*getHeader\s*\(\s*\"Origin\"\s*\)",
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
    languages=_CODE,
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
    ``allow_credentials=True``, rs/cors, Spring ``allowedOrigins("*")`` and
    ``@CrossOrigin(allowCredentials = "true")``. Global switches: Django
    ``CORS_ALLOW_ALL_ORIGINS = True``, gin ``AllowAllOrigins: true``.

    Ignores: a plain ``*`` without credentials (public APIs and assets),
    explicit origin lists, and header pairs set in separate statements.
    """
    yield from _scan(_File(ctx), _CORS_PATS)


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
        _JVM,
        re.compile(r"@\s*EnableWebSecurity\s*\(\s*debug\s*=\s*true\s*\)"),
        "Spring Security debug mode logs requests and security details",
    ),
)


@rule(
    id="security/debug-enabled",
    severity="warning",
    title="Debug mode enabled",
    languages=_PY | _GO | _JVM,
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
    """
    yield from _scan(_File(ctx), _DEBUG_PATS)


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


@rule(
    id="security/weak-hash",
    severity="warning",
    title="MD5 or SHA-1 used for a secret",
    languages=_CODE,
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
    languages=_CODE,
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
_TMP_PATH = re.compile(r"\A(?:/var)?/tmp(?:/|\Z)")
_MKTEMP = re.compile(r"\btempfile\s*\.\s*mktemp\s*\(|(?<![\w.])(?<!def )mktemp\s*\(")


@rule(
    id="security/insecure-tempfile",
    severity="warning",
    title="Predictable temporary file",
    languages=_CODE,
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
    if source is None:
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
    r"\A\s*(?:fmt\s*\.\s*Sprintf\s*\(|String\s*\.\s*format\s*\(|new\s+URL\s*\(|URL\s*\(|\()?\s*\Z"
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
    languages=_CODE,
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
    """
    f = _File(ctx)
    sink = _path_sink(f)
    flows = _request_flow(f, _call_sinks(((sink, _all_args),)), sink, safe=_PATH_SAFE, heads=False)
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
