"""PHP pack (SPEC 6.1, 6.5): language bug patterns.

PHP code is only what sits inside ``<?php ... ?>`` and ``<?= ... ?>``; the
lexer blanks the markup around it in ``masked_code``, so HTML, templates and
text outside the code regions never match. Every rule reads masked code
(strings and comments blanked, interpolations kept), so a call that is only
mentioned in a string, a docblock or a comment is not reported. Rules that
need a literal's text (a ``preg_replace`` pattern, a ``$_SERVER`` key) read
it from the original text at the same offsets.

A name preceded by ``->``, ``?->``, ``::``, ``$`` or ``function`` is a
method, a property, a variable or a declaration, not a call of the global
function, and is never reported.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, rule
from codeveto.statements import Statement

# A global function name: not a method, static call, variable or property.
_NOT_MEMBER = r"(?<![\w$>:\\])\\?"
_DECLARED = re.compile(r"(?:function|fn|new)[ \t]{1,50}&?[ \t]{0,50}\\?$", re.IGNORECASE)

_PREG = re.compile(_NOT_MEMBER + r"(preg_replace|preg_filter)[ \t\r\n]{0,200}\(", re.IGNORECASE)
_EXTRACT = re.compile(_NOT_MEMBER + r"extract[ \t\r\n]{0,200}\(", re.IGNORECASE)
_INCLUDE = re.compile(r"(?<![\w$>:\\])(?:include|require)(?:_once)?\b", re.IGNORECASE)
_MYSQL = re.compile(_NOT_MEMBER + r"(mysql_[a-z_]{1,40})[ \t]{0,50}\(", re.IGNORECASE)
_DEBUG = re.compile(_NOT_MEMBER + r"(var_dump|print_r|dd|dump)[ \t]{0,50}\(", re.IGNORECASE)
_SUPPRESS = re.compile(
    r"(?<![\w@)\]$'\"])@[ \t]{0,20}"
    r"(\\?[A-Za-z_][\w\\]{0,200}|\$[A-Za-z_]\w{0,100}[ \t]{0,20}(?:\??->|::)[ \t]{0,20}"
    r"[A-Za-z_]\w{0,100}|[A-Za-z_][\w\\]{0,200}[ \t]{0,20}::[ \t]{0,20}[A-Za-z_]\w{0,100})"
    r"[ \t]{0,20}\("
)

# Request input: everything a client controls directly.
_INPUT = re.compile(r"\$(?:_(?:GET|POST|REQUEST|COOKIE|FILES)|HTTP_(?:GET|POST|COOKIE)_VARS)\b")
_SERVER = re.compile(r"\$_SERVER\b")
_SERVER_KEY = re.compile(r"\$_SERVER[ \t]{0,20}\[[ \t]{0,20}['\"]([A-Za-z_]{1,60})['\"]")
_SERVER_INPUT = frozenset(
    {"REQUEST_URI", "QUERY_STRING", "PATH_INFO", "ORIG_PATH_INFO", "PATH_TRANSLATED", "PHP_SELF"}
)
_GUARD = re.compile(r"(?:isset|empty|array_key_exists|is_array)[ \t]{0,20}\([^()]{0,200}$", re.I)
_TRUE = re.compile(r"(?:true|1)[ \t\r\n]{0,50}$", re.IGNORECASE)
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_MODS = re.compile(r"[A-Za-z]{0,20}")


def _masked_lines(ctx: FileContext) -> Iterator[tuple[int, str]]:
    """``(line, masked text)`` of each added line."""
    masked = ctx.masked_code
    if not masked:
        return
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, masked[start : end if end >= 0 else len(masked)]


def _declared(before: str) -> bool:
    """Does the text before a name make it a declaration (``function name``)?"""
    return _DECLARED.search(before[-120:]) is not None


def _touched(ctx: FileContext, stmt: Statement) -> bool:
    added = ctx.added_lines
    return any(n in added for n in range(stmt.start_line, stmt.end_line + 1))


def _call_args(masked: str, open_at: int) -> tuple[int, int, list[int]]:
    """Range of the arguments after the ``(`` at ``open_at`` and its top-level commas.

    The end is the closing parenthesis, or the end of ``masked`` when the call
    is cut off (a truncated statement).
    """
    depth = 0
    commas: list[int] = []
    for i in range(open_at, len(masked)):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return open_at + 1, i, commas
        elif c == "," and depth == 1:
            commas.append(i)
    return open_at + 1, len(masked), commas


def _hit(stmt: Statement, offset: int, evidence: str) -> Hit:
    return Hit(
        stmt.line_of(offset),
        end_line=stmt.end_line,
        column=offset - stmt.line_starts[bisect.bisect_right(stmt.line_starts, offset) - 1] + 1,
        evidence=evidence,
    )


def _short(text: str) -> str:
    return " ".join(text.split())[:200]


# --- php/preg-replace-eval ---------------------------------------------------------


def _modifiers(first: str, last: str | None) -> str | None:
    """Modifiers of a pattern that starts in ``first`` and ends in ``last``.

    ``last`` is ``None`` when the pattern is the single literal ``first``.
    """
    lead = len(first) - len(first.lstrip(" \t\r\n"))
    if lead >= len(first):
        return None
    delim = first[lead]
    if delim.isalnum() or delim == "\\":
        return None
    close = _PAIRS.get(delim, delim)
    tail = first if last is None else last
    end = tail.rfind(close)
    if end < 0 or (last is None and end <= lead):
        return None
    mods = tail[end + 1 :].strip(" \t\r\n")
    return mods if _MODS.fullmatch(mods) else None


def _strings_in(ctx: FileContext, starts: list[int], lo: int, hi: int) -> list[StringSpan]:
    """Top-level string spans that lie inside ``lo..hi`` (file offsets)."""
    spans = ctx.strings()
    i = bisect.bisect_left(starts, lo)
    out: list[StringSpan] = []
    while i < len(spans) and spans[i].start < hi:
        if spans[i].end <= hi and (not out or spans[i].start >= out[-1].end):
            out.append(spans[i])
        i += 1
    return out


def _eval_patterns(ctx: FileContext, starts: list[int], lo: int, hi: int) -> Iterator[str]:
    """Patterns with the ``e`` modifier in the argument ``lo..hi`` (file offsets)."""
    text = ctx.new_text or ""
    masked = ctx.masked_code
    strings = _strings_in(ctx, starts, lo, hi)
    if not strings:
        return
    arg = masked[lo:hi].strip(" \t\r\n")
    if arg.startswith("[") or arg[:6].lower() == "array(":
        # An array of patterns: each string element is a whole pattern.
        groups = [(s, None) for s in strings]
    else:
        # One pattern, possibly concatenated ('/' . $x . '/e'): it must start and
        # end with a literal, or its modifiers are not known.
        head = masked[lo : strings[0].start].strip(" \t\r\n")
        tail = masked[strings[-1].end : hi].strip(" \t\r\n")
        if head or tail:
            return
        groups = [(strings[0], strings[-1] if len(strings) > 1 else None)]
    for first, last in groups:
        a = text[first.content_start : first.content_end]
        b = None if last is None else text[last.content_start : last.content_end]
        mods = _modifiers(a, b)
        if mods is not None and "e" in mods:
            yield text[first.start : (last or first).end]


@rule(
    id="php/preg-replace-eval",
    severity="error",
    title="preg_replace with the /e modifier",
    languages={"php"},
    rationale=(
        "The `/e` modifier makes `preg_replace` evaluate the replacement as PHP code "
        "after substituting the matched text, so input that reaches the subject runs as "
        "code. It was deprecated in PHP 5.5 and removed in PHP 7, where the call fails "
        "and returns null. There is no safe use."
    ),
    hint="Use preg_replace_callback with a closure that builds the replacement.",
    tags={"php", "security", "cwe-95"},
)
def preg_replace_eval(ctx: FileContext) -> Iterator[Hit]:
    """``preg_replace``/``preg_filter`` whose pattern literal ends in modifiers with ``e``."""
    starts = [s.start for s in ctx.strings()]
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        for m in _PREG.finditer(stmt.masked):
            if _declared(stmt.masked[: m.start()]):
                continue
            lo, hi, commas = _call_args(stmt.masked, m.end() - 1)
            arg_end = commas[0] if commas else hi
            for pattern in _eval_patterns(ctx, starts, stmt.start + lo, stmt.start + arg_end):
                yield _hit(stmt, m.start(), f"{m.group(1).lower()}: {_short(pattern)[:120]}")


# --- php/extract-superglobal -------------------------------------------------------


@rule(
    id="php/extract-superglobal",
    severity="error",
    title="extract() of request input",
    languages={"php"},
    rationale=(
        "`extract($_GET)`, `extract($_POST)` and friends turn every request parameter "
        "into a local variable, so a client can set or overwrite any variable in scope "
        "(`$isAdmin`, `$path`, `$query`). `EXTR_SKIP` still lets them create variables the "
        "code later assumes are unset. It is the register_globals hole by hand."
    ),
    hint="Read the parameters you need by name and validate them.",
    tags={"php", "security", "cwe-621"},
)
def extract_superglobal(ctx: FileContext) -> Iterator[Hit]:
    """``extract(...)`` whose arguments contain a request superglobal."""
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        masked = stmt.masked
        for m in _EXTRACT.finditer(masked):
            if _declared(masked[: m.start()]):
                continue
            lo, hi, _ = _call_args(masked, m.end() - 1)
            src = _INPUT.search(masked, lo, hi)
            if src is not None:
                yield _hit(stmt, m.start(), f"extract: {src.group(0)}")


# --- php/include-from-input --------------------------------------------------------


def _input_in(stmt: Statement, lo: int, hi: int) -> str | None:
    """The first request-input superglobal in ``masked[lo:hi]`` used as a value."""
    masked = stmt.masked
    found: list[tuple[int, str]] = []
    for m in _INPUT.finditer(masked, lo, hi):
        found.append((m.start(), m.group(0)))
    for m in _SERVER.finditer(masked, lo, hi):
        key = _SERVER_KEY.match(stmt.text, m.start())
        if key is not None and (key.group(1) in _SERVER_INPUT or key.group(1).startswith("HTTP_")):
            found.append((m.start(), f"$_SERVER[{key.group(1)}]"))
    for start, name in sorted(found):
        if _GUARD.search(masked[max(lo, start - 200) : start]) is None:
            return name
    return None


def _include_end(masked: str, start: int) -> int:
    """End of the include expression: the statement's ``;`` or ``?>`` at depth 0."""
    depth = 0
    for i in range(start, len(masked)):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and (c == ";" or masked.startswith("?>", i)):
            return i
    return len(masked)


@rule(
    id="php/include-from-input",
    severity="error",
    title="include or require of a path built from request input",
    languages={"php"},
    rationale=(
        "`include`, `require` and their `_once` forms run the file they are given as PHP. "
        "A path that contains `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES` or a "
        "client-controlled `$_SERVER` entry (`REQUEST_URI`, `PATH_INFO`, `HTTP_*`...) "
        "lets the client pick the file: local file inclusion, or remote code execution "
        "through uploads, logs or `allow_url_include`. A superglobal used only in an "
        "`isset()` or `empty()` test is not reported."
    ),
    hint="Map the input to a fixed list of files (a match or an allow-list array).",
    tags={"php", "security", "cwe-98"},
)
def include_from_input(ctx: FileContext) -> Iterator[Hit]:
    """``include``/``require`` whose path expression reads request input."""
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        masked = stmt.masked
        for m in _INCLUDE.finditer(masked):
            if _declared(masked[: m.start()]):
                continue
            nxt = masked[m.end() : m.end() + 1]
            if nxt and (nxt.isalnum() or nxt in "_$"):
                continue
            src = _input_in(stmt, m.end(), _include_end(masked, m.end()))
            if src is not None:
                yield _hit(stmt, m.start(), f"{m.group(0).lower()}: {src}")


# --- php/removed-mysql-api ---------------------------------------------------------


@rule(
    id="php/removed-mysql-api",
    severity="error",
    title="Call of the removed mysql_* extension",
    languages={"php"},
    rationale=(
        "The `mysql` extension (`mysql_connect`, `mysql_query`, ...) was deprecated in "
        "PHP 5.5 and removed in PHP 7.0: on any supported PHP the call is a fatal "
        "undefined-function error. It also has no prepared statements, so code written "
        "for it usually builds SQL by concatenation. Methods and functions of your own "
        "named `mysql_*` are not reported."
    ),
    hint="Use PDO or mysqli with prepared statements.",
    tags={"php", "correctness", "security"},
)
def removed_mysql_api(ctx: FileContext) -> Iterator[Hit]:
    """A call of a global ``mysql_*`` function (not ``mysqli_*``)."""
    for number, text in _masked_lines(ctx):
        for m in _MYSQL.finditer(text):
            if not _declared(text[: m.start()]):
                yield Hit(number, column=m.start() + 1, evidence=m.group(1).lower())
                break


_FUNC_HEADER = re.compile(
    r"function[ \t\r\n]{1,50}&?[ \t\r\n]{0,50}([A-Za-z_]\w{0,100})[ \t\r\n]{0,50}\(", re.I
)
_DEBUG_HELPER = re.compile(r"(?:dd|dump)(?![a-z])")


def _helper_bodies(masked: str) -> list[tuple[int, int]]:
    """Bodies (offset ranges) of functions and methods named like ``dd``/``dump*``.

    Laravel and Symfony give their objects ``dd()`` and ``dump()`` methods that
    call the global helpers on purpose; debug output inside them is the point.
    """
    out: list[tuple[int, int]] = []
    stack: list[int] = []  # open offset of a helper body, or -1
    boundary = 0
    for i, c in enumerate(masked):
        if c == "{":
            header = masked[max(boundary, i - 600) : i]
            headers = list(_FUNC_HEADER.finditer(header))
            m = headers[-1] if headers else None
            helper = m is not None and _DEBUG_HELPER.match(m.group(1)) is not None
            stack.append(i if helper else -1)
            boundary = i + 1
        elif c == "}":
            if stack:
                start = stack.pop()
                if start >= 0:
                    out.append((start, i))
            boundary = i + 1
        elif c == ";":
            boundary = i + 1
    return out


# --- php/debug-output --------------------------------------------------------------


@rule(
    id="php/debug-output",
    severity="warning",
    title="Debug output left in the code",
    languages={"php"},
    rationale=(
        "`var_dump`, `print_r` and the Laravel/Symfony `dd()` and `dump()` helpers write "
        "variables straight into the response (or stop the request, for `dd`). Left in, "
        "they break output, leak internal state and halt pages. `print_r($x, true)` "
        "returns a string instead of printing and is not reported; neither are methods "
        "such as `$collection->dump()`."
    ),
    hint="Remove it, or log the value through the application's logger.",
    tags={"php", "hygiene"},
)
def debug_output(ctx: FileContext) -> Iterator[Hit]:
    """``var_dump(``, ``print_r(`` (printing), ``dd(`` and ``dump(``."""
    helpers: list[tuple[int, int]] | None = None
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        masked = stmt.masked
        for m in _DEBUG.finditer(masked):
            if _declared(masked[: m.start()]):
                continue
            name = m.group(1).lower()
            if name in ("dd", "dump"):
                if helpers is None:
                    helpers = _helper_bodies(ctx.masked_code)
                at = stmt.start + m.start()
                if any(lo < at < hi for lo, hi in helpers):
                    continue
            if name == "print_r":
                _, hi, commas = _call_args(masked, m.end() - 1)
                if commas and _TRUE.match(masked[commas[0] + 1 : hi].strip(" \t\r\n")):
                    continue
            yield _hit(stmt, m.start(), name)


# --- php/error-suppression ---------------------------------------------------------


@rule(
    id="php/error-suppression",
    severity="note",
    title="Errors of a call silenced with @",
    languages={"php"},
    rationale=(
        "The `@` operator hides every warning and notice the call raises, so a failure "
        "(a missing file, a refused connection) goes unnoticed until something later "
        "breaks. It is sometimes the only way to probe a function that warns instead of "
        "returning an error, such as `@file_get_contents` on an optional file; then "
        "check the return value. `@trigger_error(..., E_USER_DEPRECATED)` is the "
        "Symfony deprecation idiom (the notice is meant for error handlers that log "
        "silenced errors) and is not reported."
    ),
    hint="Check the condition first, or check the return value and handle the failure.",
    tags={"php", "robustness"},
)
def error_suppression(ctx: FileContext) -> Iterator[Hit]:
    """``@`` directly before a function, method or static call."""
    for number, text in _masked_lines(ctx):
        for m in _SUPPRESS.finditer(text):
            # The called name only: renaming the receiver variable is not a new finding.
            callee = re.split(r"->|::", re.sub(r"[ \t?]+", "", m.group(1)))[-1].lower()
            if callee.lstrip("\\") == "trigger_error":
                continue
            yield Hit(number, column=m.start() + 1, evidence=f"@{callee}")
            break
