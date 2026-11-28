"""PowerShell pack (SPEC 6.1, PLAN phase F): dangerous cmdlet patterns.

Commands are found in ``masked_code`` (string and comment interiors blanked,
``$var`` and ``$(...)`` interpolations kept), so a cmdlet name that only
appears in a string, a comment or comment-based help is never reported.
Arguments are read per pipeline element: a token view of the statement
replaces every string literal with one opaque token, so ``'a b'`` stays one
argument, and the lexer's string spans tell a literal (a single-quoted
string, a here-string, a double-quoted string without interpolation) from
anything computed. PowerShell is case-insensitive and accepts any unique
prefix of a parameter name, so ``-Command``, ``-Co`` and ``-c`` are the same.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, rule
from codeveto.statements import Statement

_PWSH = frozenset({"powershell"})
_SOURCE = frozenset({"source"})

_NOT_NAME = r"(?<![\w$.\-:\\])"
_IEX = re.compile(
    _NOT_NAME + r"(?:Microsoft\.PowerShell\.Utility\\)?(invoke-expression|iex)(?![\w\-:.\\])",
    re.IGNORECASE,
)
_DOWNLOAD = re.compile(
    _NOT_NAME + r"(?:invoke-webrequest|iwr|invoke-restmethod|irm|wget|curl|start-bitstransfer)"
    r"(?:\.exe)?(?![\w\-:.\\])"
    r"|\.\s{0,5}(?:downloadstring|downloaddata|getstringasync|getbytearrayasync)\s{0,5}\("
    r"|(?<![\w.])(?:system\.)?net\.webclient\b",
    re.IGNORECASE,
)
_SET_POLICY = re.compile(_NOT_NAME + r"set-executionpolicy(?![\w\-:.\\])", re.IGNORECASE)
_POLICY_ARG = re.compile(
    r"(?<![\w$])-(ep|ex[a-z]{0,13})(?::|[ \t]{1,20}|['\"][ \t]{0,20},[ \t]{0,20})"
    r"['\"]?(bypass|unrestricted)\b",
    re.IGNORECASE,
)
_PWSH_HOST = re.compile(r"(?<![\w$\-])(?:powershell|pwsh)(?:\.exe)?\b", re.IGNORECASE)
_SECURE = re.compile(_NOT_NAME + r"convertto-securestring(?![\w\-:.\\])", re.IGNORECASE)
_UNSAFE_POLICIES = frozenset({"bypass", "unrestricted"})

# Common parameters that take a value (``-ErrorAction Stop``).
_VALUE_PARAMS = frozenset(
    {
        "erroraction",
        "ea",
        "warningaction",
        "wa",
        "informationaction",
        "infa",
        "errorvariable",
        "ev",
        "warningvariable",
        "wv",
        "informationvariable",
        "iv",
        "outvariable",
        "ov",
        "outbuffer",
        "ob",
        "pipelinevariable",
        "pv",
    }
)


def _touched(ctx: FileContext, stmt: Statement) -> bool:
    added = ctx.added_lines
    return any(n in added for n in range(stmt.start_line, stmt.end_line + 1))


def _spans_in(spans: tuple, starts: list[int], lo: int, hi: int) -> Iterator:
    i = bisect.bisect_right(starts, lo) - 1
    i = max(i, 0)
    while i < len(spans) and spans[i].start < hi:
        if spans[i].end > lo:
            yield spans[i]
        i += 1


def _flat(ctx: FileContext, stmt: Statement) -> str:
    """``stmt.masked`` with each string literal as one ``S`` token and comments blanked."""
    out = list(stmt.masked)
    lo, hi = stmt.start, stmt.end
    strings = ctx.strings()
    for s in _spans_in(strings, [x.start for x in strings], lo, hi):
        a, b = max(s.start, lo) - lo, min(s.end, hi) - lo
        out[a:b] = "S" * (b - a)
    comments = ctx.comments()
    for c in _spans_in(comments, [x.start for x in comments], lo, hi):
        a, b = max(c.start, lo) - lo, min(c.end, hi) - lo
        out[a:b] = " " * (b - a)
    return "".join(out)


def _tokens(flat: str, pos: int) -> list[tuple[int, int]]:
    """Top-level argument tokens of the pipeline element that continues at ``pos``."""
    tokens: list[tuple[int, int]] = []
    depth = 0
    start = -1
    i = pos
    n = len(flat)
    while i < n:
        c = flat[i]
        if depth == 0:
            if c in "|;)]}":
                break
            if c in " \t\r\n`":
                if start >= 0:
                    tokens.append((start, i))
                    start = -1
                i += 1
                continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if start < 0:
            start = i
        i += 1
    if start >= 0:
        tokens.append((start, i))
    return tokens


def _element_start(flat: str, target: int) -> tuple[int, tuple[int, int] | None]:
    """Start of the pipeline element holding ``target``, and the element piped into it."""
    starts = [0]
    prev: list[tuple[int, int] | None] = [None]
    for i in range(target):
        c = flat[i]
        if c in "([{":
            starts.append(i + 1)
            prev.append(None)
        elif c in ")]}":
            if len(starts) > 1:
                starts.pop()
                prev.pop()
        elif c == "|":
            prev[-1] = (starts[-1], i)
            starts[-1] = i + 1
        elif c in ";=":
            prev[-1] = None
            starts[-1] = i + 1
    return starts[-1], prev[-1]


def _command_at(flat: str, offset: int) -> tuple[bool, tuple[int, int] | None]:
    """Is ``offset`` in command position, and which element is piped into it."""
    start, piped = _element_start(flat, offset)
    if flat[start:offset].strip(" \t\r\n`&.") != "":
        return False, None
    return True, piped


def _param(flat: str, token: tuple[int, int]) -> tuple[str, int | None] | None:
    """``(name, inline value offset)`` when ``token`` is a ``-Parameter``."""
    a, b = token
    if b - a < 2 or flat[a] != "-" or not flat[a + 1].isalpha():
        return None
    text = flat[a + 1 : b]
    colon = text.find(":")
    if colon >= 0:
        return text[:colon].lower(), a + 1 + colon + 1
    return text.lower(), None


def _string_at(ctx: FileContext, lo: int, hi: int) -> StringSpan | None:
    """The single string literal spanning exactly file range ``lo..hi``."""
    spans = ctx.strings()
    starts = [s.start for s in spans]
    i = bisect.bisect_left(starts, lo)
    if i < len(spans) and spans[i].start == lo and spans[i].end == hi:
        return spans[i]
    return None


def _literal(ctx: FileContext, stmt: Statement, flat: str, lo: int, hi: int) -> StringSpan | None:
    """The string literal without interpolation that ``flat[lo:hi]`` is, if it is one."""
    while lo < hi and flat[lo] in " \t\r\n`":
        lo += 1
    while hi > lo and flat[hi - 1] in " \t\r\n`":
        hi -= 1
    if hi - lo >= 2 and flat[lo] == "(" and flat[hi - 1] == ")":
        return _literal(ctx, stmt, flat, lo + 1, hi - 1)
    span = _string_at(ctx, stmt.start + lo, stmt.start + hi)
    if span is None or span.interpolations:
        return None
    return span


class _Call:
    """A command call: its name range, argument tokens and piped input (statement offsets)."""

    __slots__ = ("end", "piped", "start", "tokens")

    def __init__(
        self, start: int, end: int, tokens: list[tuple[int, int]], piped: tuple[int, int] | None
    ) -> None:
        self.start = start
        self.end = end
        self.tokens = tokens
        self.piped = piped


def _calls(stmt: Statement, flat: str, pattern: re.Pattern[str]) -> Iterator[_Call]:
    for m in pattern.finditer(stmt.masked):
        if flat[m.start()] != stmt.masked[m.start()]:
            continue  # inside an interpolation of a string
        command, piped = _command_at(flat, m.start())
        if command:
            yield _Call(m.start(), m.end(), _tokens(flat, m.end()), piped)


def _value(
    flat: str, call: _Call, value_params: tuple[str, ...], min_prefix: int = 1
) -> tuple[int, int] | None:
    """Range of the argument bound to one of ``value_params`` or the first positional one."""
    tokens = call.tokens
    i = 0
    positional: list[tuple[int, int]] = []
    while i < len(tokens):
        param = _param(flat, tokens[i])
        if param is None:
            positional.append(tokens[i])
            i += 1
            continue
        if positional:
            break
        name, inline = param
        if any(len(name) >= min_prefix and full.startswith(name) for full in value_params):
            if inline is not None:
                return inline, tokens[i][1]
            if i + 1 < len(tokens) and _param(flat, tokens[i + 1]) is None:
                return tokens[i + 1]
            return None
        if name in _VALUE_PARAMS or name in ("key", "securekey"):
            i += 2 if inline is None else 1
            continue
        i += 1
    if positional:
        return positional[0][0], positional[-1][1]
    return None


def _has_param(flat: str, call: _Call, full: str, min_prefix: int = 1) -> bool:
    for token in call.tokens:
        param = _param(flat, token)
        if param is not None and len(param[0]) >= min_prefix and full.startswith(param[0]):
            return True
    return False


def _hit_at(stmt: Statement, offset: int, evidence: str, end_line: int | None = None) -> Hit:
    line = stmt.line_of(offset)
    start = stmt.line_starts[bisect.bisect_right(stmt.line_starts, offset) - 1]
    return Hit(line, end_line=end_line, column=offset - start + 1, evidence=evidence)


def _short(text: str) -> str:
    return " ".join(text.split())[:120]


# --- invoke-expression and download-execute ------------------------------------------


class _Iex:
    __slots__ = ("call", "download", "source")

    def __init__(
        self, call: _Call, source: tuple[int, int] | None, download: re.Match[str] | None
    ) -> None:
        self.call = call
        self.source = source
        self.download = download


def _iex_calls(ctx: FileContext) -> Iterator[tuple[Statement, str, _Iex]]:
    """Every ``Invoke-Expression`` call on a touched statement, with what it runs."""
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        if "ex" not in stmt.masked.lower():
            continue
        flat = _flat(ctx, stmt)
        for call in _calls(stmt, flat, _IEX):
            source = _value(flat, call, ("command",))
            download = None
            if source is not None:
                download = _DOWNLOAD.search(stmt.masked, source[0], source[1])
            elif call.piped is not None:
                source = call.piped
                download = _DOWNLOAD.search(stmt.masked, 0, call.start)
            yield stmt, flat, _Iex(call, source, download)


@rule(
    id="powershell/invoke-expression",
    severity="error",
    title="Invoke-Expression on a computed string",
    languages=_PWSH,
    classes=_SOURCE,
    rationale=(
        "Invoke-Expression (iex) parses its argument as PowerShell and runs it, so every "
        "value that reaches the string (a parameter, a file, a registry value, a REST "
        "response) can add commands: `;`, `$(...)` and quotes in the value are code. "
        "PSScriptAnalyzer flags every use (AvoidUsingInvokeExpression). A string literal "
        "with nothing interpolated is not reported; tests are not checked; a download "
        "passed to iex is reported by powershell/download-execute instead."
    ),
    hint=(
        "Call the command directly (& $command @arguments), build a [scriptblock] from "
        "trusted text, or use the cmdlet that does the job (Import-PowerShellDataFile)."
    ),
    tags={"powershell", "security", "cwe-95"},
)
def invoke_expression(ctx: FileContext) -> Iterator[Hit]:
    """``Invoke-Expression``/``iex`` whose command (argument or piped input) is not a literal."""
    text = ctx.new_text or ""
    for stmt, flat, iex in _iex_calls(ctx):
        if iex.source is None or iex.download is not None:
            continue
        if _literal(ctx, stmt, flat, *iex.source) is not None:
            continue
        a, b = iex.source
        arg = text[stmt.start + a : stmt.start + b]
        yield _hit_at(stmt, iex.call.start, f"Invoke-Expression {_short(arg)}")


@rule(
    id="powershell/download-execute",
    severity="error",
    title="Downloaded script run with Invoke-Expression",
    languages=_PWSH,
    rationale=(
        "`iwr https://... | iex` and `iex (New-Object Net.WebClient).DownloadString(...)` "
        "run whatever the server returns at that moment, with the caller's rights: no "
        "review, no pinned version, no signature check, and a compromised host, DNS entry "
        "or proxy changes what runs. It is the most common way PowerShell malware is "
        "delivered, so endpoint protection may also block the script."
    ),
    hint=(
        "Download to a file, verify its hash or Authenticode signature "
        "(Get-AuthenticodeSignature), then run it; or install a pinned module version."
    ),
    tags={"powershell", "security", "supply-chain", "cwe-494"},
)
def download_execute(ctx: FileContext) -> Iterator[Hit]:
    """A download cmdlet or WebClient call piped or passed into ``Invoke-Expression``."""
    for stmt, _flat_text, iex in _iex_calls(ctx):
        if iex.download is None:
            continue
        first = min(iex.download.start(), iex.call.start)
        source = "".join(iex.download.group(0).lower().split()).rstrip("(")
        yield _hit_at(stmt, first, f"{source} | iex", end_line=stmt.end_line)


# --- execution-policy-bypass ----------------------------------------------------------


def _without_comments(ctx: FileContext, stmt: Statement) -> str:
    out = list(stmt.text)
    lo, hi = stmt.start, stmt.end
    comments = ctx.comments()
    for c in _spans_in(comments, [x.start for x in comments], lo, hi):
        a, b = max(c.start, lo) - lo, min(c.end, hi) - lo
        out[a:b] = " " * (b - a)
    return "".join(out)


@rule(
    id="powershell/execution-policy-bypass",
    severity="warning",
    title="Execution policy set to Bypass or Unrestricted",
    languages=_PWSH,
    rationale=(
        "The execution policy is what stops unsigned or downloaded scripts from running "
        "by accident. `Set-ExecutionPolicy Bypass` or `Unrestricted` turns it off for the "
        "scope it names (the machine or user scopes persist), and `powershell "
        "-ExecutionPolicy Bypass` starts a host where it is off. It is not a security "
        "boundary, so a CI step or a child process that runs the repository's own scripts "
        "with `-Scope Process` or `-ExecutionPolicy Bypass` is often acceptable; the "
        "warning asks to confirm the scope and what the host runs."
    ),
    hint=(
        "Sign the scripts and use RemoteSigned or AllSigned; if a bypass is needed, limit "
        "it to -Scope Process for that run."
    ),
    tags={"powershell", "security"},
)
def execution_policy_bypass(ctx: FileContext) -> Iterator[Hit]:
    """``Set-ExecutionPolicy Bypass`` and ``-ExecutionPolicy Bypass`` host arguments."""
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        lower = stmt.text.lower()
        if "bypass" not in lower and "unrestricted" not in lower:
            continue
        flat = _flat(ctx, stmt)
        lines: set[int] = set()
        for call in _calls(stmt, flat, _SET_POLICY):
            value = _value(flat, call, ("executionpolicy",), min_prefix=2)
            if value is None:
                continue
            policy = stmt.text[value[0] : value[1]].strip("'\" \t").lower()
            if policy in _UNSAFE_POLICIES:
                hit = _hit_at(stmt, call.start, f"set-executionpolicy {policy}")
                lines.add(hit.line)
                yield hit
        view = _without_comments(ctx, stmt)
        host = None
        for m in _POLICY_ARG.finditer(view):
            name = m.group(1).lower()
            if name != "ep" and not "executionpolicy".startswith(name):
                continue
            in_code = flat[m.start()] == "-"
            if not in_code:
                if host is None:
                    host = _PWSH_HOST.search(view) is not None
                if not host:
                    continue
            hit = _hit_at(stmt, m.start(), f"-executionpolicy {m.group(2).lower()}")
            if hit.line not in lines:
                lines.add(hit.line)
                yield hit


# --- plaintext-secure-string ----------------------------------------------------------


@rule(
    id="powershell/plaintext-secure-string",
    severity="warning",
    title="SecureString made from a plain-text literal",
    languages=_PWSH,
    classes=_SOURCE,
    rationale=(
        "`ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force` stores the password in "
        "the script in clear text; the SecureString built from it protects nothing, and "
        "the literal ends up in version control, logs of the script and every copy of the "
        "repository. Converting a value read at run time (a secret store, an environment "
        "variable, a pipeline secret) is fine, as are tests."
    ),
    hint=(
        "Read the secret at run time: Get-Secret (SecretManagement), Get-Credential, an "
        "environment variable set by the pipeline, or an encrypted Export-Clixml file."
    ),
    tags={"powershell", "security", "secrets", "cwe-798"},
)
def plaintext_secure_string(ctx: FileContext) -> Iterator[Hit]:
    """``ConvertTo-SecureString -AsPlainText`` whose input is a non-empty literal."""
    text = ctx.new_text or ""
    index = ctx.line_index
    for stmt in ctx.statements():
        if not _touched(ctx, stmt):
            continue
        if "securestring" not in stmt.masked.lower():
            continue
        flat = _flat(ctx, stmt)
        for call in _calls(stmt, flat, _SECURE):
            if not _has_param(flat, call, "asplaintext"):
                continue
            source = _value(flat, call, ("string",), min_prefix=2) or call.piped
            if source is None:
                continue
            span = _literal(ctx, stmt, flat, *source)
            if span is None or span.content_end <= span.content_start:
                continue
            value = text[span.content_start : span.content_end]
            line, column = index.position(span.start)
            yield Hit(
                line,
                column=column,
                evidence=f"ConvertTo-SecureString {value}",
                redact=_redact(ctx, span.content_start, span.content_end),
            )


def _redact(ctx: FileContext, lo: int, hi: int) -> tuple[tuple[int, int, int | None], ...]:
    """``(line, start_col, end_col)`` spans covering file range ``lo..hi``."""
    index = ctx.line_index
    text = ctx.new_text or ""
    out: list[tuple[int, int, int | None]] = []
    pos = lo
    while pos < hi:
        line, col = index.position(pos)
        start = index.line_start(line)
        nl = text.find("\n", pos, hi)
        end = hi if nl < 0 else nl
        if end > pos:
            out.append((line, col, end - start + 1))
        pos = end + 1
    return tuple(out)
