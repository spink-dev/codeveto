"""C# pack (SPEC 14.3): language bug patterns.

Runs on ``csharp`` files (``.cs``, ``.csx``). Every pattern reads
``masked_code``, so verbatim, interpolated and raw strings, character
literals and comments that only mention a construct never match; a string
keeps its quotes, which is how ``lock ("name")`` is still recognised.
Bracket scans are bounded (:data:`_SCAN_LIMIT`) and walk the masked text,
so a call spread over several lines is read as one expression.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.model import git_lines
from codeveto.rules.base import FileContext, Hit, LineText, line_windows, rule

_CS = frozenset({"csharp"})
_SOURCE = frozenset({"source", "agent-config"})
"""Non-test classes a C# file can have that the source-only rules run on."""

_SCAN_LIMIT = 20_000
"""Most characters a bracket scan walks from one match."""

_WS = " \t\r\n\f\v"


def _masked_lines(ctx: FileContext) -> tuple[str, ...]:
    return git_lines(ctx.masked_code)


def _changed_masked(ctx: FileContext) -> Iterator[tuple[int, LineText, int]]:
    """``(number, masked window, offset of the window in masked_code)`` per changed line."""
    lines = _masked_lines(ctx)
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number <= len(lines):
            base = index.line_start(number)
            for window in line_windows(lines[number - 1]):
                yield number, window, base + window.offset


def _forward_match(masked: str, open_at: int, opener: str, closer: str) -> int | None:
    """Offset of the bracket closing ``masked[open_at]``, within :data:`_SCAN_LIMIT`."""
    depth = 0
    for i in range(open_at, min(len(masked), open_at + _SCAN_LIMIT)):
        c = masked[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def _backward_match(masked: str, close_at: int, opener: str, closer: str) -> int | None:
    """Offset of the bracket opening ``masked[close_at]``, within :data:`_SCAN_LIMIT`."""
    depth = 0
    for i in range(close_at, max(-1, close_at - _SCAN_LIMIT), -1):
        c = masked[i]
        if c == closer:
            depth += 1
        elif c == opener:
            depth -= 1
            if depth == 0:
                return i
    return None


def _skip_ws(masked: str, i: int) -> int:
    stop = min(len(masked), i + _SCAN_LIMIT)
    while i < stop and masked[i] in _WS:
        i += 1
    return i


def _skip_ws_back(masked: str, i: int) -> int:
    stop = max(-1, i - _SCAN_LIMIT)
    while i > stop and masked[i] in _WS:
        i -= 1
    return i


def _identifier_before(masked: str, end: int) -> tuple[str, int]:
    """The identifier ending at ``masked[end]`` (inclusive) and its start offset."""
    i = end
    stop = max(-1, end - 256)
    while i > stop and (masked[i].isalnum() or masked[i] == "_"):
        i -= 1
    return masked[i + 1 : end + 1], i + 1


# --- async-void -----------------------------------------------------------------------

_MODIFIER = (
    r"(?:static|public|private|protected|internal|override|virtual|sealed|new|unsafe|extern)"
)
_ASYNC_VOID = re.compile(
    rf"(?<![\w@.])async[ \t]+(?:{_MODIFIER}[ \t]+){{0,6}}void[ \t]+(@?[A-Za-z_]\w{{0,200}})"
)
_OVERRIDE = re.compile(r"(?<![\w@])override(?!\w)")
_HANDLER_PARAMS = re.compile(r"EventArgs\b|(?<![\w.])[Oo]bject\??[ \t\r\n]{1,50}sender\b")


@rule(
    id="csharp/async-void",
    severity="warning",
    title="async void method",
    languages=_CS,
    rationale=(
        "An async void method cannot be awaited: callers cannot tell when it finishes, "
        "and an exception thrown after its first await goes to the synchronization "
        "context, which usually crashes the process. Event handlers are the one place "
        "the signature is required, so methods taking `object sender` or an `...EventArgs` "
        "parameter are not reported, nor are overrides, whose signature the base class "
        "fixes."
    ),
    hint="Return Task (or ValueTask) and await the call.",
    tags={"csharp", "async", "correctness"},
)
def async_void(ctx: FileContext) -> Iterator[Hit]:
    """``async void Name(...)`` declarations that are not event handlers or overrides."""
    masked = ctx.masked_code
    for number, text, offset in _changed_masked(ctx):
        for m in _ASYNC_VOID.finditer(text):
            if _OVERRIDE.search(text, 0, m.end()):
                continue
            i = _skip_ws(masked, offset + m.end())
            if i < len(masked) and masked[i] == "<":
                close = _forward_match(masked, i, "<", ">")
                if close is None:
                    continue
                i = _skip_ws(masked, close + 1)
            if i >= len(masked) or masked[i] != "(":
                continue
            close = _forward_match(masked, i, "(", ")")
            if close is None or _HANDLER_PARAMS.search(masked, i, close):
                continue
            yield Hit(
                number,
                column=text.column(m.start()),
                message=f"async void method {m.group(1).lstrip('@')}",
                evidence="async void",
            )


# --- blocking-wait --------------------------------------------------------------------

_WAIT_MEMBER = re.compile(r"\.[ \t]*(Result|Wait|GetResult)(?!\w)")
_AWAITABLE_CALLS = frozenset(
    {"Run", "StartNew", "WhenAll", "WhenAny", "Delay", "ConfigureAwait", "ContinueWith", "AsTask"}
)
_TASK_NAME = re.compile(r"(?i)task\Z")


def _receiver(masked: str, dot: int) -> tuple[str, bool, int] | None:
    """What precedes the ``.`` at ``dot``: ``(name, is_call, start offset)``."""
    i = _skip_ws_back(masked, dot - 1)
    if i < 0:
        return None
    if masked[i] == "!":  # null-forgiving operator
        i = _skip_ws_back(masked, i - 1)
    if i < 0:
        return None
    if masked[i] == ")":
        open_at = _backward_match(masked, i, "(", ")")
        if open_at is None:
            return None
        j = _skip_ws_back(masked, open_at - 1)
        if j >= 0 and masked[j] == ">":
            lt = _backward_match(masked, j, "<", ">")
            if lt is None:
                return None
            j = _skip_ws_back(masked, lt - 1)
        if j < 0:
            return None
        name, start = _identifier_before(masked, j)
        return (name, True, start) if name else None
    name, start = _identifier_before(masked, i)
    return (name, False, start) if name else None


@rule(
    id="csharp/blocking-wait",
    severity="warning",
    title="Blocking wait on a task",
    languages=_CS,
    classes=_SOURCE,
    rationale=(
        "`.Result`, `.Wait()` and `.GetAwaiter().GetResult()` block a thread until the "
        "task finishes: under a UI or classic ASP.NET synchronization context the task's "
        "continuation needs that same thread and the call deadlocks, and on the thread "
        "pool it starves other work. Reported: `.GetAwaiter().GetResult()`, and `.Result` "
        "or `.Wait(...)` directly on an async call (`...Async(...)`, `Task.Run`, "
        "`WhenAll`, `ConfigureAwait`...); `.Wait(...)` also on a variable named like a "
        "task. `.Result` on a variable (usually read after the task completed) and "
        "`Wait` on semaphores and events are not reported, nor are test files."
    ),
    hint="Make the caller async and await the task.",
    tags={"csharp", "async", "correctness"},
)
def blocking_wait(ctx: FileContext) -> Iterator[Hit]:
    """``FooAsync().Result``, ``task.Wait()``, ``x.GetAwaiter().GetResult()``."""
    masked = ctx.masked_code
    if not masked or not ctx.added_lines:
        return
    index = ctx.line_index
    for number, line in enumerate(_masked_lines(ctx), start=1):
        pos = index.line_start(number)
        if "Result" in line or "Wait" in line:
            for m in _WAIT_MEMBER.finditer(line):
                member = m.group(1)
                after = _skip_ws(masked, pos + m.end())
                is_call = after < len(masked) and masked[after] == "("
                if member == "Result" and is_call:
                    continue
                if member != "Result" and not is_call:
                    continue
                found = _receiver(masked, pos + m.start())
                if found is None:
                    continue
                name, called, start = found
                if member == "GetResult":
                    if not (called and name == "GetAwaiter"):
                        continue
                    shown = "GetAwaiter().GetResult()"
                elif called:
                    if not (name.endswith("Async") or name in _AWAITABLE_CALLS):
                        continue
                    shown = f"{name}(...).{member}" + ("()" if member == "Wait" else "")
                else:
                    if member != "Wait" or not _TASK_NAME.search(name):
                        continue
                    shown = f"{name}.Wait()"
                first, column = index.position(start)
                last = index.line_of(pos + m.start())
                yield Hit(
                    first,
                    end_line=last if last > first else None,
                    column=column,
                    message=f"{shown} blocks the thread until the task finishes",
                    evidence=shown,
                )


# --- empty-catch ----------------------------------------------------------------------

_CATCH = re.compile(r"(?<![\w@.])catch(?!\w)")
_WHEN = re.compile(r"when(?!\w)")


@rule(
    id="csharp/empty-catch",
    severity="warning",
    title="Empty catch block",
    languages=_CS,
    rationale=(
        "An empty catch block swallows the exception, including ones nobody anticipated, "
        "so failures disappear without a trace. A block holding a comment documents an "
        "intentional ignore and is not reported, nor is a catch with a `when` filter, "
        "which already chose the exceptions it takes (and is often a logging filter that "
        "returns false)."
    ),
    hint="Handle or log the exception, rethrow it, or say in a comment why ignoring it is safe.",
    tags={"csharp", "error-handling"},
)
def empty_catch(ctx: FileContext) -> Iterator[Hit]:
    """``catch {}`` and ``catch (E) {}`` with an empty body (no ``when`` filter).

    Reported from ``catch`` to the closing brace, so a change to any of those
    lines counts, a removed block body included (at its deletion point).
    """
    if not ctx.added_lines and not ctx.deletion_points:
        return
    masked = ctx.masked_code
    index = ctx.line_index
    for number, line in enumerate(_masked_lines(ctx), start=1):
        pos = index.line_start(number)
        if "catch" in line:
            for match in _CATCH.finditer(line):
                i = _skip_ws(masked, pos + match.end())
                if i < len(masked) and masked[i] == "(":
                    close = _forward_match(masked, i, "(", ")")
                    if close is None:
                        continue
                    i = _skip_ws(masked, close + 1)
                if _WHEN.match(masked, i):
                    continue
                if i >= len(masked) or masked[i] != "{":
                    continue
                j = _skip_ws(masked, i + 1)
                if j >= len(masked) or masked[j] != "}":
                    continue
                last = index.line_of(j)
                yield Hit(
                    number,
                    end_line=last if last > number else None,
                    column=match.start() + 1,
                    evidence="catch {}",
                )


# --- lock-on-this ---------------------------------------------------------------------

_LOCK = re.compile(
    r"(?<![\w@.])lock[ \t]*\([ \t]*"
    r"(?:(?P<this>this)[ \t]*\)|(?P<type>typeof)[ \t]*\(|(?P<string>[$@]{0,3}\"))"
)


@rule(
    id="csharp/lock-on-this",
    severity="warning",
    title="lock on a publicly reachable object",
    languages=_CS,
    rationale=(
        '`lock (this)`, `lock (typeof(T))` and `lock ("name")` lock an object other '
        "code can also lock: the instance is visible to every caller, a Type object is "
        "shared across the whole process, and string literals are interned, so unrelated "
        "code locking the same literal shares the lock. That invites deadlocks and "
        "contention nobody can see from this file."
    ),
    hint="Lock a private readonly object (or a System.Threading.Lock) owned by this class.",
    tags={"csharp", "concurrency"},
)
def lock_on_this(ctx: FileContext) -> Iterator[Hit]:
    """``lock (this)``, ``lock (typeof(...))`` and ``lock ("...")``."""
    for number, text, _offset in _changed_masked(ctx):
        if "lock" not in text:
            continue
        for m in _LOCK.finditer(text):
            if m.group("this"):
                target = "this"
            elif m.group("type"):
                target = "typeof(...)"
            else:
                target = "a string"
            yield Hit(
                number,
                column=text.column(m.start()),
                message=f"lock on {target}",
                evidence=f"lock ({target})",
            )


# --- not-implemented ------------------------------------------------------------------

_NOT_IMPLEMENTED = re.compile(
    r"(?<![\w@.])throw[ \t]+new[ \t]+(?:global::)?(?:System[ \t]*\.[ \t]*)?"
    r"NotImplementedException(?!\w)"
)


@rule(
    id="csharp/not-implemented",
    severity="note",
    title="NotImplementedException thrown",
    languages=_CS,
    classes=_SOURCE,
    rationale=(
        "`throw new NotImplementedException()` marks a stub: the member compiles but "
        "fails at run time the first time anything calls it. It is often left behind by "
        "IDE scaffolding. A member that is deliberately unsupported should say so with "
        "NotSupportedException. Test files are not reported."
    ),
    hint="Implement the member, or throw NotSupportedException if it is unsupported by design.",
    tags={"csharp", "completeness"},
)
def not_implemented(ctx: FileContext) -> Iterator[Hit]:
    """``throw new NotImplementedException(...)``, also in an expression body."""
    for number, text, _offset in _changed_masked(ctx):
        if "NotImplementedException" not in text:
            continue
        m = _NOT_IMPLEMENTED.search(text)
        if m is not None:
            yield Hit(
                number, column=text.column(m.start()), evidence="throw new NotImplementedException"
            )
