"""Kotlin pack (SPEC 6.1, PLAN phase F): language bug patterns.

Every rule reads ``masked_code``: string, raw-string and comment interiors
are blanked while template expressions (``${...}``) stay code. Function
structure comes from one brace scan (:func:`codeveto.rules._jvm.blocks`).
Test code is the ``test`` file class plus the Kotlin Multiplatform and
Android test source sets (``src/jvmTest/``, ``src/androidTest/``...).
Injection, deserialization and TLS checks for Kotlin live in the
``security`` pack.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.rules._jvm import (
    Block,
    blocks,
    changed_masked_lines,
    empty_catches,
    enclosing,
    is_test_support,
)
from codeveto.rules.base import FileContext, Hit, rule

_KOTLIN = frozenset({"kotlin"})
_SOURCE = frozenset({"source"})

# --- todo-call --------------------------------------------------------------------------

_TODO = re.compile(r"(?<![\w.$`])(?:kotlin\.)?TODO\s{0,20}\(")
# A reason that reads like an unfinished stub (IntelliJ generates
# TODO("Not yet implemented")); any other reason documents a deliberate throw.
_STUB_REASON = re.compile(
    r"^\s{0,20}(?:not\s{1,5}(?:yet\s{1,5})?implemented|implement|todo|fixme|tbd|later|wip)\b",
    re.IGNORECASE,
)


def _todo_reason(ctx: FileContext, paren: int) -> str | None:
    """The literal reason of ``TODO(`` at ``paren``, ``""`` for none, ``None`` if not a literal."""
    masked = ctx.masked_code
    i = paren + 1
    while i < len(masked) and masked[i] in " \t\r\n":
        i += 1
    if i < len(masked) and masked[i] == ")":
        return ""
    for span in ctx.strings():
        if span.start == i:
            return (ctx.new_text or "")[span.content_start : span.content_end]
    return None


@rule(
    id="kotlin/todo-call",
    severity="error",
    title="TODO() call in source",
    languages=_KOTLIN,
    classes=_SOURCE,
    rationale=(
        "Kotlin's TODO() compiles and type-checks anywhere, then throws "
        "NotImplementedError when the code runs: an unfinished branch that ships looks "
        "complete to the compiler and fails in production. A bare TODO() or a stub reason "
        '("Not yet implemented", the IDE default) is an error; a TODO with another '
        'reason ("unreachable", "unsupported on this platform") is usually a deliberate '
        "throw and reported as a warning. Test files, test source sets, test-support "
        "modules and benchmarks are not reported; a TODO comment is not a call."
    ),
    hint="Implement the branch, or throw a specific exception (UnsupportedOperationException).",
    tags={"kotlin", "correctness"},
)
def todo_call(ctx: FileContext) -> Iterator[Hit]:
    """``TODO()`` and ``TODO("reason")`` calls."""
    if is_test_support(ctx.path):
        return
    for number, offset, text in changed_masked_lines(ctx):
        m = _TODO.search(text)
        if m is None:
            continue
        reason = _todo_reason(ctx, offset + m.end() - 1)
        stub = reason is not None and (not reason.strip() or _STUB_REASON.match(reason))
        yield Hit(
            number,
            column=m.start() + 1,
            message=None if stub else "TODO() with a reason: a deliberate throw?",
            evidence="TODO()",
            severity=None if stub else "warning",
        )


# --- global-scope -----------------------------------------------------------------------

_GLOBAL_SCOPE = re.compile(r"(?<![\w.$`])(?:kotlinx\.coroutines\.)?GlobalScope\s{0,20}\.")


@rule(
    id="kotlin/global-scope",
    severity="warning",
    title="Coroutine started in GlobalScope",
    languages=_KOTLIN,
    classes=_SOURCE,
    rationale=(
        "GlobalScope is not bound to any job: coroutines launched there are not "
        "cancelled with the screen, request or component that started them, keep "
        "running (and holding what they captured) after it is gone, and their failures "
        "reach no structured parent. kotlinx.coroutines marks it a delicate API for "
        "that reason. Test files, test-support modules and benchmarks are not reported."
    ),
    hint=(
        "Launch in a scope tied to the work's lifetime "
        "(viewModelScope, an injected CoroutineScope, coroutineScope { })."
    ),
    tags={"kotlin", "coroutines", "resources"},
)
def global_scope(ctx: FileContext) -> Iterator[Hit]:
    """``GlobalScope.launch``, ``GlobalScope.async`` and other uses."""
    if is_test_support(ctx.path):
        return
    for number, _offset, text in changed_masked_lines(ctx):
        m = _GLOBAL_SCOPE.search(text)
        if m is not None:
            yield Hit(number, column=m.start() + 1, evidence="GlobalScope.")


# --- run-blocking -----------------------------------------------------------------------

_RUN_BLOCKING = re.compile(r"(?<![\w.$`])(?:kotlinx\.coroutines\.)?runBlocking\s{0,20}[({<]")
_FUN_BEFORE = re.compile(r"(?<![\w.])fun\s{1,20}(?:<[^<>]{0,200}>\s{0,20})?$")
_MAIN_EXPRESSION = re.compile(
    r"(?<![\w.])fun\s{1,20}main\s{0,20}\([^()]{0,300}\)\s{0,20}"
    r"(?::\s{0,20}[\w.<>?, ]{1,100})?=\s{0,20}$"
)


def _in_main(masked: str, all_blocks: list[Block], offset: int) -> bool:
    func = enclosing(all_blocks, offset, "func")
    if func is not None and func.name == "main":
        return True
    # fun main() = runBlocking { ... }: the call is the expression body.
    floor = max(0, offset - 400)
    for stop in ("{", "}", ";"):
        floor = max(floor, masked.rfind(stop, floor, offset) + 1)
    return _MAIN_EXPRESSION.search(masked, floor, offset) is not None


@rule(
    id="kotlin/run-blocking",
    severity="warning",
    title="runBlocking outside main and tests",
    languages=_KOTLIN,
    classes=_SOURCE,
    rationale=(
        "runBlocking blocks the calling thread until its coroutines finish. Called from "
        "a coroutine it can deadlock the dispatcher; on Android's main thread it freezes "
        "the UI; in a server it pins a request thread. It is meant for main functions, "
        "tests and benchmarks, which are not reported."
    ),
    hint="Make the caller a suspend function, or launch in a scope instead of blocking.",
    tags={"kotlin", "coroutines", "performance"},
)
def run_blocking(ctx: FileContext) -> Iterator[Hit]:
    """``runBlocking { ... }`` outside ``fun main`` and test code."""
    if not ctx.added_lines or is_test_support(ctx.path):
        return
    masked = ctx.masked_code
    all_blocks: list[Block] | None = None
    for number, offset, text in changed_masked_lines(ctx):
        m = _RUN_BLOCKING.search(text)
        if m is None or _FUN_BEFORE.search(text, 0, m.start()):
            continue  # the declaration of a function named runBlocking
        if all_blocks is None:
            all_blocks = blocks(masked, "kotlin")
        if _in_main(masked, all_blocks, offset + m.start()):
            continue
        yield Hit(number, column=m.start() + 1, evidence="runBlocking")


# --- empty-catch ------------------------------------------------------------------------


@rule(
    id="kotlin/empty-catch",
    severity="warning",
    title="Empty catch block",
    languages=_KOTLIN,
    classes=_SOURCE,
    rationale=(
        "An empty catch block swallows the exception, including ones nobody anticipated, "
        "so the failure disappears without a trace. A block with a comment, or a catch "
        "parameter named for a deliberate ignore (ignored, expected, tolerated, unused), "
        "states the intent and is not reported; nor is test code."
    ),
    hint="Handle, log or rethrow the exception, or name the parameter `ignored` with a comment.",
    tags={"kotlin", "error-handling"},
)
def empty_catch(ctx: FileContext) -> Iterator[Hit]:
    """``catch (e: Exception) {}`` with nothing but whitespace in the block."""
    yield from empty_catches(ctx, "kotlin")


# --- not-null-assertion -----------------------------------------------------------------

_BANG_BANG = re.compile(r"(?<=[\w)\]`])!!(?![=!])")
_RECEIVER = re.compile(r"[\w.?()\[\]`]{1,80}$")


@rule(
    id="kotlin/not-null-assertion",
    severity="note",
    title="Not-null assertion (!!)",
    languages=_KOTLIN,
    classes=_SOURCE,
    rationale=(
        "x!! turns a nullable value into a NullPointerException at run time, undoing "
        "the null safety the type system gave. Each new !! is a claim that the value can "
        "never be null that the compiler cannot check. Test files and test-support "
        "modules are not reported."
    ),
    hint=(
        'Handle null explicitly (?.let, ?:, requireNotNull(x) { "why" }) or make the type non-null.'
    ),
    tags={"kotlin", "null-safety"},
)
def not_null_assertion(ctx: FileContext) -> Iterator[Hit]:
    """Postfix ``!!`` on an expression."""
    if is_test_support(ctx.path):
        return
    for number, _offset, text in changed_masked_lines(ctx):
        receivers = []
        first = None
        for m in _BANG_BANG.finditer(text):
            if first is None:
                first = m.start()
            r = _RECEIVER.search(text, max(0, m.start() - 80), m.start())
            receivers.append((r.group(0) if r else "") + "!!")
        if first is None:
            continue
        yield Hit(number, column=first + 1, evidence=" ".join(receivers)[:300])
