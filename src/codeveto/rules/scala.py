"""Scala pack (SPEC 6.1, PLAN phase F): Scala bug patterns.

Every rule reads ``masked_code``: string and comment interiors are blanked
while interpolations (``$name``, ``${expr}``) stay code. Test code is the
``test`` file class plus test-support, testkit and benchmark modules the
language table does not class (``testkit/``, ``src/it/``, ``jmh/``).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, rule

_SCALA = frozenset({"scala"})
_SOURCE = frozenset({"source"})

_TEST_SUPPORT = re.compile(
    r"(?:^|/)(?:src/(?:it|[A-Za-z]{1,40}Test|sbt-test|test-?[\w-]{1,40})"
    r"|[\w.-]{0,80}-?(?:testkit|testing|test-?utils?|test-?support|testlib|laws|bench|benchmarks?)"
    r"|tests?|jmh|it)/",
    re.IGNORECASE,
)


def _is_test_support(path: str) -> bool:
    return _TEST_SUPPORT.search(path) is not None


def _changed_masked_lines(ctx: FileContext) -> Iterator[tuple[int, str]]:
    masked = ctx.masked_code
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, masked[start : end if end >= 0 else len(masked)]


# --- await-result -----------------------------------------------------------------------

_AWAIT = re.compile(r"(?<![\w$.])(?:scala\.concurrent\.)?Await\s{0,20}\.\s{0,20}result\b")


@rule(
    id="scala/await-result",
    severity="warning",
    title="Await.result blocks a thread",
    languages=_SCALA,
    classes=_SOURCE,
    rationale=(
        "Await.result parks the calling thread until the Future completes. On a "
        "request or actor thread, or inside another Future on a bounded execution "
        "context, it starves the pool and can deadlock it; a timeout throws instead of "
        "failing the Future. It belongs at the edge of a program (a main method, a "
        "script, a test). Test files, test-support and benchmark modules are not "
        "reported."
    ),
    hint="Compose with map/flatMap or a for-comprehension and return the Future.",
    tags={"scala", "concurrency", "performance"},
)
def await_result(ctx: FileContext) -> Iterator[Hit]:
    """``Await.result(future, timeout)``."""
    if _is_test_support(ctx.path):
        return
    for number, text in _changed_masked_lines(ctx):
        m = _AWAIT.search(text)
        if m is not None:
            yield Hit(number, column=m.start() + 1, evidence="Await.result")


# --- option-get -------------------------------------------------------------------------

# ``.get`` without an argument list: Option.get (also Try.get, and Java getters
# called without parentheses). ``.get(key)`` is a map lookup and
# ``.get[T]("path")`` a typed configuration read.
_GET = re.compile(r"([\w$)\]]{1,80})\s{0,20}\.\s{0,20}get(?![\w$])(?!\s{0,20}[(\[{=])")
_JAVA_HOLDERS = re.compile(
    r"(?i)(?:ref|atomic|counter|latch|local|holder|supplier|provider|lazy|promise)$"
)

# ``new FooProvider(...).get``: a javax.inject/Guice Provider, not an Option.
_PROVIDER_NAME = re.compile(r"Provider(?:\[[^\[\]]{0,200}\])?\s{0,20}$")
# ``xs.flatMap(lookup.get)``: Map.get passed as a function, not called.
_FUNCTION_ARG = re.compile(
    r"(?:map|flatMap|collect|foreach|filter|exists|forall|orElse|andThen|compose)\s{0,20}\(\s{0,20}$"
)
_MAX_BACK = 400


def _open_paren(text: str, close: int) -> int:
    """Offset of the ``(`` matching the ``)`` at ``close``, or -1."""
    depth = 0
    for i in range(close, max(-1, close - _MAX_BACK), -1):
        c = text[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _not_an_option(text: str, m: re.Match[str]) -> bool:
    receiver = m.group(1)
    if _JAVA_HOLDERS.search(receiver):
        return True
    end = m.end(1)
    if receiver.endswith(")"):
        start = _open_paren(text, end - 1)
        if start > 0 and _PROVIDER_NAME.search(text, max(0, start - 300), start):
            return True
    rest = text[m.end() :].lstrip()
    receiver_start = m.start(1)
    while receiver_start > 0 and (
        text[receiver_start - 1].isalnum() or text[receiver_start - 1] in "_.$"
    ):
        receiver_start -= 1
    return rest.startswith(")") and (
        _FUNCTION_ARG.search(text, max(0, receiver_start - 40), m.start(1)) is not None
    )


@rule(
    id="scala/option-get",
    severity="note",
    title="Option.get",
    languages=_SCALA,
    classes=_SOURCE,
    rationale=(
        "opt.get throws NoSuchElementException when the Option is None, so it "
        "reintroduces the null check Option exists to remove, as an exception at run "
        "time. Each new .get is a claim the value is present that the compiler cannot "
        "check. The rule has no types: Try.get and Java getters called without "
        "parentheses look the same, which is why it is a note. Test code is not "
        "reported."
    ),
    hint="Use getOrElse, fold, a match or a for-comprehension, or carry the Option further.",
    tags={"scala", "null-safety"},
)
def option_get(ctx: FileContext) -> Iterator[Hit]:
    """``.get`` with no argument list."""
    if _is_test_support(ctx.path):
        return
    for number, text in _changed_masked_lines(ctx):
        receivers = []
        first = None
        for m in _GET.finditer(text):
            receiver = m.group(1)
            if _not_an_option(text, m):
                continue
            if first is None:
                first = m.start(1)
            receivers.append(receiver + ".get")
        if first is not None:
            yield Hit(number, column=first + 1, evidence=" ".join(receivers)[:300])
