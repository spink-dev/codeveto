"""Elixir pack (SPEC 6.1, PLAN phase F): Elixir bug patterns.

Every rule reads ``masked_code``: string, charlist, heredoc, sigil and
comment interiors are blanked while ``#{...}`` interpolations stay code.
Test code is the ``test`` file class (``test/``, ``*_test.exs``) plus
benchmark and test-support directories the language table does not class.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, rule

_ELIXIR = frozenset({"elixir"})
_SOURCE = frozenset({"source"})

_TEST_SUPPORT = re.compile(r"(?:^|/)(?:bench|benchmarks?|test_?support|test_?helpers?)/")


def _is_test_support(path: str) -> bool:
    return _TEST_SUPPORT.search(path) is not None


def _changed_masked_lines(ctx: FileContext) -> Iterator[tuple[int, int, str]]:
    masked = ctx.masked_code
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, start, masked[start : end if end >= 0 else len(masked)]


# --- string-to-atom ---------------------------------------------------------------------

_TO_ATOM = re.compile(
    r"(?<![\w.:])(?P<call>String\s{0,20}\.\s{0,20}to_atom|List\s{0,20}\.\s{0,20}to_atom"
    r"|:erlang\s{0,20}\.\s{0,20}(?:binary|list)_to_atom)(?![\w?!])"
)
# Mix tasks and other build tooling run on a developer's machine with their
# own arguments; the atom table of a server never sees that input.
_MIX_TASK = re.compile(r"(?:^|/)(?:lib/mix|mix/tasks)/")
_PIPE_BEFORE = re.compile(r"\|>\s{0,20}$")
_PARAMS = re.compile(r"(?<![\w@:])params(?![\w?!:])")
_MAX_ARG_CHARS = 1000
_MAX_PIPE_LINES = 20


def _argument(masked: str, open_paren: int) -> tuple[int, int] | None:
    """The range inside the parentheses that open at ``open_paren``, or ``None``."""
    depth = 0
    limit = min(len(masked), open_paren + _MAX_ARG_CHARS)
    for i in range(open_paren, limit):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return open_paren + 1, i
    return None


def _pipe_source(ctx: FileContext, number: int, upto: int) -> str:
    """The masked text piped into a call at ``upto`` on line ``number``.

    A pipeline written one stage per line (``params["kind"]`` then
    ``|> String.to_atom()``) is followed back to its head, at most
    ``_MAX_PIPE_LINES`` lines.
    """
    masked = ctx.masked_code
    index = ctx.line_index
    start = index.line_start(number)
    parts = [masked[start:upto]]
    k = number
    while k > 1 and number - k < _MAX_PIPE_LINES and parts[-1].lstrip().startswith("|>"):
        k -= 1
        s = index.line_start(k)
        e = masked.find("\n", s)
        parts.append(masked[s : e if e >= 0 else len(masked)])
    return "\n".join(reversed(parts))


def _is_constant(ctx: FileContext, masked: str, start: int, end: int) -> bool:
    """Whether the argument is one string literal without interpolation."""
    while start < end and masked[start] in " \t\r\n":
        start += 1
    while end > start and masked[end - 1] in " \t\r\n":
        end -= 1
    for span in ctx.strings():
        if span.start == start:
            return span.end == end and not span.interpolations
        if span.start > start:
            break
    return False


@rule(
    id="elixir/string-to-atom",
    severity="error",
    title="String converted to an atom",
    languages=_ELIXIR,
    classes=_SOURCE,
    rationale=(
        "Atoms are never garbage-collected and the BEAM has a fixed atom table "
        "(about a million by default): once it is full the whole node crashes. "
        "Converting outside input to atoms with String.to_atom (or List.to_atom, "
        ":erlang.binary_to_atom) lets a caller fill it by sending new values. On request "
        "params this is an error; on other values it is a warning, since many only ever "
        "see a known set. A literal argument is not reported, nor are test code and "
        "Mix tasks (lib/mix/), which only see a developer's command-line input."
    ),
    hint=(
        "Use String.to_existing_atom, or map the allowed strings to atoms explicitly "
        "and keep anything else a string."
    ),
    tags={"elixir", "security", "dos", "cwe-400"},
)
def string_to_atom(ctx: FileContext) -> Iterator[Hit]:
    """``String.to_atom(x)`` and ``x |> String.to_atom()``."""
    if _is_test_support(ctx.path) or _MIX_TASK.search(ctx.path):
        return
    masked = ctx.masked_code
    for number, offset, text in _changed_masked_lines(ctx):
        for m in _TO_ATOM.finditer(text):
            after = m.end()
            while after < len(text) and text[after] in " \t":
                after += 1
            piped = _PIPE_BEFORE.search(text, 0, m.start()) is not None
            source = ""
            if piped:
                source = _pipe_source(ctx, number, offset + m.start())
            if after < len(text) and text[after] == "(":
                arg = _argument(masked, offset + after)
                if arg is not None:
                    if not piped and _is_constant(ctx, masked, *arg):
                        continue
                    source += masked[arg[0] : arg[1]]
            elif not piped:
                source = text[after:]
            strong = _PARAMS.search(source) is not None
            call = "".join(m.group("call").split())
            yield Hit(
                number,
                column=m.start() + 1,
                message=f"{call} on request params" if strong else None,
                evidence=call + (" params" if strong else ""),
                severity=None if strong else "warning",
            )
            break


# --- io-inspect -------------------------------------------------------------------------

_IO_INSPECT = re.compile(r"(?<![\w.:])IO\s{0,20}\.\s{0,20}inspect(?![\w?!])")


@rule(
    id="elixir/io-inspect",
    severity="note",
    title="IO.inspect left in code",
    languages=_ELIXIR,
    classes=_SOURCE,
    rationale=(
        "IO.inspect is the usual print-debugging call: it writes to standard output "
        "and returns its argument, so it slips into a pipeline unnoticed and ships. In "
        "production it bypasses Logger levels and metadata and can print request data "
        "or secrets. Test code is not reported."
    ),
    hint="Remove it, or log through Logger at debug level.",
    tags={"elixir", "debug"},
)
def io_inspect(ctx: FileContext) -> Iterator[Hit]:
    """``IO.inspect(x)`` and ``|> IO.inspect()``."""
    if _is_test_support(ctx.path):
        return
    for number, _offset, text in _changed_masked_lines(ctx):
        m = _IO_INSPECT.search(text)
        if m is not None:
            yield Hit(number, column=m.start() + 1, evidence="IO.inspect")
