"""Perl pack (SPEC 6.1, PLAN phase F): Perl bug patterns.

Both rules read ``masked_code``, where string, ``q``-family, heredoc, regex,
comment and POD interiors are blanked with their delimiters kept, so a call
or pragma that only appears in text never counts. ``two-arg-open`` reads the
raw text of the mode-and-path argument from the string spans to tell a
constant from an interpolated one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, rule

_PERL = frozenset({"perl"})
_SOURCE = frozenset({"source"})

# --- two-arg-open -----------------------------------------------------------------------

_OPEN = re.compile(r"(?<![\w$@%&*:>'\"-])(?:CORE::)?open(?![\w:'])")
_SUB_BEFORE = re.compile(r"(?:\bsub|->|::|\{)\s{0,20}$")
_LOW_PRECEDENCE = re.compile(r"(?:or|and|xor|unless|if|until|while|foreach|for)(?![\w])")
_MAX_ARGS_CHARS = 2000
_CLOSE = {")": "(", "]": "[", "}": "{"}
_INTERPOLATING = ('"', "qq", "<<")


def _split_args(masked: str, start: int) -> tuple[list[tuple[int, int]], int] | None:
    """Top-level argument ranges of the call whose arguments begin at ``start``.

    Returns ``None`` when the call is not followed by an argument list the
    scan understands (an unbalanced bracket, or text past the bound).
    """
    n = len(masked)
    i = start
    while i < n and masked[i] in " \t\r\n":
        i += 1
    parenthesized = i < n and masked[i] == "("
    if parenthesized:
        i += 1
    limit = min(n, i + _MAX_ARGS_CHARS)
    args: list[tuple[int, int]] = []
    arg_start = i
    depth: list[str] = []
    while i < limit:
        c = masked[i]
        if c in "([{":
            depth.append(c)
        elif c in ")]}":
            if depth:
                if depth.pop() != _CLOSE[c]:
                    return None
            else:
                if parenthesized and c == ")":
                    args.append((arg_start, i))
                    return args, i
                if parenthesized:
                    return None
                args.append((arg_start, i))
                return args, i
        elif not depth:
            if c == "," or (c == "=" and masked.startswith("=>", i)):
                args.append((arg_start, i))
                i += 2 if c == "=" else 1
                arg_start = i
                continue
            if c == ";" and not parenthesized:
                args.append((arg_start, i))
                return args, i
            if c == "|" and masked.startswith("||", i) and not parenthesized:
                args.append((arg_start, i))
                return args, i
            if (
                not parenthesized
                and c.isalpha()
                and (i == 0 or not (masked[i - 1].isalnum() or masked[i - 1] in "_$@%&:"))
                and _LOW_PRECEDENCE.match(masked, i)
            ):
                args.append((arg_start, i))
                return args, i
        i += 1
    if not parenthesized and i >= n:
        args.append((arg_start, i))
        return args, i
    return None


def _is_constant(ctx: FileContext, spans: dict[int, StringSpan], start: int, end: int) -> bool:
    """Whether ``masked[start:end]`` is one string literal with nothing interpolated."""
    masked = ctx.masked_code
    while start < end and masked[start] in " \t\r\n":
        start += 1
    while end > start and masked[end - 1] in " \t\r\n":
        end -= 1
    span = spans.get(start)
    if span is None or span.end != end:
        return False
    text = ctx.new_text or ""
    opener = text[span.start : span.content_start]
    if not opener.startswith(_INTERPOLATING):
        return True  # single quotes or q{}: never interpolated
    content = text[span.content_start : span.content_end]
    return "$" not in content and "@" not in content


@rule(
    id="perl/two-arg-open",
    severity="warning",
    title="Two-argument open with an interpolated path",
    languages=_PERL,
    rationale=(
        "Two-argument open reads the mode from the same string as the file name, so "
        "a name that starts with >, < or + or ends with | changes what open does: it "
        "truncates a file, or runs a command. With a variable in that string, whoever "
        "controls the name controls the mode. The three-argument form keeps the mode "
        'apart. A constant second argument (">&STDERR", "-|") has nothing to '
        "inject and is not reported."
    ),
    hint="Use three-argument open with a lexical handle: open(my $fh, '<', $path).",
    tags={"perl", "security", "cwe-78"},
)
def two_arg_open(ctx: FileContext) -> Iterator[Hit]:
    """``open(FH, ">$file")`` and ``open FH, $path``."""
    if not ctx.added_lines:
        return
    masked = ctx.masked_code
    index = ctx.line_index
    spans: dict[int, StringSpan] | None = None
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        line_start = index.line_start(number)
        line_end = masked.find("\n", line_start)
        line = masked[line_start : line_end if line_end >= 0 else len(masked)]
        for m in _OPEN.finditer(line):
            if _SUB_BEFORE.search(line, 0, m.start()):
                continue
            rest = line[m.end() :].lstrip()
            if rest.startswith(("=>", "}", "=", ",")) and not rest.startswith("=="):
                continue  # a hash key or a plain word
            parsed = _split_args(masked, line_start + m.end())
            if parsed is None:
                continue
            args, end = parsed
            args = [(a, b) for a, b in args if masked[a:b].strip()]
            if len(args) != 2:
                continue
            if spans is None:
                spans = {s.start: s for s in ctx.strings()}
            if _is_constant(ctx, spans, *args[1]):
                continue
            raw = (ctx.new_text or "")[line_start + m.start() : end]
            yield Hit(
                number,
                column=m.start() + 1,
                evidence=" ".join(raw.split())[:200],
            )
            break


# --- no-strict --------------------------------------------------------------------------

_USE = re.compile(
    r"(?<![\w$@%&:])use\s{1,20}(v?\d{1,3}(?:\.[\d_]{1,12}){0,2}(?![\w:])|[A-Za-z_][\w:]{0,80})"
)
_STRICT_MODULES = frozenset(
    {
        "strict",
        "strictures",
        "common::sense",
        "Modern::Perl",
        "Moose",
        "Moose::Role",
        "Moo",
        "Moo::Role",
        "Mouse",
        "Mouse::Role",
        "Mojo::Base",
        "Mojolicious::Lite",
        "Dancer",
        "Dancer2",
        "Role::Tiny",
        "Test2::V0",
        "Test::Most",
        "Test::Modern",
        "perl5i::2",
        "perl5i::latest",
    }
)
_MIN_CODE_LINES = 3
# Helper modules of a test suite (t/lib/Fixture.pm) are test code too.
_TEST_DIR = re.compile(r"(?:^|/)x?t/")
# A script or module declares a package, defines a sub or loads a module; a
# file without any (and without a shebang) is data read with do FILE.
_PROGRAM = re.compile(r"(?<![\w$@%&:>])(?:package|sub|use|require)\s")


def _version_enables_strict(token: str) -> bool:
    """``use v5.12`` and later (``5.012``, ``5.12.0``, ``v5.36``) turn strict on."""
    v = (token[1:] if token.startswith("v") else token).replace("_", "")
    parts = v.split(".")
    if not parts[0].isdigit():
        return False
    major = int(parts[0])
    if major != 5 or len(parts) == 1:
        return major > 5
    if token.startswith("v") or len(parts) == 3:
        minor = int(parts[1])
    else:
        minor = int(parts[1][:3].ljust(3, "0"))
    return minor >= 12


@rule(
    id="perl/no-strict",
    severity="note",
    title="New Perl file without use strict",
    languages=_PERL,
    classes=_SOURCE,
    rationale=(
        "Without strict, a misspelt variable is a new global, a string can be used as "
        "a variable name and barewords pass as strings: typos run instead of failing "
        "at compile time. Only new scripts and modules are reported. use strict, "
        "use v5.12 or later, and modules that switch strict on for their caller (Moose, "
        "Moo, Mojo::Base, Modern::Perl, strictures and others) all count. Test files "
        "and modules below t/ and xt/ are not reported."
    ),
    hint="Start the file with use strict; use warnings; (or use v5.36;).",
    tags={"perl", "correctness"},
)
def no_strict(ctx: FileContext) -> Iterator[Hit]:
    """An added ``.pl``/``.pm`` file that never enables strict."""
    if ctx.old_text is not None or 1 not in ctx.added_lines or _TEST_DIR.search(ctx.path):
        return
    lines = ctx.masked_code.split("\n")
    code_lines = 0
    program = (ctx.new_text or "").startswith("#!")
    for raw in lines:
        line = raw.strip()
        if line.startswith(("__END__", "__DATA__")):
            break
        if line and line != "1;" and not line.startswith("#"):
            code_lines += 1
            program = program or _PROGRAM.search(line) is not None
    if code_lines < _MIN_CODE_LINES or not program:
        return  # a data file loaded with do FILE (a hash, a table), not a program
    for raw in lines:
        for m in _USE.finditer(raw):
            token = m.group(1)
            if token in _STRICT_MODULES or _version_enables_strict(token):
                return
    yield Hit(1, evidence="no use strict")
