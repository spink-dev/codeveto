"""Ruby pack (SPEC 6.1, PLAN phase F): language bug patterns.

Every rule reads ``masked_code``: string, heredoc, ``%`` literal and comment
interiors are blanked while ``#{...}`` interpolations stay code, so a call that
is only mentioned in a string or a comment is never reported, and request data
interpolated into a string still is. Rules match on added lines and read the
surrounding masked text (a receiver chain, a call's arguments, a rescue body)
in bounded windows.

Request data is ``params`` (or ``request.params``) as a value: not an
instance variable, a symbol, a method of another receiver or a keyword label.
XSS (``html_safe``, ``raw``), ``eval`` and deserialization for Ruby live in
the ``security`` pack.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from codeveto.lexers import StringSpan
from codeveto.rules.base import FileContext, Hit, rule

_RUBY = frozenset({"ruby"})
_SOURCE = frozenset({"source"})

# Request data as a value: ``params`` or ``request.params``.
_PARAMS = re.compile(r"(?:(?<![\w@$:.])|(?<=request\.))params\b(?![?!]|:(?!:)|[ \t]{0,20}=[^=~>])")
_DECL = re.compile(
    r"(?:\bdef[ \t]{1,50}(?:self[ \t]{0,20}\.[ \t]{0,20})?|\balias(?:_method)?[ \t]{1,50}:?)$"
)
_WS = " \t\r\n"
_WINDOW = 4000  # how far a receiver or an argument list is followed


def _added_masked_lines(ctx: FileContext) -> Iterator[tuple[int, int, str]]:
    """``(line, offset of the line, masked text)`` of each added line."""
    masked = ctx.masked_code
    if not masked:
        return
    index = ctx.line_index
    for number in sorted(ctx.added_lines):
        if number > index.line_count:
            continue
        start = index.line_start(number)
        end = masked.find("\n", start)
        yield number, start, masked[start : end if end >= 0 else len(masked)]


def _params_at_top(masked: str, lo: int, hi: int) -> bool:
    """Does ``masked[lo:hi]`` read ``params`` outside any call argument or index?

    ``params[:type]``, ``params.fetch(:type).classify`` and ``"#{params[:k]}X"``
    (interpolation markers are blanked) count; ``MODELS.fetch(params[:m])`` and
    ``ALLOWED[params[:t]]`` look the value up in a fixed table and do not.
    """
    depth = 0
    pos = lo
    for m in _PARAMS.finditer(masked, lo, hi):
        for c in masked[pos : m.start()]:
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
        pos = m.start()
        if depth <= 0:
            return True
    return False


def _declared(before: str) -> bool:
    """Does the text before a name make it a definition (``def open``, ``alias``)?"""
    return _DECL.search(before[-120:]) is not None


def _starts_by_end(ctx: FileContext) -> tuple[dict[int, int], dict[int, int]]:
    """Start offsets of the outermost string literal and of the comment ending at each offset."""
    strings: dict[int, int] = {}
    for span in ctx.strings():
        prev = strings.get(span.end)
        if prev is None or span.start < prev:
            strings[span.end] = span.start
    return strings, {c.end: c.start for c in ctx.comments()}


def _open_of(masked: str, close: int, floor: int) -> int:
    """Offset of the bracket that opens the one at ``close``, or -1."""
    depth = 0
    for i in range(close, floor - 1, -1):
        c = masked[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _word(c: str) -> bool:
    return c.isalnum() or c in "_?!" or ord(c) > 127


def _skip_back(masked: str, k: int, floor: int, comments: dict[int, int]) -> int:
    """Last offset at or before ``k`` that is neither white space nor a comment."""
    while k >= floor:
        if k + 1 in comments:
            k = comments[k + 1] - 1
        elif masked[k] in _WS:
            k -= 1
        else:
            break
    return k


def _receiver_start(
    masked: str, dot: int, strings: dict[int, int], comments: dict[int, int]
) -> int:
    """Start of the receiver chain that ends just before ``masked[dot]`` (``.`` or ``&.``).

    Follows identifiers, ``@ivars``, constants with ``::``, method calls,
    indexing, string literals and ``.`` / ``&.`` links, including chains
    broken over lines with a leading or trailing dot.
    """
    floor = max(0, dot - _WINDOW)
    i = _skip_back(masked, dot - 1, floor, comments)
    start = dot
    while i >= floor:
        c = masked[i]
        if c in ")]}":
            j = _open_of(masked, i, floor)
            if j < 0:
                break
            start = j
            i = j - 1
            if c == "}":  # a block: ``items.map { ... }``
                while i >= floor and masked[i] in " \t":
                    i -= 1
            if i >= floor and (_word(masked[i]) or masked[i] in ")]"):
                continue  # a call or an index: the callee is part of this unit
        elif i + 1 in strings and strings[i + 1] >= floor:
            i = strings[i + 1] - 1
        elif _word(c):
            while i >= floor and _word(masked[i]):
                i -= 1
            while i >= floor and masked[i] in "@$":
                i -= 1
        else:
            break
        start = i + 1
        # A link to the previous unit: ``.``, ``&.`` or ``::``, maybe across a line break.
        k = i
        k = _skip_back(masked, k, floor, comments)
        if k >= floor and masked[k] == ".":
            k -= 1
            if k >= floor and masked[k] == "&":
                k -= 1
        elif k >= floor + 1 and masked[k] == ":" and masked[k - 1] == ":":
            k -= 2
        else:
            break
        k = _skip_back(masked, k, floor, comments)
        i = k
    return start


def _args(masked: str, at: int) -> tuple[int, int]:
    """Range of the first argument of a call whose name ends at ``at``.

    With parentheses: up to the first top-level comma or the closing
    parenthesis. Without: up to the first top-level comma, the end of the
    line, or a ``do``/``if``/``unless`` keyword. ``(at, at)`` when no argument
    follows (``send`` used as a value).
    """
    n = len(masked)
    limit = min(n, at + _WINDOW)
    i = at
    while i < limit and masked[i] in " \t":
        i += 1
    if i >= limit:
        return at, at
    paren = masked[i] == "(" and i == at
    if paren:
        i += 1
    elif i == at or not (masked[i].isalnum() or masked[i] in _ARG_START):
        return at, at
    lo = i
    depth = 0
    while i < limit:
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (c == "," or (not paren and c in "\r\n")):
            break
        elif depth == 0 and not paren and c == " ":
            m = _STOP_WORD.match(masked, i)
            if m:
                break
        i += 1
    return lo, i


_ARG_START = "_\"'`:@$%[(*&"
_STOP_WORD = re.compile(r" {1,20}(?:do|if|unless|while|until|and|or|then|rescue)\b")


# --- ruby/debugger -----------------------------------------------------------------

_DEBUGGER = re.compile(
    r"(?<![\w@$:.])(?:(binding)[ \t]{0,20}\.[ \t]{0,20}(pry|irb)|(byebug|debugger))\b"
    r"(?![?!=:]|[ \t]{0,20}(?:&?\.|=[^=~>]))"
)


@rule(
    id="ruby/debugger",
    severity="error",
    title="Debugger breakpoint left in the code",
    languages=_RUBY,
    rationale=(
        "`binding.pry`, `binding.irb`, `byebug` and `debugger` stop the process and wait "
        "for a console. Left in, they hang a web worker, a background job or the CI run "
        "on the first request that reaches them, and in a production console they open "
        "a REPL with full access to the process. A method or variable of your own named "
        "`debugger` (`def debugger`, `debugger.attach`, `debugger = ...`) is not reported."
    ),
    hint="Remove the breakpoint before committing.",
    tags={"ruby", "hygiene"},
)
def debugger(ctx: FileContext) -> Iterator[Hit]:
    """A ``binding.pry``/``binding.irb``/``byebug``/``debugger`` call."""
    for number, _, text in _added_masked_lines(ctx):
        for m in _DEBUGGER.finditer(text):
            if _declared(text[: m.start()]):
                continue
            name = f"binding.{m.group(2)}" if m.group(1) else m.group(3)
            yield Hit(number, column=m.start() + 1, evidence=name)
            break


# --- ruby/dynamic-send -------------------------------------------------------------

_SEND = re.compile(r"(?<![\w@$:])(send|public_send|__send__|const_get)\b(?![?!:])")
_CONSTANTIZE = re.compile(r"(&?\.)[ \t\r\n]{0,50}(constantize|safe_constantize)\b(?![?!:])")
_ALLOW_GUARD = re.compile(
    r"\b(?:if|unless)\b[^\n]{0,300}?(?:\.(?:include\?|in\?|member\?|key\?|has_key\?)|\bin\?)"
)


@rule(
    id="ruby/dynamic-send",
    severity="error",
    title="Method or class chosen by request parameters",
    languages=_RUBY,
    classes=_SOURCE,
    rationale=(
        "`send(params[:action])`, `public_send(params[:sort])`, "
        "`params[:type].constantize` and `const_get(params[:kind])` let the client name "
        "the method to call or the class to load. `send` reaches private methods "
        "(`destroy`, `system`, `instance_eval`), `public_send` still reaches every public "
        "one, and `constantize` can instantiate any class in the process. Only `params` "
        "itself is followed: a value copied into a local first is not seen. A call "
        "guarded on the same line by an allow-list (`if ALLOWED.include?(...)`) is not "
        "reported."
    ),
    hint="Map the parameter to a fixed list (a case or a hash of allowed methods or classes).",
    tags={"ruby", "security", "cwe-470"},
)
def dynamic_send(ctx: FileContext) -> Iterator[Hit]:
    """``send``/``public_send``/``const_get`` with ``params`` in the first argument,
    and ``constantize`` on a receiver that reads ``params``."""
    masked = ctx.masked_code
    spans: tuple[dict[int, int], dict[int, int]] | None = None
    for number, base, text in _added_masked_lines(ctx):
        found = False
        for m in _SEND.finditer(text):
            if _declared(text[: m.start()]):
                continue
            lo, hi = _args(masked, base + m.end())
            if not _params_at_top(masked, lo, hi):
                continue
            if _ALLOW_GUARD.search(text, m.end()):
                continue
            yield Hit(number, column=m.start() + 1, evidence=f"{m.group(1)}: params")
            found = True
            break
        if found:
            continue
        for m in _CONSTANTIZE.finditer(text):
            if spans is None:
                spans = _starts_by_end(ctx)
            dot = base + m.start(1)
            start = _receiver_start(masked, dot, *spans)
            if not _params_at_top(masked, start, dot):
                continue
            if _ALLOW_GUARD.search(text, m.end()):
                continue
            yield Hit(number, column=m.start(2) + 1, evidence=f"{m.group(2)}: params")
            break


# --- ruby/kernel-open --------------------------------------------------------------

_OPEN = re.compile(
    r"(?:(?<![\w@$:.])|(?<=Kernel\.)|(?<=URI\.))(?<!::)open\b(?![?!:]|[ \t]{0,20}=[^=~>])"
)
_OWN_OPEN = re.compile(
    r"^[ \t]{0,200}(?:def[ \t]{1,50}(?:self[ \t]{0,20}\.[ \t]{0,20})?open\b"
    r"|class[ \t]{1,50}(?:::)?File\b|class[ \t]{0,20}<<[ \t]{0,20}File\b)",
    re.MULTILINE,
)
_IDENT = re.compile(r"(?<![\w@$:])[@$]{0,2}[A-Za-z_]\w{0,100}[?!]?")
_SAFE_NAMES = frozenset(
    {"File", "join", "expand_path", "dirname", "basename", "__dir__", "__FILE__", "Dir", "pwd"}
    | {"Rails", "root", "Pathname", "to_s", "to_path", "freeze"}
)
_CONST = re.compile(r"[A-Z][A-Z0-9_]{0,100}")


def _defines_open(ctx: FileContext) -> bool:
    """Does the file define its own ``open`` (or reopen ``File``)?"""
    masked = ctx.masked_code
    return _OWN_OPEN.search(masked) is not None


def _literal_only(arg: str) -> bool:
    """Is the masked argument built only from literals and safe path helpers?"""
    for m in _IDENT.finditer(arg):
        name = m.group(0)
        if name in _SAFE_NAMES or _CONST.fullmatch(name):
            continue
        return False
    return True


@rule(
    id="ruby/kernel-open",
    severity="error",
    title="Kernel#open on a value that can start a command",
    languages=_RUBY,
    classes=_SOURCE,
    rationale=(
        "`Kernel#open` (and `open-uri`'s patched version) runs a shell command when its "
        'argument starts with `|`: `open("|ls")` spawns `ls`. Called with request '
        "parameters, or with a literal that starts with `|`, it is command execution "
        "(error). With any other variable it is still one path-check away from it and "
        "also reads URLs when open-uri is loaded (warning). A path built only from "
        "literals, constants, `__dir__` and `File.join`/`Rails.root` is not reported, nor "
        "are `File.open` or a file that defines its own `open`. open-uri's `URI.open` "
        "hands any string that is not an absolute URL to `Kernel#open`, so it is an "
        "error with `params` or a `|` literal too; with any other variable it is an "
        "ordinary download and is not reported."
    ),
    hint="Use File.open or File.read for files, URI.open for URLs, Open3 for commands.",
    tags={"ruby", "security", "cwe-78"},
)
def kernel_open(ctx: FileContext) -> Iterator[Hit]:
    """``open``/``Kernel.open``/``URI.open`` whose first argument is not a fixed path."""
    masked = ctx.masked_code
    text_all = ctx.new_text or ""
    own: bool | None = None
    starts: dict[int, StringSpan] | None = None
    for number, base, text in _added_masked_lines(ctx):
        for m in _OPEN.finditer(text):
            if _declared(text[: m.start()]):
                continue
            before = text[: m.start()]
            uri = before.endswith("URI.")
            if not uri and not before.endswith("Kernel."):
                if own is None:
                    own = _defines_open(ctx)
                if own:
                    continue
            name = "URI.open" if uri else "open"
            lo, hi = _args(masked, base + m.end())
            if lo >= hi:
                continue
            arg = masked[lo:hi]
            if starts is None:
                starts = {s.start: s for s in ctx.strings()}
            first = lo + len(arg) - len(arg.lstrip(_WS))
            span = starts.get(first)
            evidence = None
            severity = None
            if span is not None:
                content = text_all[span.content_start : span.content_end]
                if content.startswith("|"):
                    evidence = f"{name}: |"
            if evidence is None and _PARAMS.search(arg):
                evidence = f"{name}: params"
            if evidence is None:
                if uri or _literal_only(arg):
                    continue
                evidence = "open: variable"
                severity = "warning"
            yield Hit(number, column=m.start() + 1, evidence=evidence, severity=severity)
            break


# --- ruby/permit-all ---------------------------------------------------------------

_PERMIT_ALL = re.compile(r"(&?\.)[ \t\r\n]{0,50}permit!(?![\w=])")


@rule(
    id="ruby/permit-all",
    severity="warning",
    title="params.permit! allows every attribute",
    languages=_RUBY,
    classes=_SOURCE,
    rationale=(
        "`permit!` marks the whole parameter hash, nested hashes included, as safe for "
        "mass assignment, so a client can set any attribute the model has: `admin`, "
        "`role`, `user_id`, `confirmed_at`. Strong parameters exist to list what a form "
        "may change. It can be fine for a hash that never reaches a model (a search "
        "filter passed to a query object), which is why this is a warning."
    ),
    hint="List the allowed attributes: params.require(:user).permit(:name, :email).",
    tags={"ruby", "rails", "security", "cwe-915"},
)
def permit_all(ctx: FileContext) -> Iterator[Hit]:
    """``.permit!`` on a receiver chain that reads ``params``."""
    masked = ctx.masked_code
    spans: tuple[dict[int, int], dict[int, int]] | None = None
    for number, base, text in _added_masked_lines(ctx):
        for m in _PERMIT_ALL.finditer(text):
            if spans is None:
                spans = _starts_by_end(ctx)
            dot = base + m.start(1)
            start = _receiver_start(masked, dot, *spans)
            if not _params_at_top(masked, start, dot):
                continue
            yield Hit(number, column=m.start(1) + 1, evidence="permit!")
            break


# --- ruby/rescue-exception ---------------------------------------------------------

_RESCUE = re.compile(r"(?:^|;)[ \t]{0,200}rescue\b([^;\n]{0,500})")
_EXCEPTION = re.compile(r"(?<![\w:])(?:::)?Exception\b(?![ \t]{0,20}::)")
_RERAISE = re.compile(r"(?<![\w@$:.])(?:raise|fail|exit!?|abort)\b(?![?:])")
_BODY_LINES = 200


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _body_reraises(ctx: FileContext, number: int, rest: str) -> bool:
    """Does the rescue clause on ``number`` re-raise, exit or abort?"""
    if _RERAISE.search(rest):
        return True
    masked = ctx.masked_code
    index = ctx.line_index
    first = masked[index.line_start(number) : masked.find("\n", index.line_start(number))]
    depth = _indent(first)
    last = min(index.line_count, number + _BODY_LINES)
    for n in range(number + 1, last + 1):
        start = index.line_start(n)
        end = masked.find("\n", start)
        line = masked[start : end if end >= 0 else len(masked)]
        if not line.strip():
            continue
        if _indent(line) <= depth:
            return False
        if _RERAISE.search(line):
            return True
    return False


@rule(
    id="ruby/rescue-exception",
    severity="warning",
    title="rescue Exception swallows interrupts and exits",
    languages=_RUBY,
    classes=_SOURCE,
    rationale=(
        "`Exception` is the root of every Ruby error, including `Interrupt` (Ctrl-C), "
        "`SignalException` (SIGTERM from a deploy), `SystemExit` (`exit`) and "
        "`NoMemoryError`. Rescuing it keeps a process alive that was told to stop and "
        "hides out-of-memory and syntax errors from `require`. A bare `rescue` or "
        "`rescue StandardError` catches application errors only. A clause that "
        "re-raises (`raise`), exits or aborts is not reported: that is the right "
        "shape for top-level cleanup and error reporting."
    ),
    hint="Rescue StandardError (or the specific errors you expect), or re-raise after cleanup.",
    tags={"ruby", "robustness"},
)
def rescue_exception(ctx: FileContext) -> Iterator[Hit]:
    """``rescue Exception`` (alone or in a list) whose clause does not re-raise."""
    for number, _, text in _added_masked_lines(ctx):
        for m in _RESCUE.finditer(text):
            clause = m.group(1)
            arrow = clause.find("=>")
            classes = clause if arrow < 0 else clause[:arrow]
            then = re.search(r"\bthen\b", classes)
            if then:
                classes = classes[: then.start()]
            exc = _EXCEPTION.search(classes)
            if exc is None:
                continue
            rest = text[m.end(1) - len(clause) + len(classes) :]
            if _body_reraises(ctx, number, rest):
                continue
            yield Hit(number, column=m.start(1) + exc.start() + 1, evidence="rescue Exception")
            break
