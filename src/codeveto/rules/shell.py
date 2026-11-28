"""Shell pack (SPEC 6.1, 6.5): bug patterns in shell scripts.

``shell/`` owns ``.sh`` files and shebang scripts (SPEC 6.1); workflow
``run:`` blocks belong to ``ci/``. Every rule here also reads the ``RUN``
commands and heredoc bodies of Dockerfiles (``FileContext.embedded_scripts()``),
whose ``docker/`` pack has no rules of its own for them.

The rules share a small word splitter (:func:`commands`) that reads shell
the way the shell does as far as these rules need: simple commands with
their words, each word a list of literal, quoted, ``$VAR``/``${...}`` and
``$(...)``/``<(...)`` parts. Comments and heredoc bodies are blanked first
with the lexer's spans, so text that only mentions a command is never read
as one. It is a reader, not a parser: unbalanced input stops at the end of
the text, and every loop moves forward, so it is linear in the text size.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from codeveto import lexers
from codeveto.lexers import LexResult
from codeveto.rules.base import FileContext, Hit, rule

# --- Reading shell words -------------------------------------------------------------

_SPECIAL_PARAMS = frozenset("@*#?$!-0123456789")
_OPERATORS = (":-", ":=", ":?", ":+", "-", "=", "?", "+", "%%", "%", "##", "#", "//", "/")
_OPERATORS += ("^^", "^", ",,", ",", ":")
_META = frozenset(" \t\n;&|<>()")
_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"})
_KEYWORDS |= frozenset({"fi", "done", "esac", "in"})


@dataclass(frozen=True, slots=True)
class Part:
    """One piece of a word.

    ``kind`` is ``lit`` (unquoted or double-quoted literal text), ``sq``
    (single-quoted or ``$'...'``), ``var`` (a parameter expansion: ``text`` is
    the name, ``op`` the operator inside ``${...}`` and ``arg`` what follows
    it), ``cmd`` (``$(...)`` or backticks), ``proc`` (``<(...)``/``>(...)``) or
    ``arith`` (``$((...))``). For ``cmd`` and ``proc`` ``text`` is the inner
    script and ``start`` its offset in the scanned text.
    """

    kind: str
    text: str
    start: int
    op: str = ""
    arg: str = ""
    quoted: bool = False


@dataclass(slots=True)
class Word:
    start: int
    end: int
    raw: str
    parts: list[Part] = field(default_factory=list)

    @property
    def literal(self) -> str | None:
        """The word's text if it is made only of literal parts, else ``None``."""
        if all(p.kind in ("lit", "sq") for p in self.parts):
            return "".join(p.text for p in self.parts)
        return None

    @property
    def flat(self) -> str:
        """Literal parts as text, every expansion as a NUL placeholder."""
        return "".join(p.text if p.kind in ("lit", "sq") else "\0" for p in self.parts)


@dataclass(slots=True)
class Command:
    """A simple command: its words (assignments included) and what ended it."""

    words: list[Word]
    sep: str


def _skip_quoted(text: str, i: int, end: int) -> int:
    """Index after the quoted string or escape starting at ``text[i]``."""
    c = text[i]
    if c == "\\":
        return min(i + 2, end)
    if c == "'":
        j = text.find("'", i + 1, end)
        return end if j < 0 else j + 1
    # Double quote or backtick: backslash escapes the next character.
    j = i + 1
    while j < end:
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == c:
            return j + 1
        j += 1
    return end


def _match(text: str, i: int, end: int, opening: str, closing: str) -> int:
    """Index of the ``closing`` that balances the ``opening`` before ``i`` (or ``end``)."""
    depth = 1
    while i < end:
        c = text[i]
        if c in "\\'\"`":
            i = _skip_quoted(text, i, end)
            continue
        if c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return end


def _name_end(text: str, i: int, end: int) -> int:
    j = i
    while j < end and (text[j].isalnum() or text[j] == "_"):
        j += 1
    return j


def _braced(inner: str, start: int, quoted: bool) -> Part:
    """``${...}`` content as a ``var`` part."""
    op = ""
    body = inner
    if body.startswith("#") and len(body) > 1 and body[1] not in "}":
        op, body = "#len", body[1:]
    elif body.startswith("!"):
        op, body = "!", body[1:]
    if body[:1] and (body[0].isalpha() or body[0] == "_"):
        k = _name_end(body, 0, len(body))
    elif body[:1] and body[0] in _SPECIAL_PARAMS:
        k = 1
    else:
        return Part("var", "", start, op="?unknown", quoted=quoted)
    name, rest = body[:k], body[k:]
    if rest.startswith("["):
        close = rest.find("]")
        rest = rest[close + 1 :] if close >= 0 else ""
    if not op:
        for candidate in _OPERATORS:
            if rest.startswith(candidate):
                op, rest = candidate, rest[len(candidate) :]
                break
    return Part("var", name, start, op=op, arg=rest, quoted=quoted)


def _dollar(text: str, i: int, end: int, quoted: bool) -> tuple[Part, int]:
    """The expansion starting at ``text[i] == "$"`` and the index after it."""
    nxt = text[i + 1] if i + 1 < end else ""
    if text.startswith("$((", i, end):
        close = _match(text, i + 3, end, "(", ")")
        after = close + 2 if text.startswith("))", close, end) else min(close + 1, end)
        return Part("arith", text[i + 3 : close], i + 3, quoted=quoted), after
    if nxt == "(":
        close = _match(text, i + 2, end, "(", ")")
        return Part("cmd", text[i + 2 : close], i + 2, quoted=quoted), min(close + 1, end)
    if nxt == "{":
        close = _match(text, i + 2, end, "{", "}")
        return _braced(text[i + 2 : close], i, quoted), min(close + 1, end)
    if nxt and (nxt.isalpha() or nxt == "_"):
        k = _name_end(text, i + 1, end)
        return Part("var", text[i + 1 : k], i, quoted=quoted), k
    if nxt and nxt in _SPECIAL_PARAMS:
        return Part("var", nxt, i, quoted=quoted), i + 2
    if nxt == "'" and not quoted:
        j = i + 2
        while j < end and text[j] != "'":
            j += 2 if text[j] == "\\" else 1
        return Part("sq", text[i + 2 : min(j, end)], i), min(j + 1, end)
    return Part("lit", "$", i, quoted=quoted), i + 1


def _double_quoted(text: str, i: int, end: int, parts: list[Part]) -> int:
    """Parts of the double-quoted string opening at ``text[i]``; index after it."""
    j = i + 1
    buf: list[str] = []
    buf_start = j

    def flush() -> None:
        if buf:
            parts.append(Part("lit", "".join(buf), buf_start, quoted=True))
            buf.clear()

    while j < end:
        c = text[j]
        if c == '"':
            flush()
            return j + 1
        if c == "\\" and j + 1 < end:
            if text[j + 1] != "\n":
                buf.append(text[j + 1] if text[j + 1] in '$`"\\' else text[j : j + 2])
            j += 2
            continue
        if c == "$":
            flush()
            part, j = _dollar(text, j, end, True)
            parts.append(part)
            buf_start = j
            continue
        if c == "`":
            flush()
            close = _skip_quoted(text, j, end)
            parts.append(Part("cmd", text[j + 1 : max(close - 1, j + 1)], j + 1, quoted=True))
            j = close
            buf_start = j
            continue
        if not buf:
            buf_start = j
        buf.append(c)
        j += 1
    flush()
    return end


def _word(text: str, i: int, end: int) -> tuple[Word, int]:
    """The word starting at ``text[i]`` (not a metacharacter) and the index after it."""
    start = i
    parts: list[Part] = []
    buf: list[str] = []
    buf_start = i

    def flush() -> None:
        if buf:
            parts.append(Part("lit", "".join(buf), buf_start))
            buf.clear()

    while i < end:
        c = text[i]
        if c in "<>" and text.startswith("(", i + 1) and i == start:
            close = _match(text, i + 2, end, "(", ")")
            parts.append(Part("proc", text[i + 2 : close], i + 2))
            i = min(close + 1, end)
            continue
        if c in _META:
            break
        if c == "\\":
            if text.startswith("\n", i + 1):
                i += 2
                continue
            if not buf:
                buf_start = i
            buf.append(text[i + 1 : i + 2])
            i += 2
            continue
        if c == "'":
            flush()
            close = _skip_quoted(text, i, end)
            parts.append(Part("sq", text[i + 1 : max(close - 1, i + 1)], i + 1))
            i = close
            buf_start = i
            continue
        if c == '"':
            flush()
            i = _double_quoted(text, i, end, parts)
            buf_start = i
            continue
        if c == "$":
            flush()
            part, i = _dollar(text, i, end, False)
            parts.append(part)
            buf_start = i
            continue
        if c == "`":
            flush()
            close = _skip_quoted(text, i, end)
            parts.append(Part("cmd", text[i + 1 : max(close - 1, i + 1)], i + 1))
            i = close
            buf_start = i
            continue
        if not buf:
            buf_start = i
        buf.append(c)
        i += 1
    flush()
    return Word(start, i, text[start:i], parts), i


def commands(text: str, start: int = 0, end: int | None = None) -> Iterator[Command]:
    """Simple commands of ``text[start:end]`` in order.

    Redirections (``> file``, ``2>&1``, ``<<EOF``) are dropped with their
    targets; ``(``, ``)``, newlines and the list and pipeline operators end a
    command, and ``Command.sep`` says which.
    """
    end = len(text) if end is None else end
    i = start
    words: list[Word] = []
    while i < end:
        c = text[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "\\" and text.startswith("\n", i + 1):
            i += 2
            continue
        if c == "#" and not words:
            nl = text.find("\n", i, end)
            i = end if nl < 0 else nl
            continue
        if c in "\n;&|()":
            sep = text[i : i + 2] if text[i : i + 2] in ("&&", "||", ";;", "|&") else c
            if words or sep in ("|", "|&"):
                yield Command(words, sep)
            words = []
            i += len(sep)
            continue
        if c in "<>" and not text.startswith("(", i + 1):
            # A redirection: an fd number before it was read as a word.
            if words and words[-1].end == i and words[-1].raw.isdigit():
                words.pop()
            j = i
            while j < end and text[j] in "<>&|-":
                j += 1
            while j < end and text[j] in " \t":
                j += 1
            if j < end and text[j] not in _META:
                _, j = _word(text, j, end)
            i = max(j, i + 1)
            continue
        word, i = _word(text, i, end)
        words.append(word)
    if words:
        yield Command(words, "")


# --- Command structure --------------------------------------------------------------

_WRAPPERS = frozenset({"sudo", "doas", "command", "builtin", "exec", "nohup", "env", "nice"})
_WRAPPER_ARGS = frozenset({"-u", "-g", "-C", "-h", "-p", "-n"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"})
_DECLARE = frozenset({"local", "export", "readonly", "declare", "typeset"})


def _is_assignment(word: Word) -> str | None:
    """The variable name if ``word`` is ``NAME=value`` (or ``NAME+=``, ``NAME[i]=``)."""
    first = word.parts[0] if word.parts else None
    if first is None or first.kind != "lit" or first.quoted:
        return None
    text = first.text
    k = _name_end(text, 0, len(text))
    if k == 0 or text[0].isdigit():
        return None
    rest = text[k:]
    if rest.startswith("["):
        close = rest.find("]")
        rest = rest[close + 1 :] if close >= 0 else ""
    return text[:k] if rest.startswith(("=", "+=")) else None


def _value_parts(word: Word) -> list[Part]:
    first = word.parts[0]
    eq = first.text.find("=")
    tail = first.text[eq + 1 :]
    head = [Part("lit", tail, first.start + eq + 1)] if tail else []
    return head + word.parts[1:]


def _non_empty(parts: list[Part]) -> bool:
    """Is a value made of ``parts`` certainly non-empty?

    Any literal character makes it so, as do ``${X:-default}`` with a
    literal default and ``$(mktemp ...)`` or ``$(pwd)``. A bare ``$OTHER`` or
    any other command substitution can be empty.
    """
    for p in parts:
        if p.kind in ("lit", "sq") and p.text:
            return True
        if p.kind == "var" and p.op in (":-", ":=", "-", "=") and p.arg.strip("\"'"):
            return True
        if p.kind == "var" and p.op == "#len":
            return True
        if p.kind == "cmd":
            inner = p.text.strip()
            if inner == "pwd" or inner.startswith("mktemp"):
                return True
        if p.kind == "arith":
            return True
    return False


def split_command(cmd: Command) -> tuple[list[Word], list[Word]]:
    """``(prefix assignments, words from the command name on)``, keywords skipped."""
    words = cmd.words
    i = 0
    while i < len(words) and words[i].literal in _KEYWORDS:
        i += 1
    assigns: list[Word] = []
    while i < len(words) and _is_assignment(words[i]):
        assigns.append(words[i])
        i += 1
    return assigns, words[i:]


def unwrap(words: list[Word]) -> tuple[list[Word], bool]:
    """Words from the real command on, past ``sudo``, ``env`` and similar wrappers.

    Also says whether ``sudo`` or ``doas`` was among them.
    """
    elevated = False
    i = 0
    while i < len(words):
        name = _basename(words[i].literal or "")
        if name not in _WRAPPERS:
            break
        elevated = elevated or name in ("sudo", "doas")
        i += 1
        while i < len(words):
            lit = words[i].literal or ""
            if name == "env" and _is_assignment(words[i]):
                i += 1
            elif lit.startswith("-") and lit != "-":
                i += 2 if lit in _WRAPPER_ARGS and name in ("sudo", "doas") else 1
            else:
                break
    return words[i:], elevated


def _basename(name: str) -> str:
    return name.rsplit("/", 1)[-1]


def command_name(words: list[Word]) -> str:
    return _basename(words[0].literal or "") if words else ""


# --- Blanking comments and heredoc bodies -------------------------------------------


def code_view(text: str, result: LexResult) -> str:
    """``text`` with comments and heredoc bodies blanked (strings kept), same length."""
    strings, comments = lexers.flatten(result)
    ranges: list[tuple[int, int]] = [(c.start, c.end) for c in comments]
    ranges += [(s.content_start, s.content_end) for s in strings if s.kind == "heredoc"]
    if not ranges:
        return text
    chars = list(text)
    for a, b in ranges:
        for k in range(a, min(b, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


@dataclass(frozen=True, slots=True)
class Script:
    """A shell text to read and where its offsets point in the file."""

    code: str
    line_of: Callable[[int], int]
    column_of: Callable[[int], int] | None
    start_line: int = 1


def _file_script(ctx: FileContext) -> Script | None:
    text = ctx.new_text
    if not text:
        return None
    index = ctx.line_index
    spans = ctx.spans
    code = code_view(text, spans)
    return Script(code, index.line_of, lambda offset: index.position(offset)[1])


def scripts(ctx: FileContext) -> Iterator[Script]:
    """The shell scripts of ``ctx``: the file itself, or a Dockerfile's ``RUN`` shell."""
    if ctx.language == "shell":
        script = _file_script(ctx)
        if script is not None:
            yield script
        return
    for embedded in ctx.embedded_scripts():
        if embedded.language != "shell" or not embedded.text:
            continue
        result = lexers.lex(embedded.text, "shell")
        yield Script(code_view(embedded.text, result), embedded.line_of, None, embedded.start_line)


def _hit(
    script: Script,
    offset: int,
    *,
    message: str | None = None,
    evidence: str,
    severity: str | None = None,
) -> Hit:
    column = script.column_of(offset) if script.column_of is not None else None
    return Hit(
        script.line_of(offset),
        column=column,
        message=message,
        evidence=evidence,
        severity=severity,
    )


# --- shell/rm-rf-variable -------------------------------------------------------------

_ALWAYS_SET = frozenset({"HOME", "PWD", "RANDOM", "UID", "EUID", "PPID", "BASHPID", "LINENO"})
_ALWAYS_SET |= frozenset({"SECONDS", "$", "?", "#", "!"})
_TEST_GUARDS = frozenset({"-n", "-d", "-e", "-f"})
_UNSAFE_OPS = frozenset({"", "%", "%%", "#", "##", "/", "//", "^", "^^", ",", ",,", ":+", "+"})


@dataclass(slots=True)
class _ShellState:
    """What the script established before the current command."""

    nounset: bool = False
    safe: set[str] = field(default_factory=set)  # assigned non-empty or checked

    def note_set(self, words: list[Word]) -> None:
        args = [w.literal or "" for w in words[1:]]
        for k, arg in enumerate(args):
            if arg.startswith("-") and not arg.startswith("--") and "u" in arg[1:]:
                self.nounset = True
            elif arg.startswith("+") and "u" in arg[1:]:
                self.nounset = False
            elif arg in ("-o", "+o") and k + 1 < len(args) and args[k + 1] == "nounset":
                self.nounset = arg == "-o"

    def note_assignment(self, word: Word) -> None:
        name = _is_assignment(word)
        if name is None:
            return
        if _non_empty(_value_parts(word)):
            self.safe.add(name)
        else:
            self.safe.discard(name)

    def note_guards(self, words: list[Word]) -> None:
        """``[ -n "$X" ]`` and ``${X:?}`` make ``X`` checked from here on."""
        for k, word in enumerate(words):
            for part in word.parts:
                if part.kind == "var" and part.op in (":?", "?"):
                    self.safe.add(part.text)
            if word.literal in _TEST_GUARDS and k + 1 < len(words):
                nxt = words[k + 1].parts
                if len(nxt) == 1 and nxt[0].kind == "var" and nxt[0].op == "":
                    self.safe.add(nxt[0].text)

    def note_for(self, words: list[Word]) -> None:
        if len(words) >= 2 and words[1].literal:
            self.safe.add(words[1].literal)


def _recursive(words: list[Word]) -> bool:
    for word in words[1:]:
        lit = word.literal
        if lit is None or not lit.startswith("-") or lit == "-":
            continue
        if lit == "--":
            return False
        if lit.startswith("--"):
            if lit == "--recursive":
                return True
        elif "r" in lit or "R" in lit:
            return True
    return False


def _operands(words: list[Word]) -> Iterator[Word]:
    options = True
    for word in words[1:]:
        lit = word.literal
        if options and lit is not None and lit.startswith("-") and lit != "-":
            if lit == "--":
                options = False
            continue
        yield word


def _dangerous_start(word: Word, state: _ShellState) -> Part | None:
    """The expansion a ``rm`` operand starts with when an empty value leaves ``/...``."""
    parts = word.parts
    if len(parts) < 2 or parts[0].kind != "var":
        return None
    var = parts[0]
    after = parts[1]
    if after.kind not in ("lit", "sq") or not after.text.startswith("/"):
        return None
    if var.text in _ALWAYS_SET or var.op in (":?", "?", "#len", "!", "?unknown"):
        return None
    if var.op in (":-", "-", ":=", "="):
        if var.arg.strip("\"'"):
            return None
    elif var.op not in _UNSAFE_OPS:
        return None
    defaulted = var.op in (":-", "-", ":=", "=")
    if state.nounset and not defaulted and var.op not in (":+", "+"):
        return None
    if var.text in state.safe and not defaulted:
        return None
    return var


def _scan_rm(
    script: Script, state: _ShellState, depth: int, start: int = 0, end: int | None = None
) -> Iterator[Hit]:
    for cmd in commands(script.code, start, end):
        assigns, words = split_command(cmd)
        for word in assigns:
            state.note_assignment(word)
        words, _ = unwrap(words)
        name = command_name(words)
        state.note_guards(words)
        if name == "set":
            state.note_set(words)
        elif name in _DECLARE:
            for word in words[1:]:
                state.note_assignment(word)
        elif name in ("for", "select"):
            state.note_for(words)
        elif name == "rm" and _recursive(words):
            for word in _operands(words):
                var = _dangerous_start(word, state)
                if var is not None:
                    shown = var.text if len(var.text) <= 40 else var.text[:40]
                    yield _hit(
                        script,
                        word.start,
                        message=(
                            f"rm -r on a path that starts with ${shown}: if it is empty "
                            "or unset this deletes from /"
                        ),
                        evidence=f"rm -r {word.raw[:200]}",
                    )
        if depth < 4:
            for word in cmd.words:
                for part in word.parts:
                    if part.kind in ("cmd", "proc"):
                        yield from _scan_rm(
                            script, state, depth + 1, part.start, part.start + len(part.text)
                        )


_DOCKER_DEFINE = re.compile(r"^[ \t]*(?:ARG|ENV)[ \t]", re.IGNORECASE)
_DOCKER_PAIR = re.compile(r"(?<![\w$])([A-Za-z_]\w{0,100})=([^\s$\"']|\"[^\s$\"]|'[^\s']|$)")
_DOCKER_LEGACY = re.compile(r"^[ \t]*ENV[ \t]+([A-Za-z_]\w{0,100})[ \t]+[^\s$=]", re.IGNORECASE)


def _docker_defaults(ctx: FileContext) -> list[tuple[int, str]]:
    """``(line, name)`` of Dockerfile ARG/ENV variables given a non-empty literal value."""
    out: list[tuple[int, str]] = []
    for stmt in ctx.statements():
        if not _DOCKER_DEFINE.match(stmt.text):
            continue
        legacy = _DOCKER_LEGACY.match(stmt.text)
        if legacy is not None:
            out.append((stmt.start_line, legacy.group(1)))
            continue
        for m in _DOCKER_PAIR.finditer(stmt.text[:4000]):
            if m.group(2):
                out.append((stmt.start_line, m.group(1)))
    return out


@rule(
    id="shell/rm-rf-variable",
    severity="error",
    title="rm -r on a path that starts with an unchecked variable",
    languages={"shell", "dockerfile"},
    rationale=(
        'When VAR is empty or unset, `rm -rf "$VAR/"*` becomes `rm -rf /*`. The rule '
        "fires when the operand starts with an expansion followed by `/` and nothing "
        "earlier in the script makes the value non-empty: no `set -u` (or `-o nounset`), "
        'no `${VAR:?}`, no `[ -n "$VAR" ]`/`-d`/`-e`/`-f` test and no assignment of a '
        'value with a literal part, `$(mktemp ...)` or `$(pwd)`. A bare `rm -rf "$VAR"` '
        "is not reported: an empty operand deletes nothing. Constant paths are fine. "
        "Dockerfile `RUN` commands are read too."
    ),
    hint='Guard the variable: rm -rf "${VAR:?}/"*, or set -u at the top of the script.',
    tags={"shell", "correctness", "data-loss"},
)
def rm_rf_variable(ctx: FileContext) -> Iterator[Hit]:
    """``rm -r`` (any spelling of the recursive flag) whose operand is ``$VAR/...``."""
    defined = _docker_defaults(ctx) if ctx.language == "dockerfile" else []
    for script in scripts(ctx):
        state = _ShellState()
        state.safe.update(name for line, name in defined if line < script.start_line)
        if ctx.language == "shell":
            text = ctx.new_text or ""
            head = text.split("\n", 1)[0]
            if head.startswith("#!") and any(
                w.startswith("-") and "u" in w for w in head.split()[1:]
            ):
                state.nounset = True
        yield from _scan_rm(script, state, 0)


# --- shell/curl-pipe-shell ------------------------------------------------------------

_FETCHERS = frozenset({"curl", "wget"})


def _url_risk(words: list[Word]) -> str | None:
    """Why the download is worse than plain HTTPS: ``http://`` or a variable URL."""
    variable = False
    for word in words[1:]:
        flat = word.flat
        if flat.startswith("-"):
            continue
        lower = flat.lower()
        if "://" in lower:
            return "over plain http://" if lower.startswith("http://") else None
        if word.parts and word.parts[0].kind == "var":
            variable = True
    return "from a variable URL" if variable else None


def _fetch_in(code: str, part: Part) -> list[Word] | None:
    """The ``curl``/``wget`` command that starts ``inner`` (a substitution's script)."""
    for cmd in commands(code, part.start, part.start + len(part.text)):
        _, words = split_command(cmd)
        words, _ = unwrap(words)
        return words if command_name(words) in _FETCHERS else None
    return None


def _pipe_severity(risk: str | None, elevated: bool) -> str | None:
    """``warning`` for a plain HTTPS download; the rule's ``error`` otherwise."""
    return None if risk or elevated else "warning"


def _pipe_message(risk: str | None, elevated: bool) -> str:
    extra = [r for r in (risk, "into sudo" if elevated else None) if r]
    suffix = f" ({', '.join(extra)})" if extra else ""
    return f"Downloaded script runs in a shell without verification{suffix}"


def _scan_pipes(
    script: Script, depth: int, start: int = 0, end: int | None = None
) -> Iterator[Hit]:
    pipeline: list[Command] = []
    for cmd in commands(script.code, start, end):
        pipeline.append(cmd)
        if cmd.sep not in ("|", "|&"):
            yield from _check_pipeline(script, pipeline)
            pipeline = []
        _, words = split_command(cmd)
        words, elevated = unwrap(words)
        name = command_name(words)
        if name in _SHELLS or name in ("source", ".", "eval"):
            for word in words[1:]:
                for part in word.parts:
                    if part.kind not in ("proc", "cmd"):
                        continue
                    if part.kind == "cmd" and name in ("source", "."):
                        continue
                    fetch = _fetch_in(script.code, part)
                    if fetch is None:
                        continue
                    yield _hit(
                        script,
                        fetch[0].start,
                        message=_pipe_message(_url_risk(fetch), elevated),
                        severity=_pipe_severity(_url_risk(fetch), elevated),
                        evidence=f"{name} {fetch[0].raw} {' '.join(w.raw for w in fetch[1:])}"[
                            :300
                        ],
                    )
        if depth < 4:
            for word in cmd.words:
                for part in word.parts:
                    if part.kind == "cmd":
                        yield from _scan_pipes(
                            script, depth + 1, part.start, part.start + len(part.text)
                        )
    if pipeline:
        yield from _check_pipeline(script, pipeline)


def _check_pipeline(script: Script, pipeline: list[Command]) -> Iterator[Hit]:
    if len(pipeline) < 2:
        return
    fetch: list[Word] | None = None
    for cmd in pipeline:
        _, words = split_command(cmd)
        words, elevated = unwrap(words)
        name = command_name(words)
        if fetch is None:
            if name in _FETCHERS:
                fetch = words
            continue
        if name in _SHELLS:
            yield _hit(
                script,
                fetch[0].start,
                message=_pipe_message(_url_risk(fetch), elevated),
                severity=_pipe_severity(_url_risk(fetch), elevated),
                evidence=" ".join(w.raw for w in fetch)[:300] + f" | {name}",
            )
            return


@rule(
    id="shell/curl-pipe-shell",
    severity="error",
    title="Downloaded script piped into a shell",
    languages={"shell", "dockerfile"},
    rationale=(
        '`curl ... | sh`, `bash <(curl ...)` and `sh -c "$(curl ...)"` run whatever the '
        "server returns, unverified. Same policy as `ci/curl-pipe-shell`: a warning for "
        "an `https://` URL, an error over plain `http://` (anyone on the path can swap "
        "the script), from a variable URL (the source is not reviewable) or into `sudo`. "
        "Shell scripts and Dockerfile `RUN` commands and heredocs are read."
    ),
    hint="Download to a file, verify its checksum or signature, then run it.",
    tags={"shell", "security", "supply-chain"},
)
def curl_pipe_shell(ctx: FileContext) -> Iterator[Hit]:
    """A ``curl``/``wget`` pipeline ending in a shell, or a shell fed a download."""
    for script in scripts(ctx):
        yield from _scan_pipes(script, 0)


# --- shell/eval -------------------------------------------------------------------------


@rule(
    id="shell/eval",
    severity="warning",
    title="eval of text built from variables",
    languages={"shell", "dockerfile"},
    rationale=(
        "`eval` parses its arguments as shell code a second time, so any variable in them "
        'that carries outside input becomes code. `eval "$(tool init)"` with a fixed '
        "command and no variable is the usual idiom and is not reported. Shell scripts "
        "and Dockerfile `RUN` commands and heredocs are read."
    ),
    hint="Call the command directly, use an array for arguments, or printf -v for names.",
    tags={"shell", "security", "cwe-95"},
)
def eval_(ctx: FileContext) -> Iterator[Hit]:
    """``eval`` with a parameter expansion among its arguments."""
    for script in scripts(ctx):
        for cmd in commands(script.code):
            _, words = split_command(cmd)
            words, _ = unwrap(words)
            if command_name(words) != "eval" or words[0].literal != "eval":
                continue
            if any(p.kind == "var" for w in words[1:] for p in w.parts):
                yield _hit(
                    script,
                    words[0].start,
                    evidence=" ".join(w.raw for w in words)[:300],
                )


__all__ = [
    "Command",
    "Part",
    "Word",
    "code_view",
    "command_name",
    "commands",
    "split_command",
    "unwrap",
]
