"""C, C++ and Objective-C pack (SPEC 6.1, 14.3): language bug patterns.

Calls are found in the masked text of logical statements
(``ctx.statements()``), so strings, character literals and comments that
only mention a function never match, and a call split over several lines is
read whole. Each call is told apart from a declaration of the same function
(system headers declare ``gets``, ``strcpy`` and ``sprintf``): a declaration
has a type right before the name (``char *gets(``) or a type in its
parameter list (``memset(void *b, int c, size_t n)``), a macro definition
has ``#define`` before the name.

The pack runs on ``source`` and, for the bug rules, ``test`` files only:
generated (``*.pb.cc``) and vendored (``third_party/``) code is not the
author's to fix.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto.rules.base import FileContext, Hit, rule
from codeveto.statements import Statement

_C_FAMILY = {"c", "cpp", "objc"}
_SOURCE = {"source"}
_SOURCE_AND_TESTS = {"source", "test"}

_CALLEE = re.compile(r"(?<![\w$.#@])(?:(?:std)?::[ \t]*)?([A-Za-z_]\w{0,40})[ \t\r\n]{0,40}\(")
_WORD_BEFORE = re.compile(r"([A-Za-z_]\w{0,100})[ \t\r\n]{0,200}$")
_TYPE_START = re.compile(
    r"^(?:const|volatile|restrict|__restrict|signed|unsigned|char|short|int|long|float|"
    r"double|void|bool|_Bool|size_t|ssize_t|wchar_t|FILE|va_list|struct|enum|union|"
    r"register|id|NSString|instancetype)\b"
)
# ``size_t n``, ``Foo &``, ``char *``: two adjacent names or a trailing ``*``/``&`` never
# form an expression, so an argument shaped like this makes the call a declaration.
_TYPED_PARAM = re.compile(
    r"^(?!(?:sizeof|alignof|_Alignof|new|delete|co_await|not|compl)\b)"
    r"[A-Za-z_]\w{0,100}(?:[ \t\r\n]{1,40}[A-Za-z_]|(?:[ \t\r\n]{0,40}[*&]){1,3}[ \t\r\n]{0,40}$)"
)
_DEFINE = re.compile(
    r"^[ \t\r\n]{0,200}#[ \t]{0,40}(?:define|undef)[ \t]{1,40}([A-Za-z_]\w{0,100})"
)
# Words that may come right before a call: anything else is a return type.
_CALL_KEYWORDS = frozenset(
    {"return", "else", "case", "do", "throw", "co_return", "co_yield", "sizeof", "new", "delete"}
)
_BARE_VARIABLE = re.compile(
    r"^[A-Za-z_]\w{0,100}"
    r"(?:[ \t]{0,4}(?:\.|->)[ \t]{0,4}[A-Za-z_]\w{0,100}|\[[^\[\]]{0,60}\]){0,8}$"
)
_MACRO_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,100}$")
_NOT_A_FORMAT = frozenset({"NULL", "nullptr", "nil", "Nil"})
_ZERO = re.compile(r"^(?:0+|0[xX]0+|0[bB]0+)[uUlLzZ]{0,3}$")
_ZERO_BYTE = re.compile(
    r"^(?:0+|0[xX]0+)[uUlL]{0,3}$|^'\\0{1,3}'$|^'\\x0{1,2}'$|^(?:NULL|nullptr|false)$"
)
_CONVERSION = re.compile(r"%(?:%|(\*?)([0-9]{0,10})(m?)(?:hh|h|ll|l|L|j|z|t|q)?(\[|[A-Za-z]))")
_USING_NAMESPACE = re.compile(
    r"(?<![\w$])using[ \t]{1,40}namespace[ \t]{1,40}([A-Za-z_][\w:]{0,200})"
)
_NAMESPACE_HEADER = re.compile(
    r"(?:^|[\s;}])(?:inline[ \t]{1,40})?namespace\b|(?:^|[\s;}])extern[ \t]{0,40}\""
)

_HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".tpp")

# Format argument index of each printf-family function.
_FORMAT_INDEX = {
    "printf": 0,
    "wprintf": 0,
    "NSLog": 0,
    "fprintf": 1,
    "fwprintf": 1,
    "dprintf": 1,
    "sprintf": 1,
    "syslog": 1,
    "snprintf": 2,
    "swprintf": 2,
}
_SCANF_INDEX = {"scanf": 0, "fscanf": 1, "sscanf": 1}
_UNBOUNDED_COPY = {
    "strcpy": "strcpy has no destination size",
    "strcat": "strcat has no destination size",
    "sprintf": "sprintf has no destination size",
    "vsprintf": "vsprintf has no destination size",
}
# Arity of the C functions: a call with another count is a namesake (fmt::vsprintf).
_ARITY = {"strcpy": (2, 2), "strcat": (2, 2), "sprintf": (2, 99), "vsprintf": (3, 3)}
_ALLOCA = frozenset({"alloca", "_alloca", "__builtin_alloca"})
_MEMSET = frozenset({"memset", "__builtin_memset"})


@dataclass(frozen=True, slots=True)
class _Call:
    stmt: Statement
    name: str
    at: int  # offset of the name in the statement
    args: tuple[tuple[int, int], ...]  # (start, end) of each argument in the statement

    def masked(self, i: int) -> str:
        start, end = self.args[i]
        return self.stmt.masked[start:end].strip()

    def text(self, i: int) -> str:
        start, end = self.args[i]
        return self.stmt.text[start:end].strip()

    def source(self) -> str:
        end = self.args[-1][1] + 1 if self.args else self.at
        return " ".join(self.stmt.masked[self.at : end].split())[:200]


def _arguments(masked: str, open_paren: int) -> tuple[tuple[int, int], ...] | None:
    """Top-level argument ranges of the call whose ``(`` is at ``open_paren``."""
    args: list[tuple[int, int]] = []
    depth = 0
    start = open_paren + 1
    for i in range(open_paren, len(masked)):
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                if c != ")":
                    return None
                if masked[start:i].strip() or args:
                    args.append((start, i))
                return tuple(args)
        elif c == "," and depth == 1:
            args.append((start, i))
            start = i + 1
    return None  # unbalanced or truncated: not a call we can read


def _is_declaration(masked: str, at: int, call: tuple[tuple[int, int], ...]) -> bool:
    """Is the name at ``at`` declared or defined here rather than called?"""
    before = masked[:at].rstrip()
    if before.endswith(("*", "&")):
        prev = before.rstrip("*& \t\r\n")
        if prev and (prev[-1].isalnum() or prev[-1] in "_>"):
            return True
    m = _WORD_BEFORE.search(before)
    if m is not None and m.group(1) not in _CALL_KEYWORDS:
        return True
    for start, end in call:
        arg = masked[start:end].strip()
        if arg == "..." or _TYPE_START.match(arg) or _TYPED_PARAM.match(arg):
            return True
    return False


def _calls(ctx: FileContext, names: frozenset[str] | dict[str, object]) -> Iterator[_Call]:
    """Calls of ``names`` in the statements that touch an added line."""
    added = ctx.added_lines
    if not added:
        return
    for stmt in ctx.statements():
        if not any(n in added for n in range(stmt.start_line, stmt.end_line + 1)):
            continue
        masked = stmt.masked
        if "(" not in masked:
            continue
        define = _DEFINE.match(masked)
        for m in _CALLEE.finditer(masked):
            name = m.group(1)
            if name not in names:
                continue
            at = m.start(1)
            if masked[: m.start()].rstrip().endswith(("->", ".", "::")):
                continue
            if define is not None and define.start(1) == at:
                continue
            args = _arguments(masked, m.end() - 1)
            if args is None or _is_declaration(masked, m.start(), args):
                continue
            yield _Call(stmt, name, at, args)


def _hit(
    ctx: FileContext, call: _Call, message: str | None = None, evidence: str | None = None
) -> Hit:
    line, column = ctx.line_index.position(call.stmt.start + call.at)
    return Hit(line, column=column, message=message, evidence=evidence or call.source())


@rule(
    id="cpp/gets",
    severity="error",
    title="gets() call",
    languages=_C_FAMILY,
    classes=_SOURCE_AND_TESTS,
    rationale=(
        "`gets` reads a line into a buffer without knowing its size, so any input longer "
        "than the buffer overflows it. C11 and C++14 removed it from the language; there "
        "is no safe way to call it. Declarations of `gets` (system headers) are not calls "
        "and are not reported."
    ),
    hint="Use fgets(buf, sizeof buf, stdin) or getline().",
    tags={"cpp", "security", "memory-safety", "cwe-242"},
)
def gets(ctx: FileContext) -> Iterator[Hit]:
    """Any call of ``gets`` or ``std::gets``."""
    for call in _calls(ctx, frozenset({"gets"})):
        yield _hit(ctx, call)


@rule(
    id="cpp/memset-swapped-args",
    severity="error",
    title="memset with a length of 0",
    languages=_C_FAMILY,
    classes=_SOURCE_AND_TESTS,
    rationale=(
        "`memset(p, value, 0)` writes nothing: the value and the length were almost always "
        "swapped (`memset(p, 0, n)` was meant), so the buffer is left uninitialised. GCC "
        "and Clang warn about the same pattern. A call whose value is also zero is not "
        "reported."
    ),
    hint="The arguments are (pointer, byte value, length): use memset(p, 0, n).",
    tags={"cpp", "correctness"},
)
def memset_swapped_args(ctx: FileContext) -> Iterator[Hit]:
    """``memset(p, v, 0)`` with a literal-zero length and a non-zero value."""
    for call in _calls(ctx, _MEMSET):
        if len(call.args) != 3:
            continue
        if _ZERO.match(call.masked(2)) and not _ZERO_BYTE.match(call.text(1)):
            yield _hit(ctx, call)


@rule(
    id="cpp/format-string",
    severity="error",
    title="printf-family format is a variable",
    languages=_C_FAMILY,
    classes=_SOURCE_AND_TESTS,
    rationale=(
        "When the format argument of `printf`, `fprintf`, `snprintf`, `syslog`, `NSLog` "
        "and their relatives is a variable and nothing follows it, any `%` in the data is "
        "read as a conversion: `%s` and `%n` read or write memory the caller never passed "
        "(an uncontrolled format string, CWE-134). This is the case GCC's "
        "`-Wformat-security` reports. A string literal, an upper-case macro name, a call "
        '(`_("...")`) or a format followed by arguments is not reported, and macro '
        "definitions are skipped."
    ),
    hint='Pass the text as an argument: printf("%s", s), or use fputs(s, stdout).',
    tags={"cpp", "security", "cwe-134"},
)
def format_string(ctx: FileContext) -> Iterator[Hit]:
    """A printf-family call whose last argument is the format and a bare variable."""
    for call in _calls(ctx, _FORMAT_INDEX):
        if call.stmt.masked.lstrip().startswith("#"):
            continue
        index = _FORMAT_INDEX[call.name]
        if len(call.args) != index + 1:
            continue
        fmt = call.masked(index)
        if fmt in _NOT_A_FORMAT or _MACRO_NAME.match(fmt) or not _BARE_VARIABLE.match(fmt):
            continue
        yield _hit(ctx, call, message=f"{call.name} format is the variable {fmt[:80]}")


def _unbounded_scan(fmt: str) -> bool:
    """Does a scanf format hold ``%s`` or ``%[`` without a field width?"""
    for m in _CONVERSION.finditer(fmt):
        conv = m.group(4)
        if conv in ("s", "[") and not m.group(1) and not m.group(2) and not m.group(3):
            return True
    return False


@rule(
    id="cpp/unsafe-string-function",
    severity="warning",
    title="Unbounded string function",
    languages=_C_FAMILY,
    classes=_SOURCE,
    rationale=(
        "`strcpy`, `strcat`, `sprintf` and `vsprintf` write as many bytes as the source "
        "or the formatted text needs, whatever the size of the destination, and "
        '`scanf("%s")` without a field width reads a word of any length into a fixed '
        "buffer: each is a buffer overflow when the input is longer than expected. It is "
        "fine when the sizes are checked right before the call; the bounded variants say "
        "so in the code. Test files are not reported, nor calls with another number of "
        "arguments than the C function takes (a namesake such as `fmt::vsprintf`)."
    ),
    hint="Use snprintf, strlcpy/strlcat (or memcpy with a checked length), or a %Ns width.",
    tags={"cpp", "security", "memory-safety", "cwe-120"},
)
def unsafe_string_function(ctx: FileContext) -> Iterator[Hit]:
    """``strcpy``, ``strcat``, ``sprintf``, ``vsprintf``, ``scanf("%s")`` without width."""
    names = frozenset(_UNBOUNDED_COPY) | frozenset(_SCANF_INDEX)
    for call in _calls(ctx, names):
        if call.name in _UNBOUNDED_COPY:
            low, high = _ARITY[call.name]
            if not low <= len(call.args) <= high:
                continue
            yield _hit(ctx, call, message=_UNBOUNDED_COPY[call.name])
            continue
        index = _SCANF_INDEX[call.name]
        if len(call.args) <= index or not call.masked(index).startswith(('"', 'L"', 'u8"')):
            continue
        if _unbounded_scan(call.text(index)):
            yield _hit(ctx, call, message=f"{call.name} reads %s without a field width")


def _header(path: str) -> bool:
    return path.lower().endswith(_HEADER_SUFFIXES)


@rule(
    id="cpp/using-namespace-in-header",
    severity="warning",
    title="using namespace in a header",
    languages={"c", "cpp"},
    classes=_SOURCE_AND_TESTS,
    rationale=(
        "A `using namespace` directive at namespace scope in a header is pulled into every "
        "file that includes it, directly or not, so names clash in code that never asked "
        "for them and the clash depends on include order. Inside a function or class body "
        "it stays local and is not reported; in a source file it is the author's choice."
    ),
    hint="Qualify names, use a using-declaration for one name, or move it into a function.",
    tags={"cpp", "maintainability"},
)
def using_namespace_in_header(ctx: FileContext) -> Iterator[Hit]:
    """``using namespace`` outside any block but namespaces and ``extern "C"`` in a header."""
    if not _header(ctx.path) or not ctx.added_lines:
        return
    masked = ctx.masked_code
    added = ctx.added_lines
    stack: list[bool] = []  # True for a block that keeps namespace scope
    blocks = 0  # open blocks that end namespace scope
    boundary = 0  # offset after the last ; { } (start of the next header)
    offset = 0
    continued = False
    for number, line in enumerate(masked.split("\n"), start=1):
        stripped = line.lstrip()
        preprocessor = continued or stripped.startswith("#")
        continued = preprocessor and line.rstrip().endswith("\\")
        if preprocessor:
            offset += len(line) + 1
            boundary = offset
            continue
        using = _USING_NAMESPACE.search(line) if number in added else None
        for col, c in enumerate(line):
            if using is not None and col == using.start():
                if blocks == 0:
                    yield Hit(number, column=col + 1, evidence=f"using namespace {using.group(1)}")
                using = None
            if c == "{":
                head = masked[boundary : offset + col][-300:]
                transparent = _NAMESPACE_HEADER.search(head) is not None
                stack.append(transparent)
                if not transparent:
                    blocks += 1
                boundary = offset + col + 1
            elif c == "}":
                if stack and not stack.pop():
                    blocks -= 1
                boundary = offset + col + 1
            elif c == ";":
                boundary = offset + col + 1
        offset += len(line) + 1


@rule(
    id="cpp/alloca",
    severity="note",
    title="alloca() call",
    languages=_C_FAMILY,
    classes=_SOURCE,
    rationale=(
        "`alloca` takes memory from the stack with no failure report: a large or "
        "input-controlled size overflows the stack silently, and memory taken in a loop "
        "is not freed until the function returns. It is fine for small, bounded sizes."
    ),
    hint="Use a fixed-size buffer with a bound check, or malloc/free (std::vector in C++).",
    tags={"cpp", "memory-safety", "cwe-770"},
)
def alloca(ctx: FileContext) -> Iterator[Hit]:
    """Calls of ``alloca``, ``_alloca`` and ``__builtin_alloca``."""
    for call in _calls(ctx, _ALLOCA):
        yield _hit(ctx, call)
