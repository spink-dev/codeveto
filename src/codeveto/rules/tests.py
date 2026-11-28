"""Tests pack (SPEC 6.1): focused, skipped, weakened and missing tests."""

from __future__ import annotations

import ast
import bisect
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from codeveto import lexers
from codeveto.lexers import LexResult, LineIndex, StringSpan
from codeveto.model import FileKind, FileStatus, Side, git_lines
from codeveto.rules.base import ChangeContext, FileContext, Hit, LineText, rule
from codeveto.yamlish import to_python

NEW_LANGUAGES = frozenset(
    {
        "c",
        "cpp",
        "objc",
        "csharp",
        "scala",
        "groovy",
        "swift",
        "dart",
        "php",
        "ruby",
        "perl",
        "lua",
        "r",
        "elixir",
        "powershell",
    }
)
"""The 0.2.0 code languages the tests pack knows (HCL only through ``.tftest.hcl`` shapes)."""

OLD_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
TESTED_LANGUAGES = OLD_LANGUAGES | NEW_LANGUAGES
"""Languages whose source changes are expected to come with tests.

HCL is left out: a Terraform change is infrastructure configuration, and
``terraform test`` files are still rare, so the rule would fire on nearly
every infrastructure change.
"""

_BUILD_SCRIPT_NAMES = frozenset(
    {
        "Jenkinsfile",
        "Rakefile",
        "Podfile",
        "Fastfile",
        "Appfile",
        "Matchfile",
        "Vagrantfile",
        "Brewfile",
        "Guardfile",
        "Capfile",
        "Berksfile",
        "Dangerfile",
        "Gemfile",
        "cpanfile",
        "Makefile.PL",
        "Build.PL",
        "config.ru",
    }
)
_BUILD_SCRIPT_SUFFIXES = (
    ".gradle",
    ".jenkinsfile",
    ".rake",
    ".gemspec",
    ".rockspec",
    ".psd1",
    ".sbt",
)


def build_script(path: str) -> bool:
    """Is ``path`` a build, CI or packaging script rather than program code?

    Jenkins pipelines, Gradle and sbt builds, Rake tasks, Fastlane and
    CocoaPods files, gem and rock specs, Perl build scripts and PowerShell
    module manifests run tooling; nobody writes unit tests for them.
    """
    name = path.rsplit("/", 1)[-1]
    if name in _BUILD_SCRIPT_NAMES or name.startswith("Jenkinsfile"):
        return True
    return name.endswith(_BUILD_SCRIPT_SUFFIXES)


def _has_code(
    masked: str, strings: list[tuple[int, int]], starts: list[int], lo: int, hi: int
) -> bool:
    """Is a non-blank character of ``masked[lo:hi]`` outside every string span?"""
    k = max(bisect.bisect_right(starts, lo) - 1, 0)
    pos = lo
    while pos < hi:
        while k < len(strings) and strings[k][1] <= pos:
            k += 1
        if k == len(strings) or strings[k][0] >= hi:
            return bool(masked[pos:hi].strip())
        start, end = strings[k]
        if start > pos and masked[pos:start].strip():
            return True
        pos = max(pos, end)
        k += 1
    return False


def _code_keys(text: str, spans: LexResult, numbers: list[int]) -> list[tuple[int, str]]:
    """``(line, whitespace-free text)`` of the given lines that hold code.

    A line holds code when a non-blank character of it lies outside every
    comment and every top-level string literal, so comment, docstring and
    blank-line edits do not count.
    """
    masked = lexers.code_only(text, spans)
    strings = [(s.start, s.end) for s in spans.spans if isinstance(s, StringSpan)]
    starts = [s for s, _ in strings]
    comments = [(c.start, c.end) for c in lexers.flatten(spans)[1]]
    comment_starts = [c for c, _ in comments]
    index = LineIndex(text)
    lines = git_lines(text)
    found: list[tuple[int, str]] = []
    for number in numbers:
        if number > len(lines):
            continue
        lo = index.line_start(number)
        hi = lo + len(lines[number - 1])
        if _has_code(masked, strings, starts, lo, hi):
            found.append((number, _key(text, comments, comment_starts, lo, hi)))
    return found


def _key(text: str, comments: list[tuple[int, int]], starts: list[int], lo: int, hi: int) -> str:
    """``text[lo:hi]`` without comments and whitespace (strings kept)."""
    parts: list[str] = []
    pos = lo
    k = max(bisect.bisect_right(starts, lo) - 1, 0)
    while pos < hi and k < len(comments):
        start, end = comments[k]
        k += 1
        if end <= pos:
            continue
        if start >= hi:
            break
        parts.append(text[pos : max(start, pos)])
        pos = max(pos, end)
    parts.append(text[pos:hi])
    return "".join("".join(parts).split())


def changed_code_lines(ctx: FileContext) -> list[int]:
    """Added lines whose code is new: not blank, not only comments or strings.

    An added code line that matches a removed code line apart from
    whitespace (a re-indent, a moved line) is not a change.
    """
    text = ctx.new_text
    if not text or not ctx.added_lines:
        return []
    added = _code_keys(text, ctx.spans, sorted(ctx.added_lines))
    removed: Counter[str] = Counter()
    old = ctx.old_text
    if old and ctx.removed_lines:
        old_spans = lexers.lex(old, ctx.language, path=ctx.old_path or ctx.path)
        removed.update(key for _, key in _code_keys(old, old_spans, sorted(ctx.removed_lines)))
    result: list[int] = []
    for number, key in added:
        if removed[key] > 0:
            removed[key] -= 1
        else:
            result.append(number)
    return result


@rule(
    id="tests/untested-change",
    severity="warning",
    title="Source changed without a test change",
    scope="change",
    rationale=(
        "Code changed but no test did, so nothing shows that the new behaviour works or "
        "that the old behaviour still does."
    ),
    hint="Add or update a test that exercises the changed code.",
    tags={"tests"},
)
def untested_change(ctx: ChangeContext) -> Iterator[Hit]:
    """Source code changed and no test code was added or modified.

    A code change is a :func:`changed_code_lines` line of a source-class file
    in Python, JavaScript, TypeScript, Go, Rust, Java, Kotlin, C, C++,
    Objective-C, C#, Scala, Groovy, Swift, Dart, PHP, Ruby, Perl, Lua, R,
    Elixir or PowerShell, outside in-file test regions; build and CI scripts
    (Jenkinsfile, ``*.gradle``, Rakefile, ``*.gemspec``, Podfile and the
    like, see :func:`build_script`) are not program code. A test change is
    such a line in a test-class file, or inside a Rust ``#[cfg(test)]`` item
    or Go test function; deleting test files or lines, comment and whitespace
    edits do not count. Reports once, at the first changed code line of the
    first such source file.
    """
    first: tuple[str, int] | None = None
    count = 0
    for f in ctx.files:
        if f.kind is not FileKind.TEXT:
            continue
        lines = changed_code_lines(f)
        if not lines:
            continue
        if f.file_class == "test" or any(f.in_test_region(n) for n in lines):
            return
        if f.file_class != "source" or f.language not in TESTED_LANGUAGES:
            continue
        if f.language in NEW_LANGUAGES and build_script(f.path):
            continue
        code = [n for n in lines if not f.in_test_region(n)]
        if code:
            count += 1
            if first is None:
                first = (f.path, code[0])
    if first is None:
        return
    files = "1 source file" if count == 1 else f"{count} source files"
    yield Hit(first[1], path=first[0], message=f"{files} changed without a test change")


# --- Shared helpers ------------------------------------------------------------------

_JS = frozenset({"javascript", "typescript"})
_JVM = frozenset({"java", "kotlin"})


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _is_cypress(path: str) -> bool:
    return ".cy." in _basename(path) or "/cypress/" in "/" + path


def is_test_file(ctx: FileContext) -> bool:
    """Is the whole file test code?

    The ``test`` file class, plus JavaScript/TypeScript Cypress specs
    (``*.cy.*`` and files under a ``cypress/`` directory), which the SPEC 5.4
    class table does not list.
    """
    if ctx.file_class == "test":
        return True
    return ctx.file_class == "source" and ctx.language in _JS and _is_cypress(ctx.path)


def _in_test(ctx: FileContext, line: int) -> bool:
    return is_test_file(ctx) or ctx.in_test_region(line)


def _code_windows(ctx: FileContext) -> Iterator[tuple[int, LineText, str]]:
    """``(number, text, masked)`` for each changed new-side line window.

    ``masked`` is the same window of ``masked_code`` (string and comment
    interiors blanked, delimiters kept), so offsets match ``text``.
    """
    masked_lines = git_lines(ctx.masked_code)
    for number, text in ctx.changed_lines():
        row = masked_lines[number - 1] if number <= len(masked_lines) else ""
        yield number, text, row[text.offset : text.offset + len(text)]


def _is_code(text: str, masked: str, index: int) -> bool:
    """Is ``text[index]`` a code character (not inside a string or comment)?"""
    return 0 <= index < len(masked) and masked[index] == text[index] and not text[index].isspace()


def _mask(text: str, language: str, path: str) -> str:
    return lexers.mask(text, lexers.lex(text, language, path=path))


def _family(language: str) -> str:
    if language in _JS:
        return "js"
    if language == "c":
        return "cpp"
    return "jvm" if language in _JVM else language


def _indent(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip())


@dataclass(frozen=True, slots=True)
class _Guard:
    """When a skip call inside a test body is unconditional (see :func:`_unconditional`)."""

    opener: re.Pattern[str]
    """The enclosing line (stripped, masked) that makes the call unconditional."""
    prefix: re.Pattern[str] = re.compile(r"")
    """What may stand before the call on its line (``fullmatch``)."""
    top_level: bool = False
    """Is a call with no enclosing line (indentation 0) unconditional?"""
    continued: re.Pattern[str] | None = None
    """A line this matches goes on below: its next lines may hold the modifier."""


_CONDITIONAL_START = re.compile(
    r"(?:if|unless|elsif|elseif|else|when|case|guard|rescue|catch|while|until|for|foreach"
    r"|switch|try|except)\b|[}]"
)
_CONDITIONAL_AFTER = re.compile(r"\s(?:if|unless|and|or)\s|&&|\|\||\?")
_DIRECTIVE = re.compile(r"[ \t]{0,200}#[ \t]{0,4}(if|ifdef|ifndef|elif|elseif|else|endif)\b")
_TRAILING_COMMENT = re.compile(r"(?:^|[ \t])(?:#|//|--|/\*[ \t]{0,4000}\*/)[ \t]{0,4000}$")


def _unconditional(masked_lines: tuple[str, ...], number: int, start: int, guard: _Guard) -> bool:
    """Does the call at ``start`` of line ``number`` always run when its test runs?

    The text before the call must fit ``guard.prefix``, no ``if``/``unless``
    modifier, ``&&``/``||`` or ``?`` may follow it, the line may not start a
    branch, and the nearest earlier non-blank line with less indentation must
    match ``guard.opener`` (a test function or block); a lone ``{`` defers to
    the line above it (Allman braces).
    """
    line = _TRAILING_COMMENT.sub("", masked_lines[number - 1])
    head = line[:start].strip()
    if not guard.prefix.fullmatch(head) or _CONDITIONAL_START.match(line.strip()):
        return False
    if _CONDITIONAL_AFTER.search(line[start:]):
        return False
    row = line
    for k in range(number, min(number + 4, len(masked_lines))):
        if guard.continued is None or not guard.continued.search(row):
            break
        row = _TRAILING_COMMENT.sub("", masked_lines[k])
        if _CONDITIONAL_AFTER.search(" " + row):
            return False
    width = _indent(line)
    k = number - 2
    floor = max(number - 1000, 0) - 1
    closed = 0  # #endif lines seen: preprocessor blocks that ended before the call
    while k > floor:
        row = _TRAILING_COMMENT.sub("", masked_lines[k])
        directive = _DIRECTIVE.match(row)
        if directive is not None:
            if directive.group(1) == "endif":
                closed += 1
            elif closed == 0:
                return False  # under #if / #else (Swift, C, C#, Objective-C)
            elif directive.group(1) in ("if", "ifdef", "ifndef"):
                closed -= 1
        if row.strip() and _indent(row) < width:
            head = row.strip()
            if head == "{":
                k -= 1
                while k > floor and not masked_lines[k].strip():
                    k -= 1
                head = _TRAILING_COMMENT.sub("", masked_lines[k]).strip() if k > floor else ""
            if _CONDITIONAL_START.match(head):
                return False
            return guard.opener.search(head) is not None
        k -= 1
    return guard.top_level


def _squash(text: str) -> str:
    return " ".join(text.split())


def _found(text: str, m: re.Match[str]) -> str:
    """The matched call name, without the opening bracket and title quote."""
    return _squash(text[m.start() : m.end()].rstrip("(`'\" \t"))


# --- tests/focused-test --------------------------------------------------------------

_JS_NAMES = r"(?<![\w$.])(?P<name>it|test|describe|context|suite|specify|bench|fixture)"
_JS_CHAIN = r"(?P<chain>(?:\.(?:describe|concurrent|sequential|serial|parallel)){0,2})"
_JS_ONLY = re.compile(_JS_NAMES + _JS_CHAIN + r"\.only(?:\.each)?\s{0,4}[(`]")
_JS_FOCUS = re.compile(r"(?<![\w$.])(?:fit|fdescribe|fcontext)\s{0,4}\(\s{0,4}[\"'`]")
_PY_FOCUS = re.compile(r"(?<![\w.])pytest\.mark\.(?:only|focus)\b")
_RB_WORD = r"(?<![\w.:@$])"
_RB_TITLE = r"(?:[ \t]{1,4}|[ \t]{0,4}\([ \t]{0,4})(?:[\"']|%[qQ]?[({\[]|[A-Z])"
_FOCUSES: dict[str, tuple[re.Pattern[str], ...]] = {
    "ruby": (
        re.compile(
            _RB_WORD
            + r"(?P<e>fit|fdescribe|fcontext|fspecify|fexample|ffeature|fscenario)"
            + _RB_TITLE
        ),
        re.compile(
            _RB_WORD + r"(?:it|describe|context|specify|example|feature|scenario|test)\b"
            r"[^\n]{0,300}?,[ \t]{0,4}(?P<e>:focus\b|focus:[ \t]{0,4}true\b)"
        ),
        re.compile(r"^[ \t]{0,40}(?P<e>focus)[ \t]{0,40}$"),
    ),
    "dart": (re.compile(r"(?<![\w.$])(?P<e>solo[ \t]{0,4}:[ \t]{0,4}true)\b"),),
    "groovy": (re.compile(r"(?<![\w.$])(?P<e>@IgnoreRest)\b"),),
}


def _focus_patterns(language: str) -> tuple[re.Pattern[str], ...]:
    if language == "python":
        return (_PY_FOCUS,)
    if language in _JS:
        return (_JS_ONLY, _JS_FOCUS)
    return _FOCUSES.get(language, ())


def _evidence(text: str, m: re.Match[str]) -> str:
    """The match's ``e`` group when the pattern has one, else :func:`_found`."""
    if "e" in m.re.groupindex and m.group("e") is not None:
        return _squash(text[m.start("e") : m.end("e")])
    return _found(text, m)


@rule(
    id="tests/focused-test",
    severity="error",
    title="Focused test left in",
    languages={"javascript", "typescript", "python", "ruby", "dart", "groovy"},
    scope="line",
    rationale=(
        "A focused test (it.only, describe.only, fit, @pytest.mark.only) makes the runner "
        "skip every other test of the file or suite, so CI passes without running them."
    ),
    hint="Remove the .only, the f prefix or the focus marker before merging.",
    tags={"tests"},
)
def focused_test(ctx: FileContext) -> Iterator[Hit]:
    """``.only`` calls, ``fit``/``fdescribe`` and pytest focus markers in test files.

    JavaScript and TypeScript (Mocha, Jest, Vitest, Jasmine, Playwright,
    Cypress, AVA, TestCafe): ``it``, ``test``, ``describe``, ``context``,
    ``suite``, ``specify``, ``bench`` or ``fixture``, optionally chained
    through ``.describe``/``.concurrent``/``.serial``/``.parallel``, then
    ``.only(`` or ``.only.each``; ``fit(``, ``fdescribe(`` and ``fcontext(``
    only with a string title, so a helper or ``model.fit`` stays silent.
    Python has no built-in focus marker: only the ``pytest.mark.only`` and
    ``pytest.mark.focus`` plugin markers count. Ruby: RSpec ``fit``,
    ``fdescribe``, ``fcontext`` (and the other f-prefixed example and group
    methods) with a title, ``:focus`` or ``focus: true`` metadata on an
    example or group, and minitest-focus's bare ``focus`` line. Dart:
    ``solo: true`` on a ``test`` or ``group``. Groovy: Spock's
    ``@IgnoreRest``. Only code counts (strings and comments are masked), and
    only in test files (the ``test`` class and Cypress specs): a source file
    that defines or re-exports such names is never a hit.
    """
    if not is_test_file(ctx):
        return
    patterns = _focus_patterns(ctx.language)
    for number, text, masked in _code_windows(ctx):
        for pattern in patterns:
            for m in pattern.finditer(masked):
                found = _evidence(text, m)
                yield Hit(
                    number,
                    column=text.column(m.start()),
                    message=f"Focused test: {found}",
                    evidence=found,
                )


# --- tests/skipped-test ----------------------------------------------------------------

_JS_SKIP = re.compile(
    _JS_NAMES + _JS_CHAIN + r"\.(?P<kind>skip|todo)(?P<each>\.each)?\s{0,4}(?P<open>[(`])"
)
_JS_XSKIP = re.compile(
    r"(?<![\w$.])(?:xit|xdescribe|xtest|xcontext|xspecify)\s{0,4}\(\s{0,4}[\"'`]"
)
_JS_ALWAYS = re.compile(r"(?:true|1)\b")
_PY_SKIP = re.compile(
    r"(?<![\w.])(?:pytest\.mark\.skip\b"
    r"|pytest\.mark\.skipif\s{0,4}\(\s{0,4}(?:True|1)\b"
    r"|unittest\.skip\b"
    r"|unittest\.skipIf\s{0,4}\(\s{0,4}(?:True|1)\b"
    r"|unittest\.skipUnless\s{0,4}\(\s{0,4}(?:False|0)\b)"
)
_GO_SKIP = re.compile(r"(?<![\w.])(?:t|b|f|tb)\.Skip(?:f|Now)?\s{0,4}\(")
_RUST_IGNORE = re.compile(r"#\s{0,4}\[\s{0,4}ignore\b")
_JVM_SKIP = re.compile(r"(?<![\w.$])@(?:Disabled|Ignore)\b")
_GO_CONDITIONAL = ("if ", "if(", "}", "else", "case ", "default:", "for ", "select ", "switch ")


def _go_unconditional(masked_lines: tuple[str, ...], number: int) -> bool:
    """Is the Go statement on line ``number`` directly in a function body?

    The nearest earlier non-blank line with less indentation must open a
    ``func`` (or a ``t.Run`` subtest); an ``if``, ``case``, ``for`` or
    ``select`` there, or on the line itself, makes the call conditional.
    """
    line = masked_lines[number - 1]
    if line.strip().startswith(_GO_CONDITIONAL):
        return False
    width = _indent(line)
    for k in range(number - 2, max(number - 1000, 0) - 1, -1):
        row = masked_lines[k]
        if row.strip() and _indent(row) < width:
            head = row.strip()
            return head.startswith("func ") or (".Run(" in head and "func(" in head)
    return False


def _js_skip_conditional(m: re.Match[str], masked: str) -> bool:
    """``test.skip(condition, ...)``: Playwright's conditional skip, not a skipped test."""
    if m.group("kind") != "skip" or m.group("name") != "test" or m.group("chain"):
        return False
    if m.group("each") or m.group("open") == "`":
        return False
    rest = masked[m.end() :].lstrip()
    if not rest or rest[0] in "\"'`)":
        return False
    return _JS_ALWAYS.match(rest) is None


def _python_module_skips(ctx: FileContext) -> Iterator[Hit]:
    """``pytest.skip(...)`` statements at module level: the whole module is skipped."""
    tree = ctx.python_ast
    if tree is None:
        return
    for stmt in tree.body:
        call = stmt.value if isinstance(stmt, ast.Expr) else None
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "skip"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "pytest"
        ):
            yield Hit(
                stmt.lineno,
                end_line=stmt.end_lineno,
                message="Skipped test module: pytest.skip at module level",
                evidence="pytest.skip",
            )


_RB_BODY = _Guard(
    re.compile(r"(?:^def\s|\bdo(?:\s{0,4}\|[^|\n]{0,200}\|)?$|\{$)"),
    continued=re.compile(r"[\\,(]\s{0,4000}$"),
)
_PL_GOES_ON = re.compile(r"[^;{}\s]\s{0,4000}$")
_BRACE_FN = re.compile(r"(?:^|\s)(?:function|func|fn|void|def|sub)\b|\)\s{0,4}(?:\{|=>|:\s{0,4}\w)")
_SKIPS: dict[str, tuple[tuple[re.Pattern[str], _Guard | None], ...]] = {
    "ruby": (
        (
            re.compile(
                _RB_WORD
                + r"(?P<e>xit|xdescribe|xcontext|xspecify|xexample|xfeature|xscenario)"
                + _RB_TITLE
            ),
            None,
        ),
        (
            re.compile(
                _RB_WORD + r"(?:it|describe|context|specify|example|feature|scenario|test)\b"
                r"[^\n]{0,300}?,[ \t]{0,4}(?P<e>:skip\b|:pending\b"
                r"|(?:skip|pending):[ \t]{0,4}(?:true\b|[\"']))"
            ),
            None,
        ),
        (
            re.compile(
                _RB_WORD + r"(?P<e>skip|pending)(?![\w?!:=])(?=[ \t(\"']|$)"
                r"(?![ \t]{0,4}(?:[-+*/|&<>%]?=|<<|\.|\[|,|\)|=>))"
            ),
            _RB_BODY,
        ),
    ),
    "php": (
        (
            re.compile(
                r"(?:\$this->|self::|static::|parent::)(?P<e>markTest(?:Skipped|Incomplete))"
                r"[ \t]{0,4}\("
            ),
            _Guard(_BRACE_FN, re.compile(r"(?:return)?")),
        ),
        (re.compile(r"\)[ \t]{0,4}->(?P<e>skip|todo)[ \t]{0,4}\([ \t]{0,4}[)\"']"), None),
    ),
    "csharp": (
        (
            re.compile(r"(?:\[|,)[ \t]{0,4}(?P<e>Ignore)(?:Attribute)?[ \t]{0,4}[(\],]"),
            None,
        ),
        (
            re.compile(
                r"(?<![\w.])(?:Fact|Theory|SkippableFact|SkippableTheory)(?:Attribute)?"
                r"[ \t]{0,4}\([^)\n]{0,300}?(?<![\w.])(?P<e>Skip)[ \t]{0,4}=(?!=)"
            ),
            None,
        ),
    ),
    "swift": (
        (
            re.compile(r"(?<![\w.])throw[ \t]{1,4}(?P<e>XCTSkip)[ \t]{0,4}\("),
            _Guard(re.compile(r"(?:^|\s)func\s")),
        ),
        (
            re.compile(
                r"@(?:Test|Suite)[ \t]{0,4}\([^)\n]{0,300}?\.(?P<e>disabled)[ \t]{0,4}"
                r"(?:\((?![ \t]{0,4}if\b)|[,)])"
            ),
            None,
        ),
    ),
    "objc": (
        (
            re.compile(r"(?<![\w])(?P<e>XCTSkip)[ \t]{0,4}\("),
            _Guard(re.compile(r"^[-+][ \t]{0,4}\(")),
        ),
    ),
    "dart": (
        (re.compile(r"(?<![\w.$])(?P<e>skip[ \t]{0,4}:[ \t]{0,4}(?:true\b|[\"']))"), None),
        (re.compile(r"(?<![\w.$])(?P<e>@Skip)\b"), None),
    ),
    "elixir": (
        (
            re.compile(
                r"(?<![\w.])(?P<e>@(?:tag|moduletag|describetag)[ \t]{1,4}"
                r"(?::skip\b|skip:[ \t]{0,4}(?:true\b|\")))"
            ),
            None,
        ),
    ),
    "powershell": (
        (
            re.compile(
                r"(?<![\w-])(?:It|Describe|Context)[ \t][^\n]{0,300}?[ \t]"
                r"(?P<e>-(?:Skip|Pending))(?::[ \t]{0,4}\$true)?(?![\w:-])",
                re.IGNORECASE,
            ),
            None,
        ),
    ),
    "lua": (
        (
            re.compile(r"(?<![\w.:])(?P<e>pending)[ \t]{0,4}[(\"']"),
            _Guard(re.compile(r"(?:\bfunction[ \t]{0,4}\([^)\n]{0,200}\)|\bdo)$"), top_level=True),
        ),
    ),
    "r": (
        (
            re.compile(r"(?<![\w.])(?P<e>skip)[ \t]{0,4}\("),
            _Guard(
                re.compile(r"(?:^|[^\w.])(?:test_that|it|describe|function)[ \t]{0,4}\("),
                top_level=True,
            ),
        ),
    ),
    "scala": (
        (re.compile(r"(?<![\w.])(?P<e>ignore)[ \t]{0,4}\([ \t]{0,4}\""), None),
        (re.compile(r"(?<![\w.])(?P<e>ignore)[ \t]{1,4}(?:should|must|can|when|in)\b"), None),
        (re.compile(r"\"[ \t]{0,4}(?P<e>ignore)[ \t]{0,4}[({]"), None),
        (re.compile(r"\"[ \t]{0,4}\.(?P<e>ignore)\b"), None),
        (_JVM_SKIP, None),
    ),
    "groovy": ((_JVM_SKIP, None),),
    "cpp": (
        (
            re.compile(
                r"(?<![\w])(?:TYPED_)?TEST(?:_F|_P)?[ \t]{0,4}\([ \t]{0,4}"
                r"(?:\w{1,200}[ \t]{0,4},[ \t]{0,4})?(?P<e>DISABLED_)\w"
            ),
            None,
        ),
        (
            re.compile(r"(?<![\w])(?P<e>TEST_IGNORE(?:_MESSAGE)?)[ \t]{0,4}\("),
            _Guard(_BRACE_FN),
        ),
    ),
    "perl": (
        (
            re.compile(r"(?<![\w:>$])plan[ \t]{1,4}(?P<e>skip_all)\b"),
            _Guard(re.compile(r"^(?:BEGIN|subtest|sub)\b"), top_level=True, continued=_PL_GOES_ON),
        ),
        (
            re.compile(r"(?<![\w:>$@%])(?P<e>skip)[ \t]{0,4}[(\"']"),
            _Guard(re.compile(r"^SKIP:[ \t]{0,4}\{"), continued=_PL_GOES_ON),
        ),
    ),
}


def _skip_patterns(language: str) -> tuple[tuple[re.Pattern[str], _Guard | None], ...]:
    if language in _JS:
        return ((_JS_SKIP, None), (_JS_XSKIP, None))
    old = {
        "python": (_PY_SKIP,),
        "go": (_GO_SKIP,),
        "rust": (_RUST_IGNORE,),
        "java": (_JVM_SKIP,),
        "kotlin": (_JVM_SKIP,),
    }.get(language)
    if old is not None:
        return tuple((p, None) for p in old)
    return _SKIPS.get(_family(language), ())


@rule(
    id="tests/skipped-test",
    severity="warning",
    title="Test skipped",
    languages={"javascript", "typescript", "python", "go", "rust", "java", "kotlin"}
    | NEW_LANGUAGES,
    scope="line",
    rationale=(
        "A skipped test stops guarding the behaviour it covers, and skips added to get a "
        "change through CI are rarely removed again."
    ),
    hint=(
        "Fix the test instead of skipping it, or skip it only under a stated condition "
        "and track the follow-up."
    ),
    tags={"tests"},
)
def skipped_test(ctx: FileContext) -> Iterator[Hit]:
    """Unconditional skips added to test code.

    - JavaScript/TypeScript: ``.skip`` and ``.todo`` on the test functions
      :func:`focused_test` knows, and ``xit``/``xdescribe``/``xtest`` with a
      string title. Playwright's conditional ``test.skip(condition, reason)``
      and ``it.skipIf(...)`` are not hits; ``test.skip()`` and
      ``test.skip(true)`` are.
    - Python: ``pytest.mark.skip``, ``skipif(True)``, ``unittest.skip``,
      ``skipIf(True)``/``skipUnless(False)``, and ``pytest.skip()`` as a
      module-level statement. ``pytest.skip()`` inside a test or fixture is
      usually behind a condition and is not reported.
    - Go: ``t.Skip``/``Skipf``/``SkipNow`` directly in a function body (not
      under ``if``, ``case``, ``for`` or ``select``).
    - Rust: ``#[ignore]``. Java/Kotlin (a refinement): JUnit ``@Disabled``
      and ``@Ignore``; Groovy the same (Spock's ``@Ignore`` included).
    - Ruby: RSpec ``xit``/``xdescribe``/``xcontext`` (and the other
      x-prefixed methods) with a title, ``:skip``/``:pending`` or ``skip:
      true`` metadata, and a ``skip``/``pending`` call (RSpec or Minitest)
      directly in an example or test method, with no ``if``/``unless``
      modifier.
    - PHP: PHPUnit ``markTestSkipped``/``markTestIncomplete`` directly in a
      test method (not under ``if``); Pest ``->skip()`` and ``->todo()`` with
      no condition.
    - C#: NUnit/MSTest ``[Ignore]`` (also inside an attribute list), xUnit
      ``[Fact(Skip = ...)]``/``[Theory(Skip = ...)]``.
    - Swift: ``throw XCTSkip(...)`` directly in a test function, Swift
      Testing ``.disabled(...)`` without ``if:``. Objective-C: ``XCTSkip(...)``
      directly in a method.
    - Dart: ``skip: true`` or a ``skip:`` reason string, ``@Skip``. Elixir:
      ``@tag :skip`` (also ``@moduletag``, ``@describetag``, ``skip:
      "reason"``). PowerShell: Pester ``-Skip``/``-Pending`` on ``It``,
      ``Describe`` or ``Context`` (not ``-Skip:$condition``). Lua: busted
      ``pending(...)``. R: testthat ``skip(...)`` directly in a test or at
      file level (``skip_if``, ``skip_on_cran`` and the like are conditions).
    - Scala: ScalaTest ``ignore(...)``, ``ignore should``, ``"..." ignore``,
      MUnit ``"...".ignore``, JUnit ``@Ignore``. C/C++: GoogleTest
      ``DISABLED_`` tests, Unity ``TEST_IGNORE()``. Perl: ``plan skip_all``
      and ``skip`` in a ``SKIP:`` block without an ``if``/``unless``
      modifier.

    Only test code counts: test-class files, Cypress specs and Rust/Go
    in-file test regions.
    """
    language = ctx.language
    patterns = _skip_patterns(language)
    masked_lines: tuple[str, ...] = ()
    for number, text, masked in _code_windows(ctx):
        if not _in_test(ctx, number):
            continue
        for pattern, guard in patterns:
            for m in pattern.finditer(masked):
                if pattern is _JS_SKIP and _js_skip_conditional(m, masked):
                    continue
                if pattern is _GO_SKIP or guard is not None:
                    masked_lines = masked_lines or git_lines(ctx.masked_code)
                    if guard is None:
                        if not _go_unconditional(masked_lines, number):
                            continue
                    elif not _unconditional(masked_lines, number, text.offset + m.start(), guard):
                        continue
                found = _evidence(text, m)
                yield Hit(
                    number,
                    column=text.column(m.start()),
                    message=f"Skipped test: {found}",
                    evidence=found,
                )
    if language == "python" and is_test_file(ctx) and ctx.added_lines:
        yield from _python_module_skips(ctx)


# --- tests/tautological-assertion --------------------------------------------------------

# A side-effect-free operand: a literal, or a dotted name (no calls, no indexing).
_V = (
    r"(?:true|false|null|undefined|nil|-?\d{1,20}(?:\.\d{1,20})?"
    r"|[A-Za-z_$][\w$]{0,60}(?:\.[A-Za-z_$][\w$]{0,60}){0,5}"
    r"|\"[^\"\\\n]{0,80}\"|'[^'\\\n]{0,80}')"
)
_S = r"\s{0,4}"
_TAUTOLOGIES: dict[str, tuple[re.Pattern[str], ...]] = {
    "js": (
        re.compile(
            rf"(?<![\w$.])expect\({_S}(?P<v>{_V}){_S}\)"
            rf"\.(?:toBe|toEqual|toStrictEqual|to\.equal|to\.eql|to\.deep\.equal)"
            rf"\({_S}(?P=v){_S}\)"
        ),
        re.compile(rf"(?<![\w$.])expect\({_S}(?:true|1){_S}\)\.(?:toBeTruthy\(|to\.be\.true\b)"),
        re.compile(
            rf"(?<![\w$.])expect\({_S}(?:false|0|null){_S}\)\.(?:toBeFalsy\(|to\.be\.false\b)"
        ),
        re.compile(rf"(?<![\w$.])assert(?:\.ok)?\({_S}true{_S}[,)]"),
        re.compile(
            rf"(?<![\w$.])assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual)"
            rf"\({_S}(?P<v>{_V}){_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "rust": (
        re.compile(rf"(?<![\w:])(?:debug_)?assert!\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w:])(?:debug_)?assert_eq!\({_S}(?P<v>{_V}){_S},{_S}(?P=v){_S}[,)]"),
    ),
    "go": (
        re.compile(rf"(?<![\w.])(?:assert|require)\.True\({_S}\w{{1,20}}{_S},{_S}true{_S}[,)]"),
        re.compile(
            rf"(?<![\w.])(?:assert|require)\.(?:Equal|EqualValues|Exactly)"
            rf"\({_S}\w{{1,20}}{_S},{_S}(?P<v>{_V}){_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "jvm": (
        re.compile(rf"(?<![\w$])assertTrue\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w$])assertFalse\({_S}false{_S}[,)]"),
        re.compile(rf"(?<![\w$])assertEquals\({_S}(?P<v>{_V}){_S},{_S}(?P=v){_S}[,)]"),
        re.compile(rf"(?<![\w$])assertThat\({_S}(?P<v>{_V}){_S}\)\.isEqualTo\({_S}(?P=v){_S}\)"),
        re.compile(rf"(?<![\w$])assertThat\({_S}true{_S}\)\.isTrue\("),
    ),
}
# The new languages compare only literals with themselves: most of them overload ==
# (C++, C#, Swift, Scala, Ruby, Dart, Groovy), and their tests check that ``x == x``
# holds on purpose (reflexivity of operator==, Equals, Equatable).
_LIT = (
    r"(?:true|false|null|nil|YES|NO|TRUE|FALSE|-?\d{1,20}(?:\.\d{1,20})?"
    r"|@?\"[^\"\\\n]{0,80}\"|'[^'\\\n]{0,80}')"
)
# Plain values of languages without operator overloading: literals, names, $variables.
_VAL = (
    rf"(?:{_LIT}|[A-Za-z_][\w]{{0,60}}(?:\.[A-Za-z_]\w{{0,60}}){{0,5}}"
    r"|[$@][A-Za-z_]\w{0,60}(?:(?:->|\.)[A-Za-z_]\w{0,60}){0,5}|:[a-z_]\w{0,60})"
)
_END = rf"{_S}(?:[,)]|$)"
_NEW_TAUTOLOGIES: dict[str, tuple[re.Pattern[str], ...]] = {
    "csharp": (
        re.compile(rf"(?<![\w.])Assert\.(?:True|IsTrue|That){_S}\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w.])Assert\.(?:False|IsFalse){_S}\({_S}false{_S}[,)]"),
        re.compile(
            rf"(?<![\w.])Assert\.(?:Equal|AreEqual|Same|AreSame|StrictEqual)"
            rf"{_S}\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}[,)]"
        ),
        re.compile(r"(?<![\w.])true\.Should\(\)\.BeTrue\("),
        re.compile(rf"(?<![\w.])(?P<v>{_LIT})\.Should\(\)\.Be\({_S}(?P=v){_S}[,)]"),
    ),
    "cpp": (
        re.compile(rf"(?<![\w])(?:EXPECT|ASSERT)_TRUE{_S}\({_S}(?:true|1){_S}\)"),
        re.compile(rf"(?<![\w])(?:EXPECT|ASSERT)_FALSE{_S}\({_S}(?:false|0){_S}\)"),
        re.compile(
            rf"(?<![\w])(?:EXPECT|ASSERT)_(?:EQ|STREQ|DOUBLE_EQ|FLOAT_EQ)"
            rf"{_S}\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}\)"
        ),
        re.compile(rf"(?<![\w])(?:REQUIRE|CHECK){_S}\({_S}(?:true|1){_S}\)"),
        re.compile(rf"(?<![\w])(?:REQUIRE|CHECK)_FALSE{_S}\({_S}(?:false|0){_S}\)"),
        re.compile(rf"(?<![\w.])TEST_ASSERT(?:_TRUE)?{_S}\({_S}(?:true|1){_S}\)"),
        re.compile(
            rf"(?<![\w.])TEST_ASSERT_EQUAL\w{{0,20}}{_S}\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}\)"
        ),
    ),
    "objc": (
        re.compile(rf"(?<![\w])XCTAssert(?:True)?{_S}\({_S}(?:YES|true|1){_S}[,)]"),
        re.compile(rf"(?<![\w])XCTAssertFalse{_S}\({_S}(?:NO|false|0){_S}[,)]"),
        re.compile(
            rf"(?<![\w])XCTAssertEqual(?:Objects)?{_S}\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "swift": (
        re.compile(rf"(?<![\w])XCTAssert(?:True)?{_S}\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w])XCTAssertFalse{_S}\({_S}false{_S}[,)]"),
        re.compile(rf"(?<![\w])XCTAssertEqual{_S}\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}[,)]"),
        re.compile(rf"#expect{_S}\({_S}true{_S}[,)]"),
    ),
    "dart": (
        re.compile(
            rf"(?<![\w.$])expect{_S}\({_S}(?:true{_S},{_S}(?:true|isTrue)"
            rf"|false{_S},{_S}(?:false|isFalse)"
            rf"|(?P<v>{_LIT}){_S},{_S}(?:equals\({_S})?(?P=v)){_S}[,)]"
        ),
    ),
    "php": (
        re.compile(rf"(?:->|::)assertTrue{_S}\({_S}true{_S}[,)]"),
        re.compile(rf"(?:->|::)assertFalse{_S}\({_S}false{_S}[,)]"),
        re.compile(
            rf"(?:->|::)assert(?:Equals|Same){_S}\({_S}(?P<v>{_VAL}){_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "ruby": (
        re.compile(rf"{_RB_WORD}assert(?:[ \t]{{1,4}}|{_S}\({_S})true{_END}"),
        re.compile(rf"{_RB_WORD}(?:refute|assert_not)(?:[ \t]{{1,4}}|{_S}\({_S})false{_END}"),
        re.compile(
            rf"{_RB_WORD}assert_equal(?:[ \t]{{1,4}}|{_S}\({_S})(?P<v>{_LIT}){_S},{_S}(?P=v){_END}"
        ),
        re.compile(
            rf"{_RB_WORD}expect{_S}\({_S}true{_S}\)\.to[ \t]{{1,4}}"
            rf"(?:be[ \t]{{1,4}}true\b|be_truthy\b|eq{_S}\({_S}true{_S}\))"
        ),
        re.compile(
            rf"{_RB_WORD}expect{_S}\({_S}(?P<v>{_LIT}){_S}\)\.to[ \t]{{1,4}}"
            rf"eq{_S}\({_S}(?P=v){_S}\)"
        ),
    ),
    "perl": (
        re.compile(rf"(?<![\w:>$@%])ok(?:[ \t]{{1,4}}|{_S}\({_S})1{_S}[,);]"),
        re.compile(rf"(?<![\w:>$@%])is(?:_deeply)?{_S}\({_S}(?P<v>{_VAL}){_S},{_S}(?P=v){_S}[,)]"),
    ),
    "lua": (
        re.compile(rf"(?<![\w.:])assert{_S}\({_S}true{_S}[,)]"),
        re.compile(
            rf"(?<![\w.:])assert(?:\.(?:is|are))?\.(?:is_)?(?:true|True|truthy)"
            rf"{_S}\({_S}true{_S}[,)]"
        ),
        re.compile(
            rf"(?<![\w.:])assert(?:\.(?:is|are))?\.(?:equals?|same){_S}\({_S}(?P<v>{_VAL})"
            rf"{_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "r": (
        re.compile(rf"(?<![\w.])expect_true{_S}\({_S}(?:TRUE|T){_S}[,)]"),
        re.compile(rf"(?<![\w.])expect_false{_S}\({_S}(?:FALSE|F){_S}[,)]"),
        re.compile(
            rf"(?<![\w.])expect_(?:equal|identical|equivalent){_S}\({_S}(?P<v>{_VAL})"
            rf"{_S},{_S}(?P=v){_S}[,)]"
        ),
    ),
    "elixir": (
        re.compile(rf"(?<![\w.:@])assert[ \t]{{1,4}}true{_END}"),
        re.compile(rf"(?<![\w.:@])refute[ \t]{{1,4}}(?:false|nil){_END}"),
        re.compile(rf"(?<![\w.:@])assert[ \t]{{1,4}}(?P<v>{_VAL}){_S}===?{_S}(?P=v){_END}"),
    ),
    # The piped value must start the statement: in ``Invoke-X 'a' | Should -Be 'a'`` the
    # pipeline's input is the command's output, not the literal.
    "powershell": (
        re.compile(
            rf"(?:^|[;{{(])[ \t]{{0,40}}(?P<t>(?i:\$true){_S}\|{_S}(?i:Should[ \t]{{1,4}}-Be"
            rf"(?:True\b|[ \t]{{1,4}}\$true\b)))"
        ),
        re.compile(
            rf"(?:^|[;{{(])[ \t]{{0,40}}(?P<t>(?i:\$false){_S}\|{_S}(?i:Should[ \t]{{1,4}}-Be"
            rf"(?:False\b|[ \t]{{1,4}}\$false\b)))"
        ),
        re.compile(
            rf"(?:^|[;{{(])[ \t]{{0,40}}(?P<t>(?P<v>\$[A-Za-z_][\w.]{{0,60}}|\d{{1,20}}"
            rf"|'[^'\n]{{0,80}}'){_S}\|{_S}"
            rf"(?i:Should[ \t]{{1,4}}-Be(?:Exactly)?)[ \t]{{1,4}}(?P=v))(?![\w.])"
        ),
    ),
    "groovy": (
        re.compile(rf"(?<![\w$.])assert[ \t]{{1,4}}true{_S}(?:[,:;)]|$)"),
        re.compile(rf"(?<![\w$])assertTrue\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w$])assertFalse\({_S}false{_S}[,)]"),
        re.compile(rf"(?<![\w$])assertEquals\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}[,)]"),
    ),
    "scala": (
        re.compile(rf"(?<![\w.])assert(?:True)?{_S}\({_S}true{_S}[,)]"),
        re.compile(rf"(?<![\w.])assertEquals\({_S}(?P<v>{_LIT}){_S},{_S}(?P=v){_S}[,)]"),
        re.compile(
            rf"(?<![\w.])(?P<v>{_LIT})[ \t]{{1,4}}(?:shouldBe|shouldEqual|mustBe|mustEqual"
            rf"|should[ \t]{{1,4}}(?:be|equal))[ \t]{{1,4}}\(?{_S}(?P=v)(?![\w.\"'])"
        ),
    ),
}
_TAUTOLOGIES.update(_NEW_TAUTOLOGIES)
_UNITTEST_SAME = frozenset(
    {
        "assertEqual",
        "assertEquals",
        "assertIs",
        "assertAlmostEqual",
        "assertCountEqual",
        "assertListEqual",
        "assertDictEqual",
        "assertTupleEqual",
        "assertSetEqual",
        "assertSequenceEqual",
        "assertMultiLineEqual",
        "assertGreaterEqual",
        "assertLessEqual",
    }
)
_IMPURE = (
    ast.Call,
    ast.Await,
    ast.Yield,
    ast.YieldFrom,
    ast.NamedExpr,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.Lambda,
)


def _same(a: ast.expr, b: ast.expr) -> bool:
    """Are ``a`` and ``b`` the same side-effect-free expression?"""
    if any(isinstance(n, _IMPURE) for n in ast.walk(a)):
        return False
    return ast.dump(a) == ast.dump(b)


def _always_true(node: ast.expr) -> str | None:
    """Why ``assert node`` can never fail, or ``None``."""
    if isinstance(node, ast.Constant):
        return "asserts a constant" if node.value else None
    if isinstance(node, ast.Tuple) and node.elts:
        return "asserts a non-empty tuple, which is always true"
    if (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE))
        and _same(node.left, node.comparators[0])
    ):
        return "compares an expression with itself"
    return None


def _unittest_tautology(call: ast.Call) -> str | None:
    func = call.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    args = call.args
    if name in _UNITTEST_SAME and len(args) >= 2 and _same(args[0], args[1]):
        return "compares an expression with itself"
    if name == "assertTrue" and args and isinstance(args[0], ast.Constant) and args[0].value:
        return "asserts a constant"
    if (
        name in ("assertFalse", "assertIsNone")
        and args
        and isinstance(args[0], ast.Constant)
        and not args[0].value
    ):
        return "asserts a constant"
    return None


def _python_tautologies(ctx: FileContext) -> Iterator[Hit]:
    tree = ctx.python_ast
    if tree is None:
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            why = _always_true(node.test)
        elif isinstance(node, ast.Call):
            why = _unittest_tautology(node)
        else:
            continue
        if why is not None:
            source = ast.unparse(node.test if isinstance(node, ast.Assert) else node)
            yield Hit(
                node.lineno,
                end_line=node.end_lineno,
                message=f"Assertion {why}",
                evidence=_squash(source)[:200],
            )


@rule(
    id="tests/tautological-assertion",
    severity="warning",
    title="Assertion that cannot fail",
    languages={"javascript", "typescript", "python", "go", "rust", "java", "kotlin"}
    | NEW_LANGUAGES,
    scope="line",
    rationale=(
        "An assertion of a constant or of a value against itself always passes, so the "
        "test proves nothing; it is often a placeholder or a typo for the real check."
    ),
    hint="Assert the actual result against an independent expected value.",
    tags={"tests"},
)
def tautological_assertion(ctx: FileContext) -> Iterator[Hit]:
    """Assertions that hold whatever the code under test does.

    - Python (AST): ``assert True``, ``assert 1``, ``assert "text"``, an
      assert of a non-empty tuple (``assert (x, "message")``), ``assert x ==
      x`` / ``x is x`` with the same side-effect-free operand, and unittest
      ``assertEqual(a, a)`` and friends, ``assertTrue(True)``,
      ``assertFalse(False)``. Operands with calls are never the same (``f()
      == f()`` may test determinism).
    - JavaScript/TypeScript: ``expect(v).toBe(v)`` (also ``toEqual``,
      ``toStrictEqual``, chai ``to.equal``), ``expect(true).toBeTruthy()``,
      ``assert(true)``, ``assert.equal(v, v)``.
    - Rust ``assert!(true)``, ``assert_eq!(v, v)``; Go testify
      ``assert.True(t, true)``, ``assert.Equal(t, v, v)``; Java/Kotlin
      ``assertTrue(true)``, ``assertEquals(v, v)``,
      ``assertThat(v).isEqualTo(v)``.
    - C#: ``Assert.True(true)``/``IsTrue``/``That``, ``Assert.False(false)``,
      ``Assert.Equal``/``AreEqual``/``Same`` of a literal with itself,
      FluentAssertions ``true.Should().BeTrue()``. C/C++: GoogleTest
      ``EXPECT_TRUE(true)``/``ASSERT_*``, ``EXPECT_EQ(1, 1)``, Catch2 and
      doctest ``REQUIRE(true)``/``CHECK(true)``, Unity ``TEST_ASSERT(1)``.
      Objective-C and Swift: ``XCTAssert(YES)``/``XCTAssertTrue(true)``,
      ``XCTAssertFalse(false)``, ``XCTAssertEqual`` of a literal with
      itself, Swift Testing ``#expect(true)``. Dart ``expect(true, isTrue)``
      and ``expect(v, v)``. PHP ``assertTrue(true)``, ``assertFalse(false)``,
      ``assertEquals``/``assertSame`` of a value with itself. Ruby ``assert
      true``, ``refute false``, ``assert_equal 1, 1``, ``expect(true).to
      be true``. Perl ``ok(1)``, ``is($x, $x)``. Lua busted
      ``assert.is_true(true)``, ``assert.are.equal(v, v)``. R
      ``expect_true(TRUE)``, ``expect_equal(x, x)``. Elixir ``assert true``,
      ``assert x == x``. PowerShell ``$true | Should -BeTrue``, ``$x |
      Should -Be $x``. Groovy ``assert true``, ``assertTrue(true)``. Scala
      ``assert(true)``, ``1 shouldBe 1``.

    ``v`` is a literal or a dotted name (in languages that overload ``==``,
    C++, C#, Objective-C, Swift, Dart, Ruby, Groovy and Scala, only a
    literal: comparing an object with itself there tests its equality
    operator); only code counts and only in test code (test files, Cypress
    specs, Rust/Go in-file test regions).
    """
    if ctx.language == "python":
        if is_test_file(ctx) and ctx.added_lines:
            yield from _python_tautologies(ctx)
        return
    patterns = _TAUTOLOGIES.get(_family(ctx.language), ())
    for number, text, masked in _code_windows(ctx):
        if not _in_test(ctx, number):
            continue
        for pattern in patterns:
            for m in pattern.finditer(text):
                start, end = (m.start("t"), m.end("t")) if "t" in pattern.groupindex else m.span()
                if _is_code(text, masked, start) and _is_code(text, masked, end - 1):
                    found = _squash(text[start:end])
                    yield Hit(
                        number,
                        column=text.column(start),
                        message="Assertion that cannot fail",
                        evidence=found,
                    )


# --- tests/test-env-branch ---------------------------------------------------------------

_NODE_ENV = (
    r"(?:process\.env(?:\.NODE_ENV|\[\s{0,4}(?P<k>[\"'])NODE_ENV(?P=k)\s{0,4}\])"
    r"|import\.meta\.env\.MODE)"
)
_TEST_WORD = r"(?P<q>[\"'`])test(?P=q)"
_ENV_BRANCHES: dict[str, tuple[re.Pattern[str], ...]] = {
    "js": (
        re.compile(rf"(?<![\w$.]){_NODE_ENV}\s{{0,4}}[!=]==?\s{{0,4}}{_TEST_WORD}"),
        re.compile(rf"{_TEST_WORD}\s{{0,4}}[!=]==?\s{{0,4}}{_NODE_ENV}(?![\w$])"),
    ),
    "python": (
        re.compile(
            r"(?P<q>[\"'])_?pytest(?P=q)\s{0,4}(?:not\s{1,4})?in\s{1,4}sys\.modules(?![\w.])"
        ),
        re.compile(r"(?<![\w.])sys\.modules\.get\(\s{0,4}(?P<q>[\"'])_?pytest(?P=q)"),
    ),
    "ruby": (
        re.compile(r"(?<![\w.:@$])Rails\.env\.test\?"),
        re.compile(
            r"(?<![\w.:@$])(?:Rails\.env|ENV\[\s{0,4}(?P<k>[\"'])(?:RAILS|RACK|APP)_ENV(?P=k)\s{0,4}\])"
            r"\s{0,4}[!=]=\s{0,4}(?P<q>[\"'])test(?P=q)"
        ),
    ),
    "php": (
        re.compile(r"(?:->|::)environment\(\s{0,4}(?P<q>[\"'])(?:testing|test)(?P=q)\s{0,4}\)"),
        re.compile(r"(?:->|::)runningUnitTests\(\s{0,4}\)"),
        re.compile(
            r"(?<![\w$>:])(?:env|getenv)\(\s{0,4}(?P<k>[\"'])APP_ENV(?P=k)\s{0,4}\)"
            r"\s{0,4}[!=]==?\s{0,4}(?P<q>[\"'])(?:testing|test)(?P=q)"
        ),
        re.compile(
            r"(?<![\w$>:])defined\(\s{0,4}(?P<q>[\"'])PHPUNIT_COMPOSER_INSTALL(?P=q)\s{0,4}\)"
        ),
    ),
    "elixir": (re.compile(r"(?<![\w.:])Mix\.env(?:\(\s{0,4}\))?\s{0,4}[!=]==?\s{0,4}:test\b"),),
    "csharp": (
        re.compile(
            r"\.IsEnvironment\(\s{0,4}(?P<q>\")(?:Test|Testing|UnitTest|IntegrationTest)(?P=q)"
        ),
    ),
    "dart": (
        re.compile(
            r"(?<![\w$.])Platform\.environment\.containsKey\(\s{0,4}(?P<q>[\"'])FLUTTER_TEST(?P=q)"
        ),
    ),
    "swift": (
        re.compile(r"(?<![\w.])NSClassFromString\(\s{0,4}\"XCTest(?:Case)?\"\s{0,4}\)"),
        re.compile(r"\.environment\[\s{0,4}\"XCTestConfigurationFilePath\"\s{0,4}\]"),
    ),
    "perl": (
        # Read, not set: test harnesses assign, localize and delete it.
        re.compile(
            r"(?<!delete )(?<!local )\$ENV\{\s{0,4}(?P<q>[\"']?)HARNESS_ACTIVE(?P=q)\s{0,4}\}"
            r"(?!\s{0,4}(?:=[^=~]|\|\|=|//=))"
        ),
    ),
    "r": (
        re.compile(r"(?<![\w.])(?:testthat::)?is_testing\(\s{0,4}\)"),
        re.compile(r"(?<![\w.])Sys\.getenv\(\s{0,4}(?P<q>[\"'])TESTTHAT(?P=q)"),
    ),
}
_PYTEST_ENV = "PYTEST_CURRENT_TEST"
_SUPPORT_DIRS = frozenset(
    {"testing", "testutils", "test_utils", "test-utils", "fixtures", "mocks", "__mocks__", "e2e"}
)
_TOOL_CONFIG = re.compile(
    r"(?:\.config|\.conf|\.setup)\.[cm]?[jt]sx?$|^\.[\w.-]{1,40}rc\.[cm]?[jt]s$"
    r"|^(?:setup|noxfile)\.py$"
)


def _test_support(path: str) -> bool:
    """Source files whose job is test setup: test helpers and tool configs.

    A ``test`` in the file name (``testing.py``, ``testUtils.ts``), a
    directory such as ``testing/``, ``fixtures/`` or ``__mocks__/``, or a
    tool config (``babel.config.js``, ``.eslintrc.cjs``, ``jest.setup.ts``,
    ``setup.py``) may branch on the test environment by design.
    """
    parts = path.lower().split("/")
    name = parts[-1]
    return (
        "test" in name
        or any(p in _SUPPORT_DIRS for p in parts[:-1])
        or _TOOL_CONFIG.search(name) is not None
    )


@rule(
    id="tests/test-env-branch",
    severity="warning",
    title="Production code branches on the test environment",
    languages={
        "javascript",
        "typescript",
        "python",
        "ruby",
        "php",
        "elixir",
        "csharp",
        "dart",
        "swift",
        "perl",
        "r",
    },
    classes={"source"},
    scope="line",
    rationale=(
        "Code that behaves differently under test makes the tests exercise a path that "
        "production never takes, and the production path goes untested."
    ),
    hint="Inject the dependency or setting the test needs instead of detecting the test run.",
    tags={"tests"},
)
def env_branch(ctx: FileContext) -> Iterator[Hit]:
    """Source code that detects a test run.

    JavaScript/TypeScript: ``process.env.NODE_ENV`` (or
    ``process.env["NODE_ENV"]``, or Vite's ``import.meta.env.MODE``)
    compared with ``'test'`` in either order, ``==``/``===``/``!=``/``!==``.
    Python: ``"pytest" in sys.modules`` (also ``not in`` and
    ``sys.modules.get("pytest")``) and any string literal that is exactly
    ``PYTEST_CURRENT_TEST`` (the variable pytest sets while a test runs).
    Ruby: ``Rails.env.test?``, ``Rails.env == "test"`` and
    ``ENV["RAILS_ENV"|"RACK_ENV"|"APP_ENV"] == "test"``. PHP: Laravel
    ``->environment('testing')``, ``->runningUnitTests()``, ``env('APP_ENV')
    === 'testing'`` and ``defined('PHPUNIT_COMPOSER_INSTALL')``. Elixir
    ``Mix.env() == :test``. C# ``IsEnvironment("Test"|"Testing")``. Dart
    ``Platform.environment.containsKey('FLUTTER_TEST')``. Swift
    ``NSClassFromString("XCTestCase")`` and the
    ``XCTestConfigurationFilePath`` environment variable. Perl
    ``$ENV{HARNESS_ACTIVE}``. R ``testthat::is_testing()`` and
    ``Sys.getenv("TESTTHAT")``. Only source-class files run, and test-support
    source files (see :func:`_test_support`; in the 0.2.0 languages also any
    file below a directory whose name starts with ``test``, such as Perl's
    ``Test/`` and ``Test2/`` trees) are left out; matches must start and end
    in code.
    """
    if _test_support(ctx.path) or (
        ctx.language in NEW_LANGUAGES
        and any(p.lower().startswith("test") for p in ctx.path.split("/")[:-1])
    ):
        return
    family = _family(ctx.language)
    patterns = _ENV_BRANCHES.get(family, ())
    for number, text, masked in _code_windows(ctx):
        for pattern in patterns:
            for m in pattern.finditer(text):
                if _is_code(text, masked, m.start()) and _is_code(text, masked, m.end() - 1):
                    found = _squash(m.group(0))
                    yield Hit(
                        number,
                        column=text.column(m.start()),
                        message=f"Branch on the test environment: {found}",
                        evidence=found,
                    )
    if ctx.language == "python" and ctx.added_lines:
        text = ctx.new_text or ""
        index = ctx.line_index
        for span in ctx.strings():
            if text[span.content_start : span.content_end] == _PYTEST_ENV:
                line = index.line_of(span.start)
                yield Hit(
                    line,
                    message=f"Branch on the test environment: {_PYTEST_ENV}",
                    evidence=_PYTEST_ENV,
                )


# --- tests/sleep-in-test -------------------------------------------------------------------

_SLEEPS: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (
        re.compile(r"(?<![\w.])time\.sleep\s{0,4}\("),
        re.compile(r"(?<![\w.])(?:asyncio|trio|anyio|gevent)\.sleep\s{0,4}\((?!\s{0,4}0\s{0,4}\))"),
    ),
    "js": (
        re.compile(
            r"(?<![\w$.])setTimeout\(\s{0,4}(?:resolve|res|r|done|next|ok)\s{0,4},\s{0,4}\w"
        ),
        re.compile(r"\.waitForTimeout\s{0,4}\("),
        re.compile(r"(?<![\w$.])cy\.wait\(\s{0,4}\d"),
        re.compile(r"(?<![\w$.])await\s{1,4}(?:sleep|delay|wait|timeout)\(\s{0,4}\d"),
    ),
    "jvm": (
        re.compile(r"(?<![\w$])Thread\.sleep\s{0,4}\("),
        re.compile(r"(?<![\w$])TimeUnit\.[A-Z]{1,12}\.sleep\s{0,4}\("),
    ),
    "go": (re.compile(r"(?<![\w.])time\.Sleep\s{0,4}\("),),
    "rust": (
        re.compile(r"(?<![\w])thread::sleep\s{0,4}\("),
        re.compile(r"(?<![\w])(?:tokio::)?time::sleep\s{0,4}\("),
    ),
    "csharp": (
        re.compile(r"(?<![\w.])(?:System\.Threading\.)?Thread\.Sleep\s{0,4}\("),
        re.compile(r"(?<![\w.])await\s{1,4}Task\.Delay\s{0,4}\("),
    ),
    "scala": (re.compile(r"(?<![\w.$])Thread\.sleep\s{0,4}\("),),
    "groovy": (
        re.compile(r"(?<![\w.$])Thread\.sleep\s{0,4}\("),
        re.compile(r"(?<![\w.$])sleep\s{0,4}\(?\s{0,4}\d"),
    ),
    "cpp": (
        re.compile(r"(?<![\w.>:])(?:sleep|usleep|nanosleep|Sleep)\s{0,4}\("),
        re.compile(r"(?<![\w])(?:std::)?this_thread::sleep_for\s{0,4}\("),
    ),
    "objc": (
        re.compile(r"(?<![\w.>:])(?:sleep|usleep)\s{0,4}\("),
        re.compile(r"\[\s{0,4}NSThread\s{1,4}sleep(?:ForTimeInterval|UntilDate)\s{0,4}:"),
    ),
    "swift": (
        re.compile(r"(?<![\w.])(?:sleep|usleep)\s{0,4}\("),
        re.compile(r"(?<![\w.])(?:Thread|Task)\.sleep\s{0,4}\("),
    ),
    "dart": (
        # Future.delayed(Duration.zero) yields to the event loop once: not a wait.
        re.compile(
            r"(?<![\w.$])await\s{1,4}Future(?:<[\w?]{1,40}>)?\.delayed\s{0,4}\("
            r"(?!\s{0,4}(?:const\s{1,4})?Duration(?:\.zero\b|\(\s{0,4}\)))"
        ),
        re.compile(r"(?<![\w.$])sleep\s{0,4}\("),
    ),
    "php": (re.compile(r"(?<![\w$>:\\])\\?u?sleep\s{0,4}\("),),
    "ruby": (re.compile(_RB_WORD + r"(?:Kernel\.)?sleep(?:\s{0,4}\(|[ \t]{1,4}[\d.])"),),
    "perl": (
        re.compile(r"(?<![\w:>$@%])(?:Time::HiRes::)?(?:u?sleep)(?:\s{0,4}\(|[ \t]{1,4}[\d.$])"),
    ),
    "lua": (re.compile(r"(?<![\w.:])(?:(?:ngx|socket)\.)?sleep\s{0,4}\((?!\s{0,4}0\s{0,4}\))"),),
    "r": (re.compile(r"(?<![\w.])Sys\.sleep\s{0,4}\("),),
    # sleep(:infinity) parks a stand-in process; sleep(0) yields: neither is a wait.
    "elixir": (
        re.compile(
            r"(?<![\w.])(?:Process|:timer)\.sleep\s{0,4}\((?!\s{0,4}(?::infinity|0\s{0,4}\)))"
        ),
    ),
    "powershell": (
        # At the start of a statement only: Pester's Mock Start-Sleep and
        # Should -Invoke Start-Sleep name the command without running it.
        re.compile(r"(?:^|[;{(|])[ \t]{0,40}(?P<e>Start-Sleep|sleep)\b(?!-)", re.IGNORECASE),
    ),
}


@rule(
    id="tests/sleep-in-test",
    severity="note",
    title="Fixed sleep in a test",
    languages={"javascript", "typescript", "python", "go", "rust", "java", "kotlin"}
    | NEW_LANGUAGES,
    scope="line",
    rationale=(
        "A fixed sleep makes a test slow and still flaky: it waits too long on a fast "
        "machine and not long enough on a loaded CI runner."
    ),
    hint="Wait for the condition itself (poll with a timeout, an event, fake timers or a "
    "clock you control).",
    tags={"tests", "flaky"},
)
def sleep_in_test(ctx: FileContext) -> Iterator[Hit]:
    """Fixed waits in test code.

    Python ``time.sleep`` and ``asyncio``/``trio``/``anyio``/``gevent``
    ``.sleep`` (``sleep(0)``, a yield to the event loop, is fine);
    JavaScript ``setTimeout(resolve, ...)`` promises, Playwright
    ``waitForTimeout``, Cypress ``cy.wait(<number>)`` and ``await
    sleep(<number>)``-style helpers; Java/Kotlin ``Thread.sleep`` and
    ``TimeUnit.X.sleep``; Go ``time.Sleep``; Rust ``thread::sleep`` and
    ``time::sleep``; C# ``Thread.Sleep`` and ``await Task.Delay``; Scala and
    Groovy ``Thread.sleep`` (Groovy's ``sleep(n)`` too); C, C++ and
    Objective-C ``sleep``/``usleep``/``nanosleep``/``Sleep``,
    ``std::this_thread::sleep_for`` and ``[NSThread sleepForTimeInterval:]``;
    Swift ``sleep``/``usleep``, ``Thread.sleep`` and ``Task.sleep``; Dart
    ``await Future.delayed`` and ``sleep``; PHP ``sleep``/``usleep``; Ruby
    and Perl ``sleep``; Lua ``sleep``/``ngx.sleep``/``socket.sleep``; R
    ``Sys.sleep``; Elixir ``Process.sleep`` and ``:timer.sleep``;
    PowerShell ``Start-Sleep`` (and ``sleep``) at the start of a statement,
    not named by Pester's ``Mock``. Only code in test code counts.
    """
    patterns = _SLEEPS.get(_family(ctx.language), ())
    for number, text, masked in _code_windows(ctx):
        if not _in_test(ctx, number):
            continue
        for pattern in patterns:
            for m in pattern.finditer(masked):
                found = _evidence(text, m).split("(")[0].rstrip(" \t:")
                start = m.start("e") if "e" in pattern.groupindex else m.start()
                yield Hit(
                    number,
                    column=text.column(start),
                    message=f"Fixed sleep in a test: {found}",
                    evidence=found,
                )


# --- Test shapes: assertions and test functions of one side ----------------------------


@dataclass(frozen=True, slots=True)
class Shape:
    """The assertions and test functions of one side of a test file."""

    asserts: tuple[int, ...] = ()
    """Line of each assertion, one entry per assertion."""
    tests: tuple[tuple[str, int], ...] = field(default=())
    """``(name, line)`` of each test function or test case."""


_ASSERTS: dict[str, tuple[re.Pattern[str], ...]] = {
    "js": (
        re.compile(r"(?<![\w$.])expect\s{0,4}\("),
        re.compile(r"(?<![\w$.])assert(?:\.\w{1,30})?\s{0,4}\("),
        re.compile(r"\.should\s{0,4}\("),
    ),
    "go": (
        re.compile(r"(?<![\w.])(?:t|b|tb|f)\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s{0,4}\("),
        re.compile(r"(?<![\w.])(?:assert|require)\.[A-Z]\w{0,40}\s{0,4}\("),
    ),
    "rust": (re.compile(r"(?<![\w:])(?:debug_)?assert(?:_eq|_ne|_matches)?!\s{0,4}[(\[{]"),),
    "jvm": (
        re.compile(r"(?<![\w$.])(?:Assert\.|Assertions\.)?assert[A-Z]\w{0,40}\s{0,4}\("),
        re.compile(r"(?<![\w$.])assert\s"),
        re.compile(r"\sshould(?:Be|NotBe|Contain|Throw)\b"),
    ),
}
_JS_TEST = re.compile(
    r"(?<![\w$.])(?:it|test|specify)(?:\.(?:only|skip|concurrent|serial|fails|todo)){0,2}"
    r"\s{0,4}\(\s{0,4}(?P<q>[\"'`])"
)
_GO_TEST = re.compile(r"func\s{1,4}(?P<n>(?:Test|Benchmark|Fuzz)\w{0,200})\s{0,4}\(")
_RUST_TEST = re.compile(r"#\s{0,4}\[\s{0,4}(?:[\w:]{1,60}::)?test\b")
_RUST_FN = re.compile(r"(?<![\w])fn\s{1,4}(?P<n>\w{1,200})")
_JVM_TEST = re.compile(r"(?<![\w.$])@(?:Test|ParameterizedTest|RepeatedTest)\b")
_JVM_FN = re.compile(r"(?<![\w$])(?:fun|void)\s{1,4}(?P<n>`[^`\n]{1,200}`|[\w$]{1,200})\s{0,4}\(")
_LOOKAHEAD = 10


@dataclass(frozen=True, slots=True)
class _ShapeRules:
    """How to find assertions and tests in one new language family."""

    asserts: tuple[re.Pattern[str], ...]
    titles: tuple[re.Pattern[str], ...] = ()
    """Tests named by a string title: group ``q`` is the opening quote (source line)."""
    names: tuple[re.Pattern[str], ...] = ()
    """Tests named by group ``n`` (and ``s``, a suite, when present)."""
    marked: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = ()
    """``(marker, function)``: a marker line, then the function named on it or below."""


_TEST_ATTR = re.compile(r"(?<![\w.$])@(?:Test|ParameterizedTest|RepeatedTest)\b")
_ASSERT_CALL = re.compile(r"(?<![\w.$])assert\w{0,40}\s{0,4}\(")
_XCT_ASSERTS = (
    re.compile(r"(?<![\w])XCTAssert\w{0,40}\s{0,4}\("),
    re.compile(r"(?<![\w])XCTFail\s{0,4}\("),
)
_RB_ASSERTS = (
    re.compile(_RB_WORD + r"(?:assert|refute)(?:_\w{1,40})?(?=[ \t(]|$)"),
    re.compile(_RB_WORD + r"(?:expect|is_expected)\b(?![?!:])"),
    re.compile(r"\.(?:should(?:_not)?|must_\w{1,30}|wont_\w{1,30})\b"),
)
_NEW_SHAPES: dict[str, _ShapeRules] = {
    "csharp": _ShapeRules(
        asserts=(
            re.compile(
                r"(?<![\w.])(?:Assert|ClassicAssert|CollectionAssert|StringAssert)\.\w{1,40}"
                r"\s{0,4}[(<]"
            ),
            re.compile(r"\.Should\s{0,4}\(\s{0,4}\)"),
            re.compile(r"\.Verify(?:All)?\s{0,4}\("),
        ),
        marked=(
            (
                re.compile(
                    r"^\s{0,40}\[[^\]\n]{0,200}?(?<![\w.])"
                    r"(?:Fact|Theory|Test|TestMethod|TestCase|DataTestMethod)(?:Attribute)?\b"
                ),
                re.compile(
                    r"(?<![\w])(?:void|Task|ValueTask)(?:<[^>\n]{0,100}>)?\s{1,4}"
                    r"(?P<n>\w{1,200})\s{0,4}[(<]"
                ),
            ),
        ),
    ),
    "cpp": _ShapeRules(
        asserts=(
            re.compile(r"(?<![\w])(?:EXPECT|ASSERT)_[A-Z_]{1,30}\s{0,4}\("),
            re.compile(r"(?<![\w])(?:REQUIRE|CHECK)(?:_[A-Z_]{1,30})?\s{0,4}\("),
            re.compile(r"(?<![\w])TEST_ASSERT\w{0,40}\s{0,4}\("),
            re.compile(r"(?<![\w.>])assert\s{0,4}\("),
        ),
        titles=(re.compile(r"(?<![\w])(?:TEST_CASE|SCENARIO)\s{0,4}\(\s{0,4}(?P<q>\")"),),
        names=(
            re.compile(
                r"(?<![\w])(?:TYPED_TEST_P|TYPED_TEST|TEST_F|TEST_P|TEST)\s{0,4}\(\s{0,4}"
                r"(?P<s>\w{1,200})\s{0,4},\s{0,4}(?P<n>\w{1,200})"
            ),
            re.compile(r"^void\s{1,4}(?P<n>test\w{0,200})\s{0,4}\(\s{0,4}(?:void)?\s{0,4}\)"),
        ),
    ),
    "objc": _ShapeRules(
        asserts=_XCT_ASSERTS,
        names=(re.compile(r"^\s{0,8}-\s{0,4}\(\s{0,4}void\s{0,4}\)\s{0,4}(?P<n>test\w{0,200})"),),
    ),
    "swift": _ShapeRules(
        asserts=(
            *_XCT_ASSERTS,
            re.compile(r"#(?:expect|require)\s{0,4}\("),
        ),
        names=(re.compile(r"(?<![\w])func\s{1,4}(?P<n>test\w{0,200})\s{0,4}[(<]"),),
        marked=(
            (
                re.compile(r"(?<![\w.])@Test\b"),
                re.compile(r"(?<![\w])func\s{1,4}(?P<n>(?!test)\w{1,200})\s{0,4}[(<]"),
            ),
        ),
    ),
    "dart": _ShapeRules(
        asserts=(
            re.compile(r"(?<![\w.$])(?:expect|expectLater)\s{0,4}\("),
            re.compile(r"(?<![\w.$])verify(?:Never|InOrder)?\s{0,4}\("),
        ),
        titles=(
            re.compile(
                r"(?<![\w.$])(?:test|testWidgets|blocTest(?:<[^>\n]{0,100}>)?|testGoldens)"
                r"\s{0,4}\(\s{0,4}(?P<q>[\"'])"
            ),
        ),
    ),
    "php": _ShapeRules(
        asserts=(
            re.compile(r"(?:->|::)assert[A-Z]\w{0,40}\s{0,4}\("),
            re.compile(r"(?:->|::)expectException\w{0,20}\s{0,4}\("),
            re.compile(r"(?<![\w$>:\\])expect\s{0,4}\("),
        ),
        titles=(re.compile(r"^\s{0,8}(?:test|it)\s{0,4}\(\s{0,4}(?P<q>[\"'])"),),
        names=(re.compile(r"(?<![\w$])function\s{1,4}(?P<n>test\w{0,200})\s{0,4}\("),),
        marked=(
            (
                re.compile(r"#\[\s{0,4}(?:\\?PHPUnit\\Framework\\Attributes\\)?Test\b"),
                re.compile(r"(?<![\w$])function\s{1,4}(?P<n>(?!test)\w{1,200})\s{0,4}\("),
            ),
        ),
    ),
    "ruby": _ShapeRules(
        asserts=_RB_ASSERTS,
        titles=(
            re.compile(
                _RB_WORD + r"(?:[fx]?(?:it|specify|example|scenario)|test|its)"
                r"(?:[ \t]{1,4}|[ \t]{0,4}\([ \t]{0,4})(?P<q>[\"'])"
            ),
        ),
        names=(
            re.compile(_RB_WORD + r"def\s{1,4}(?P<n>test_\w{0,200})"),
            re.compile(_RB_WORD + r"(?P<n>it)\s{0,4}(?:\{|do\b)"),
        ),
    ),
    "perl": _ShapeRules(
        asserts=(
            re.compile(
                r"(?<![\w:>$@%])(?:ok|is|isnt|like|unlike|is_deeply|cmp_ok|can_ok|isa_ok"
                r"|throws_ok|lives_ok|dies_ok|pass|fail)\b(?![ \t]{0,4}(?:=>|=(?!=)|::))"
            ),
            re.compile(r"->[a-z]\w{0,40}_(?:is|isnt|like|unlike|ok|has|hasnt)\b"),
        ),
        titles=(re.compile(r"(?<![\w:>$])subtest[ \t]{0,4}\(?[ \t]{0,4}(?P<q>[\"'])"),),
    ),
    "lua": _ShapeRules(
        asserts=(re.compile(r"(?<![\w.:])assert(?:\.[A-Za-z_]{1,30}){0,4}\s{0,4}\("),),
        titles=(re.compile(r"(?<![\w.:])it\s{0,4}\(\s{0,4}(?P<q>[\"'])"),),
    ),
    "r": _ShapeRules(
        asserts=(re.compile(r"(?<![\w.])(?:testthat::)?expect_\w{1,40}\s{0,4}\("),),
        titles=(re.compile(r"(?<![\w.])(?:test_that|it)\s{0,4}\(\s{0,4}(?P<q>[\"'])"),),
    ),
    "elixir": _ShapeRules(
        asserts=(re.compile(r"(?<![\w.:@])(?:assert|refute)(?:_\w{1,40})?(?=[ \t(]|$)"),),
        titles=(re.compile(r"(?<![\w.:@])test[ \t]{1,4}(?P<q>\")"),),
    ),
    "powershell": _ShapeRules(
        asserts=(re.compile(r"(?<![\w-])Should[ \t]{1,4}-", re.IGNORECASE),),
        titles=(
            re.compile(r"(?<![\w-])It[ \t]{1,4}(?:-Name[ \t]{1,4})?(?P<q>[\"'])", re.IGNORECASE),
        ),
    ),
    "scala": _ShapeRules(
        asserts=(
            _ASSERT_CALL,
            re.compile(r"\s(?:shouldBe|shouldEqual|shouldNot|mustBe|mustEqual)\b"),
            re.compile(r"\s(?:should|must)[ \t]{1,4}(?:be|equal|contain|have|not)\b"),
            re.compile(r"(?<![\w.])(?:expect|intercept)\s{0,4}[(\[]"),
        ),
        titles=(
            re.compile(r"(?<![\w.])(?:test|ignore)\s{0,4}\(\s{0,4}(?P<q>\")"),
            re.compile(r"(?<![\w.])(?:it|they)[ \t]{1,4}(?:should|must|can)[ \t]{1,4}(?P<q>\")"),
            re.compile(r"^\s{0,40}(?P<q>\")[^\n]{0,300}?\"\s{0,4}in\s{0,4}\{"),
        ),
        marked=((_TEST_ATTR, re.compile(r"(?<![\w])def\s{1,4}(?P<n>\w{1,200})")),),
    ),
    "groovy": _ShapeRules(
        asserts=(
            _ASSERT_CALL,
            re.compile(r"(?<![\w$.])assert\s"),
            re.compile(r"(?<![\w$.])thrown\s{0,4}\("),
        ),
        titles=(re.compile(r"(?<![\w$.])def[ \t]{1,4}(?P<q>[\"'])"),),
        marked=(
            (
                _TEST_ATTR,
                re.compile(r"(?<![\w$])(?:void|def)\s{1,4}(?P<n>[\w$]{1,200})\s{0,4}\("),
            ),
        ),
    ),
    "hcl": _ShapeRules(
        asserts=(re.compile(r"^\s{0,40}assert\s{0,4}\{"),),
        titles=(re.compile(r"^\s{0,8}run\s{1,4}(?P<q>\")"),),
    ),
}


def _title(source: str, m: re.Match[str]) -> str:
    """The string title opened by group ``q`` of ``m``, from the source line."""
    quote = m.group("q")
    start = m.end("q")
    close = source.find(quote, start)
    return source[start:close] if close >= 0 else source[start:].strip()


def _new_shape(rules: _ShapeRules, masked: tuple[str, ...], lines: tuple[str, ...]) -> Shape:
    asserts: list[int] = []
    tests: list[tuple[str, int]] = []
    for k, row in enumerate(masked):
        for pattern in rules.asserts:
            asserts.extend(k + 1 for _ in pattern.finditer(row))
        for pattern in rules.titles:
            tests.extend((_title(lines[k], m), k + 1) for m in pattern.finditer(row))
        for pattern in rules.names:
            for m in pattern.finditer(row):
                suite = m.group("s") if "s" in pattern.groupindex else None
                name = m.group("n")
                tests.append((f"{suite}.{name}" if suite else name, k + 1))
        for marker, function in rules.marked:
            if marker.search(row):
                found = _test_after(masked, lines, k, function)
                if found is not None:
                    tests.append(found)
    return Shape(tuple(asserts), tuple(tests))


def _python_shape(tree: ast.Module) -> Shape:
    asserts: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            asserts.append(node.lineno)
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name.startswith("assert") or (
                name in ("raises", "warns")
                and isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "pytest"
            ):
                asserts.append(node.lineno)
    tests: list[tuple[str, int]] = []

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name.startswith("test"):
                    tests.append((prefix + stmt.name, stmt.lineno))
            elif isinstance(stmt, ast.ClassDef):
                visit(stmt.body, f"{prefix}{stmt.name}.")

    visit(tree.body, "")
    return Shape(tuple(sorted(asserts)), tuple(tests))


def _test_after(
    masked: tuple[str, ...], text: tuple[str, ...], k: int, pattern: re.Pattern[str]
) -> tuple[str, int] | None:
    """The first function ``pattern`` names on line ``k`` (0-based) or the next few."""
    for j in range(k, min(k + _LOOKAHEAD, len(masked))):
        m = pattern.search(masked[j])
        if m is not None:
            named = pattern.search(text[j], m.start())
            name = named.group("n") if named is not None else m.group("n")
            return name, j + 1
    return None


def shape_of(text: str, language: str, path: str, tree: ast.Module | None) -> Shape | None:
    """Assertions and tests of ``text``; ``None`` for another language or a Python parse failure."""
    if language == "python":
        return None if tree is None else _python_shape(tree)
    family = _family(language)
    if family in _NEW_SHAPES:
        masked = git_lines(_mask(text, language, path))
        shape = _new_shape(_NEW_SHAPES[family], masked, git_lines(text))
        if family == "perl" and not shape.tests and shape.asserts:
            # A Test::More script is one test unless it splits into subtests.
            shape = Shape(shape.asserts, ((_stem(path), 1),))
        return shape
    if family not in _ASSERTS:
        return None
    masked = git_lines(_mask(text, language, path))
    lines = git_lines(text)
    asserts: list[int] = []
    tests: list[tuple[str, int]] = []
    for k, row in enumerate(masked):
        for pattern in _ASSERTS[family]:
            asserts.extend(k + 1 for _ in pattern.finditer(row))
        if family == "js":
            for m in _JS_TEST.finditer(row):
                source = lines[k]
                close = source.find(m.group("q"), m.end())
                title = source[m.end() : close] if close >= 0 else source[m.end() :].strip()
                tests.append((title, k + 1))
        elif family == "go":
            m = _GO_TEST.match(row)
            if m is not None:
                tests.append((m.group("n"), k + 1))
        else:
            marker = _RUST_TEST if family == "rust" else _JVM_TEST
            if marker.search(row):
                found = _test_after(masked, lines, k, _RUST_FN if family == "rust" else _JVM_FN)
                if found is not None:
                    tests.append(found)
    return Shape(tuple(asserts), tuple(tests))


def _side_shape(ctx: FileContext, side: Side) -> Shape | None:
    if side is Side.OLD:
        text, tree, path = ctx.old_text, None, ctx.old_path or ctx.path
        if ctx.language == "python" and text:
            tree = ctx.old_python_ast
    else:
        text, path = ctx.new_text, ctx.path
        tree = ctx.python_ast if ctx.language == "python" and text else None
    if not text:
        return Shape()
    return shape_of(text, ctx.language, path, tree)


# --- tests/assertion-removed ---------------------------------------------------------------


@rule(
    id="tests/assertion-removed",
    severity="warning",
    title="Assertions removed from a test file",
    languages={"javascript", "typescript", "python", "go", "rust", "java", "kotlin", "hcl"}
    | NEW_LANGUAGES,
    scope="file",
    rationale=(
        "Fewer assertions with the same tests means the tests check less than before; "
        "deleting the check that failed is a common way to make a change pass."
    ),
    hint="Keep the assertion, or replace it with an equivalent check, unless the behaviour "
    "it guarded is gone.",
    tags={"tests"},
)
def assertion_removed(ctx: FileContext) -> Iterator[Hit]:
    """A modified test file has fewer assertions and no fewer tests than before.

    Assertions: Python ``assert`` statements, calls of any ``assert*`` name
    (``self.assertEqual``, ``mock.assert_called_once_with``, helpers) and
    ``pytest.raises``/``pytest.warns``; JavaScript ``expect(``,
    ``assert(``/``assert.x(`` and ``.should(``; Go ``t.Error``/``Fatal``
    (and ``f``/``Now`` variants) and testify ``assert.``/``require.``; Rust
    ``assert!``-family macros; Java/Kotlin ``assertX(``, ``assert`` and
    kotest ``shouldBe``. Tests: Python ``test*`` functions and methods,
    JavaScript ``it``/``test`` calls, Go ``Test``/``Benchmark``/``Fuzz``
    functions, Rust ``#[test]`` and JUnit ``@Test`` functions.

    The new languages (see ``_NEW_SHAPES``): C# ``Assert.X(``,
    FluentAssertions ``.Should()`` and Moq ``.Verify(`` in ``[Fact]``,
    ``[Theory]``, ``[Test]``, ``[TestMethod]`` and ``[TestCase]`` methods;
    C/C++ GoogleTest ``EXPECT_*``/``ASSERT_*``, Catch2 and doctest
    ``REQUIRE``/``CHECK``, Unity ``TEST_ASSERT*`` and ``assert(`` in
    ``TEST``/``TEST_F``/``TEST_P``/``TYPED_TEST``, ``TEST_CASE`` and Unity
    ``void test*(void)`` tests; XCTest ``XCTAssert*``/``XCTFail`` in
    ``test*`` methods (Swift Testing ``#expect``/``#require`` in ``@Test``
    functions); Dart ``expect``/``expectLater``/``verify`` in ``test``,
    ``testWidgets`` and ``blocTest``; PHPUnit ``assertX(``/``expectException``
    in ``test*`` and ``#[Test]`` methods and Pest ``expect(`` in
    ``test``/``it``; Ruby ``assert*``/``refute*``, ``expect``/``is_expected``
    and ``.should``/``must_*`` in ``it``/``specify``/``test``/``def test_*``;
    Perl Test::More and Test::Mojo checks (``ok``, ``is``, ``like``,
    ``->status_is``) in ``subtest`` blocks, or the whole ``.t`` file as one
    test; Lua busted ``assert`` in ``it``; R ``expect_*`` in ``test_that``
    and ``it``; Elixir ``assert``/``refute`` in ``test``; Pester ``Should
    -X`` in ``It``; Scala ``assert*``, ``shouldBe``/``should be``,
    ``intercept`` in ``test(...)``, ``it should`` and ``"..." in`` tests;
    Groovy ``assert``, ``assertX(`` and Spock ``thrown(`` in ``def
    "feature"()`` and ``@Test`` methods; Terraform test ``assert`` blocks in
    ``run`` blocks.

    The whole old and new sides are compared, so a moved assertion is not a
    loss. Fewer tests is the job of ``tests/test-deleted``. Reported once, at
    the first removed line holding an old assertion (old side).
    """
    if ctx.change.status not in (FileStatus.MODIFIED, FileStatus.RENAMED):
        return
    if not is_test_file(ctx) or not ctx.removed_lines or not ctx.old_text or not ctx.new_text:
        return
    old = _side_shape(ctx, Side.OLD)
    new = _side_shape(ctx, Side.NEW)
    if old is None or new is None or not new.tests or len(new.tests) < len(old.tests):
        return
    lost = len(old.asserts) - len(new.asserts)
    if lost <= 0:
        return
    removed = ctx.removed_lines
    line = next((n for n in old.asserts if n in removed), min(removed))
    count = "1 assertion" if lost == 1 else f"{lost} assertions"
    tests = "1 test remains" if len(new.tests) == 1 else f"{len(new.tests)} tests remain"
    yield Hit(
        line,
        side=Side.OLD,
        message=f"{count} removed ({len(old.asserts)} before, {len(new.asserts)} now) "
        f"while {tests}",
    )


# --- tests/test-deleted ----------------------------------------------------------------------

_DEF = re.compile(
    r"(?<![\w$])(?:def|class|function|func|fn|fun|interface|struct|enum|trait|type)\s{1,4}"
    r"(?:\([^()\n]{0,80}\)\s{0,4})?(?P<n>[A-Za-z_$][\w$]{0,100})"
)
_CONST_FN = re.compile(
    r"(?<![\w$])(?:const|let|var)\s{1,4}(?P<n>[A-Za-z_$][\w$]{0,100})\s{0,4}=\s{0,4}"
    r"(?:async\s{1,4})?(?:function\b|\(|[A-Za-z_$][\w$]{0,40}\s{0,4}=>)"
)
_METHOD = re.compile(
    r"(?<![\w$])(?:public|private|protected|internal|static|override)\s[\w<>\[\], ?]{0,120}?"
    r"\s(?P<n>[A-Za-z_$][\w$]{0,100})\s{0,4}\("
)
_MIN_NAME = 4


def _norm(name: str) -> str:
    return "".join(c for c in name.lower() if c.isalnum())


def _test_norm(name: str) -> str:
    plain = _norm(name.rsplit(".", 1)[-1])
    return plain.removeprefix("test")


def _stem(path: str) -> str:
    """``test_cart.py``, ``cart_test.go``, ``cart.test.ts``, ``Cart.spec.js``, ``CartTests.cs``
    and ``test-cart.R`` give ``cart``."""
    name = _basename(path).split(".", 1)[0].lower()
    name = name.removeprefix("test_").removeprefix("test-").removesuffix("_test")
    name = name.removesuffix("tests")
    name = name.removesuffix("test")
    return _norm(name.removesuffix("spec")) or _norm(name)


_NEW_DEF = re.compile(
    r"(?<![\w$])(?:sub|def|defp|defmacro|function|func|fn|class|module|struct|enum|protocol"
    r"|trait|object|interface|record|extension)\s{1,4}(?:self\.)?(?:\w{1,60}[.:])?"
    r"(?P<n>[A-Za-z_]\w{0,100})"
)
_R_DEF = re.compile(r"(?P<n>[A-Za-z_.][\w.]{0,100})\s{0,4}(?:<-|=)\s{0,4}function\b")


def _defs(text: str | None, language: str, path: str) -> set[str]:
    if not text:
        return set()
    patterns: tuple[re.Pattern[str], ...] = (_DEF, _CONST_FN, _METHOD)
    if language in NEW_LANGUAGES:
        patterns = (_NEW_DEF, _METHOD, _R_DEF) if language == "r" else (_NEW_DEF, _METHOD)
    names: set[str] = set()
    for row in git_lines(_mask(text, language, path)):
        for pattern in patterns:
            names.update(_norm(m.group("n")) for m in pattern.finditer(row))
    return names


def _plain(name: str) -> str:
    return name.rsplit(".", 1)[-1]


@dataclass(slots=True)
class _Deletions:
    """What the rest of the change says about removed tests."""

    defs: set[str] = field(default_factory=set)
    stems: set[str] = field(default_factory=set)
    added_tests: Counter[str] = field(default_factory=Counter)
    added_names: set[str] = field(default_factory=set)

    def explains(self, name: str) -> bool:
        """Was test ``name`` moved elsewhere, or its code deleted in this change?"""
        if self.added_tests[_plain(name)] > 0:
            self.added_tests[_plain(name)] -= 1
            return True
        target = _test_norm(name)
        return any(len(d) >= _MIN_NAME and d in target for d in self.defs)


def _source_deletions(ctx: ChangeContext) -> _Deletions:
    found = _Deletions()
    for f in ctx.files:
        if f.kind is not FileKind.TEXT or f.language not in TESTED_LANGUAGES:
            continue
        if is_test_file(f):
            continue
        old_path = f.old_path or f.path
        if f.change.status is FileStatus.DELETED:
            found.stems.add(_stem(f.path))
        if f.old_text and f.removed_lines:
            found.defs |= _defs(f.old_text, f.language, old_path) - _defs(
                f.new_text, f.language, f.path
            )
    return found


@rule(
    id="tests/test-deleted",
    severity="warning",
    title="Tests deleted",
    scope="change",
    rationale=(
        "Deleting a test while the code it covered stays removes the only check of that "
        "behaviour; it is also a quick way to silence a failing test."
    ),
    hint="Keep or fix the test, or delete the code it covered in the same change.",
    tags={"tests"},
)
def deleted_tests(ctx: ChangeContext) -> Iterator[Hit]:
    """Test files deleted, or tests removed from a test file, while the tested code stays.

    A deleted test-class file counts when it held tests (see
    :func:`shape_of`); fixture and helper files without tests do not. In a
    modified or renamed test file, tests count as removed only when the file
    has fewer tests than before (renamed tests are not deletions). A removed
    test is explained, and not reported, when the change adds a test of the
    same name in another file (moved), or deletes a source definition whose
    name (normalized, at least four characters) is part of the test's name. A
    deleted test file is also explained by an added test file with the same
    name or a deleted source file with the same stem (``test_cart.py`` and
    ``cart.py``). Git renames are never deletions.
    """
    tests = [f for f in ctx.files if f.kind is FileKind.TEXT and is_test_file(f) and f.old_text]
    if not tests:
        return
    context = _source_deletions(ctx)
    shapes: dict[str, tuple[Shape | None, Shape | None]] = {}
    added_files: set[str] = set()
    for f in ctx.files:
        if f.kind is not FileKind.TEXT or not is_test_file(f) or not f.new_text:
            continue
        if f.change.status is FileStatus.ADDED:
            added_files.add(_basename(f.path))
        old = _side_shape(f, Side.OLD) if f.old_text else Shape()
        new = _side_shape(f, Side.NEW)
        shapes[f.path] = (old, new)
        if old is not None and new is not None:
            gained = Counter(_plain(n) for n, _ in new.tests)
            gained.subtract(_plain(n) for n, _ in old.tests)
            context.added_tests.update({k: v for k, v in gained.items() if v > 0})
    for f in tests:
        if f.change.status is FileStatus.DELETED:
            old = _side_shape(f, Side.OLD)
            if old is None or not old.tests:
                continue
            if _basename(f.path) in added_files or _stem(f.path) in context.stems:
                continue
            left = [name for name, _ in old.tests if not context.explains(name)]
            if left:
                count = "1 test" if len(left) == 1 else f"{len(left)} tests"
                yield Hit(None, path=f.path, message=f"Test file deleted with {count}")
            continue
        old, new = shapes.get(f.path, (None, None))
        if old is None or new is None or len(new.tests) >= len(old.tests):
            continue
        remaining = Counter(n for n, _ in new.tests)
        missing: list[tuple[str, int]] = []
        for name, line in old.tests:
            if remaining[name] > 0:
                remaining[name] -= 1
            else:
                missing.append((name, line))
        left = [(n, line) for n, line in missing if not context.explains(n)]
        removed = f.removed_lines
        anchor = next((line for _, line in left if line in removed), None)
        if anchor is None:
            continue
        lost = min(len(left), len(old.tests) - len(new.tests))
        count = "1 test" if lost == 1 else f"{lost} tests"
        yield Hit(anchor, side=Side.OLD, path=f.path, message=f"{count} removed from this file")


# --- tests/coverage-threshold-lowered -------------------------------------------------------

_INI_FILES = frozenset({"setup.cfg", ".coveragerc", "tox.ini", "pytest.ini"})
_JSON_RC = frozenset({".nycrc", ".nycrc.json", ".c8rc", ".c8rc.json", "jest.config.json"})
_YAML_RC = frozenset({".nycrc.yml", ".nycrc.yaml", ".c8rc.yml", ".c8rc.yaml"})
_CODECOV = frozenset({"codecov.yml", "codecov.yaml", ".codecov.yml", ".codecov.yaml"})
_JS_CONFIG = re.compile(r"^(?:jest|vitest|vite)\.config\.[cm]?[jt]s$")
_CLI_LANGUAGES = frozenset({"yaml", "text", "toml", "shell"})
_METRICS = frozenset({"branches", "functions", "lines", "statements"})
_CHECK = "check-coverage"
_FIXTURE_DIRS = frozenset({"tests", "test", "fixtures", "testdata", "__tests__"})

_NUMBER = r"(?P<v>-?\d{1,6}(?:\.\d{1,6})?)"
_INI_FAIL_UNDER = re.compile(rf"^\s{{0,40}}fail_under\s{{0,4}}[=:]\s{{0,4}}{_NUMBER}")
_CLI_FAIL_UNDER = re.compile(rf"--(?P<k>cov-fail-under|fail-under)(?:=|\s{{1,4}}){_NUMBER}")
_TOML_FAIL_UNDER = re.compile(r"^\s{0,40}fail_under\s{0,4}=")
_JS_BLOCK = re.compile(r"(?<![\w$])(?:coverageThreshold|thresholds)\s{0,4}:\s{0,4}\{")
_JS_METRIC = re.compile(
    rf"(?<![\w$])(?P<k>branches|functions|lines|statements)\s{{0,4}}:\s{{0,4}}{_NUMBER}(?![\w.])"
)


@dataclass(frozen=True, slots=True)
class _Threshold:
    value: float | None
    """``None`` when the value is no longer a number (codecov ``auto``)."""
    line: int | None
    inverted: bool = False
    """Higher is weaker (codecov ``threshold``, the allowed drop)."""


_Thresholds = dict[tuple[object, ...], _Threshold]


def _num(value: object) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip().removesuffix("%"))
        except ValueError:
            return 1.0 if value.strip() == "true" else 0.0 if value.strip() == "false" else None
    return None


def _key_line(lines: tuple[str, ...], path: tuple[object, ...]) -> int | None:
    """Line of the last key of ``path``, finding each key after the previous one.

    Works on JSON and YAML block style: ``"key":``, ``'key':`` or ``key:``.
    """
    k = 0
    for key in path:
        if not isinstance(key, str):
            continue
        pattern = re.compile(r"(?:^|[\s{,])[\"']?" + re.escape(key) + r"[\"']?\s{0,4}:")
        while k < len(lines) and pattern.search(lines[k]) is None:
            k += 1
        if k == len(lines):
            return None
    return k + 1


def _collect(
    data: object, path: tuple[object, ...], lines: tuple[str, ...], out: _Thresholds
) -> None:
    """Every numeric leaf under ``data`` (a coverageThreshold object)."""
    if isinstance(data, dict):
        for key, value in data.items():
            _collect(value, (*path, str(key)), lines, out)
    elif not isinstance(data, (list, str)) and _num(data) is not None:
        out[path] = _Threshold(_num(data), _key_line(lines, path))


def _rc_thresholds(
    data: object, path: tuple[object, ...], lines: tuple[str, ...], out: _Thresholds
) -> None:
    """nyc / c8 options: the four metrics and ``check-coverage``."""
    if not isinstance(data, dict):
        return
    for key in sorted(_METRICS | {_CHECK}):
        if key in data and _num(data[key]) is not None:
            out[(*path, key)] = _Threshold(_num(data[key]), _key_line(lines, (*path, key)))


def _yaml_data(ctx: FileContext, side: Side) -> object:
    result = ctx.yaml if side is Side.NEW else ctx.old_yaml
    if result is None or not result.ok or not result.documents:
        return None
    return to_python(result.documents[0].root)


def _line_scan(lines: tuple[str, ...], ini: bool, out: _Thresholds) -> None:
    seen: Counter[str] = Counter()
    for number, row in enumerate(lines, start=1):
        stripped = row.lstrip()
        if stripped.startswith(("#", ";")) and ini:
            continue
        m = _INI_FAIL_UNDER.match(row) if ini else None
        if m is not None:
            out[("fail_under", seen["fail_under"])] = _Threshold(float(m.group("v")), number)
            seen["fail_under"] += 1
        for m in _CLI_FAIL_UNDER.finditer(row):
            key = "--" + m.group("k")
            out[(key, seen[key])] = _Threshold(float(m.group("v")), number)
            seen[key] += 1


def _js_scan(masked: tuple[str, ...], out: _Thresholds) -> None:
    """Metric values inside ``coverageThreshold: {...}`` / ``thresholds: {...}`` blocks."""
    depth = 0
    region: int | None = None
    seen: Counter[str] = Counter()
    for number, row in enumerate(masked, start=1):
        block = _JS_BLOCK.search(row)
        start = 0 if region is not None and depth >= region else None
        if block is not None and region is None:
            region = depth + row.count("{", 0, block.end()) - row.count("}", 0, block.end())
            start = block.end() if start is None else start
        if start is not None:
            for m in _JS_METRIC.finditer(row, start):
                key = m.group("k")
                out[(key, seen[key])] = _Threshold(float(m.group("v")), number)
                seen[key] += 1
        depth += row.count("{") - row.count("}")
        if region is not None and depth < region:
            region = None


def _thresholds(ctx: FileContext, side: Side) -> _Thresholds | None:
    """The coverage thresholds one side of ``ctx`` sets; ``None`` if that side is unreadable."""
    text = ctx.new_text if side is Side.NEW else ctx.old_text
    out: _Thresholds = {}
    if not text:
        return out
    lines = git_lines(text)
    path = ctx.path if side is Side.NEW else ctx.old_path or ctx.path
    name = _basename(path)
    if name == "pyproject.toml":
        data = ctx.toml if side is Side.NEW else ctx.old_toml
        if data is None:
            return None
        tool = data.get("tool")
        coverage = tool.get("coverage") if isinstance(tool, dict) else None
        report = coverage.get("report") if isinstance(coverage, dict) else None
        value = report.get("fail_under") if isinstance(report, dict) else None
        if _num(value) is not None:
            line = next((n for n, r in enumerate(lines, 1) if _TOML_FAIL_UNDER.match(r)), None)
            out[("fail_under", 0)] = _Threshold(_num(value), line)
        _line_scan(lines, False, out)
    elif name in _INI_FILES:
        _line_scan(lines, True, out)
    elif name == "package.json" or name in _JSON_RC or name in _YAML_RC:
        if name in _YAML_RC:
            data = _yaml_data(ctx, side)
        else:
            data = ctx.json if side is Side.NEW else ctx.old_json
            if (ctx.json_error if side is Side.NEW else ctx.old_json_error) is not None:
                return None
        if not isinstance(data, dict):
            return out if data is None and name in _YAML_RC else None
        if name == "package.json":
            jest = data.get("jest")
            if isinstance(jest, dict) and "coverageThreshold" in jest:
                _collect(jest["coverageThreshold"], ("jest", "coverageThreshold"), lines, out)
            for tool in ("nyc", "c8"):
                _rc_thresholds(data.get(tool), (tool,), lines, out)
        elif name == "jest.config.json":
            _collect(data.get("coverageThreshold"), ("coverageThreshold",), lines, out)
        else:
            _rc_thresholds(data, (), lines, out)
    elif name in _CODECOV:
        data = _yaml_data(ctx, side)
        coverage = data.get("coverage") if isinstance(data, dict) else None
        status = coverage.get("status") if isinstance(coverage, dict) else None
        if not isinstance(status, dict):
            return out
        for kind in ("project", "patch"):
            checks = status.get(kind)
            if not isinstance(checks, dict):
                continue
            for check, options in checks.items():
                if not isinstance(options, dict):
                    continue
                for key in ("target", "threshold"):
                    if key in options:
                        where = ("coverage", "status", kind, check, key)
                        out[where] = _Threshold(
                            _num(options[key]), _key_line(lines, where), key == "threshold"
                        )
    elif _JS_CONFIG.match(name):
        language = ctx.language
        _js_scan(git_lines(_mask(text, language, path)), out)
    elif ctx.language in _CLI_LANGUAGES or _ci_script(name):
        _line_scan(lines, False, out)
    return out


_CI_SCRIPT_SUFFIXES = (".jenkinsfile", ".gradle", ".rake", ".ps1", ".psm1")


def _ci_script(name: str) -> bool:
    """CI and build scripts that run coverage tools (they were ``text`` before 0.2.0).

    Jenkins pipelines, Gradle builds, Rake files and PowerShell scripts got
    real languages (Groovy, Ruby, PowerShell) but still call ``coverage
    report --fail-under`` and ``pytest --cov-fail-under``.
    """
    return (
        name.startswith("Jenkinsfile") or name == "Rakefile" or name.endswith(_CI_SCRIPT_SUFFIXES)
    )


def _label(key: tuple[object, ...]) -> str:
    return ".".join(str(k) for k in key if isinstance(k, str))


def _show(value: float | None) -> str:
    if value is None:
        return "a non-number"
    return str(int(value)) if value == int(value) else str(value)


@rule(
    id="tests/coverage-threshold-lowered",
    severity="warning",
    title="Coverage threshold lowered",
    scope="file",
    rationale=(
        "Lowering or removing the coverage gate lets untested code in without anyone "
        "deciding that on purpose."
    ),
    hint="Add tests for the new code instead of lowering the threshold, or explain the "
    "lower bar in the change description.",
    tags={"tests", "coverage"},
)
def coverage_threshold_lowered(ctx: FileContext) -> Iterator[Hit]:
    """A coverage threshold that the change lowers, removes or switches off.

    Sources: ``fail_under`` in ``pyproject.toml`` (``[tool.coverage.report]``),
    ``setup.cfg``, ``.coveragerc``, ``tox.ini``; ``--cov-fail-under`` and
    ``coverage report --fail-under`` in those, in ``pytest.ini`` and in YAML,
    TOML, shell and text files (workflows, Makefiles) and in CI and build
    scripts (Jenkinsfile, ``*.gradle``, Rakefile, ``*.rake``, ``*.ps1``); Jest
    ``coverageThreshold`` (``package.json``, ``jest.config.json``, and
    ``jest``/``vitest``/``vite`` ``.config.js|ts`` scripts, where Vitest
    ``thresholds`` count too); nyc and c8 ``branches``/``functions``/
    ``lines``/``statements`` and ``check-coverage`` (``package.json`` keys,
    ``.nycrc``, ``.c8rc``); codecov ``coverage.status.project|patch.*.target``
    and ``threshold``. Old and new values are compared by key (JSON, TOML
    and YAML are parsed; scripts and INI files are matched by key and
    occurrence order). Lowered is reported at the new line; removed (also
    ``auto`` in place of a number, ``check-coverage`` false, or the file
    deleted) at the old line. For a codecov ``threshold``, the allowed drop,
    a higher value is the weaker one. Negative Jest thresholds (a maximum of
    uncovered items) compare the same way: lower is weaker.
    """
    if ctx.kind is not FileKind.TEXT or not ctx.old_text:
        return
    if ctx.file_class in ("test", "docs", "vendored", "generated", "minified", "lockfile"):
        return
    if any(part in _FIXTURE_DIRS for part in ctx.path.split("/")[:-1]):
        return  # a fixture project, not this repository's gate
    old = _thresholds(ctx, Side.OLD)
    if not old:
        return
    new = _thresholds(ctx, Side.NEW)
    if new is None:
        return  # the new side does not parse: the config and syntax rules report that
    for key, before in old.items():
        if before.value is None:
            continue
        label = _label(key)
        after = new.get(key)
        if after is None or after.value is None:
            what = "removed" if after is None else "replaced by a non-number"
            line = before.line if after is None else after.line
            side = Side.OLD if after is None else Side.NEW
            if line is not None:
                yield Hit(
                    line,
                    side=side,
                    message=f"Coverage threshold {label} {what} (was {_show(before.value)})",
                )
            continue
        weaker = after.value > before.value if before.inverted else after.value < before.value
        if weaker and after.line is not None:
            verb = "raised" if before.inverted else "lowered"
            yield Hit(
                after.line,
                message=f"Coverage {'allowed drop' if before.inverted else 'threshold'} "
                f"{label} {verb} from {_show(before.value)} to {_show(after.value)}",
            )
