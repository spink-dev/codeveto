"""JavaScript and TypeScript pack (SPEC 6.1): language bug patterns.

Runs on ``javascript`` and ``typescript`` files: ``.js``/``.mjs``/``.cjs``/
``.jsx``, ``.ts``/``.mts``/``.cts``/``.tsx`` and the ``<script>`` blocks of
``.vue`` and ``.svelte`` files (``masked_code`` blanks their templates). Every
code pattern runs on ``masked_code`` or ``statements()``, so strings, template
literal text, regex literals and comments never match; only interpolation
code inside template literals stays visible. JSX text between tags is not
masked by the lexer, so patterns that could appear in prose (``debugger``)
also check their statement shape.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator

from codeveto.languages import shebang_language
from codeveto.model import git_lines
from codeveto.rules.base import FileContext, Hit, LineText, line_windows, rule

_JS = frozenset({"javascript", "typescript"})
_SOURCE = frozenset({"source", "agent-config"})
"""Non-test classes a JavaScript file can have that the pack runs on."""

_SCAN_LIMIT = 20_000
"""Most characters a bracket scan walks forward from one match."""


def _masked_lines(ctx: FileContext) -> tuple[str, ...]:
    return git_lines(ctx.masked_code)


def _changed_masked(ctx: FileContext) -> Iterator[tuple[int, LineText]]:
    """``(number, masked text)`` of each changed line, long lines as windows."""
    lines = _masked_lines(ctx)
    for number in sorted(ctx.added_lines):
        if number <= len(lines):
            for window in line_windows(lines[number - 1]):
                yield number, window


def _position(ctx: FileContext, offset: int) -> tuple[int, int]:
    return ctx.line_index.position(offset)


def _matching(masked: str, open_at: int, opener: str, closer: str) -> int | None:
    """Offset of the bracket closing ``masked[open_at]``, within :data:`_SCAN_LIMIT`."""
    depth = 0
    stop = min(len(masked), open_at + _SCAN_LIMIT)
    for i in range(open_at, stop):
        c = masked[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def _skip_ws(masked: str, i: int) -> int:
    stop = min(len(masked), i + _SCAN_LIMIT)
    while i < stop and masked[i] in " \t\r\n\f\v":
        i += 1
    return i


# --- debugger ---------------------------------------------------------------------

_DEBUGGER = re.compile(r"(?<![\w$.])debugger(?![\w$])")
_DEBUGGER_BEFORE = re.compile(r"(?:^|[);:{}]|(?<![\w$])(?:else|do))$")


@rule(
    id="js/debugger",
    severity="error",
    title="debugger statement",
    languages=_JS,
    classes=_SOURCE,
    scope="line",
    rationale=(
        "A debugger statement pauses execution whenever developer tools are open and is "
        "almost always a leftover from a debugging session."
    ),
    hint="Remove the debugger statement.",
    tags={"js", "hygiene"},
)
def debugger(ctx: FileContext) -> Iterator[Hit]:
    """A ``debugger`` statement in code of a non-test file.

    The keyword must stand as a statement: alone (optionally with ``;``), or
    after an ``if``/``while`` header, ``else``, ``do`` or a label. So a
    property (``opts.debugger``), an object key (``{ debugger: true }``), the
    word in a string, comment, regex literal or JSX text, and test files
    (class ``test``) are not hits.
    """
    if not ctx.added_lines:
        return
    for st in ctx.statements():
        masked = st.masked
        for match in _DEBUGGER.finditer(masked):
            after = masked[match.end() :].strip().lstrip(";").strip(" \t\r\n/*")
            if after:
                continue
            before = masked[: match.start()].rstrip()
            if not _DEBUGGER_BEFORE.search(before[-8:] if before else ""):
                continue
            line, column = _position(ctx, st.start + match.start())
            yield Hit(line, column=column, evidence="debugger")


# --- public-env-secret --------------------------------------------------------------

_PUBLIC_NAME = re.compile(
    r"(?<![\w$])((?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|VITE|GATSBY|PUBLIC|VUE_APP|"
    r"STORYBOOK|SANITY_STUDIO|REDWOOD_ENV|PLASMO_PUBLIC)_([A-Z0-9_]{1,200}))(?![\w$])"
)
_STRONG = re.compile(r"SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE")
_SAFE = re.compile(r"PUBLISHABLE|ANON|PUBLIC|SITE_?KEY|DSN")
_CREDENTIAL_TAILS = frozenset(
    {
        "KEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PWD",
        "ROLE",
        "CREDENTIAL",
        "CREDENTIALS",
        "JWT",
        "SIGNATURE",
        "CERT",
        "PEM",
    }
)
_CREDENTIAL_ENDINGS = ("KEY", "SECRET", "TOKEN", "PASSWORD")
_VERSION = re.compile(r"V?[0-9]{1,6}")
_ENV_LINE = re.compile(r"\s{0,64}(?:export\s{1,16})?([A-Z][A-Z0-9_]{0,250})\s{0,16}=")
_ENV_STRING = re.compile(r"(?:^|\benv\.)([A-Z][A-Z0-9_]{0,250})$")
_MEMBER_BEFORE = re.compile(r"[\w$)\]]\s{0,16}(?:\?\.)?\s{0,16}\[\s{0,16}$")


def public_name_severity(name: str) -> str | None:
    """``"error"``, ``"warning"`` or ``None`` for a browser-exposed variable ``name``.

    The prefix (``NEXT_PUBLIC_``, ``VITE_``, ...) is cut off first, so the
    ``PUBLIC`` in it does not count as a safe word. A rest with a safe word
    (PUBLISHABLE, ANON, PUBLIC, SITE_KEY, DSN) is public by design: ``None``.
    Otherwise the name must end in a credential word (KEY, SECRET, TOKEN,
    PASSWORD, ...; a trailing version segment such as ``_V2`` is skipped) to
    count at all, so ``NEXT_PUBLIC_PASSWORD_RESET_URL`` and
    ``VITE_PRIVATE_BETA_ENABLED`` are not reported. Such a name is an
    ``error`` when it also contains a strong word (SECRET, PRIVATE, PASSWORD,
    PASSWD, SERVICE_ROLE), else a ``warning`` (``NEXT_PUBLIC_API_KEY``).
    """
    match = _PUBLIC_NAME.fullmatch(name)
    if match is None:
        return None
    return credential_severity(match.group(2))


def credential_severity(rest: str) -> str | None:
    """:func:`public_name_severity` for a name without its prefix (``STRIPE_SECRET_KEY``)."""
    if _SAFE.search(rest):
        return None
    segments = [s for s in rest.split("_") if s]
    while segments and _VERSION.fullmatch(segments[-1]):
        segments.pop()
    if not segments:
        return None
    last = segments[-1]
    if last not in _CREDENTIAL_TAILS and not last.endswith(_CREDENTIAL_ENDINGS):
        return None
    return "error" if _STRONG.search(rest) else "warning"


def _is_env_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name == ".env" or name.startswith(".env.")


def _env_file_hits(ctx: FileContext) -> Iterator[Hit]:
    for number, text in ctx.changed_lines():
        if not text.at_line_start:
            continue
        match = _ENV_LINE.match(text)
        if match is None:
            continue
        hit = _env_hit(number, text.column(match.start(1)), match.group(1))
        if hit is not None:
            yield hit


def _env_hit(line: int, column: int, name: str, severity: str | None = None) -> Hit | None:
    severity = severity or public_name_severity(name)
    if severity is None:
        return None
    if severity == "error":
        return Hit(
            line,
            column=column,
            evidence=name,
            message=f"{name} is exposed to the browser but named like a secret",
        )
    return Hit(
        line,
        column=column,
        evidence=name,
        message=f"{name} is exposed to the browser and named like a credential",
        severity="warning",
    )


@rule(
    id="js/public-env-secret",
    severity="error",
    title="Secret in a browser-exposed environment variable",
    languages={"javascript", "typescript", "text"},
    classes={"source", "agent-config", "text"},
    scope="line",
    rationale=(
        "Bundlers inline variables with a public prefix (NEXT_PUBLIC_, VITE_, PUBLIC_, "
        "REACT_APP_, EXPO_PUBLIC_, NUXT_PUBLIC_, GATSBY_, VUE_APP_, STORYBOOK_, "
        "SANITY_STUDIO_, REDWOOD_ENV_, PLASMO_PUBLIC_) into the client bundle, and so do "
        "the keys of a `next.config` `env` block and `'process.env.X'` keys of a "
        "`define` map whatever their name, so a secret, private key, password or "
        "service-role key named that way ships to every visitor. A name that clearly "
        "holds a secret is an error; one that only ends like a credential (API_KEY, "
        "TOKEN) is a warning, since some such keys are meant to be "
        "public; publishable, anon and site keys and DSNs are designed to be public and "
        "not reported."
    ),
    hint=(
        "Rename the variable without the public prefix and read it only in server code; "
        "rotate the secret if it was ever deployed."
    ),
    tags={"js", "security", "secrets"},
)
def public_env_secret(ctx: FileContext) -> Iterator[Hit]:
    """A public-prefixed variable with a secret's or credential's name, read or defined.

    Severity per hit comes from :func:`public_name_severity`: ``error`` for a
    secret's name, ``warning`` for a name that only ends in a credential word.

    In JavaScript and TypeScript: any such name in code (``process.env.X``,
    ``import.meta.env.X``, destructuring from ``process.env``, imports from
    ``$env/static/public``, keys of ``env``/``define`` blocks in framework
    configs), a string ``"X"`` used as an index (``env["X"]``) or as an object
    key, and a ``define`` key string ending in ``env.X``. In ``.env`` and
    ``.env.*`` files: a ``X=`` definition. Mentions in comments and in other
    strings (error messages, lists of forbidden names) are not hits.
    """
    if not ctx.added_lines:
        return
    if ctx.language == "text":
        if _is_env_file(ctx.path):
            yield from _env_file_hits(ctx)
        return
    for number, text in _changed_masked(ctx):
        for match in _PUBLIC_NAME.finditer(text):
            hit = _env_hit(number, text.column(match.start(1)), match.group(1))
            if hit is not None:
                yield hit
    source = ctx.new_text or ""
    masked = ctx.masked_code
    added = ctx.added_lines
    for span in ctx.strings():
        if span.interpolations or span.content_end - span.content_start > 300:
            continue
        line, column = _position(ctx, span.content_start)
        if line not in added:
            continue
        match = _ENV_STRING.search(source[span.content_start : span.content_end])
        if match is None:
            continue
        after = masked[span.end : span.end + 16].lstrip()
        severity = public_name_severity(match.group(1))
        if severity is None and match.start(1) > 0 and after.startswith(":"):
            # A define key ('process.env.DB_PASSWORD': ...) inlines the value whatever its name.
            severity = credential_severity(match.group(1))
        if severity is None:
            continue
        if match.start(1) == 0:
            before = masked[max(0, span.start - 64) : span.start]
            if not (_MEMBER_BEFORE.search(before) or after.startswith(":")):
                continue
        hit = _env_hit(line, column + match.start(1), match.group(1), severity)
        if hit is not None:
            yield hit
    if _NEXT_CONFIG.fullmatch(ctx.path.rsplit("/", 1)[-1]):
        yield from _next_config_env(ctx, source, masked, added)


_NEXT_CONFIG = re.compile(r"next\.config\.(?:js|mjs|cjs|ts|mts)")
_ENV_BLOCK = re.compile(r"(?<![\w$.])env\s{0,16}:\s{0,16}\{")
_KEY = re.compile(r"\s{0,64}([A-Za-z_$][\w$]{0,200}|'[^'\n]{1,200}'|\"[^\"\n]{1,200}\")\s{0,16}:")


def _next_config_env(
    ctx: FileContext, source: str, masked: str, added: frozenset[int]
) -> Iterator[Hit]:
    """Keys of a ``next.config`` ``env: {...}`` block: Next.js inlines each into the bundle."""
    index = ctx.line_index
    for number, line in enumerate(_masked_lines(ctx), start=1):
        block = _ENV_BLOCK.search(line) if "env" in line else None
        if block is None:
            continue
        yield from _env_block_keys(
            ctx, source, masked, added, index.line_start(number) + block.end() - 1
        )


def _env_block_keys(
    ctx: FileContext, source: str, masked: str, added: frozenset[int], start: int
) -> Iterator[Hit]:
    """Secret-named keys at the top level of the object opening at ``masked[start]``."""
    end = _matching(masked, start, "{", "}")
    if end is None:
        return
    depth = 0
    expect_key = True
    for i in range(start, end):
        c = masked[i]
        if c in "{[(":
            depth += 1
            expect_key = depth == 1
            continue
        if c in "}])":
            depth -= 1
            continue
        if depth != 1:
            continue
        if c == ",":
            expect_key = True
            continue
        if c in " \t\r\n" or not expect_key:
            continue
        expect_key = False
        key = _KEY.match(source, i, end)
        if key is None:
            continue
        name = key.group(1).strip("'\"")
        severity = credential_severity(name.upper()) if name.isupper() or "_" in name else None
        line, column = _position(ctx, key.start(1))
        if severity is None or line not in added:
            continue
        hit = _env_hit(line, column, name, severity)
        if hit is not None:
            yield hit


# --- empty-catch ----------------------------------------------------------------------

_CATCH = re.compile(r"(?<![\w$.])catch(?![\w$])")


@rule(
    id="js/empty-catch",
    severity="warning",
    title="Empty catch block",
    languages=_JS,
    scope="line",
    rationale=(
        "An empty catch block swallows every error, including ones nobody anticipated, "
        "so failures disappear without a trace."
    ),
    hint=(
        "Handle or log the error, rethrow it, or leave a comment saying why ignoring it is safe."
    ),
    tags={"js", "error-handling"},
)
def empty_catch(ctx: FileContext) -> Iterator[Hit]:
    """``catch (e) {}`` or ``catch {}`` with nothing but whitespace in the block.

    A block holding a comment documents an intentional ignore and is not a
    hit, nor is a promise's ``.catch(() => {})``. Reported from ``catch`` to
    the closing brace, so a change to any of those lines counts, a removed
    block body included (reported at its deletion point).
    """
    if not ctx.added_lines and not ctx.deletion_points:
        return
    masked = ctx.masked_code
    index = ctx.line_index
    for number, line in enumerate(_masked_lines(ctx), start=1):
        if "catch" not in line:
            continue
        base = index.line_start(number)
        for match in _CATCH.finditer(line):
            i = _skip_ws(masked, base + match.end())
            if i < len(masked) and masked[i] == "(":
                close = _matching(masked, i, "(", ")")
                if close is None:
                    continue
                i = _skip_ws(masked, close + 1)
            if i >= len(masked) or masked[i] != "{":
                continue
            j = _skip_ws(masked, i + 1)
            if j >= len(masked) or masked[j] != "}":
                continue
            yield Hit(
                number,
                end_line=index.line_of(j),
                column=match.start() + 1,
                evidence="catch {}",
            )


# --- console-log ----------------------------------------------------------------------

_CONSOLE = re.compile(r"(?<![\w$])console\s{0,16}\.\s{0,16}(log|debug|trace)\s{0,16}\(")


def _cli_file(ctx: FileContext) -> bool:
    segments = ctx.path.split("/")[:-1]
    if "scripts" in segments or "bin" in segments:
        return True
    lines = ctx.lines
    return bool(lines) and shebang_language(lines[0]) in _JS


@rule(
    id="js/console-log",
    severity="warning",
    title="console.log left in source",
    languages=_JS,
    classes=_SOURCE,
    scope="line",
    rationale=(
        "console.log, console.debug and console.trace in application code are usually "
        "debugging leftovers that clutter output and can leak data into browser consoles "
        "or logs."
    ),
    hint="Remove the call or use the project's logger; console.error and console.warn are fine.",
    tags={"js", "hygiene"},
)
def console_log(ctx: FileContext) -> Iterator[Hit]:
    """``console.log``/``console.debug``/``console.trace`` calls in non-test source.

    ``console.error``, ``console.warn`` and ``console.info`` are deliberate
    output and not hits. Exempt: test files (class ``test``), files under a
    ``scripts/`` or ``bin/`` directory and files with a ``node`` (or ``bun``,
    ``deno``, ``tsx``) shebang, where printing is the job.
    """
    if not ctx.added_lines or _cli_file(ctx):
        return
    for number, text in _changed_masked(ctx):
        for match in _CONSOLE.finditer(text):
            method = match.group(1)
            yield Hit(
                number,
                column=text.column(match.start()),
                evidence=f"console.{method}",
                message=f"console.{method} left in source",
            )


# --- ts-ignore ----------------------------------------------------------------------

_TS_DIRECTIVE = re.compile(r"[\s*/]{0,64}@(ts-ignore|ts-nocheck|ts-expect-error)(?![\w-])")


@rule(
    id="js/ts-ignore",
    severity="warning",
    title="TypeScript check suppressed",
    languages=_JS,
    scope="line",
    rationale=(
        "@ts-ignore and @ts-nocheck silence type errors without saying which, and keep "
        "silencing them after the code changes. @ts-expect-error fails once the error is "
        "gone, so with a reason it is the accepted way to suppress one."
    ),
    hint="Fix the type error, or use @ts-expect-error followed by the reason.",
    tags={"js", "typescript", "suppression"},
)
def ts_ignore(ctx: FileContext) -> Iterator[Hit]:
    """``@ts-ignore`` or ``@ts-nocheck`` at the start of a comment.

    A bare ``@ts-expect-error`` with no description is reported too; one
    followed by any text is fine. The directive elsewhere in a comment (prose
    about it) or in a string is not a hit. Runs on JavaScript as well, which
    TypeScript checks with ``checkJs``.
    """
    added = ctx.added_lines
    if not added:
        return
    source = ctx.new_text or ""
    for comment in ctx.comments():
        content = source[comment.content_start : comment.content_end]
        match = _TS_DIRECTIVE.match(content)
        if match is None:
            continue
        line, column = _position(ctx, comment.content_start + match.start(1) - 1)
        if line not in added:
            continue
        directive = match.group(1)
        if directive == "ts-expect-error":
            if content[match.end() :].strip(" \t\r\n*/:-"):
                continue
            message = "@ts-expect-error without a description"
        else:
            message = f"@{directive} suppresses type checking"
        yield Hit(line, column=column, evidence=f"@{directive}", message=message)


# --- loose-equality -------------------------------------------------------------------

_LOOSE = re.compile(r"(?<![=!])(==|!=)(?!=)")
_NULL_AFTER = re.compile(r"\s{0,16}null(?![\w$])")
_NULL_BEFORE = re.compile(r"(?<![\w$.])null\s{0,16}$")
_TYPEOF_AFTER = re.compile(r"\s{0,16}typeof(?![\w$])")
_TYPEOF_BEFORE = re.compile(r"(?<![\w$.])typeof\s{1,16}[\w$.]{1,200}\s{0,16}$")
_LEFT = re.compile(r"[^\s(]{1,60}\s{0,16}$")
_RIGHT = re.compile(r"\s{0,16}[^\s)]{1,60}")


@rule(
    id="js/loose-equality",
    severity="warning",
    title="Loose equality (== or !=)",
    languages=_JS,
    scope="line",
    rationale=(
        "== and != convert types before comparing ('' == 0, '1' == 1, [] == false), "
        "which hides bugs; === and !== compare without conversion."
    ),
    hint="Use === or !==; x == null is fine for 'null or undefined'.",
    tags={"js", "correctness"},
)
def loose_equality(ctx: FileContext) -> Iterator[Hit]:
    """``==`` or ``!=`` in code.

    Not hits: a comparison with ``null`` on either side (the idiom for "null
    or undefined") and one with a ``typeof`` operand, which always yields a
    string (ESLint's ``eqeqeq: smart``). Operators in strings, regex literals
    and comments are masked.
    """
    for number, text in _changed_masked(ctx):
        for match in _LOOSE.finditer(text):
            before = text[: match.start()]
            after = text[match.end() :]
            if _NULL_AFTER.match(after) or _NULL_BEFORE.search(before):
                continue
            if _TYPEOF_AFTER.match(after) or _TYPEOF_BEFORE.search(before[-240:]):
                continue
            left = _LEFT.search(before[-80:])
            right = _RIGHT.match(after)
            evidence = " ".join(
                part
                for part in (
                    left.group().strip() if left else "",
                    match.group(1),
                    right.group().strip() if right else "",
                )
                if part
            )
            yield Hit(
                number,
                column=text.column(match.start()),
                evidence=evidence,
                message=f"Loose equality {match.group(1)}",
            )


# --- async-foreach ------------------------------------------------------------------

_ASYNC_FOREACH = re.compile(r"\.\s{0,16}forEach\s{0,16}\(\s{0,64}async(?![\w$])")


@rule(
    id="js/async-foreach",
    severity="warning",
    title="async callback passed to forEach",
    languages=_JS,
    scope="line",
    rationale=(
        "forEach ignores the promises an async callback returns: the loop does not wait "
        "for them, the code after it runs too early, and their rejections go unhandled."
    ),
    hint="Use for...of with await, or await Promise.all(items.map(async ...)).",
    tags={"js", "async", "correctness"},
)
def async_foreach(ctx: FileContext) -> Iterator[Hit]:
    """``.forEach(async ...)``, the callback possibly on the next line."""
    if not ctx.added_lines:
        return
    for st in ctx.statements():
        for match in _ASYNC_FOREACH.finditer(st.masked):
            line, column = _position(ctx, st.start + match.start())
            yield Hit(line, column=column, evidence="forEach(async")


# --- react-index-key ----------------------------------------------------------------

_MAP_CALL = re.compile(r"\.\s{0,16}map\s{0,16}\(")
_IDENT = re.compile(r"[A-Za-z_$][\w$]{0,100}")
_WORD_CHAR = re.compile(r"[\w$]")


def _index_param(masked: str, i: int) -> str | None:
    """Name of the second parameter of the callback starting at ``masked[i]``."""
    i = _skip_ws(masked, i)
    for word in ("async", "function"):
        nxt = masked[i + len(word) : i + len(word) + 1]
        if masked.startswith(word, i) and not _WORD_CHAR.match(nxt):
            i = _skip_ws(masked, i + len(word))
    if i >= len(masked) or masked[i] != "(":
        return None
    close = _matching(masked, i, "(", ")")
    if close is None or close - i > 400:
        return None
    params: list[str] = []
    depth = 0
    current: list[str] = []
    for c in masked[i + 1 : close]:
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        if c == "," and depth == 0:
            params.append("".join(current))
            current = []
        else:
            current.append(c)
    params.append("".join(current))
    if len(params) < 2:
        return None
    name = params[1].split(":", 1)[0].split("=", 1)[0].strip()
    return name if _IDENT.fullmatch(name) else None


@rule(
    id="js/react-index-key",
    severity="warning",
    title="React key from the array index",
    languages=_JS,
    scope="line",
    rationale=(
        "A key built from the map callback's index changes when items are inserted, "
        "removed or reordered, so React reuses the wrong component state and DOM nodes."
    ),
    hint="Key each element by a stable ID from the data.",
    tags={"js", "react", "correctness"},
)
def react_index_key(ctx: FileContext) -> Iterator[Hit]:
    """``key={i}`` where ``i`` is the index parameter of the enclosing ``.map`` callback.

    Also ``key={String(i)}``, ``key={i.toString()}`` and template keys whose
    only interpolation is the index (```key={`row-${i}`}```). A key from the
    data (``key={item.id}``) or from a variable that is not the callback's
    index is not a hit. Vue and Svelte templates are not scanned.
    """
    if not ctx.added_lines:
        return
    masked = ctx.masked_code
    index = ctx.line_index
    for number, line in enumerate(_masked_lines(ctx), start=1):
        if "map" not in line:
            continue
        base = index.line_start(number)
        for match in _MAP_CALL.finditer(line):
            open_at = base + match.end() - 1
            name = _index_param(masked, open_at + 1)
            if name is None:
                continue
            close = _matching(masked, open_at, "(", ")")
            end = close if close is not None else min(len(masked), open_at + _SCAN_LIMIT)
            n = re.escape(name)
            key = re.compile(
                r"(?<![\w$])key\s{0,16}=\s{0,16}\{\s{0,16}(?:"
                rf"{n}|String\(\s{{0,16}}{n}\s{{0,16}}\)|{n}\.toString\(\s{{0,16}}\)"
                rf"|`\s{{0,200}}{n}\s{{0,16}}`)"
                r"\s{0,16}\}"
            )
            for found in key.finditer(masked, open_at, end):
                key_line, column = index.position(found.start())
                yield Hit(key_line, column=column, evidence=f"key={{{name}}}")


# --- async-use-effect ---------------------------------------------------------------

_ASYNC_EFFECT = re.compile(r"(?<![\w$])useEffect\s{0,16}\(\s{0,64}async(?![\w$])")


@rule(
    id="js/async-use-effect",
    severity="warning",
    title="async function passed to useEffect",
    languages=_JS,
    scope="line",
    rationale=(
        "useEffect expects its callback to return nothing or a cleanup function; an async "
        "callback returns a promise, so cleanup never runs and React warns."
    ),
    hint="Define an async function inside the effect and call it.",
    tags={"js", "react", "correctness"},
)
def async_use_effect(ctx: FileContext) -> Iterator[Hit]:
    """``useEffect(async () => ...)`` or ``React.useEffect(async function ...)``."""
    if not ctx.added_lines:
        return
    for st in ctx.statements():
        for match in _ASYNC_EFFECT.finditer(st.masked):
            line, column = _position(ctx, st.start + match.start())
            yield Hit(line, column=column, evidence="useEffect(async")


# --- explicit-any -------------------------------------------------------------------

_ANY = re.compile(r"(?<![\w$.])any(?![\w$])")
_ANY_BEFORE = re.compile(
    r"(?:[:<|&]|(?<![\w$])(?:as|extends|keyof|readonly)|^\s{0,64}(?:export\s{1,16})?type\s{1,16}"
    r"[\w$]{1,100}(?:<[^>]{0,200}>)?\s{0,16}=)\s{0,16}$"
)
_ANY_GENERIC_ARG = re.compile(r",\s{0,16}$")
_DECLARATION_FILES = (".d.ts", ".d.mts", ".d.cts")
_ANY_AFTER_GENERIC = re.compile(r"\s{0,16}(?:\[\s{0,16}\])*\s{0,16}[>,]")
_ANY_ARRAY = re.compile(r"\s{0,16}\[\s{0,16}\]")


@rule(
    id="js/explicit-any",
    severity="note",
    title="Explicit any type",
    languages={"typescript"},
    scope="line",
    rationale=(
        "any turns type checking off for the value and everything derived from it; "
        "unknown or a real type keeps the checker useful. Declaration files (.d.ts) are not "
        "checked: they describe untyped JavaScript, where any is often the honest type, and "
        "held half of the hits in node_modules."
    ),
    hint="Use a specific type, a generic, or unknown with a type guard.",
    tags={"js", "typescript", "types"},
)
def explicit_any(ctx: FileContext) -> Iterator[Hit]:
    """``any`` in a type position of TypeScript code.

    Type positions: after ``:``, ``<``, ``|``, ``&``, ``as``, ``extends``,
    ``keyof``, ``readonly``, ``type X =``, before ``[]``, and as a later
    generic argument (``Record<string, any>``). A variable or property named
    ``any`` (``items.any``, ``any(xs)``) is not a hit, and declaration files
    (``.d.ts``, ``.d.mts``, ``.d.cts``) are not checked.
    """
    if ctx.path.endswith(_DECLARATION_FILES):
        return
    for number, text in _changed_masked(ctx):
        for match in _ANY.finditer(text):
            before = text[max(0, match.start() - 320) : match.start()]
            after = text[match.end() : match.end() + 64]
            if not (
                _ANY_BEFORE.search(before)
                or _ANY_ARRAY.match(after)
                or (_ANY_GENERIC_ARG.search(before) and _ANY_AFTER_GENERIC.match(after))
            ):
                continue
            yield Hit(number, column=text.column(match.start()), evidence="any")


# --- var-declaration ----------------------------------------------------------------

_VAR = re.compile(r"(?<![\w$.])var\s{1,16}[\w$\[{]")
_BLOCK_SCOPED = re.compile(r"(?<![\w$.])(?:let|const)\s{1,16}[\w$\[{]")
_VAR_LINES = 10
"""More changed var lines than this in one file are a style (often compiled output): one note."""
_DECLARE = re.compile(r"(?<![\w$.])declare(?![\w$])")


def _declare_lines(ctx: FileContext) -> frozenset[int]:
    """Lines of statements inside ``declare global { ... }`` and ``declare module`` blocks."""
    inside: set[int] = set()
    stack: list[bool] = []
    for st in ctx.statements():
        text = st.masked.strip()
        ambient = bool(stack) and stack[-1]
        if ambient:
            inside.update(range(st.start_line, st.end_line + 1))
        opened = text.count("{") - text.count("}")
        if text.startswith("}"):
            if stack:
                stack.pop()
            opened += 1
        if text.endswith("{") and opened > 0:
            stack.append(ambient or bool(_DECLARE.search(text)))
    return frozenset(inside)


@rule(
    id="js/var-declaration",
    severity="note",
    title="var declaration",
    languages=_JS,
    scope="line",
    rationale=(
        "var is function-scoped and hoisted, so it leaks out of blocks and loops; let and "
        "const are block-scoped and catch use before declaration. A file that declares "
        "nothing with let or const (ES5 style), or adds var on more than ten lines (often "
        "compiled output), is reported once, not on every line: 11 per 1,000 lines of "
        "node_modules were such files."
    ),
    hint="Use const, or let when the variable is reassigned.",
    tags={"js", "style"},
)
def var_declaration(ctx: FileContext) -> Iterator[Hit]:
    """A ``var`` declaration in code.

    Ambient declarations are not hits: ``declare var``, ``var`` inside
    ``declare global { ... }`` or ``declare module`` blocks, and ``.d.ts``
    files, where ``var`` is the only way to declare a global. In a file
    without any ``let`` or ``const`` declaration, or when more than
    :data:`_VAR_LINES` changed lines declare with ``var``, only the first one
    is reported, with the count of the others.
    """
    if not ctx.added_lines or ctx.path.endswith(_DECLARATION_FILES):
        return
    ambient: frozenset[int] | None = None
    hits: dict[int, Hit] = {}
    for number, text in _changed_masked(ctx):
        for match in _VAR.finditer(text):
            if number in hits or _DECLARE.search(text[: match.start()]):
                continue
            if ambient is None:
                ambient = _declare_lines(ctx)
            if number in ambient:
                continue
            hits[number] = Hit(number, column=text.column(match.start()), evidence="var")
    if not hits:
        return
    modern = any(_BLOCK_SCOPED.search(line) for line in _masked_lines(ctx))
    if modern and len(hits) <= _VAR_LINES:
        yield from hits.values()
        return
    first, more = hits[min(hits)], len(hits) - 1
    message = "var declarations" + ("" if modern else " in a file without let or const")
    if more:
        message += f" ({more} more changed line{'s' if more > 1 else ''})"
    yield dataclasses.replace(first, message=message)
