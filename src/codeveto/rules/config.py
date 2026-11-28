"""Config pack (SPEC 6.1): JSON/JSONC, TOML and YAML syntax and duplicate keys.

Parse errors are introduced-only by comparing sides: a file whose old side
already failed to parse reports nothing (the breakage is not this change's).
A new error is reported at the first changed line at or after the error
position, else at the nearest changed line before it; the message names the
line the parser stopped at. Test fixtures and vendored files are skipped:
broken samples are what parser tests keep there. Fixtures are files of the
``test`` class and files below a ``testdata``, ``_testdata``, ``test-data``,
``test_data`` or ``__fixtures__`` directory (Go keeps every
test input in ``testdata``).

JSON with comments: files the language table calls ``jsonc`` (``*.jsonc``,
``tsconfig*.json``, ``jsconfig*.json``, ``.vscode/**``, dev container files)
and a few tools that read their ``.json`` config as JSON with comments
(:data:`JSONC_NAMES`, ASP.NET Core ``appsettings*.json``) may hold ``//``
and ``/* */`` comments and trailing commas. Everything else must be strict
JSON, except that a TypeScript config under another name (a strict-JSON
failure that parses as JSONC and has ``compilerOptions``, such as a shared
``tsconfigs/base.json``) is left alone, and a file that holds several
complete JSON values one after the other (JSON Lines or a JSON stream named
``.json``) is a warning, not an error, unless it is a manifest, lockfile or
agent configuration.

YAML is read with :mod:`codeveto.yamlish`, whose errors are only the hard
syntax errors a YAML parser certainly rejects. Templated YAML (Helm charts,
Jinja, Go templates: an unquoted ``{{`` or a ``{%``) is a template, not YAML,
and is not checked.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from codeveto import jsonsafe, languages, lexers
from codeveto.lexers import LineIndex
from codeveto.rules.base import FileContext, Hit, Severity, rule
from codeveto.yamlish import YamlError, YamlResult

__all__ = ["JSONC_NAMES", "JsonKey", "is_jsonc", "json_keys", "parse_json", "strip_jsonc"]

JSONC_NAMES = frozenset(
    {
        ".eslintrc.json",
        "turbo.json",
        "deno.json",
        "biome.json",
        ".swcrc",
        "api-extractor.json",
        "tsdoc-metadata.json",
        "tslint.json",
        ".markdownlint.json",
        "bundleconfig.json",
    }
)
"""``.json`` files whose tools accept comments and trailing commas."""
_APPSETTINGS = re.compile(r"appsettings(?:\.[\w-]{1,64})?\.json\Z")
"""ASP.NET Core settings (``appsettings.Production.json``): its JSON provider skips comments."""

_PARSE_CLASSES = frozenset(languages.FILE_CLASSES) - {"test", "vendored"}
_FIXTURE_DIRS = frozenset({"testdata", "_testdata", "test-data", "test_data", "__fixtures__"})
_SINGLE_DOCUMENT_CLASSES = frozenset({"manifest", "lockfile", "agent-config"})
_DUPLICATE_JSON_CLASSES = _PARSE_CLASSES - {"lockfile"}

_TRAILING_COMMA = re.compile(r'"(?:[^"\\\n]|\\.)*"|,(?=[ \t\r\n]*[\]}])')
_JSON_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"|[{}\[\]:,]')
_TOML_POSITION = re.compile(r"\(at line (\d{1,9}), column \d{1,9}\)")
_TEMPLATE = re.compile(r"(?<![$\\])\{\{|\{%")
_BLOCK_START = re.compile(
    r"[-?:](?:[ \t]|$)"
    r"|(?:\"(?:[^\"\\]|\\.){0,512}\"|'(?:[^']|''){0,512}'|[^\s#'\"\[\]{},:|>%@`][^#]{0,512}?)"
    r"[ \t]*:(?:[ \t]|$)"
)
_MAX_PATH = 64


# --- JSON helpers (also used by the hygiene pack) --------------------------------------


def is_jsonc(path: str, language: str) -> bool:
    """Does ``path`` hold JSON with comments (by the language table or :data:`JSONC_NAMES`)?"""
    name = path.rsplit("/", 1)[-1]
    return language == "jsonc" or name in JSONC_NAMES or _APPSETTINGS.match(name) is not None


def strip_jsonc(text: str) -> str:
    """``text`` with JSONC comments and trailing commas blanked; offsets and lines kept."""
    result = lexers.lex(text, "jsonc")
    chars = list(text)
    for span in lexers.flatten(result)[1]:
        for i in range(span.start, span.end):
            if chars[i] not in "\r\n":
                chars[i] = " "
    blanked = "".join(chars)
    for m in _TRAILING_COMMA.finditer(blanked):
        if m.group() == ",":
            chars[m.start()] = " "
    return "".join(chars)


@dataclass(frozen=True, slots=True)
class JsonError:
    line: int
    message: str


def parse_json(
    text: str,
    *,
    jsonc: bool,
    object_pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
) -> tuple[object, JsonError | None]:
    """Parse JSON (or JSONC); the error carries the 1-based line where parsing stopped.

    ``object_pairs_hook`` goes to :func:`json.loads`: it changes the value, never the error.
    """
    body = text.removeprefix("﻿")
    if jsonc:
        body = strip_jsonc(body)
    try:
        return jsonsafe.loads(body, object_pairs_hook=object_pairs_hook), None
    except json.JSONDecodeError as exc:
        return None, JsonError(max(exc.lineno, 1), exc.msg)
    except (ValueError, RecursionError, MemoryError) as exc:
        return None, JsonError(1, type(exc).__name__)


@dataclass(slots=True)
class _Frame:
    """One open object (``obj`` is its id) or array (``obj == 0``) while scanning."""

    obj: int
    expecting: bool
    key: str


@dataclass(frozen=True, slots=True)
class JsonKey:
    """One object key: the object it belongs to, its parents' keys, and its line."""

    obj: int
    path: tuple[str, ...]
    key: str
    line: int


def json_keys(text: str, *, jsonc: bool) -> Iterator[JsonKey]:
    """Every object key of a JSON document that parses, in order.

    ``path`` holds the keys of the enclosing objects (``"[]"`` for an array
    level), so ``("compilerOptions",)`` is the path of ``strict`` in a
    tsconfig. Bounded: one regex pass, an explicit stack, depth capped.
    """
    body = text.removeprefix("﻿")
    offset = len(text) - len(body)
    if jsonc:
        body = strip_jsonc(body)
    index = LineIndex(text)
    stack: list[_Frame] = []
    counter = 0
    for m in _JSON_TOKEN.finditer(body):
        tok = m.group()
        top = stack[-1] if stack else None
        if tok == "{":
            counter += 1
            stack.append(_Frame(counter, True, ""))
        elif tok == "[":
            stack.append(_Frame(0, False, "[]"))
        elif tok in "}]":
            if stack:
                stack.pop()
        elif tok == ",":
            if top is not None and top.obj:
                top.expecting = True
        elif tok == ":":
            continue
        elif top is not None and top.obj and top.expecting:
            top.expecting = False
            try:
                key = json.loads(tok)
            except ValueError:
                key = tok[1:-1]
            top.key = key if isinstance(key, str) else tok[1:-1]
            if len(stack) <= _MAX_PATH:
                path = tuple(f.key for f in stack[:-1])
                yield JsonKey(top.obj, path, top.key, index.line_of(offset + m.start()))


def json_duplicates(text: str, *, jsonc: bool) -> Iterator[tuple[JsonKey, JsonKey]]:
    """``(first, again)`` for each key that repeats in the same object."""
    seen: dict[tuple[int, str], JsonKey] = {}
    for key in json_keys(text, jsonc=jsonc):
        first = seen.get((key.obj, key.key))
        if first is None:
            seen[(key.obj, key.key)] = key
        elif not key.key.startswith("//"):  # npm's "//" comment keys repeat by design
            yield first, key


class _RepeatedKeys:
    """``object_pairs_hook`` noting whether any object repeats a decoded key (values dropped).

    :func:`json_keys` compares decoded keys too, object by object, so on a
    document that parses no repeat here means :func:`json_duplicates` finds
    none: the C parser proves the common case, the tokenizer decides the rest.
    """

    __slots__ = ("found",)

    def __init__(self) -> None:
        self.found = False

    def __call__(self, pairs: list[tuple[str, Any]]) -> None:
        if not self.found and len(dict(pairs)) != len(pairs):
            self.found = True


# --- Anchoring ---------------------------------------------------------------------------


def _anchor(ctx: FileContext, target: int) -> int | None:
    """First changed line at or after ``target``, else the last one before it."""
    changed = sorted(ctx.added_lines | ctx.deletion_points)
    if not changed:
        return None
    for line in changed:
        if line >= target:
            return line
    return changed[-1]


def _old_language(ctx: FileContext) -> str:
    return languages.language_of(ctx.old_path or ctx.path, text=ctx.old_text)


def _fixture(path: str) -> bool:
    """Is ``path`` below a test-data directory (``testdata/``, ``fixtures/`` and the like)?"""
    return any(part in _FIXTURE_DIRS for part in path.split("/")[:-1])


def _json_stream(text: str) -> bool:
    """Does ``text`` hold two or more complete JSON values and nothing else (JSON Lines)?"""
    decoder = json.JSONDecoder()
    body = text.removeprefix("\ufeff")
    end, count = len(body), 0
    i = len(body) - len(body.lstrip())
    try:
        while i < end:
            _, i = decoder.raw_decode(body, i)
            count += 1
            while i < end and body[i] in " \t\r\n":
                i += 1
    except (ValueError, RecursionError):
        return False
    return count > 1


def _typescript_config(text: str) -> bool:
    """Strict JSON that fails but parses as JSONC with ``compilerOptions``: a tsconfig."""
    if '"compilerOptions"' not in text:
        return False  # skip the JSONC lexer on large data files
    value, error = parse_json(text, jsonc=True)
    return error is None and isinstance(value, dict) and "compilerOptions" in value


def _templated(text: str) -> bool:
    return any(_TEMPLATE.search(line) for line in text.splitlines())


def _pick(ctx: FileContext, first: int, again: int) -> int:
    """The line to report a duplicate at: the repeat, or the first one when only it changed."""
    if again in ctx.added_lines or first not in ctx.added_lines:
        return again
    return first


# --- JSON --------------------------------------------------------------------------------


@rule(
    id="config/invalid-json",
    severity="error",
    title="Invalid JSON",
    languages={"json", "jsonc"},
    classes=_PARSE_CLASSES,
    scope="file",
    rationale=(
        "The change leaves a JSON file that does not parse, so every tool that reads it "
        "fails or silently falls back to defaults."
    ),
    hint="Fix the syntax near the reported line (a missing comma, quote or bracket).",
    tags={"config", "correctness"},
)
def invalid_json(ctx: FileContext) -> Iterator[Hit]:
    """The new side fails to parse while the old side parsed (or did not exist).

    JSONC files may hold comments and trailing commas; other JSON is strict.
    An empty or whitespace-only file and test fixtures are left alone, and so
    is a TypeScript config under another name; a JSON stream (several
    complete values) is a warning outside manifests, lockfiles and agent
    configuration.
    """
    new = ctx.new_text
    if new is None or not new.strip() or _fixture(ctx.path):
        return
    jsonc = is_jsonc(ctx.path, ctx.language)
    _, error = parse_json(new, jsonc=jsonc)
    if error is None or (not jsonc and _typescript_config(new)):
        return
    old = ctx.old_text
    if old is not None and old.strip():
        old_path = ctx.old_path or ctx.path
        if parse_json(old, jsonc=is_jsonc(old_path, _old_language(ctx)))[1] is not None:
            return
    line = _anchor(ctx, error.line)
    if line is None:
        return
    if ctx.file_class not in _SINGLE_DOCUMENT_CLASSES and not jsonc and _json_stream(new):
        message = f"Several JSON values, not one JSON document (line {error.line})"
        yield Hit(line, message=message, severity=Severity.WARNING)
        return
    yield Hit(line, message=f"Invalid JSON: {error.message} (line {error.line})")


@rule(
    id="config/duplicate-json-key",
    severity="error",
    title="Duplicate JSON key",
    languages={"json", "jsonc"},
    classes=_DUPLICATE_JSON_CLASSES,
    scope="line",
    rationale=(
        "Most JSON readers keep only the last of two equal keys in an object, so one of the "
        "two values is silently ignored."
    ),
    hint="Keep one entry for the key and merge the values.",
    tags={"config", "correctness"},
)
def duplicate_json_key(ctx: FileContext) -> Iterator[Hit]:
    """A key repeated in the same object of a file that parses.

    Reported at the repeat (or at the first occurrence when only that line
    changed). npm's ``"//"`` comment keys are allowed to repeat; lockfiles
    are written by tools and skipped.
    """
    new = ctx.new_text
    if not new or not ctx.added_lines or _fixture(ctx.path):
        return
    jsonc = is_jsonc(ctx.path, ctx.language)
    repeated = _RepeatedKeys()
    if parse_json(new, jsonc=jsonc, object_pairs_hook=repeated)[1] is not None:
        return
    if not repeated.found:
        return  # no object repeats a decoded key, so the tokenizer finds no duplicate
    for first, again in json_duplicates(new, jsonc=jsonc):
        where = ".".join((*first.path, first.key))
        yield Hit(
            _pick(ctx, first.line, again.line),
            message=f"Duplicate key {first.key!r} (lines {first.line} and {again.line})",
            evidence=where,
        )


# --- TOML --------------------------------------------------------------------------------


def _toml_line(error: BaseException, lines: int) -> int:
    lineno = getattr(error, "lineno", None)
    if isinstance(lineno, int) and lineno > 0:
        return lineno
    m = _TOML_POSITION.search(str(error))
    if m:
        return int(m.group(1))
    return max(lines, 1) if "end of document" in str(error) else 1


def _toml_message(error: BaseException) -> str:
    text = getattr(error, "msg", None)
    if not isinstance(text, str) or not text:
        text = _TOML_POSITION.sub("", str(error)).strip() or type(error).__name__
    return text[:120]


@rule(
    id="config/invalid-toml",
    severity="error",
    title="Invalid TOML",
    languages={"toml"},
    classes=_PARSE_CLASSES,
    scope="file",
    rationale=(
        "The change leaves a TOML file that does not parse, so the tools that read it "
        "(build backends, linters, Cargo, uv) fail."
    ),
    hint="Fix the syntax near the reported line (quotes, brackets, a repeated table or key).",
    tags={"config", "correctness"},
)
def invalid_toml(ctx: FileContext) -> Iterator[Hit]:
    """The new side fails ``tomllib`` while the old side parsed (or did not exist).

    TOML forbids repeated keys and tables, so duplicates are parse errors
    here.
    """
    if ctx.new_text is None or _fixture(ctx.path):
        return
    error = ctx.toml_error
    if error is None:
        return
    if ctx.old_text is not None and ctx.old_toml_error is not None:
        return
    target = _toml_line(error, len(ctx.lines))
    line = _anchor(ctx, target)
    if line is not None:
        yield Hit(line, message=f"Invalid TOML: {_toml_message(error)} (line {target})")


# --- YAML --------------------------------------------------------------------------------


def _yaml_errors(ctx: FileContext, *, tabs: bool) -> Iterator[YamlError]:
    """New hard YAML errors of one kind (tab indentation or the rest), introduced-only."""
    new = ctx.new_text
    result: YamlResult | None = ctx.yaml
    if new is None or result is None or not result.errors or _templated(new):
        return
    if _fixture(ctx.path):
        return
    old = ctx.old_yaml
    if ctx.old_text is not None and old is not None and old.errors:
        return
    for error in result.errors:
        if (error.code == "tab-indent") is not tabs:
            continue
        if tabs and not _tab_starts_block(ctx.lines, error.line):
            continue
        yield error


def _tab_starts_block(lines: tuple[str, ...], number: int) -> bool:
    """Does the tab-indented line start a block node (a ``key:``, a ``- `` entry, ``?``)?

    YAML forbids tabs only as indentation of block structure. After the
    indentation a tab may lead the continuation of a plain multi-line scalar
    or a flow collection (``\t[``, ``\t{}``), which parsers accept.
    """
    if not 1 <= number <= len(lines):
        return True
    content = lines[number - 1].lstrip(" \t")
    return _BLOCK_START.match(content) is not None


@rule(
    id="config/invalid-yaml",
    severity="error",
    title="Invalid YAML",
    languages={"yaml"},
    classes=_PARSE_CLASSES,
    scope="file",
    rationale=(
        "The change leaves a YAML file with a syntax error that every YAML parser rejects, so "
        "the tool that reads it (CI, deployment, the application) fails."
    ),
    hint="Fix the indentation, quote or bracket near the reported line.",
    tags={"config", "correctness"},
)
def invalid_yaml(ctx: FileContext) -> Iterator[Hit]:
    """A hard syntax error other than tab indentation (see :mod:`codeveto.yamlish`).

    Unterminated quotes and flow collections, inconsistent indentation and a
    mapping where a value is required; constructs the reader does not
    support are partial coverage, never errors.
    """
    for error in _yaml_errors(ctx, tabs=False):
        line = _anchor(ctx, error.line)
        if line is not None:
            yield Hit(line, message=f"Invalid YAML: {error.message} (line {error.line})")


@rule(
    id="config/yaml-tab-indent",
    severity="error",
    title="Tab used for YAML indentation",
    languages={"yaml"},
    classes=_PARSE_CLASSES,
    scope="file",
    rationale="YAML forbids tabs in indentation; parsers reject the file.",
    hint="Indent with spaces.",
    tags={"config", "correctness"},
)
def yaml_tab_indent(ctx: FileContext) -> Iterator[Hit]:
    """A tab in indentation outside block scalars (whose bodies may hold tabs)."""
    for error in _yaml_errors(ctx, tabs=True):
        line = _anchor(ctx, error.line)
        if line is not None:
            yield Hit(line, message=f"Tab in YAML indentation (line {error.line})")


@rule(
    id="config/duplicate-yaml-key",
    severity="warning",
    title="Duplicate YAML key",
    languages={"yaml"},
    classes=_PARSE_CLASSES,
    scope="line",
    rationale=(
        "Most YAML loaders keep only the last of two equal keys in a mapping (strict ones "
        "reject the file), so one value is silently ignored."
    ),
    hint="Keep one entry for the key and merge the values.",
    tags={"config", "correctness"},
)
def duplicate_yaml_key(ctx: FileContext) -> Iterator[Hit]:
    """A key repeated in one mapping; reported at the repeat (or the changed first one)."""
    new = ctx.new_text
    result = ctx.yaml
    if not new or result is None or not result.duplicates or _templated(new):
        return
    if _fixture(ctx.path):
        return
    for dup in result.duplicates:
        yield Hit(
            _pick(ctx, dup.first_line, dup.line),
            message=f"Duplicate key {dup.key!r} (lines {dup.first_line} and {dup.line})",
            evidence=dup.key,
        )
