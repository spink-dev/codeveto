"""Hygiene pack (SPEC 6.1): conflict markers, leftovers, risky files and weakened gates."""

from __future__ import annotations

import ast
import re
import textwrap
import warnings
from collections.abc import Callable, Iterator

from codeveto import images, languages, lexers, yamlish
from codeveto.git import FLAG_IMAGE_PREFIX, FLAG_MODE_CHANGE, FLAG_NUL_BYTES
from codeveto.lexers import CommentSpan
from codeveto.model import FileKind, FileStatus, Side, git_lines
from codeveto.rules.base import FileContext, Hit, Severity, line_windows, rule
from codeveto.rules.config import json_keys, parse_json

_START = "<<<<<<<"
_BASE = "|||||||"
_SEPARATOR = "======="
_END = ">>>>>>>"


def _marker(line: str) -> str | None:
    """The conflict marker ``line`` is, if any (column 0, no indentation).

    ``<<<<<<<``, ``|||||||`` and ``>>>>>>>`` are exactly seven characters
    followed by a space, a tab or the end of the line (Git appends a label);
    ``=======`` stands alone apart from trailing whitespace.
    """
    head = line[:7]
    if head in (_START, _BASE, _END):
        return head if line[7:8] in ("", " ", "\t", "\r") else None
    if head == _SEPARATOR and not line[7:].strip():
        return head
    return None


def _fence(line: str) -> tuple[str, int] | None:
    """``(char, length)`` of a Markdown code fence line (up to three spaces of indent)."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or stripped[:3] not in ("```", "~~~"):
        return None
    char = stripped[0]
    length = len(stripped) - len(stripped.lstrip(char))
    if char == "`" and "`" in stripped[length:]:
        return None  # an info string may not contain backticks
    return char, length


def _fenced_lines(lines: tuple[str, ...]) -> frozenset[int]:
    """Line numbers inside Markdown fenced code blocks, fences included."""
    inside: set[int] = set()
    opened: tuple[str, int] | None = None
    for number, line in enumerate(lines, start=1):
        fence = _fence(line)
        if opened is None:
            if fence is not None:
                opened = fence
                inside.add(number)
            continue
        inside.add(number)
        if (
            fence is not None
            and fence[0] == opened[0]
            and fence[1] >= opened[1]
            and not line.strip().lstrip(fence[0])
        ):
            opened = None
    return frozenset(inside)


def conflict_blocks(
    lines: tuple[str, ...], skip: frozenset[int] = frozenset()
) -> Iterator[tuple[tuple[int, str], ...]]:
    """Complete conflict blocks: ``<<<<<<<`` [``|||||||``] ``=======`` ``>>>>>>>`` in order.

    Each block is its marker lines as ``(number, marker)``. A new ``<<<<<<<``
    restarts an unfinished block; lines in ``skip`` are never markers.
    """
    block: list[tuple[int, str]] = []
    separated = False
    for number, line in enumerate(lines, start=1):
        if number in skip:
            continue
        marker = _marker(line)
        if marker is None:
            continue
        if marker == _START:
            block, separated = [(number, marker)], False
        elif not block:
            continue
        elif marker == _BASE and not separated:
            block.append((number, marker))
        elif marker == _SEPARATOR and not separated:
            block.append((number, marker))
            separated = True
        elif marker == _END and separated:
            block.append((number, marker))
            yield tuple(block)
            block, separated = [], False


@rule(
    id="hygiene/conflict-marker",
    severity="error",
    title="Merge conflict marker",
    scope="line",
    rationale=(
        "A conflict marker means a merge was committed unresolved: the file holds both "
        "versions and usually no longer builds or parses."
    ),
    hint="Resolve the conflict, keep the intended version and remove every marker line.",
    tags={"hygiene", "merge"},
)
def conflict_marker(ctx: FileContext) -> Iterator[Hit]:
    """A complete conflict block with at least one marker on a changed line.

    The markers must come in Git's order (``<<<<<<<``, optionally the diff3
    ``|||||||``, ``=======``, ``>>>>>>>``), each at column 0, so a lone
    setext heading underline, a mail quote or an indented example (a YAML
    block scalar, a reStructuredText literal block) is not a hit. In Markdown,
    lines inside fenced code blocks are documentation and never markers.
    Fixture files that hold conflicts on purpose are a job for config
    ignores, not for this rule. Every marker line of the block is reported;
    the engine keeps those on changed lines.
    """
    if not ctx.added_lines:
        return
    lines = ctx.lines
    skip = _fenced_lines(lines) if ctx.language == "markdown" else frozenset()
    for block in conflict_blocks(lines, skip):
        for number, marker in block:
            yield Hit(number, column=1, evidence=marker, message=f"Conflict marker {marker}")


# --- Shared helpers ------------------------------------------------------------------------

_EXECUTABLE = "100755"
_REGULAR = "100644"
_ALL_CLASSES = frozenset(languages.FILE_CLASSES)
_HYGIENE_CLASSES = _ALL_CLASSES - {"generated", "vendored", "minified"}


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _extension(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def _file_level(ctx: FileContext) -> bool:
    """May this file take a file-level hit (``line=None``)?"""
    return (
        ctx.change.status
        in (FileStatus.ADDED, FileStatus.DELETED, FileStatus.RENAMED, FileStatus.TYPE_CHANGED)
        or FLAG_MODE_CHANGE in ctx.flags
        or ctx.kind is not FileKind.TEXT
    )


def _whole_file(ctx: FileContext, message: str) -> Hit | None:
    """A hit about the file: file-level when allowed, else spanning every line.

    The span anchors to the first changed line (or deletion point).
    """
    if _file_level(ctx):
        return Hit(None, message=message)
    last = max(len(ctx.lines), max(ctx.deletion_points, default=0))
    if last < 1:
        return None
    return Hit(1, end_line=last if last > 1 else None, message=message)


def _added_line_with(ctx: FileContext, needles: tuple[str, ...]) -> int | None:
    """First added line that contains one of ``needles``."""
    lines = ctx.lines
    for number in sorted(ctx.added_lines):
        if number <= len(lines) and any(n in lines[number - 1] for n in needles):
            return number
    return None


def _removed_line_with(ctx: FileContext, needles: tuple[str, ...]) -> int | None:
    """First removed (old-side) line that contains one of ``needles``."""
    lines = ctx.old_lines
    for number in sorted(ctx.removed_lines):
        if number <= len(lines) and any(n in lines[number - 1] for n in needles):
            return number
    return None


def _comment_lines(ctx: FileContext) -> Iterator[tuple[CommentSpan, int, str]]:
    """``(span, line, text)`` for each line of each comment (its content only)."""
    text = ctx.new_text or ""
    index = ctx.line_index
    for span in ctx.comments():
        body = text[span.content_start : span.content_end]
        line = index.line_of(span.content_start)
        for part in body.split("\n"):
            yield span, line, part
            line += 1


# --- NUL bytes -----------------------------------------------------------------------------


@rule(
    id="hygiene/nul-in-source",
    severity="error",
    title="NUL byte in a text file",
    scope="line",
    introduced_only=False,
    rationale=(
        "Git and reviewers treat a NUL byte as binary content: diffs hide it, compilers and "
        "interpreters often reject it, and it can smuggle content past review."
    ),
    hint="Remove the NUL byte; write it as an escape sequence if the program needs one.",
    tags={"hygiene", "encoding"},
)
def nul_in_source(ctx: FileContext) -> Iterator[Hit]:
    """The first changed line of a file Git intake kept as text that adds a NUL character.

    Intake keeps a file with NUL bytes as text when its name is source-like,
    it starts with a shebang or it is executable, and flags it ``nul-bytes``.
    One finding per file, at the first such line, counting the others: an
    executable binary reviewed as text has a NUL on nearly every line, and
    thousands of identical findings would bury the rest of the review. A
    changed line whose text (whitespace collapsed) a removed line of the old
    side already had is old content moved or kept, not a new NUL.
    """
    if FLAG_NUL_BYTES not in ctx.flags and "\0" not in (ctx.new_text or ""):
        return
    before: dict[str, int] = {}
    for _, text in ctx.changed_lines("old"):
        if "\0" in text:
            key = " ".join(text.split())
            before[key] = before.get(key, 0) + 1
    first: tuple[int, int | None] | None = None
    lines: set[int] = set()
    for number, text in ctx.changed_lines():
        i = text.find("\0")
        if i < 0 or number in lines:
            continue
        key = " ".join(text.split())
        if before.get(key, 0) > 0:
            before[key] -= 1
            continue
        lines.add(number)
        if first is None:
            first = (number, text.column(i))
    if first is not None:
        more = len(lines) - 1
        message = "NUL byte in a text file" + (
            f" (and on {more} more changed line{'s' if more > 1 else ''})" if more else ""
        )
        yield Hit(first[0], column=first[1], message=message, evidence="NUL")


# --- Debug artifacts -----------------------------------------------------------------------

DEBUG_ARTIFACTS = (
    ("core, core.<pid> (binary only)", "core dump"),
    ("*.hprof, *.heapsnapshot, *.cpuprofile", "heap or CPU profile"),
    (
        "npm-debug.log*, yarn-error.log, yarn-debug.log*, pnpm-debug.log*, lerna-debug.log*, "
        "hs_err_pid<pid>.log, replay_pid<pid>.log",
        "crash or debug log",
    ),
    ("*.orig, *.rej", "patch or merge leftover"),
)
"""Names ``hygiene/debug-artifact`` reports, with what each is."""

_CORE = re.compile(r"core(?:\.\d{1,10})?")
_PROFILE = re.compile(r".{1,255}\.(?:hprof|heapsnapshot|cpuprofile)")
_CRASH_LOG = re.compile(
    r"(?:npm-debug|yarn-debug|pnpm-debug|lerna-debug)\.log.{0,64}|yarn-error\.log"
    r"|(?:hs_err|replay)_pid\d{1,10}\.log"
)
_PATCH_LEFTOVER = re.compile(r".{1,255}\.(?:orig|rej)")
# ``cargo package`` writes the manifest as the author wrote it next to the normalized one,
# so every published and vendored crate has one (precision audit: the Cargo registry).
_PACKAGED_ORIGINALS = frozenset({"Cargo.toml.orig"})


def _debug_artifact(name: str, kind: FileKind) -> str | None:
    if _CORE.fullmatch(name):
        return "core dump" if kind is FileKind.BINARY else None
    if _PROFILE.fullmatch(name):
        return "heap or CPU profile"
    if _CRASH_LOG.fullmatch(name):
        return "crash or debug log"
    if _PATCH_LEFTOVER.fullmatch(name) and name not in _PACKAGED_ORIGINALS:
        return "patch or merge leftover"
    return None


@rule(
    id="hygiene/debug-artifact",
    severity="error",
    title="Debugging leftover committed",
    classes=_HYGIENE_CLASSES - {"test"},
    scope="file",
    kinds=(FileKind.TEXT, FileKind.BINARY, FileKind.LFS_POINTER),
    rationale=(
        "Core dumps, heap profiles, crash logs and patch leftovers never belong in a "
        "repository: they bloat it, and dumps and profiles hold process memory, which can "
        "include secrets and personal data."
    ),
    hint="Remove the file and add its pattern to .gitignore.",
    tags={"hygiene", "leak"},
)
def debug_artifact(ctx: FileContext) -> Iterator[Hit]:
    """A file with a :data:`DEBUG_ARTIFACTS` name is added (or renamed into place).

    ``core`` and ``core.<pid>`` count only as binaries, so a script named
    ``core`` is fine. Test files are skipped: patch tools keep ``.orig`` and
    ``.rej`` fixtures. ``Cargo.toml.orig`` is the original manifest ``cargo
    package`` ships in every crate, not a leftover.
    """
    if ctx.change.status not in (FileStatus.ADDED, FileStatus.RENAMED):
        return
    what = _debug_artifact(_basename(ctx.path), ctx.kind)
    if what is not None:
        yield Hit(None, message=f"Committed {what}")


# --- Symlinks ------------------------------------------------------------------------------

_DRIVE = re.compile(r"[A-Za-z]:[\\/]")


def symlink_escapes(path: str, target: str) -> bool:
    """Does a symlink at ``path`` to ``target`` point outside the repository?

    Absolute targets (POSIX, Windows drive or UNC) always do; a relative one
    does when ``..`` climbs above the root after normalizing.
    """
    if target.startswith(("/", "\\\\")) or _DRIVE.match(target):
        return True
    parts = path.split("/")[:-1]
    for segment in target.replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return True
            parts.pop()
        else:
            parts.append(segment)
    return False


def _symlink_target(ctx: FileContext) -> str | None:
    if ctx.kind is not FileKind.SYMLINK or ctx.change.status is FileStatus.DELETED:
        return None
    return ctx.change.symlink_target


@rule(
    id="hygiene/symlink-escapes-repo",
    severity="error",
    title="Symlink points outside the repository",
    classes=_ALL_CLASSES,
    scope="file",
    kinds=(FileKind.SYMLINK,),
    rationale=(
        "A symlink to an absolute path or above the repository root makes builds, tools and "
        "CI read or write files outside the checkout, such as credentials in the home "
        "directory."
    ),
    hint="Point the link at a path inside the repository, or copy the file instead.",
    tags={"hygiene", "security"},
)
def symlink_escapes_repo(ctx: FileContext) -> Iterator[Hit]:
    """An added, retargeted or moved symlink whose target leaves the repository."""
    target = _symlink_target(ctx)
    if target is not None and symlink_escapes(ctx.path, target):
        yield Hit(None, message="Symlink points outside the repository")


_SENSITIVE_LINK_CLASSES = frozenset({"agent-config", "workflow", "manifest", "lockfile"})


@rule(
    id="hygiene/symlink-added",
    severity="error",
    title="Symlink added",
    classes=_HYGIENE_CLASSES,
    scope="file",
    kinds=(FileKind.SYMLINK,),
    rationale=(
        "A symlink changes what a path holds without any content showing in the diff, and "
        "behaves differently on Windows checkouts and in archives. A link named as code "
        "(conftest.py, a .rake task), agent instructions, a workflow, a manifest or a lockfile "
        "makes tools load or run its target's text, which was only ever reviewed as whatever "
        "file it really is: that is an error; any other link is a warning."
    ),
    hint="Check that the target is intended and that every platform you ship to handles it.",
    tags={"hygiene", "security"},
)
def symlink_added(ctx: FileContext) -> Iterator[Hit]:
    """A new symlink (or a file turned into one) whose target stays inside the repository.

    ``error`` when the link's own path has a code language
    (``languages.CODE_LANGUAGES``) or is agent-config, workflow, manifest or
    lockfile class, ``warning`` otherwise. Such a sensitive path also counts
    when an existing link there is retargeted (what the path runs changes
    just the same), or when a link is renamed to it from a harmless name or
    renamed with a new target. Retargeting or moving any other link is not
    reported. Targets outside the repository are
    ``hygiene/symlink-escapes-repo`` instead.
    """
    target = _symlink_target(ctx)
    if target is None or symlink_escapes(ctx.path, target):
        return
    sensitive = _sensitive_link(ctx.language, ctx.file_class)
    change = ctx.change
    verb = "added"
    if change.status is FileStatus.MODIFIED:
        if not sensitive:
            return
        verb = "retargeted"
    elif change.status is FileStatus.RENAMED and change.old_path is not None:
        if not sensitive:
            return
        old = languages.classify(change.old_path)
        if _sensitive_link(old.language, old.file_class):
            if change.similarity == 100:
                return  # moved between sensitive names, still pointing at the same target
            verb = "retargeted"
    elif change.status not in (FileStatus.ADDED, FileStatus.TYPE_CHANGED):
        return
    if not sensitive:
        yield Hit(None, message="Symlink added", severity=Severity.WARNING)
    elif ctx.language in languages.CODE_LANGUAGES:
        yield Hit(None, message=f"Symlink {verb} under a {ctx.language} file name")
    else:
        article = "an" if ctx.file_class[0] in "aeiou" else "a"
        yield Hit(None, message=f"Symlink {verb} as {article} {ctx.file_class} file")


def _sensitive_link(language: str, file_class: str) -> bool:
    return language in languages.CODE_LANGUAGES or file_class in _SENSITIVE_LINK_CLASSES


# --- Large files ---------------------------------------------------------------------------

LARGE_FILE_BYTES = 512 * 1024
"""Text files above this size are reported by ``hygiene/large-file``."""


@rule(
    id="hygiene/large-file",
    severity="warning",
    title="Large text file",
    classes=_HYGIENE_CLASSES - {"lockfile"},
    scope="file",
    rationale=(
        "A text file over 512 KiB is rarely written by hand: it is usually data, a build "
        "output or a dump; it bloats every clone and nobody reviews it line by line."
    ),
    hint="Generate it at build time, store it with Git LFS, or keep it out of the repository.",
    tags={"hygiene", "size"},
)
def large_file(ctx: FileContext) -> Iterator[Hit]:
    """A text file added above 512 KiB, or grown past it. Lockfiles are skipped."""
    size = ctx.size
    if ctx.new_text is None or size is None or size <= LARGE_FILE_BYTES:
        return
    old = ctx.change.old_size
    if old is not None and old > LARGE_FILE_BYTES:
        return
    hit = _whole_file(ctx, f"Text file of {size // 1024} KiB")
    if hit is not None:
        yield hit


# --- Blanket suppressions ------------------------------------------------------------------

_PY_BLANKET = re.compile(
    r"(?:^|#)[ \t]{0,8}(?:"
    r"(?:(?:flake8|ruff)[ \t]{0,4}:[ \t]{0,4})?noqa\b(?![ \t]{0,4}:)"
    r"|type:[ \t]{0,4}ignore\b(?![ \t]{0,4}\[)"
    r"|pyright:[ \t]{0,4}ignore\b(?![ \t]{0,4}\[)"
    r"|pylint:[ \t]{0,4}(?:disable[ \t]{0,4}=[ \t]{0,4}all\b|skip-file\b)"
    r"|mypy:[ \t]{0,4}ignore-errors\b"
    r")",
    re.IGNORECASE,
)
_JS_BLANKET = re.compile(
    r"[ \t*]{0,16}(?:eslint-disable(?:-next-line|-line)?(?:[ \t]{1,8}--[^\n]{0,500})?"
    r"|@ts-nocheck\b[^\n]{0,500})[ \t*]{0,16}"
)
_GO_BLANKET = re.compile(r" ?nolint\b(?!:)")
_RUST_BLANKET = re.compile(
    r"#!?\[[ \t]{0,4}allow[ \t]{0,4}\([ \t]{0,4}(?:warnings|clippy::all)[ \t]{0,4}\)[ \t]{0,4}\]"
)
_REASON = r"[ \t]{0,8}(?:--[^\n]{0,500})?"
_NOLINT = re.compile(r"^[ \t]{0,8}(?P<e>NOLINT(?:NEXTLINE|BEGIN)?)\b(?![ \t]{0,4}\()")
# Suppressions written in comments (matched against each comment line's content).
_COMMENT_BLANKETS: dict[str, tuple[re.Pattern[str], ...]] = {
    "c": (_NOLINT,),
    "cpp": (_NOLINT,),
    "objc": (_NOLINT,),
    "csharp": (re.compile(r"^[ \t]{0,8}(?P<e>ReSharper[ \t]{1,4}disable[ \t]{1,4}All)\b"),),
    "ruby": (
        re.compile(
            r"^[ \t]{0,8}(?P<e>rubocop[ \t]{0,4}:[ \t]{0,4}(?:disable|todo)[ \t]{1,4}all)\b"
        ),
    ),
    "php": (
        re.compile(r"(?:^|[ \t*])(?P<e>phpcs:ignoreFile)\b"),
        re.compile(rf"(?:^|[ \t*])(?P<e>phpcs:(?:disable|ignore))\b{_REASON}[ \t*]{{0,16}}$"),
        re.compile(r"(?:^|[ \t*])(?P<e>@codingStandardsIgnore(?:File|Start|Line))\b"),
        re.compile(r"(?:^|[ \t*])(?P<e>@phpstan-ignore-(?:next-)?line)\b"),
        re.compile(r"(?:^|[ \t*])(?P<e>@psalm-suppress[ \t]{1,4}all)\b"),
    ),
    "swift": (
        re.compile(
            r"(?:^|[ \t])(?P<e>(?:swiftlint|swiftformat):disable(?::next|:this|:previous)?"
            r"[ \t]{1,4}all)\b"
        ),
    ),
    "dart": (
        re.compile(
            r"^[ \t]{0,8}(?P<e>ignore(?:_for_file)?[ \t]{0,4}:[ \t]{0,4}type[ \t]{0,4}="
            r"[ \t]{0,4}lint)\b"
        ),
    ),
    "perl": (re.compile(r"^#?[ \t]{0,8}(?P<e>no[ \t]{1,4}critic)\b(?![ \t]{0,4}[(\"'q])"),),
    "elixir": (
        re.compile(
            r"^[ \t]{0,8}(?P<e>credo:disable-for-(?:this-file|next-line|previous-line"
            r"|lines:-?\d{1,6}))[ \t]{0,8}$"
        ),
    ),
    "r": (re.compile(r"^[ \t]{0,8}(?P<e>nolint(?:[ \t]{1,4}start)?)[ \t]{0,8}$"),),
    "lua": (
        re.compile(r"^[ \t]{0,8}(?P<e>luacheck:[ \t]{0,4}(?:push[ \t]{1,4})?ignore)[ \t]{0,8}$"),
        re.compile(
            r"^-?[ \t]{0,8}(?P<e>@diagnostic[ \t]{1,4}disable(?:-next-line|-line)?)[ \t]{0,8}$"
        ),
    ),
    "scala": (re.compile(r"^[ \t]{0,8}(?P<e>(?:scalastyle|scalafix):off)[ \t]{0,8}$"),),
    "groovy": (re.compile(r"^[ \t]{0,8}(?P<e>codenarc-disable(?:-line)?)[ \t]{0,8}$"),),
}
_SUPPRESS_ALL = re.compile(
    r"@SuppressWarnings[ \t]{0,4}\([ \t]{0,4}(?:value[ \t]{0,4}=[ \t]{0,4})?[{\[]?[ \t]{0,4}"
    r"(?P<q>[\"'])(?P<e>all)(?P=q)"
)
_PRAGMA_ALL = re.compile(
    r"^[ \t]{0,40}#[ \t]{0,4}pragma[ \t]{1,4}(?:clang|GCC)[ \t]{1,4}diagnostic[ \t]{1,4}ignored"
    r"[ \t]{1,4}\"(?P<e>-Weverything|-Wall|-Wextra)\""
)
# Suppressions written in code (matched against the line; the match must start in code).
_CODE_BLANKETS: dict[str, tuple[re.Pattern[str], ...]] = {
    "java": (_SUPPRESS_ALL,),
    "groovy": (
        _SUPPRESS_ALL,
        re.compile(
            r"@SuppressWarnings[ \t]{0,4}\([ \t]{0,4}\[?[ \t]{0,4}(?P<q>[\"'])(?P<e>CodeNarc)(?P=q)"
        ),
    ),
    "kotlin": (
        re.compile(
            r"@(?:file:)?Suppress[ \t]{0,4}\([ \t]{0,4}(?P<q>\")(?P<e>warnings|ktlint)(?P=q)"
        ),
    ),
    "scala": (re.compile(r"(?<![\w.])(?P<e>@nowarn)\b(?![ \t]{0,4}\([ \t]{0,4}[^) \t])"),),
    "csharp": (
        re.compile(
            r"^[ \t]{0,40}(?P<e>#[ \t]{0,4}pragma[ \t]{1,4}warning[ \t]{1,4}disable)[ \t]{0,40}(?://|$)"
        ),
    ),
    "c": (_PRAGMA_ALL,),
    "cpp": (_PRAGMA_ALL,),
    "objc": (_PRAGMA_ALL,),
}


@rule(
    id="hygiene/blanket-suppression",
    severity="warning",
    title="Blanket lint or type suppression",
    languages={
        "python",
        "javascript",
        "typescript",
        "go",
        "rust",
        "java",
        "kotlin",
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
    },
    scope="line",
    rationale=(
        "A suppression without a specific code silences every current and future finding "
        "on that line or file, not just the one it was written for."
    ),
    hint=(
        "Name the code being suppressed (noqa: E501, type: ignore[attr-defined], "
        "eslint-disable-next-line no-console, nolint:errcheck)."
    ),
    tags={"hygiene", "suppression"},
)
def blanket_suppression(ctx: FileContext) -> Iterator[Hit]:
    """Suppressions that name no rule.

    Python ``# noqa``, ``# flake8: noqa``, ``# ruff: noqa``, ``# type: ignore``
    and ``# pyright: ignore`` without codes, ``# pylint: disable=all`` and
    ``skip-file``, ``# mypy: ignore-errors``; JavaScript/TypeScript
    ``eslint-disable`` comments without rule names and ``@ts-nocheck``; Go
    ``//nolint`` without linters; Rust ``#![allow(warnings)]`` and
    ``allow(clippy::all)``. Suppressions that name their codes are fine.

    The 0.2.0 languages: Java and Groovy ``@SuppressWarnings("all")``
    (Groovy also ``"CodeNarc"``, which silences every CodeNarc rule), Kotlin
    ``@Suppress("warnings")`` and ``@Suppress("ktlint")``; C, C++ and
    Objective-C clang-tidy ``NOLINT``/``NOLINTNEXTLINE``/``NOLINTBEGIN``
    without checks and ``#pragma clang|GCC diagnostic ignored
    "-Weverything"`` (or ``-Wall``, ``-Wextra``); C# ``#pragma warning
    disable`` without codes and ``// ReSharper disable All``; Scala
    ``@nowarn`` without a filter and ``scalastyle:off``/``scalafix:off``
    without rules; Groovy ``codenarc-disable`` without rules; Swift
    ``swiftlint:disable all`` (and ``:next``/``:this``/``:previous``,
    ``swiftformat``); Dart ``ignore_for_file: type=lint``; PHP
    ``phpcs:ignoreFile``, ``phpcs:disable``/``phpcs:ignore`` without
    sniffs, ``@codingStandardsIgnore*``, ``@phpstan-ignore-line`` and
    ``@phpstan-ignore-next-line``, ``@psalm-suppress all``; Ruby
    ``rubocop:disable all``; Perl ``## no critic`` without policies; Elixir
    ``credo:disable-for-*`` without a check; R ``# nolint`` (and ``nolint
    start``) without linters; Lua ``luacheck: ignore`` without codes and
    ``---@diagnostic disable`` without diagnostics.
    """
    added = ctx.added_lines
    if not added:
        return
    language = ctx.language
    code_patterns = _CODE_BLANKETS.get(language, ())
    if code_patterns:
        masked = git_lines(ctx.masked_code)
        for number, text in ctx.changed_lines():
            row = masked[number - 1] if number <= len(masked) else ""
            window = row[text.offset : text.offset + len(text)]
            for pattern in code_patterns:
                if pattern.pattern.startswith("^") and not text.at_line_start:
                    continue
                m = pattern.search(text)
                if m is None:
                    continue
                found = m.group()
                start = m.start() + len(found) - len(found.lstrip())
                if start < len(window) and window[start] == text[start]:
                    yield Hit(number, column=text.column(start), evidence=" ".join(found.split()))
                    break
    comment_patterns = _COMMENT_BLANKETS.get(language, ())
    if comment_patterns:
        for _, number, part in _comment_lines(ctx):
            if number not in added:
                continue
            for pattern in comment_patterns:
                m = pattern.search(part[:4000])
                if m:
                    yield Hit(number, evidence=" ".join(m.group("e").split()))
                    break
        return
    if language == "rust":
        masked = git_lines(ctx.masked_code)
        for number in sorted(added):
            if number > len(masked):
                continue
            for window in line_windows(masked[number - 1]):
                m = _RUST_BLANKET.search(window)
                if m:
                    yield Hit(number, column=window.column(m.start()), evidence=m.group())
                    break
    for span, number, part in _comment_lines(ctx):
        if number not in added:
            continue
        evidence: str | None = None
        if language == "python":
            m = _PY_BLANKET.search(part[:4000])
            evidence = m.group().strip("# \t").lower() if m else None
        elif language in ("javascript", "typescript"):
            m = _JS_BLANKET.fullmatch(part[:4000])
            evidence = m.group().strip(" \t*") if m else None
        elif language == "go" and span.kind == "line":
            evidence = "nolint" if _GO_BLANKET.match(part) else None
        if evidence:
            yield Hit(number, evidence=" ".join(evidence.split()))


# --- Weakened quality gates ----------------------------------------------------------------

_TSCONFIG = re.compile(r"tsconfig[^/]{0,64}\.json")
_TS_FLAGS = ("strict", "noImplicitAny", "strictNullChecks")
_ESLINT_DATA = frozenset({".eslintrc", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml"})
_ESLINT_CODE = re.compile(r"\.eslintrc\.c?js|eslint\.config\.[cm]?[jt]s")
_ESLINT_OFF = re.compile(
    r"(?P<q>['\"]?)(?P<name>@?[A-Za-z0-9_][\w/@.-]{0,120})(?P=q)[ \t]{0,4}:[ \t]{0,4}"
    r"\[?[ \t]{0,4}(?:(?P<s>['\"])off(?P=s)|0\b)"
)
_RUFF_FILES = frozenset({"pyproject.toml", "ruff.toml", ".ruff.toml"})
_MYPY_INI = frozenset({"mypy.ini", ".mypy.ini", "setup.cfg"})
_INI_SECTION = re.compile(r"[ \t]{0,16}\[([^\]\n]{1,200})\]")
_INI_IGNORE = re.compile(r"[ \t]{0,16}ignore_errors[ \t]{0,8}[=:][ \t]{0,8}(\S{1,16})")
_TRUE = frozenset({"true", "yes", "on", "1"})


def _get(mapping: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(mapping, dict):
            return None
        mapping = mapping.get(key)
    return mapping


def _hit_at(ctx: FileContext, line: int | None, message: str) -> Iterator[Hit]:
    hit = Hit(line, message=message) if line else _whole_file(ctx, message)
    if hit is not None:
        yield hit


def _ts_weakened(ctx: FileContext) -> Iterator[Hit]:
    new = ctx.new_text or ""
    data, error = parse_json(new, jsonc=True)
    if error is not None:
        return
    old_data = parse_json(ctx.old_text, jsonc=True)[0] if ctx.old_text else None
    lines: dict[str, int] = {}
    for key in json_keys(new, jsonc=True):
        if key.path == ("compilerOptions",) and key.key in _TS_FLAGS:
            lines[key.key] = key.line
    for flag in _TS_FLAGS:
        if _get(data, "compilerOptions", flag) is False and (
            _get(old_data, "compilerOptions", flag) is not False
        ):
            yield from _hit_at(ctx, lines.get(flag), f"TypeScript {flag} turned off")


def _ruff_ignores(data: object, top_level: bool) -> tuple[set[str], set[tuple[str, str]]]:
    tables = [_get(data, "tool", "ruff"), _get(data, "tool", "ruff", "lint")]
    if top_level:
        tables += [data, _get(data, "lint")]
    codes: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    for table in tables:
        if not isinstance(table, dict):
            continue
        for key in ("ignore", "extend-ignore"):
            value = table.get(key)
            if isinstance(value, list):
                codes.update(v for v in value if isinstance(v, str))
        for key in ("per-file-ignores", "extend-per-file-ignores"):
            value = table.get(key)
            if isinstance(value, dict):
                for pattern, items in value.items():
                    if isinstance(items, list):
                        pairs.update((pattern, v) for v in items if isinstance(v, str))
    return codes, pairs


def _mypy_toml(data: object) -> set[str]:
    mypy = _get(data, "tool", "mypy")
    found: set[str] = set()
    if not isinstance(mypy, dict):
        return found
    if mypy.get("ignore_errors") is True:
        found.add("*")
    overrides = mypy.get("overrides")
    if isinstance(overrides, list):
        for item in overrides:
            if isinstance(item, dict) and item.get("ignore_errors") is True:
                modules = item.get("module")
                names = modules if isinstance(modules, list) else [modules]
                found.update(str(m) for m in names)
    return found


def _toml_weakened(ctx: FileContext) -> Iterator[Hit]:
    data = ctx.toml
    if data is None:
        return
    old: object = ctx.old_toml if ctx.old_text is not None else {}
    if old is None:
        return  # the old side did not parse: nothing to compare with
    name = _basename(ctx.path)
    top = name != "pyproject.toml"
    codes, pairs = _ruff_ignores(data, top)
    old_codes, old_pairs = _ruff_ignores(old, top)
    by_line: dict[int, list[str]] = {}
    for code in sorted((codes - old_codes) | {c for _, c in pairs - old_pairs}):
        line = _added_line_with(ctx, (f'"{code}"', f"'{code}'"))
        by_line.setdefault(line or 0, []).append(code)
    for line, found in sorted(by_line.items()):
        yield from _hit_at(ctx, line, "ruff now ignores " + ", ".join(found[:10]))
    if name == "pyproject.toml":
        added = _mypy_toml(data) - _mypy_toml(old)
        if added:
            line = _added_line_with(ctx, ("ignore_errors",))
            message = "mypy ignore_errors turned on for " + ", ".join(sorted(added)[:10])
            yield from _hit_at(ctx, line, message)


def _ini_ignores(text: str | None) -> dict[str, int]:
    """``{mypy section: line}`` of the sections whose ``ignore_errors`` is true."""
    found: dict[str, int] = {}
    section = ""
    for number, line in enumerate(git_lines(text), start=1):
        m = _INI_SECTION.match(line)
        if m:
            section = m.group(1).strip()
            continue
        m = _INI_IGNORE.match(line)
        if m and section.startswith("mypy") and m.group(1).lower() in _TRUE:
            found[section] = number
    return found


def _eslint_off(data: object) -> set[str]:
    found: set[str] = set()
    blocks: list[object] = [data]
    overrides = _get(data, "overrides")
    if isinstance(overrides, list):
        blocks.extend(overrides)
    for block in blocks:
        rules = _get(block, "rules")
        if not isinstance(rules, dict):
            continue
        for name, value in rules.items():
            level = value[0] if isinstance(value, list) and value else value
            if level in ("off", 0, "0") and not isinstance(level, bool):
                found.add(str(name))
    return found


def _eslint_data(path: str, text: str | None) -> object:
    if not text:
        return None
    if not path.endswith((".yml", ".yaml")):
        data, error = parse_json(text, jsonc=True)
        if error is None:
            return data
        if path.endswith(".json"):
            return None
    result = yamlish.parse(text.removeprefix("\ufeff"))
    if result.errors or not result.documents:
        return None
    return yamlish.to_python(result.documents[0].root)


def _eslint_code_off(lines: tuple[str, ...], masked: tuple[str, ...]) -> set[str]:
    found: set[str] = set()
    for i, line in enumerate(lines):
        code = masked[i] if i < len(masked) else ""
        for m in _ESLINT_OFF.finditer(line[:4000]):
            if code[m.start() : m.end()].strip():  # blank in masked text: a comment
                found.add(m.group("name"))
    return found


def _eslint_weakened(ctx: FileContext, *, code: bool) -> Iterator[Hit]:
    if code:
        masked = git_lines(ctx.masked_code)
        old_off: set[str] = set()
        if ctx.old_text:
            old_spans = lexers.lex(ctx.old_text, ctx.language, path=ctx.old_path or ctx.path)
            old_masked = git_lines(lexers.mask(ctx.old_text, old_spans))
            old_off = _eslint_code_off(ctx.old_lines, old_masked)
        for number in sorted(ctx.added_lines):
            if number > len(ctx.lines) or number > len(masked):
                continue
            line = (ctx.lines[number - 1],)
            for name in sorted(_eslint_code_off(line, (masked[number - 1],)) - old_off):
                yield Hit(number, message=f"ESLint rule {name} turned off")
        return
    new = _eslint_data(ctx.path, ctx.new_text)
    if new is None:
        return
    old = _eslint_data(ctx.old_path or ctx.path, ctx.old_text)
    if ctx.old_text and old is None:
        return  # the old side did not parse: nothing to compare with
    for name in sorted(_eslint_off(new) - _eslint_off(old)):
        line = _added_line_with(ctx, (f'"{name}"', f"'{name}'", f"{name}:"))
        yield from _hit_at(ctx, line, f"ESLint rule {name} turned off")


@rule(
    id="hygiene/quality-gate-weakened",
    severity="warning",
    title="Lint or type check weakened",
    scope="file",
    rationale=(
        "Turning off strict type checking, ignoring lint codes or switching rules off lets a "
        "whole class of defects through for every later change, not just this one."
    ),
    hint="Fix the findings instead, or scope the exception to the lines or files that need it.",
    tags={"hygiene", "suppression"},
)
def quality_gate_weakened(ctx: FileContext) -> Iterator[Hit]:
    """A lint or type gate is switched off or widened by the change.

    - ``tsconfig*.json``: ``strict``, ``noImplicitAny`` or ``strictNullChecks``
      set to ``false`` (and not ``false`` before).
    - ruff (``pyproject.toml``, ``ruff.toml``, ``.ruff.toml``): a code new in
      ``ignore``/``extend-ignore`` or in ``per-file-ignores``.
    - ESLint (``.eslintrc*``, ``eslint.config.*``): a rule newly set to
      ``"off"`` or ``0``.
    - mypy (``mypy.ini``, ``.mypy.ini``, ``setup.cfg``, ``pyproject.toml``):
      ``ignore_errors`` newly true, globally or for a module.
    - MSBuild (``*.csproj``, ``*.props``, ``*.targets``, ``*.vbproj``,
      ``*.fsproj``): ``TreatWarningsAsErrors`` (and the MSBuild and code
      analysis variants) no longer true, codes new in ``NoWarn``,
      ``<Nullable>enable</Nullable>`` gone.
    - Compiler flags in build files (CMake, Make, Meson, autoconf, Bazel,
      Gradle, sbt, SwiftPM, ``.xcconfig``; comments skipped): fewer
      ``-Werror``, ``/WX``, ``-warnings-as-errors``, ``-Xfatal-warnings``,
      ``allWarningsAsErrors = true``, ``SWIFT_TREAT_WARNINGS_AS_ERRORS =
      YES``, ``CMAKE_COMPILE_WARNING_AS_ERROR ON`` or ``werror=true`` than
      before, or a new ``-Wno-error``/``/WX-``.
    - PHPStan (``phpstan.neon[.dist]``): ``level`` lowered or removed; Psalm
      (``psalm.xml[.dist]``): ``errorLevel`` raised.
    - RuboCop (``.rubocop.yml``): a cop newly ``Enabled: false``, or
      ``AllCops: DisabledByDefault: true``. SwiftLint (``.swiftlint.yml``): a
      rule new in ``disabled_rules``. Dart (``analysis_options.yaml``): an
      ``analyzer.errors`` code set to ``ignore``, a lint set to ``false``,
      ``strict-casts``/``strict-inference``/``strict-raw-types`` turned off.
    """
    if ctx.new_text is None or (not ctx.added_lines and not ctx.deletion_points):
        return
    name = _basename(ctx.path)
    if _TSCONFIG.fullmatch(name):
        yield from _ts_weakened(ctx)
    elif name in _RUFF_FILES:
        yield from _toml_weakened(ctx)
    elif name in _ESLINT_DATA or _ESLINT_CODE.fullmatch(name):
        yield from _eslint_weakened(ctx, code=bool(_ESLINT_CODE.fullmatch(name)))
    elif name in _MYPY_INI:
        old = _ini_ignores(ctx.old_text)
        for section, line in sorted(_ini_ignores(ctx.new_text).items()):
            if section not in old:
                yield Hit(line, message=f"mypy ignore_errors turned on in [{section}]")
    if _extension(name) in _MSBUILD_EXTENSIONS:
        yield from _msbuild_weakened(ctx)
    if _werror_file(name):
        yield from _werror_weakened(ctx)
    if name in _PHPSTAN_FILES:
        yield from _level_weakened(ctx, _PHPSTAN_LEVEL, "PHPStan level", lower_is_weaker=True)
    elif name in _PSALM_FILES:
        yield from _level_weakened(ctx, _PSALM_LEVEL, "Psalm errorLevel", lower_is_weaker=False)
    elif name in _RUBOCOP_FILES:
        yield from _yaml_weakened(ctx, _rubocop_off, "RuboCop cop {} disabled")
    elif name in _SWIFTLINT_FILES:
        yield from _yaml_weakened(ctx, _swiftlint_off, "SwiftLint rule {} disabled")
    elif name in _DART_ANALYSIS:
        yield from _yaml_weakened(ctx, _dart_off, "Dart analyzer {} turned off")


# --- Weakened gates of the 0.2.0 ecosystems ---------------------------------------------------

_MSBUILD_EXTENSIONS = frozenset({".csproj", ".vbproj", ".fsproj", ".props", ".targets"})
_WARN_AS_ERROR = re.compile(
    r"<(?P<k>TreatWarningsAsErrors|MSBuildTreatWarningsAsErrors|CodeAnalysisTreatWarningsAsErrors)"
    r"(?:[ \t][^>\n]{0,200})?>[ \t]{0,8}(?P<v>[^<\n]{0,40})<"
)
_NO_WARN = re.compile(r"<NoWarn(?:[ \t][^>\n]{0,200})?>(?P<v>[^<\n]{0,2000})</NoWarn>")
_NULLABLE = re.compile(r"<Nullable>[ \t]{0,8}(?P<v>\w{1,20})[ \t]{0,8}</Nullable>")
_XML_COMMENT = re.compile(r"<!--.{0,4000}?-->")


def _msbuild_values(text: str | None) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """``(warnings-as-errors keys set true, NoWarn codes, Nullable values)`` with lines."""
    strict: dict[str, int] = {}
    codes: dict[str, int] = {}
    nullable: dict[str, int] = {}
    for number, line in enumerate(git_lines(text), start=1):
        line = _XML_COMMENT.sub("", line[:4000])
        for m in _WARN_AS_ERROR.finditer(line):
            if m.group("v").strip().lower() == "true":
                strict.setdefault(m.group("k"), number)
        for m in _NO_WARN.finditer(line):
            for code in re.split(r"[;,\s]{1,8}", m.group("v")):
                if code and not code.startswith("$("):
                    codes.setdefault(code, number)
        for m in _NULLABLE.finditer(line):
            nullable.setdefault(m.group("v").lower(), number)
    return strict, codes, nullable


def _msbuild_weakened(ctx: FileContext) -> Iterator[Hit]:
    """``TreatWarningsAsErrors`` switched off, NoWarn codes added, nullable checks disabled."""
    if not ctx.old_text:
        return
    old_strict, old_codes, old_nullable = _msbuild_values(ctx.old_text)
    new_strict, new_codes, new_nullable = _msbuild_values(ctx.new_text)
    for key in sorted(set(old_strict) - set(new_strict)):
        line = _added_line_with(ctx, (key,))
        message = f"MSBuild {key} turned off"
        if line is not None:
            yield Hit(line, message=message)
        elif old_strict[key] in ctx.removed_lines:
            yield Hit(old_strict[key], side=Side.OLD, message=message)
    added = sorted(set(new_codes) - set(old_codes))
    if added:
        line = new_codes[added[0]]
        yield Hit(line, message="MSBuild NoWarn now ignores " + ", ".join(added[:10]))
    if "enable" in old_nullable and "enable" not in new_nullable:
        line = _added_line_with(ctx, ("<Nullable>",))
        message = "C# nullable reference type checks turned off"
        if line is not None:
            yield Hit(line, message=message)
        elif old_nullable["enable"] in ctx.removed_lines:
            yield Hit(old_nullable["enable"], side=Side.OLD, message=message)


_WERROR_NAMES = frozenset(
    {
        "CMakeLists.txt",
        "Makefile",
        "makefile",
        "GNUmakefile",
        "meson.build",
        "meson_options.txt",
        "configure.ac",
        "configure.in",
        ".bazelrc",
        "Package.swift",
        "build.sbt",
    }
)
_WERROR_SUFFIXES = (".cmake", ".mk", ".gradle", ".gradle.kts", ".xcconfig", ".sbt")
_STRICT_FLAGS = re.compile(
    r"(?<![\w-])(?P<k>-Werror|/WX|-warnings-as-errors|-Xfatal-warnings|-Wconf:any:e(?:rror)?"
    r"|-Werror-all)(?![\w=:-])"
    r"|(?P<b>allWarningsAsErrors|warningsAsErrors|(?:SWIFT|GCC)_TREAT_WARNINGS_AS_ERRORS"
    r"|CMAKE_COMPILE_WARNING_AS_ERROR|werror)\b[ \t]{0,4}(?:[=(]|\.set\(|[ \t])[ \t]{0,4}"
    r"(?P<v>true|YES|ON|1)\b"
)
_LOOSE_FLAGS = re.compile(r"(?<![\w-])(?P<k>-Wno-error|/WX-)(?![\w=-])")


def _werror_file(name: str) -> bool:
    return name in _WERROR_NAMES or name.endswith(_WERROR_SUFFIXES)


def _without_comments(text: str, name: str) -> tuple[str, ...]:
    """Lines of ``text`` with comments blanked and strings kept."""
    lines = git_lines(text)
    if name.endswith((".gradle", ".gradle.kts", ".sbt", "build.sbt", "Package.swift")):
        language = languages.language_of(name)
        spans = lexers.lex(text, language, path=name)
        chars = list(text)
        for span in lexers.flatten(spans)[1]:
            for i in range(span.start, span.end):
                if chars[i] != "\n":
                    chars[i] = " "
        return git_lines("".join(chars))
    marker = "//" if name.endswith(".xcconfig") else "#"
    out: list[str] = []
    for line in lines:
        cut = line.find(marker)
        if name in ("configure.ac", "configure.in") and line.lstrip().startswith("dnl"):
            cut = 0
        out.append(line if cut < 0 else line[:cut])
    return tuple(out)


def _flags(text: str | None, name: str, pattern: re.Pattern[str]) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    if not text:
        return found
    for number, line in enumerate(_without_comments(text, name), start=1):
        for m in pattern.finditer(line[:4000]):
            key = m.group("k") or m.group("b")
            found.setdefault(key, []).append(number)
    return found


def _werror_weakened(ctx: FileContext) -> Iterator[Hit]:
    """Warnings-as-errors flags removed or ``-Wno-error`` added in build files.

    One finding per new line; a flag removed from a line that now carries
    ``-Wno-error`` is reported once, at that line.
    """
    if not ctx.old_text:
        return
    name = _basename(ctx.path)
    old_name = _basename(ctx.old_path or ctx.path)
    hits: dict[tuple[str, int], str] = {}
    old_loose = _flags(ctx.old_text, old_name, _LOOSE_FLAGS)
    for key, lines in sorted(_flags(ctx.new_text, name, _LOOSE_FLAGS).items()):
        if len(lines) > len(old_loose.get(key, [])):
            line = next((n for n in lines if n in ctx.added_lines), None)
            if line is not None:
                hits.setdefault(("new", line), f"Warnings-as-errors switched off with {key}")
    old = _flags(ctx.old_text, old_name, _STRICT_FLAGS)
    new = _flags(ctx.new_text, name, _STRICT_FLAGS)
    for key in sorted(old):
        if len(old[key]) <= len(new.get(key, [])):
            continue
        message = f"Warnings-as-errors setting {key} removed or turned off"
        line = _added_line_with(ctx, (key,))
        removed = [n for n in old[key] if n in ctx.removed_lines]
        if line is not None:
            hits.setdefault(("new", line), message)
        elif removed and not hits:
            hits.setdefault(("old", removed[0]), message)
    for (side, line), message in sorted(hits.items()):
        yield Hit(line, side=Side.OLD if side == "old" else Side.NEW, message=message)


_PHPSTAN_FILES = frozenset({"phpstan.neon", "phpstan.neon.dist", "phpstan.dist.neon"})
_PSALM_FILES = frozenset({"psalm.xml", "psalm.xml.dist", "psalm.dist.xml"})
_PHPSTAN_LEVEL = re.compile(r"^[ \t]{1,40}level[ \t]{0,4}:[ \t]{0,4}(?P<v>\d{1,2}|max)\b")
_PSALM_LEVEL = re.compile(r"(?<![\w-])errorLevel[ \t]{0,4}=[ \t]{0,4}[\"'](?P<v>\d{1,2})[\"']")
_MAX_LEVEL = 10.0


def _level(text: str | None, pattern: re.Pattern[str]) -> tuple[float, int] | None:
    for number, line in enumerate(git_lines(text), start=1):
        if line.lstrip().startswith("#"):
            continue
        m = pattern.search(line[:4000])
        if m:
            value = m.group("v")
            return (_MAX_LEVEL if value == "max" else float(value)), number
    return None


def _level_weakened(
    ctx: FileContext, pattern: re.Pattern[str], what: str, *, lower_is_weaker: bool
) -> Iterator[Hit]:
    before = _level(ctx.old_text, pattern)
    if before is None:
        return
    after = _level(ctx.new_text, pattern)
    if after is None:
        if before[1] in ctx.removed_lines:
            yield Hit(before[1], side=Side.OLD, message=f"{what} removed")
        return
    weaker = after[0] < before[0] if lower_is_weaker else after[0] > before[0]
    if weaker:
        old, new = (int(v) for v in (before[0], after[0]))
        yield Hit(
            after[1],
            message=f"{what} lowered from {old} to {new}"
            if lower_is_weaker
            else f"{what} raised from {old} to {new}",
        )


_RUBOCOP_FILES = frozenset({".rubocop.yml", ".rubocop.yaml"})
_SWIFTLINT_FILES = frozenset({".swiftlint.yml", ".swiftlint.yaml"})
_DART_ANALYSIS = frozenset({"analysis_options.yaml", "analysis_options.yml"})
_STRICT_DART = ("strict-casts", "strict-inference", "strict-raw-types")


def _yaml_root(ctx: FileContext, *, old: bool) -> object:
    result = ctx.old_yaml if old else ctx.yaml
    if result is None or not result.ok or not result.documents:
        return None
    return yamlish.to_python(result.documents[0].root)


def _yaml_bool(value: object) -> bool | None:
    """A YAML 1.2 core boolean (``yamlish`` keeps scalars as strings)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return {"true": True, "false": False}.get(value.strip().lower())
    return None


def _rubocop_off(data: object) -> dict[str, tuple[str, ...]]:
    """``{cop: needles}`` of cops (and ``AllCops.DisabledByDefault``) switched off."""
    found: dict[str, tuple[str, ...]] = {}
    if not isinstance(data, dict):
        return found
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        if key == "AllCops" and _yaml_bool(value.get("DisabledByDefault")) is True:
            found["AllCops.DisabledByDefault"] = ("DisabledByDefault",)
        elif "/" in str(key) and _yaml_bool(value.get("Enabled")) is False:
            found[str(key)] = (f"{key}:",)
    return found


def _swiftlint_off(data: object) -> dict[str, tuple[str, ...]]:
    rules = _get(data, "disabled_rules")
    if not isinstance(rules, list):
        return {}
    return {str(r): (str(r),) for r in rules if isinstance(r, str)}


def _dart_off(data: object) -> dict[str, tuple[str, ...]]:
    found: dict[str, tuple[str, ...]] = {}
    errors = _get(data, "analyzer", "errors")
    if isinstance(errors, dict):
        for code, level in errors.items():
            if level == "ignore":
                found[f"error {code}"] = (f"{code}:",)
    rules = _get(data, "linter", "rules")
    if isinstance(rules, dict):
        for name, value in rules.items():
            if _yaml_bool(value) is False:
                found[f"lint {name}"] = (f"{name}:",)
    language = _get(data, "analyzer", "language")
    if isinstance(language, dict):
        for key in _STRICT_DART:
            if _yaml_bool(language.get(key)) is False:
                found[key] = (f"{key}:",)
    return found


def _strict_dart(data: object) -> set[str]:
    language = _get(data, "analyzer", "language")
    if not isinstance(language, dict):
        return set()
    return {k for k in _STRICT_DART if _yaml_bool(language.get(k)) is True}


def _yaml_weakened(
    ctx: FileContext, off: Callable[[object], dict[str, tuple[str, ...]]], message: str
) -> Iterator[Hit]:
    """Entries ``off`` reports on the new side and not on the old one."""
    new = _yaml_root(ctx, old=False)
    if new is None:
        return
    old = _yaml_root(ctx, old=True) if ctx.old_text else {}
    if ctx.old_text and old is None:
        return  # the old side did not parse: nothing to compare with
    before = off(old)
    for name, needles in sorted(off(new).items()):
        if name in before:
            continue
        line = _added_line_with(ctx, needles)
        if line is not None:
            yield Hit(line, message=message.format(name))
    if off is _dart_off:
        for key in sorted(_strict_dart(old) - _strict_dart(new)):
            if key in off(new):
                continue  # reported above as turned off
            line = _removed_line_with(ctx, (f"{key}:",))
            if line is not None:
                yield Hit(line, side=Side.OLD, message=f"Dart analyzer {key} removed")


# --- Generated and minified files ----------------------------------------------------------

_GENERATED_MARKER = re.compile(r"(?<![\w-])@generated\b|\bDO NOT EDIT\b")


@rule(
    id="hygiene/generated-file-edited",
    severity="warning",
    title="Generated file edited",
    classes=_ALL_CLASSES - {"vendored"},
    scope="file",
    rationale=(
        "Generated files are overwritten the next time the generator runs, so a hand edit "
        "is lost; and a file that declares itself generated tends to be skipped in review."
    ),
    hint=(
        "Change the generator or its input and regenerate; list generated paths in the "
        "trusted config."
    ),
    tags={"hygiene", "generated"},
)
def generated_file_edited(ctx: FileContext) -> Iterator[Hit]:
    """An edit to a ``generated``-class file, or an ``@generated``/``DO NOT EDIT`` marker added.

    The marker counts in a comment on an added line of a file whose old side
    had no marker (new files included). Adding a whole generated-class file
    is not an edit. Vendored code is left alone.
    """
    if ctx.new_text is None:
        return
    if ctx.file_class == "generated":
        if ctx.change.status is not FileStatus.ADDED and (ctx.added_lines or ctx.deletion_points):
            hit = _whole_file(ctx, "Generated file edited by hand")
            if hit is not None:
                yield hit
        return
    if ctx.old_text and _GENERATED_MARKER.search(ctx.old_text):
        return
    for _, number, part in _comment_lines(ctx):
        if number in ctx.added_lines and _GENERATED_MARKER.search(part[:4000]):
            yield Hit(number, message="File marked as generated")
            return


_MINIFIED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs", ".min.css")
_MINIFIED_LINE = 2000


def _looks_minified(ctx: FileContext) -> bool:
    lines = ctx.lines
    for number in ctx.added_lines:
        if number <= len(lines) and len(lines[number - 1]) > _MINIFIED_LINE:
            sample = lines[number - 1][:20000]
            spaces = sample.count(" ") + sample.count("\t")
            if spaces * 20 < len(sample):
                return True
    return False


@rule(
    id="hygiene/minified-file",
    severity="warning",
    title="Minified file changed",
    classes={"minified", "source", "text"},
    scope="file",
    rationale=(
        "Minified code cannot be reviewed: what it does, and whether it matches its source, "
        "is hidden in long unreadable lines."
    ),
    hint="Commit the source and build the minified file in CI, or vendor a pinned release.",
    tags={"hygiene", "generated"},
)
def minified_file(ctx: FileContext) -> Iterator[Hit]:
    """A ``*.min.js``/``*.min.css`` file added or changed, or JavaScript that looks minified.

    Looks minified: an added line over 2,000 characters of which under 5%
    are spaces or tabs.
    """
    if ctx.new_text is None or (not ctx.added_lines and not ctx.deletion_points):
        return
    if ctx.file_class == "minified" or ctx.path.endswith(_MINIFIED_SUFFIXES):
        message = "Minified file changed"
    elif ctx.language == "javascript" and ctx.file_class == "source" and _looks_minified(ctx):
        message = "Code looks minified"
    else:
        return
    hit = _whole_file(ctx, message)
    if hit is not None:
        yield hit


# --- Binary files --------------------------------------------------------------------------

_NATIVE = frozenset({".so", ".dylib", ".dll", ".exe", ".wasm", ".o", ".a"})
_ARCHIVE = frozenset({".zip", ".jar", ".whl", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".zst"})
_VERSIONED_SO = re.compile(r".{1,200}\.so(?:\.\d{1,6}){1,4}")


def _binary_tier(ctx: FileContext, path: str | None = None) -> tuple[Severity, str] | None:
    """Severity and message for the binary at ``path`` (default: its new path)."""
    if ctx.kind is FileKind.LFS_POINTER:
        return Severity.NOTE, "Content stored in Git LFS was not reviewed"
    path = ctx.path if path is None else path
    name = _basename(path)
    ext = _extension(name)
    if ctx.change.new_mode == _EXECUTABLE or ext in _NATIVE or _VERSIONED_SO.fullmatch(name):
        return Severity.ERROR, "Native executable or library was not reviewed"
    if ext in _ARCHIVE:
        return Severity.WARNING, "Archive was not reviewed"
    if (
        FLAG_MODE_CHANGE not in ctx.flags
        and any(f.startswith(FLAG_IMAGE_PREFIX) for f in ctx.flags)
        and images.has_image_name(path)
    ):
        return None  # an image intake recognized, under an image name: benign
    return Severity.NOTE, "Binary file was not reviewed"


def _tier_rank(tier: tuple[Severity, str] | None) -> int:
    return -1 if tier is None else tier[0].rank


@rule(
    id="hygiene/binary-file",
    severity="error",
    title="Binary file added or changed",
    classes=_ALL_CLASSES,
    scope="file",
    kinds=(FileKind.BINARY, FileKind.LFS_POINTER),
    rationale=(
        "Binary content cannot be reviewed as text. Native executables and libraries run "
        "with the project's privileges and are the classic place to hide a backdoor; "
        "archives hide arbitrary files."
    ),
    hint=(
        "Build binaries from source in CI or download them pinned by checksum; keep "
        "archives out of the repository."
    ),
    tags={"hygiene", "supply-chain"},
)
def binary_file(ctx: FileContext) -> Iterator[Hit]:
    """A binary or Git LFS pointer added, changed or moved with changes.

    ``error`` for native code (the executable bit, ``.so``/``.dylib``/
    ``.dll``/``.exe``/``.wasm``/``.o``/``.a``, versioned ``.so.N``),
    ``warning`` for archives (``.zip``/``.jar``/``.whl``/``.tar``/``.gz``/
    ``.tgz``/``.7z``/``.rar``/``.xz``/``.zst``), ``note`` for every other
    binary and for LFS pointers. Images intake recognized by their magic bytes,
    under an image file name (``codeveto.images``) and not executable, are
    benign and silent: a GIF header in front of a ``.jsp`` page is not. So
    are deletions, and pure renames unless the new name makes the file more
    severe than the old one did (``logo.png`` to ``logo.jsp``, ``blob.bin``
    to ``libx.so``). Handling these kinds makes binaries count as reviewed,
    in every class.
    """
    change = ctx.change
    if change.status is FileStatus.DELETED:
        return
    tier = _binary_tier(ctx)
    if (
        change.status is FileStatus.RENAMED
        and change.similarity == 100
        and change.old_mode == change.new_mode
        and (
            change.old_path is None
            or _tier_rank(tier) <= _tier_rank(_binary_tier(ctx, change.old_path))
        )
    ):
        return
    if tier is not None:
        severity, message = tier
        yield Hit(None, message=message, severity=None if severity is Severity.ERROR else severity)


# --- TODOs and commented-out code ----------------------------------------------------------

_TODO = re.compile(r"(?<![\w-])(?:TODO|FIXME|XXX|HACK)(?![\w-])")


@rule(
    id="hygiene/todo-added",
    severity="note",
    title="TODO added",
    scope="line",
    rationale="A new TODO or FIXME marks work the change leaves unfinished.",
    hint="Finish it, or link the TODO to a tracked issue.",
    tags={"hygiene"},
)
def todo_added(ctx: FileContext) -> Iterator[Hit]:
    """A ``TODO``, ``FIXME``, ``XXX`` or ``HACK`` word in a comment on a changed line."""
    if not ctx.added_lines:
        return
    for _, number, part in _comment_lines(ctx):
        if number not in ctx.added_lines:
            continue
        m = _TODO.search(part[:4000])
        if m:
            yield Hit(number, evidence=" ".join(part[m.start() : m.start() + 200].split()))


_C_COMMENT_LANGUAGES = frozenset(
    {"c", "cpp", "objc", "csharp", "scala", "groovy", "swift", "dart", "php", "perl", "hcl"}
)
_SCRIPT_COMMENT_LANGUAGES = frozenset({"ruby", "lua", "r", "elixir", "powershell"})
_CODE_COMMENT_LANGUAGES = (
    frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
    | _C_COMMENT_LANGUAGES
    | _SCRIPT_COMMENT_LANGUAGES
)
# Comment contents that start a documentation line, not code: roxygen (#'), LuaLS (---),
# Perl::Critic and comment banners (##), Ruby rdoc directives (#:), PowerShell help (.X).
_DOC_STARTS: dict[str, tuple[str, ...]] = {
    "r": ("'",),
    "lua": ("-",),
    "perl": ("#",),
    "ruby": (":", "#"),
    "powershell": (".",),
    "elixir": ("#",),
    "hcl": ("#",),
    "php": ("#",),
}
_SCRIPT_KEYWORD = re.compile(
    r"(?:def|defp|defmodule|defstruct|end|elsif|elseif|else|unless|if|local|function|return"
    r"|require|import|alias|use|case|when|while|until|for|foreach|param|repeat|fn|library"
    r"|puts|raise|yield|begin|rescue|ensure|class|module|break|next|throw)\b"
)
_SCRIPT_ASSIGN = re.compile(
    r"^[@$]{0,2}[A-Za-z_][\w.:\[\]'\"$]{0,80}[ \t]{0,4}(?:=|<-|\+=|-=|\|\|=|:=)[ \t]{0,4}[^\s=]"
)
_SCRIPT_OPEN = re.compile(
    r"(?:\{|\bdo(?:[ \t]{0,4}\|[^|\n]{0,200}\|)?|\bthen|\bfunction[ \t]{0,4}\([^)\n]{0,200}\)"
    r"|->)$"
)
_CMDLET = re.compile(r"[A-Z][a-z]{1,20}-[A-Z]\w{1,60}\b")
_C_HARD_END = (";", "{", "}")
_C_SOFT_END = (")", ",", "(", "[", "]", "=>", "&&", "||")
_C_KEYWORD = re.compile(
    r"(?:return|if|for|while|else|var|let|const|val|func|fn|defer|break|continue|throw)\b"
)
_PROSE = re.compile(r"[A-Za-z]{2,40}(?: [A-Za-z]{2,40}){4}")
_RUN_LIMIT = 64


def _line_comment_runs(ctx: FileContext) -> Iterator[list[tuple[int, str]]]:
    """Runs of three or more consecutive whole-line line comments: ``(line, content)``."""
    text = ctx.new_text or ""
    index = ctx.line_index
    run: list[tuple[int, str]] = []
    for span in ctx.comments():
        if span.kind != "line":
            continue
        line = index.line_of(span.start)
        if text[index.line_start(line) : span.start].strip():
            continue  # code before the comment on its line
        if run and (run[-1][0] != line - 1 or len(run) >= _RUN_LIMIT):
            if len(run) >= 3:
                yield run
            run = []
        content = text[span.content_start : span.content_end]
        run.append((line, content.removeprefix(" ")))
    if len(run) >= 3:
        yield run


def _python_code(body: str) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(textwrap.dedent(body))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not tree.body:
        return False
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, (ast.Name, ast.Constant)):
            return False
        if isinstance(node, ast.AnnAssign) and node.value is None:
            return False
    return True


def _c_code(lines: list[str]) -> bool:
    hard = False
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if _PROSE.search(line) or ". " in line:
            return False
        if line.endswith(_C_HARD_END) or line.startswith("}"):
            hard = True
        elif not (
            (line.endswith(_C_SOFT_END) and "(" in line) or " = " in line or _C_KEYWORD.match(line)
        ):
            return False
    return hard


def _script_code(lines: list[str], language: str) -> bool:
    """Do ``lines`` (Ruby, Lua, R, Elixir, PowerShell) read as code?

    Every line must start with a keyword, assign, call (``name(...)``), open
    or close a block (``do``, ``then``, ``function()``, ``{``, ``}``,
    ``end``), continue a pipeline, or (PowerShell) start with a variable or
    cmdlet; at least one must assign or open or close a block; and none may
    read as a sentence.
    """
    hard = False
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if _PROSE.search(line) or ". " in line or line.endswith((":", ".")):
            return False
        closes = line.startswith("}") or line == "end"
        if closes or _SCRIPT_ASSIGN.match(line) or _SCRIPT_OPEN.search(line):
            hard = True
        elif not (
            _SCRIPT_KEYWORD.match(line)
            or (line.endswith((")", "]", ",")) and "(" in line)
            or line.startswith(("|>", "%>%", "|"))
            or (language == "powershell" and (line.startswith("$") or _CMDLET.match(line)))
        ):
            return False
    return hard


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _doc_example(contents: list[str], lo: int, hi: int) -> bool:
    """Is ``contents[lo:hi]`` an example indented under prose (rdoc, YARD, Javadoc style)?

    The example lines are all indented by two or more spaces, and either
    deeper than the prose lines around them or part of a run that is
    indented throughout (the middle of a long example).
    """
    inner = [_indent_of(c) for c in contents[lo:hi] if c.strip()]
    outer = [_indent_of(c) for c in contents[:lo] + contents[hi:] if c.strip()]
    if not inner or min(inner) < 2:
        return False
    return not outer or min(outer) >= 2 or min(inner) > min(outer)


_TRIM = 3
"""Prose lines at either end of a run that are tried without (a heading, a TODO)."""


def _reads_as_code(part: list[str], language: str) -> bool:
    if language == "python":
        return _python_code("\n".join(part))
    if language in _SCRIPT_COMMENT_LANGUAGES:
        return _script_code(part, language)
    return _c_code(part)


def _code_window(contents: list[str], language: str) -> tuple[int, int] | None:
    """The widest ``[lo, hi)`` slice of three or more lines that reads as code."""
    size = len(contents)
    for trim in range(min(2 * _TRIM, size - 3) + 1):
        for lo in range(min(trim, _TRIM) + 1):
            hi = size - (trim - lo)
            if trim - lo > _TRIM or hi - lo < 3:
                continue
            if _reads_as_code(contents[lo:hi], language):
                return lo, hi
    return None


@rule(
    id="hygiene/commented-out-code",
    severity="note",
    title="Commented-out code added",
    languages=_CODE_COMMENT_LANGUAGES,
    scope="line",
    rationale=(
        "Commented-out code rots: nobody knows whether it should come back, and version "
        "control already keeps the old code."
    ),
    hint="Delete it; Git history keeps it if it is ever needed again.",
    tags={"hygiene"},
)
def commented_out_code(ctx: FileContext) -> Iterator[Hit]:
    """Three or more consecutive whole-line comments that read as code.

    Python: the uncommented lines parse as statements (not bare names,
    constants or ``Name: text`` annotations, which prose produces). C family:
    every line ends like a statement, holds an assignment or starts with a
    keyword such as ``return``, at least one ends with ``;``, ``{`` or ``}``,
    and none reads as a sentence. Up to three prose lines at either end of a
    run (a heading, a TODO) are left out of it. Doc comments (``///``,
    ``/** */``), doctests and fenced examples never count.

    The 0.2.0 languages: C, C++, Objective-C, C#, Scala, Groovy, Swift,
    Dart, PHP, Perl and HCL use the C-family test (``#`` comments too where
    the language has them); Ruby, Lua, R, Elixir and PowerShell, whose
    statements end without ``;``, use a script test (see
    :func:`_script_code`). Roxygen ``#'``, LuaLS ``---``, Perl ``##``, rdoc
    ``#:`` and PowerShell ``.HELP`` lines are documentation, and in the
    script languages so is an example indented under a prose line of the
    same comment (rdoc and YARD style).
    """
    if not ctx.added_lines:
        return
    language = ctx.language
    doc_starts = (">>>", "```", "/", "!", *_DOC_STARTS.get(language, ()))
    for run in _line_comment_runs(ctx):
        numbers = [n for n, _ in run]
        if not any(n in ctx.added_lines for n in numbers):
            continue
        contents = [c for _, c in run]
        if any(c.lstrip().startswith(doc_starts) for c in contents):
            continue
        found = _code_window(contents, language)
        if found is not None:
            lo, hi = found
            if language in _SCRIPT_COMMENT_LANGUAGES and _doc_example(contents, lo, hi):
                continue
            if any(n in ctx.added_lines for n in numbers[lo:hi]):
                evidence = " ".join(" ".join(contents[lo:hi]).split())[:300]
                yield Hit(numbers[lo], end_line=numbers[hi - 1], evidence=evidence)


# --- Executable bit ------------------------------------------------------------------------

_SCRIPT_EXTENSIONS = frozenset(
    {
        ".sh", ".bash", ".zsh", ".ksh", ".fish", ".bats", ".command", ".py", ".pyw", ".pl",
        ".pm", ".rb", ".php", ".js", ".mjs", ".cjs", ".ts", ".lua", ".tcl", ".ps1", ".awk",
        ".r", ".jl", ".groovy", ".swift", ".exs", ".escript", ".nu",
    }
)  # fmt: skip


@rule(
    id="hygiene/executable-bit",
    severity="note",
    title="Executable bit set on a non-script",
    scope="file",
    rationale=(
        "A file without a shebang that is not a script cannot be run directly; the "
        "executable bit is usually an accident (a copy from a FAT drive or a Windows tool)."
    ),
    hint="Remove it with git update-index --chmod=-x <path>, or add a shebang.",
    tags={"hygiene"},
)
def executable_bit(ctx: FileContext) -> Iterator[Hit]:
    """A text file's mode changed from 100644 to 100755, with no shebang and no script extension."""
    change = ctx.change
    if (
        FLAG_MODE_CHANGE not in ctx.flags
        or change.old_mode != _REGULAR
        or change.new_mode != _EXECUTABLE
        or ctx.new_text is None
    ):
        return
    if ctx.new_text.removeprefix("\ufeff").startswith("#!"):
        return
    if _extension(_basename(ctx.path)) in _SCRIPT_EXTENSIONS:
        return
    yield Hit(None, message="Executable bit set on a file without a shebang")
