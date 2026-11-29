"""Frozen public rule API (SPEC 5.3).

Rules are pure functions decorated with :func:`rule` that yield :class:`Hit`
values. ``line`` and ``file`` scope rules take a :class:`FileContext` and leave
``Hit.path`` ``None``; the engine fills it in. ``change`` scope rules take a
:class:`ChangeContext` and set ``Hit.path`` to the changed file each hit is
about.

Line numbers are 1-based and follow Git (:func:`codeveto.model.git_lines`).
Columns are 1-based too. A ``Hit.redact`` span is ``(line, start_col,
end_col)`` on ``Hit.side``: ``end_col`` is exclusive and ``None`` means to the
end of the line, so a multi-line secret redacts each of its lines.

A rule that cannot fully check a file raises :class:`PartialCoverage`; the
engine keeps the hits yielded before it and marks the file ``partial``.
Line regexes see at most :data:`MAX_LINE_CHARS` characters at a time:
:meth:`FileContext.changed_lines` hands a longer line over as overlapping
windows (:class:`LineText` carries each window's offset in the real line).
"""

from __future__ import annotations

import ast
import re
import tomllib
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import cached_property
from types import MappingProxyType
from typing import Literal, TypeVar

from codeveto import embedded as _embedded
from codeveto import jsonsafe as _jsonsafe
from codeveto import languages as _languages
from codeveto import lexers as _lexers
from codeveto import statements as _statements
from codeveto import yamlish as _yamlish
from codeveto import yamltemplate as _yamltemplate
from codeveto.embedded import Embedded
from codeveto.lexers import CommentSpan, LexResult, LineIndex, StringSpan
from codeveto.model import (
    Changeset,
    FileChange,
    FileKind,
    Side,
    deletion_points,
    git_lines,
)
from codeveto.statements import Statement
from codeveto.yamlish import YamlError, YamlResult

__all__ = [
    "LINE_WINDOW_OVERLAP",
    "MAX_LINE_CHARS",
    "NON_WAIVABLE_RULES",
    "REGISTRY",
    "Change",
    "ChangeContext",
    "ChangeRule",
    "Example",
    "ExpectEntry",
    "FileContext",
    "FileRule",
    "Hit",
    "LineText",
    "PartialCoverage",
    "RedactSpan",
    "Registry",
    "Rule",
    "RuleMeta",
    "Scope",
    "Severity",
    "bad",
    "good",
    "line_windows",
    "rule",
]

RULE_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*")

MAX_LINE_CHARS = 4000
"""Longest text handed to line regexes at once (SPEC 5.3); longer lines come as windows."""

LINE_WINDOW_OVERLAP = MAX_LINE_CHARS // 2
"""Characters two consecutive windows of a long line share (SPEC 5.3).

Half a window, so every stretch shorter than this lies whole in some window
and touches none of that window's cut edges (its edges inside the line): a
match up to that length, lookarounds included, is found wherever a long line
holds it, as it is on a short line. With a 256-character overlap a longer
match that straddled a window edge (a URL with credentials, a JWT, a quoted
secret) was seen by no window. Each character is scanned about twice.
"""


class LineText(str):
    """One changed line, or one window of a line over :data:`MAX_LINE_CHARS`.

    It is the text itself (a ``str``) plus where it sits in the real line:
    ``offset`` is the 0-based index of its first character there and
    ``line_length`` the real line's length. Report columns with
    :meth:`column`; check :attr:`at_line_start` / :attr:`at_line_end` before
    treating the window's ends as the line's (``^``, ``$``, ``startswith``).
    """

    offset: int
    line_length: int

    def __new__(cls, text: str, offset: int = 0, line_length: int | None = None) -> LineText:
        value = super().__new__(cls, text)
        value.offset = offset
        value.line_length = len(text) + offset if line_length is None else line_length
        return value

    def column(self, index: int) -> int:
        """1-based column in the real line of ``self[index]``."""
        return self.offset + index + 1

    @property
    def at_line_start(self) -> bool:
        return self.offset == 0

    @property
    def at_line_end(self) -> bool:
        return self.offset + len(self) == self.line_length


def line_windows(text: str) -> Iterator[LineText]:
    """``text`` whole, or as overlapping :data:`MAX_LINE_CHARS` windows when longer.

    Consecutive windows share :data:`LINE_WINDOW_OVERLAP` characters (see
    there for what that guarantees).
    """
    size = len(text)
    if size <= MAX_LINE_CHARS:
        yield LineText(text, 0, size)
        return
    step = MAX_LINE_CHARS - LINE_WINDOW_OVERLAP
    start = 0
    while True:
        yield LineText(text[start : start + MAX_LINE_CHARS], start, size)
        if start + MAX_LINE_CHARS >= size:
            return
        start += step


NON_WAIVABLE_RULES: frozenset[str] = frozenset(
    {
        "agent/reviewer-config-weakened",
        "agent/reviewer-directive",
        "agent/hidden-unicode",
        "agent/suppression-added",
        "agent/codeveto-workflow-changed",
        "secrets/private-key",
    }
)
"""Rules repository config cannot disable or downgrade (SPEC 6.3).

The ``@rule`` decorator marks these IDs ``non_waivable`` whatever the
decorator call says.
"""


class PartialCoverage(Exception):
    """Raised by a rule that could not fully check its file.

    ``reason`` must be a fixed text written by the rule author (never text
    taken from the reviewed file); the engine shows it as the coverage reason
    and keeps the hits the rule yielded before raising.
    """

    def __init__(self, reason: str) -> None:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("PartialCoverage needs a non-empty reason")
        super().__init__(reason)
        self.reason = reason


# --- Severity and scope ----------------------------------------------------


class Severity(StrEnum):
    """Finding severity; orders by rank (``note < warning < error``).

    ``<``, ``<=``, ``>`` and ``>=`` accept only other ``Severity`` values and
    raise ``TypeError`` for anything else, plain strings included, so a lexical
    string comparison can never pass for a rank comparison. Equality is the
    string's: ``Severity.ERROR == "error"``.
    """

    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]

    def _rank_of(self, other: object, op: str) -> int:
        # Raise rather than return NotImplemented: Severity is a str, so the
        # fallback would be str's lexical comparison ("error" < "note").
        if not isinstance(other, Severity):
            raise TypeError(
                f"'{op}' is only defined between Severity values, not with {type(other).__name__}"
            )
        return other.rank

    def __lt__(self, other: object) -> bool:
        return self.rank < self._rank_of(other, "<")

    def __le__(self, other: object) -> bool:
        return self.rank <= self._rank_of(other, "<=")

    def __gt__(self, other: object) -> bool:
        return self.rank > self._rank_of(other, ">")

    def __ge__(self, other: object) -> bool:
        return self.rank >= self._rank_of(other, ">=")


_SEVERITY_RANK: dict[str, int] = {"note": 0, "warning": 1, "error": 2}


class Scope(StrEnum):
    """What a rule looks at: one file's lines, one file as a whole, or the change."""

    LINE = "line"
    FILE = "file"
    CHANGE = "change"


# --- Hit ---------------------------------------------------------------------


RedactSpan = tuple[int, int, int | None]
"""``(line, start_col, end_col)``: 1-based, ``end_col`` exclusive or ``None``."""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _optional_positive(name: str, value: object) -> None:
    if value is None:
        return
    if not _is_int(value):
        raise TypeError(f"Hit.{name} must be None or an int, got {value!r}")
    if value < 1:  # type: ignore[operator]
        raise ValueError(f"Hit.{name} must be None or >= 1, got {value!r}")


def _optional_text(name: str, value: object) -> None:
    if value is not None and not isinstance(value, str):
        raise TypeError(f"Hit.{name} must be None or a str, got {type(value).__name__}")


def _redact_spans(value: object) -> tuple[RedactSpan, ...]:
    # Lists are accepted and frozen into tuples so a Hit stays hashable;
    # any other container is a mistake worth surfacing at the rule.
    if not isinstance(value, (tuple, list)):
        raise TypeError(f"Hit.redact must be a tuple of spans, got {type(value).__name__}")
    spans: list[RedactSpan] = []
    for span in value:
        if not isinstance(span, (tuple, list)):
            raise TypeError(f"Hit.redact span must be a tuple, got {span!r}")
        if len(span) != 3:
            raise ValueError(f"Hit.redact span must be (line, start_col, end_col), got {span!r}")
        line, start, end = span
        if not _is_int(line) or not _is_int(start) or not (end is None or _is_int(end)):
            raise TypeError(f"Hit.redact span needs ints (end_col may be None), got {span!r}")
        if line < 1 or start < 1 or (end is not None and end <= start):
            raise ValueError(
                f"Hit.redact span needs line >= 1, start_col >= 1, end_col > start_col, "
                f"got {span!r}"
            )
        spans.append((line, start, end))
    return tuple(spans)


@dataclass(frozen=True, slots=True)
class Hit:
    """One finding location reported by a rule.

    ``line..end_line`` is the span; the engine anchors it to the first changed
    line inside. ``line=None`` is a file-level hit (``file`` scope only).
    ``path`` is set only by ``change`` scope rules and must name a file in the
    changeset. ``severity`` (a :class:`Severity` or its string value) lowers
    this hit below the rule's metadata severity, which is its maximum; the
    engine treats a hit above that maximum as a rule error. A wrong type
    raises ``TypeError``, a wrong value ``ValueError``.
    """

    line: int | None
    end_line: int | None = None
    column: int | None = None
    side: Side = Side.NEW
    message: str | None = None
    evidence: str | None = None
    redact: tuple[RedactSpan, ...] = ()
    path: str | None = None
    severity: Severity | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "side", Side(self.side))
        if self.severity is not None:
            if not isinstance(self.severity, str):
                raise TypeError("Hit.severity must be None, a Severity or its string value")
            object.__setattr__(self, "severity", Severity(self.severity))
        _optional_positive("line", self.line)
        _optional_positive("end_line", self.end_line)
        _optional_positive("column", self.column)
        if self.line is None and (self.end_line is not None or self.column is not None):
            raise ValueError("a file-level Hit (line=None) has no end_line or column")
        if self.end_line is not None and self.line is not None and self.end_line < self.line:
            raise ValueError("Hit.end_line must be >= Hit.line")
        _optional_text("message", self.message)
        _optional_text("evidence", self.evidence)
        _optional_text("path", self.path)
        if self.path == "":
            raise ValueError("Hit.path must be None or a non-empty path")
        object.__setattr__(self, "redact", _redact_spans(self.redact))


# --- Contexts ----------------------------------------------------------------

_T = TypeVar("_T")

ParseError = ValueError | SyntaxError | RecursionError | MemoryError
"""What a failed ``json``/``toml``/``python_ast`` parse keeps as its error.

``MemoryError`` is CPython's "parser stack overflowed" for hostile nesting.
"""


def _parse(text: str | None, parser: Callable[[str], _T]) -> tuple[_T | None, ParseError | None]:
    # Never raises for bad input, so the cached_property callers cache failures too.
    if text is None:
        return None, None
    # One leading byte order mark is not content (SPEC 5.5); line numbers stay.
    text = text.removeprefix("\ufeff")
    try:
        return parser(text), None
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return None, exc


def _python_parser(filename: str) -> Callable[[str], ast.Module]:
    def parse(text: str) -> ast.Module:
        # As in legacy: compile-time warnings about the reviewed code (invalid
        # escapes and the like) must neither become errors under -W error nor
        # write untrusted source text to stderr.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            return ast.parse(text, filename=filename)

    return parse


class FileContext:
    """Read-only view of one changed file handed to ``line`` and ``file`` rules."""

    def __init__(
        self, change: FileChange, language: str, file_class: str, changeset: Changeset
    ) -> None:
        self._change = change
        self._language = language
        self._file_class = file_class
        self._changeset = changeset
        self._memo: dict[Callable[[FileContext], object], object] = {}

    def memo(self, build: Callable[[FileContext], _T]) -> _T:
        """``build(self)``, computed on first use and kept for this file's later calls.

        For derived data several rules share (one AST walk, an import table):
        ``build`` must be a pure function of the context, and callers must not
        change what it returns. A ``build`` that raises (or is interrupted)
        keeps nothing, so the next call builds again.
        """
        memo = self._memo
        if build in memo:
            return memo[build]  # type: ignore[return-value]
        value = build(self)
        memo[build] = value
        return value

    # Plain attributes of the change.

    @property
    def change(self) -> FileChange:
        return self._change

    @property
    def path(self) -> str:
        return self._change.path

    @property
    def old_path(self) -> str | None:
        return self._change.old_path

    @property
    def language(self) -> str:
        return self._language

    @property
    def file_class(self) -> str:
        return self._file_class

    @property
    def kind(self) -> FileKind:
        return self._change.kind

    @property
    def flags(self) -> frozenset[str]:
        return self._change.flags

    @property
    def old_mode(self) -> str | None:
        return self._change.old_mode

    @property
    def new_mode(self) -> str | None:
        return self._change.new_mode

    @property
    def size(self) -> int | None:
        """New-side size in bytes (``None`` for a deletion)."""
        return self._change.new_size

    @property
    def new_text(self) -> str | None:
        return self._change.new_text

    @property
    def old_text(self) -> str | None:
        return self._change.old_text

    @property
    def added_lines(self) -> frozenset[int]:
        return self._change.added_lines

    @property
    def removed_lines(self) -> frozenset[int]:
        return self._change.removed_lines

    @property
    def changeset(self) -> Changeset:
        return self._changeset

    # Derived, cached helpers.

    @cached_property
    def lines(self) -> tuple[str, ...]:
        """New-side lines in Git numbering (``lines[n - 1]`` is line ``n``)."""
        return git_lines(self._change.new_text)

    @cached_property
    def old_lines(self) -> tuple[str, ...]:
        """Old-side lines in Git numbering."""
        return git_lines(self._change.old_text)

    @cached_property
    def deletion_points(self) -> frozenset[int]:
        return deletion_points(self._change.hunks)

    @cached_property
    def _json(self) -> tuple[object, ParseError | None]:
        return _parse(self._change.new_text, _jsonsafe.loads)

    @cached_property
    def _old_json(self) -> tuple[object, ParseError | None]:
        return _parse(self._change.old_text, _jsonsafe.loads)

    @property
    def json(self) -> object:
        """Parsed new-side JSON, ``None`` on failure (JSON ``null`` is also ``None``)."""
        return self._json[0]

    @property
    def json_error(self) -> ParseError | None:
        return self._json[1]

    @property
    def old_json(self) -> object:
        return self._old_json[0]

    @property
    def old_json_error(self) -> ParseError | None:
        return self._old_json[1]

    @cached_property
    def _toml(self) -> tuple[dict[str, object] | None, ParseError | None]:
        return _parse(self._change.new_text, tomllib.loads)

    @cached_property
    def _old_toml(self) -> tuple[dict[str, object] | None, ParseError | None]:
        return _parse(self._change.old_text, tomllib.loads)

    @property
    def toml(self) -> dict[str, object] | None:
        """Parsed new-side TOML, ``None`` on failure (see ``toml_error``)."""
        return self._toml[0]

    @property
    def toml_error(self) -> ParseError | None:
        return self._toml[1]

    @property
    def old_toml(self) -> dict[str, object] | None:
        return self._old_toml[0]

    @property
    def old_toml_error(self) -> ParseError | None:
        return self._old_toml[1]

    @cached_property
    def _python_ast(self) -> tuple[ast.Module | None, ParseError | None]:
        return _parse(self._change.new_text, _python_parser(self.path))

    @cached_property
    def _old_python_ast(self) -> tuple[ast.Module | None, ParseError | None]:
        old_name = self._change.old_path or self._change.path
        return _parse(self._change.old_text, _python_parser(old_name))

    @property
    def python_ast(self) -> ast.Module | None:
        """``ast.parse`` of the new side, ``None`` on failure (see ``python_ast_error``)."""
        return self._python_ast[0]

    @property
    def python_ast_error(self) -> ParseError | None:
        return self._python_ast[1]

    @property
    def old_python_ast(self) -> ast.Module | None:
        return self._old_python_ast[0]

    @property
    def old_python_ast_error(self) -> ParseError | None:
        return self._old_python_ast[1]

    # Lexer-backed helpers (SPEC 5.5). All are new-side and cached.

    @cached_property
    def spans(self) -> LexResult:
        """Lexer output for ``new_text`` (empty for a deletion)."""
        text = self._change.new_text
        if text is None:
            return LexResult()
        return _lexers.lex(text, self._language, path=self.path)

    @cached_property
    def masked_code(self) -> str:
        """``new_text`` with string and comment interiors blanked.

        Delimiters and line breaks stay, interpolation code stays visible, and
        for Vue/Svelte everything outside ``<script>`` blocks is blanked. Same
        length as ``new_text``, so offsets and line numbers carry over.
        """
        text = self._change.new_text
        return "" if not text else _lexers.mask(text, self.spans)

    @cached_property
    def _flat_spans(self) -> tuple[tuple[StringSpan, ...], tuple[CommentSpan, ...]]:
        return _lexers.flatten(self.spans)

    def comments(self) -> tuple[CommentSpan, ...]:
        """Every comment span, nested ones (inside interpolations) included, by offset."""
        return self._flat_spans[1]

    def strings(self) -> tuple[StringSpan, ...]:
        """Every string span, nested ones included, by offset."""
        return self._flat_spans[0]

    @cached_property
    def _statements(self) -> tuple[Statement, ...]:
        python_ast = self.python_ast if self._language == "python" else None
        return _statements.split(
            self._change.new_text,
            self._language,
            self.spans,
            self.masked_code,
            python_ast=python_ast,
            path=self.path,
        )

    def statements(self) -> tuple[Statement, ...]:
        """Logical statements of the new side (see :mod:`codeveto.statements`)."""
        return self._statements

    @cached_property
    def line_index(self) -> LineIndex:
        """Offset to ``(line, column)`` map for ``new_text`` and span offsets."""
        return LineIndex(self._change.new_text or "")

    @cached_property
    def yaml_template(self) -> bool:
        """Is the new side a YAML template, such as a Helm chart template (SPEC 14.6)?"""
        return _yamltemplate.is_yaml_template(
            self._change.path, self._language, self._file_class, self._change.new_text
        )

    @cached_property
    def old_yaml_template(self) -> bool:
        """Is the old side a YAML template (judged at the old path)?"""
        return _yamltemplate.is_yaml_template(
            self._change.old_path or self._change.path,
            self._language,
            self._file_class,
            self._change.old_text,
        )

    @cached_property
    def _yaml(self) -> YamlResult | None:
        text = self._change.new_text
        if text is None:
            return None
        if self.yaml_template:
            return YamlResult()
        return _yamlish.parse(text.removeprefix("\ufeff"))

    @cached_property
    def _old_yaml(self) -> YamlResult | None:
        text = self._change.old_text
        if text is None:
            return None
        if self.old_yaml_template:
            return YamlResult()
        return _yamlish.parse(text.removeprefix("\ufeff"))

    @property
    def yaml(self) -> YamlResult | None:
        """``yamlish`` reading of the new side (``None`` for a deletion).

        Documents with a hard error or an unsupported construct are left out;
        see ``yaml_error`` and ``YamlResult.unsupported``. A YAML template
        (``yaml_template``) is not YAML: its reading is empty, with no
        document, error, duplicate or unsupported construct.
        """
        return self._yaml

    @property
    def yaml_error(self) -> YamlError | None:
        """The first hard YAML syntax error of the new side, if any."""
        result = self._yaml
        return result.errors[0] if result is not None and result.errors else None

    @property
    def old_yaml(self) -> YamlResult | None:
        return self._old_yaml

    @property
    def old_yaml_error(self) -> YamlError | None:
        result = self._old_yaml
        return result.errors[0] if result is not None and result.errors else None

    @cached_property
    def _embedded(self) -> tuple[Embedded, ...]:
        text = self._change.new_text
        if not text:
            return ()
        if self._language == "dockerfile":
            return _embedded.dockerfile_scripts(text, self.spans)
        if self._language == "yaml" and self._file_class == "workflow":
            return _embedded.workflow_scripts(self._yaml)
        return ()

    def embedded_scripts(self) -> tuple[Embedded, ...]:
        """Scripts inside this file that ``masked_code`` blanks (new side).

        Workflow ``run:`` values and Dockerfile ``RUN`` commands and heredoc
        bodies, each with its language and an exact line map (see
        :mod:`codeveto.embedded`). Empty for every other file.
        """
        return self._embedded

    @cached_property
    def test_regions(self) -> tuple[tuple[int, int], ...]:
        """1-based inclusive new-side line ranges of in-file test code (Rust, Go)."""
        if self._language not in ("rust", "go"):
            return ()
        return _languages.test_regions(
            self._language, self._change.new_text, masked=self.masked_code
        )

    def in_test_region(self, line: int) -> bool:
        """Is new-side ``line`` inside an in-file test region?"""
        return any(start <= line <= end for start, end in self.test_regions)

    def changed_lines(self, side: Side | str = Side.NEW) -> Iterator[tuple[int, LineText]]:
        """``(number, text)`` of each changed line on ``side``, in line order.

        New side: ``added_lines``; old side: ``removed_lines``. A line longer
        than :data:`MAX_LINE_CHARS` comes as several pairs with the same
        number, one per overlapping window (:data:`LINE_WINDOW_OVERLAP`
        characters shared); ``text.column(i)`` maps an index back to the real
        column. The engine reports one finding per rule and line, so a match
        inside an overlap counts once.
        """
        side = Side(side)
        lines = self.lines if side is Side.NEW else self.old_lines
        changed = self.added_lines if side is Side.NEW else self.removed_lines
        for number in sorted(changed):
            if number <= len(lines):
                for window in line_windows(lines[number - 1]):
                    yield number, window

    @cached_property
    def long_lines(self) -> tuple[int, ...]:
        """New-side changed lines longer than :data:`MAX_LINE_CHARS` (scanned as windows)."""
        lines = self.lines
        return tuple(
            n
            for n in sorted(self.added_lines)
            if n <= len(lines) and len(lines[n - 1]) > MAX_LINE_CHARS
        )

    @cached_property
    def text_issues(self) -> tuple[str, ...]:
        """Why the text layer covered this file only partly (lexer, YAML reader).

        Empty when coverage is complete; the engine turns a non-empty value
        into ``partial`` coverage. A YAML template has the single YAML reason
        ``yaml template`` (benign, SPEC 14.6) instead of the reader's notes.
        """
        issues = [f"lexer: {issue}" for issue in self.spans.issues] if self.spans.partial else []
        if self.yaml_template:
            issues.append(_yamltemplate.REASON_YAML_TEMPLATE)
        elif self._language == "yaml" and self._yaml is not None:
            issues.extend(f"yaml: {note}" for note in self._yaml.unsupported)
            # A document with a syntax error is dropped, so the rules that
            # read workflows and configuration never saw it. When a rule
            # reports the error the finding blocks anyway; when none does
            # (a fixture, an old side already broken, a tab a runner may
            # accept, a templated workflow) the file must not count as
            # checked. A configuration file with template markup (Jinja,
            # Ansible) is rendered before it is read, so its syntax errors are
            # expected; a templated workflow still counts: a runner reads it
            # as YAML. Chart templates are YAML templates (above).
            if self._file_class == "workflow" or (
                self._file_class == "config" and not _yamlish.templated(self._change.new_text or "")
            ):
                issues.extend(
                    f"yaml: line {error.line}: {error.message}; the document was not read"
                    for error in self._yaml.errors
                )
        return tuple(issues)


class ChangeContext:
    """Read-only view of the whole change handed to ``change`` scope rules."""

    def __init__(self, changeset: Changeset, files: Iterable[FileContext]) -> None:
        self._changeset = changeset
        self._files = tuple(files)

    @property
    def changeset(self) -> Changeset:
        return self._changeset

    @property
    def files(self) -> tuple[FileContext, ...]:
        return self._files

    def files_by_class(self, cls: str) -> tuple[FileContext, ...]:
        """Contexts of the changed files whose file class is ``cls``, in change order."""
        return tuple(f for f in self._files if f.file_class == cls)


# --- Rule metadata and registry ---------------------------------------------

FileRule = Callable[[FileContext], Iterable[Hit]]
ChangeRule = Callable[[ChangeContext], Iterable[Hit]]
_F = TypeVar("_F", bound=FileRule | ChangeRule)


@dataclass(frozen=True, slots=True)
class RuleMeta:
    """Validated metadata of one rule."""

    id: str
    severity: Severity
    title: str
    languages: frozenset[str] | None
    classes: frozenset[str] | None
    scope: Scope
    introduced_only: bool
    rationale: str
    hint: str
    tags: frozenset[str]
    default_enabled: bool
    non_waivable: bool
    kinds: frozenset[FileKind] = frozenset({FileKind.TEXT})
    """File kinds a ``file`` rule handles; ``line`` rules only ever see text."""

    @property
    def pack(self) -> str:
        return self.id.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.id.split("/", 1)[1]


@dataclass(frozen=True, slots=True)
class Rule:
    """A registered rule: its metadata and its check function."""

    meta: RuleMeta
    func: FileRule | ChangeRule

    @property
    def id(self) -> str:
        return self.meta.id


def _text(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"rule {name} must be a non-empty string")
    return value


def _names(name: str, value: Iterable[str] | None, *, allow_none: bool) -> frozenset[str] | None:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"rule {name} must not be None")
    if isinstance(value, str):
        raise TypeError(f"rule {name} must be a collection of strings, not a string")
    result = frozenset(value)
    if any(not isinstance(v, str) or not v for v in result):
        raise ValueError(f"rule {name} must hold non-empty strings")
    if allow_none and not result:
        raise ValueError(f"rule {name} must be None (all) or non-empty")
    return result


def _flag(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"rule {name} must be a bool")
    return value


def _kinds(value: Iterable[FileKind | str], scope: Scope) -> frozenset[FileKind]:
    if isinstance(value, str):
        raise TypeError("rule kinds must be a collection of file kinds, not a string")
    kinds = frozenset(FileKind(k) for k in value)
    if not kinds:
        raise ValueError("rule kinds must not be empty")
    if scope is not Scope.FILE and kinds != {FileKind.TEXT}:
        raise ValueError("only file scope rules may handle non-text kinds")
    return kinds


class Registry:
    """Rules by ID. Registering an ID twice raises ``ValueError``."""

    def __init__(self) -> None:
        self._rules: dict[str, Rule] = {}

    def register(self, entry: Rule) -> Rule:
        if entry.id in self._rules:
            raise ValueError(f"duplicate rule id {entry.id!r}")
        self._rules[entry.id] = entry
        return entry

    def get(self, rule_id: str) -> Rule | None:
        return self._rules.get(rule_id)

    def ids(self) -> frozenset[str]:
        """Every registered ID."""
        return frozenset(self._rules)

    def discard(self, rule_ids: Iterable[str]) -> None:
        """Remove these IDs (pack discovery rolls a failed pack back with it)."""
        for rule_id in rule_ids:
            self._rules.pop(rule_id, None)

    def all(self) -> tuple[Rule, ...]:
        """Every rule, sorted by ID."""
        return tuple(self._rules[k] for k in sorted(self._rules))

    def by_pack(self, pack: str) -> tuple[Rule, ...]:
        """Rules of one pack, sorted by ID."""
        return tuple(r for r in self.all() if r.meta.pack == pack)

    def __contains__(self, rule_id: object) -> bool:
        return rule_id in self._rules

    def __len__(self) -> int:
        return len(self._rules)

    def rule(
        self,
        *,
        id: str,
        severity: Severity | Literal["error", "warning", "note"],
        title: str,
        languages: Iterable[str] | None = None,
        classes: Iterable[str] | None = None,
        scope: Scope | Literal["line", "file", "change"] = "line",
        introduced_only: bool = True,
        rationale: str,
        hint: str,
        tags: Iterable[str] = (),
        default_enabled: bool = True,
        non_waivable: bool = False,
        kinds: Iterable[FileKind | str] = (FileKind.TEXT,),
    ) -> Callable[[_F], _F]:
        """Decorator that validates metadata and registers the function.

        ``kinds`` lists the file kinds a ``file`` rule handles (default text
        only); a binary, symlink, submodule or LFS-pointer file counts as
        checked only when an enabled rule handles its kind. IDs in
        :data:`NON_WAIVABLE_RULES` are always ``non_waivable``.
        """
        if not isinstance(id, str) or not RULE_ID.fullmatch(id):
            raise ValueError(f"rule id {id!r} must look like '<pack>/<kebab-name>'")
        rule_scope = Scope(scope)
        meta = RuleMeta(
            id=id,
            severity=Severity(severity),
            title=_text("title", title),
            languages=_names("languages", languages, allow_none=True),
            classes=_names("classes", classes, allow_none=True),
            scope=rule_scope,
            introduced_only=_flag("introduced_only", introduced_only),
            rationale=_text("rationale", rationale),
            hint=_text("hint", hint),
            tags=_names("tags", tags, allow_none=False) or frozenset(),
            default_enabled=_flag("default_enabled", default_enabled),
            non_waivable=_flag("non_waivable", non_waivable) or id in NON_WAIVABLE_RULES,
            kinds=_kinds(kinds, rule_scope),
        )

        def decorate(func: _F) -> _F:
            if not callable(func):
                raise TypeError(f"rule {id!r} must decorate a function")
            self.register(Rule(meta=meta, func=func))
            return func

        return decorate


REGISTRY = Registry()
"""The process-wide registry that rule packs register into."""

rule = REGISTRY.rule


# --- Examples ------------------------------------------------------------------

ExpectEntry = tuple[str, int | None, Side]


@dataclass(frozen=True, slots=True)
class Change:
    """One file of a rule example (``None`` text means the side is absent)."""

    old: str | None = None
    new: str | None = None
    old_path: str | None = None
    mode: str | None = None
    binary: bool = False
    size: int | None = None

    def __post_init__(self) -> None:
        if self.old is None and self.new is None and not self.binary:
            raise ValueError("an example Change needs old or new text")
        if self.size is not None and (isinstance(self.size, bool) or self.size < 0):
            raise ValueError("Change.size must be None or >= 0")


@dataclass(frozen=True, slots=True)
class Example:
    """A rule example: ``bad`` ones list every expected hit, ``good`` ones none."""

    kind: Literal["bad", "good"]
    files: Mapping[str, Change]
    expect: tuple[ExpectEntry, ...] = ()
    note: str = ""
    min_python: tuple[int, int] | None = None
    """A bad example whose hits need this Python or newer (older ones expect none)."""

    def __post_init__(self) -> None:
        if self.kind not in ("bad", "good"):
            raise ValueError(f"Example.kind must be 'bad' or 'good', got {self.kind!r}")
        files = dict(self.files)
        if not files:
            raise ValueError("an Example needs at least one file")
        for path, change in files.items():
            if not isinstance(path, str) or not path:
                raise ValueError("Example file paths must be non-empty strings")
            if not isinstance(change, Change):
                raise TypeError(f"Example file {path!r} must map to a Change")
        object.__setattr__(self, "files", MappingProxyType(files))
        expect: list[ExpectEntry] = []
        for path, line, side in self.expect:
            if path not in files:
                raise ValueError(f"expected hit on {path!r}, which is not an example file")
            side = Side(side)
            if line is not None:
                if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                    raise ValueError(f"expected line must be None or >= 1, got {line!r}")
                change = files[path]
                text = change.new if side is Side.NEW else change.old
                if text is None:
                    raise ValueError(
                        f"expected {side} line {line} of {path!r}, which has no {side} text"
                    )
                count = len(git_lines(text))
                if line > count:
                    raise ValueError(
                        f"expected {side} line {line} of {path!r}, which has {count} line(s)"
                    )
            expect.append((path, line, side))
        object.__setattr__(self, "expect", tuple(expect))
        if self.kind == "bad" and not self.expect:
            raise ValueError("a bad Example needs at least one expected hit")
        if self.kind == "good" and self.expect:
            raise ValueError("a good Example cannot expect hits")
        if self.min_python is not None and (
            not isinstance(self.min_python, tuple)
            or len(self.min_python) != 2
            or not all(_is_int(v) for v in self.min_python)
        ):
            raise ValueError("Example.min_python must be a (major, minor) tuple")


# An expectation marker closes a line. "# expect", "// expect" and "-- expect"
# stand alone on the line or follow two spaces or a tab, as in the SPEC
# examples, so that floor division ("a // expect") is not a marker; "--" also
# needs whitespace after it, so a shell flag ("--expect") never is.
# "<!-- expect -->" is unambiguous and may follow any whitespace.
_MARKER = re.compile(
    r"(?:(?:^[ \t]*|[ \t]*(?:\t|  ))(?:#[ \t]*|//[ \t]*|--[ \t]+)expect"
    r"|(?:^|[ \t]+)<!--[ \t]*expect[ \t]*-->)[ \t]*\Z"
)


def _strip_markers(text: str | None) -> tuple[str | None, tuple[int, ...]]:
    """Remove end-of-line expect markers; return the text and their line numbers."""
    if text is None:
        return None, ()
    out: list[str] = []
    marked: list[int] = []
    for number, part in enumerate(text.split("\n"), start=1):
        body, cr = (part[:-1], "\r") if part.endswith("\r") else (part, "")
        match = _MARKER.search(body)
        if match:
            body = body[: match.start()]
            if _MARKER.search(body):
                raise ValueError(f"line {number} has more than one expect marker; use expect=")
            marked.append(number)
        out.append(body + cr)
    return "\n".join(out), tuple(marked)


def bad(
    path: str,
    new: str | None,
    *,
    old: str | None = None,
    expect: Iterable[tuple[str, int | None, Side | str]] | None = None,
    note: str = "",
    min_python: tuple[int, int] | None = None,
) -> Example:
    """A bad example for one file, with hits taken from inline expect markers.

    Markers in ``new`` expect new-side hits, markers in ``old`` old-side hits.
    Pass ``expect=`` instead of markers for file-level or unmarked hits; giving
    both, or neither, raises ``ValueError``. ``min_python`` marks hits that
    only the given Python version or a newer one can produce.
    """
    new_text, new_marks = _strip_markers(new)
    old_text, old_marks = _strip_markers(old)
    found: tuple[ExpectEntry, ...] = tuple((path, n, Side.NEW) for n in new_marks) + tuple(
        (path, n, Side.OLD) for n in old_marks
    )
    if expect is not None:
        if found:
            raise ValueError(f"bad example {path!r}: use expect markers or expect=, not both")
        found = tuple((p, line, Side(side)) for p, line, side in expect)
    elif not found:
        raise ValueError(f"bad example {path!r} has no expect marker and no expect=")
    return Example(
        kind="bad",
        files={path: Change(old=old_text, new=new_text)},
        expect=found,
        note=note,
        min_python=min_python,
    )


def good(path: str, new: str | None, *, old: str | None = None, note: str = "") -> Example:
    """A good example for one file; an expect marker in it raises ``ValueError``."""
    if _strip_markers(new)[1] or _strip_markers(old)[1]:
        raise ValueError(f"good example {path!r} contains an expect marker")
    return Example(kind="good", files={path: Change(old=old, new=new)}, note=note)
