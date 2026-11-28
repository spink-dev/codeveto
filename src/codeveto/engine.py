"""Rule execution: selection, anchoring, filters, ignores, fingerprints, verdict (SPEC 5.2, 5.6).

:func:`review` runs every enabled rule over a :class:`~codeveto.model.Changeset`
and returns an :class:`EngineResult`. Configuration reaches the engine only
through a :class:`Policy` (implemented by ``config.py``; :class:`DefaultPolicy`
otherwise).

Order of work:

1. Every changed file gets a language and file class (``policy.file_class``
   first, then :func:`codeveto.languages.classify`) and a ``FileContext``.
   Files intake skipped (``skipped:<reason>``, ``invalid-path``) are
   ``skipped``; binary, symlink, submodule and LFS-pointer files are
   ``checked`` only when an enabled ``file`` rule handles their kind, else
   ``skipped`` (benign for a deleted file, a pure rename or an image binary).
   Lexer and YAML ``text_issues`` and changed lines over ``MAX_LINE_CHARS``
   make a text file ``partial``.
2. ``line`` and ``file`` rules run per file, sorted by ID, selected by
   language, class and kind. Classes suppress packs as SPEC 5.4 says: ``docs``
   suppresses the language bug-pattern packs, ``generated``/``vendored``/
   ``minified`` those and ``hygiene``; secrets, security, agent, ci and deps
   always run; a rule that lists a class in ``classes`` always runs there.
   Then ``change`` rules run once with a ``ChangeContext`` of every file.
3. Hits are anchored (SPEC 5.2): a span ``line..end_line`` anchors to its
   first changed line (new side: ``added_lines`` and deletion points; old
   side: ``removed_lines``); a hit with no changed line in its span is
   dropped. ``line=None`` is allowed for ``file`` and ``change`` rules on an
   added, deleted, renamed, type- or mode-changed file or a non-text file. A
   location outside the file, a ``path`` on a line/file hit, an unknown
   ``path`` on a change hit or a bad redact span is a rule error.
4. Introduced-only filter (``line`` rules with ``introduced_only``): when a
   rule's call leaves new-side hits, it runs again on the paired old side (a
   reversed ``FileContext`` of ``old_text`` whose changed lines are the
   removed lines). A new hit is dropped when an unused old hit of the same
   rule matches it: first in the same hunk with equal *identity* (normalized
   evidence, or both without evidence), else anywhere in the file with an
   equal *moved key* (normalized evidence, or the normalized line text when
   there is none) for moved blocks. Normalization (:func:`normalize`) removes
   all whitespace and maps ``'`` and backticks to ``"``, so reformatting and
   requoting do not re-report; a rename on a line matches when the rule's
   evidence leaves the renamed name out (or the rule gives none). Each old
   hit cancels at most one new hit.
5. Exceptions and budgets: a rule exception makes the file ``partial`` with
   an issue naming the rule and file (only the exception's type name is
   shown, never its text); :class:`~codeveto.rules.base.PartialCoverage`
   makes it ``partial`` with the rule's reason and keeps earlier hits. Rule
   time is measured per call; once a rule has spent ``rule_budget_s`` in
   total, or the review ``total_budget_s``, no further calls of it (or of any
   rule) are scheduled, the files left out become ``partial`` and an issue
   makes the review incomplete.
6. Dedupe on ``(rule, path, side, line)``, severity as ``policy.severity``
   returns it, config ignores (``policy.ignore_reason``; the policy alone
   enforces the repository-config limits on non-waivable rules, SPEC 6.3),
   inline ignores (SPEC 7.3: never for non-waivable rules or ``secrets/``,
   ``agent/``, ``ci/``), redaction of every
   snippet, message and evidence with every secret any hit marked, stable
   fingerprints, then a cap of :data:`MAX_FINDINGS` keeping blocking findings
   first, and the verdict.
"""

from __future__ import annotations

import bisect
import contextlib
import dataclasses
import hashlib
import json
import re
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal, Protocol

from codeveto import languages, redact
from codeveto.git import FLAG_INVALID_PATH, FLAG_MODE_CHANGE, SKIPPED_PREFIX
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Hunk, Side
from codeveto.rules.base import (
    MAX_LINE_CHARS,
    RULE_ID,
    ChangeContext,
    FileContext,
    Hit,
    PartialCoverage,
    RedactSpan,
    Registry,
    Rule,
    RuleMeta,
    Scope,
    Severity,
)

__all__ = [
    "ALWAYS_RUN_PACKS",
    "BENIGN_REASONS",
    "DEFAULT_RULE_BUDGET_S",
    "DEFAULT_TOTAL_BUDGET_S",
    "LANGUAGE_PACKS",
    "MAX_FINDINGS",
    "MAX_HITS_PER_CALL",
    "MAX_SNIPPET_CHARS",
    "REASON_DELETED",
    "REASON_IMAGE_BINARY",
    "REASON_PURE_RENAME",
    "ConfigNote",
    "Coverage",
    "CoverageStatus",
    "DefaultPolicy",
    "EngineResult",
    "FailOn",
    "Finding",
    "Issue",
    "Policy",
    "ProposedIgnore",
    "Suppressed",
    "Verdict",
    "inline_ignorable",
    "normalize",
    "review",
]

FailOn = Literal["error", "warning", "note", "never"]
_FAIL_ON: tuple[str, ...] = ("error", "warning", "note", "never")

MAX_FINDINGS = 500
"""Most findings (and, separately, suppressed findings) one result carries."""
MAX_HITS_PER_CALL = 10_000
"""Most hits read from one rule call; the rest are cut off (coverage ``partial``)."""
MAX_SNIPPET_CHARS = 2_000
"""Longest snippet kept (after redaction); the fingerprint still uses the whole line."""
DEFAULT_RULE_BUDGET_S = 10.0
"""Total time one rule may spend in a review before it is no longer scheduled."""
DEFAULT_TOTAL_BUDGET_S = 120.0
"""Time the whole rule run may take before no further rule calls are scheduled."""

LANGUAGE_PACKS = frozenset({"python", "js", "go", "rust", "shell", "docker", "sql"})
"""Language bug-pattern packs (SPEC 6.1)."""
ALWAYS_RUN_PACKS = frozenset({"secrets", "security", "agent", "ci", "deps"})
"""Packs that run on every text file regardless of class (SPEC 5.4)."""
_NOT_INLINE_IGNORABLE_PACKS = frozenset({"secrets", "agent", "ci"})
_CLASS_SUPPRESSES: dict[str, frozenset[str]] = {
    "docs": LANGUAGE_PACKS,
    "generated": LANGUAGE_PACKS | {"hygiene"},
    "vendored": LANGUAGE_PACKS | {"hygiene"},
    "minified": LANGUAGE_PACKS | {"hygiene"},
}

REASON_DELETED = "deleted file"
REASON_PURE_RENAME = "pure rename"
REASON_IMAGE_BINARY = "image binary"
BENIGN_REASONS = frozenset({REASON_DELETED, REASON_PURE_RENAME, REASON_IMAGE_BINARY})
"""Coverage reasons that do not make a review incomplete (SPEC 5.6)."""

_IMAGE_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tif",
        ".tiff",
        ".avif",
        ".heic",
        ".heif",
        ".icns",
    }
)
_KIND_REASONS: dict[FileKind, str] = {
    FileKind.BINARY: "binary file",
    FileKind.SYMLINK: "symlink",
    FileKind.SUBMODULE: "submodule",
    FileKind.LFS_POINTER: "LFS pointer",
}
_SUPPRESSION_RULE = "agent/suppression-added"
_EXECUTABLE = "100755"


# --- Policy ------------------------------------------------------------------------


class Policy(Protocol):
    """Everything the engine knows about configuration (SPEC 5.6)."""

    fail_on: FailOn
    allow_inline_ignores: bool

    def enabled(self, meta: RuleMeta) -> bool: ...

    def severity(self, meta: RuleMeta) -> Severity: ...

    def ignore_reason(self, rule_id: str, path: str) -> str | None: ...  # config [[ignore]] match

    def file_class(self, path: str) -> str | None: ...  # trusted generated/vendored patterns


@dataclass(frozen=True, slots=True)
class DefaultPolicy:
    """Built-in defaults: block on errors, no inline ignores, rules as shipped.

    ``all_rules=True`` also enables rules that are off by default (examples
    and corpus runs, precision measurements).
    """

    fail_on: FailOn = "error"
    allow_inline_ignores: bool = False
    all_rules: bool = False

    def enabled(self, meta: RuleMeta) -> bool:
        return self.all_rules or meta.default_enabled

    def severity(self, meta: RuleMeta) -> Severity:
        return meta.severity

    def ignore_reason(self, rule_id: str, path: str) -> str | None:
        return None

    def file_class(self, path: str) -> str | None:
        return None


# --- Result types ------------------------------------------------------------------


class Verdict(StrEnum):
    """Outcome of a review (SPEC 5.6)."""

    CLEAR = "clear"
    VETOED = "vetoed"
    INCOMPLETE = "incomplete"

    @property
    def exit_code(self) -> int:
        return {"clear": 0, "vetoed": 1, "incomplete": 2}[self.value]


class CoverageStatus(StrEnum):
    """How completely one changed file was reviewed (JSON report ``coverage[].status``)."""

    CHECKED = "checked"
    PARTIAL = "partial"
    SKIPPED = "skipped"


_STATUS_RANK = {CoverageStatus.CHECKED: 0, CoverageStatus.PARTIAL: 1, CoverageStatus.SKIPPED: 2}


@dataclass(frozen=True, slots=True)
class Coverage:
    """Coverage of one changed file; ``reasons`` are empty when ``checked``."""

    path: str
    status: CoverageStatus
    reasons: tuple[str, ...] = ()

    @property
    def benign(self) -> bool:
        """Not checked, but only for reasons the verdict accepts."""
        return (
            self.status is not CoverageStatus.CHECKED
            and bool(self.reasons)
            and all(r in BENIGN_REASONS for r in self.reasons)
        )

    @property
    def incomplete(self) -> bool:
        """Does this coverage make the review incomplete?"""
        return self.status is not CoverageStatus.CHECKED and not self.benign


@dataclass(frozen=True, slots=True)
class Issue:
    """Something the review could not do.

    ``kind`` is a fixed code (``changeset``, ``file``, ``policy``,
    ``rule-error``, ``rule-partial``, ``rule-hits``, ``rule-budget``,
    ``total-budget``, ``finding-cap``); ``message`` is text CodeVeto wrote,
    never repository text (paths are kept apart in ``path``).
    ``incomplete`` issues force an ``incomplete`` verdict unless a finding
    blocks.
    """

    kind: str
    message: str
    path: str | None = None
    rule: str | None = None
    incomplete: bool = True


@dataclass(frozen=True, slots=True)
class Finding:
    """One reported rule finding; text fields are already redacted."""

    fingerprint: str
    rule: str
    severity: Severity
    blocking: bool
    path: str
    old_path: str | None
    side: Side
    line: int | None
    end_line: int | None
    column: int | None
    title: str
    message: str
    hint: str
    snippet: str | None
    evidence: str | None
    source: Literal["rules"] = "rules"


@dataclass(frozen=True, slots=True)
class Suppressed:
    """A finding taken out of the verdict by a config or inline ignore."""

    finding: Finding
    reason: str
    via: Literal["config", "inline"]


@dataclass(frozen=True, slots=True)
class ProposedIgnore:
    """An inline ignore next to a finding that was not applied (SPEC 7.3).

    ``line`` is the comment's line; ``rule`` and ``reason`` are the comment's
    text as written (bounded, redacted). ``why`` is ``malformed``,
    ``not-ignorable``, ``added-by-change`` or ``inline-ignores-disabled``;
    ``comment_changed`` says whether the change added or edited the comment.
    """

    path: str
    line: int
    rule: str
    reason: str | None
    target_rule: str
    target_line: int
    severity: Severity
    why: str
    comment_changed: bool


@dataclass(frozen=True, slots=True)
class ConfigNote:
    """A config ignore applied to a non-waivable rule (SPEC 6.3 ``config_notes``)."""

    rule: str
    path: str
    reason: str


@dataclass(frozen=True, slots=True)
class EngineResult:
    """Everything one review found, in deterministic order."""

    verdict: Verdict
    fail_on: FailOn
    findings: tuple[Finding, ...]
    suppressed: tuple[Suppressed, ...]
    proposed_ignores: tuple[ProposedIgnore, ...]
    coverage: tuple[Coverage, ...]
    issues: tuple[Issue, ...]
    config_notes: tuple[ConfigNote, ...]
    files: int
    rules_enabled: int
    rules_run: int
    duration_s: float

    @property
    def exit_code(self) -> int:
        return self.verdict.exit_code


# --- Helpers -------------------------------------------------------------------------


def normalize(text: str) -> str:
    """Evidence normalization for the introduced-only filter.

    Removes every whitespace character and maps ``'`` and backticks to ``"``.
    """
    return "".join(text.split()).replace("'", '"').replace("`", '"')


def _line_text(text: str) -> str:
    return " ".join(text.split())


def inline_ignorable(meta: RuleMeta) -> bool:
    """May ``codeveto-ignore`` comments suppress this rule (SPEC 7.3)?"""
    return not meta.non_waivable and meta.pack not in _NOT_INLINE_IGNORABLE_PACKS


def _applies(meta: RuleMeta, language: str, file_class: str) -> bool:
    if meta.languages is not None and language not in meta.languages:
        return False
    if meta.classes is not None:
        return file_class in meta.classes
    return meta.pack in ALWAYS_RUN_PACKS or meta.pack not in _CLASS_SUPPRESSES.get(
        file_class, frozenset()
    )


def _file_level_ok(change: FileChange) -> bool:
    return (
        change.status
        in (FileStatus.ADDED, FileStatus.DELETED, FileStatus.RENAMED, FileStatus.TYPE_CHANGED)
        or FLAG_MODE_CHANGE in change.flags
        or change.kind is not FileKind.TEXT
    )


def _is_pure_rename(change: FileChange) -> bool:
    if change.status is not FileStatus.RENAMED or change.old_mode != change.new_mode:
        return False
    if change.old_text is not None or change.new_text is not None:
        return change.old_text == change.new_text
    return change.similarity == 100


def _skip_reason(change: FileChange) -> str:
    if change.status is FileStatus.DELETED:
        return REASON_DELETED
    if _is_pure_rename(change):
        return REASON_PURE_RENAME
    if change.kind is FileKind.BINARY:
        name = change.path.rsplit("/", 1)[-1]
        dot = name.rfind(".")
        if dot > 0 and name[dot:].lower() in _IMAGE_EXTENSIONS:
            return REASON_IMAGE_BINARY
    return _KIND_REASONS.get(change.kind, "not reviewable")


def _reversed(change: FileChange) -> FileChange:
    """The change seen backwards: the old side becomes the new side."""
    status = {FileStatus.ADDED: FileStatus.DELETED, FileStatus.DELETED: FileStatus.ADDED}.get(
        change.status, change.status
    )
    if change.status is FileStatus.RENAMED and change.old_path is not None:
        path, old_path = change.old_path, change.path
    else:
        path, old_path = change.path, None
    return FileChange(
        path=path,
        old_path=old_path,
        status=status,
        kind=FileKind.TEXT,
        old_mode=change.new_mode,
        new_mode=change.old_mode,
        old_text=change.new_text,
        new_text=change.old_text,
        old_size=change.new_size,
        new_size=change.old_size,
        added_lines=change.removed_lines,
        removed_lines=change.added_lines,
        hunks=tuple(Hunk(h.new_start, h.new_count, h.old_start, h.old_count) for h in change.hunks),
        similarity=change.similarity,
        flags=change.flags,
    )


class _InvalidHit(Exception):
    pass


@dataclass(slots=True, eq=False)
class _Raw:
    """An anchored hit before severity, ignores and redaction."""

    rule: Rule
    file: _FileState
    side: Side
    line: int | None
    end_line: int | None
    column: int | None
    message: str | None
    evidence: str | None
    spans: tuple[RedactSpan, ...]
    lines: Sequence[str]
    severity: Severity = Severity.NOTE
    blocking: bool = False

    @property
    def key(self) -> tuple[str, str, Side, int | None]:
        return (self.rule.id, self.file.change.path, self.side, self.line)

    def sort_key(self) -> tuple[int, int, int, str, int]:
        return (
            self.file.index,
            self.line or 0,
            0 if self.side is Side.NEW else 1,
            self.rule.id,
            self.column or 0,
        )

    def text(self) -> str | None:
        if self.line is None or self.line > len(self.lines):
            return None
        return self.lines[self.line - 1]


@dataclass(frozen=True, slots=True)
class _Ignore:
    line: int
    targets: tuple[int, ...]
    token: str
    reason: str | None
    valid: bool
    changed: bool


_IGNORE_WORD = "codeveto-ignore"
_IGNORE = re.compile(
    r"codeveto-ignore(?P<colon>:?)[ \t]*(?P<rule>[^\s]{0,200})"
    r"(?:[ \t]+--(?:[ \t]+(?P<reason>[^\r\n]{0,500}))?)?"
)


class _FileState:
    """One changed file: its context, coverage and lazily built anchoring data."""

    def __init__(self, index: int, change: FileChange, ctx: FileContext) -> None:
        self.index = index
        self.change = change
        self.ctx = ctx
        self.status = CoverageStatus.CHECKED
        self.reasons: list[str] = []
        self._valid: dict[Side, list[int]] = {}
        self._hunk_of: dict[Side, dict[int, int]] = {}
        self._old_ctx: FileContext | None = None
        self._old_ctx_built = False
        self._ignores: dict[int, list[_Ignore]] | None = None

    def mark(self, status: CoverageStatus, reason: str) -> None:
        if _STATUS_RANK[status] > _STATUS_RANK[self.status]:
            self.status = status
        if reason not in self.reasons:
            self.reasons.append(reason)

    def coverage(self) -> Coverage:
        reasons = () if self.status is CoverageStatus.CHECKED else tuple(self.reasons)
        return Coverage(self.change.path, self.status, reasons)

    def valid(self, side: Side) -> list[int]:
        if side not in self._valid:
            if side is Side.NEW:
                lines = set(self.change.added_lines) | set(self.ctx.deletion_points)
            else:
                lines = set(self.change.removed_lines)
            self._valid[side] = sorted(lines)
        return self._valid[side]

    def hunk_of(self, side: Side, line: int) -> int | None:
        if side not in self._hunk_of:
            table: dict[int, int] = {}
            for i, h in enumerate(self.change.hunks):
                rng = h.new_lines if side is Side.NEW else h.old_lines
                for n in rng:
                    table[n] = i
                if side is Side.NEW and h.is_pure_deletion:
                    table.setdefault(max(h.new_start, 1), i)
            self._hunk_of[side] = table
        return self._hunk_of[side].get(line)


# --- The review ------------------------------------------------------------------------


@dataclass(slots=True)
class _Call:
    hits: list[object] = field(default_factory=list)
    error: str | None = None
    gap: str | None = None
    overflow: bool = False


class _Review:
    def __init__(
        self,
        changeset: Changeset,
        registry: Registry,
        policy: Policy,
        rule_budget_s: float,
        total_budget_s: float,
        clock: Callable[[], float],
    ) -> None:
        self.changeset = changeset
        self.registry = registry
        self.policy = policy
        self.rule_budget_s = rule_budget_s
        self.total_budget_s = total_budget_s
        self.clock = clock
        self.start = clock()
        self.issues: list[Issue] = []
        self.secrets: set[str] = set()
        self.rule_time: defaultdict[str, float] = defaultdict(float)
        self.exhausted: set[str] = set()
        self.out_of_time = False
        self.ran: set[str] = set()
        self.raws: list[_Raw] = []
        self.rule_errors: set[tuple[str, str | None]] = set()
        self.files: list[_FileState] = []
        self.by_path: dict[str, _FileState] = {}

    # Issues and budgets.

    def issue(
        self,
        kind: str,
        message: str,
        *,
        path: str | None = None,
        rule: str | None = None,
        incomplete: bool = True,
    ) -> None:
        self.issues.append(Issue(kind, message, path, rule, incomplete))

    def rule_error(self, rule: Rule, fs: _FileState | None, message: str) -> None:
        path = fs.change.path if fs is not None else None
        if fs is not None:
            fs.mark(CoverageStatus.PARTIAL, f"rule {rule.id} failed")
        if (rule.id, path) not in self.rule_errors:
            self.rule_errors.add((rule.id, path))
            self.issue("rule-error", message, path=path, rule=rule.id)

    def schedulable(self, rule: Rule, fs: _FileState | None) -> bool:
        """May ``rule`` run now? Marks the file and records an issue when not."""
        if not self.out_of_time and self.clock() - self.start > self.total_budget_s:
            self.out_of_time = True
            self.issue(
                "total-budget",
                f"the {self.total_budget_s:g}-second rule time budget was spent; "
                "the remaining rule runs were not scheduled",
            )
        if self.out_of_time:
            if fs is not None:
                fs.mark(CoverageStatus.PARTIAL, "total rule time budget spent")
            return False
        if rule.id in self.exhausted:
            if fs is not None:
                fs.mark(CoverageStatus.PARTIAL, f"rule {rule.id} not run: time budget spent")
            return False
        return True

    def call(self, rule: Rule, arg: FileContext | ChangeContext) -> _Call:
        result = _Call()
        started = self.clock()
        iterator = None
        try:
            iterator = iter(rule.func(arg))  # type: ignore[arg-type]
            for hit in iterator:
                result.hits.append(hit)
                if len(result.hits) >= MAX_HITS_PER_CALL:
                    result.overflow = True
                    break
        except PartialCoverage as exc:
            result.gap = exc.reason
        except Exception as exc:
            result.error = type(exc).__name__
        finally:
            close = getattr(iterator, "close", None)
            if close is not None:
                with contextlib.suppress(Exception):  # a rule failing to close changes nothing
                    close()
            self.ran.add(rule.id)
            self.rule_time[rule.id] += self.clock() - started
            if self.rule_time[rule.id] > self.rule_budget_s and rule.id not in self.exhausted:
                self.exhausted.add(rule.id)
                self.issue(
                    "rule-budget",
                    f"rule spent more than its {self.rule_budget_s:g}-second time budget; "
                    "it was not run on the remaining files",
                    rule=rule.id,
                )
        return result

    # Contexts.

    def classify(self, path: str, text: str | None, mode: str | None) -> tuple[str, str]:
        info = languages.classify(path, text=text, executable=mode == _EXECUTABLE)
        trusted = self.policy.file_class(path)
        if trusted is None:
            return info.language, info.file_class
        if trusted not in languages.FILE_CLASSES:
            self.issue("policy", "policy returned an unknown file class", path=path)
            return info.language, info.file_class
        return info.language, trusted

    def build_files(self) -> None:
        for index, change in enumerate(self.changeset.files):
            text = change.new_text if change.new_text is not None else change.old_text
            mode = change.new_mode if change.new_mode is not None else change.old_mode
            language, file_class = self.classify(change.path, text, mode)
            fs = _FileState(
                index, change, FileContext(change, language, file_class, self.changeset)
            )
            self.files.append(fs)
            self.by_path.setdefault(change.path, fs)

    def old_context(self, fs: _FileState) -> FileContext | None:
        if not fs._old_ctx_built:
            fs._old_ctx_built = True
            change = fs.change
            if change.old_text is not None:
                rev = _reversed(change)
                language, file_class = self.classify(rev.path, rev.new_text, rev.new_mode)
                fs._old_ctx = FileContext(rev, language, file_class, self.changeset)
        return fs._old_ctx

    # Anchoring.

    def collect_secrets(self, hit: Hit, lines: Sequence[str]) -> None:
        if hit.redact:
            try:
                self.secrets.update(redact.secret_values(lines, hit.redact))
            except redact.SpanError:
                raise _InvalidHit from None

    def anchor(
        self,
        rule: Rule,
        fs: _FileState,
        hit: Hit,
        ctx: FileContext,
        old_valid: list[int] | None = None,
    ) -> _Raw | None:
        """Anchor ``hit`` (reported against ``ctx``) or return ``None`` when off the change.

        ``old_valid`` is given for an old-side run: the anchors of that run's
        new side (the original removed lines).
        """
        side = hit.side
        lines = ctx.lines if side is Side.NEW else ctx.old_lines
        self.collect_secrets(hit, lines)
        old_run = old_valid is not None
        if hit.line is None:
            if rule.meta.scope is Scope.LINE or not _file_level_ok(fs.change) or old_run:
                raise _InvalidHit
            return _Raw(
                rule, fs, side, None, None, None, hit.message, hit.evidence, hit.redact, lines
            )
        if old_run and side is Side.OLD:
            return None  # the reversed change's old side is the new side: not compared
        valid = fs.valid(side) if old_valid is None else old_valid
        upper = max(len(lines), valid[-1] if valid else 0)
        end = hit.end_line if hit.end_line is not None else hit.line
        if hit.line > upper or end > upper:
            raise _InvalidHit
        i = bisect.bisect_left(valid, hit.line)
        if i == len(valid) or valid[i] > end:
            return None
        line = valid[i]
        column = hit.column if line == hit.line else None
        end_line = hit.end_line if hit.end_line is not None and hit.end_line > line else None
        return _Raw(
            rule, fs, side, line, end_line, column, hit.message, hit.evidence, hit.redact, lines
        )

    def anchor_all(
        self,
        rule: Rule,
        fs: _FileState,
        hits: Iterable[object],
        ctx: FileContext,
        *,
        old_run: bool = False,
    ) -> list[_Raw]:
        raws: list[_Raw] = []
        old_valid = sorted(ctx.added_lines) if old_run else None
        for hit in hits:
            try:
                if not isinstance(hit, Hit) or hit.path is not None:
                    raise _InvalidHit
                raw = self.anchor(rule, fs, hit, ctx, old_valid)
            except _InvalidHit:
                if not old_run:
                    self.rule_error(rule, fs, "rule reported a hit with an invalid location")
                continue
            if raw is not None:
                raws.append(raw)
        return raws

    # Introduced-only.

    def introduced(self, rule: Rule, fs: _FileState, raws: list[_Raw]) -> list[_Raw]:
        fresh = [r for r in raws if r.side is Side.NEW and r.line is not None]
        if not fresh:
            return raws
        old_ctx = self.old_context(fs)
        if old_ctx is None or not _applies(rule.meta, old_ctx.language, old_ctx.file_class):
            return raws
        if not self.schedulable(rule, None):
            return raws
        result = self.call(rule, old_ctx)
        if result.error is not None or result.overflow:
            return raws  # old side unknown: keep every new hit
        old = [
            r
            for r in self.anchor_all(rule, fs, result.hits, old_ctx, old_run=True)
            if r.side is Side.NEW and r.line is not None
        ]
        if not old:
            return raws
        dropped = _match(fs, fresh, old)
        return [r for r in raws if id(r) not in dropped]

    # Runs.

    def run_files(self, rules: Sequence[Rule]) -> None:
        file_rules = [r for r in rules if r.meta.scope is not Scope.CHANGE]
        for fs in self.files:
            change, ctx = fs.change, fs.ctx
            skipped = sorted(f for f in change.flags if f.startswith(SKIPPED_PREFIX))
            for message in change.issues:
                self.issue("file", message, path=change.path)
            if FLAG_INVALID_PATH in change.flags:
                fs.mark(CoverageStatus.SKIPPED, "invalid path")
            for flag in skipped:
                if flag != SKIPPED_PREFIX + FLAG_INVALID_PATH:
                    fs.mark(CoverageStatus.SKIPPED, "skipped: " + flag[len(SKIPPED_PREFIX) :])
            if fs.status is CoverageStatus.SKIPPED:
                continue
            if change.kind is not FileKind.TEXT:
                selected = [
                    r
                    for r in file_rules
                    if r.meta.scope is Scope.FILE
                    and change.kind in r.meta.kinds
                    and _applies(r.meta, ctx.language, ctx.file_class)
                ]
                if not selected:
                    fs.mark(CoverageStatus.SKIPPED, _skip_reason(change))
                    continue
            elif change.new_text is None and change.old_text is None:
                fs.mark(CoverageStatus.SKIPPED, "no content")
                continue
            else:
                selected = [
                    r
                    for r in file_rules
                    if FileKind.TEXT in r.meta.kinds
                    and _applies(r.meta, ctx.language, ctx.file_class)
                ]
                for reason in ctx.text_issues:
                    fs.mark(CoverageStatus.PARTIAL, reason)
                if ctx.long_lines:
                    fs.mark(
                        CoverageStatus.PARTIAL,
                        f"{len(ctx.long_lines)} changed line(s) over "
                        f"{MAX_LINE_CHARS} characters not scanned",
                    )
            for rule in selected:
                if not self.schedulable(rule, fs):
                    continue
                self.run_file_rule(rule, fs)

    def run_file_rule(self, rule: Rule, fs: _FileState) -> None:
        result = self.call(rule, fs.ctx)
        if result.error is not None:
            self.rule_error(rule, fs, f"rule raised {result.error}")
            return
        raws = self.anchor_all(rule, fs, result.hits, fs.ctx)
        if result.gap is not None:
            fs.mark(CoverageStatus.PARTIAL, f"{rule.id}: {result.gap}")
        if result.overflow:
            fs.mark(CoverageStatus.PARTIAL, f"rule {rule.id} reported too many hits")
            self.issue(
                "rule-hits",
                f"rule reported more than {MAX_HITS_PER_CALL} hits; the rest were not read",
                path=fs.change.path,
                rule=rule.id,
            )
        if rule.meta.scope is Scope.LINE and rule.meta.introduced_only:
            raws = self.introduced(rule, fs, raws)
        self.raws.extend(raws)

    def run_change(self, rules: Sequence[Rule]) -> None:
        change_rules = [r for r in rules if r.meta.scope is Scope.CHANGE]
        if not change_rules:
            return
        context = ChangeContext(self.changeset, [fs.ctx for fs in self.files])
        for rule in change_rules:
            if not self.schedulable(rule, None):
                self.issue("rule-budget", "change rule not run: time budget spent", rule=rule.id)
                continue
            result = self.call(rule, context)
            if result.error is not None:
                self.rule_error(rule, None, f"rule raised {result.error}")
                continue
            if result.gap is not None:
                self.issue("rule-partial", "rule could not fully check the change", rule=rule.id)
            if result.overflow:
                self.issue(
                    "rule-hits",
                    f"rule reported more than {MAX_HITS_PER_CALL} hits; the rest were not read",
                    rule=rule.id,
                )
            for hit in result.hits:
                if not isinstance(hit, Hit) or hit.path is None or hit.path not in self.by_path:
                    self.rule_error(rule, None, "rule reported a hit without a changed path")
                    continue
                fs = self.by_path[hit.path]
                try:
                    raw = self.anchor(rule, fs, hit, fs.ctx)
                except _InvalidHit:
                    self.rule_error(rule, fs, "rule reported a hit with an invalid location")
                    continue
                if raw is not None:
                    self.raws.append(raw)


def _match(fs: _FileState, fresh: list[_Raw], old: list[_Raw]) -> set[int]:
    """IDs of new raws an old raw of the same rule cancels (see module docstring, step 4)."""
    used = [False] * len(old)
    same: dict[tuple[int | None, str | None], deque[int]] = defaultdict(deque)
    moved: dict[str, deque[int]] = defaultdict(deque)
    for i, raw in enumerate(old):
        ident = normalize(raw.evidence) if raw.evidence is not None else None
        same[(fs.hunk_of(Side.OLD, raw.line or 0), ident)].append(i)
        moved[ident if ident is not None else normalize(raw.text() or "")].append(i)
    dropped: set[int] = set()
    for raw in fresh:
        ident = normalize(raw.evidence) if raw.evidence is not None else None
        hunk = fs.hunk_of(Side.NEW, raw.line or 0)
        match = _take(same.get((hunk, ident)), used) if hunk is not None else None
        if match is None:
            key = ident if ident is not None else normalize(raw.text() or "")
            match = _take(moved.get(key), used)
        if match is not None:
            used[match] = True
            dropped.add(id(raw))
    return dropped


def _take(queue: deque[int] | None, used: list[bool]) -> int | None:
    while queue:
        i = queue[0]
        if used[i]:
            queue.popleft()
            continue
        return i
    return None


# --- Finishing: dedupe, severity, ignores, redaction, fingerprints, verdict ----------------


def _blocks(severity: Severity, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    return severity >= Severity(fail_on)


def _ignores(fs: _FileState) -> dict[int, list[_Ignore]]:
    """Inline ignore comments of a file, by the line each one targets."""
    if fs._ignores is not None:
        return fs._ignores
    table: dict[int, list[_Ignore]] = defaultdict(list)
    ctx = fs.ctx
    text = ctx.new_text or ""
    if _IGNORE_WORD in text:
        index = ctx.line_index
        for comment in ctx.comments():
            content = text[comment.content_start : comment.content_end]
            pos = content.find(_IGNORE_WORD)
            first_line = index.line_of(comment.start)
            while pos >= 0:
                offset = comment.content_start + pos
                line = index.line_of(offset)
                code_before = (
                    line == first_line and text[index.line_start(line) : comment.start].strip()
                )
                targets = (line,) if code_before else (line, line + 1)
                match = _IGNORE.match(text, offset, comment.content_end)
                token = match.group("rule") if match else ""
                reason = (match.group("reason") or "").strip() if match else ""
                valid = bool(match and match.group("colon") and RULE_ID.fullmatch(token) and reason)
                entry = _Ignore(
                    line, targets, token, reason or None, valid, line in ctx.added_lines
                )
                for target in targets:
                    table[target].append(entry)
                pos = content.find(_IGNORE_WORD, pos + len(_IGNORE_WORD))
    fs._ignores = table
    return table


@dataclass(slots=True)
class _Prepared:
    raw: _Raw
    snippet: str | None
    message: str
    evidence: str | None
    text: str
    suppressed: tuple[str, Literal["config", "inline"]] | None = None
    fingerprint: str = ""


def _fingerprint(rule: str, path: str, side: str, text: str, index: int) -> str:
    payload = json.dumps([rule, path, side, text, index], ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()[:16]


class _Finisher:
    def __init__(self, review: _Review, fail_on: FailOn, severities: dict[str, Severity]) -> None:
        self.review = review
        self.fail_on = fail_on
        self.severities = severities
        self.proposed: list[ProposedIgnore] = []
        self.notes: dict[tuple[str, str], ConfigNote] = {}
        self._config: dict[tuple[str, str], str | None] = {}

    def config_reason(self, raw: _Raw) -> str | None:
        key = (raw.rule.id, raw.file.change.path)
        if key not in self._config:
            reason = self.review.policy.ignore_reason(*key)
            self._config[key] = reason
            if reason is not None and raw.rule.meta.non_waivable:
                self.notes[key] = ConfigNote(key[0], key[1], reason)
        return self._config[key]

    def prepare(self, raw: _Raw, secrets: Sequence[str]) -> _Prepared:
        line_text = raw.text()
        snippet: str | None = None
        text = ""
        if line_text is not None:
            redacted = redact.redact_line(line_text, raw.line or 0, raw.spans, secrets)
            text = _line_text(redacted)
            snippet = redacted
            if len(snippet) > MAX_SNIPPET_CHARS:
                snippet = snippet[:MAX_SNIPPET_CHARS] + "…"
        message = redact.redact_text(raw.message or raw.rule.meta.title, secrets) or ""
        evidence = redact.redact_text(raw.evidence, secrets)
        return _Prepared(raw, snippet, message, evidence, text)

    def inline(self, raws: list[_Raw]) -> dict[int, str]:
        """Apply inline ignores; return honoured reasons by raw id and record proposals."""
        honoured: dict[int, str] = {}
        allow = bool(self.review.policy.allow_inline_ignores)
        for raw in raws:
            if raw.side is not Side.NEW or raw.line is None or raw.file.ctx.new_text is None:
                continue
            comments = _ignores(raw.file).get(raw.line)
            if not comments:
                continue
            ignorable = inline_ignorable(raw.rule.meta)
            for comment in comments:
                if (
                    comment.token == raw.rule.id
                    and comment.valid
                    and ignorable
                    and allow
                    and (not comment.changed)
                ):
                    honoured[id(raw)] = comment.reason or ""
                    break
            if id(raw) in honoured:
                continue
            for comment in comments:
                if comment.token != raw.rule.id and "*" not in comment.token:
                    continue
                if not comment.valid:
                    why = "malformed"
                elif not ignorable:
                    why = "not-ignorable"
                elif comment.changed:
                    why = "added-by-change"
                else:
                    why = "inline-ignores-disabled"
                self.proposed.append(
                    ProposedIgnore(
                        path=raw.file.change.path,
                        line=comment.line,
                        rule=comment.token,
                        reason=comment.reason,
                        target_rule=raw.rule.id,
                        target_line=raw.line,
                        severity=raw.severity,
                        why=why,
                        comment_changed=comment.changed,
                    )
                )
        return honoured

    def suppression_findings(self) -> list[_Raw]:
        review = self.review
        entry = review.registry.get(_SUPPRESSION_RULE)
        if entry is None or not review.policy.enabled(entry.meta):
            return []
        added: list[_Raw] = []
        candidates = sorted(
            (p for p in self.proposed if p.comment_changed),
            key=lambda p: (-p.severity.rank, p.path, p.line),
        )
        for p in candidates:
            fs = review.by_path[p.path]
            message = f"Inline ignore for {p.target_rule} added by this change"
            raw = _Raw(
                entry,
                fs,
                Side.NEW,
                p.line,
                None,
                None,
                message,
                p.target_rule,
                (),
                fs.ctx.lines,
                p.severity,
                _blocks(p.severity, self.fail_on),
            )
            added.append(raw)
        return added

    def finish(self) -> tuple[list[Finding], list[Suppressed]]:
        review = self.review
        raws: list[_Raw] = []
        seen: set[tuple[str, str, Side, int | None]] = set()
        for raw in review.raws:
            if raw.key in seen:
                continue
            seen.add(raw.key)
            raw.severity = self.severities[raw.rule.id]
            raw.blocking = _blocks(raw.severity, self.fail_on)
            raws.append(raw)
        config: dict[int, str] = {}
        for raw in raws:
            reason = self.config_reason(raw)
            if reason is not None:
                config[id(raw)] = reason
        honoured = self.inline([r for r in raws if id(r) not in config])
        for raw in self.suppression_findings():
            if raw.key in seen:
                continue
            seen.add(raw.key)
            raws.append(raw)
            reason = self.config_reason(raw)
            if reason is not None:
                config[id(raw)] = reason
        secrets = sorted(review.secrets, key=lambda s: (-len(s), s))
        prepared = [self.prepare(raw, secrets) for raw in raws]
        for item in prepared:
            if id(item.raw) in config:
                item.suppressed = (config[id(item.raw)], "config")
            elif id(item.raw) in honoured:
                item.suppressed = (honoured[id(item.raw)], "inline")
        prepared.sort(key=lambda p: p.raw.sort_key())
        occurrences: defaultdict[tuple[str, str, str], int] = defaultdict(int)
        for item in prepared:
            raw = item.raw
            ident = (raw.rule.id, raw.file.change.path, item.text)
            item.fingerprint = _fingerprint(
                raw.rule.id, raw.file.change.path, raw.side.value, item.text, occurrences[ident]
            )
            occurrences[ident] += 1
        findings: list[Finding] = []
        suppressed: list[Suppressed] = []
        for item in prepared:
            finding = self.finding(item)
            if item.suppressed is None:
                findings.append(finding)
            else:
                suppressed.append(Suppressed(finding, item.suppressed[0], item.suppressed[1]))
        return findings, suppressed

    def finding(self, item: _Prepared) -> Finding:
        raw = item.raw
        meta = raw.rule.meta
        return Finding(
            fingerprint=item.fingerprint,
            rule=meta.id,
            severity=raw.severity,
            blocking=raw.blocking,
            path=raw.file.change.path,
            old_path=raw.file.change.old_path,
            side=raw.side,
            line=raw.line,
            end_line=raw.end_line,
            column=raw.column,
            title=meta.title,
            message=item.message,
            hint=meta.hint,
            snippet=item.snippet,
            evidence=item.evidence,
        )


def _cap(findings: list[Finding], what: str, review: _Review) -> tuple[Finding, ...]:
    if len(findings) <= MAX_FINDINGS:
        return tuple(findings)
    keep = {id(f) for f in [f for f in findings if f.blocking][:MAX_FINDINGS]}
    for f in findings:
        if len(keep) >= MAX_FINDINGS:
            break
        keep.add(id(f))
    review.issue(
        "finding-cap",
        f"{len(findings) - MAX_FINDINGS} {what} beyond the {MAX_FINDINGS}-finding cap "
        "were not reported",
        incomplete=False,
    )
    return tuple(f for f in findings if id(f) in keep)


def review(
    changeset: Changeset,
    *,
    registry: Registry,
    policy: Policy,
    rule_budget_s: float = DEFAULT_RULE_BUDGET_S,
    total_budget_s: float = DEFAULT_TOTAL_BUDGET_S,
    clock: Callable[[], float] = time.perf_counter,
) -> EngineResult:
    """Run every enabled rule of ``registry`` over ``changeset`` (see the module docstring)."""
    run = _Review(changeset, registry, policy, rule_budget_s, total_budget_s, clock)
    fail_on = policy.fail_on
    if fail_on not in _FAIL_ON:
        run.issue("policy", "policy has an unknown fail_on value; using 'error'")
        fail_on = "error"
    for message in changeset.issues:
        run.issue("changeset", message)
    rules: list[Rule] = []
    severities: dict[str, Severity] = {}
    for rule in registry.all():
        if not policy.enabled(rule.meta):
            continue
        rules.append(rule)
        severity = policy.severity(rule.meta)
        if not isinstance(severity, Severity):
            run.issue("policy", "policy returned an invalid severity", rule=rule.id)
            severity = rule.meta.severity
        severities[rule.id] = severity
    run.build_files()
    run.run_files(rules)
    run.run_change(rules)
    finisher = _Finisher(run, fail_on, severities)
    findings, suppressed = finisher.finish()
    capped = _cap(findings, "findings", run)
    suppressed_kept = suppressed[:MAX_FINDINGS]
    if len(suppressed) > MAX_FINDINGS:
        run.issue(
            "finding-cap",
            f"{len(suppressed) - MAX_FINDINGS} suppressed findings beyond the "
            f"{MAX_FINDINGS}-finding cap were not reported",
            incomplete=False,
        )
    coverage = tuple(fs.coverage() for fs in run.files)
    if any(f.blocking for f in capped):
        verdict = Verdict.VETOED
    elif any(c.incomplete for c in coverage) or any(i.incomplete for i in run.issues):
        verdict = Verdict.INCOMPLETE
    else:
        verdict = Verdict.CLEAR
    secrets = sorted(run.secrets, key=lambda s: (-len(s), s))
    proposed = tuple(
        sorted(
            (
                dataclasses.replace(p, reason=redact.redact_text(p.reason, secrets))
                for p in finisher.proposed
            ),
            key=lambda p: (run.by_path[p.path].index, p.target_line, p.target_rule, p.line),
        )
    )
    return EngineResult(
        verdict=verdict,
        fail_on=fail_on,  # type: ignore[arg-type]
        findings=capped,
        suppressed=tuple(suppressed_kept),
        proposed_ignores=proposed,
        coverage=coverage,
        issues=tuple(run.issues),
        config_notes=tuple(finisher.notes[k] for k in sorted(finisher.notes)),
        files=len(changeset.files),
        rules_enabled=len(rules),
        rules_run=len(run.ran),
        duration_s=max(0.0, clock() - run.start),
    )
