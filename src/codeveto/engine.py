"""Rule execution: selection, anchoring, filters, ignores, fingerprints, verdict (SPEC 5.2, 5.6).

:func:`review` runs every enabled rule over a :class:`~codeveto.model.Changeset`
and returns an :class:`EngineResult`. Configuration reaches the engine only
through a :class:`Policy` (implemented by ``config.py``; :class:`DefaultPolicy`
otherwise), and the engine applies what the policy returns as is.

Order of work:

1. Every changed file gets a language and file class (``policy.file_class``
   first, then :func:`codeveto.languages.classify`) and a ``FileContext``.
   Files intake skipped (``skipped:<reason>``, ``invalid-path``) are
   ``skipped``; binary, symlink, submodule and LFS-pointer files are
   ``checked`` only when an enabled ``file`` rule handles their kind, else
   ``skipped``. That is benign only for a deleted file, a pure rename, or an
   image binary: one intake identified by magic bytes (``image:<format>``
   flag) under an image file name that is not executable and did not change
   mode. A binary or LFS pointer whose name gives a code language
   (``languages.CODE_LANGUAGES``: a ``.rake`` file or a ``Dangerfile`` with a
   NUL byte, a ``.py`` file stored in LFS) holds code no rule read, so it is
   ``partial`` whatever file rules handle its kind. Lexer and YAML
   ``text_issues`` make a text file ``partial``; of those only ``yaml
   template`` (a Helm chart template, SPEC 14.6) is benign. Long lines do
   not, since ``changed_lines()`` hands them to rules as overlapping windows.
   A rename that changes the file's language or class (``docs/x.txt`` to
   ``.github/workflows/x.yml``, ``notes.txt`` to ``app/tasks.py``) brings in
   text no rule ever read as that kind of file, so it is reviewed as a full
   rewrite: every new-side line is added and every old-side line removed,
   introduced-only pairing (step 4) is skipped for it, and it is never a
   benign pure rename.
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
   reversed ``FileContext`` of ``old_text``). Old hits count on removed lines
   and on the old line next to each deletion point (the line a deletion-point
   anchor stands for). Each hit's *key* is its normalized evidence, or its
   normalized line text when it has none. A new hit is dropped when an
   unused old hit of the same rule has the same key, first in the same hunk,
   else anywhere in the file when the two lines also hold the same code (a
   moved block: the line text with its comments taken out, normalized); each
   old hit cancels at most one new hit. :func:`normalize` strips the ends and
   collapses whitespace runs to one space, so re-indenting does not
   re-report, while a changed argument, string or quote does. The code check
   keeps a coarse key (``eval(variable)``) from pairing a sink the change
   removed in one place with a different one it added in another. An old hit
   cancels a new one only when its effective severity (step 6) is at least
   the new hit's, so a pre-existing warning that the change turns into an
   error is reported.
5. Exceptions and budgets: a rule that raises (anything but
   ``KeyboardInterrupt``: ``SystemExit`` and ``GeneratorExit`` too) keeps the
   hits it yielded before, and its file becomes ``partial`` with an issue
   naming the rule and file (only the exception's type name is shown, never
   its text). :class:`~codeveto.rules.base.PartialCoverage` makes the file
   ``partial`` with the rule's reason. Rule time is measured per call; on
   POSIX in the main thread an interval timer (``SIGALRM``) also interrupts a
   call that outlives its rule's remaining budget or the review's, and the
   previous handler and timer are restored afterwards. Once a rule has spent
   ``rule_budget_s`` in total, or the review ``total_budget_s``, no further
   calls of it (or of any rule) are scheduled, the files left out become
   ``partial`` and an issue naming the rule makes the review incomplete.
   Code that ignores signals (a regex running in C, other threads, Windows)
   cannot be interrupted: callers enforce :func:`hard_deadline_s` with a
   watchdog (see there).
6. Severity and dedupe: a hit's effective severity is the lower of its own
   ``Hit.severity`` (when set) and ``policy.severity``, so a hit never
   exceeds its rule's configured severity; a hit whose ``severity`` exceeds
   the rule's metadata severity is a rule error. Dedupe on ``(rule, path,
   side, line)`` keeps the first hit of the highest effective severity. Then
   config ignores (``policy.ignore_reason``; the policy alone
   enforces the repository-config limits on non-waivable rules, SPEC 6.3),
   inline ignores (SPEC 7.3, see :func:`inline_ignorable` and step 7),
   redaction, stable fingerprints, then a cap of :data:`MAX_FINDINGS` keeping
   blocking findings first, and the verdict.
7. Inline ignores: a ``codeveto-ignore: <rule> -- <reason>`` comment covers
   its own line when code precedes it, else its line and the next. It is
   honoured only when the policy allows inline ignores, the rule is
   :func:`inline_ignorable`, the old side had the same ignore comment at the
   paired line covering the same lines (a comment created around an
   unchanged line does not count, nor one an edit above widened from its own
   line to the next), the covered line is not a pure insertion, and the line
   it covered at the anchor had a hit of the same rule (the rule runs on the
   old side to find out; an ignore that suppressed nothing there cannot
   suppress what the change writes under it). Any other ignore next to a
   finding becomes a :class:`ProposedIgnore` and the finding stays; when
   ``agent/suppression-added`` is registered and enabled, each added or
   edited one also raises that rule at the finding's severity. When the rule
   itself reported the comment's line (its own, weaker hit), the finding with
   the higher severity is kept, so the line is reported once.
8. Redaction: every secret any hit marked (``Hit.redact``) is replaced by
   ``[redacted]`` in every snippet, message, evidence, proposed-ignore text
   and coverage reason the result carries. Secrets rules see added lines
   only, so for a file with old-side findings they also run on its removed
   lines; when that run does not finish, those findings carry no snippet.
   Paths are not redacted: a secret in a file name stays visible.
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import json
import re
import signal
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from types import FrameType
from typing import Literal, Protocol

from codeveto import images, languages, redact
from codeveto.git import FLAG_IMAGE_PREFIX, FLAG_INVALID_PATH, FLAG_MODE_CHANGE, SKIPPED_PREFIX
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Hunk, Side, git_lines
from codeveto.rules.base import (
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
from codeveto.yamltemplate import REASON_YAML_TEMPLATE

__all__ = [
    "ALWAYS_RUN_PACKS",
    "BENIGN_REASONS",
    "DEFAULT_RULE_BUDGET_S",
    "DEFAULT_TOTAL_BUDGET_S",
    "HARD_DEADLINE_GRACE_S",
    "LANGUAGE_PACKS",
    "MAX_FINDINGS",
    "MAX_HITS_PER_CALL",
    "MAX_SNIPPET_CHARS",
    "REASON_DELETED",
    "REASON_IMAGE_BINARY",
    "REASON_PURE_RENAME",
    "REASON_YAML_TEMPLATE",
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
    "hard_deadline_s",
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
HARD_DEADLINE_GRACE_S = 30.0
"""Slack :func:`hard_deadline_s` adds on top of the budgets."""

LANGUAGE_PACKS = frozenset(
    {
        "python",
        "js",
        "go",
        "rust",
        "shell",
        "docker",
        "sql",
        "java",
        "kotlin",
        "scala",
        "groovy",
        "csharp",
        "cpp",
        "swift",
        "php",
        "ruby",
        "perl",
        "elixir",
        "powershell",
        "terraform",
        "k8s",
    }
)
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
BENIGN_REASONS = frozenset(
    {REASON_DELETED, REASON_PURE_RENAME, REASON_IMAGE_BINARY, REASON_YAML_TEMPLATE}
)
"""Coverage reasons that do not make a review incomplete (SPEC 5.6, 14.6)."""

_KIND_REASONS: dict[FileKind, str] = {
    FileKind.BINARY: "binary file",
    FileKind.SYMLINK: "symlink",
    FileKind.SUBMODULE: "submodule",
    FileKind.LFS_POINTER: "LFS pointer",
}
_UNREAD_CODE_KINDS: dict[FileKind, str] = {
    FileKind.BINARY: "binary content of a {} file was not reviewed",
    FileKind.LFS_POINTER: "{} file stored in Git LFS was not reviewed",
}
_SUPPRESSION_RULE = "agent/suppression-added"
_EXECUTABLE = "100755"
_ALARM_REPEAT_S = 0.05


def hard_deadline_s(
    total_budget_s: float = DEFAULT_TOTAL_BUDGET_S, rule_budget_s: float = DEFAULT_RULE_BUDGET_S
) -> float:
    """Wall-clock seconds after which a caller should abandon :func:`review`.

    The engine stops scheduling rules once ``total_budget_s`` is spent and
    interrupts a running rule with ``SIGALRM`` where it can. Where it cannot
    (Windows, a review outside the main thread, a rule stuck in C code such
    as a backtracking regex, which holds off signal handlers), only the
    caller can stop it: the CLI runs a watchdog thread that, if ``review``
    has not returned within this many seconds of starting, reports the review
    ``incomplete`` ("rule run exceeded its hard deadline") and exits with code
    2 without waiting for the rule.
    """
    return total_budget_s + rule_budget_s + HARD_DEADLINE_GRACE_S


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
    ``rule-timeout``, ``total-budget``, ``finding-cap``); ``message`` is text
    CodeVeto wrote, never repository text (paths are kept apart in ``path``).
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
    ``not-ignorable``, ``added-by-change`` (the old side had no such
    comment at this line), ``covers-added-line`` (an unchanged comment whose
    covered line is new: inserted by the change, or rewritten where the rule
    had no hit at the anchor) or ``inline-ignores-disabled``;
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
    """Key normalization for the introduced-only filter: strip, collapse whitespace runs."""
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


def _is_benign_image(change: FileChange) -> bool:
    return (
        change.kind is FileKind.BINARY
        and any(f.startswith(FLAG_IMAGE_PREFIX) for f in change.flags)
        and images.has_image_name(change.path)
        and change.status in (FileStatus.ADDED, FileStatus.MODIFIED, FileStatus.RENAMED)
        and change.new_mode != _EXECUTABLE
        and FLAG_MODE_CHANGE not in change.flags
        and (change.old_mode is None or change.old_mode == change.new_mode)
    )


def _skip_reason(change: FileChange, *, reclassified: bool = False) -> str:
    if change.status is FileStatus.DELETED:
        return REASON_DELETED
    if not reclassified and _is_pure_rename(change):
        return REASON_PURE_RENAME
    if _is_benign_image(change):
        return REASON_IMAGE_BINARY
    return _KIND_REASONS.get(change.kind, "not reviewable")


def _as_rewrite(change: FileChange) -> FileChange:
    """``change`` with every new line added and every old line removed, in one hunk."""
    old_count, new_count = len(git_lines(change.old_text)), len(git_lines(change.new_text))
    hunks: tuple[Hunk, ...] = ()
    if old_count or new_count:
        hunks = (Hunk(1 if old_count else 0, old_count, 1 if new_count else 0, new_count),)
    return dataclasses.replace(
        change,
        added_lines=frozenset(range(1, new_count + 1)),
        removed_lines=frozenset(range(1, old_count + 1)),
        hunks=hunks,
    )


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


def _paired_old_lines(change: FileChange) -> dict[int, int]:
    """Old line each deletion point stands for, mapped to its hunk index.

    A deletion point is the new line before a pure deletion (``new_start``),
    which is old line ``old_start - 1``; a deletion at the top anchors at new
    line 1, the old line right after the removed block.
    """
    old_count = len(git_lines(change.old_text))
    paired: dict[int, int] = {}
    for i, h in enumerate(change.hunks):
        if not h.is_pure_deletion:
            continue
        line = h.old_start - 1 if h.new_start >= 1 else h.old_start + h.old_count
        if 1 <= line <= old_count:
            paired.setdefault(line, i)
    return paired


def _old_line_of(change: FileChange, line: int) -> int:
    """Old line number of new line ``line``, which no hunk changed."""
    delta = 0
    for h in change.hunks:
        new_end = h.new_start + h.new_count - 1 if h.new_count else h.new_start
        if line > new_end:
            delta += h.old_count - h.new_count
    return line + delta


class _InvalidHit(Exception):
    pass


class _InvalidSeverity(_InvalidHit):
    pass


class _RuleTimeout(BaseException):
    """Raised inside a running rule by the interval timer once its budget is spent."""


class _Alarm:
    """Interrupts a rule call with ``SIGALRM`` (POSIX, main thread only).

    The previous handler and timer are saved on entry and restored on exit;
    a timer that was pending is re-armed with the time it had left (or fires
    right away if that has passed). The handler raises only while a rule call
    is armed, and it repeats every ``_ALARM_REPEAT_S`` seconds so a rule that
    swallows the first interruption gets another.
    """

    def __init__(self) -> None:
        self.enabled = (
            hasattr(signal, "setitimer")
            and hasattr(signal, "SIGALRM")
            and threading.current_thread() is threading.main_thread()
        )
        self.armed = False
        self._old_handler: object = None
        self._old_timer: tuple[float, float] = (0.0, 0.0)
        self._entered = 0.0

    def _handle(self, signum: int, frame: FrameType | None) -> None:
        if self.armed:
            raise _RuleTimeout

    def __enter__(self) -> _Alarm:
        if self.enabled:
            try:
                self._old_handler = signal.signal(signal.SIGALRM, self._handle)
            except (ValueError, OSError):
                self.enabled = False
                return self
            self._old_timer = signal.setitimer(signal.ITIMER_REAL, 0)
            self._entered = time.monotonic()
        return self

    def __exit__(self, *exc: object) -> None:
        if not self.enabled:
            return
        self.armed = False
        signal.setitimer(signal.ITIMER_REAL, 0)
        old = self._old_handler
        signal.signal(signal.SIGALRM, old if old is not None else signal.SIG_DFL)  # type: ignore[arg-type]
        delay, interval = self._old_timer
        if delay > 0:
            left = delay - (time.monotonic() - self._entered)
            signal.setitimer(signal.ITIMER_REAL, max(left, 0.001), interval)

    def arm(self, seconds: float) -> None:
        if self.enabled:
            self.armed = True
            signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.001), _ALARM_REPEAT_S)

    def disarm(self) -> None:
        if self.enabled:
            self.armed = False
            signal.setitimer(signal.ITIMER_REAL, 0)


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
    hit_severity: Severity | None = None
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

    def match_key(self) -> str:
        """Identity for the introduced-only filter (module docstring, step 4)."""
        return normalize(self.evidence if self.evidence is not None else self.text() or "")


@dataclass(frozen=True, slots=True)
class _Ignore:
    line: int
    first_line: int
    targets: tuple[int, ...]
    token: str
    reason: str | None
    valid: bool


_IGNORE_WORD = "codeveto-ignore"
# Linear: the possessive [ \t]*+ keeps every blank, and after an empty rule the
# "(?<=[ \t])--" branch stands for the blanks [ \t]+ could have taken back.
_IGNORE = re.compile(
    r"codeveto-ignore(?P<colon>:?)[ \t]*+(?P<rule>[^\s]{0,200})"
    r"(?:(?:[ \t]+|(?<=[ \t]))--(?:[ \t]+(?P<reason>[^\r\n]{0,500}))?)?"
)


def _parse_ignores(ctx: FileContext) -> list[_Ignore]:
    """Every ``codeveto-ignore`` occurrence inside a comment of ``ctx``'s new side."""
    text = ctx.new_text or ""
    found: list[_Ignore] = []
    if _IGNORE_WORD not in text:
        return found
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
            match = _IGNORE.match(text, offset, comment.content_end)
            token = match.group("rule") if match else ""
            reason = (match.group("reason") or "").strip() if match else ""
            valid = bool(match and match.group("colon") and RULE_ID.fullmatch(token) and reason)
            targets = (line,) if code_before else (line, line + 1)
            found.append(_Ignore(line, first_line, targets, token, reason or None, valid))
            pos = content.find(_IGNORE_WORD, pos + len(_IGNORE_WORD))
    return found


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
        self._paired: dict[int, int] | None = None
        self._old_valid: list[int] | None = None
        self._old_ctx: FileContext | None = None
        self._old_ctx_built = False
        self._ignores: dict[int, list[tuple[_Ignore, bool]]] | None = None
        self.old_unscanned = False  # removed lines not fully scanned for secrets
        self.reclassified = False  # a rename into another language or class
        self.old_hits: dict[str, frozenset[int] | None] = {}  # rule id -> old anchored lines

    def mark(self, status: CoverageStatus, reason: str) -> None:
        if _STATUS_RANK[status] > _STATUS_RANK[self.status]:
            self.status = status
        if reason not in self.reasons:
            self.reasons.append(reason)

    def valid(self, side: Side) -> list[int]:
        if side not in self._valid:
            if side is Side.NEW:
                lines = set(self.change.added_lines) | set(self.ctx.deletion_points)
            else:
                lines = set(self.change.removed_lines)
            self._valid[side] = sorted(lines)
        return self._valid[side]

    def paired(self) -> dict[int, int]:
        if self._paired is None:
            self._paired = _paired_old_lines(self.change)
        return self._paired

    def old_run_valid(self) -> list[int]:
        """Anchors of an old-side run: removed lines and deletion-point partners."""
        if self._old_valid is None:
            self._old_valid = sorted(set(self.change.removed_lines) | set(self.paired()))
        return self._old_valid

    def hunk_of(self, side: Side, line: int) -> int | None:
        if side not in self._hunk_of:
            table: dict[int, int] = {}
            for i, h in enumerate(self.change.hunks):
                for n in h.new_lines if side is Side.NEW else h.old_lines:
                    table[n] = i
                if side is Side.NEW and h.is_pure_deletion:
                    table.setdefault(max(h.new_start, 1), i)
            if side is Side.OLD:
                for n, i in self.paired().items():
                    table.setdefault(n, i)
            self._hunk_of[side] = table
        return self._hunk_of[side].get(line)

    def pure_insertion(self, line: int) -> bool:
        hunk = self.hunk_of(Side.NEW, line)
        return hunk is not None and self.change.hunks[hunk].is_pure_insertion


# --- The review ------------------------------------------------------------------------


@dataclass(slots=True)
class _Call:
    hits: list[object] = field(default_factory=list)
    error: str | None = None
    gap: str | None = None
    overflow: bool = False
    timed_out: bool = False


class _Review:
    def __init__(
        self,
        changeset: Changeset,
        registry: Registry,
        policy: Policy,
        rule_budget_s: float,
        total_budget_s: float,
        clock: Callable[[], float],
        alarm: _Alarm,
    ) -> None:
        self.changeset = changeset
        self.registry = registry
        self.policy = policy
        self.rule_budget_s = rule_budget_s
        self.total_budget_s = total_budget_s
        self.clock = clock
        self.alarm = alarm
        self.start = clock()
        self.issues: list[Issue] = []
        self.secrets: set[str] = set()
        self.rule_time: defaultdict[str, float] = defaultdict(float)
        self.exhausted: set[str] = set()
        self.out_of_time = False
        self.ran: set[str] = set()
        self.raws: list[_Raw] = []
        self.severities: dict[str, Severity] = {}  # policy severity by rule id, set by _run
        self.rule_errors: set[tuple[str, str | None]] = set()
        self.files: list[_FileState] = []
        self.by_path: dict[str, _FileState] = {}
        self._classified: dict[tuple[str, str | None, str | None], tuple[str, str]] = {}

    def effective(self, raw: _Raw) -> Severity:
        """The lower of the hit's own severity and the rule's policy severity."""
        policy = self.severities.get(raw.rule.id, raw.rule.meta.severity)
        if raw.hit_severity is None or raw.hit_severity >= policy:
            return policy
        return raw.hit_severity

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

    def spend_total(self) -> None:
        if not self.out_of_time:
            self.out_of_time = True
            self.issue(
                "total-budget",
                f"the {self.total_budget_s:g}-second rule time budget was spent; "
                "the remaining rule runs were not scheduled",
            )

    def schedulable(self, rule: Rule, fs: _FileState | None) -> bool:
        """May ``rule`` run now? Marks the file when not."""
        if self.clock() - self.start >= self.total_budget_s:
            self.spend_total()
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
        left = min(
            self.rule_budget_s - self.rule_time[rule.id],
            self.total_budget_s - (started - self.start),
        )
        try:
            try:
                self.alarm.arm(left)
                iterator = iter(rule.func(arg))  # type: ignore[arg-type]
                for hit in iterator:
                    result.hits.append(hit)
                    if len(result.hits) >= MAX_HITS_PER_CALL:
                        result.overflow = True
                        close = getattr(iterator, "close", None)
                        if close is not None:
                            close()
                        break
            finally:
                self.alarm.disarm()
        except _RuleTimeout:
            result.timed_out = True
        except PartialCoverage as exc:
            result.gap = exc.reason
        except KeyboardInterrupt:
            raise
        except BaseException as exc:  # SystemExit, GeneratorExit and the like are rule bugs too
            result.error = type(exc).__name__
        self.ran.add(rule.id)
        self.rule_time[rule.id] += self.clock() - started
        if result.timed_out and self.clock() - self.start >= self.total_budget_s:
            self.spend_total()
        if self.rule_time[rule.id] >= self.rule_budget_s and rule.id not in self.exhausted:
            self.exhausted.add(rule.id)
            self.issue(
                "rule-budget",
                f"rule spent more than its {self.rule_budget_s:g}-second time budget; "
                "it was not run on the remaining files",
                rule=rule.id,
            )
        return result

    def timed_out(self, rule: Rule, fs: _FileState | None) -> None:
        if fs is not None:
            fs.mark(CoverageStatus.PARTIAL, f"rule {rule.id} stopped: time budget spent")
        self.issue(
            "rule-timeout",
            "rule was stopped because it ran past its time budget",
            path=fs.change.path if fs is not None else None,
            rule=rule.id,
        )

    # Contexts.

    def classify(self, path: str, text: str | None, mode: str | None) -> tuple[str, str]:
        key = (path, text, mode)
        if key not in self._classified:
            self._classified[key] = self._classify(path, text, mode)
        return self._classified[key]

    def _classify(self, path: str, text: str | None, mode: str | None) -> tuple[str, str]:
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
            reclassified = (
                change.status is FileStatus.RENAMED
                and change.old_path is not None
                and self.classify(change.old_path, change.old_text, change.old_mode)
                != (language, file_class)
            )
            if reclassified and change.kind is FileKind.TEXT:
                change = _as_rewrite(change)
            fs = _FileState(
                index, change, FileContext(change, language, file_class, self.changeset)
            )
            fs.reclassified = reclassified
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
        # Span by span: one bad span makes the hit a rule error, but the secrets
        # its good spans mark must still be hidden in every other finding.
        bad = False
        for span in hit.redact:
            try:
                self.secrets.update(redact.secret_values(lines, (span,)))
            except redact.SpanError:
                bad = True
        if bad:
            raise _InvalidHit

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
        new side (removed lines and deletion-point partners).
        """
        side = hit.side
        lines = ctx.lines if side is Side.NEW else ctx.old_lines
        self.collect_secrets(hit, lines)
        if hit.severity is not None and hit.severity > rule.meta.severity:
            raise _InvalidSeverity
        old_run = old_valid is not None
        if hit.line is None:
            if rule.meta.scope is Scope.LINE or not _file_level_ok(fs.change) or old_run:
                raise _InvalidHit
            return _Raw(
                rule,
                fs,
                side,
                None,
                None,
                None,
                hit.message,
                hit.evidence,
                hit.redact,
                lines,
                hit.severity,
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
            rule,
            fs,
            side,
            line,
            end_line,
            column,
            hit.message,
            hit.evidence,
            hit.redact,
            lines,
            hit.severity,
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
        old_valid = fs.old_run_valid() if old_run else None
        for hit in hits:
            try:
                if not isinstance(hit, Hit) or hit.path is not None:
                    raise _InvalidHit
                raw = self.anchor(rule, fs, hit, ctx, old_valid)
            except _InvalidHit as exc:
                if not old_run:
                    self.rule_error(rule, fs, _invalid_message(exc))
                continue
            if raw is not None:
                raws.append(raw)
        return raws

    # Introduced-only.

    def introduced(self, rule: Rule, fs: _FileState, raws: list[_Raw]) -> list[_Raw]:
        fresh = [r for r in raws if r.side is Side.NEW and r.line is not None]
        if not fresh or fs.reclassified:
            return raws  # nothing to pair, or the old side was another kind of file
        old_ctx = self.old_context(fs)
        if old_ctx is None or not _applies(rule.meta, old_ctx.language, old_ctx.file_class):
            return raws
        if not self.schedulable(rule, None):
            return raws
        result = self.call(rule, old_ctx)
        # Anchoring collects the old hits' secrets for redaction in every case.
        old = [
            r
            for r in self.anchor_all(rule, fs, result.hits, old_ctx, old_run=True)
            if r.side is Side.NEW and r.line is not None
        ]
        if result.timed_out:
            self.timed_out(rule, fs)
        if result.error is None and not result.timed_out:
            fs.old_hits.setdefault(rule.id, frozenset(r.line for r in old if r.line is not None))
        if result.error is not None or result.overflow or result.timed_out or not old:
            return raws  # old side unknown or empty: keep every new hit
        new_code, old_code = _CodeText(fs.ctx), _CodeText(old_ctx)
        dropped = _match(
            fs, fresh, old, self.effective, lambda r: new_code(r.line), lambda r: old_code(r.line)
        )
        return [r for r in raws if id(r) not in dropped]

    def old_hit_lines(self, rule: Rule, fs: _FileState) -> frozenset[int] | None:
        """Old-side lines where ``rule`` has a hit (anchored as in step 4), ``None`` if unknown.

        Reuses the introduced-only run when there was one; otherwise runs the
        rule on the old side. Unknown when the rule cannot run there (change
        scope, no old text, not applicable, out of time) or failed.
        """
        if rule.id in fs.old_hits:
            return fs.old_hits[rule.id]
        lines: frozenset[int] | None = None
        old_ctx = self.old_context(fs)
        if (
            rule.meta.scope is not Scope.CHANGE
            and old_ctx is not None
            and FileKind.TEXT in rule.meta.kinds
            and _applies(rule.meta, old_ctx.language, old_ctx.file_class)
            and self.schedulable(rule, None)
        ):
            result = self.call(rule, old_ctx)
            raws = self.anchor_all(rule, fs, result.hits, old_ctx, old_run=True)
            if result.timed_out:
                self.timed_out(rule, fs)
            elif result.error is None:
                lines = frozenset(r.line for r in raws if r.side is Side.NEW and r.line is not None)
        fs.old_hits[rule.id] = lines
        return lines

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
            unread = _UNREAD_CODE_KINDS.get(change.kind)
            if (
                unread is not None
                and change.status is not FileStatus.DELETED
                and ctx.language in languages.CODE_LANGUAGES
            ):
                fs.mark(CoverageStatus.PARTIAL, unread.format(ctx.language))
            if change.kind is not FileKind.TEXT:
                selected = [
                    r
                    for r in file_rules
                    if r.meta.scope is Scope.FILE
                    and change.kind in r.meta.kinds
                    and _applies(r.meta, ctx.language, ctx.file_class)
                ]
                if not selected:
                    fs.mark(
                        CoverageStatus.SKIPPED,
                        _skip_reason(change, reclassified=fs.reclassified),
                    )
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
            for rule in selected:
                if self.schedulable(rule, fs):
                    self.run_file_rule(rule, fs)

    def run_file_rule(self, rule: Rule, fs: _FileState) -> None:
        result = self.call(rule, fs.ctx)
        raws = self.anchor_all(rule, fs, result.hits, fs.ctx)
        if result.error is not None:
            self.rule_error(rule, fs, f"rule raised {result.error}")
        if result.timed_out:
            self.timed_out(rule, fs)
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

    def scan_removed_secrets(self, rules: Sequence[Rule]) -> None:
        """Collect secrets on the removed lines that old-side findings show.

        Secrets rules report added lines only, so a removed line holding a
        secret (it was in the anchor) would reach an old-side snippet as is.
        They run once more on the old side of each file that has such a
        finding; if a run does not finish, those snippets are left out.
        """
        detectors = [
            r
            for r in rules
            if r.meta.scope is not Scope.CHANGE
            and FileKind.TEXT in r.meta.kinds
            and (r.meta.pack == "secrets" or "secrets" in r.meta.tags)
        ]
        files = {
            raw.file.index: raw.file
            for raw in self.raws
            if raw.side is Side.OLD and raw.line is not None
        }
        for fs in files.values():
            ctx = self.old_context(fs)
            if ctx is None:
                continue
            for rule in detectors:
                if not _applies(rule.meta, ctx.language, ctx.file_class):
                    continue
                if not self.schedulable(rule, None):
                    fs.old_unscanned = True
                    continue
                result = self.call(rule, ctx)
                for hit in result.hits:
                    if isinstance(hit, Hit) and hit.side is Side.NEW:
                        try:
                            self.collect_secrets(hit, ctx.lines)
                        except _InvalidHit:
                            fs.old_unscanned = True
                if result.error or result.gap or result.overflow or result.timed_out:
                    fs.old_unscanned = True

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
            if result.timed_out:
                self.timed_out(rule, None)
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
                except _InvalidHit as exc:
                    self.rule_error(rule, fs, _invalid_message(exc))
                    continue
                if raw is not None:
                    self.raws.append(raw)


class _CodeText:
    """Normalized text of a line of ``ctx``'s new side with its comments taken out.

    Comments come from the lexer; each one on the line becomes a space, so
    ``a/*x*/b`` reads ``a b``. Built lazily: only a cross-hunk candidate in the
    introduced-only filter needs it.
    """

    def __init__(self, ctx: FileContext) -> None:
        self.ctx = ctx
        self._spans: tuple[list[int], list[int]] | None = None
        self._cache: dict[int, str] = {}

    def __call__(self, line: int | None) -> str:
        if line is None:
            return ""
        if line not in self._cache:
            self._cache[line] = self._compute(line)
        return self._cache[line]

    def _compute(self, line: int) -> str:
        ctx = self.ctx
        lines, text = ctx.lines, ctx.new_text or ""
        if not 1 <= line <= len(lines):
            return ""
        if self._spans is None:
            comments = sorted((c.start, c.end) for c in ctx.comments())
            self._spans = ([lo for lo, _ in comments], [hi for _, hi in comments])
        starts, ends = self._spans
        lo = ctx.line_index.line_start(line)
        hi = lo + len(lines[line - 1])
        parts: list[str] = []
        pos = lo
        # Comments do not overlap, so their ends are sorted like their starts.
        for i in range(bisect.bisect_right(ends, lo), len(starts)):
            if starts[i] >= hi:
                break
            parts.append(text[pos : max(pos, starts[i])])
            pos = max(pos, min(ends[i], hi))
        parts.append(text[pos:hi])
        return normalize(" ".join(parts))


def _match(
    fs: _FileState,
    fresh: list[_Raw],
    old: list[_Raw],
    effective: Callable[[_Raw], Severity],
    new_code: Callable[[_Raw], str],
    old_code: Callable[[_Raw], str],
) -> set[int]:
    """IDs of new raws an old raw of the same rule cancels (module docstring, step 4).

    In the same hunk the keys must match; across hunks (a moved block) the
    code of the two lines (``new_code``/``old_code``) must match too. An old raw
    cancels only a new raw whose effective severity is at most its own.
    """
    used = [False] * len(old)
    same: dict[tuple[int | None, str], deque[int]] = defaultdict(deque)
    anywhere: dict[tuple[str, str], deque[int]] | None = None
    old_rank = [effective(raw).rank for raw in old]
    keys = [raw.match_key() for raw in old]
    for i, raw in enumerate(old):
        same[(fs.hunk_of(Side.OLD, raw.line or 0), keys[i])].append(i)
    dropped: set[int] = set()
    for raw in fresh:
        key = raw.match_key()
        rank = effective(raw).rank
        hunk = fs.hunk_of(Side.NEW, raw.line or 0)
        match = _take(same.get((hunk, key)), used, old_rank, rank) if hunk is not None else None
        if match is None:
            if anywhere is None:
                anywhere = defaultdict(deque)
                for i, old_raw in enumerate(old):
                    anywhere[(keys[i], old_code(old_raw))].append(i)
            match = _take(anywhere.get((key, new_code(raw))), used, old_rank, rank)
        if match is not None:
            used[match] = True
            dropped.add(id(raw))
    return dropped


def _take(queue: deque[int] | None, used: list[bool], old_rank: list[int], rank: int) -> int | None:
    """The first unused old raw in ``queue`` whose severity rank is at least ``rank``."""
    if not queue:
        return None
    while queue and used[queue[0]]:
        queue.popleft()
    return next((i for i in queue if not used[i] and old_rank[i] >= rank), None)


def _invalid_message(exc: _InvalidHit) -> str:
    if isinstance(exc, _InvalidSeverity):
        return "rule reported a hit above its severity"
    return "rule reported a hit with an invalid location"


# --- Finishing: dedupe, severity, ignores, redaction, fingerprints, verdict ----------------


def _blocks(severity: Severity, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    return severity >= Severity(fail_on)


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


@dataclass(frozen=True, slots=True)
class _Proposal:
    ignore: _Ignore
    changed: bool
    path: str
    target_rule: str
    target_line: int
    severity: Severity
    why: str


class _Finisher:
    def __init__(self, review: _Review, fail_on: FailOn) -> None:
        self.review = review
        self.fail_on = fail_on
        self.proposed: list[_Proposal] = []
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

    def ignores(self, fs: _FileState) -> dict[int, list[tuple[_Ignore, bool]]]:
        """New-side ignore comments by target line, each with "added or edited by the change"."""
        if fs._ignores is not None:
            return fs._ignores
        table: dict[int, list[tuple[_Ignore, bool]]] = defaultdict(list)
        found = _parse_ignores(fs.ctx)
        if found:
            old_ctx = self.review.old_context(fs)
            # An ignore counts as unchanged only if it covered the same lines
            # at the anchor too: an edit before it can open a block comment
            # that turns a trailing ignore into one that also covers the next line.
            old = (
                {(i.line, i.token, i.reason, len(i.targets)) for i in _parse_ignores(old_ctx)}
                if old_ctx is not None
                else set()
            )
            for ignore in found:
                anchor_line = _old_line_of(fs.change, ignore.line)
                changed = ignore.line in fs.change.added_lines or (
                    (anchor_line, ignore.token, ignore.reason, len(ignore.targets)) not in old
                )
                for target in ignore.targets:
                    table[target].append((ignore, changed))
        fs._ignores = table
        return table

    def inline(self, raws: list[_Raw]) -> dict[int, str]:
        """Apply inline ignores; return honoured reasons by raw id and record proposals."""
        honoured: dict[int, str] = {}
        allow = bool(self.review.policy.allow_inline_ignores)
        for raw in raws:
            if raw.side is not Side.NEW or raw.line is None or raw.file.ctx.new_text is None:
                continue
            comments = self.ignores(raw.file).get(raw.line)
            if not comments:
                continue
            ignorable = inline_ignorable(raw.rule.meta)
            inserted = raw.file.pure_insertion(raw.line)
            refused: list[tuple[_Ignore, bool, str]] = []
            for ignore, changed in comments:
                if ignore.token != raw.rule.id and "*" not in ignore.token:
                    continue
                if not ignore.valid:
                    why = "malformed"
                elif not ignorable:
                    why = "not-ignorable"
                elif changed:
                    why = "added-by-change"
                elif inserted:
                    why = "covers-added-line"
                elif not allow:
                    why = "inline-ignores-disabled"
                elif not self.covered_at_anchor(raw, ignore):
                    why = "covers-added-line"
                else:
                    honoured[id(raw)] = ignore.reason or ""
                    break
                refused.append((ignore, changed, why))
            if id(raw) in honoured:
                continue
            for ignore, changed, why in refused:
                self.proposed.append(
                    _Proposal(
                        ignore,
                        changed,
                        raw.file.change.path,
                        raw.rule.id,
                        raw.line,
                        raw.severity,
                        why,
                    )
                )
        return honoured

    def covered_at_anchor(self, raw: _Raw, ignore: _Ignore) -> bool:
        """Did the line ``ignore`` covered at the anchor have a hit of ``raw``'s rule?

        The comment is unchanged, so that line is the comment's old line plus
        the same offset as ``raw.line`` from the comment's new line.
        """
        fs = raw.file
        lines = self.review.old_hit_lines(raw.rule, fs)
        if lines is None or raw.line is None:
            return False
        return _old_line_of(fs.change, ignore.line) + (raw.line - ignore.line) in lines

    def suppression_findings(self) -> list[_Raw]:
        review = self.review
        entry = review.registry.get(_SUPPRESSION_RULE)
        if entry is None or not review.policy.enabled(entry.meta):
            return []
        added: list[_Raw] = []
        candidates = sorted(
            (p for p in self.proposed if p.changed),
            key=lambda p: (-p.severity.rank, p.path, p.ignore.line),
        )
        for p in candidates:
            fs = review.by_path[p.path]
            changed = fs.change.added_lines
            span = range(p.ignore.first_line, p.ignore.line + 1)
            line = next((n for n in span if n in changed), p.target_line)
            message = f"Inline ignore for {p.target_rule} added by this change"
            blocking = _blocks(p.severity, self.fail_on)
            raw = _Raw(
                entry, fs, Side.NEW, line, None, None, message, p.target_rule, (), fs.ctx.lines
            )
            raw.severity, raw.blocking = p.severity, blocking
            added.append(raw)
        return added

    def prepare(self, raw: _Raw, secrets: Sequence[str]) -> _Prepared:
        line_text = raw.text()
        snippet: str | None = None
        text = ""
        if line_text is not None and raw.side is Side.OLD and raw.file.old_unscanned:
            text = normalize(redact.redact_line(line_text, raw.line or 0, raw.spans, secrets))
        elif line_text is not None:
            redacted = redact.redact_line(line_text, raw.line or 0, raw.spans, secrets)
            text = normalize(redacted)
            snippet = redacted
            if len(snippet) > MAX_SNIPPET_CHARS:
                snippet = snippet[:MAX_SNIPPET_CHARS] + "…"
        message = redact.redact_text(raw.message or raw.rule.meta.title, secrets) or ""
        evidence = redact.redact_text(raw.evidence, secrets)
        return _Prepared(raw, snippet, message, evidence, text)

    def finish(self, secrets: Sequence[str]) -> tuple[list[Finding], list[Suppressed]]:
        review = self.review
        raws: list[_Raw] = []
        seen: dict[tuple[str, str, Side, int | None], int] = {}
        for raw in review.raws:
            raw.severity = review.effective(raw)
            raw.blocking = _blocks(raw.severity, self.fail_on)
            at = seen.get(raw.key)
            if at is None:
                seen[raw.key] = len(raws)
                raws.append(raw)
            elif raw.severity > raws[at].severity:
                raws[at] = raw
        config: dict[int, str] = {}
        for raw in raws:
            reason = self.config_reason(raw)
            if reason is not None:
                config[id(raw)] = reason
        honoured = self.inline([r for r in raws if id(r) not in config])
        for raw in self.suppression_findings():
            at = seen.get(raw.key)
            if at is not None:
                # The rule may report the same comment itself (as a warning); the
                # proposal carries the ignored finding's severity, so the higher wins.
                current = raws[at]
                if raw.severity <= current.severity:
                    continue
                config.pop(id(current), None)
                honoured.pop(id(current), None)
                raws[at] = raw
            else:
                seen[raw.key] = len(raws)
                raws.append(raw)
            reason = self.config_reason(raw)
            if reason is not None:
                config[id(raw)] = reason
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
                reason = redact.redact_text(item.suppressed[0], secrets) or ""
                suppressed.append(Suppressed(finding, reason, item.suppressed[1]))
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

    def proposals(self, secrets: Sequence[str]) -> tuple[ProposedIgnore, ...]:
        by_path = self.review.by_path
        items = [
            ProposedIgnore(
                path=p.path,
                line=p.ignore.line,
                rule=redact.redact_text(p.ignore.token, secrets) or "",
                reason=redact.redact_text(p.ignore.reason, secrets),
                target_rule=p.target_rule,
                target_line=p.target_line,
                severity=p.severity,
                why=p.why,
                comment_changed=p.changed,
            )
            for p in self.proposed
        ]
        items.sort(key=lambda p: (by_path[p.path].index, p.target_line, p.target_rule, p.line))
        return tuple(items)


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
    """Run every enabled rule of ``registry`` over ``changeset`` (see the module docstring).

    ``clock`` measures rule time for the budgets (tests inject a fake one);
    the ``SIGALRM`` interruption uses real time. A caller that must bound the
    wall-clock time in every case enforces :func:`hard_deadline_s`.
    """
    with _Alarm() as alarm:
        return _run(changeset, registry, policy, rule_budget_s, total_budget_s, clock, alarm)


def _run(
    changeset: Changeset,
    registry: Registry,
    policy: Policy,
    rule_budget_s: float,
    total_budget_s: float,
    clock: Callable[[], float],
    alarm: _Alarm,
) -> EngineResult:
    run = _Review(changeset, registry, policy, rule_budget_s, total_budget_s, clock, alarm)
    fail_on = policy.fail_on
    if fail_on not in _FAIL_ON:
        run.issue("policy", "policy has an unknown fail_on value; using 'error'")
        fail_on = "error"
    for message in changeset.issues:
        run.issue("changeset", message)
    rules: list[Rule] = []
    severities = run.severities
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
    run.scan_removed_secrets(rules)
    secrets = sorted(run.secrets, key=lambda s: (-len(s), s))
    finisher = _Finisher(run, fail_on)
    findings, suppressed = finisher.finish(secrets)
    capped = _cap(findings, "findings", run)
    if len(suppressed) > MAX_FINDINGS:
        run.issue(
            "finding-cap",
            f"{len(suppressed) - MAX_FINDINGS} suppressed findings beyond the "
            f"{MAX_FINDINGS}-finding cap were not reported",
            incomplete=False,
        )
    coverage = tuple(
        Coverage(
            fs.change.path,
            fs.status,
            ()
            if fs.status is CoverageStatus.CHECKED
            else tuple(redact.redact_text(r, secrets) or "" for r in fs.reasons),
        )
        for fs in run.files
    )
    if any(f.blocking for f in capped):
        verdict = Verdict.VETOED
    elif any(c.incomplete for c in coverage) or any(i.incomplete for i in run.issues):
        verdict = Verdict.INCOMPLETE
    else:
        verdict = Verdict.CLEAR
    notes = tuple(
        dataclasses.replace(n, reason=redact.redact_text(n.reason, secrets) or "")
        for _, n in sorted(finisher.notes.items())
    )
    return EngineResult(
        verdict=verdict,
        fail_on=fail_on,  # type: ignore[arg-type]
        findings=capped,
        suppressed=tuple(suppressed[:MAX_FINDINGS]),
        proposed_ignores=finisher.proposals(secrets),
        coverage=coverage,
        issues=tuple(run.issues),
        config_notes=notes,
        files=len(changeset.files),
        rules_enabled=len(rules),
        rules_run=len(run.ran),
        duration_s=max(0.0, clock() - run.start),
    )
