"""AI review packets (SPEC 9.1): what a model sees of a change, and nothing more.

:func:`build` turns a :class:`~codeveto.model.Changeset` into a
:class:`PacketSet`:

1. **Files.** A file is never packetized when its path (or old path) is
   sensitive (:func:`sensitive_path`, ported from the legacy
   ``_sensitive_path``: ``.env*``, ``*.pem``, ``*.key``, ``*.p12``, ``*.pfx``,
   SSH ``id_*`` keys, ``.npmrc``, ``.pypirc``, ``.netrc``,
   ``.git-credentials``, ``.aws/credentials``, or a path that itself looks like
   a credential); when intake did not read it, it is not text (binary,
   symlink, submodule, LFS pointer), it was deleted, or its class is
   ``lockfile``, ``generated``, ``vendored`` or ``minified``. Each such file
   gets an ``ai.coverage`` entry with the reason (``sensitive_path``,
   ``not_read``, ``binary``, ...).
2. **Secrets.** Before anything is encoded, every line of both sides of every
   remaining file passes the secrets detectors: each registered rule of the
   ``secrets`` pack (and any rule tagged ``secrets``) runs on the whole side,
   every line treated as added, regardless of the review policy. Each
   ``Hit.redact`` span becomes ``[REDACTED:<rule id>]``; a hit without spans
   redacts its whole lines, a file-level hit its whole side. Every value a
   span covered is also replaced wherever else it occurs (in any file), as
   :mod:`codeveto.redact` does for findings. A detector that fails on a file
   keeps that file out (``secret_scan_failed``), so a secret never reaches a
   packet because a detector broke. Lone surrogates (non-UTF-8 bytes) become
   U+FFFD.
3. **Lines.** A packet's ``lines`` are objects ``{"side", "n", "changed",
   "text"}``: removed lines with old numbers, added lines and context lines
   with new numbers, in diff order (a hunk's removed lines just before its
   added lines). Context is up to 20 new-side lines around every changed
   line; ``changed`` is true only for this packet's own anchors (a changed
   line of another packet can appear as context).
4. **Splitting.** Hunks are packed greedily, with full context, into packets
   of at most :data:`MAX_PACKET_BYTES` (the UTF-8 JSON text sent to the
   model). A hunk that does not fit alone is tried with trimmed context (10,
   5, 2, 0 lines), then split into windows of its changed lines; a single
   changed line that does not fit even without context is skipped and
   recorded (``line_too_long``). Each changed line is an eligible anchor in
   exactly one packet.
5. **Order and cap.** Packets are ordered by risk (source, workflow, agent
   config, config and manifests, then tests, then docs and text), then by the
   change's file order, then by position; only the first ``max_packets`` are
   kept and the files that lost packets get ``max_packets`` coverage entries.
6. **IDs.** ``packet_id = sha256(canonical([PROTOCOL, prompt sha256,
   wire-schema sha256, packet body]))`` where the body is the packet without
   its ID; ``run_id = sha256(canonical([version, mode, base, head or the
   snapshot tree, [packet_id, ...]]))``. Canonical JSON is sorted, compact,
   UTF-8 (:func:`codeveto.ai.prompt.canonical`).
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from types import MappingProxyType

from codeveto import __version__, languages
from codeveto.ai import prompt
from codeveto.git import FLAG_INVALID_PATH, SKIPPED_PREFIX
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, git_lines
from codeveto.rules.base import FileContext, Registry, Rule, Scope

__all__ = [
    "CONTEXT_LINES",
    "DEFAULT_MAX_PACKETS",
    "EXCLUDED_CLASSES",
    "MAX_PACKETS_CEILING",
    "MAX_PACKET_BYTES",
    "PARTIAL_REASONS",
    "REASON_DELETED",
    "REASON_INVALID_PATH",
    "REASON_LINE_TOO_LONG",
    "REASON_MAX_PACKETS",
    "REASON_NOT_READ",
    "REASON_SCAN_FAILED",
    "REASON_SENSITIVE",
    "Packet",
    "PacketSet",
    "build",
    "has_secret_detectors",
    "marker",
    "risk_tier",
    "sensitive_path",
]

MAX_PACKET_BYTES = 24 * 1024
"""Largest packet: the UTF-8 JSON text of the user turn."""
CONTEXT_LINES = 20
DEFAULT_MAX_PACKETS = 40
MAX_PACKETS_CEILING = 100
SECRET_SCAN_BUDGET_S = 60.0
"""Total time the secrets detectors may take; files left after it are kept out."""
_TRIMMED = (10, 5, 2, 0)
_MAX_HITS = 10_000

REASON_SENSITIVE = "sensitive_path"
REASON_INVALID_PATH = "invalid_path"
REASON_NOT_READ = "not_read"
REASON_DELETED = "deleted"
REASON_SCAN_FAILED = "secret_scan_failed"
REASON_LINE_TOO_LONG = "line_too_long"
REASON_MAX_PACKETS = "max_packets"
EXCLUDED_CLASSES = frozenset({"lockfile", "generated", "vendored", "minified"})
PARTIAL_REASONS = frozenset({REASON_SCAN_FAILED, REASON_LINE_TOO_LONG, REASON_MAX_PACKETS})
"""Coverage reasons that make a pass ``partial``; the others are deliberate exclusions."""

_TIERS = {"source": 0, "workflow": 0, "agent-config": 0, "config": 0, "manifest": 0, "test": 1}
_SECRETS_PACK = "secrets"


def risk_tier(file_class: str) -> int:
    """Packet order by file class: 0 code and config, 1 tests, 2 docs and text."""
    return _TIERS.get(file_class, 2)


def marker(rule_id: str) -> str:
    """The text that replaces a secret found by ``rule_id``."""
    return f"[REDACTED:{rule_id}]"


# --- sensitive paths (legacy reviewgate.model._sensitive_path) -----------------------

# Paths that themselves look like credentials (the legacy model-transport guard).
_SECRET_IN_PATH = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|"
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|"
    r"\bgithub_pat_[A-Za-z0-9_]{25,}|\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}|"
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}|"
    r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}|"
    r"(?i:\bAuthorization[\x22\x27]?\s*[:=]\s*[\x22\x27]?Bearer\s+[A-Za-z0-9._~+/=-]{12,})|"
    r"(?i:\b(?:api[_-]?key|(?:access[_-]?|auth[_-]?)?token|password|passwd|client[_-]?secret"
    r"|secret[_-]?key)\b[\x22\x27]?\s*[:=]\s*[\x22\x27][^\x22\x27\s]{12,})"
)
_CREDENTIAL_NAMES = frozenset({".env", ".netrc", ".npmrc", ".pypirc", ".git-credentials"})
_ENV_TEMPLATES = (".example", ".sample", ".template", ".dist")
_KEY_SUFFIXES = (".p12", ".pfx", ".pem", ".key")


def sensitive_path(path: str) -> bool:
    """Is ``path`` a file whose content must never reach a model?"""
    parts = PurePosixPath(path.lower()).parts
    name = parts[-1] if parts else ""
    return (
        name in _CREDENTIAL_NAMES
        or (name.startswith(".env") and not name.endswith(_ENV_TEMPLATES))
        or name.endswith(_KEY_SUFFIXES)
        or (
            name.startswith("id_")
            and not name.endswith(".pub")
            and (".ssh" in parts[:-1] or "." not in name)
        )
        or (".aws" in parts[:-1] and name == "credentials")
        or bool(_SECRET_IN_PATH.search(path))
    )


# --- secret detection ------------------------------------------------------------------


def _detectors(registry: Registry) -> tuple[Rule, ...]:
    return tuple(
        r
        for r in registry.all()
        if (r.meta.pack == _SECRETS_PACK or _SECRETS_PACK in r.meta.tags)
        and r.meta.scope is not Scope.CHANGE
        and FileKind.TEXT in r.meta.kinds
    )


def has_secret_detectors(registry: Registry) -> bool:
    """Is the secrets pack registered (so packets are redacted before they leave)?"""
    return any(r.meta.pack == _SECRETS_PACK for r in registry.all())


class _ScanError(Exception):
    pass


@dataclass(slots=True)
class _Secrets:
    """Secret locations on one side: per-line spans (0-based, end exclusive) and whole lines."""

    spans: dict[int, list[tuple[int, int, str]]] = field(default_factory=dict)
    whole: dict[int, str] = field(default_factory=dict)


def _scan_side(
    path: str,
    text: str,
    mode: str | None,
    language: str,
    file_class: str,
    detectors: Sequence[Rule],
    values: dict[str, str],
) -> _Secrets:
    found = _Secrets()
    lines = git_lines(text)
    if not lines or not detectors:
        return found
    change = FileChange.from_texts(path, None, text, new_mode=mode)
    ctx = FileContext(
        change,
        language,
        file_class,
        Changeset("range", None, None, None, None, "base", files=(change,)),
    )
    for rule in detectors:
        meta = rule.meta
        if meta.languages is not None and language not in meta.languages:
            continue
        if meta.classes is not None and file_class not in meta.classes:
            continue
        try:
            hits = list(_bounded(rule.func(ctx)))  # type: ignore[arg-type]
        except _ScanError:
            raise
        except Exception:  # a broken detector must not let a secret through
            raise _ScanError from None
        for hit in hits:
            if hit.line is None:
                for n in range(1, len(lines) + 1):
                    found.whole.setdefault(n, rule.id)
                continue
            if not hit.redact:
                last = hit.end_line or hit.line
                for n in range(hit.line, min(last, len(lines)) + 1):
                    found.whole.setdefault(n, rule.id)
                continue
            for line, start, end in hit.redact:
                if line > len(lines):
                    raise _ScanError
                row = lines[line - 1]
                stop = len(row) + 1 if end is None else end
                if start > len(row) + 1 or stop > len(row) + 1:
                    raise _ScanError
                lo, hi = start - 1, stop - 1
                if hi > lo:
                    found.spans.setdefault(line, []).append((lo, hi, rule.id))
                    values.setdefault(row[lo:hi], rule.id)
    return found


def _bounded(hits: Iterable[object]) -> Iterable[object]:
    for count, hit in enumerate(hits, 1):
        if count > _MAX_HITS:
            raise _ScanError
        yield hit


def _no_surrogates(text: str) -> str:
    if not any("\ud800" <= c <= "\udfff" for c in text):
        return text
    return "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in text)


def _redact(
    text: str, own: Sequence[tuple[int, int, str]], values: Sequence[tuple[str, str]]
) -> str:
    ranges = list(own)
    for value, rule_id in values:
        at = text.find(value)
        while at >= 0:
            ranges.append((at, at + len(value), rule_id))
            at = text.find(value, at + 1)
    if not ranges:
        return text
    ranges.sort()
    out: list[str] = []
    pos = 0
    lo, hi, rule_id = ranges[0]
    for start, end, rid in ranges[1:]:
        if start <= hi:
            hi = max(hi, end)
            continue
        out += (text[pos:lo], marker(rule_id))
        pos, (lo, hi, rule_id) = hi, (start, end, rid)
    out += (text[pos:lo], marker(rule_id), text[hi:])
    return "".join(out)


# --- packets ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Packet:
    """One packet: ``message`` is the exact JSON text a model receives as the user turn.

    ``anchors`` maps each eligible ``(side, line)`` to its redacted text, the
    text a quote must match.
    """

    packet_id: str
    path: str
    old_path: str | None
    file_class: str
    message: str
    anchors: Mapping[tuple[str, int], str]

    def path_for(self, side: str) -> str:
        """The path a finding on ``side`` must name (old side: the old path of a rename)."""
        return (self.old_path or self.path) if side == "old" else self.path

    def document(self) -> dict[str, object]:
        """The packet as a JSON object (a fresh copy)."""
        return json.loads(self.message)


@dataclass(frozen=True, slots=True)
class PacketSet:
    """The packets of one change, in send order, and what was left out."""

    run_id: str
    mode: str
    base: str | None
    head: str | None
    snapshot: str | None
    packets: tuple[Packet, ...]
    coverage: tuple[tuple[str, str], ...]
    secrets: tuple[str, ...]
    redaction: bool

    def get(self, packet_id: object) -> Packet | None:
        for packet in self.packets:
            if packet.packet_id == packet_id:
                return packet
        return None

    @property
    def partial(self) -> bool:
        """Did something that should have been reviewed stay out (not a deliberate exclusion)?"""
        return any(reason.split(":", 1)[0] in PARTIAL_REASONS for _, reason in self.coverage)

    def document(self) -> dict[str, object]:
        """The ``codeveto packets`` document (SPEC 9.4 harness)."""
        return {
            "protocol": prompt.PROTOCOL,
            "run_id": self.run_id,
            "base": self.base,
            "head": self.head,
            "snapshot": self.snapshot,
            "instructions": prompt.system_prompt(),
            "wire_schema": prompt.wire_schema(),
            "packets": [p.document() for p in self.packets],
        }


@dataclass(frozen=True, slots=True)
class _Item:
    side: str
    n: int
    pos: int  # new-side position: the line itself, or where a removed block sat


class _File:
    def __init__(
        self,
        index: int,
        change: FileChange,
        language: str,
        file_class: str,
        secrets: dict[str, _Secrets],
        values: Sequence[tuple[str, str]],
    ) -> None:
        self.index = index
        self.change = change
        self.language = language
        self.file_class = file_class
        self.lines = {"new": git_lines(change.new_text), "old": git_lines(change.old_text)}
        self.secrets = secrets
        self.values = values
        self._text: dict[tuple[str, int], str] = {}
        self._size: dict[tuple[str, int, bool], int] = {}
        header = {
            "file_class": file_class,
            "language": language,
            "lines": [],
            "old_path": _no_surrogates(change.old_path) if change.old_path else None,
            "packet_id": "0" * 64,
            "path": _no_surrogates(change.path),
            "status": str(change.status),
        }
        self.base_size = len(prompt.canonical(header))

    def text(self, side: str, n: int) -> str:
        key = (side, n)
        cached = self._text.get(key)
        if cached is None:
            raw = self.lines[side][n - 1]
            found = self.secrets[side]
            rule_id = found.whole.get(n)
            redacted = (
                marker(rule_id)
                if rule_id is not None
                else _redact(raw, found.spans.get(n, ()), self.values)
            )
            cached = self._text[key] = _no_surrogates(redacted)
        return cached

    def row(self, side: str, n: int, changed: bool) -> dict[str, object]:
        return {"changed": changed, "n": n, "side": side, "text": self.text(side, n)}

    def row_size(self, side: str, n: int, changed: bool) -> int:
        key = (side, n, changed)
        size = self._size.get(key)
        if size is None:
            size = self._size[key] = len(prompt.canonical(self.row(side, n, changed)))
        return size

    def items(self) -> list[list[_Item]]:
        change = self.change
        groups: list[list[_Item]] = []
        for hunk in change.hunks:
            pos = hunk.new_start if hunk.new_count else hunk.new_start + 1
            group = [_Item("old", o, pos) for o in hunk.old_lines if o in change.removed_lines]
            group += [_Item("new", n, n) for n in hunk.new_lines if n in change.added_lines]
            if group:
                groups.append(group)
        return groups

    def rows(self, items: Sequence[_Item], radius: int) -> dict[tuple[str, int], bool]:
        rows = {(i.side, i.n): True for i in items}
        if radius:
            last = len(self.lines["new"])
            for i in items:
                lo, hi = (
                    (i.pos - radius, i.pos + radius - 1)
                    if i.side == "old"
                    else (
                        i.n - radius,
                        i.n + radius,
                    )
                )
                for n in range(max(1, lo), min(last, hi) + 1):
                    rows.setdefault(("new", n), False)
        return rows

    def size(self, items: Sequence[_Item], radius: int) -> int:
        rows = self.rows(items, radius)
        total = self.base_size + max(0, len(rows) - 1)
        for (side, n), changed in rows.items():
            total += self.row_size(side, n, changed)
            if total > MAX_PACKET_BYTES:
                break
        return total

    def fits(self, items: Sequence[_Item], radius: int) -> bool:
        return self.size(items, radius) <= MAX_PACKET_BYTES


@dataclass(frozen=True, slots=True)
class _Draft:
    file: _File
    items: tuple[_Item, ...]
    radius: int
    order: int


def _split(f: _File) -> tuple[list[_Draft], list[_Item]]:
    drafts: list[_Draft] = []
    skipped: list[_Item] = []

    def emit(items: Sequence[_Item], radius: int) -> None:
        drafts.append(_Draft(f, tuple(items), radius, len(drafts)))

    def alone(items: Sequence[_Item]) -> bool:
        for radius in _TRIMMED:
            if f.fits(items, radius):
                emit(items, radius)
                return True
        return False

    current: list[_Item] = []
    for group in f.items():
        if current and f.fits(current + group, CONTEXT_LINES):
            current += group
            continue
        if current:
            emit(current, CONTEXT_LINES)
            current = []
        if f.fits(group, CONTEXT_LINES):
            current = list(group)
            continue
        if alone(group):
            continue
        window: list[_Item] = []
        for item in group:
            if window and f.fits([*window, item], CONTEXT_LINES):
                window.append(item)
                continue
            if window:
                emit(window, CONTEXT_LINES)
                window = []
            if f.fits([item], CONTEXT_LINES):
                window = [item]
            elif not alone([item]):
                skipped.append(item)
        if window:
            emit(window, CONTEXT_LINES)
    if current:
        emit(current, CONTEXT_LINES)
    return drafts, skipped


def _packet(draft: _Draft, protocol_digest: tuple[str, str, str]) -> Packet:
    f = draft.file
    rows = f.rows(draft.items, draft.radius)
    position = {
        (i.side, i.n): (i.pos, 0, i.n) if i.side == "old" else (i.n, 1, 0) for i in draft.items
    }
    ordered = sorted(rows, key=lambda key: position.get(key, (key[1], 1, 0)))
    change = f.change
    body: dict[str, object] = {
        "file_class": f.file_class,
        "language": f.language,
        "lines": [f.row(side, n, rows[(side, n)]) for side, n in ordered],
        "old_path": _no_surrogates(change.old_path) if change.old_path else None,
        "path": _no_surrogates(change.path),
        "status": str(change.status),
    }
    digest = hashlib.sha256(prompt.canonical([*protocol_digest, body])).hexdigest()
    message = prompt.canonical({**body, "packet_id": digest}).decode("utf-8")
    anchors = {(i.side, i.n): f.text(i.side, i.n) for i in draft.items}
    return Packet(
        packet_id=digest,
        path=str(body["path"]),
        old_path=body["old_path"],  # type: ignore[arg-type]
        file_class=f.file_class,
        message=message,
        anchors=MappingProxyType(anchors),
    )


def _classify(
    change: FileChange, file_class: Callable[[str], str | None] | None
) -> tuple[str, str]:
    text = change.new_text if change.new_text is not None else change.old_text
    mode = change.new_mode if change.new_mode is not None else change.old_mode
    info = languages.classify(change.path, text=text, executable=mode == "100755")
    trusted = file_class(change.path) if file_class is not None else None
    if trusted is not None and trusted in languages.FILE_CLASSES:
        return info.language, trusted
    return info.language, info.file_class


def _excluded(change: FileChange, file_class: str) -> str | None:
    if FLAG_INVALID_PATH in change.flags:
        return REASON_INVALID_PATH
    if any(sensitive_path(p) for p in (change.path, change.old_path) if p):
        return REASON_SENSITIVE
    if any(flag.startswith(SKIPPED_PREFIX) for flag in change.flags):
        return REASON_NOT_READ
    if change.kind is not FileKind.TEXT:
        return str(change.kind)
    if change.status is FileStatus.DELETED:
        return REASON_DELETED
    if file_class in EXCLUDED_CLASSES:
        return file_class
    if change.new_text is None and change.old_text is None:
        return REASON_NOT_READ
    return None


def _line_list(items: Iterable[_Item]) -> str:
    return ", ".join(f"{i.side} {i.n}" for i in items)


def build(
    changeset: Changeset,
    *,
    registry: Registry,
    file_class: Callable[[str], str | None] | None = None,
    max_packets: int = DEFAULT_MAX_PACKETS,
    clock: Callable[[], float] = time.monotonic,
    scan_budget_s: float = SECRET_SCAN_BUDGET_S,
) -> PacketSet:
    """The packets of ``changeset`` (see the module docstring).

    ``file_class`` is the trusted class override (``Policy.file_class``);
    ``max_packets`` is clamped to 1..:data:`MAX_PACKETS_CEILING`.
    """
    limit = max(1, min(int(max_packets), MAX_PACKETS_CEILING))
    detectors = _detectors(registry)
    coverage: list[tuple[str, str]] = []
    values: dict[str, str] = {}
    candidates: list[tuple[int, FileChange, str, str, dict[str, _Secrets]]] = []
    started = clock()
    for index, change in enumerate(changeset.files):
        language, cls = _classify(change, file_class)
        reason = _excluded(change, cls)
        if reason is not None:
            coverage.append((change.path, reason))
            continue
        if not change.hunks:
            continue  # nothing changed in the text (a pure rename or mode change)
        if clock() - started > scan_budget_s:
            coverage.append((change.path, REASON_SCAN_FAILED))
            continue
        try:
            found = {
                "new": _scan_side(
                    change.path,
                    change.new_text or "",
                    change.new_mode,
                    language,
                    cls,
                    detectors,
                    values,
                ),
                "old": _scan_side(
                    change.old_path or change.path,
                    change.old_text or "",
                    change.old_mode,
                    language,
                    cls,
                    detectors,
                    values,
                ),
            }
        except _ScanError:
            coverage.append((change.path, REASON_SCAN_FAILED))
            continue
        candidates.append((index, change, language, cls, found))
    ordered_values = sorted(values.items(), key=lambda kv: (-len(kv[0]), kv[0]))
    drafts: list[_Draft] = []
    for index, change, language, cls, found in candidates:
        f = _File(index, change, language, cls, found, ordered_values)
        file_drafts, skipped = _split(f)
        drafts += file_drafts
        if skipped:
            coverage.append((change.path, f"{REASON_LINE_TOO_LONG}: {_line_list(skipped)}"))
    drafts.sort(key=lambda d: (risk_tier(d.file.file_class), d.file.index, d.order))
    kept, dropped = drafts[:limit], drafts[limit:]
    for path in dict.fromkeys(d.file.change.path for d in dropped):
        coverage.append((path, REASON_MAX_PACKETS))
    digest = (prompt.PROTOCOL, prompt.prompt_sha256(), prompt.schema_sha256())
    packets = tuple(_packet(d, digest) for d in kept)
    head = changeset.head if changeset.head is not None else changeset.snapshot
    run_id = hashlib.sha256(
        prompt.canonical(
            [__version__, changeset.mode, changeset.base, head, [p.packet_id for p in packets]]
        )
    ).hexdigest()
    return PacketSet(
        run_id=run_id,
        mode=changeset.mode,
        base=changeset.base,
        head=changeset.head,
        snapshot=changeset.snapshot,
        packets=packets,
        coverage=tuple(coverage),
        secrets=tuple(v for v, _ in ordered_values),
        redaction=has_secret_detectors(registry),
    )
