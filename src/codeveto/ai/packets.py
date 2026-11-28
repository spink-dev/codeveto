"""AI review packets (SPEC 9.1): what a model sees of a change, and nothing more.

:func:`build` turns a :class:`~codeveto.model.Changeset` into a
:class:`PacketSet`:

1. **Files.** A changed file stays out of the packets, with an
   ``ai.coverage`` entry naming the reason, when its path or old path is
   sensitive (``sensitive_path``, see :func:`sensitive_path`), intake did not
   read it (``not_read``) or gave it a placeholder name (``invalid_path``),
   it is not text (``binary``, ``symlink``, ``submodule``, ``lfs_pointer``),
   it is a lockfile (``lockfile``), or the trusted configuration classifies it
   ``generated``, ``vendored`` or ``minified``. Files the built-in path
   patterns call generated, vendored or minified are packetized, last. An
   excluded file makes the pass ``partial`` (:func:`coverage_gap`) unless it
   holds no code for a model: non-text kinds, lockfiles, and sensitive files
   whose language is not a code language (a plain ``.env``, credential or key
   file is excluded by design; an ``.env.js`` or a script under ``.ssh/`` is
   a gap). Every excluded file is listed in ``ai.coverage`` either way.
2. **Secrets.** Before anything is encoded, every line of both sides of every
   packetized file passes the secrets detectors: each registered rule of the
   ``secrets`` pack (and any rule tagged ``secrets``) runs on the whole side,
   every line treated as added, regardless of the review policy. Each
   ``Hit.redact`` span becomes ``[REDACTED:<rule id>]``; a hit without spans
   redacts its whole lines, a file-level hit its whole side. As a backstop,
   every line from a ``-----BEGIN ... PRIVATE KEY-----`` marker (or the
   SSH.com ``---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`` form) to its END
   marker is redacted whole, whatever comment leaders surround it, even when
   no rule reported it, and so are a PuTTY key's ``Private-Lines: N`` line
   and the N lines after it, and base64 that encodes a private key (a
   Kubernetes ``tls.key``, wrapped or not; see :func:`_encoded_key_blocks`).
   Sensitive files are scanned the same way, though
   never packetized, so their values are known. A value of at least 8
   characters that a span or a key body covered is also replaced wherever
   else it occurs as a whole token (in any file), never inside a longer
   word. A detector that fails on a file keeps that file out
   (``secret_scan_failed``). Paths are scanned with the secrets pack's
   provider patterns, and a match is redacted in the packet's ``path`` and
   ``old_path`` (the report keeps the real path). Lone surrogates (non-UTF-8
   bytes) become U+FFFD.
3. **Lines.** A packet's ``lines`` are objects ``{"side", "n", "changed",
   "text"}``: removed lines with old numbers, added lines and context lines
   with new numbers, in diff order (a hunk's removed lines just before its
   added lines). Context is up to 20 new-side lines around every changed
   line; ``changed`` is true only for this packet's own anchors (a changed
   line of another packet can appear as context). A deleted file's packets
   hold its removed lines.
4. **Splitting.** Hunks are packed greedily, with full context, into packets
   of at most :data:`MAX_PACKET_BYTES` (the UTF-8 JSON text sent to the
   model). A hunk that does not fit alone is tried with trimmed context (10,
   5, 2, 0 lines), then split into windows of its changed lines; a single
   changed line that does not fit even without context is skipped and
   recorded (``line_too_long``). Each changed line is an eligible anchor in
   exactly one packet.
5. **Order and cap.** Packets are ordered by risk (:func:`risk_tier`: source,
   workflow, agent config, config and manifests; then tests; then docs and
   text; then built-in generated, vendored and minified files), deleted files
   after the others of their tier, then by the change's file order and
   position; only the first ``max_packets`` are kept and the files that lost
   packets get ``max_packets`` coverage entries.
6. **IDs.** ``packet_id = sha256(canonical([PROTOCOL, prompt sha256,
   wire-schema sha256, packet body]))`` where the body is the packet without
   its ID; ``run_id = sha256(canonical([version, mode, base, head or the
   snapshot tree, [packet_id, ...]]))``. Canonical JSON is sorted, compact,
   UTF-8 (:func:`codeveto.ai.prompt.canonical`).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import PurePosixPath
from types import MappingProxyType, ModuleType

from codeveto import __version__, languages
from codeveto.ai import prompt
from codeveto.git import FLAG_INVALID_PATH, SKIPPED_PREFIX
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, git_lines
from codeveto.rules.base import FileContext, Registry, Rule, Scope

__all__ = [
    "BUILTIN_LAST_CLASSES",
    "CONTEXT_LINES",
    "DEFAULT_MAX_PACKETS",
    "MAX_PACKETS_CEILING",
    "MAX_PACKET_BYTES",
    "MIN_PROPAGATED_SECRET",
    "NON_TEXT_REASONS",
    "REASON_INVALID_PATH",
    "REASON_LINE_TOO_LONG",
    "REASON_LOCKFILE",
    "REASON_MAX_PACKETS",
    "REASON_NOT_READ",
    "REASON_SCAN_FAILED",
    "REASON_SENSITIVE",
    "TRUSTED_EXCLUDED_CLASSES",
    "Packet",
    "PacketSet",
    "build",
    "coverage_gap",
    "has_secret_detectors",
    "marker",
    "redact_path",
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
MIN_PROPAGATED_SECRET = 8
"""Shortest secret value that is redacted where no detector reported it."""
_TRIMMED = (10, 5, 2, 0)
_MAX_HITS = 10_000
_KEY_MAX_LINES = 400
_KEY_RULE = "secrets/private-key"

REASON_SENSITIVE = "sensitive_path"
REASON_INVALID_PATH = "invalid_path"
REASON_NOT_READ = "not_read"
REASON_LOCKFILE = "lockfile"
REASON_SCAN_FAILED = "secret_scan_failed"
REASON_LINE_TOO_LONG = "line_too_long"
REASON_MAX_PACKETS = "max_packets"
NON_TEXT_REASONS = frozenset(str(kind) for kind in FileKind if kind is not FileKind.TEXT)
"""Coverage reasons that do not make a pass partial: no model reads these files."""
TRUSTED_EXCLUDED_CLASSES = frozenset({"generated", "vendored", "minified"})
"""Classes that keep a file out when the trusted configuration assigns them."""
BUILTIN_LAST_CLASSES = TRUSTED_EXCLUDED_CLASSES
"""Classes that the built-in path patterns assign: packetized, but sent last."""

_TIERS = {"source": 0, "workflow": 0, "agent-config": 0, "config": 0, "manifest": 0, "test": 1}
_SECRETS_PACK = "secrets"
_REPLACEMENT = chr(0xFFFD)


def risk_tier(file_class: str) -> int:
    """Packet order by class: 0 code and config, 1 tests, 2 docs and text, 3 generated."""
    if file_class in BUILTIN_LAST_CLASSES:
        return 3
    return _TIERS.get(file_class, 2)


def marker(rule_id: str) -> str:
    """The text that replaces a secret found by ``rule_id``."""
    return f"[REDACTED:{rule_id}]"


def coverage_gap(reason: str, language: str | None = None) -> bool:
    """Does leaving a file out for ``reason`` make the pass ``partial``?

    Not for non-text kinds and lockfiles (no code a model could review), nor
    for a sensitive file unless ``language`` is a code language
    (:data:`codeveto.languages.CODE_LANGUAGES`). Every other reason is a gap.
    """
    token = reason.split(":", 1)[0]
    if token in NON_TEXT_REASONS or token == REASON_LOCKFILE:
        return False
    if token == REASON_SENSITIVE:
        return language in languages.CODE_LANGUAGES
    return True


@cache
def _secrets_pack() -> ModuleType | None:
    """The secrets pack module for its path helpers and provider patterns, if importable."""
    try:
        from codeveto.rules import secrets
    except Exception:  # the pack is optional here: built-in lists still apply
        return None
    return secrets


# --- sensitive paths (legacy reviewgate.model._sensitive_path, widened) ---------------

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
_CREDENTIAL_NAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "credentials.json",
    }
)
_ENV_TEMPLATES = (".example", ".sample", ".template", ".dist")
_KEY_SUFFIXES = (".p12", ".pfx", ".pem", ".key", ".ppk")
# An SSH private key name, with or without a backup suffix; never ``.pub``
# (a public key is not a secret) and never a code file such as ``id_utils.py``.
_SSH_KEY_NAME = re.compile(
    r"id_(?:rsa|dsa|ecdsa|ed25519|xmss)(?:_sk)?(?:\.bak|\.old|-old|\.key|~)*"
)


def _own_sensitive(path: str) -> bool:
    parts = PurePosixPath(path.lower()).parts
    name = parts[-1] if parts else ""
    env_like = name.startswith(".env.") or (name.endswith(".env") and name != ".env")
    return (
        name in _CREDENTIAL_NAMES
        or (env_like and not name.endswith(_ENV_TEMPLATES))
        or name.endswith(_KEY_SUFFIXES)
        or (name.startswith("client_secret") and name.endswith(".json"))
        or _SSH_KEY_NAME.fullmatch(name) is not None
        or ".ssh" in parts[:-1]
        or (".aws" in parts[:-1] and name == "credentials")
        or bool(_SECRET_IN_PATH.search(path))
    )


def sensitive_path(path: str) -> bool:
    """Is ``path`` a file whose content must never reach a model?

    The legacy list (``.env``, ``.env.*`` except templates, ``*.pem``,
    ``*.key``, ``*.p12``, ``*.pfx``, ``.npmrc``, ``.pypirc``, ``.netrc``,
    ``.git-credentials``, ``.aws/credentials``, a path that looks like a
    credential), widened with ``.envrc``, ``*.env``, ``_netrc``, ``*.ppk``,
    ``credentials.json``, ``client_secret*.json``, SSH private key names
    (``id_rsa``, ``id_dsa``, ``id_ecdsa``, ``id_ed25519``, ``id_xmss``, their
    ``_sk`` forms, each optionally with ``.bak``, ``.old``, ``-old``, ``.key``
    or ``~``; not ``.pub``), anything under a ``.ssh/`` directory, and whatever the secrets
    pack's ``is_env_file`` and ``credential_kind`` recognise.
    """
    if _own_sensitive(path):
        return True
    pack = _secrets_pack()
    if pack is None:
        return False
    try:
        return bool(pack.is_env_file(path) or pack.credential_kind(path) is not None)
    except Exception:  # a helper that fails is no reason to send the file
        return True


@cache
def _path_patterns() -> tuple[tuple[str, re.Pattern[str], str | int], ...]:
    pack = _secrets_pack()
    providers = getattr(pack, "PROVIDERS", None) if pack is not None else None
    if not isinstance(providers, Mapping):
        return ()
    return tuple(
        (rule_id, provider.pattern, provider.group)
        for rule_id, group in providers.items()
        for provider in group
    )


def redact_path(path: str) -> str:
    """``path`` with every secrets-pack provider token in it replaced by its marker."""
    ranges: list[tuple[int, int, str]] = []
    for rule_id, pattern, group in _path_patterns():
        for match in pattern.finditer(path):
            lo, hi = match.span(group)
            if hi > lo:
                ranges.append((lo, hi, rule_id))
    return _no_surrogates(_replace(path, ranges))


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


# PEM and PGP armour (five dashes) and the SSH.com / RFC 4716 form PuTTYgen exports
# ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", four dashes and spaces).
_KEY_BEGIN = re.compile(r"-{4,5} ?BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
_KEY_END = re.compile(r"-{4,5} ?END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
# PuTTY .ppk: "Private-Lines: N" is followed by N lines of the private key.
_PUTTY_PRIVATE = re.compile(r"Private-Lines:[ \t]{0,5}([0-9]{1,4})")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/=]{16,}")


def _key_blocks(lines: Sequence[str], found: _Secrets, values: dict[str, str]) -> None:
    """Redact every private key block whole: BEGIN marker line through its END marker line.

    Without an END marker the block runs for at most :data:`_KEY_MAX_LINES`
    lines. A PuTTY key's ``Private-Lines: N`` line and the N lines after it
    are a block too. Base64 runs of 16 or more characters inside a block are
    recorded as secret values, so a copy of the key elsewhere is redacted too.
    """
    index = 0
    while index < len(lines):
        begin = _KEY_BEGIN.search(lines[index])
        putty = _PUTTY_PRIVATE.search(lines[index]) if begin is None else None
        if begin is None and putty is None:
            index += 1
            continue
        last = min(len(lines), index + _KEY_MAX_LINES) - 1
        stop = last
        if putty is not None:
            stop = min(last, index + int(putty.group(1)))
        else:
            for probe in range(index, last + 1):
                start = begin.end() if probe == index and begin is not None else 0
                if _KEY_END.search(lines[probe], start):
                    stop = probe
                    break
        for n in range(index, stop + 1):
            found.whole.setdefault(n + 1, _KEY_RULE)
            for body in _KEY_BODY.finditer(lines[n]):
                values.setdefault(body.group(), _KEY_RULE)
        index = stop + 1


_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_MIN_ENCODED = 16
_TAIL_SYNTAX = " \t\"'`,;)]}"
_HEAD_SYNTAX = " \t\"'`([{#/*;+-"


def _encoded(*markers: bytes) -> tuple[str, ...]:
    """The base64 text that encodes each marker, at each of the three byte alignments.

    Only characters whose six bits all come from the marker are kept, so the
    text appears in any base64 stream that holds the marker, wherever it sits.
    """
    needles = []
    for marker in markers:
        for skew in range(3):
            encoded = base64.b64encode(b"\0" * skew + marker).decode("ascii")
            first = -(-8 * skew // 6)
            last = (8 * (skew + len(marker)) - 6) // 6
            needles.append(encoded[first : last + 1])
    return tuple(needles)


_ENCODED_KEY = _encoded(b"PRIVATE KEY", b"Private-Lines")


def _content_end(line: str) -> int:
    """Where ``line``'s content ends: before closing quotes, brackets, commas, ``\\n``
    escapes, a line continuation or a ``+`` concatenation."""
    end = len(line)
    while True:
        before = end
        while end and line[end - 1] in _TAIL_SYNTAX:
            end -= 1
        if line.endswith(("\\n", "\\r", "*/"), 0, end):
            end -= 2  # a "\n" escape inside a string, or a closing block comment
        elif line.endswith(("\\", " +", "\t+"), 0, end):
            end -= 1  # a line continuation, or a string concatenation
        if end == before:
            return end


def _tail_token(line: str) -> tuple[str, bool] | None:
    """The base64 run that ends ``line``'s content, and whether it is all the line holds."""
    end = _content_end(line)
    start = end
    while start > end - 2 and start and line[start - 1] == "=":
        start -= 1
    while start and line[start - 1] in _B64:
        start -= 1
    token = line[start:end]
    if len(token.rstrip("=")) < _MIN_ENCODED:
        return None
    return token, not line[:start].strip(_HEAD_SYNTAX)


def _encoded_key_blocks(lines: Sequence[str], found: _Secrets, values: dict[str, str]) -> None:
    """Redact base64 that encodes a private key (a Kubernetes ``tls.key``, a CI variable).

    A blob is the base64 run that ends a line together with the lines after it
    that hold nothing but base64 (a wrapped value, up to :data:`_KEY_MAX_LINES`
    lines); every other run of 16 or more base64 characters is checked on its
    own. When a blob or run encodes ``PRIVATE KEY`` (any PEM or PGP private key)
    or a PuTTY ``Private-Lines`` header at any byte alignment, its lines are
    redacted whole and its runs recorded as secret values.
    """
    index = 0
    while index < len(lines):
        line = lines[index]
        runs = [m.group() for m in _B64_RUN.finditer(line)]
        blob: list[str] = []
        stop = index
        tail = _tail_token(line)
        if tail is not None:
            blob.append(tail[0])
            while stop + 1 < len(lines) and stop - index + 1 < _KEY_MAX_LINES:
                if blob[-1].endswith("="):
                    break  # padding ends one encoded value
                more = _tail_token(lines[stop + 1])
                if more is None or not more[1]:
                    break
                blob.append(more[0])
                stop += 1
        joined = "".join(blob)
        if any(needle in text for text in (joined, *runs) for needle in _ENCODED_KEY):
            for n in range(index, stop + 1):
                found.whole.setdefault(n + 1, _KEY_RULE)
            for token in (*blob, *runs):
                values.setdefault(token, _KEY_RULE)
        index = stop + 1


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
    if not lines:
        return found
    _key_blocks(lines, found, values)
    _encoded_key_blocks(lines, found, values)
    if not detectors:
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
    if not any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        return text
    return "".join(_REPLACEMENT if 0xD800 <= ord(c) <= 0xDFFF else c for c in text)


def _word(char: str) -> bool:
    return char.isalnum() or char == "_"


def _token_occurrences(text: str, value: str) -> Iterable[int]:
    """Starts of ``value`` in ``text`` that are whole tokens (no word character either side)."""
    at = text.find(value)
    while at >= 0:
        end = at + len(value)
        if (at == 0 or not _word(text[at - 1])) and (end == len(text) or not _word(text[end])):
            yield at
        at = text.find(value, at + 1)


def _replace(text: str, ranges: list[tuple[int, int, str]]) -> str:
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


def _redact(
    text: str, own: Sequence[tuple[int, int, str]], values: Sequence[tuple[str, str]]
) -> str:
    ranges = list(own)
    for value, rule_id in values:
        ranges += ((at, at + len(value), rule_id) for at in _token_occurrences(text, value))
    return _replace(text, ranges)


# --- packets ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Packet:
    """One packet: ``message`` is the exact JSON text a model receives as the user turn.

    ``path``/``old_path`` are the real paths (for the report);
    ``wire_path``/``wire_old_path`` are what the packet shows (secrets in a
    path redacted) and what a finding must name. ``anchors`` maps each
    eligible ``(side, line)`` to its redacted text, the text a quote must match.
    """

    packet_id: str
    path: str
    old_path: str | None
    wire_path: str
    wire_old_path: str | None
    file_class: str
    message: str
    anchors: Mapping[tuple[str, int], str]

    def path_for(self, side: str) -> str:
        """The path a finding on ``side`` must name (old side: the old path of a rename)."""
        return (self.wire_old_path or self.wire_path) if side == "old" else self.wire_path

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
    gaps: tuple[tuple[str, str], ...] = ()
    """The ``coverage`` entries that make the pass partial (:func:`coverage_gap`)."""

    def get(self, packet_id: object) -> Packet | None:
        for packet in self.packets:
            if packet.packet_id == packet_id:
                return packet
        return None

    @property
    def partial(self) -> bool:
        """Did a file with code for the model stay out of the packets (:func:`coverage_gap`)?"""
        return bool(self.gaps)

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
        self.wire_path = redact_path(change.path)
        self.wire_old_path = redact_path(change.old_path) if change.old_path else None
        self._text: dict[tuple[str, int], str] = {}
        self._size: dict[tuple[str, int, bool], int] = {}
        self.base_size = len(prompt.canonical(self.body([], "0" * 64)))

    def body(self, lines: list[dict[str, object]], packet_id: str | None) -> dict[str, object]:
        body: dict[str, object] = {
            "file_class": self.file_class,
            "language": self.language,
            "lines": lines,
            "old_path": self.wire_old_path,
            "path": self.wire_path,
            "status": str(self.change.status),
        }
        if packet_id is not None:
            body["packet_id"] = packet_id
        return body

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
                if i.side == "old":
                    lo, hi = i.pos - radius, i.pos + radius - 1
                else:
                    lo, hi = i.n - radius, i.n + radius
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
    body = f.body([f.row(side, n, rows[(side, n)]) for side, n in ordered], None)
    digest = hashlib.sha256(prompt.canonical([*protocol_digest, body])).hexdigest()
    message = prompt.canonical({**body, "packet_id": digest}).decode("utf-8")
    anchors = {(i.side, i.n): f.text(i.side, i.n) for i in draft.items}
    return Packet(
        packet_id=digest,
        path=f.change.path,
        old_path=f.change.old_path,
        wire_path=f.wire_path,
        wire_old_path=f.wire_old_path,
        file_class=f.file_class,
        message=message,
        anchors=MappingProxyType(anchors),
    )


def _classify(
    change: FileChange, file_class: Callable[[str], str | None] | None
) -> tuple[str, str, bool]:
    """(language, class, whether the trusted configuration chose the class)."""
    text = change.new_text if change.new_text is not None else change.old_text
    mode = change.new_mode if change.new_mode is not None else change.old_mode
    info = languages.classify(change.path, text=text, executable=mode == "100755")
    trusted = file_class(change.path) if file_class is not None else None
    if trusted is not None and trusted in languages.FILE_CLASSES:
        return info.language, trusted, True
    return info.language, info.file_class, False


def _excluded(change: FileChange, file_class: str, trusted: bool) -> str | None:
    if FLAG_INVALID_PATH in change.flags:
        return REASON_INVALID_PATH
    if any(sensitive_path(p) for p in (change.path, change.old_path) if p):
        return REASON_SENSITIVE
    if any(flag.startswith(SKIPPED_PREFIX) for flag in change.flags):
        return REASON_NOT_READ
    if change.kind is not FileKind.TEXT:
        return str(change.kind)
    if file_class == REASON_LOCKFILE:
        return REASON_LOCKFILE
    if trusted and file_class in TRUSTED_EXCLUDED_CLASSES:
        return file_class
    if change.new_text is None and change.old_text is None:
        return REASON_NOT_READ
    return None


def _line_list(items: Iterable[_Item]) -> str:
    return ", ".join(f"{i.side} {i.n}" for i in items)


def _scan_both(
    change: FileChange,
    language: str,
    file_class: str,
    detectors: Sequence[Rule],
    values: dict[str, str],
) -> dict[str, _Secrets]:
    return {
        "new": _scan_side(
            change.path,
            change.new_text or "",
            change.new_mode,
            language,
            file_class,
            detectors,
            values,
        ),
        "old": _scan_side(
            change.old_path or change.path,
            change.old_text or "",
            change.old_mode,
            language,
            file_class,
            detectors,
            values,
        ),
    }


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
    gaps: list[tuple[str, str]] = []

    def leave_out(path: str, reason: str, language: str | None = None) -> None:
        coverage.append((path, reason))
        if coverage_gap(reason, language):
            gaps.append((path, reason))

    values: dict[str, str] = {}
    candidates: list[tuple[int, FileChange, str, str, dict[str, _Secrets]]] = []
    started = clock()
    for index, change in enumerate(changeset.files):
        language, cls, trusted = _classify(change, file_class)
        reason = _excluded(change, cls, trusted)
        if reason == REASON_SENSITIVE and change.kind is FileKind.TEXT:
            # Never packetized, but its values must be redacted wherever else they appear.
            with contextlib.suppress(_ScanError):
                _scan_both(change, language, cls, detectors, values)
        if reason is not None:
            leave_out(change.path, reason, language)
            continue
        if not change.hunks:
            continue  # nothing changed in the text (a pure rename or mode change)
        if clock() - started > scan_budget_s:
            leave_out(change.path, REASON_SCAN_FAILED)
            continue
        try:
            found = _scan_both(change, language, cls, detectors, values)
        except _ScanError:
            leave_out(change.path, REASON_SCAN_FAILED)
            continue
        candidates.append((index, change, language, cls, found))
    ordered_values = sorted(
        ((v, r) for v, r in values.items() if len(v) >= MIN_PROPAGATED_SECRET),
        key=lambda kv: (-len(kv[0]), kv[0]),
    )
    drafts: list[_Draft] = []
    for index, change, language, cls, found in candidates:
        f = _File(index, change, language, cls, found, ordered_values)
        file_drafts, skipped = _split(f)
        drafts += file_drafts
        if skipped:
            leave_out(change.path, f"{REASON_LINE_TOO_LONG}: {_line_list(skipped)}")
    drafts.sort(
        key=lambda d: (
            risk_tier(d.file.file_class),
            d.file.change.status is FileStatus.DELETED,
            d.file.index,
            d.order,
        )
    )
    kept, dropped = drafts[:limit], drafts[limit:]
    for path in dict.fromkeys(d.file.change.path for d in dropped):
        leave_out(path, REASON_MAX_PACKETS)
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
        gaps=tuple(gaps),
        secrets=tuple(v for v, _ in ordered_values),
        redaction=has_secret_detectors(registry),
    )
