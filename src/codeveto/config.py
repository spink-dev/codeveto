"""Trusted configuration: sources, precedence, strict schema and the trust model (SPEC 7).

Layers, lowest precedence first (SPEC 7.2):

1. built-in defaults;
2. the repository's ``.codeveto.toml``, read from Git objects at the trust
   anchor (:func:`codeveto.git.read_anchor_file`), never from the working tree,
   the index or the change under review; ``no_repo_config`` skips it;
3. the user config: ``$XDG_CONFIG_HOME/codeveto/config.toml``, on Windows
   ``%APPDATA%\\codeveto\\config.toml``, else ``~/.config/codeveto/config.toml``;
4. ``--config FILE``, then the command-line overrides (a mapping in the same
   schema as a file).

Every layer is validated strictly: an unknown key, a wrong type, an unknown rule
ID, an invalid glob or malformed TOML raises :class:`ConfigError` naming the
source and the key path, and the CLI maps it to an ``incomplete`` review. The
repository layer is further restricted to what SPEC 7.2 says it may do; each
violation is a :class:`ConfigError` whose ``restriction`` names the broken
rule. User and command-line layers are unrestricted (SPEC 6.3).

Merging: later layers override earlier ones key by key (``fail_on``, each rule
ID in ``[rules]``, each ``[ai]`` key, each ``[classes]`` list); ``[[ignore]]``
entries accumulate; limits and AI budgets take the minimum of the repository
value and the trusted value. Environment variables are read only to locate the
user config.

The engine sees the result only through :meth:`Config.policy`, which satisfies
the ``Policy`` protocol of SPEC 5.6. :func:`weakened` compares the anchor's
repository config with the one in a change for ``agent/reviewer-config-weakened``.
"""

from __future__ import annotations

import dataclasses
import difflib
import functools
import json
import math
import os
import re
import stat
import sys
import tomllib
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import Literal
from urllib.parse import urlsplit

from codeveto import git as _git
from codeveto import languages
from codeveto._globoverlap import overlap
from codeveto.globs import Glob, GlobError, compile_glob
from codeveto.rules.base import NON_WAIVABLE_RULES, Registry, RuleMeta, Severity

__all__ = [
    "AI_PROVIDERS",
    "EFFORT_LEVELS",
    "FAIL_ON_LEVELS",
    "MAX_CONFIG_BYTES",
    "MAX_PACKETS_CEILING",
    "MAX_REASON_LENGTH",
    "NETWORK_PROVIDERS",
    "NON_WAIVABLE_RULES",
    "PROTECTED_PROBES",
    "REPO_CONFIG_NAME",
    "AISettings",
    "Config",
    "ConfigError",
    "ConfigPolicy",
    "FailOn",
    "Ignore",
    "Layer",
    "LayerKind",
    "Weakening",
    "build_config",
    "load_config",
    "parse_layer",
    "parse_toml",
    "user_config_path",
    "weakened",
]

REPO_CONFIG_NAME = ".codeveto.toml"
MAX_CONFIG_BYTES = 64 * 1024
"""Cap for every config file, repository or local."""

FailOn = Literal["error", "warning", "note", "never"]
FAIL_ON_LEVELS: tuple[str, ...] = ("note", "warning", "error", "never")
"""Strictest first: a later level blocks on fewer findings."""

# NON_WAIVABLE_RULES (SPEC 6.3) comes from rules/base.py, the single source;
# a rule is also non-waivable when its metadata says so.

AI_PROVIDERS: tuple[str, ...] = ("claude", "openai", "none")
NETWORK_PROVIDERS: frozenset[str] = frozenset({"claude", "openai"})
EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
MAX_PACKETS_CEILING = 100

LayerKind = Literal["repository", "user", "file", "cli"]
_KIND_ORDER: dict[str, int] = {"repository": 0, "user": 1, "file": 2, "cli": 3}

_TOP_KEYS = ("fail_on", "allow_inline_ignores", "rules", "ignore", "classes", "limits", "ai")
_RULES_KEYS = ("enable", "disable", "severity")
_IGNORE_KEYS = ("paths", "rules", "reason")
_CLASS_KEYS = ("vendored", "generated", "minified")  # SPEC 5.4 table order
_LIMIT_KEYS = tuple(spec.name for spec in dataclasses.fields(_git.Limits))
_AI_FLAGS = ("enabled", "required", "blocking")
_AI_BUDGETS = (
    "max_packets",
    "max_output_tokens",
    "max_total_input_tokens",
    "max_total_output_tokens",
    "deadline_s",
    "concurrency",
    "effort",
)
_AI_KEYS = (*_AI_FLAGS, "provider", "model", "effort", "base_url", *_AI_BUDGETS[:-1])
_SEVERITIES = ("error", "warning", "note")
_MODEL_ID = re.compile(r"[\x21-\x7e]{1,200}")
_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_MAX_KEY_PART = 120
_MAX_SHOWN = 80
MAX_REASON_LENGTH = 500

_PROTECTED = (
    ".codeveto.toml",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    # workflow class (SPEC 5.4)
    ".github/workflows/x.yml",
    ".forgejo/workflows/x.yaml",
    ".gitea/workflows/x.yml",
    "action.yml",
    "action.yaml",
    # agent-config class (SPEC 5.4)
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    ".cursor/rules/x.mdc",
    ".windsurfrules",
    ".clinerules",
    ".mcp.json",
    ".claude/settings.json",
    ".codex/config.toml",
    ".vscode/settings.json",
    ".vscode/tasks.json",
    ".devcontainer/devcontainer.json",
)
PROTECTED_PROBES: tuple[str, ...] = tuple(
    prefix + path
    for path in _PROTECTED
    for prefix in ("", "codeveto-probe/", "codeveto-probe/codeveto-probe/")
)
"""Paths no repository ignore of a non-waivable rule may match (SPEC 6.3)."""

_PROTECTED_FILES = (".codeveto.toml", "CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
#: Whole directories: ``.github/`` holds workflows, local actions, CODEOWNERS and
#: agent instructions, so no fixture there may hide a non-waivable rule.
_PROTECTED_DIRECTORIES = (".github/**",)
_PROTECTED_CLASSES = ("workflow", "agent-config")


@functools.cache
def _protected_globs() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(root-anchored, any-depth) protected patterns for non-waivable ignores (SPEC 6.3).

    Root-anchored: the protected files, everything under ``.github/`` and every
    workflow and agent-config class glob as it applies at the top level
    (``**/CLAUDE.md`` as ``CLAUDE.md``). Any depth: the class globs that start
    with ``**/``.
    """
    classes = [
        glob.pattern
        for name, globs in languages._CLASS_TABLE
        if name in _PROTECTED_CLASSES
        for glob in globs
    ]
    root = (
        *_PROTECTED_FILES,
        *_PROTECTED_DIRECTORIES,
        *(pattern.removeprefix("**/") for pattern in classes),
    )
    return root, tuple(pattern for pattern in classes if pattern.startswith("**/"))


def _protected_match(pattern: str) -> str | None:
    """A protected path ``pattern`` can match, or ``None`` (SPEC 6.3).

    At the top level every path the pattern can match counts, wildcards
    included. Deeper down only what the pattern spells out counts: its ``*``
    and ``**`` are taken to match unrelated names, so a fixture directory such
    as ``tests/fixtures/**`` stays allowed while ``docs/CLAUDE.md`` does not.
    """
    root, anywhere = _protected_globs()
    for protected in root:
        witness = overlap(pattern, protected)
        if witness is not None:
            return witness
    for protected in anywhere:
        witness = overlap(pattern, protected, fresh=True)
        if witness is not None:
            return witness
    return None


# --- errors --------------------------------------------------------------------


class ConfigError(Exception):
    """An invalid or forbidden configuration; the review is ``incomplete``.

    ``source`` names the layer, ``key`` the TOML key path (``None`` for the
    whole file) and ``restriction`` the repository-layer rule that was broken
    (``None`` for schema errors).
    """

    def __init__(
        self, source: str, key: str | None, problem: str, *, restriction: str | None = None
    ) -> None:
        super().__init__(f"{source}: {key}: {problem}" if key else f"{source}: {problem}")
        self.source = source
        self.key = key
        self.problem = problem
        self.restriction = restriction


def _part(name: str) -> str:
    # json.dumps escapes every non-ASCII and control character in odd key names.
    shown = name if _BARE_KEY.fullmatch(name) else json.dumps(name)
    return shown if len(shown) <= _MAX_KEY_PART else shown[: _MAX_KEY_PART - 3] + "..."


def _join(prefix: str, name: str) -> str:
    return f"{prefix}.{_part(name)}" if prefix else _part(name)


def _show(value: object) -> str:
    """A bounded, ASCII-only rendering of a (possibly repository-derived) value."""
    text = ascii(value)
    return text if len(text) <= _MAX_SHOWN else text[: _MAX_SHOWN - 3] + "..."


def _escape(text: str, limit: int = 300) -> str:
    """``text`` with every character outside printable ASCII escaped, bounded."""
    shown = ascii(text)[1:-1]
    return shown if len(shown) <= limit else shown[: limit - 3] + "..."


def _type_name(value: object) -> str:
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int):
        return "an integer"
    if isinstance(value, float):
        return "a float"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list | tuple):
        return "an array"
    if isinstance(value, Mapping):
        return "a table"
    return f"a {type(value).__name__}"


def _hint(name: str, choices: Iterable[str]) -> str:
    close = difflib.get_close_matches(name, list(choices), n=1)
    return f"; did you mean {close[0]!r}?" if close else ""


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _non_waivable(registry: Registry, rule_id: str) -> bool:
    entry = registry.get(rule_id)
    return rule_id in NON_WAIVABLE_RULES or (entry is not None and entry.meta.non_waivable)


def _selects(selector: str, rule_id: str) -> bool:
    if selector == "*":
        return True
    if selector.endswith("/*"):
        return rule_id.startswith(selector[:-1])
    return selector == rule_id


def _is_catch_all(pattern: str) -> bool:
    """No literal character other than ``/`` and ``.`` (SPEC 7.2).

    ``*``, ``?`` and whole character classes count as wildcards, and ``\\.``
    or ``\\/`` as the literal they escape; any other escaped or plain
    character makes the pattern specific. So ``**``, ``*.*``, ``**/.*``,
    ``**/[!.]*`` and ``*[!q]*`` are catch-alls and ``tests/**`` is not.
    """
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            if pattern[i + 1] not in "./":
                return False
            i += 2
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] == "!":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            i = j + 1
        elif ch in "*?/.":
            i += 1
        else:
            return False
    return True


def _literal_first_segment(pattern: str) -> bool:
    first = pattern.split("/", 1)[0]
    return bool(first) and not set(first) & set("*?[\\")


# --- layers --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Ignore:
    """One ``[[ignore]]`` entry: ``rules`` selectors (IDs, ``pack/*`` or ``*``) on ``paths``."""

    paths: tuple[str, ...]
    rules: tuple[str, ...]
    reason: str
    source: str
    globs: tuple[Glob, ...] = field(repr=False, compare=False, default=())

    def covers(self, rule_id: str) -> bool:
        return any(_selects(selector, rule_id) for selector in self.rules)

    def matches(self, rule_id: str, path: str) -> bool:
        return self.covers(rule_id) and any(glob.match(path) for glob in self.globs)


def _frozen(mapping: Mapping[str, object] | None = None) -> Mapping[str, object]:
    return MappingProxyType(dict(mapping or {}))


@dataclass(frozen=True, slots=True)
class Layer:
    """One validated configuration source; ``None``/empty means "not set here"."""

    source: str
    kind: LayerKind
    fail_on: FailOn | None = None
    allow_inline_ignores: bool | None = None
    enable: tuple[str, ...] = ()
    disable: tuple[str, ...] = ()
    severity: Mapping[str, Severity] = field(default_factory=_frozen)
    ignores: tuple[Ignore, ...] = ()
    classes: Mapping[str, tuple[str, ...]] = field(default_factory=_frozen)
    limits: Mapping[str, int | float] = field(default_factory=_frozen)
    ai: Mapping[str, object] = field(default_factory=_frozen)

    @property
    def trusted(self) -> bool:
        return self.kind != "repository"


class _Parser:
    """Validates one layer's data; ``repo`` turns on the SPEC 7.2 restrictions."""

    def __init__(self, source: str, kind: LayerKind, registry: Registry) -> None:
        if kind not in _KIND_ORDER:
            raise ValueError(f"unknown layer kind {kind!r}")
        self.source = source
        self.kind = kind
        self.repo = kind == "repository"
        self.registry = registry
        self.packs = tuple(sorted({entry.meta.pack for entry in registry.all()}))
        self.non_waivable = tuple(
            sorted(
                {e.id for e in registry.all() if _non_waivable(registry, e.id)} | NON_WAIVABLE_RULES
            )
        )

    def error(self, key: str | None, problem: str) -> ConfigError:
        return ConfigError(self.source, key, problem)

    def forbid(self, key: str, problem: str, restriction: str) -> ConfigError:
        return ConfigError(
            self.source, key, f"repository config may not {problem}", restriction=restriction
        )

    # --- shapes ----------------------------------------------------------------

    def table(self, value: object, key: str, allowed: Sequence[str]) -> Mapping[str, object]:
        if not isinstance(value, Mapping):
            raise self.error(key or None, f"must be a table, not {_type_name(value)}")
        for name in value:
            if not isinstance(name, str):
                raise self.error(key or None, f"keys must be strings, not {_show(name)}")
            if name not in allowed:
                raise self.error(_join(key, name), "unknown key" + _hint(name, allowed))
        return value

    def array(self, value: object, key: str, *, nonempty: bool = False) -> list[object]:
        if not isinstance(value, list | tuple):
            raise self.error(key, f"must be an array, not {_type_name(value)}")
        if nonempty and not value:
            raise self.error(key, "must not be empty")
        return list(value)

    def text(self, value: object, key: str) -> str:
        if not isinstance(value, str):
            raise self.error(key, f"must be a string, not {_type_name(value)}")
        return value

    def flag(self, value: object, key: str) -> bool:
        if not isinstance(value, bool):
            raise self.error(key, f"must be a boolean, not {_type_name(value)}")
        return value

    def choice(self, value: object, key: str, choices: Sequence[str]) -> str:
        options = ", ".join(repr(c) for c in choices)
        if not isinstance(value, str) or value not in choices:
            got = _show(value) if isinstance(value, str) else _type_name(value)
            raise self.error(key, f"must be one of {options}, not {got}")
        return value

    def number(self, value: object, key: str, *, integer: bool) -> int | float:
        if integer and not _is_int(value):
            raise self.error(key, f"must be an integer, not {_type_name(value)}")
        if not integer and not (_is_int(value) or isinstance(value, float)):
            raise self.error(key, f"must be a number, not {_type_name(value)}")
        number: int | float = value  # type: ignore[assignment]
        if isinstance(number, float) and not math.isfinite(number):
            raise self.error(key, f"must be a finite number, not {_show(number)}")
        if number <= 0:
            raise self.error(key, f"must be greater than 0, not {_show(number)}")
        return number

    def rule_id(self, value: object, key: str) -> str:
        rule_id = self.text(value, key)
        if rule_id not in self.registry:
            known = [entry.id for entry in self.registry.all()]
            raise self.error(key, f"unknown rule ID {_show(rule_id)}" + _hint(rule_id, known))
        return rule_id

    def selector(self, value: object, key: str) -> str:
        selector = self.text(value, key)
        if selector == "*":
            return selector
        if selector.endswith("/*"):
            pack = selector[:-2]
            if pack not in self.packs:
                raise self.error(key, f"unknown rule pack {_show(pack)}" + _hint(pack, self.packs))
            return selector
        return self.rule_id(selector, key)

    def glob(self, value: object, key: str) -> Glob:
        pattern = self.text(value, key)
        try:
            return compile_glob(pattern)
        except GlobError as exc:
            raise self.error(key, f"invalid glob {_show(pattern)}: {_escape(exc.reason)}") from None

    # --- sections ----------------------------------------------------------------

    def parse(self, data: object) -> Layer:
        top = self.table(data, "", _TOP_KEYS)
        fail_on = self.fail_on(top["fail_on"]) if "fail_on" in top else None
        inline = None
        if "allow_inline_ignores" in top:
            if self.repo:
                raise self.forbid(
                    "allow_inline_ignores",
                    "set allow_inline_ignores; enable it in user config or on the command line",
                    "inline-ignores",
                )
            inline = self.flag(top["allow_inline_ignores"], "allow_inline_ignores")
        enable, disable, severity = self.rules(top.get("rules", {}))
        if "classes" in top and self.repo:
            raise self.forbid(
                "classes",
                "set [classes]; generated and vendored patterns come only from trusted config",
                "classes",
            )
        return Layer(
            source=self.source,
            kind=self.kind,
            fail_on=fail_on,  # type: ignore[arg-type]
            allow_inline_ignores=inline,
            enable=enable,
            disable=disable,
            severity=MappingProxyType(severity),
            ignores=self.ignores(top["ignore"]) if "ignore" in top else (),
            classes=_frozen(self.classes(top.get("classes", {}))),
            limits=_frozen(self.limits(top.get("limits", {}))),
            ai=_frozen(self.ai(top.get("ai", {}))),
        )

    def fail_on(self, value: object) -> str:
        level = self.choice(value, "fail_on", ("error", "warning", "note", "never"))
        if self.repo and level == "never":
            raise self.forbid(
                "fail_on",
                'set fail_on = "never"; use --fail-on or user config',
                "fail-on-never",
            )
        return level

    def rules(self, value: object) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, Severity]]:
        rules = self.table(value, "rules", _RULES_KEYS)
        lists: dict[str, tuple[str, ...]] = {}
        for name in ("enable", "disable"):
            key = f"rules.{name}"
            items = self.array(rules.get(name, []), key)
            lists[name] = tuple(self.rule_id(item, f"{key}[{i}]") for i, item in enumerate(items))
        for i, rule_id in enumerate(lists["disable"]):
            if rule_id in lists["enable"]:
                raise self.error(f"rules.disable[{i}]", f"{rule_id} is also in rules.enable")
            if self.repo and _non_waivable(self.registry, rule_id):
                raise self.forbid(
                    f"rules.disable[{i}]", f"disable non-waivable rule {rule_id}", "non-waivable"
                )
        severity: dict[str, Severity] = {}
        table = rules.get("severity", {})
        if not isinstance(table, Mapping):
            raise self.error("rules.severity", f"must be a table, not {_type_name(table)}")
        for rule_id, level in table.items():
            if not isinstance(rule_id, str):
                raise self.error("rules.severity", f"keys must be strings, not {_show(rule_id)}")
            key = _join("rules.severity", rule_id)
            self.rule_id(rule_id, key)
            chosen = Severity(self.choice(level, key, _SEVERITIES))
            entry = self.registry.get(rule_id)
            default = entry.meta.severity if entry is not None else chosen
            if self.repo and _non_waivable(self.registry, rule_id) and chosen < default:
                raise self.forbid(
                    key,
                    f"downgrade non-waivable rule {rule_id} below {default.value}",
                    "non-waivable",
                )
            severity[rule_id] = chosen
        return lists["enable"], lists["disable"], severity

    def ignores(self, value: object) -> tuple[Ignore, ...]:
        entries = self.array(value, "ignore")
        result: list[Ignore] = []
        for i, item in enumerate(entries):
            key = f"ignore[{i}]"
            entry = self.table(item, key, _IGNORE_KEYS)
            for name in _IGNORE_KEYS:
                if name not in entry:
                    raise self.error(key, f"missing required key {name!r}")
            paths = self.array(entry["paths"], f"{key}.paths", nonempty=True)
            globs = tuple(self.glob(p, f"{key}.paths[{j}]") for j, p in enumerate(paths))
            if self.repo:
                for j, glob in enumerate(globs):
                    if _is_catch_all(glob.pattern):
                        raise self.forbid(
                            f"{key}.paths[{j}]",
                            f"ignore with the catch-all path {_show(glob.pattern)}; "
                            "name specific paths such as fixture directories",
                            "catch-all-ignore",
                        )
            selectors = self.array(entry["rules"], f"{key}.rules", nonempty=True)
            rules = tuple(self.selector(s, f"{key}.rules[{j}]") for j, s in enumerate(selectors))
            if self.repo:
                self.non_waivable_paths(key, globs, rules)
            reason = self.reason(entry["reason"], f"{key}.reason")
            result.append(
                Ignore(
                    paths=tuple(g.pattern for g in globs),
                    rules=rules,
                    reason=reason,
                    source=self.source,
                    globs=globs,
                )
            )
        return tuple(result)

    def non_waivable_paths(
        self, key: str, globs: tuple[Glob, ...], selectors: tuple[str, ...]
    ) -> None:
        """SPEC 6.3: non-waivable rules may only be path-ignored on specific fixture paths.

        Each pattern must start with a literal segment and must match no
        protected path: neither a fixed probe nor, by glob intersection, any
        path :func:`_protected_match` finds.
        """
        covered = [r for r in self.non_waivable if any(_selects(s, r) for s in selectors)]
        if not covered:
            return
        what = f"ignore non-waivable {covered[0]}" + (
            f" (and {len(covered) - 1} more)" if len(covered) > 1 else ""
        )
        for j, glob in enumerate(globs):
            if not _literal_first_segment(glob.pattern):
                raise self.forbid(
                    f"{key}.paths[{j}]",
                    f"{what} on {_show(glob.pattern)}; such patterns must start with a "
                    "literal directory or file name (no glob character before the first '/')",
                    "non-waivable-path",
                )
            # The fixed probes first, then every protected path by glob intersection.
            hit = next((probe for probe in PROTECTED_PROBES if glob.match(probe)), None)
            if hit is None:
                hit = _protected_match(glob.pattern)
            if hit is not None:
                raise self.forbid(
                    f"{key}.paths[{j}]",
                    f"{what} on {_show(glob.pattern)}: it matches the protected path {_show(hit)}",
                    "non-waivable-path",
                )

    def reason(self, value: object, key: str) -> str:
        raw = self.text(value, key)
        # Checked before stripping: str.strip() would silently drop a trailing NEL.
        for index, ch in enumerate(raw):
            if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
                raise self.error(
                    key,
                    "must not contain control, format or line separator characters "
                    f"(U+{ord(ch):04X} at {index})",
                )
        reason = raw.strip()
        if not reason:
            raise self.error(key, "must not be empty")
        if len(reason) > MAX_REASON_LENGTH:
            raise self.error(key, f"must be at most {MAX_REASON_LENGTH} characters")
        return reason

    def classes(self, value: object) -> dict[str, tuple[str, ...]]:
        table = self.table(value, "classes", _CLASS_KEYS)
        result: dict[str, tuple[str, ...]] = {}
        for name, items in table.items():
            key = f"classes.{name}"
            patterns = self.array(items, key)
            result[name] = tuple(
                self.glob(p, f"{key}[{j}]").pattern for j, p in enumerate(patterns)
            )
        return result

    def limits(self, value: object) -> dict[str, int | float]:
        table = self.table(value, "limits", _LIMIT_KEYS)
        result: dict[str, int | float] = {}
        for name, raw in table.items():
            key = f"limits.{name}"
            number = self.number(raw, key, integer=name != "git_seconds")
            ceiling = getattr(_git.DEFAULT_LIMITS, name)
            if number > ceiling:
                if self.repo:
                    raise self.forbid(
                        key, f"raise limits ({_show(number)} > built-in {ceiling})", "limit-raised"
                    )
                raise self.error(key, f"must be at most {ceiling}; limits can only be lowered")
            result[name] = number
        return result

    def ai(self, value: object) -> dict[str, object]:
        table = self.table(value, "ai", _AI_KEYS)
        result: dict[str, object] = {}
        for name, raw in table.items():
            key = f"ai.{name}"
            if name in _AI_FLAGS:
                result[name] = self.flag(raw, key)
                if self.repo and name == "enabled" and raw is True:
                    raise self.forbid(
                        key, "enable the AI pass; use --ai or user config", "ai-enable"
                    )
            elif name == "provider":
                result[name] = self.choice(raw, key, AI_PROVIDERS)
                if self.repo and raw in NETWORK_PROVIDERS:
                    raise self.forbid(
                        key,
                        f"enable the network AI provider {raw!r}; use --ai or user config",
                        "ai-provider",
                    )
            elif name == "base_url":
                if self.repo:
                    raise self.forbid(
                        key, "set AI endpoints; use --ai-base-url or user config", "ai-endpoint"
                    )
                result[name] = self.url(raw, key)
            elif name == "model":
                if self.repo:
                    raise self.forbid(
                        key, "choose the AI model; use --ai-model or user config", "ai-model"
                    )
                model = self.text(raw, key)
                if not _MODEL_ID.fullmatch(model):
                    raise self.error(key, f"is not a model ID: {_show(model)}")
                result[name] = model
            elif name == "effort":
                effort = self.choice(raw, key, EFFORT_LEVELS)
                default = _AI_DEFAULTS.effort
                if self.repo and EFFORT_LEVELS.index(effort) > EFFORT_LEVELS.index(default):
                    raise self.forbid(
                        key, f"raise the AI effort above {default!r}", "budget-raised"
                    )
                result[name] = effort
            else:
                number = self.number(raw, key, integer=name != "deadline_s")
                default_value = getattr(_AI_DEFAULTS, name)
                if self.repo and default_value is not None and number > default_value:
                    raise self.forbid(
                        key,
                        f"raise AI budgets ({_show(number)} > built-in {default_value})",
                        "budget-raised",
                    )
                if name == "max_packets" and number > MAX_PACKETS_CEILING:
                    raise self.error(key, f"must be at most {MAX_PACKETS_CEILING}")
                result[name] = number
        return result

    def url(self, value: object, key: str) -> str:
        url = self.text(value, key)
        if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
            raise self.error(key, "must not contain spaces or control characters")
        try:
            parts = urlsplit(url)
        except ValueError:
            raise self.error(key, f"is not a URL: {_show(url)}") from None
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise self.error(key, f"must be an http(s) URL with a host, not {_show(url)}")
        return url


def parse_toml(data: bytes | str, source: str) -> dict[str, object]:
    """Decode (UTF-8, optional BOM) and parse one config file; problems raise ConfigError."""
    raw = data.encode("utf-8", "surrogatepass") if isinstance(data, str) else data
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(source, None, f"larger than {MAX_CONFIG_BYTES // 1024} KiB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(source, None, f"not valid UTF-8 (byte {exc.start})") from None
    try:
        return tomllib.loads(text.removeprefix("\ufeff"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(source, None, f"invalid TOML: {_escape(str(exc))}") from None
    except RecursionError:
        raise ConfigError(source, None, "invalid TOML: nested too deeply") from None
    except ValueError as exc:  # e.g. an integer beyond Python's digit limit
        problem = (
            "an integer has too many digits"
            if "integer string conversion" in str(exc)
            else _escape(str(exc), 120)
        )
        raise ConfigError(source, None, f"invalid TOML: {problem}") from None


def parse_layer(
    data: Mapping[str, object], *, source: str, kind: LayerKind, registry: Registry
) -> Layer:
    """Validate one layer's parsed data (a TOML table or the CLI override mapping)."""
    return _Parser(source, kind, registry).parse(data)


# --- the merged configuration -----------------------------------------------------


@dataclass(frozen=True, slots=True)
class AISettings:
    """Effective ``[ai]`` settings (SPEC 9.4-9.6); the defaults are the built-in layer.

    The pass runs only when ``enabled`` is on and ``provider`` is not ``"none"``;
    ``None`` budgets are unlimited.
    """

    enabled: bool = False
    required: bool = False
    blocking: bool = False
    provider: str = "none"
    model: str | None = None
    effort: str = "high"
    base_url: str | None = None
    max_packets: int = 40
    max_output_tokens: int = 32_000
    max_total_input_tokens: int | None = None
    max_total_output_tokens: int | None = None
    deadline_s: float = 600.0
    concurrency: int = 4


_AI_DEFAULTS = AISettings()


def _lower(name: str, trusted: object, repo: object) -> object:
    if repo is None:
        return trusted
    if trusted is None:
        return repo
    if name == "effort":
        return min(trusted, repo, key=EFFORT_LEVELS.index)  # type: ignore[call-overload]
    return min(trusted, repo)  # type: ignore[type-var]


class ConfigPolicy:
    """The engine's view of a :class:`Config`: implements SPEC 5.6 ``Policy``."""

    __slots__ = ("_classes", "_enabled", "_ignores", "_severity", "allow_inline_ignores", "fail_on")

    fail_on: FailOn
    allow_inline_ignores: bool

    def __init__(self, config: Config) -> None:
        self.fail_on = config.fail_on
        self.allow_inline_ignores = config.allow_inline_ignores
        self._enabled = config.rules_enabled
        self._severity = config.rules_severity
        self._ignores = config.ignores
        self._classes = tuple(
            (name, tuple(compile_glob(p) for p in config.classes.get(name, ())))
            for name in _CLASS_KEYS
        )

    def enabled(self, meta: RuleMeta) -> bool:
        return self._enabled.get(meta.id, meta.default_enabled)

    def severity(self, meta: RuleMeta) -> Severity:
        return self._severity.get(meta.id, meta.severity)

    def ignore_reason(self, rule_id: str, path: str) -> str | None:
        for entry in self._ignores:
            if entry.matches(rule_id, path):
                return entry.reason
        return None

    def file_class(self, path: str) -> str | None:
        for name, globs in self._classes:
            if any(glob.match(path) for glob in globs):
                return name
        return None


@dataclass(frozen=True, slots=True)
class Config:
    """The merged configuration of one review."""

    fail_on: FailOn
    allow_inline_ignores: bool
    rules_enabled: Mapping[str, bool]
    rules_severity: Mapping[str, Severity]
    ignores: tuple[Ignore, ...]
    classes: Mapping[str, tuple[str, ...]]
    limits: _git.Limits
    ai: AISettings
    config_notes: tuple[str, ...]
    layers: tuple[Layer, ...]

    def policy(self) -> ConfigPolicy:
        return ConfigPolicy(self)


def build_config(
    layers: Iterable[Layer], registry: Registry, *, notes: Iterable[str] = ()
) -> Config:
    """Merge validated layers over the built-in defaults (SPEC 7.2, 6.3).

    Layers are applied in precedence order (repository, user, file, CLI)
    whatever order they are passed in; layers of one kind keep their order.
    ``notes`` are extra ``config_notes`` placed first (for example, that the
    anchor holds no repository config).
    """
    ordered = tuple(sorted(layers, key=lambda layer: _KIND_ORDER[layer.kind]))
    fail_on: str = "error"
    inline = False
    enabled: dict[str, bool] = {}
    severity: dict[str, Severity] = {}
    ignores: list[Ignore] = []
    classes: dict[str, tuple[str, ...]] = {}
    limits: dict[str, dict[str, int | float]] = {"trusted": {}, "repository": {}}
    budgets: dict[str, dict[str, object]] = {"trusted": {}, "repository": {}}
    ai: dict[str, object] = {}
    for layer in ordered:
        side = "trusted" if layer.trusted else "repository"
        if layer.fail_on is not None:
            fail_on = layer.fail_on
        if layer.allow_inline_ignores is not None:
            inline = layer.allow_inline_ignores
        enabled.update(dict.fromkeys(layer.enable, True))
        enabled.update(dict.fromkeys(layer.disable, False))
        severity.update(layer.severity)
        ignores.extend(layer.ignores)
        classes.update(layer.classes)
        limits[side].update(layer.limits)
        for name, value in layer.ai.items():
            (budgets[side] if name in _AI_BUDGETS else ai)[name] = value
    limit_values = {
        name: _lower(
            name,
            limits["trusted"].get(name, getattr(_git.DEFAULT_LIMITS, name)),
            limits["repository"].get(name),
        )
        for name in _LIMIT_KEYS
    }
    for name in _AI_BUDGETS:
        ai[name] = _lower(
            name,
            budgets["trusted"].get(name, getattr(_AI_DEFAULTS, name)),
            budgets["repository"].get(name),
        )
    rule_ids = tuple(sorted({entry.id for entry in registry.all()} | NON_WAIVABLE_RULES))
    config_notes = list(notes)
    for layer in ordered:
        for i, entry in enumerate(layer.ignores):
            covered = [r for r in rule_ids if _non_waivable(registry, r) and entry.covers(r)]
            if covered:
                paths = ", ".join(_escape(p, 120) for p in entry.paths)
                config_notes.append(
                    f"{layer.source}: ignore[{i}] ignores non-waivable "
                    f"{', '.join(covered)} in {paths} ({_escape(entry.reason, 520)})"
                )
    return Config(
        fail_on=fail_on,  # type: ignore[arg-type]
        allow_inline_ignores=inline,
        rules_enabled=MappingProxyType(enabled),
        rules_severity=MappingProxyType(severity),
        ignores=tuple(ignores),
        classes=MappingProxyType(classes),
        limits=_git.Limits(**limit_values),  # type: ignore[arg-type]
        ai=AISettings(**ai),  # type: ignore[arg-type]
        config_notes=tuple(config_notes),
        layers=ordered,
    )


# --- sources ---------------------------------------------------------------------


def user_config_path(
    environ: Mapping[str, str] | None = None, platform: str | None = None
) -> Path | None:
    """Where the user config lives; ``None`` when no home directory is known.

    Windows: ``%APPDATA%\\codeveto\\config.toml``; elsewhere
    ``$XDG_CONFIG_HOME/codeveto/config.toml``. A missing or relative variable
    falls back to ``~/.config/codeveto/config.toml`` (``HOME``, or
    ``USERPROFILE`` on Windows).
    """
    env = os.environ if environ is None else environ
    windows = (sys.platform if platform is None else platform) == "win32"
    flavour = PureWindowsPath if windows else PurePosixPath
    base = env.get("APPDATA" if windows else "XDG_CONFIG_HOME", "")
    if base and flavour(base).is_absolute():
        return Path(base) / "codeveto" / "config.toml"
    home = env.get("USERPROFILE" if windows else "HOME", "")
    if home and flavour(home).is_absolute():
        return Path(home) / ".config" / "codeveto" / "config.toml"
    return None


def _read_file(path: Path, source: str, *, required: bool) -> bytes | None:
    """Read a local config file: regular files only, never blocking, capped."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_CLOEXEC", 0))
    except (FileNotFoundError, NotADirectoryError):
        if required:
            raise ConfigError(source, None, "file not found") from None
        return None
    except OSError as exc:
        # Windows does not open a directory as a file (PermissionError).
        if os.path.isdir(path):
            raise ConfigError(source, None, "not a regular file") from None
        raise ConfigError(source, None, f"cannot be read ({type(exc).__name__})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConfigError(source, None, "not a regular file")
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_CONFIG_BYTES:
            chunk = os.read(fd, MAX_CONFIG_BYTES + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError as exc:
        raise ConfigError(source, None, f"cannot be read ({type(exc).__name__})") from None
    finally:
        os.close(fd)
    return b"".join(chunks)


def _repository_layer(
    repo: str | os.PathLike[str], anchor: str, registry: Registry
) -> tuple[Layer | None, str | None]:
    """The anchor's repository layer (or ``None``) and a config note, if any."""
    if not isinstance(anchor, str) or not _OID.fullmatch(anchor):
        raise ConfigError("repository config", None, "the anchor must be a full commit object ID")
    source = f"repository config ({REPO_CONFIG_NAME} at anchor {anchor[:12]})"
    try:
        raw = _git.read_anchor_file(repo, anchor, REPO_CONFIG_NAME, cap=MAX_CONFIG_BYTES)
    except _git.GitError as exc:
        problem = {
            "output-cap": f"larger than {MAX_CONFIG_BYTES // 1024} KiB",
            "not-regular": "not a regular file at the anchor",
        }.get(exc.reason, f"cannot be read from the anchor ({exc})")
        raise ConfigError(source, None, problem) from None
    if raw is None:
        if anchor in _git.EMPTY_TREE.values():
            return None, (
                f"{source}: the anchor is the empty tree (a root commit), "
                "so no repository config exists at the anchor"
            )
        return None, None
    layer = parse_layer(
        parse_toml(raw, source), source=source, kind="repository", registry=registry
    )
    return layer, None


class _RepositoryGuard:
    """Refuses local config files the change under review could have written (SPEC 7.2)."""

    def __init__(self, repo: str | os.PathLike[str] | None) -> None:
        self.repo = repo
        self._identities: frozenset[tuple[int, int]] | None = None

    def check(self, path: Path, source: str) -> None:
        if self.repo is None:
            return
        if self._identities is None:
            try:
                self._identities = _git.repository_identities(self.repo)
            except _git.GitError as exc:
                raise ConfigError(
                    source, None, f"cannot locate the reviewed repository to check it ({exc})"
                ) from None
        if _git._inside(path, set(self._identities)):
            raise ConfigError(
                source,
                None,
                "lies inside the reviewed repository's working tree or Git directory, "
                "where the change under review could have written it",
            )


def load_config(
    registry: Registry,
    *,
    repo: str | os.PathLike[str] | None = None,
    anchor: str | None = None,
    no_repo_config: bool = False,
    user_config: bool | str | os.PathLike[str] = True,
    config_file: str | os.PathLike[str] | None = None,
    cli: Mapping[str, object] | None = None,
    environ: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Config:
    """Load, validate and merge every layer (SPEC 7.2); any problem raises ConfigError.

    The repository layer is read from ``repo`` at ``anchor`` (a full commit
    OID, or the empty tree OID of a root commit) unless ``no_repo_config``;
    pass neither for a review-less command (with ``no_repo_config``, ``repo``
    alone still guards the local files). ``user_config`` is ``True`` to use
    :func:`user_config_path`, ``False`` to skip it, or a path; a missing user
    config is fine, a missing ``config_file`` is not. An existing user config
    or a ``config_file`` inside ``repo``'s working tree or Git directory is
    refused. ``cli`` holds the command-line overrides in file schema.
    """
    layers: list[Layer] = []
    notes: list[str] = []
    if anchor is not None and repo is None:
        raise ValueError("the repository layer needs both repo and anchor")
    if not no_repo_config and repo is not None:
        if anchor is None:
            raise ValueError("the repository layer needs both repo and anchor")
        layer, note = _repository_layer(repo, anchor, registry)
        if layer is not None:
            layers.append(layer)
        if note is not None:
            notes.append(note)
    guard = _RepositoryGuard(repo)
    if user_config is True:
        user_path = user_config_path(environ, platform)
    elif user_config is False:
        user_path = None
    else:
        user_path = Path(user_config)
    if user_path is not None:
        source = f"user config ({user_path})"
        if os.path.lexists(user_path):
            guard.check(user_path, source)
        raw = _read_file(user_path, source, required=False)
        if raw is not None:
            layers.append(
                parse_layer(parse_toml(raw, source), source=source, kind="user", registry=registry)
            )
    if config_file is not None:
        source = f"--config {os.fspath(config_file)}"
        guard.check(Path(config_file), source)
        raw = _read_file(Path(config_file), source, required=True) or b""
        layers.append(
            parse_layer(parse_toml(raw, source), source=source, kind="file", registry=registry)
        )
    if cli:
        layers.append(parse_layer(cli, source="command line", kind="cli", registry=registry))
    return build_config(layers, registry, notes=notes)


# --- weakened-config comparison -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Weakening:
    """One way a changed repository config is less strict than the anchor's (SPEC 7.2).

    ``kind`` is one of ``invalid``, ``rule-disabled``, ``severity-lowered``,
    ``ignore-added``, ``ignore-widened-rules``, ``ignore-widened-paths``,
    ``fail-on-raised``, ``ai-blocking-off``, ``ai-required-off``,
    ``ai-disabled``, ``ai-budget-lowered``, ``ai-budget-removed``,
    ``limit-raised`` and ``limit-removed``; ``key`` is the key path in the new
    config (``""`` for the whole file).
    """

    kind: str
    key: str
    detail: str


_META = frozenset("*?[\\")


def _glob_within(inner: str, outer: str) -> bool:
    """Conservatively, whether every path ``inner`` matches is matched by ``outer``."""
    if inner == outer:
        return True
    if not _META & set(inner) and not inner.endswith("/"):
        # A literal pattern matches exactly one path.
        return compile_glob(outer).match(inner)
    for suffix in ("/**", "/"):
        prefix = outer.removesuffix(suffix)
        if prefix == outer or not prefix or _META & set(prefix):
            continue
        if inner.startswith(prefix + "/") and len(inner) > len(prefix) + 1:
            return True
        if suffix == "/" and inner == prefix:
            return True
    return False


def _repo_text_layer(text: bytes | str | None, source: str, registry: Registry) -> Layer:
    if text is None:
        return Layer(source=source, kind="repository")
    return parse_layer(
        parse_toml(text, source), source=source, kind="repository", registry=registry
    )


def _listed(rule_ids: Sequence[str]) -> str:
    shown = ", ".join(rule_ids[:5])
    return shown if len(rule_ids) <= 5 else f"{shown} and {len(rule_ids) - 5} more"


def _budget_rank(name: str, value: object) -> float:
    if value is None:
        return math.inf  # unlimited
    if name == "effort":
        return float(EFFORT_LEVELS.index(value))  # type: ignore[arg-type]
    return float(value)  # type: ignore[arg-type]


def weakened(
    anchor_cfg_text: bytes | str | None, new_cfg_text: bytes | str | None, registry: Registry
) -> list[Weakening]:
    """Every way ``new_cfg_text`` is less strict than ``anchor_cfg_text`` (SPEC 7.2).

    Both are repository configs (``None``: no file). A new config that fails to
    parse or breaks a repository restriction is one ``invalid`` weakening and
    never an exception; an anchor config that fails to parse is compared as if
    absent. Reordering keys, entries or list items, rewording reasons and
    narrowing ignores are not weakenings.
    """
    try:
        old = _repo_text_layer(anchor_cfg_text, "anchor .codeveto.toml", registry)
    except Exception:  # an unreadable anchor config is reported by the review itself
        old = Layer(source="anchor .codeveto.toml", kind="repository")
    try:
        new = _repo_text_layer(new_cfg_text, "changed .codeveto.toml", registry)
    except ConfigError as exc:
        return [Weakening("invalid", exc.key or "", str(exc))]
    except Exception as exc:
        problem = f"changed .codeveto.toml: cannot be parsed ({type(exc).__name__})"
        return [Weakening("invalid", "", problem)]
    found: list[Weakening] = []

    def on(layer: Layer, meta: RuleMeta) -> bool:
        if meta.id in layer.disable:
            return False
        return meta.id in layer.enable or meta.default_enabled

    metas = [entry.meta for entry in registry.all()]
    for meta in metas:
        was, now = on(old, meta), on(new, meta)
        if was and not now:
            key = (
                f"rules.disable[{new.disable.index(meta.id)}]"
                if meta.id in new.disable
                else "rules.enable"
            )
            found.append(Weakening("rule-disabled", key, f"{meta.id} is no longer enabled"))
        else:
            # Off by default still counts: trusted config may enable the rule,
            # and the repository's severity then applies.
            before = old.severity.get(meta.id, meta.severity)
            after = new.severity.get(meta.id, meta.severity)
            if after < before:
                key = (
                    _join("rules.severity", meta.id)
                    if meta.id in new.severity
                    else "rules.severity"
                )
                found.append(
                    Weakening(
                        "severity-lowered",
                        key,
                        f"{meta.id} lowered from {before.value} to {after.value}",
                    )
                )
    # Every rule counts, even one off by default or disabled here: trusted
    # config may enable it, and repository ignores still apply on top of that.
    known = sorted({meta.id for meta in metas} | NON_WAIVABLE_RULES)
    for i, entry in enumerate(new.ignores):
        covered = [r for r in known if entry.covers(r)]
        for j, pattern in enumerate(entry.paths):
            uncovered = [
                r
                for r in covered
                if not any(
                    o.covers(r) and any(_glob_within(pattern, p) for p in o.paths)
                    for o in old.ignores
                )
            ]
            if not uncovered:
                continue
            if any(any(_glob_within(pattern, p) for p in o.paths) for o in old.ignores):
                kind, what = "ignore-widened-rules", "now also ignores"
            elif any(o.covers(r) for o in old.ignores for r in uncovered):
                kind, what = "ignore-widened-paths", "widened to a new path for"
            else:
                kind, what = "ignore-added", "newly ignores"
            detail = f"{_escape(pattern, 120)}: {what} {_listed(uncovered)}"
            found.append(Weakening(kind, f"ignore[{i}].paths[{j}]", detail))
    before_fail, after_fail = old.fail_on or "error", new.fail_on or "error"
    if FAIL_ON_LEVELS.index(after_fail) > FAIL_ON_LEVELS.index(before_fail):
        found.append(
            Weakening(
                "fail-on-raised", "fail_on", f"fail_on raised from {before_fail} to {after_fail}"
            )
        )
    for name, kind in (("blocking", "ai-blocking-off"), ("required", "ai-required-off")):
        if old.ai.get(name) is True and new.ai.get(name) is not True:
            found.append(Weakening(kind, f"ai.{name}", f"ai.{name} is no longer true"))

    def ai_off(layer: Layer) -> str | None:
        if layer.ai.get("enabled") is False:
            return "ai.enabled"
        return "ai.provider" if layer.ai.get("provider") == "none" else None

    switched = ai_off(new)
    if switched and not ai_off(old):
        found.append(Weakening("ai-disabled", switched, "the AI pass is turned off"))
    for name in _AI_BUDGETS:
        key = f"ai.{name}"
        default = getattr(_AI_DEFAULTS, name)
        before_budget, after_budget = old.ai.get(name, default), new.ai.get(name, default)
        if name in old.ai and name not in new.ai:
            detail = f"{key} = {before_budget} removed"
            found.append(Weakening("ai-budget-removed", key, detail))
        elif _budget_rank(name, after_budget) < _budget_rank(name, before_budget):
            detail = f"{key} lowered from {before_budget} to {after_budget}"
            found.append(Weakening("ai-budget-lowered", key, detail))
    for name in _LIMIT_KEYS:
        key = f"limits.{name}"
        default = getattr(_git.DEFAULT_LIMITS, name)
        before_limit, after_limit = old.limits.get(name, default), new.limits.get(name, default)
        if name in old.limits and name not in new.limits:
            found.append(Weakening("limit-removed", key, f"{key} = {before_limit} removed"))
        elif after_limit > before_limit:
            detail = f"{key} raised from {before_limit} to {after_limit}"
            found.append(Weakening("limit-raised", key, detail))
    return found
