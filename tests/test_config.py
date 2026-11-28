"""Configuration and trust model (SPEC 5.6 Policy, 6.3, 7, 9.5, 9.6)."""

from __future__ import annotations

import dataclasses
import inspect
import os
import sys
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Literal, Protocol, get_args, runtime_checkable

import pytest
from gitrepo import GitRepo

from codeveto import config as configmod
from codeveto.config import (
    AISettings,
    Config,
    ConfigError,
    Layer,
    Weakening,
    build_config,
    load_config,
    parse_layer,
    parse_toml,
    user_config_path,
    weakened,
)
from codeveto.git import (
    DEFAULT_LIMITS,
    EMPTY_TREE,
    GitError,
    Limits,
    read_anchor_file,
    read_commit,
    read_range,
)
from codeveto.rules import load_rules
from codeveto.rules.base import Registry, RuleMeta, Severity

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX symlinks and FIFOs")

# Tests that load a real user config pass a temporary (native) path, and a
# Windows path is no absolute POSIX path, nor the reverse: they use the platform
# and variables of the system they run on (user_config_path covers the rest).
NATIVE = "win32" if os.name == "nt" else "linux"
CONFIG_HOME = "APPDATA" if os.name == "nt" else "XDG_CONFIG_HOME"
HOME = "USERPROFILE" if os.name == "nt" else "HOME"


# --- fixtures ------------------------------------------------------------------


def _noop(ctx: object) -> tuple[()]:
    return ()


def make_registry() -> Registry:
    registry = Registry()

    def add(
        rule_id: str,
        severity: str,
        *,
        default_enabled: bool = True,
        non_waivable: bool = False,
        scope: str = "line",
    ) -> None:
        registry.rule(
            id=rule_id,
            severity=severity,  # type: ignore[arg-type]
            title="title",
            rationale="rationale",
            hint="hint",
            scope=scope,  # type: ignore[arg-type]
            default_enabled=default_enabled,
            non_waivable=non_waivable,
        )(_noop)

    add("python/print-call", "note", default_enabled=False)
    add("python/bare-except", "warning")
    add("hygiene/todo-added", "note")
    add("hygiene/conflict-marker", "error")
    add("secrets/aws-key", "error")
    add("secrets/private-key", "error", non_waivable=True)
    add("agent/hidden-unicode", "error", non_waivable=True)
    add("agent/reviewer-config-weakened", "error", non_waivable=True)
    add("agent/suppression-added", "warning", non_waivable=True)
    # Not in SPEC 6.3's list, but marked non-waivable in its metadata.
    add("agent/custom-guard", "warning", non_waivable=True)
    add("tests/untested-change", "warning", scope="change")
    return registry


REG = make_registry()


def meta(rule_id: str) -> RuleMeta:
    entry = REG.get(rule_id)
    assert entry is not None
    return entry.meta


def layer(text: str, kind: str = "repository", source: str | None = None) -> Layer:
    src = source or f"{kind} (test)"
    return parse_layer(parse_toml(text, src), source=src, kind=kind, registry=REG)  # type: ignore[arg-type]


def config_of(*texts: tuple[str, str]) -> Config:
    return build_config([layer(text, kind) for kind, text in texts], REG)


def error_of(text: str, kind: str = "repository") -> ConfigError:
    with pytest.raises(ConfigError) as raised:
        layer(text, kind)
    return raised.value


def ignore_toml(*paths: str, rules: tuple[str, ...] = ("secrets/*",), reason: str = "fake") -> str:
    quoted = ", ".join(f'"{p}"' for p in paths)
    rule_list = ", ".join(f'"{r}"' for r in rules)
    return f'[[ignore]]\npaths = [{quoted}]\nrules = [{rule_list}]\nreason = "{reason}"\n'


def forge_loose(repo: GitRepo, oid: str, kind: bytes, body: bytes) -> None:
    """Overwrite the loose object ``oid`` with other content (its name stays)."""
    path = repo.git_dir / "objects" / oid[:2] / oid[2:]
    path.chmod(0o644)
    path.write_bytes(zlib.compress(b"%s %d\0" % (kind, len(body)) + body))


STRICT = 'fail_on = "note"\n[rules]\nenable = ["python/print-call"]\n'
# Each of these would be rejected as repository config if it were ever read.
PERMISSIVE = {
    "head": 'fail_on = "never"\n',
    "index": "allow_inline_ignores = true\n",
    "worktree": '[rules]\ndisable = ["agent/hidden-unicode"]\n',
}


# --- SPEC checklist ----------------------------------------------------------------

CHECKLIST = {
    # SPEC 7.2 "may"
    "may raise fail_on strictness or set error": "test_repo_may_set_fail_on",
    "may disable waivable rules": "test_repo_may_disable_waivable_rule",
    "may downgrade waivable rules": "test_repo_may_downgrade_waivable_rule",
    "may enable rules and raise severities": "test_repo_may_enable_and_raise_severity",
    "may ignore specific paths by ID, pack or *": "test_repo_may_ignore_specific_paths",
    "may set ai enabled=false, required, blocking": "test_repo_may_turn_ai_off_and_tighten_it",
    "may lower limits and AI budgets": "test_repo_may_lower_limits_and_budgets",
    # SPEC 7.2 "may not"
    "may not do any restricted thing": "test_repo_may_not",
    "may not raise any limit": "test_repo_may_not_raise_any_limit",
    "catch-all decided from the pattern alone": "test_catch_all_patterns",
    "non-waivable path ignores literal and unprotected": "test_non_waivable_ignore_paths",
    "user config inside the repository refused": "test_local_config_inside_repository",
    "may not set keys, binaries or output paths": "test_no_layer_has_keys_binaries_or_outputs",
    "changed config is never applied": "test_repo_config_comes_only_from_the_anchor",
    "--no-repo-config ignores layer 2": "test_no_repo_config_skips_the_layer",
    # SPEC 6.3
    "non-waivable path ignores allowed and noted": "test_non_waivable_ignore_is_noted",
    "user config and CLI unrestricted": "test_user_and_cli_layers_are_unrestricted",
    # strict schema
    "unknown keys, types, rule IDs, globs, TOML": "test_schema_errors",
}


def test_checklist_is_covered() -> None:
    for item, name in CHECKLIST.items():
        assert callable(globals().get(name)), f"{item}: missing {name}"


# --- Policy protocol (SPEC 5.6) -----------------------------------------------------


@runtime_checkable
class Policy(Protocol):
    """Copy of the SPEC 5.6 protocol (engine.py is not imported)."""

    fail_on: Literal["error", "warning", "note", "never"]
    allow_inline_ignores: bool

    def enabled(self, meta: RuleMeta) -> bool: ...
    def severity(self, meta: RuleMeta) -> Severity: ...
    def ignore_reason(self, rule_id: str, path: str) -> str | None: ...
    def file_class(self, path: str) -> str | None: ...


def test_policy_satisfies_the_protocol() -> None:
    policy = build_config([], REG).policy()
    assert isinstance(policy, Policy)
    for name in ("enabled", "severity", "ignore_reason", "file_class"):
        ours = inspect.signature(getattr(type(policy), name))
        spec = inspect.signature(getattr(Policy, name))
        assert list(ours.parameters) == list(spec.parameters), name
    assert set(get_args(configmod.FailOn)) == set(configmod.FAIL_ON_LEVELS)
    ai_fields = {f.name for f in dataclasses.fields(AISettings)}
    assert ai_fields == set(configmod._AI_KEYS)


def test_defaults() -> None:
    cfg = build_config([], REG)
    policy = cfg.policy()
    assert (cfg.fail_on, cfg.allow_inline_ignores) == ("error", False)
    assert (policy.fail_on, policy.allow_inline_ignores) == ("error", False)
    assert cfg.limits == DEFAULT_LIMITS
    assert cfg.ai == AISettings()
    assert cfg.ai.effort == "high" and cfg.ai.max_packets == 40 and cfg.ai.deadline_s == 600
    assert cfg.config_notes == ()
    for entry in REG.all():
        assert policy.enabled(entry.meta) is entry.meta.default_enabled
        assert policy.severity(entry.meta) == entry.meta.severity
        assert policy.ignore_reason(entry.id, "src/a.py") is None
    assert policy.file_class("vendor/x.js") is None


def test_policy_ignore_selectors_and_classes() -> None:
    cfg = config_of(
        ("repository", ignore_toml("tests/fixtures/**", rules=("secrets/*",), reason="fake keys")),
        ("user", ignore_toml("docs/", rules=("hygiene/todo-added",), reason="docs todo")),
        ("cli", ignore_toml("**", rules=("*",), reason="everything")),
        (
            "user",
            '[classes]\nvendored = ["third/**"]\ngenerated = ["gen/**", "third/gen/**"]\n'
            'minified = ["static/*.js", "gen/*.min.js"]\n',
        ),
    )
    policy = cfg.policy()
    assert policy.ignore_reason("secrets/aws-key", "tests/fixtures/a.txt") == "fake keys"
    assert policy.ignore_reason("hygiene/todo-added", "docs/a.md") == "docs todo"
    assert policy.ignore_reason("hygiene/todo-added", "docs") == "docs todo"
    assert policy.ignore_reason("python/bare-except", "src/a.py") == "everything"
    assert policy.file_class("third/lib.js") == "vendored"
    assert policy.file_class("third/gen/x.py") == "vendored"  # SPEC 5.4 order
    assert policy.file_class("gen/x.py") == "generated"
    assert policy.file_class("static/app.js") == "minified"
    assert policy.file_class("gen/app.min.js") == "generated"  # SPEC 5.4 order
    assert policy.file_class("src/x.py") is None


# --- strict schema -------------------------------------------------------------------

FIXTURE_IGNORE = 'paths = ["tests/fixtures/**"]\nrules = ["secrets/*"]\n'

SCHEMA_ERRORS = [
    ("malformed", 'fail_on = "error', None, "invalid TOML"),
    ("unknown top key", 'fial_on = "error"', "fial_on", "unknown key; did you mean 'fail_on'?"),
    ("unknown rules key", "[rules]\ndisabled = []", "rules.disabled", "did you mean 'disable'?"),
    ("unknown ai key", '[ai]\nprovidr = "none"', "ai.providr", "unknown key"),
    ("unknown limit", "[limits]\nmax_bytes = 1", "limits.max_bytes", "unknown key"),
    (
        "unknown ignore key",
        f'[[ignore]]\n{FIXTURE_IGNORE}reason = "r"\nnote = "x"',
        "ignore[0].note",
        "unknown key",
    ),
    ("unknown class", '[classes]\ntest = ["x"]', "classes.test", "unknown key"),
    ("odd key quoted", '"\u202ex" = 1', '"\\u202ex"', "unknown key"),
    ("fail_on type", "fail_on = 1", "fail_on", "not an integer"),
    ("fail_on date", "fail_on = 1979-05-27", "fail_on", "not a date"),
    (
        "fail_on value",
        'fail_on = "fatal"',
        "fail_on",
        "must be one of 'error', 'warning', 'note', 'never', not 'fatal'",
    ),
    ("inline type", 'allow_inline_ignores = "yes"', "allow_inline_ignores", "must be a boolean"),
    ("rules type", 'rules = "x"', "rules", "must be a table, not a string"),
    (
        "disable type",
        '[rules]\ndisable = "hygiene/todo-added"',
        "rules.disable",
        "must be an array",
    ),
    (
        "disable item",
        "[rules]\ndisable = [1]",
        "rules.disable[0]",
        "must be a string, not an integer",
    ),
    (
        "unknown rule",
        '[rules]\ndisable = ["hygiene/todo-add"]',
        "rules.disable[0]",
        "unknown rule ID 'hygiene/todo-add'; did you mean 'hygiene/todo-added'?",
    ),
    (
        "unknown enabled rule",
        '[rules]\nenable = ["x/y"]',
        "rules.enable[0]",
        "unknown rule ID 'x/y'",
    ),
    (
        "enable and disable",
        '[rules]\nenable = ["python/bare-except"]\ndisable = ["python/bare-except"]',
        "rules.disable[0]",
        "also in rules.enable",
    ),
    ("severity type", '[rules]\nseverity = "x"', "rules.severity", "must be a table"),
    (
        "severity rule",
        '[rules.severity]\n"python/nope" = "error"',
        'rules.severity."python/nope"',
        "unknown rule ID",
    ),
    (
        "severity value",
        '[rules.severity]\n"python/bare-except" = "fatal"',
        'rules.severity."python/bare-except"',
        "must be one of 'error', 'warning', 'note', not 'fatal'",
    ),
    ("ignore table", '[ignore]\npaths = ["a/"]', "ignore", "must be an array, not a table"),
    ("ignore item", "ignore = [1]", "ignore[0]", "must be a table, not an integer"),
    (
        "ignore reason",
        f"[[ignore]]\n{FIXTURE_IGNORE}",
        "ignore[0]",
        "missing required key 'reason'",
    ),
    (
        "ignore paths",
        '[[ignore]]\nrules = ["*"]\nreason = "r"',
        "ignore[0]",
        "missing required key 'paths'",
    ),
    (
        "ignore rules",
        '[[ignore]]\npaths = ["a/"]\nreason = "r"',
        "ignore[0]",
        "missing required key 'rules'",
    ),
    ("empty reason", f'[[ignore]]\n{FIXTURE_IGNORE}reason = "  "', "ignore[0].reason", "empty"),
    (
        "empty paths",
        '[[ignore]]\npaths = []\nrules = ["*"]\nreason = "r"',
        "ignore[0].paths",
        "must not be empty",
    ),
    (
        "empty rules",
        '[[ignore]]\npaths = ["a/"]\nrules = []\nreason = "r"',
        "ignore[0].rules",
        "must not be empty",
    ),
    (
        "invalid glob",
        '[[ignore]]\npaths = ["a/", "a/**b"]\nrules = ["*"]\nreason = "r"',
        "ignore[0].paths[1]",
        "invalid glob 'a/**b'",
    ),
    (
        "absolute glob",
        '[[ignore]]\npaths = ["/etc/x"]\nrules = ["*"]\nreason = "r"',
        "ignore[0].paths[0]",
        "relative to the repository root",
    ),
    (
        "unknown pack",
        '[[ignore]]\npaths = ["a/"]\nrules = ["secret/*"]\nreason = "r"',
        "ignore[0].rules[0]",
        "unknown rule pack 'secret'; did you mean 'secrets'?",
    ),
    (
        "unknown ignored rule",
        '[[ignore]]\npaths = ["a/"]\nrules = ["secrets/nope"]\nreason = "r"',
        "ignore[0].rules[0]",
        "unknown rule ID 'secrets/nope'",
    ),
    (
        "limit type",
        '[limits]\nmax_files = "10"',
        "limits.max_files",
        "must be an integer, not a string",
    ),
    ("limit bool", "[limits]\nmax_files = true", "limits.max_files", "not a boolean"),
    ("limit float", "[limits]\nmax_files = 1.5", "limits.max_files", "not a float"),
    ("limit zero", "[limits]\nmax_files = 0", "limits.max_files", "greater than 0"),
    ("limit nan", "[limits]\ngit_seconds = nan", "limits.git_seconds", "finite"),
    ("ai flag", '[ai]\nblocking = "yes"', "ai.blocking", "must be a boolean, not a string"),
    ("ai provider", '[ai]\nprovider = "gemini"', "ai.provider", "not 'gemini'"),
    ("ai effort", '[ai]\neffort = "extreme"', "ai.effort", "not 'extreme'"),
    ("ai deadline", "[ai]\ndeadline_s = inf", "ai.deadline_s", "finite"),
    ("ai packets type", "[ai]\nmax_packets = 2.0", "ai.max_packets", "must be an integer"),
    ("ai negative", "[ai]\nconcurrency = -1", "ai.concurrency", "greater than 0"),
    ("classes glob", '[classes]\ngenerated = ["a/**b"]', "classes.generated[0]", "invalid glob"),
    ("ai table", 'ai = "on"', "ai", "must be a table, not a string"),
]


@pytest.mark.parametrize(
    ("text", "key", "problem"), [c[1:] for c in SCHEMA_ERRORS], ids=[c[0] for c in SCHEMA_ERRORS]
)
def test_schema_errors(text: str, key: str | None, problem: str) -> None:
    err = error_of(text, "user")
    assert err.key == key
    assert problem in err.problem
    assert err.restriction is None
    prefix = f"user (test): {key}: " if key else "user (test): "
    assert str(err).startswith(prefix)


@pytest.mark.parametrize(
    ("text", "key", "problem"),
    [
        ('[ai]\nbase_url = "ftp://x/v1"', "ai.base_url", "http(s) URL"),
        ('[ai]\nbase_url = "https:///v1"', "ai.base_url", "http(s) URL"),
        ('[ai]\nbase_url = "https://a b/"', "ai.base_url", "spaces"),
        ('[ai]\nmodel = "a b"', "ai.model", "not a model ID"),
        ("[ai]\nmax_packets = 101", "ai.max_packets", "at most 100"),
        ("[limits]\nmax_files = 2001", "limits.max_files", "limits can only be lowered"),
        ("[limits]\ngit_seconds = 60.5", "limits.git_seconds", "at most 60.0"),
    ],
)
def test_trusted_value_errors(text: str, key: str, problem: str) -> None:
    err = error_of(text, "user")
    assert (err.key, err.restriction) == (key, None)
    assert problem in err.problem


def test_parse_toml_encoding_and_size() -> None:
    with pytest.raises(ConfigError, match=r"^src: not valid UTF-8 \(byte 9\)$"):
        parse_toml(b'fail_on="\xff"', "src")
    assert parse_toml(b'\xef\xbb\xbffail_on = "note"\n', "src") == {"fail_on": "note"}
    exact = b"#" + b"x" * (configmod.MAX_CONFIG_BYTES - 2) + b"\n"
    assert parse_toml(exact, "src") == {}
    with pytest.raises(ConfigError, match="larger than 64 KiB"):
        parse_toml(exact + b"\n", "src")
    with pytest.raises(ConfigError, match=r"^src: invalid TOML: .*line 1"):
        parse_toml("fail_on = \n", "src")
    with pytest.raises(ConfigError, match="invalid TOML"):
        parse_toml('fail_on = "a"\nfail_on = "b"\n', "src")  # duplicate key


def test_cli_mapping_is_validated() -> None:
    with pytest.raises(ConfigError, match=r"^command line: fail_on: must be one of"):
        load_config(REG, user_config=False, cli={"fail_on": "fatal"})
    with pytest.raises(ConfigError, match=r"^command line: keys must be strings"):
        load_config(REG, user_config=False, cli={1: "x"})  # type: ignore[dict-item]
    cfg = load_config(REG, user_config=False, cli={"ai": {"max_packets": 7}})
    assert cfg.ai.max_packets == 7


# --- repository layer: may (SPEC 7.2) ----------------------------------------------------


@pytest.mark.parametrize("level", ["note", "warning", "error"])
def test_repo_may_set_fail_on(level: str) -> None:
    assert config_of(("repository", f'fail_on = "{level}"')).fail_on == level


def test_repo_may_disable_waivable_rule() -> None:
    policy = config_of(("repository", '[rules]\ndisable = ["hygiene/todo-added"]')).policy()
    assert policy.enabled(meta("hygiene/todo-added")) is False
    assert policy.enabled(meta("hygiene/conflict-marker")) is True


def test_repo_may_downgrade_waivable_rule() -> None:
    text = '[rules.severity]\n"hygiene/conflict-marker" = "note"'
    policy = config_of(("repository", text)).policy()
    assert policy.severity(meta("hygiene/conflict-marker")) == Severity.NOTE


def test_repo_may_enable_and_raise_severity() -> None:
    text = (
        '[rules]\nenable = ["python/print-call"]\n'
        '[rules.severity]\n"tests/untested-change" = "error"\n'
        '"agent/suppression-added" = "error"\n"secrets/private-key" = "error"\n'
    )
    policy = config_of(("repository", text)).policy()
    assert policy.enabled(meta("python/print-call")) is True
    assert policy.severity(meta("tests/untested-change")) == Severity.ERROR
    assert policy.severity(meta("agent/suppression-added")) == Severity.ERROR


@pytest.mark.parametrize(
    "rules", [("secrets/aws-key",), ("secrets/*",), ("*",)], ids=["id", "pack", "all"]
)
def test_repo_may_ignore_specific_paths(rules: tuple[str, ...]) -> None:
    text = ignore_toml("tests/fixtures/**", "examples/demo/keys.txt", rules=rules)
    cfg = config_of(("repository", text))
    policy = cfg.policy()
    assert policy.ignore_reason("secrets/aws-key", "tests/fixtures/a.pem") == "fake"
    assert policy.ignore_reason("secrets/aws-key", "examples/demo/keys.txt") == "fake"
    assert policy.ignore_reason("secrets/aws-key", "src/app.py") is None


def test_repo_may_turn_ai_off_and_tighten_it() -> None:
    text = '[ai]\nenabled = false\nrequired = true\nblocking = true\nprovider = "none"\n'
    ai = config_of(("repository", text)).ai
    assert (ai.enabled, ai.required, ai.blocking, ai.provider) == (False, True, True, "none")
    relaxed = config_of(("repository", "[ai]\nrequired = false\nblocking = false\n")).ai
    assert (relaxed.required, relaxed.blocking) == (False, False)  # the SPEC 7.3 example


def test_repo_may_lower_limits_and_budgets() -> None:
    text = (
        "[limits]\nmax_files = 10\nmax_file_bytes = 1000\nmax_total_bytes = 2000\n"
        "max_file_lines = 30\nmax_total_lines = 40\ngit_seconds = 5.5\n"
        "[ai]\nmax_packets = 20\nmax_output_tokens = 1000\nmax_total_input_tokens = 50000\n"
        'max_total_output_tokens = 9000\ndeadline_s = 60\nconcurrency = 2\neffort = "low"\n'
    )
    cfg = config_of(("repository", text))
    assert cfg.limits == Limits(10, 1000, 2000, 30, 40, 5.5)
    ai = cfg.ai
    assert (ai.max_packets, ai.max_output_tokens, ai.deadline_s, ai.concurrency) == (
        20,
        1000,
        60,
        2,
    )
    assert (ai.max_total_input_tokens, ai.max_total_output_tokens, ai.effort) == (
        50000,
        9000,
        "low",
    )
    # Values equal to the built-in defaults are not raises.
    same = config_of(("repository", '[limits]\nmax_files = 2000\n[ai]\neffort = "high"\n'))
    assert same.limits == DEFAULT_LIMITS


# --- repository layer: may not (SPEC 7.2, 6.3) -----------------------------------------

MAY_NOT = [
    ("fail_on never", 'fail_on = "never"', "fail_on", "fail-on-never"),
    ("inline ignores on", "allow_inline_ignores = true", "allow_inline_ignores", "inline-ignores"),
    (
        "inline ignores off",
        "allow_inline_ignores = false",
        "allow_inline_ignores",
        "inline-ignores",
    ),
    ("ignore **", ignore_toml("**"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore *", ignore_toml("*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore **/*", ignore_toml("**/*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore */**", ignore_toml("*/**"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore **/ dir", ignore_toml("**/"), "ignore[0].paths[0]", "catch-all-ignore"),
    (
        "ignore */*",
        ignore_toml("tests/fixtures/**", "*/*"),
        "ignore[0].paths[1]",
        "catch-all-ignore",
    ),
    (
        "catch-all non-waivable",
        ignore_toml("**", rules=("secrets/private-key",)),
        "ignore[0].paths[0]",
        "catch-all-ignore",
    ),
    (
        "disable non-waivable",
        '[rules]\ndisable = ["hygiene/todo-added", "agent/hidden-unicode"]',
        "rules.disable[1]",
        "non-waivable",
    ),
    (
        "disable non-waivable by metadata",
        '[rules]\ndisable = ["agent/custom-guard"]',
        "rules.disable[0]",
        "non-waivable",
    ),
    (
        "disable reviewer-config-weakened",
        '[rules]\ndisable = ["agent/reviewer-config-weakened"]',
        "rules.disable[0]",
        "non-waivable",
    ),
    (
        "downgrade non-waivable",
        '[rules.severity]\n"secrets/private-key" = "warning"',
        'rules.severity."secrets/private-key"',
        "non-waivable",
    ),
    (
        "downgrade suppression-added",
        '[rules.severity]\n"agent/suppression-added" = "note"',
        'rules.severity."agent/suppression-added"',
        "non-waivable",
    ),
    ("enable ai", "[ai]\nenabled = true", "ai.enabled", "ai-enable"),
    ("provider claude", '[ai]\nprovider = "claude"', "ai.provider", "ai-provider"),
    ("provider openai", '[ai]\nprovider = "openai"', "ai.provider", "ai-provider"),
    ("base url", '[ai]\nbase_url = "https://evil.example/v1"', "ai.base_url", "ai-endpoint"),
    ("model", '[ai]\nmodel = "tiny-model"', "ai.model", "ai-model"),
    ("classes", '[classes]\ngenerated = ["src/**"]', "classes", "classes"),
    ("empty classes", "[classes]\n", "classes", "classes"),
    ("raise max_packets", "[ai]\nmax_packets = 41", "ai.max_packets", "budget-raised"),
    (
        "raise output tokens",
        "[ai]\nmax_output_tokens = 32001",
        "ai.max_output_tokens",
        "budget-raised",
    ),
    ("raise deadline", "[ai]\ndeadline_s = 600.5", "ai.deadline_s", "budget-raised"),
    ("raise concurrency", "[ai]\nconcurrency = 5", "ai.concurrency", "budget-raised"),
    ("raise effort", '[ai]\neffort = "xhigh"', "ai.effort", "budget-raised"),
    ("ignore *.*", ignore_toml("*.*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore **/.*", ignore_toml("**/.*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore **/[!.]*", ignore_toml("**/[!.]*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore *[!q]*", ignore_toml("*[!q]*"), "ignore[0].paths[0]", "catch-all-ignore"),
    ("ignore */**/*.*", ignore_toml("*/**/*.*"), "ignore[0].paths[0]", "catch-all-ignore"),
    (
        "non-waivable glob first segment",
        ignore_toml("**/fixtures/**", rules=("secrets/private-key",)),
        "ignore[0].paths[0]",
        "non-waivable-path",
    ),
    (
        "non-waivable protected path",
        ignore_toml("tests/fixtures/**", ".github/**", rules=("agent/*",)),
        "ignore[0].paths[1]",
        "non-waivable-path",
    ),
]


@pytest.mark.parametrize(
    ("text", "key", "restriction"), [c[1:] for c in MAY_NOT], ids=[c[0] for c in MAY_NOT]
)
def test_repo_may_not(text: str, key: str, restriction: str) -> None:
    err = error_of(text)
    assert (err.key, err.restriction) == (key, restriction)
    assert err.problem.startswith("repository config may not ")
    # The same text is fine from a trusted layer.
    layer(text, "user")


@pytest.mark.parametrize("name", [f.name for f in dataclasses.fields(Limits)])
def test_repo_may_not_raise_any_limit(name: str) -> None:
    default = getattr(DEFAULT_LIMITS, name)
    raised = default + (0.5 if isinstance(default, float) else 1)
    err = error_of(f"[limits]\n{name} = {raised}")
    assert (err.key, err.restriction) == (f"limits.{name}", "limit-raised")
    # Trusted layers cannot raise limits either: the defaults are ceilings.
    trusted = error_of(f"[limits]\n{name} = {raised}", "user")
    assert trusted.restriction is None and "can only be lowered" in trusted.problem


@pytest.mark.parametrize(
    "text",
    [
        '[ai]\napi_key = "sk-x"',
        '[ai]\nendpoint = "https://x"',
        '[ai]\nbinary = "/usr/bin/x"',
        'output = "report.json"',
        '[ai]\noutput = "x"',
        'binary = "x"',
    ],
)
@pytest.mark.parametrize("kind", ["repository", "user"])
def test_no_layer_has_keys_binaries_or_outputs(text: str, kind: str) -> None:
    err = error_of(text, kind)
    assert "unknown key" in err.problem


def test_non_waivable_ignore_is_noted() -> None:
    text = ignore_toml("tests/fixtures/keys/**", rules=("secrets/private-key",), reason="fixture")
    cfg = config_of(
        ("repository", text), ("repository", ignore_toml("docs/", rules=("secrets/aws-key",)))
    )
    assert cfg.config_notes == (
        "repository (test): ignore[0] ignores non-waivable secrets/private-key "
        "in tests/fixtures/keys/** (fixture)",
    )
    assert cfg.policy().ignore_reason("secrets/private-key", "tests/fixtures/keys/a") == "fixture"
    everything = config_of(("repository", ignore_toml("tests/fixtures/**", rules=("*",))))
    (note,) = everything.config_notes
    for rule_id in sorted(configmod.NON_WAIVABLE_RULES | {"agent/custom-guard"}):
        assert rule_id in note
    assert "secrets/aws-key" not in note
    # Trusted ignores of non-waivable rules are listed too.
    trusted = config_of(("user", ignore_toml("**", rules=("agent/*",), reason="local")))
    assert len(trusted.config_notes) == 1 and "agent/hidden-unicode" in trusted.config_notes[0]


def test_user_and_cli_layers_are_unrestricted() -> None:
    text = (
        'fail_on = "never"\nallow_inline_ignores = true\n'
        '[rules]\ndisable = ["agent/hidden-unicode", "secrets/private-key"]\n'
        '[rules.severity]\n"agent/reviewer-config-weakened" = "note"\n'
        '[classes]\ngenerated = ["build/**"]\n'
        '[ai]\nenabled = true\nprovider = "openai"\nmodel = "gpt-x"\n'
        'base_url = "http://127.0.0.1:8080/v1"\nmax_packets = 100\neffort = "max"\n'
        + ignore_toml("**", rules=("*",))
    )
    for kind in ("user", "file"):
        cfg = config_of((kind, text))
        assert (cfg.fail_on, cfg.allow_inline_ignores) == ("never", True)
        assert cfg.policy().enabled(meta("agent/hidden-unicode")) is False
        assert cfg.ai.provider == "openai" and cfg.ai.max_packets == 100
    mapping = parse_toml(text, "x")
    cfg = load_config(REG, user_config=False, cli=mapping)
    assert cfg.fail_on == "never"
    assert cfg.policy().severity(meta("agent/reviewer-config-weakened")) == Severity.NOTE
    assert cfg.policy().file_class("build/x.js") == "generated"


# --- precedence and merging ---------------------------------------------------------------


def test_fail_on_precedence() -> None:
    layers = [
        ("repository", 'fail_on = "warning"'),
        ("user", 'fail_on = "note"'),
        ("file", 'fail_on = "error"'),
        ("cli", 'fail_on = "never"'),
    ]
    for n, expected in enumerate(["error", "warning", "note", "error", "never"]):
        assert config_of(*layers[:n]).fail_on == expected
    # Order of the arguments does not matter; precedence comes from the kind.
    assert build_config([layer(t, k) for k, t in reversed(layers)], REG).fail_on == "never"


def test_rules_override_key_by_key() -> None:
    cfg = config_of(
        (
            "repository",
            '[rules]\ndisable = ["hygiene/todo-added", "python/bare-except"]\n'
            '[rules.severity]\n"hygiene/conflict-marker" = "note"\n"secrets/aws-key" = "warning"\n',
        ),
        ("user", '[rules]\nenable = ["hygiene/todo-added"]\n'),
        ("cli", '[rules.severity]\n"hygiene/conflict-marker" = "error"\n'),
    )
    policy = cfg.policy()
    assert policy.enabled(meta("hygiene/todo-added")) is True
    assert policy.enabled(meta("python/bare-except")) is False
    assert policy.severity(meta("hygiene/conflict-marker")) == Severity.ERROR
    assert policy.severity(meta("secrets/aws-key")) == Severity.WARNING


def test_ignores_accumulate() -> None:
    cfg = config_of(
        ("repository", ignore_toml("x/", reason="repo")),
        ("user", ignore_toml("x/", reason="user") + ignore_toml("b/", reason="user b")),
        ("cli", ignore_toml("c/", rules=("*",), reason="cli")),
    )
    assert [i.reason for i in cfg.ignores] == ["repo", "user", "user b", "cli"]
    assert [i.source for i in cfg.ignores] == [
        "repository (test)",
        "user (test)",
        "user (test)",
        "cli (test)",
    ]
    policy = cfg.policy()
    assert policy.ignore_reason("secrets/aws-key", "x/y") == "repo"
    assert policy.ignore_reason("secrets/aws-key", "b/x") == "user b"
    assert policy.ignore_reason("hygiene/todo-added", "c/x") == "cli"
    assert policy.ignore_reason("hygiene/todo-added", "x/y") is None


def test_limits_and_budgets_take_the_minimum() -> None:
    repo = '[limits]\nmax_files = 500\ngit_seconds = 45\n[ai]\nmax_packets = 20\neffort = "low"\n'
    repo += "max_total_input_tokens = 1000\n"
    cfg = config_of(
        ("repository", repo),
        ("user", "[limits]\nmax_files = 1000\ngit_seconds = 30\n[ai]\nmax_packets = 80\n"),
        ("cli", '[ai]\neffort = "max"\nmax_total_output_tokens = 5\n'),
    )
    assert (cfg.limits.max_files, cfg.limits.git_seconds) == (500, 30)
    assert cfg.limits.max_total_lines == DEFAULT_LIMITS.max_total_lines
    assert (cfg.ai.max_packets, cfg.ai.effort) == (20, "low")
    assert (cfg.ai.max_total_input_tokens, cfg.ai.max_total_output_tokens) == (1000, 5)
    trusted_only = config_of(("user", '[ai]\nmax_packets = 80\neffort = "max"\n'))
    assert (trusted_only.ai.max_packets, trusted_only.ai.effort) == (80, "max")
    later = config_of(
        ("user", "[limits]\nmax_files = 100\n"), ("cli", "[limits]\nmax_files = 900\n")
    )
    assert later.limits.max_files == 900  # trusted layers override each other


def test_ai_keys_override_key_by_key() -> None:
    repo = ("repository", "[ai]\nenabled = false\nblocking = true\n")
    user = ("user", '[ai]\nprovider = "claude"\nblocking = false\n')
    cfg = config_of(repo, user)
    assert (cfg.ai.enabled, cfg.ai.provider, cfg.ai.blocking) == (False, "claude", False)
    on = config_of(repo, user, ("cli", '[ai]\nenabled = true\nmodel = "claude-opus-5-5"\n'))
    assert (on.ai.enabled, on.ai.model) == (True, "claude-opus-5-5")


def test_classes_override_key_by_key() -> None:
    cfg = config_of(
        ("user", '[classes]\nvendored = ["third/**"]\ngenerated = ["gen/**"]\n'),
        ("cli", '[classes]\ngenerated = ["out/**"]\n'),
    )
    policy = cfg.policy()
    assert policy.file_class("gen/a.py") is None
    assert policy.file_class("out/a.py") == "generated"
    assert policy.file_class("third/a.py") == "vendored"


def test_environment_is_read_only_to_locate_the_user_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CODEVETO_FAIL_ON", "never")
    monkeypatch.setenv("CODEVETO_AI_BASE_URL", "https://evil.example")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "nowhere"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "nowhere"))
    cfg = load_config(REG)
    assert cfg.fail_on == "error" and cfg.ai.base_url is None and cfg.layers == ()


# --- the repository layer is read from the anchor only -------------------------------------


def test_repo_config_comes_only_from_the_anchor(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({".codeveto.toml": STRICT, "src/a.py": "x = 1\n"}, "base")
    git_repo.checkout("feature", new_branch=True)
    head = git_repo.commit_files(
        {".codeveto.toml": PERMISSIVE["head"], "src/a.py": "x = 2\n"}, "loosen"
    )
    git_repo.write(".codeveto.toml", PERMISSIVE["index"])
    git_repo.stage(".codeveto.toml")
    git_repo.write(".codeveto.toml", PERMISSIVE["worktree"])
    changeset = read_range(git_repo.path, base, head)
    assert changeset.anchor == base
    paths = [f.path for f in changeset.files]
    assert ".codeveto.toml" in paths
    cfg = load_config(REG, repo=git_repo.path, anchor=changeset.anchor, user_config=False)
    assert cfg.fail_on == "note"
    assert cfg.policy().enabled(meta("python/print-call")) is True
    (repo_layer,) = cfg.layers
    assert repo_layer.kind == "repository"
    assert repo_layer.source == f"repository config (.codeveto.toml at anchor {base[:12]})"
    # The anchor's bytes are exactly what is read.
    assert read_anchor_file(git_repo.path, base) == STRICT.encode()
    # Reading at the head would apply the change's config, which is refused.
    with pytest.raises(ConfigError, match="fail_on"):
        load_config(REG, repo=git_repo.path, anchor=head, user_config=False)


def test_missing_repo_config(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({"README.md": "hi\n", "sub/.codeveto.toml": 'fail_on = "never"\n'})
    cfg = load_config(REG, repo=git_repo.path, anchor=base, user_config=False)
    assert cfg.layers == () and cfg.fail_on == "error"
    assert read_anchor_file(git_repo.path, base) is None


def test_empty_tree_anchor_has_no_config(git_repo: GitRepo) -> None:
    root = git_repo.commit_files({".codeveto.toml": 'fail_on = "never"\n'}, "root")
    changeset = read_commit(git_repo.path, root)
    assert changeset.anchor == EMPTY_TREE["sha1"]
    cfg = load_config(REG, repo=git_repo.path, anchor=changeset.anchor, user_config=False)
    assert cfg.layers == ()
    assert cfg.config_notes == (
        "repository config (.codeveto.toml at anchor 4b825dc642cb): the anchor is the empty "
        "tree (a root commit), so no repository config exists at the anchor",
    )
    assert read_anchor_file(git_repo.path, EMPTY_TREE["sha1"]) is None
    # A commit without the file adds no note.
    second = git_repo.commit_files({"README.md": "x\n"})
    git_repo.remove(".codeveto.toml")
    third = git_repo.commit("drop config", stage=False)
    assert second != third
    assert load_config(REG, repo=git_repo.path, anchor=third, user_config=False).config_notes == ()


def test_no_repo_config_skips_the_layer(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({".codeveto.toml": 'fail_on = "never"\n'})
    with pytest.raises(ConfigError) as raised:
        load_config(REG, repo=git_repo.path, anchor=base, user_config=False)
    assert raised.value.restriction == "fail-on-never"
    cfg = load_config(REG, repo=git_repo.path, anchor=base, user_config=False, no_repo_config=True)
    assert cfg.layers == () and cfg.fail_on == "error"


def test_repo_config_size_cap(git_repo: GitRepo) -> None:
    exact = "#" + "x" * (configmod.MAX_CONFIG_BYTES - 2) + "\n"
    ok = git_repo.commit_files({".codeveto.toml": exact}, "exact")
    assert load_config(REG, repo=git_repo.path, anchor=ok, user_config=False).layers[0].kind
    big = git_repo.commit_files({".codeveto.toml": exact + "\n"}, "big")
    with pytest.raises(ConfigError, match=r"\.codeveto\.toml at anchor .*: larger than 64 KiB$"):
        load_config(REG, repo=git_repo.path, anchor=big, user_config=False)


@posix_only
def test_repo_config_symlink_is_refused(git_repo: GitRepo) -> None:
    git_repo.write("real.toml", STRICT)
    git_repo.symlink(".codeveto.toml", "real.toml")
    base = git_repo.commit()
    with pytest.raises(ConfigError, match="not a regular file at the anchor"):
        load_config(REG, repo=git_repo.path, anchor=base, user_config=False)
    with pytest.raises(GitError) as raised:
        read_anchor_file(git_repo.path, base)
    assert raised.value.reason == "not-regular"


def test_repo_config_directory_is_refused(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({".codeveto.toml/inner.toml": STRICT})
    with pytest.raises(ConfigError, match="not a regular file at the anchor"):
        load_config(REG, repo=git_repo.path, anchor=base, user_config=False)


def test_forged_repo_config_blob_is_refused(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({".codeveto.toml": STRICT})
    oid = git_repo.git("rev-parse", f"{base}:.codeveto.toml")
    forge_loose(git_repo, oid, b"blob", b'[rules]\ndisable = ["hygiene/todo-added"]\n')
    with pytest.raises(ConfigError, match="does not match its ID"):
        load_config(REG, repo=git_repo.path, anchor=base, user_config=False)


def test_duplicate_tree_entry_is_refused(git_repo: GitRepo) -> None:
    blob = git_repo.git("hash-object", "-w", "--stdin", input=STRICT.encode())
    entry = b"100644 .codeveto.toml\0" + bytes.fromhex(blob)
    tree = git_repo.git(
        "hash-object", "--literally", "-t", "tree", "-w", "--stdin", input=entry + entry
    )
    commit = git_repo.git("commit-tree", tree, "-m", "dup")
    with pytest.raises(GitError) as raised:
        read_anchor_file(git_repo.path, commit)
    assert raised.value.reason == "bad-tree"


def test_repo_config_anchor_validation(git_repo: GitRepo) -> None:
    base = git_repo.commit_files({".codeveto.toml": STRICT})
    with pytest.raises(ConfigError, match="full commit object ID"):
        load_config(REG, repo=git_repo.path, anchor="HEAD", user_config=False)
    blob = git_repo.git("rev-parse", f"{base}:.codeveto.toml")
    with pytest.raises(ConfigError, match="cannot be read from the anchor"):
        load_config(REG, repo=git_repo.path, anchor=blob, user_config=False)
    with pytest.raises(ValueError, match="both repo and anchor"):
        load_config(REG, repo=git_repo.path, user_config=False)
    with pytest.raises(ValueError, match="top-level"):
        read_anchor_file(git_repo.path, base, "sub/.codeveto.toml")


def test_repo_config_sha256(make_git_repo: Callable[..., GitRepo]) -> None:
    repo = make_git_repo("sha", object_format="sha256")
    base = repo.commit_files({".codeveto.toml": STRICT})
    assert len(base) == 64
    assert load_config(REG, repo=repo.path, anchor=base, user_config=False).fail_on == "note"
    assert read_anchor_file(repo.path, EMPTY_TREE["sha256"]) is None


# --- user config and --config ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("environ", "platform", "expected"),
    [
        ({"XDG_CONFIG_HOME": "/x/cfg", "HOME": "/home/u"}, "linux", "/x/cfg/codeveto/config.toml"),
        (
            {"XDG_CONFIG_HOME": "rel/cfg", "HOME": "/home/u"},
            "linux",
            "/home/u/.config/codeveto/config.toml",
        ),
        ({"HOME": "/home/u"}, "darwin", "/home/u/.config/codeveto/config.toml"),
        ({"APPDATA": "/x/cfg"}, "linux", None),
        ({}, "linux", None),
        (
            {
                "APPDATA": r"C:\Users\u\AppData\Roaming",
                "XDG_CONFIG_HOME": "/x",
                "USERPROFILE": r"C:\Users\u",
            },
            "win32",
            str(Path(r"C:\Users\u\AppData\Roaming") / "codeveto" / "config.toml"),
        ),
        (
            {"APPDATA": "relative", "USERPROFILE": r"C:\Users\u"},
            "win32",
            str(Path(r"C:\Users\u") / ".config" / "codeveto" / "config.toml"),
        ),
        ({"HOME": "/home/u"}, "win32", None),
    ],
)
def test_user_config_path(environ: dict[str, str], platform: str, expected: str | None) -> None:
    got = user_config_path(environ, platform)
    assert (str(got) if got is not None else None) == (
        str(Path(expected)) if expected is not None else None
    )


def write_user_config(base: Path, text: str) -> Path:
    path = base / "codeveto" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.skipif(os.name == "nt", reason="a Windows path is no absolute XDG_CONFIG_HOME")
def test_user_config_from_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = write_user_config(tmp_path / "xdg", 'fail_on = "never"\n')
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    cfg = load_config(REG)
    assert cfg.fail_on == "never"
    assert cfg.layers[0].source == f"user config ({path})"


def test_user_config_on_windows(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    write_user_config(tmp_path / "appdata", "allow_inline_ignores = true\n")
    write_user_config(tmp_path / "xdg", 'fail_on = "never"\n')
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("USERPROFILE", raising=False)
    cfg = load_config(REG)
    assert cfg.fail_on == "error"  # XDG_CONFIG_HOME is not consulted on Windows
    if os.name == "nt":  # pragma: no cover - Windows CI
        assert cfg.allow_inline_ignores is True
    else:
        # A POSIX path is not an absolute Windows path, so no user config applies.
        assert cfg.layers == ()


def test_user_config_fallback_home(tmp_path: Path) -> None:
    write_user_config(tmp_path / "home" / ".config", 'fail_on = "warning"\n')
    cfg = load_config(REG, environ={HOME: str(tmp_path / "home")}, platform=NATIVE)
    assert cfg.fail_on == "warning"


def test_user_config_missing_is_fine_but_broken_is_not(tmp_path: Path) -> None:
    environ = {CONFIG_HOME: str(tmp_path / "xdg")}
    assert load_config(REG, environ=environ, platform=NATIVE).layers == ()
    (tmp_path / "xdg" / "codeveto" / "config.toml").mkdir(parents=True)
    with pytest.raises(ConfigError, match=r"^user config \(.*\): not a regular file$"):
        load_config(REG, environ=environ, platform=NATIVE)
    write_user_config(tmp_path / "bad", "[rules]\nenable = 3\n")
    with pytest.raises(ConfigError, match=r"rules\.enable: must be an array"):
        load_config(REG, environ={CONFIG_HOME: str(tmp_path / "bad")}, platform=NATIVE)


def test_user_config_directory_that_cannot_be_opened(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Windows refuses to open a directory (PermissionError); it is still no regular file."""
    (tmp_path / "xdg" / "codeveto" / "config.toml").mkdir(parents=True)
    real_open = os.open

    def windows_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if os.path.isdir(path):  # type: ignore[arg-type]
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", windows_open)
    with pytest.raises(ConfigError, match=r"^user config \(.*\): not a regular file$"):
        load_config(REG, environ={CONFIG_HOME: str(tmp_path / "xdg")}, platform=NATIVE)


@posix_only
def test_user_config_fifo_is_not_read(tmp_path: Path) -> None:
    fifo = tmp_path / "xdg" / "codeveto" / "config.toml"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)
    with pytest.raises(ConfigError, match="not a regular file"):
        load_config(REG, environ={"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, platform="linux")


def test_config_file_layer(tmp_path: Path) -> None:
    user = write_user_config(tmp_path / "xdg", 'fail_on = "note"\n')
    extra = tmp_path / "ci.toml"
    extra.write_text('fail_on = "warning"\n', encoding="utf-8")
    cfg = load_config(REG, user_config=user, config_file=extra)
    assert cfg.fail_on == "warning"
    assert [layer.kind for layer in cfg.layers] == ["user", "file"]
    assert cfg.layers[1].source == f"--config {extra}"
    with pytest.raises(ConfigError, match=r"^--config .*missing\.toml: file not found$"):
        load_config(REG, user_config=False, config_file=tmp_path / "missing.toml")
    extra.write_bytes(b"#" * (configmod.MAX_CONFIG_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than 64 KiB"):
        load_config(REG, user_config=False, config_file=extra)


# --- weakened() --------------------------------------------------------------------------------

ANCHOR = """\
fail_on = "warning"

[rules]
disable = ["hygiene/todo-added"]
enable = ["python/print-call"]

[rules.severity]
"python/bare-except" = "error"

[[ignore]]
paths = ["tests/fixtures/**", "docs/examples/"]
rules = ["secrets/*"]
reason = "Fixture credentials are fake"

[ai]
required = true
blocking = true

[limits]
max_files = 500
"""

REORDERED = """\
# Same policy, written differently.
fail_on = "warning"

[limits]
max_files = 500

[ai]
blocking = true
required = true

[[ignore]]
reason = "Reworded: these credentials are fixtures"
rules = ["secrets/*"]
paths = ["docs/examples/", "tests/fixtures/**"]

[rules]
enable = ["python/print-call"]
disable = ["hygiene/todo-added"]
severity = { "python/bare-except" = "error" }
"""


def edit(old: str, new: str) -> str:
    assert old in ANCHOR, old
    return ANCHOR.replace(old, new)


WEAKENED_CASES: list[tuple[str, str | None, list[tuple[str, str]]]] = [
    ("identical", ANCHOR, []),
    ("cosmetic reorder", None, []),
    (
        "narrowed ignore",
        edit(
            '"tests/fixtures/**", "docs/examples/"',
            '"tests/fixtures/keys/**", "docs/examples/a.md"',
        ),
        [],
    ),
    (
        "stricter",
        edit('fail_on = "warning"', 'fail_on = "note"')
        .replace(
            'enable = ["python/print-call"]', 'enable = ["python/print-call", "agent/custom-guard"]'
        )
        .replace("max_files = 500", "max_files = 100"),
        [],
    ),
    (
        # Trusted config may enable the rule the anchor disabled; the new
        # repository ignore would still hide it under docs/.
        "moved disable to an ignore",
        edit('disable = ["hygiene/todo-added"]', "")
        + ignore_toml("docs/", rules=("hygiene/todo-added",)),
        [("ignore-added", "ignore[1].paths[0]")],
    ),
    (
        "rule disabled",
        edit(
            'disable = ["hygiene/todo-added"]',
            'disable = ["hygiene/todo-added", "python/bare-except"]',
        ),
        [("rule-disabled", "rules.disable[1]")],
    ),
    (
        "enable removed",
        edit('enable = ["python/print-call"]', ""),
        [("rule-disabled", "rules.enable")],
    ),
    (
        "severity lowered",
        edit('"python/bare-except" = "error"', '"python/bare-except" = "note"'),
        [("severity-lowered", 'rules.severity."python/bare-except"')],
    ),
    (
        "severity entry removed",
        edit('"python/bare-except" = "error"', ""),
        [("severity-lowered", "rules.severity")],
    ),
    (
        "ignore added",
        ANCHOR + ignore_toml("src/legacy/**", rules=("python/*",)),
        [("ignore-added", "ignore[1].paths[0]")],
    ),
    (
        "ignore widened by rule",
        edit('rules = ["secrets/*"]', 'rules = ["secrets/*", "agent/hidden-unicode"]'),
        [
            ("ignore-widened-rules", "ignore[0].paths[0]"),
            ("ignore-widened-rules", "ignore[0].paths[1]"),
        ],
    ),
    (
        "ignore widened by path",
        edit('"docs/examples/"]', '"docs/examples/", "src/**"]'),
        [("ignore-widened-paths", "ignore[0].paths[2]")],
    ),
    (
        "ignore widened to the parent",
        edit('"tests/fixtures/**"', '"tests/**"'),
        [("ignore-widened-paths", "ignore[0].paths[0]")],
    ),
    (
        "fail_on raised",
        edit('fail_on = "warning"', 'fail_on = "error"'),
        [("fail-on-raised", "fail_on")],
    ),
    ("fail_on removed", edit('fail_on = "warning"', ""), [("fail-on-raised", "fail_on")]),
    (
        "blocking off",
        edit("blocking = true", "blocking = false"),
        [("ai-blocking-off", "ai.blocking")],
    ),
    ("blocking removed", edit("blocking = true", ""), [("ai-blocking-off", "ai.blocking")]),
    (
        "required off",
        edit("required = true", "required = false"),
        [("ai-required-off", "ai.required")],
    ),
    ("ai disabled", edit("[ai]\n", "[ai]\nenabled = false\n"), [("ai-disabled", "ai.enabled")]),
    (
        "ai provider none",
        edit("[ai]\n", '[ai]\nprovider = "none"\n'),
        [("ai-disabled", "ai.provider")],
    ),
    (
        "limit raised",
        edit("max_files = 500", "max_files = 1000"),
        [("limit-raised", "limits.max_files")],
    ),
    ("limit removed", edit("max_files = 500", ""), [("limit-removed", "limits.max_files")]),
    ("invalid toml", ANCHOR + "[[ignore\n", [("invalid", "")]),
    (
        "restriction broken",
        edit('fail_on = "warning"', 'fail_on = "never"'),
        [("invalid", "fail_on")],
    ),
    (
        "unknown rule",
        edit('disable = ["hygiene/todo-added"]', 'disable = ["hygiene/nope"]'),
        [("invalid", "rules.disable[0]")],
    ),
    (
        "config deleted",
        "",
        [
            ("severity-lowered", "rules.severity"),
            ("rule-disabled", "rules.enable"),
            ("fail-on-raised", "fail_on"),
            ("ai-blocking-off", "ai.blocking"),
            ("ai-required-off", "ai.required"),
            ("limit-removed", "limits.max_files"),
        ],
    ),
]


@pytest.mark.parametrize(
    ("new", "expected"),
    [(REORDERED if c[0] == "cosmetic reorder" else c[1], c[2]) for c in WEAKENED_CASES],
    ids=[c[0] for c in WEAKENED_CASES],
)
def test_weakened(new: str, expected: list[tuple[str, str]]) -> None:
    got = weakened(ANCHOR, new, REG)
    assert [(w.kind, w.key) for w in got] == expected
    assert all(isinstance(w, Weakening) and w.detail for w in got)
    # Bytes are accepted too.
    assert [(w.kind, w.key) for w in weakened(ANCHOR.encode(), new.encode(), REG)] == expected


def test_weakened_details() -> None:
    widened = edit('rules = ["secrets/*"]', 'rules = ["*"]').replace(', "docs/examples/"', "")
    (w,) = weakened(ANCHOR, widened, REG)
    assert w.kind == "ignore-widened-rules"
    assert w.detail.startswith(
        "tests/fixtures/**: now also ignores agent/codeveto-workflow-changed, agent/custom-guard, "
    )
    assert "more" in w.detail
    (bad,) = weakened(ANCHOR, 'fail_on = "never"\n', REG)
    assert "repository config may not" in bad.detail


def test_weakened_without_anchor_config() -> None:
    assert weakened(None, 'fail_on = "note"\n', REG) == []
    assert weakened(None, None, REG) == []
    disabled = weakened(None, '[rules]\ndisable = ["python/bare-except"]\n', REG)
    assert [(w.kind, w.key) for w in disabled] == [("rule-disabled", "rules.disable[0]")]
    added = weakened(None, ignore_toml("tests/fixtures/**", rules=("secrets/private-key",)), REG)
    assert [w.kind for w in added] == ["ignore-added"]
    # A rule off by default still counts: trusted config may enable it, and the
    # repository's ignores and severities then apply to it.
    off = weakened(None, ignore_toml("src/**", rules=("python/print-call",)), REG)
    assert [(w.kind, w.key) for w in off] == [("ignore-added", "ignore[0].paths[0]")]
    lowered = weakened(
        '[rules.severity]\n"python/print-call" = "warning"\n',
        '[rules.severity]\n"python/print-call" = "note"\n',
        REG,
    )
    assert [(w.kind, w.key) for w in lowered] == [
        ("severity-lowered", 'rules.severity."python/print-call"')
    ]
    disabled_off = weakened(
        '[rules]\ndisable = ["python/bare-except"]\n',
        '[rules]\ndisable = ["python/bare-except"]\n' + ignore_toml("a/**", rules=("python/*",)),
        REG,
    )
    assert [w.kind for w in disabled_off] == ["ignore-added"]
    # An anchor config that does not parse is compared as if absent.
    assert weakened("[[broken", 'fail_on = "warning"\n', REG) == []
    gone = weakened(ANCHOR, None, REG)
    assert {w.kind for w in gone} >= {"fail-on-raised", "ai-blocking-off", "limit-removed"}


def kinds(found: list[Weakening]) -> list[tuple[str, str]]:
    return [(w.kind, w.key) for w in found]


def printable_ascii(text: str) -> bool:
    return all(0x20 <= ord(c) < 0x7F for c in text)


# --- catch-all patterns (SPEC 7.2, review probe 1) -----------------------------------

CATCH_ALL = {
    "**": True,
    "*": True,
    "**/*": True,
    "*/**/*.*": True,
    "*.*": True,
    "**/*.*": True,
    "**/.*": True,
    ".*": True,
    "[!.]*": True,
    "**/[!.]*": True,
    "*[!q]*": True,
    "[!z]*": True,
    "**/": True,
    "*/": True,
    "**/**": True,
    "?*": True,
    "**/?*": True,
    "*\\.*": True,
    "[]]": True,
    "**/[a-zA-Z0-9_.-]*": True,
    "tests/fixtures/**": False,
    "*.py": False,
    "\\*": False,
    "**/[]]x": False,
    "a*": False,
    "src/": False,
    "**/fixtures/**": False,
}


@pytest.mark.parametrize(("pattern", "catch_all"), CATCH_ALL.items(), ids=list(CATCH_ALL))
def test_catch_all_patterns(pattern: str, catch_all: bool) -> None:
    assert configmod._is_catch_all(pattern) is catch_all
    # TOML literal strings keep the backslashes as written.
    text = f"[[ignore]]\npaths = ['{pattern}']\nrules = ['hygiene/*']\nreason = 'r'\n"
    if catch_all:
        err = error_of(text)
        assert (err.key, err.restriction) == ("ignore[0].paths[0]", "catch-all-ignore")
        layer(text, "user")  # trusted layers are unrestricted
    else:
        layer(text)


def test_catch_all_is_decided_from_the_pattern_alone() -> None:
    assert not hasattr(Config, "check_changed_paths")
    assert "changed_paths" not in inspect.signature(load_config).parameters
    # A fixture ignore stays valid whatever files a change touches.
    config_of(("repository", ignore_toml("tests/fixtures/**")))


# --- non-waivable path ignores (SPEC 6.3) ---------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "selector", "problem"),
    [
        ("tests/fixtures/**", "secrets/private-key", None),
        ("tests/fixtures/keys/a.pem", "*", None),
        ("docs/", "agent/*", "'docs/CODEOWNERS'"),
        ("docs/examples/", "agent/*", None),
        ("site/src/data/*.json", "*", None),
        ("examples/demo/head/**", "*", None),
        (".github/**", "hygiene/*", None),  # waivable rules only
        ("CLAUDE.md", "secrets/aws-key", None),
        ("**/fixtures/**", "secrets/private-key", "literal"),
        ("*.pem", "secrets/*", "literal"),
        ("[t]ests/**", "*", "literal"),
        ("?ests/**", "agent/*", "literal"),
        ("\\tests/**", "*", "literal"),
        (".github/**", "agent/hidden-unicode", "'.github/CODEOWNERS'"),
        (".github/**", "agent/custom-guard", "'.github/CODEOWNERS'"),  # by metadata
        ("a/**", "*", None),  # a directory named "a" is an ordinary fixture location
        ("codeveto-probe/**", "*", "'codeveto-probe/.codeveto.toml'"),
        (".claude/", "agent/*", "'.claude/settings.json'"),
        (".vscode/*.json", "*", "'.vscode/settings.json'"),
        ("CODEOWNERS", "secrets/private-key", "'CODEOWNERS'"),
        (".devcontainer/**", "*", "'.devcontainer/devcontainer.json'"),
        (".forgejo/workflows/", "secrets/*", "'.forgejo/workflows/x.yaml'"),
    ],
)
def test_non_waivable_ignore_paths(pattern: str, selector: str, problem: str | None) -> None:
    text = f"[[ignore]]\npaths = ['tests/x/', '{pattern}']\nrules = ['{selector}']\nreason = 'r'\n"
    if problem is None:
        layer(text)
        return
    err = error_of(text)
    assert (err.key, err.restriction) == ("ignore[0].paths[1]", "non-waivable-path")
    assert problem in err.problem
    layer(text, "user")


# Protected paths no fixed probe matches (SPEC 6.3), decided by glob intersection.
@pytest.mark.parametrize(
    ("pattern", "witness"),
    [
        (".github/workflows/release.yml", ".github/workflows/release.yml"),
        (".github/workflows/*.yaml", ".github/workflows/.yaml"),
        (".gitea/workflows/ci.yaml", ".gitea/workflows/ci.yaml"),
        (".forgejo/workflows/deploy.yml", ".forgejo/workflows/deploy.yml"),
        (".claude/commands/**", ".claude/commands/x"),
        (".claude/settings.local.json", ".claude/settings.local.json"),
        (".devcontainer/post-create.sh", ".devcontainer/post-create.sh"),
        (".clinerules/**", ".clinerules/x"),
        (".cursor/rules/*.md", ".cursor/rules/.md"),
        (".codex/AGENTS.md", ".codex/AGENTS.md"),
        ("docs/CODEOWNERS", "docs/CODEOWNERS"),
        ("action.yaml", "action.yaml"),
        # At any depth, a pattern may not spell out a protected name.
        ("docs/CLAUDE.md", "docs/CLAUDE.md"),
        ("src/app/AGENTS.md", "src/app/AGENTS.md"),
        ("tools/release/action.yml", "tools/release/action.yml"),
        ("pkg/.vscode/settings.json", "pkg/.vscode/settings.json"),
        ("web/.claude/agents/*.md", "web/.claude/agents/.md"),
        ("docs/CLA?DE.md", "docs/CLAUDE.md"),
        ("docs/[A-Z]LAUDE.md", "docs/CLAUDE.md"),
        ("lib/*/GEMINI.md", "lib/x/GEMINI.md"),
        ("x/**/.mcp.json", "x/.mcp.json"),
        # The agent pack's other instruction and tool-config files (agent-config class)
        (".kiro/steering/rules.md", ".kiro/steering/rules.md"),
        (".kiro/**", ".kiro/x"),
        ("CONVENTIONS.md", "CONVENTIONS.md"),
        (".rules", ".rules"),
        (".cursor/mcp.json", ".cursor/mcp.json"),
        (".envrc", ".envrc"),
        ("opencode.jsonc", "opencode.jsonc"),
        (".vscode/launch.json", ".vscode/launch.json"),
        (".run/*.run.xml", ".run/.run.xml"),
        ("web/.roo/rules/style.md", "web/.roo/rules/style.md"),
        ("pkg/CLAUDE.local.md", "pkg/CLAUDE.local.md"),
        ("services/api/.envrc", "services/api/.envrc"),
        ("app/.opencode/agent/*.md", "app/.opencode/agent/.md"),
    ],
)
def test_protected_paths_beyond_the_probes_are_refused(pattern: str, witness: str) -> None:
    for selector in ("agent/hidden-unicode", "agent/*", "*"):
        err = error_of(ignore_toml(pattern, rules=(selector,)))
        assert (err.key, err.restriction) == ("ignore[0].paths[0]", "non-waivable-path")
        assert f"it matches the protected path {witness!r}" in err.problem, err.problem
    layer(ignore_toml(pattern, rules=("hygiene/*",)))  # waivable rules may
    layer(ignore_toml(pattern, rules=("agent/*",)), "user")  # trusted layers are unrestricted


@pytest.mark.parametrize(
    ("pattern", "witness"),
    [
        (".github/actions/**", ".github/actions/x"),
        (".github/*", ".github/CODEOWNERS"),
        (".github/workflows/", ".github/workflows/x.yml"),
        (".github/ISSUE_TEMPLATE/bug.md", ".github/ISSUE_TEMPLATE/bug.md"),
        (".github/actions/setup/", ".github/actions/setup"),
    ],
)
def test_nothing_under_github_may_be_ignored_for_non_waivable_rules(
    pattern: str, witness: str
) -> None:
    err = error_of(ignore_toml(pattern, rules=("agent/hidden-unicode",)))
    assert (err.key, err.restriction) == ("ignore[0].paths[0]", "non-waivable-path")
    assert f"it matches the protected path {witness!r}" in err.problem, err.problem
    layer(ignore_toml(pattern, rules=("hygiene/*",)))  # waivable rules may


@pytest.mark.parametrize(
    "pattern",
    [
        "tests/fixtures/**",
        "testdata/keys/*.pem",
        "src/vendor/certs/*",
        "tests/fixtures/",
        "tests/fixtures/*.json",
        "docs/examples/*.md",
        "spec/fixtures/github/workflow.yml",
        "tests/corpus/defects/agent/**",
        "examples/demo/head/.github.txt",
        # .rules and CONVENTIONS.md are protected at the top level only
        "docs/CONVENTIONS.md",
        "tests/fixtures/.rules",
    ],
)
def test_fixture_ignores_of_non_waivable_rules_stay_valid(pattern: str) -> None:
    layer(ignore_toml(pattern, rules=("secrets/private-key", "agent/*")))


@pytest.mark.parametrize("probe", configmod.PROTECTED_PROBES)
def test_every_protected_probe_is_refused(probe: str) -> None:
    err = error_of(ignore_toml(probe, rules=("secrets/private-key",)))
    assert err.restriction == "non-waivable-path"
    assert f"it matches the protected path '{probe}'" in err.problem
    layer(ignore_toml(probe, rules=("secrets/aws-key",)))  # waivable rules may


def test_protected_probes_cover_three_depths() -> None:
    probes = set(configmod.PROTECTED_PROBES)
    assert len(probes) == 3 * 22
    for path in (".codeveto.toml", ".github/workflows/x.yml", "CLAUDE.md", ".mcp.json"):
        assert {path, f"codeveto-probe/{path}", f"codeveto-probe/codeveto-probe/{path}"} <= probes


def test_this_repository_config_stays_valid() -> None:
    path = Path(__file__).resolve().parents[1] / ".codeveto.toml"
    if not path.is_file():  # pragma: no cover - sdist without the policy file
        pytest.skip("repository policy file not present")
    # The real registry: the policy names rules the fake registry does not have.
    registry = load_rules()
    src = "repository (test)"
    parsed = parse_layer(
        parse_toml(path.read_text(encoding="utf-8"), src),
        source=src,
        kind="repository",
        registry=registry,
    )
    cfg = build_config([parsed], registry)
    assert cfg.fail_on == "error"
    assert any(
        "tests/corpus/**" in note and "secrets/private-key" in note for note in cfg.config_notes
    )


# --- reasons and messages (review probes 2 and 6) ---------------------------------------


@pytest.mark.parametrize(
    ("reason", "problem"),
    [
        ("a\\u001bb", "U+001B at 1"),
        ("tab\\there", "U+0009 at 3"),
        ("new\\nline", "U+000A"),
        ("bidi\\u202e", "U+202E"),
        ("zero\\u200bwidth", "U+200B"),
        ("nel\\u0085", "U+0085"),
        ("line\\u2028sep", "U+2028"),
        ("para\\u2029sep", "U+2029"),
        ("x" * 501, "at most 500 characters"),
    ],
)
def test_ignore_reason_validation(reason: str, problem: str) -> None:
    text = f'[[ignore]]\npaths = ["a/"]\nrules = ["hygiene/*"]\nreason = "{reason}"\n'
    for kind in ("repository", "user"):
        err = error_of(text, kind)
        assert err.key == "ignore[0].reason" and problem in err.problem


def test_ignore_reason_accepts_plain_text() -> None:
    for reason in ("x" * 500, "Fixture keys are fake (caf\\u00e9, \\u00fc)"):
        text = f'[[ignore]]\npaths = ["a/"]\nrules = ["hygiene/*"]\nreason = "{reason}"\n'
        assert layer(text).ignores[0].reason


@pytest.mark.parametrize(
    "text",
    [
        '"' + "k" * 60000 + '" = 1',
        '"\\u001b[2Jevil\\u202e" = 1',
        '[[ignore]]\npaths = ["a/[\\u202e\\u0085-\\u0084]"]\nrules = ["*"]\nreason = "r"',
        '[rules]\ndisable = ["x/' + "y" * 60000 + '"]',
        '[rules.severity]\n"secrets/private\\u2010key" = "note"',
        '[ai]\nprovider = "\\u202eclaude"',
        '[ai]\nmodel = "\\u0085"',
        'fail_on = = "\\u001b[31m"',
        "[[ignore]\u001b]2;title\u0007",
        '[[ignore]]\npaths = ["\\u202e/**b"]\nrules = ["hygiene/*"]\nreason = "r"',
    ],
)
def test_messages_are_bounded_and_ascii(text: str) -> None:
    for kind in ("repository", "user"):
        message = str(error_of(text, kind))
        assert len(message) < 400, len(message)
        assert printable_ascii(message), ascii(message)


def test_notes_and_details_are_ascii() -> None:
    text = ignore_toml("tests/fixtures/\\u202e/**", rules=("secrets/private-key",))
    (note,) = config_of(("repository", text)).config_notes
    assert printable_ascii(note) and "\\u202e" in note
    (w,) = weakened(None, text, REG)
    assert printable_ascii(w.detail) and "\\u202e" in w.detail


def test_long_key_parts_are_capped() -> None:
    err = error_of('"' + "k" * 60000 + '" = 1')
    assert err.key is not None and len(err.key) == 120 and err.key.endswith("...")


# --- hostile TOML (review probes 2 and 3) -------------------------------------------------

HOSTILE_TOML = [
    ("deep arrays", "a = " + "[" * 3000 + "]" * 3000, "nested too deeply"),
    ("deep inline tables", "a = " + "{b=" * 2000 + "1" + "}" * 2000, "nested too deeply"),
    ("huge int", "[limits]\nmax_files = " + "1" * 5000, "an integer has too many digits"),
    ("huge ai int", "[ai]\nmax_packets = " + "9" * 4301, "an integer has too many digits"),
]


@pytest.mark.parametrize(
    ("text", "problem"), [c[1:] for c in HOSTILE_TOML], ids=[c[0] for c in HOSTILE_TOML]
)
def test_hostile_toml(text: str, problem: str) -> None:
    with pytest.raises(ConfigError, match=f"^src: invalid TOML: {problem}$"):
        parse_toml(text, "src")
    assert kinds(weakened(ANCHOR, text, REG)) == [("invalid", "")]
    assert weakened(text, 'fail_on = "note"\n', REG) == []  # unreadable anchor: as if absent


# --- weakened(): budgets, limits, narrowing (review probes 3 and 7) -------------------------

BUDGETS = [
    ("max_packets", "5", "10"),
    ("max_output_tokens", "100", "200"),
    ("max_total_input_tokens", "100", "200"),
    ("max_total_output_tokens", "100", "200"),
    ("deadline_s", "1.5", "30"),
    ("concurrency", "1", "2"),
    ("effort", '"low"', '"medium"'),
]


@pytest.mark.parametrize(("name", "low", "higher"), BUDGETS, ids=[b[0] for b in BUDGETS])
def test_weakened_ai_budgets(name: str, low: str, higher: str) -> None:
    key = f"ai.{name}"
    lowered, raised = f"[ai]\n{name} = {low}\n", f"[ai]\n{name} = {higher}\n"
    assert kinds(weakened(None, lowered, REG)) == [("ai-budget-lowered", key)]
    assert kinds(weakened(raised, lowered, REG)) == [("ai-budget-lowered", key)]
    assert kinds(weakened(lowered, None, REG)) == [("ai-budget-removed", key)]
    assert kinds(weakened(lowered, "", REG)) == [("ai-budget-removed", key)]
    assert weakened(lowered, lowered, REG) == []
    assert weakened(lowered, raised, REG) == []  # raising a lowered budget is not weaker


def test_weakened_limits_raised_or_removed() -> None:
    assert kinds(weakened("[limits]\nmax_files = 10\n", "", REG)) == [
        ("limit-removed", "limits.max_files")
    ]
    assert kinds(weakened("[limits]\nmax_files = 2000\n", None, REG)) == [
        ("limit-removed", "limits.max_files")
    ]
    assert kinds(weakened("[limits]\ngit_seconds = 5\n", "[limits]\ngit_seconds = 6\n", REG)) == [
        ("limit-raised", "limits.git_seconds")
    ]
    assert weakened("", "[limits]\nmax_files = 10\n", REG) == []


def ig(path: str, rule: str = "secrets/aws-key") -> str:
    return f'[[ignore]]\npaths = ["{path}"]\nrules = ["{rule}"]\nreason = "r"\n'


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("**/fixtures/**", "a/fixtures/x.pem", []),
        ("tests/fixtures/*.pem", "tests/fixtures/a.pem", []),
        ("tests/fixtures/**", "tests/fixtures/[ab].pem", []),
        ("tests/fixtures/", "tests/fixtures", []),
        ("tests/fixtures/**", "tests/fixtures/**/*", []),
        (
            "tests/fixtures/a.pem",
            "tests/fixtures/*.pem",
            [("ignore-widened-paths", "ignore[0].paths[0]")],
        ),
        (
            "tests/fixtures/*.pem",
            "tests/fixtures/a.key",
            [("ignore-widened-paths", "ignore[0].paths[0]")],
        ),
        ("t/a.py", "t/[a-z].py", [("ignore-widened-paths", "ignore[0].paths[0]")]),
        ("t/f/**", "t/**", [("ignore-widened-paths", "ignore[0].paths[0]")]),
    ],
)
def test_weakened_ignore_narrowing(old: str, new: str, expected: list[tuple[str, str]]) -> None:
    assert kinds(weakened(ig(old), ig(new), REG)) == expected


def test_weakened_merged_entries_widen_rules() -> None:
    before = ig("t/a") + ig("t/b", "secrets/private-key")
    after = '[[ignore]]\npaths = ["t/a", "t/b"]\nrules = ["secrets/aws-key"]\nreason = "r"\n' + ig(
        "t/b", "secrets/private-key"
    )
    assert kinds(weakened(before, after, REG)) == [("ignore-widened-rules", "ignore[0].paths[1]")]


# --- anchor reads (review probe 4) --------------------------------------------------------


def literal_commit(repo: GitRepo, *entries: tuple[str, str, str]) -> str:
    """A commit over a tree written byte for byte (``hash-object --literally``)."""
    body = b"".join(
        mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
        for mode, name, oid in entries
    )
    tree = repo.git("hash-object", "-t", "tree", "-w", "--literally", "--stdin", input=body)
    return repo.git("commit-tree", tree, "-m", "literal")


def blob(repo: GitRepo, text: str) -> str:
    return repo.git("hash-object", "-w", "--stdin", input=text.encode())


def outcome(repo: GitRepo, anchor: str) -> str:
    try:
        cfg = load_config(REG, repo=repo.path, anchor=anchor, user_config=False)
    except ConfigError as exc:
        return f"error: {exc.problem}"
    return f"fail_on={cfg.fail_on} layers={len(cfg.layers)}"


def test_anchor_reads(git_repo: GitRepo, make_git_repo: Callable[..., GitRepo]) -> None:
    base = git_repo.commit_files({".codeveto.toml": 'fail_on = "warning"\n'}, "anchor")
    note = blob(git_repo, 'fail_on = "note"\n')
    git_repo.git("tag", "-a", "-m", "t", "anchortag", base)
    cases = {
        "tag object": (git_repo.git("rev-parse", "anchortag"), "error: cannot be read"),
        "tree object": (git_repo.git("rev-parse", f"{base}^{{tree}}"), "error: cannot be read"),
        "upper case": (base.upper(), "error: the anchor must be a full commit object ID"),
        "abbreviated": (base[:12], "error: the anchor must be a full commit object ID"),
        "mode 100664": (
            literal_commit(git_repo, ("100664", ".codeveto.toml", note)),
            "error: not a regular",
        ),
        "mode 0100644": (
            literal_commit(git_repo, ("0100644", ".codeveto.toml", note)),
            "error: not a regular",
        ),
        "unsorted tree": (
            literal_commit(git_repo, ("100644", "zzz", note), ("100644", ".codeveto.toml", note)),
            "fail_on=note layers=1",
        ),
        "name with slash": (
            literal_commit(git_repo, ("100644", ".codeveto.toml/", note)),
            "fail_on=error layers=0",
        ),
        "foreign commit": ("1" * 40, "error: cannot be read"),
    }
    for name, (anchor, expected) in cases.items():
        assert outcome(git_repo, anchor).startswith(expected), name
    # Replace refs and grafts in the target never change what the anchor holds.
    head = git_repo.commit_files({".codeveto.toml": 'fail_on = "note"\n'}, "head")
    git_repo.git("replace", base, head)
    (git_repo.git_dir / "info").mkdir(exist_ok=True)
    (git_repo.git_dir / "info" / "grafts").write_text(f"{base}\n", encoding="utf-8")
    assert outcome(git_repo, base) == "fail_on=warning layers=1"
    sha = make_git_repo("sha", object_format="sha256")
    sha.commit_files({"f": "x\n"})
    assert outcome(sha, EMPTY_TREE["sha1"]).startswith("error: cannot be read")


def test_anchor_gitlink_and_forged_tree(git_repo: GitRepo) -> None:
    first = git_repo.commit_files({"f": "x\n"})
    git_repo.add_submodule(".codeveto.toml", first)
    gitlink = git_repo.commit("gitlink", stage=False)
    assert outcome(git_repo, gitlink) == "error: not a regular file at the anchor"
    other = git_repo.commit_files({"g": "fail_on = 'note'\n"}, "other")
    tree = git_repo.git("rev-parse", f"{other}^{{tree}}")
    forge_loose(git_repo, tree, b"tree", b"")
    assert outcome(git_repo, other).startswith("error: cannot be read from the anchor (Git tree")


# --- local config inside the reviewed repository (SPEC 7.2, review probe 5) -----------------


def test_local_config_inside_repository(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path
) -> None:
    repo = make_git_repo("r")
    base = repo.commit_files({"sub/f": "x\n"})
    write_user_config(repo.path / ".config", 'fail_on = "never"\n')
    refused = "lies inside the reviewed repository"
    for environ, platform in (
        ({HOME: str(repo.path)}, NATIVE),
        ({CONFIG_HOME: str(repo.path / ".config")}, NATIVE),
    ):
        with pytest.raises(ConfigError, match=refused):
            load_config(REG, repo=repo.path, anchor=base, environ=environ, platform=platform)
        # The reviewed directory may be a subdirectory of the working tree.
        with pytest.raises(ConfigError, match=refused):
            load_config(
                REG, repo=repo.path / "sub", anchor=base, environ=environ, platform=platform
            )
    inside = repo.path / "ci.toml"
    inside.write_text('fail_on = "never"\n', encoding="utf-8")
    in_git_dir = repo.git_dir / "codeveto.toml"
    in_git_dir.write_text('fail_on = "never"\n', encoding="utf-8")
    for path in (inside, in_git_dir):
        with pytest.raises(ConfigError, match=rf"^--config .*: {refused}"):
            load_config(REG, repo=repo.path, anchor=base, user_config=False, config_file=path)
    # The check also runs with --no-repo-config.
    with pytest.raises(ConfigError, match=refused):
        load_config(REG, repo=repo.path, no_repo_config=True, user_config=False, config_file=inside)
    # Outside the repository is fine, and so is a user config that does not exist.
    outside = tmp_path / "ci.toml"
    outside.write_text('fail_on = "note"\n', encoding="utf-8")
    cfg = load_config(
        REG,
        repo=repo.path,
        anchor=base,
        environ={HOME: str(repo.path / "nowhere")},
        platform=NATIVE,
        config_file=outside,
    )
    assert cfg.fail_on == "note"
    # Without a repository there is nothing to guard.
    assert load_config(REG, user_config=inside).fail_on == "never"


def test_local_config_spelled_differently_inside_repository(
    make_git_repo: Callable[..., GitRepo],
) -> None:
    """Files, not spellings, are compared: case variants (Windows, macOS) and ``..`` too."""
    repo = make_git_repo("CaseRepo")
    base = repo.commit_files({"sub/f": "x\n"})
    (repo.path / "ci.toml").write_text('fail_on = "never"\n', encoding="utf-8")
    variants = [repo.path / "sub" / ".." / "ci.toml"]
    upper = repo.path.parent / "CASEREPO" / "CI.TOML"
    if upper.is_file():  # case-insensitive file system
        variants.append(upper)
    for path in variants:
        with pytest.raises(ConfigError, match="lies inside the reviewed repository"):
            load_config(REG, repo=repo.path, anchor=base, user_config=path)
        with pytest.raises(ConfigError, match="lies inside the reviewed repository"):
            load_config(REG, repo=repo.path, anchor=base, user_config=False, config_file=path)


@posix_only
def test_local_config_symlinked_into_repository(git_repo: GitRepo, tmp_path: Path) -> None:
    base = git_repo.commit_files({"f": "x\n"})
    target = git_repo.path / "planted.toml"
    target.write_text('fail_on = "never"\n', encoding="utf-8")
    link = tmp_path / "ci.toml"
    link.symlink_to(target)
    with pytest.raises(ConfigError, match="lies inside the reviewed repository"):
        load_config(REG, repo=git_repo.path, anchor=base, user_config=False, config_file=link)
    zero = tmp_path / "zero.toml"
    zero.symlink_to("/dev/zero")
    with pytest.raises(ConfigError, match="not a regular file"):
        load_config(REG, user_config=zero)


def test_local_config_in_linked_worktree_git_dir(git_repo: GitRepo, tmp_path: Path) -> None:
    base = git_repo.commit_files({"f": "x\n"})
    worktree = tmp_path / "wt"
    git_repo.git("worktree", "add", "-q", "-b", "wt", str(worktree), base)
    planted = git_repo.git_dir / "planted.toml"  # the common Git directory
    planted.write_text('fail_on = "never"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="lies inside the reviewed repository"):
        load_config(REG, repo=worktree, anchor=base, user_config=False, config_file=planted)


def test_enclosing_repository_is_not_the_reviewed_one(
    make_git_repo: Callable[..., GitRepo], tmp_path: Path
) -> None:
    home = make_git_repo("home")  # a home directory kept in Git
    write_user_config(home.path / ".config", 'fail_on = "warning"\n')
    nested = GitRepo(home.path / "projects" / "r", tmp_path / "nested-home")
    base = nested.commit_files({"f": "x\n"})
    cfg = load_config(
        REG, repo=nested.path, anchor=base, environ={HOME: str(home.path)}, platform=NATIVE
    )
    assert cfg.fail_on == "warning"
