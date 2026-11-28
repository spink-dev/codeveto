"""Recall fixes of js/public-env-secret (2.54, V15)."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.js import credential_severity, public_name_severity

REGISTRY = load_rules()
F = FileChange.from_texts
RULE = "js/public-env-secret"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(path: str, text: str, old: str | None = None) -> list[tuple[int, str]]:
    result = _review(F(path, old, text))
    return [(f.line, f.severity.value) for f in result.findings if f.rule == RULE]


@pytest.mark.parametrize(
    ("name", "severity"),
    [
        ("VUE_APP_STRIPE_SECRET_KEY", "error"),
        ("STORYBOOK_ADMIN_PASSWORD", "error"),
        ("SANITY_STUDIO_API_TOKEN", "warning"),
        ("REDWOOD_ENV_PRIVATE_KEY", "error"),
        ("PLASMO_PUBLIC_API_KEY", "warning"),
        ("VUE_APP_STRIPE_PUBLISHABLE_KEY", None),
        ("VUE_APP_API_URL", None),
    ],
)
def test_more_public_prefixes(name: str, severity: str | None) -> None:
    assert public_name_severity(name) == severity


def test_credential_severity_without_prefix() -> None:
    assert credential_severity("STRIPE_SECRET_KEY") == "error"
    assert credential_severity("API_KEY") == "warning"
    assert credential_severity("NODE_ENV") is None


def test_env_file_with_new_prefix() -> None:
    assert _found(".env.production", "VUE_APP_API_SECRET=x\n") == [(1, "error")]


def test_next_config_env_block() -> None:
    text = (
        "const nextConfig = {\n"
        "  env: {\n"
        "    'DB_PASSWORD': process.env.DB_PASSWORD,\n"
        "    nested: { SECRET_TOKEN: 'x' },\n"
        "    githubToken: process.env.GITHUB_TOKEN,\n"
        '    "MAPS_API_KEY": process.env.MAPS_API_KEY,\n'
        "  },\n"
        "};\n"
        "export default nextConfig;\n"
    )
    assert _found("apps/web/next.config.ts", text) == [(3, "error"), (6, "warning")]


def test_env_block_outside_next_config_is_not_read() -> None:
    text = "export const cfg = {\n  env: {\n    DB_PASSWORD: process.env.DB_PASSWORD,\n  },\n};\n"
    assert _found("src/server/config.ts", text) == []


def test_next_config_existing_key_is_not_reported_again() -> None:
    old = "module.exports = {\n  env: {\n    STRIPE_SECRET_KEY: process.env.S,\n  },\n};\n"
    new = (
        "module.exports = {\n  env: {\n    STRIPE_SECRET_KEY: process.env.S,\n    A: 1,\n  },\n};\n"
    )
    assert _found("next.config.js", new, old=old) == []


@pytest.mark.parametrize(
    ("line", "want"),
    [
        ("const d = { 'process.env.JWT_SECRET': JSON.stringify(s) };", [(1, "error")]),
        ("const d = { 'import.meta.env.API_TOKEN': JSON.stringify(s) };", [(1, "warning")]),
        ("const d = { 'process.env.NODE_ENV': JSON.stringify(s) };", []),
        ("throw new Error('process.env.JWT_SECRET is missing');", []),
        ("const v = config['process.env.JWT_SECRET'];", []),
    ],
)
def test_define_keys_without_prefix(line: str, want: list[tuple[int, str]]) -> None:
    assert _found("vite.config.ts", line + "\n") == want
