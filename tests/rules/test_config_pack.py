"""Edge cases of the config pack beyond its examples."""

from __future__ import annotations

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.config import json_duplicates, parse_json, strip_jsonc

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(path: str, new: str, old: str | None = None) -> list[tuple[str, int | None]]:
    result = _review(FileChange.from_texts(path, old, new))
    return sorted((f.rule, f.line) for f in result.findings if f.rule.startswith("config/"))


def test_strip_jsonc_keeps_offsets_and_strings() -> None:
    text = '{\n  "url": "http://x//y", // c\n  "a": [1, 2,], /* b,\n */\n}\n'
    stripped = strip_jsonc(text)
    assert len(stripped) == len(text)
    assert stripped.count("\n") == text.count("\n")
    assert '"http://x//y"' in stripped
    assert parse_json(text, jsonc=True)[1] is None
    assert parse_json(text, jsonc=False)[1] is not None


def test_error_is_anchored_after_or_nearest() -> None:
    old = '{\n  "a": 1,\n  "b": 2\n}\n'
    new = '{\n  "a": 1,,\n  "b": 2\n}\n'
    assert _hits("c/a.json", new, old) == [("config/invalid-json", 2)]
    # The parser stops after the changed line: report the nearest changed line before.
    new = '{\n  "a": 1,\n  "b": 2\n'
    assert _hits("c/a.json", new, old) == [("config/invalid-json", 3)]


def test_bom_and_empty_files() -> None:
    assert _hits("c/a.json", '﻿{"a": 1}\n') == []
    assert _hits("c/a.json", "") == []
    assert _hits("c/a.json", "  \n") == []


def test_renamed_jsonc_to_json_compares_with_the_old_dialect() -> None:
    old = '{\n  // c\n  "a": 1\n}\n'
    change = FileChange.from_texts("c/a.json", old, old + "\n", old_path="c/a.jsonc")
    result = _review(change)
    assert [f.rule for f in result.findings if f.rule == "config/invalid-json"] == [
        "config/invalid-json"
    ]


def test_eslintrc_json_may_hold_comments() -> None:
    assert _hits(".eslintrc.json", '{\n  // c\n  "rules": {},\n}\n') == []


def test_dotnet_and_markdownlint_json_may_hold_comments() -> None:
    text = '{\n  // c\n  "a": 1,\n}\n'
    for path in (
        "src/Api/appsettings.json",
        "src/Api/appsettings.Production.json",
        "src/Web/bundleconfig.json",
        ".markdownlint.json",
    ):
        assert _hits(path, text) == [], path
    assert _hits("src/Api/mysettings.json", text) == [("config/invalid-json", 2)]


def test_duplicates_nested_and_in_arrays() -> None:
    text = '[{"a": 1, "b": {"a": 2}}, {"a": 3, "a": 4}]'
    dups = [(a.key, a.line, b.line, b.path) for a, b in json_duplicates(text, jsonc=False)]
    assert dups == [("a", 1, 1, ("[]",))]
    assert list(json_duplicates('{"a": 1, "\\u0061": 2}', jsonc=False))


def test_duplicate_existing_is_not_reported_again() -> None:
    old = '{\n  "a": 1,\n  "a": 2\n}\n'
    new = '{\n  "a": 1,\n  "a": 2,\n  "b": 3\n}\n'
    assert _hits("c/a.json", new, old) == []


def test_duplicate_json_in_lockfiles_is_skipped() -> None:
    assert _hits("package-lock.json", '{"a": 1, "a": 2}\n') == []


def test_toml_old_side_already_invalid() -> None:
    assert _hits("c/a.toml", 'a = "x\nb = 2\n', 'a = "x\n') == []


def test_yaml_templates_and_existing_errors() -> None:
    assert _hits("c/a.yaml", "a: {{ x }}\nb: [1\n") == []
    assert _hits("c/a.yaml", "a: [1\nb: 2\nc: 3\n", "a: [1\nb: 2\n") == []
    assert _hits("c/a.yaml", "run: echo ${{ github.sha }}\nb: [1\n") == [("config/invalid-yaml", 2)]


def test_duplicate_yaml_key_reported_at_the_changed_occurrence() -> None:
    old = "x: 9\nb: 2\n"
    new = "x: 9\nb: 2\nb: 3\n"
    assert _hits("c/a.yaml", new, old) == [("config/duplicate-yaml-key", 3)]
    new = "a: 1\nb: 2\na: 3\n"
    old = "x: 1\nb: 2\na: 3\n"
    assert _hits("c/a.yaml", new, old) == [("config/duplicate-yaml-key", 1)]


def test_tests_and_vendored_files_are_skipped() -> None:
    assert _hits("tests/data/bad.yaml", "a: [1\n") == []
    assert _hits("vendor/x/bad.json", "{\n") == []


# --- Precision audit cases (scripts/precision.py on the Go module cache and node_modules) ---


def _severities(path: str, new: str) -> list[tuple[str, int | None, str]]:
    result = _review(FileChange.from_texts(path, None, new))
    return sorted(
        (f.rule, f.line, f.severity.value) for f in result.findings if f.rule.startswith("config/")
    )


def test_json_stream_is_a_warning_except_in_single_document_files() -> None:
    lines = '{"Action":"run"}\n{"Action":"pass"}\n'
    assert _severities("cmd/report/events.json", lines) == [("config/invalid-json", 2, "warning")]
    pretty = '{\n  "a": 1\n}\n{\n  "b": 2\n}\n'
    assert _severities("data/stream.json", pretty) == [("config/invalid-json", 4, "warning")]
    assert _severities("package.json", lines) == [("config/invalid-json", 2, "error")]
    assert _severities("data/broken.json", '{"a": 1}\n{"b": \n') == [
        ("config/invalid-json", 2, "error")
    ]


def test_typescript_config_under_another_name_may_hold_comments() -> None:
    text = '{\n  // strict\n  "compilerOptions": {"strict": true,},\n}\n'
    assert _hits("node_modules-like/astro/tsconfigs/strict.json", text) == []
    assert _hits("config/app.json", '{\n  // c\n  "name": "x"\n}\n') == [("config/invalid-json", 2)]
    assert _hits("dist/tsdoc-metadata.json", '// tool file\n{"tsdocVersion": "0.12"}\n') == []


def test_testdata_directories_are_fixtures() -> None:
    for path in ("pkg/testdata/bad.json", "a/_testdata/x.toml", "src/__fixtures__/in.yaml"):
        assert _hits(path, "[1,\n" if path.endswith(".json") else "a = [\n") == []
    assert _hits("pkg/testdata.json", "[1,\n") == [("config/invalid-json", 1)]
    # Django loads app/fixtures/*.json into the database: they must parse.
    assert _hits("shop/fixtures/initial.json", "[1,\n") == [("config/invalid-json", 1)]


def test_tab_before_a_block_key_or_entry_only() -> None:
    assert _hits("c/a.yaml", "a:\n\tb: 1\n") == [("config/yaml-tab-indent", 2)]
    assert _hits("c/a.yaml", "a:\n  \t- x\n") == [("config/yaml-tab-indent", 2)]
    # The YAML test suite's legal cases: a scalar continuation and flow collections.
    assert _hits("c/a.yaml", "x:\n - x\n  \tx\n") == []
    assert _hits("c/a.yaml", "foo:\n \tbar\n") == []
    assert _hits("c/a.yaml", "\t{}\n") == []
    assert _hits("c/a.yaml", "\t[\n\t]\n") == []
