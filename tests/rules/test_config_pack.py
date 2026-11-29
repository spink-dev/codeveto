"""Edge cases of the config pack beyond its examples."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from codeveto import languages
from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.base import FileContext
from codeveto.rules.config import (
    _pick,
    _RepeatedKeys,
    duplicate_json_key,
    is_jsonc,
    json_duplicates,
    parse_json,
    strip_jsonc,
)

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
    assert _hits("c/a.json", '\ufeff{"a": 1}\n') == []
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


# --- duplicate-json-key fast path (0.2.1) ------------------------------------------------


def _ctx(path: str, new: str, old: str | None = None) -> FileContext:
    change = FileChange.from_texts(path, old, new)
    info = languages.classify(path, text=new)
    changeset = Changeset("range", None, None, None, None, "base", files=(change,))
    return FileContext(change, info.language, info.file_class, changeset)


def _tokenizer_only(ctx: FileContext) -> list[tuple[int | None, str, str | None]]:
    """The 0.2.0 rule body: every decision by the tokenizer, no fast path."""
    new = ctx.new_text or ""
    jsonc = is_jsonc(ctx.path, ctx.language)
    if parse_json(new, jsonc=jsonc)[1] is not None:
        return []
    return [
        (
            _pick(ctx, first.line, again.line),
            f"Duplicate key {first.key!r} (lines {first.line} and {again.line})",
            ".".join((*first.path, first.key)),
        )
        for first, again in json_duplicates(new, jsonc=jsonc)
    ]


def _nest(depth: int, inner: str) -> str:
    return '{"n": ' * (depth - 1) + inner + "}" * (depth - 1)


_TRICKY_JSON = [
    ("c/a.json", '{"a": 1, "b": 2}\n', None),
    ("c/a.json", '{"a": 1, "\\u0061": 2}\n', None),  # equal once decoded
    ("c/a.json", '{"\\u00e9": 1, "\u00e9": 2}\n', None),
    ("c/a.json", '{"\\/": 1, "/": 2}\n', None),
    ("c/a.json", '{"a\\"b": 1, "a\\"b": 2}\n', None),  # an escaped quote in the key
    ("c/a.json", '{"\\ud800": 1, "\\ud800": 2}\n', None),  # a lone surrogate
    ("c/a.json", '{"a": 1, "A": 2, "a ": 3}\n', None),
    ("c/a.json", '{"x": {"a": 1, "b": {"a": 2}}, "y": [{"a": 1}, {"a": 2}]}\n', None),
    ("c/a.json", '{\n  "x": {\n    "a": 1,\n    "a": 2\n  }\n}\n', None),  # nested
    ("c/a.json", '[{"a": 1}, {"a": 3, "a": 4}]\n', None),
    ("c/a.json", '{"//": "one", "//": "two", "a": 1}\n', None),  # npm comment keys
    ("c/a.json", '{"a": "{\\"a\\": 1, \\"a\\": 2}"}\n', None),  # braces inside a string
    ("c/a.json", '\ufeff{"a": 1,\n "a": 2}\n', None),  # byte order mark
    # Only the old side repeats a key; a repeat kept from the old side; the first changed.
    ("c/a.json", '{\n  "a": 1\n}\n', '{\n  "a": 1,\n  "a": 2\n}\n'),
    ("c/a.json", '{\n  "a": 1,\n  "a": 2,\n  "b": 3\n}\n', '{\n  "a": 1,\n  "a": 2\n}\n'),
    ("c/a.json", '{\n "a": 9,\n "b": 2,\n "a": 3\n}\n', '{\n "x": 1,\n "b": 2,\n "a": 3\n}\n'),
    # JSON with comments: keys in comments do not count, trailing commas are allowed.
    ("tsconfig.json", '{\n  // "a": 0,\n  "a": 1, /* "a": 2 */\n  "b": 2,\n}\n', None),
    ("tsconfig.json", '{\n  // c\n  "a": 1,\n  "a": 2,\n}\n', None),
    ("c/a.json", '{\n  // c\n  "a": 1,\n  "a": 2\n}\n', None),  # comments in strict JSON
    # Invalid JSON: neither reports.
    ("c/a.json", '{"a": 1, "a": 2\n', None),
    ("c/a.json", '{"a": 1, "a": 2,}\n', None),
    ("c/a.json", '{"a": 1, "a": 2}\n{"b": 1}\n', None),
    ("c/a.json", '{"a": NaN, "a": 2}\n', None),  # Python's parser accepts NaN: reported
    # Nesting at and past the 512 limit, and past the tokenizer's 64-level path cap.
    ("c/a.json", _nest(512, '{"k": 1, "k": 2}') + "\n", None),
    ("c/a.json", _nest(513, '{"k": 1, "k": 2}') + "\n", None),
    ("c/a.json", _nest(64, '{"k": 1, "k": 2}') + "\n", None),
    ("c/a.json", _nest(65, '{"k": 1, "k": 2}') + "\n", None),
    ("c/a.json", _nest(200, '{"k": 1, "j": 2}') + "\n", None),
]


@pytest.mark.parametrize(("path", "new", "old"), _TRICKY_JSON)
def test_duplicate_json_fast_path_agrees_with_the_tokenizer(
    path: str, new: str, old: str | None
) -> None:
    ctx = _ctx(path, new, old)
    hits = [(h.line, h.message, h.evidence) for h in duplicate_json_key(ctx)]
    assert hits == _tokenizer_only(ctx)
    # The proof itself: no repeat in the C parse means no duplicate from the tokenizer.
    jsonc = is_jsonc(path, ctx.language)
    repeated = _RepeatedKeys()
    error = parse_json(new, jsonc=jsonc, object_pairs_hook=repeated)[1]
    assert error == parse_json(new, jsonc=jsonc)[1]
    if error is None:
        assert repeated.found or not list(json_duplicates(new, jsonc=jsonc))


def test_duplicate_json_key_is_fast_on_large_data_without_repeats() -> None:
    # The 0.1.0 worst case in small: many short objects and strings and no repeated key,
    # as in wazero's spec-test vectors. 4 MiB: 0.18 s with the fast path, 0.7 s without.
    row = (
        '{"type": "assert_return", "line": %d, "action": {"type": "invoke", "field": "eq", '
        '"args": [{"type": "v128", "lane_type": "f32", "value": ["1", "2", "3", "4"]}]}, '
        '"expected": [{"type": "v128", "lane_type": "i32", "value": ["0", "0", "0", "0"]}]}'
    )
    rows = ",\n".join(row % i for i in range(17_000))
    text = '{"source_filename": "x.wast",\n "commands": [\n' + rows + "\n]}\n"
    ctx = _ctx("spec/vectors.json", text)
    assert list(duplicate_json_key(ctx)) == []
    # Timed against the tokenizer the fast path skips, so a slow runner does not fail it:
    # about 0.36 of the tokenizer's time here; without the fast path the rule runs the
    # parse and the tokenizer, more than 1.
    rule = _best_time(lambda: list(duplicate_json_key(ctx)))
    tokenizer = _best_time(lambda: list(json_duplicates(text, jsonc=False)))
    assert rule < 0.6 * tokenizer, (rule, tokenizer)


def _best_time(run: Callable[[], object], times: int = 3) -> float:
    """The fastest of ``times`` runs, in seconds (the least disturbed by other load)."""
    best = float("inf")
    for _ in range(times):
        started = time.perf_counter()
        run()
        best = min(best, time.perf_counter() - started)
    return best
