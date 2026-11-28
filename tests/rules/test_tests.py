"""Edge cases of the tests pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.tests import shape_of

REGISTRY = load_rules()
F = FileChange.from_texts


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _hits(result: EngineResult, rule: str) -> list[tuple[str, int | None, str]]:
    return [(f.path, f.line, str(f.side)) for f in result.findings if f.rule == rule]


# --- focused-test --------------------------------------------------------------------


def test_focused_test_already_there_is_not_reported_again() -> None:
    old = "it.only('a', () => {\n  expect(1).toBe(2);\n});\n"
    new = "it.only('a', () => {\n  expect(f()).toBe(2);\n});\n"
    assert _hits(_review(F("web/a.test.js", old, new)), "tests/focused-test") == []


def test_focused_test_variants() -> None:
    text = (
        "describe.concurrent.only('a', () => {});\n"
        "test.only.each([1, 2])('n %i', (n) => {});\n"
        "context.only('c', () => {});\n"
        "fit(`template title`, () => {});\n"
        "const x = { it: { only: 1 } }.it.only;\n"
        "myit.only('x');\n"
    )
    result = _review(F("cypress/e2e/a.cy.ts", None, text))
    assert [line for _, line, _ in _hits(result, "tests/focused-test")] == [1, 2, 3, 4]


def test_focused_test_in_a_long_line_reports_the_real_column() -> None:
    text = "const pad = 1;" + " " * 5000 + "it.only('x', () => {});\n"
    result = _review(F("web/a.test.js", None, text))
    [finding] = [f for f in result.findings if f.rule == "tests/focused-test"]
    assert finding.column == 5015


def test_focused_test_ignores_cypress_named_source_outside_js() -> None:
    result = _review(F("cypress/support/run.py", None, "it.only('x')\n"))
    assert _hits(result, "tests/focused-test") == []


# --- skipped-test ----------------------------------------------------------------------


def test_skipped_test_go_subtest_and_conditions() -> None:
    text = (
        "package a\n\nfunc TestA(t *testing.T) {\n"
        '\tt.Run("x", func(t *testing.T) {\n'
        '\t\tt.Skip("later")\n'
        "\t})\n"
        "\tswitch os {\n"
        '\tcase "windows":\n'
        '\t\tt.Skip("no")\n'
        "\t}\n"
        '\tif short { t.Skip("short") }\n'
        "}\n"
    )
    result = _review(F("a_test.go", None, text))
    assert _hits(result, "tests/skipped-test") == [("a_test.go", 5, "new")]


def test_skipped_test_in_rust_and_junit() -> None:
    rust = '#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = "slow"]\n    fn a() {}\n}\n'
    java = 'class ATest {\n  @Disabled("flaky")\n  @Test\n  void a() {}\n}\n'
    result = _review(F("src/lib.rs", None, rust), F("src/test/java/ATest.java", None, java))
    assert _hits(result, "tests/skipped-test") == [
        ("src/lib.rs", 4, "new"),
        ("src/test/java/ATest.java", 2, "new"),
    ]


def test_skipped_test_playwright_forms() -> None:
    text = (
        "test.skip(true, 'broken');\n"
        "test.skip(({ browserName }) => browserName === 'webkit');\n"
        "test.skip(isMobile, 'desktop only');\n"
        "test.describe.skip('legacy', () => {});\n"
        "it.skip(title, () => {});\n"
    )
    result = _review(F("e2e/a.spec.ts", None, text))
    assert [line for _, line, _ in _hits(result, "tests/skipped-test")] == [1, 4, 5]


def test_skipped_test_not_in_source_files() -> None:
    text = "import pytest\n\n@pytest.mark.skip\ndef helper():\n    pass\n"
    assert _hits(_review(F("src/app/util.py", None, text)), "tests/skipped-test") == []


# --- tautological-assertion ------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "assert 1",
        "assert 'always'",
        "assert x is x",
        "self.assertTrue(True)",
        "self.assertFalse(None)",
        "self.assertEqual(obj.a, obj.a)",
    ],
)
def test_tautological_python(line: str) -> None:
    text = f"def test_a():\n    {line}\n"
    result = _review(F("tests/test_a.py", None, text))
    assert _hits(result, "tests/tautological-assertion") == [("tests/test_a.py", 2, "new")]


@pytest.mark.parametrize(
    "line",
    [
        "assert False",
        "assert x == y",
        "assert f() is f()",
        "assert ()",
        "self.assertEqual(a, b)",
        "assert [x for x in y] == [x for x in y]",
    ],
)
def test_tautological_python_near_misses(line: str) -> None:
    text = f"def test_a():\n    {line}\n"
    assert _hits(_review(F("tests/test_a.py", None, text)), "tests/tautological-assertion") == []


def test_tautological_other_languages() -> None:
    go = "package a\n\nfunc TestA(t *testing.T) {\n\tassert.Equal(t, got, got)\n}\n"
    rust = "#[test]\nfn a() {\n    assert_eq!(1, 1);\n}\n"
    js = "assert.strictEqual(x, x);\nexpect('a').toBe('b');\nconst s = \"expect(true).toBe(true)\";\n"
    result = _review(
        F("a_test.go", None, go), F("tests/a.rs", None, rust), F("t/a.test.js", None, js)
    )
    assert sorted(_hits(result, "tests/tautological-assertion")) == [
        ("a_test.go", 4, "new"),
        ("t/a.test.js", 1, "new"),
        ("tests/a.rs", 3, "new"),
    ]


# --- test-env-branch -------------------------------------------------------------------


def test_env_branch_skips_test_support_and_tests() -> None:
    text = "if (process.env['NODE_ENV'] === \"test\") {}\n"
    result = _review(
        F("src/testing/setup.ts", None, text),
        F("src/testUtils.ts", None, text),
        F("src/a.test.ts", None, text),
        F("src/app.ts", None, text),
        F("src/vite.ts", None, "if (import.meta.env.MODE !== 'test') {}\n"),
    )
    assert _hits(result, "tests/test-env-branch") == [
        ("src/app.ts", 1, "new"),
        ("src/vite.ts", 1, "new"),
    ]


def test_env_branch_python_forms() -> None:
    text = (
        "import sys\n"
        "IN_TESTS = sys.modules.get('pytest') is not None\n"
        "LIVE = 'pytest' not in sys.modules\n"
        '"""Do not check PYTEST_CURRENT_TEST here."""\n'
    )
    result = _review(F("src/app/flags.py", None, text))
    assert [line for _, line, _ in _hits(result, "tests/test-env-branch")] == [2, 3]


# --- sleep-in-test ---------------------------------------------------------------------


def test_sleep_in_test_other_languages() -> None:
    java = "class ATest {\n  void a() throws Exception {\n    Thread.sleep(100);\n  }\n}\n"
    rust = "#[test]\nfn a() {\n    std::thread::sleep(Duration::from_millis(5));\n}\n"
    cy = "it('a', () => {\n  cy.wait(500);\n  cy.wait('@api');\n});\n"
    result = _review(
        F("src/test/java/ATest.java", None, java),
        F("tests/a.rs", None, rust),
        F("cypress/e2e/a.cy.js", None, cy),
    )
    assert sorted(_hits(result, "tests/sleep-in-test")) == [
        ("cypress/e2e/a.cy.js", 2, "new"),
        ("src/test/java/ATest.java", 3, "new"),
        ("tests/a.rs", 3, "new"),
    ]


def test_sleep_duration_change_is_not_new() -> None:
    old = "import time\n\ndef test_a():\n    time.sleep(1)\n"
    new = "import time\n\ndef test_a():\n    time.sleep(2)\n"
    assert _hits(_review(F("tests/test_a.py", old, new)), "tests/sleep-in-test") == []


# --- assertion-removed -----------------------------------------------------------------


def test_assertion_removed_ignores_fewer_tests_and_parse_errors() -> None:
    old = "def test_a():\n    assert a()\n\n\ndef test_b():\n    assert b()\n"
    fewer = "def test_a():\n    assert a()\n"
    broken = "def test_a():\n    assert a(\n\n\ndef test_b():\n    pass\n"
    result = _review(F("tests/test_a.py", old, fewer), F("tests/test_b.py", old, broken))
    assert _hits(result, "tests/assertion-removed") == []


def test_assertion_removed_go_and_rename() -> None:
    old = (
        "package a\n\nfunc TestA(t *testing.T) {\n"
        '\tif got != 1 {\n\t\tt.Errorf("got %d", got)\n\t}\n'
        "\trequire.NoError(t, err)\n}\n"
    )
    new = "package a\n\nfunc TestA(t *testing.T) {\n\trequire.NoError(t, err)\n}\n"
    result = _review(F("pkg/b_test.go", old, new, old_path="pkg/a_test.go"))
    assert _hits(result, "tests/assertion-removed") == [("pkg/b_test.go", 5, "old")]


def test_shape_of_kotlin_and_rust() -> None:
    kotlin = (
        "class T {\n  @Test\n  fun `adds two numbers`() {\n    assertEquals(2, add(1, 1))\n  }\n}\n"
    )
    shape = shape_of(kotlin, "kotlin", "src/test/kotlin/T.kt", None)
    assert shape is not None
    assert shape.tests == (("`adds two numbers`", 3),) and shape.asserts == (4,)
    rust = "#[tokio::test]\nasync fn fetches() {\n    assert!(ok);\n    assert_ne!(a, b);\n}\n"
    shape = shape_of(rust, "rust", "tests/a.rs", None)
    assert shape is not None and shape.tests == (("fetches", 2),) and len(shape.asserts) == 2
    assert shape_of("x", "shell", "a.sh", None) is None


# --- test-deleted ----------------------------------------------------------------------


def test_test_deleted_explained_by_removed_definition() -> None:
    tests_old = (
        "def test_legacy_export():\n    assert legacy_export() == 1\n\n\ndef test_x():\n    pass\n"
    )
    tests_new = "def test_x():\n    pass\n"
    src_old = "def legacy_export():\n    return 1\n\n\ndef keep():\n    return 2\n"
    src_new = "def keep():\n    return 2\n"
    result = _review(F("tests/test_io.py", tests_old, tests_new), F("src/io.py", src_old, src_new))
    assert _hits(result, "tests/test-deleted") == []


def test_test_deleted_ignores_helpers_and_unpaired_moves() -> None:
    fixture = "import pytest\n\n\n@pytest.fixture\ndef client():\n    return 1\n"
    js_old = (
        "it('adds', () => expect(add(1)).toBe(1));\nit('subs', () => expect(sub(1)).toBe(0));\n"
    )
    result = _review(
        F("tests/conftest.py", fixture, None),
        F("web/old/math.test.js", js_old, None),
        F("web/new/math.test.js", None, js_old),
    )
    assert _hits(result, "tests/test-deleted") == []


def test_test_deleted_js_titles() -> None:
    old = "it('adds', () => {});\nit('subtracts', () => {});\n"
    new = "it('adds', () => {});\n"
    result = _review(F("web/math.test.js", old, new))
    assert _hits(result, "tests/test-deleted") == [("web/math.test.js", 2, "old")]


# --- coverage-threshold-lowered --------------------------------------------------------


def test_coverage_nyc_and_c8() -> None:
    nyc_old = '{\n  "check-coverage": true,\n  "lines": 90\n}\n'
    nyc_new = '{\n  "check-coverage": false,\n  "lines": 90\n}\n'
    pkg_old = '{\n  "c8": {\n    "branches": 80,\n    "lines": 80\n  }\n}\n'
    pkg_new = '{\n  "c8": {\n    "lines": 80\n  }\n}\n'
    result = _review(F(".nycrc", nyc_old, nyc_new), F("package.json", pkg_old, pkg_new))
    assert _hits(result, "tests/coverage-threshold-lowered") == [
        (".nycrc", 2, "new"),
        ("package.json", 3, "old"),
    ]


def test_coverage_config_deleted_and_ini() -> None:
    cfg_old = "[coverage:report]\n# fail_under = 99\nfail_under = 90\n\n[tool:pytest]\naddopts = --cov-fail-under 85\n"
    cfg_new = "[coverage:report]\n# fail_under = 99\nfail_under = 90\n\n[tool:pytest]\naddopts = --cov-fail-under 80\n"
    result = _review(
        F(".coveragerc", "[report]\nfail_under = 90\n", None), F("setup.cfg", cfg_old, cfg_new)
    )
    assert _hits(result, "tests/coverage-threshold-lowered") == [
        (".coveragerc", 2, "old"),
        ("setup.cfg", 6, "new"),
    ]


def test_coverage_unchanged_raised_or_unreadable_is_silent() -> None:
    js_old = "module.exports = {\n  coverageThreshold: {\n    global: { lines: 80 },\n  },\n  verbose: true,\n};\n"
    js_new = "module.exports = {\n  coverageThreshold: {\n    global: { lines: 85 },\n  },\n  verbose: false,\n};\n"
    result = _review(
        F("jest.config.js", js_old, js_new),
        F(
            "package.json",
            '{"jest": {"coverageThreshold": {"global": {"lines": 90}}}}\n',
            "{ broken\n",
        ),
        F("docs/testing.md", "Run `pytest --cov-fail-under=90`.\n", "Run `pytest`.\n"),
        F("tests/fixtures/pyproject.toml", "[tool.coverage.report]\nfail_under = 90\n", "x = 1\n"),
    )
    assert _hits(result, "tests/coverage-threshold-lowered") == []


def test_coverage_jest_negative_threshold_and_lines_metric_elsewhere() -> None:
    old = "export default {\n  lines: 10,\n  coverageThreshold: { global: { statements: -10 } },\n};\n"
    new = (
        "export default {\n  lines: 5,\n  coverageThreshold: { global: { statements: -20 } },\n};\n"
    )
    result = _review(F("jest.config.ts", old, new))
    assert _hits(result, "tests/coverage-threshold-lowered") == [("jest.config.ts", 3, "new")]
