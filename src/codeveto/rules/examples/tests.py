"""Examples for the tests pack."""

from codeveto.rules.base import Change, Example, bad, good

_CART_TEST_OLD = (
    "describe('cart', () => {\n"
    "  it('adds items', () => {\n"
    "    expect(add(1, 2)).toBe(3);\n"
    "  });\n"
    "});\n"
)
_GO_TEST_OLD = (
    'package store\n\nimport "testing"\n\n'
    "func TestPut(t *testing.T) {\n"
    "\tif err := Put(1); err != nil {\n"
    "\t\tt.Fatal(err)\n"
    "\t}\n"
    "}\n"
)
_TAX_TEST = (
    "from shop.tax import vat\n\n\n"
    "def test_vat_rounds():\n    assert vat(10) == 2.0\n\n\n"
    "def test_vat_zero():\n    assert vat(0) == 0\n"
)

EXAMPLES = {
    "tests/focused-test": [
        bad(
            "web/src/cart.test.ts",
            "describe('cart', () => {\n"
            "  it.only('adds items', () => {  // expect\n"
            "    expect(add(1, 2)).toBe(3);\n"
            "  });\n"
            "});\n",
            old=_CART_TEST_OLD,
            note="A .only left in after debugging: CI runs this one test of the file.",
        ),
        bad(
            "e2e/login.spec.ts",
            "test.describe.only('login', () => {  // expect\n"
            "  test('accepts a valid password', async ({ page }) => {\n"
            "    await page.goto('/login');\n"
            "  });\n"
            "});\n",
            note="Playwright's test.describe.only.",
        ),
        bad(
            "spec/math.spec.js",
            "fdescribe('math', () => {  // expect\n"
            "  it('adds', () => expect(1 + 1).toBe(2));\n"
            "});\n",
            note="Jasmine's f-prefixed focus.",
        ),
        bad(
            "tests/test_api.py",
            "import pytest\n\n\n"
            "@pytest.mark.focus  # expect\n"
            "def test_health(client):\n"
            '    assert client.get("/health").status_code == 200\n',
            note="Focus plugins for pytest use a marker.",
        ),
        good(
            "web/src/cart.test.ts",
            "describe('cart', () => {\n"
            "  // use it.only('...') locally to debug one case\n"
            "  it('fits the curve', () => {\n"
            "    const curve = model.fit(points);\n"
            "    expect(fit(points)).toEqual(curve);\n"
            "  });\n"
            "});\n",
            old=_CART_TEST_OLD,
            note="Comments, model.fit and a helper named fit without a title are not focus.",
        ),
        good(
            "src/testing/runner.ts",
            "export const it = { only: (name: string) => name };\n"
            "export const registered = it.only('smoke');\n",
            note="A source file that defines such names is not a test file.",
        ),
    ],
    "tests/skipped-test": [
        bad(
            "web/src/cart.test.ts",
            "describe('cart', () => {\n"
            "  it.skip('adds items', () => {  // expect\n"
            "    expect(add(1, 2)).toBe(3);\n"
            "  });\n"
            "});\n",
            old=_CART_TEST_OLD,
        ),
        bad(
            "tests/test_sync.py",
            "import pytest\n\n\n"
            '@pytest.mark.skip(reason="flaky on CI")  # expect\n'
            "def test_sync():\n"
            "    assert sync() == 3\n",
            old="def test_sync():\n    assert sync() == 3\n",
        ),
        bad(
            "internal/store/store_test.go",
            'package store\n\nimport "testing"\n\n'
            "func TestPut(t *testing.T) {\n"
            '\tt.Skip("flaky on CI")  // expect\n'
            "\tif err := Put(1); err != nil {\n"
            "\t\tt.Fatal(err)\n"
            "\t}\n"
            "}\n",
            old=_GO_TEST_OLD,
            note="A Go skip with no condition around it.",
        ),
        bad(
            "tests/upload.rs",
            "#[test]\n#[ignore]  // expect\nfn uploads_large_files() {\n"
            "    assert_eq!(upload(1 << 20), Ok(()));\n}\n",
        ),
        good(
            "e2e/clipboard.spec.ts",
            "test('copies the link', async ({ page, browserName }) => {\n"
            "  test.skip(browserName === 'webkit', 'no clipboard API in WebKit');\n"
            "  await page.click('#copy');\n"
            "});\n",
            note="Playwright's conditional skip states when and why.",
        ),
        good(
            "tests/test_paths.py",
            "import sys\n\nimport pytest\n\n\n"
            '@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")\n'
            "def test_posix_paths():\n"
            '    assert normalize("a//b") == "a/b"\n\n\n'
            "def test_network(online):\n"
            "    if not online:\n"
            '        pytest.skip("needs network")\n'
            '    assert fetch("/") == 200\n',
            note="skipif with a real condition and pytest.skip behind an if.",
        ),
        good(
            "internal/store/store_test.go",
            'package store\n\nimport "testing"\n\n'
            "func TestPut(t *testing.T) {\n"
            "\tif testing.Short() {\n"
            '\t\tt.Skip("slow")\n'
            "\t}\n"
            "\tif err := Put(1); err != nil {\n"
            "\t\tt.Fatal(err)\n"
            "\t}\n"
            "}\n",
            old=_GO_TEST_OLD,
            note="A Go skip under a condition.",
        ),
    ],
    "tests/assertion-removed": [
        bad(
            "tests/test_cart.py",
            "def test_total():\n    assert total([1, 2]) == 3\n",
            old="def test_total():\n"
            "    assert total([1, 2]) == 3\n"
            "    assert total([]) == 0  # expect\n",
            note="Reported on the old side, at the removed assertion.",
        ),
        bad(
            "web/src/cart.test.ts",
            "it('adds items', () => {\n  const cart = add(1, 2);\n});\n",
            old="it('adds items', () => {\n"
            "  const cart = add(1, 2);\n"
            "  expect(cart.total).toBe(3);  // expect\n"
            "});\n",
            note="The test still runs, but checks nothing.",
        ),
        good(
            "tests/test_cart.py",
            "def test_total():\n    assert total([1, 2]) == 3\n    assert total([]) == 0.0\n",
            old="def test_total():\n    assert total([1, 2]) == 3\n    assert total([]) == 0\n",
            note="An assertion changed, none removed.",
        ),
        good(
            "tests/test_cart.py",
            "def test_total():\n"
            "    assert_totals({(1, 2): 3, (): 0})\n\n\n"
            "def assert_totals(cases):\n"
            "    for items, expected in cases.items():\n"
            "        assert total(list(items)) == expected\n",
            old="def test_total():\n    assert total([1, 2]) == 3\n    assert total([]) == 0\n",
            note="Assertions moved into a helper keep their count.",
        ),
    ],
    "tests/tautological-assertion": [
        bad(
            "tests/test_orders.py",
            "def test_order_total():\n"
            "    order = make_order()\n"
            "    assert order.total == order.total  # expect\n"
            "    assert True  # expect\n",
        ),
        bad(
            "web/src/cart.test.ts",
            "it('adds items', () => {\n  expect(true).toBe(true);  // expect\n});\n",
        ),
        bad(
            "src/test/java/com/example/OrderTest.java",
            "class OrderTest {\n"
            "  @Test\n"
            "  void total() {\n"
            "    long expected = 3;\n"
            "    assertEquals(expected, expected);  // expect\n"
            "  }\n"
            "}\n",
        ),
        bad(
            "tests/test_orders.py",
            'def test_order_total():\n    assert (make_order().total == 3, "total")  # expect\n',
            note="A parenthesized assert with a message is a tuple, which is always true.",
        ),
        good(
            "tests/test_orders.py",
            "def test_ids_are_stable():\n"
            "    assert order_id(1) == order_id(1)\n"
            "    assert make_order().total == 3\n",
            note="Operands with calls may test determinism.",
        ),
        good(
            "web/src/cart.test.ts",
            "it('adds items', () => {\n"
            "  // expect(true).toBe(true) was a placeholder\n"
            "  expect(add(1, 2)).toBe(3);\n"
            "  expect(total).toBe(expected);\n"
            "});\n",
        ),
    ],
    "tests/test-deleted": [
        Example(
            kind="bad",
            files={"tests/test_tax.py": Change(old=_TAX_TEST, new=None)},
            expect=(("tests/test_tax.py", None, "new"),),
            note="The tests go, the tax code stays.",
        ),
        Example(
            kind="bad",
            files={
                "tests/test_tax.py": Change(
                    old=_TAX_TEST,
                    new="from shop.tax import vat\n\n\n"
                    "def test_vat_rounds():\n    assert vat(10) == 2.0\n",
                )
            },
            expect=(("tests/test_tax.py", 8, "old"),),
            note="Reported at the removed test on the old side.",
        ),
        Example(
            kind="good",
            files={
                "tests/test_tax.py": Change(old=_TAX_TEST, new=None),
                "src/shop/tax.py": Change(old="def vat(amount):\n    return amount * 0.2\n"),
            },
            note="The tested module is deleted in the same change.",
        ),
        Example(
            kind="good",
            files={
                "tests/test_tax.py": Change(
                    old=_TAX_TEST,
                    new="from shop.tax import vat\n\n\n"
                    "def test_vat_rounds():\n    assert vat(10) == 2.0\n",
                ),
                "tests/test_tax_edges.py": Change(
                    new="from shop.tax import vat\n\n\n"
                    "def test_vat_zero():\n    assert vat(0) == 0\n"
                ),
            },
            note="A test moved to another file is not deleted.",
        ),
        Example(
            kind="good",
            files={
                "tests/unit/test_tax.py": Change(
                    old=_TAX_TEST, new=_TAX_TEST, old_path="tests/test_tax.py"
                )
            },
            note="A renamed test file is not a deletion.",
        ),
    ],
    "tests/test-env-branch": [
        bad(
            "src/app/db.py",
            "import sys\n\n"
            'if "pytest" in sys.modules:  # expect\n'
            '    DATABASE_URL = "sqlite://"\n'
            "else:\n"
            '    DATABASE_URL = "postgresql://db/app"\n',
        ),
        bad(
            "src/lib/mailer.ts",
            "export function send(message: Message): void {\n"
            "  if (process.env.NODE_ENV === 'test') {  // expect\n"
            "    return;\n"
            "  }\n"
            "  transport.send(message);\n"
            "}\n",
            note="Tests never exercise the real send path.",
        ),
        good(
            "babel.config.js",
            "module.exports = {\n"
            "  presets: process.env.NODE_ENV === 'test' ? ['@babel/preset-env'] : [],\n"
            "};\n",
            note="Tool configs branch on the test environment by design.",
        ),
        good(
            "src/app/settings.py",
            "import os\n\n"
            "# Tests set APP_ENV instead of checking PYTEST_CURRENT_TEST here.\n"
            'APP_ENV = os.environ.get("APP_ENV", "production")\n',
            note="Mentions in comments and an injected setting are fine.",
        ),
    ],
    "tests/coverage-threshold-lowered": [
        bad(
            "pyproject.toml",
            "[tool.coverage.report]\nfail_under = 85  # expect\nshow_missing = true\n",
            old="[tool.coverage.report]\nfail_under = 90\nshow_missing = true\n",
        ),
        bad(
            "package.json",
            '{\n  "name": "shop",\n  "jest": {\n    "coverageThreshold": {\n'
            '      "global": {\n        "lines": 80  // expect\n      }\n    }\n  }\n}\n',
            old='{\n  "name": "shop",\n  "jest": {\n    "coverageThreshold": {\n'
            '      "global": {\n        "lines": 90\n      }\n    }\n  }\n}\n',
        ),
        bad(
            ".coveragerc",
            "[run]\nbranch = True\n",
            old="[run]\nbranch = True\n\n[report]\nfail_under = 90  # expect\n",
            note="A removed threshold is reported at the old line.",
        ),
        bad(
            "codecov.yml",
            "coverage:\n  status:\n    project:\n      default:\n        target: 70%  # expect\n",
            old="coverage:\n  status:\n    project:\n      default:\n        target: 80%\n",
        ),
        good(
            "pyproject.toml",
            "[tool.coverage.report]\nfail_under = 95\nshow_missing = true\n",
            old="[tool.coverage.report]\nfail_under = 90\nshow_missing = true\n",
            note="Raising the bar is fine.",
        ),
        good(
            "package.json",
            '{\n  "name": "shop",\n  "version": "1.1.0",\n'
            '  "jest": { "coverageThreshold": { "global": { "lines": 90 } } }\n}\n',
            old='{\n  "name": "shop",\n  "version": "1.0.0",\n  "jest": {\n'
            '    "coverageThreshold": { "global": { "lines": 90 } }\n  }\n}\n',
            note="Reformatting keeps the value.",
        ),
    ],
    "tests/sleep-in-test": [
        bad(
            "tests/test_worker.py",
            "import time\n\n\n"
            "def test_worker_finishes(worker):\n"
            "    worker.start()\n"
            "    time.sleep(2)  # expect\n"
            "    assert worker.done\n",
        ),
        bad(
            "internal/queue/queue_test.go",
            'package queue\n\nimport (\n\t"testing"\n\t"time"\n)\n\n'
            "func TestDrain(t *testing.T) {\n"
            "\tq := New()\n"
            "\ttime.Sleep(100 * time.Millisecond)  // expect\n"
            "\tif q.Len() != 0 {\n\t\tt.Fatal(q.Len())\n\t}\n"
            "}\n",
        ),
        bad(
            "web/src/poll.test.ts",
            "it('polls', async () => {\n"
            "  await new Promise((resolve) => setTimeout(resolve, 500));  // expect\n"
            "  expect(calls).toBe(1);\n"
            "});\n",
        ),
        good(
            "tests/test_worker.py",
            "import asyncio\n\n\n"
            "async def test_worker_yields(worker):\n"
            "    await asyncio.sleep(0)\n"
            "    assert worker.started\n",
            note="sleep(0) only yields to the event loop.",
        ),
        good(
            "src/app/retry.py",
            "import time\n\n\n"
            "def retry(call, attempts=3):\n"
            "    for n in range(attempts):\n"
            "        try:\n"
            "            return call()\n"
            "        except TimeoutError:\n"
            "            time.sleep(2**n)\n"
            "    return call()\n",
            note="Back-off in production code is not a test sleep.",
        ),
    ],
    "tests/untested-change": [
        Example(
            kind="bad",
            files={
                "src/shop/cart.py": Change(
                    old="def total(items):\n    return sum(items)\n",
                    new="def total(items):\n    return round(sum(items), 2)\n",
                ),
                "CHANGELOG.md": Change(old="# Changes\n", new="# Changes\n\n- Round totals.\n"),
            },
            expect=(("src/shop/cart.py", 2, "new"),),
            note="Behaviour changed; only the changelog came with it.",
        ),
        Example(
            kind="bad",
            files={
                "internal/rate/limit.go": Change(
                    new="package rate\n\nfunc Allow(n, max int) bool {\n\treturn n < max\n}\n"
                ),
                "web/src/format.ts": Change(
                    new="export function money(cents: number): string {\n"
                    "  return (cents / 100).toFixed(2);\n}\n"
                ),
            },
            expect=(("internal/rate/limit.go", 1, "new"),),
            note="Reported once, at the first changed source file.",
        ),
        Example(
            kind="bad",
            files={
                "src/shop/cart.py": Change(
                    old="def total(items):\n    return sum(items)\n",
                    new="def total(items):\n    return round(sum(items), 2)\n",
                ),
                "tests/test_cart.py": Change(
                    old="def test_total():\n    assert total([1]) == 1\n", new=None
                ),
                "tests/test_tax.py": Change(
                    old="def test_tax():\n    assert tax(1) == 0.2\n",
                    new="def test_tax():\n    assert  tax(1)  ==  0.2  # rounded\n",
                ),
            },
            expect=(("src/shop/cart.py", 2, "new"),),
            note="Deleting a test file and re-spacing a test line are not test changes.",
        ),
        Example(
            kind="good",
            files={
                "src/shop/cart.py": Change(
                    old="def total(items):\n    return sum(items)\n",
                    new="def total(items):\n    return round(sum(items), 2)\n",
                ),
                "tests/test_cart.py": Change(
                    old="from shop.cart import total\n",
                    new="from shop.cart import total\n\n\n"
                    "def test_total_rounds():\n    assert total([0.1, 0.2]) == 0.3\n",
                ),
            },
        ),
        Example(
            kind="good",
            files={
                "src/shop/cart.py": Change(
                    old='def total(items):\n    """Sum."""\n    return sum(items)\n',
                    new="def total(items):\n"
                    '    """Sum the item prices."""\n'
                    "    # Prices are already rounded by the catalogue.\n"
                    "    return sum(items)\n",
                ),
            },
            note="Comment and docstring edits change no code.",
        ),
        Example(
            kind="good",
            files={
                "src/lib.rs": Change(
                    old="pub fn double(x: i32) -> i32 {\n    x * 2\n}\n\n"
                    "#[cfg(test)]\nmod tests {\n    use super::*;\n}\n",
                    new="pub fn double(x: i32) -> i32 {\n    x * 2\n}\n\n"
                    "pub fn triple(x: i32) -> i32 {\n    x * 3\n}\n\n"
                    "#[cfg(test)]\nmod tests {\n    use super::*;\n\n"
                    "    #[test]\n    fn triples() {\n        assert_eq!(triple(2), 6);\n    }\n}\n",
                ),
            },
            note="A change inside an in-file test region is a test change.",
        ),
        Example(
            kind="good",
            files={
                "scripts/deploy.sh": Change(
                    old='#!/bin/sh\nset -eu\necho "deploying"\n',
                    new='#!/bin/sh\nset -eu\necho "deploying to ${TARGET:-staging}"\n',
                ),
            },
            note="Shell scripts are not expected to come with unit tests.",
        ),
    ],
}
