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
                    "    #[test]\n    fn triples() {\n"
                    "        assert_eq!(triple(2), 6);\n    }\n}\n",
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


# --- The 0.2.0 languages -----------------------------------------------------------------


def _line(text: str, needle: str) -> int:
    """1-based number of the first line of ``text`` that contains ``needle``."""
    return next(n for n, row in enumerate(text.split("\n"), start=1) if needle in row)


# One focused, skipped, tautological and sleeping test per language: (bad, good) pairs.
_FOCUSED = [
    (
        bad(
            "spec/cart_spec.rb",
            "RSpec.describe Cart do\n"
            "  fit 'adds items' do  # expect\n"
            "    expect(Cart.new.add(1).total).to eq(1)\n"
            "  end\n\n"
            "  it 'empties', focus: true do  # expect\n"
            "    expect(Cart.new.total).to eq(0)\n"
            "  end\n"
            "end\n",
            note="RSpec's fit and focus metadata run only the focused examples.",
        ),
        good(
            "spec/label_spec.rb",
            "RSpec.describe Label do\n"
            "  # fit 'wide labels' do\n"
            "  it 'fits the text', focus_group: true do\n"
            "    expect(label.fit('wide')).to be(true)\n"
            "  end\n"
            "end\n",
            note="A comment, a fit method and a focus_group key are not focus.",
        ),
    ),
    (
        bad(
            "test/cart_test.dart",
            "import 'package:test/test.dart';\n\n"
            "void main() {\n"
            "  test('adds items', () {\n"
            "    expect(Cart().add(1).total, 1);\n"
            "  }, solo: true);  // expect\n"
            "}\n",
            note="Dart's solo: true runs only this test.",
        ),
        good(
            "test/cart_test.dart",
            "import 'package:test/test.dart';\n\n"
            "void main() {\n"
            "  // solo: true while debugging\n"
            "  test('adds items', () {\n"
            "    expect(Cart().add(1).total, 1);\n"
            "  }, solo: false);\n"
            "}\n",
        ),
    ),
    (
        bad(
            "src/test/groovy/shop/CartSpec.groovy",
            "class CartSpec extends Specification {\n"
            "  @IgnoreRest  // expect\n"
            '  def "adds items"() {\n'
            "    expect:\n"
            "    new Cart().add(1).total == 1\n"
            "  }\n"
            "}\n",
            note="Spock's @IgnoreRest skips every other feature of the spec.",
        ),
        good(
            "src/test/groovy/shop/CartSpec.groovy",
            "class CartSpec extends Specification {\n"
            "  // @IgnoreRest while debugging\n"
            "  @IgnoreIf({ os.windows })\n"
            '  def "adds items"() {\n'
            "    expect:\n"
            "    new Cart().add(1).total == 1\n"
            "  }\n"
            "}\n",
        ),
    ),
]

_SKIPPED = [
    (
        bad(
            "spec/refund_spec.rb",
            "RSpec.describe Refund do\n"
            "  xit 'refunds the order' do  # expect\n"
            "    expect(Refund.new(order).call).to be_success\n"
            "  end\n"
            "end\n",
        ),
        good(
            "test/refund_test.rb",
            "class RefundTest < Minitest::Test\n"
            "  def test_refund\n"
            '    skip "needs the payment sandbox" unless ENV["SANDBOX"]\n'
            "    assert Refund.new(order).call.success?\n"
            "  end\n"
            "end\n",
            note="A skip with an unless modifier is a condition.",
        ),
    ),
    (
        bad(
            "test/refund_test.rb",
            "class RefundTest < Minitest::Test\n"
            "  def test_refund\n"
            '    skip "flaky on CI"  # expect\n'
            "    assert Refund.new(order).call.success?\n"
            "  end\n"
            "end\n",
            note="Minitest's skip directly in the test method.",
        ),
        good(
            "spec/refund_spec.rb",
            "RSpec.describe Refund do\n"
            "  it 'skips empty lines' do\n"
            "    skip = parser.skip(lines)\n"
            "    expect(skip).to eq(2)\n"
            "  end\n"
            "end\n",
            note="A variable or method named skip is not a skip.",
        ),
    ),
    (
        bad(
            "tests/RefundTest.php",
            "<?php\n\n"
            "final class RefundTest extends TestCase\n"
            "{\n"
            "    public function testRefund(): void\n"
            "    {\n"
            "        $this->markTestSkipped('Refunds are broken');  // expect\n"
            "    }\n"
            "}\n",
        ),
        good(
            "tests/RefundTest.php",
            "<?php\n\n"
            "final class RefundTest extends TestCase\n"
            "{\n"
            "    public function testRefund(): void\n"
            "    {\n"
            "        if (!extension_loaded('intl')) {\n"
            "            $this->markTestSkipped('intl is missing');\n"
            "        }\n"
            "        $this->assertSame(1, refund(1));\n"
            "    }\n"
            "}\n",
        ),
    ),
    (
        bad(
            "tests/Shop.Tests/RefundTests.cs",
            "public class RefundTests\n"
            "{\n"
            '    [Fact(Skip = "Flaky on CI")]  // expect\n'
            "    public void Refunds() => Assert.Equal(1, Refund.Of(1));\n\n"
            '    [Test, Ignore("Later")]  // expect\n'
            "    public void RefundsTwice() => Assert.Equal(2, Refund.Of(2));\n"
            "}\n",
            note="xUnit's Skip and NUnit's Ignore, also inside an attribute list.",
        ),
        good(
            "tests/Shop.Tests/RefundTests.cs",
            "public class RefundTests\n"
            "{\n"
            '    // [Fact(Skip = "Flaky on CI")]\n'
            "    [Fact]\n"
            "    public void Refunds()\n"
            "    {\n"
            "        var ignore = new[] { 1 };\n"
            "        Assert.Equal(1, Refund.Of(ignore[0]));\n"
            "    }\n"
            "}\n",
        ),
    ),
    (
        bad(
            "Tests/ShopTests/RefundTests.swift",
            "final class RefundTests: XCTestCase {\n"
            "    func testRefund() throws {\n"
            '        throw XCTSkip("Refunds are broken")  // expect\n'
            "    }\n"
            "}\n",
        ),
        good(
            "Tests/ShopTests/RefundTests.swift",
            "final class RefundTests: XCTestCase {\n"
            "    override func setUpWithError() throws {\n"
            "        #if os(Windows)\n"
            '        throw XCTSkip("No pipes on Windows")\n'
            "        #endif\n"
            '        try XCTSkipIf(ProcessInfo.processInfo.environment["CI"] != nil)\n'
            "    }\n"
            "}\n",
            note="Platform blocks and XCTSkipIf are conditions.",
        ),
    ),
    (
        bad(
            "Tests/RefundTests.m",
            "@implementation RefundTests\n\n"
            "- (void)testRefund {\n"
            '    XCTSkip(@"Refunds are broken");  // expect\n'
            "}\n\n"
            "@end\n",
        ),
        good(
            "Tests/RefundTests.m",
            "@implementation RefundTests\n\n"
            "- (void)testRefund {\n"
            "    if (!self.online) {\n"
            '        XCTSkip(@"offline");\n'
            "    }\n"
            "    XCTAssertEqual([Refund of:1], 1);\n"
            "}\n\n"
            "@end\n",
        ),
    ),
    (
        bad(
            "test/refund_test.dart",
            "import 'package:test/test.dart';\n\n"
            "void main() {\n"
            "  test('refunds', () {\n"
            "    expect(refund(1), 1);\n"
            "  }, skip: 'Flaky on CI');  // expect\n"
            "}\n",
        ),
        good(
            "test/refund_test.dart",
            "import 'package:test/test.dart';\n\n"
            "void main() {\n"
            "  test('refunds', () {\n"
            "    expect(refund(1), 1);\n"
            "  }, skip: Platform.isWindows ? 'no pipes on Windows' : null);\n"
            "}\n",
            note="A skip that depends on the platform is a condition.",
        ),
    ),
    (
        bad(
            "test/refund_test.exs",
            "defmodule RefundTest do\n"
            "  use ExUnit.Case\n\n"
            "  @tag :skip  # expect\n"
            '  test "refunds" do\n'
            "    assert Refund.of(1) == 1\n"
            "  end\n"
            "end\n",
            note="ExUnit excludes :skip-tagged tests by default.",
        ),
        good(
            "test/refund_test.exs",
            "defmodule RefundTest do\n"
            "  use ExUnit.Case\n\n"
            "  @tag :slow\n"
            '  test "refunds" do\n'
            "    assert Refund.of(1) == 1\n"
            "  end\n"
            "end\n",
        ),
    ),
    (
        bad(
            "tests/Refund.Tests.ps1",
            "Describe 'Refund' {\n"
            "    It 'refunds the order' -Skip {  # expect\n"
            "        Get-Refund -Order 1 | Should -Be 1\n"
            "    }\n"
            "}\n",
        ),
        good(
            "tests/Refund.Tests.ps1",
            "Describe 'Refund' {\n"
            "    It 'refunds the order' -Skip:$IsWindows {\n"
            "        Get-Refund -Order 1 | Should -Be 1\n"
            "    }\n"
            "}\n",
            note="-Skip:$condition skips only where the condition holds.",
        ),
    ),
    (
        bad(
            "spec/refund_spec.lua",
            'describe("refund", function()\n'
            '  pending("refunds twice")  -- expect\n'
            '  it("refunds", function()\n'
            "    assert.are.equal(1, refund(1))\n"
            "  end)\n"
            "end)\n",
            note="busted's pending marks a test that does not run.",
        ),
        good(
            "spec/refund_spec.lua",
            'describe("refund", function()\n'
            '  it("refunds", function()\n'
            '    if not os.getenv("SANDBOX") then pending("needs the sandbox") end\n'
            "    assert.are.equal(1, refund(1))\n"
            "  end)\n"
            "end)\n",
        ),
    ),
    (
        bad(
            "tests/testthat/test-refund.R",
            'test_that("refund works", {\n'
            '  skip("Refunds are broken")  # expect\n'
            "  expect_equal(refund(1), 1)\n"
            "})\n",
        ),
        good(
            "tests/testthat/test-refund.R",
            'test_that("refund works", {\n'
            "  skip_on_cran()\n"
            '  if (Sys.getenv("SANDBOX") == "") skip("needs the sandbox")\n'
            "  expect_equal(refund(1), 1)\n"
            "})\n",
            note="skip_on_cran and a skip behind if are conditions.",
        ),
    ),
    (
        bad(
            "src/test/scala/shop/RefundSpec.scala",
            "class RefundSpec extends AnyFunSuite {\n"
            '  ignore("refunds the order") {  // expect\n'
            "    assert(Refund.of(1) == 1)\n"
            "  }\n"
            "}\n",
        ),
        good(
            "src/test/scala/shop/RefundSpec.scala",
            "class RefundSpec extends AnyFunSuite {\n"
            '  test("ignores blank lines") {\n'
            '    assert(Parser.ignoreBlank("a\\n\\nb") == List("a", "b"))\n'
            "  }\n"
            "}\n",
        ),
    ),
    (
        bad(
            "src/test/groovy/shop/RefundSpec.groovy",
            "class RefundSpec extends Specification {\n"
            "  @Ignore  // expect\n"
            '  def "refunds the order"() {\n'
            "    expect:\n"
            "    Refund.of(1) == 1\n"
            "  }\n"
            "}\n",
        ),
        good(
            "src/test/groovy/shop/RefundSpec.groovy",
            "class RefundSpec extends Specification {\n"
            "  @IgnoreIf({ os.windows })\n"
            '  def "refunds the order"() {\n'
            "    expect:\n"
            "    Refund.of(1) == 1\n"
            "  }\n"
            "}\n",
        ),
    ),
    (
        bad(
            "tests/test_refund.c",
            '#include "unity.h"\n\n'
            "void test_refund(void) {\n"
            "    TEST_IGNORE();  // expect\n"
            "    TEST_ASSERT_EQUAL(1, refund(1));\n"
            "}\n",
        ),
        good(
            "tests/test_refund.c",
            '#include "unity.h"\n\n'
            "void test_refund(void) {\n"
            "    if (!have_sandbox()) {\n"
            '        TEST_IGNORE_MESSAGE("needs the sandbox");\n'
            "    }\n"
            "    TEST_ASSERT_EQUAL(1, refund(1));\n"
            "}\n",
        ),
    ),
    (
        bad(
            "test/refund_test.cc",
            "TEST(Refund, DISABLED_RefundsTwice) {  // expect\n  EXPECT_EQ(refund(2), 2);\n}\n",
            note="GoogleTest does not run DISABLED_ tests.",
        ),
        good(
            "test/refund_test.cc",
            "// DISABLED_RefundsTwice was flaky; fixed by the new clock.\n"
            "TEST(Refund, RefundsTwice) {\n"
            "  EXPECT_EQ(refund(2), 2);\n"
            "}\n",
        ),
    ),
    (
        bad(
            "t/refund.t",
            "use Test::More;\n\n"
            "plan skip_all => 'Refunds are broken';  # expect\n\n"
            "is refund(1), 1, 'refunds';\n"
            "done_testing;\n",
        ),
        good(
            "t/refund.t",
            "use Test::More;\n\n"
            "plan skip_all => 'set TEST_ONLINE to enable this test'\n"
            "  unless $ENV{TEST_ONLINE};\n\n"
            "is refund(1), 1, 'refunds';\n"
            "done_testing;\n",
            note="The unless modifier on the next line makes it a condition.",
        ),
    ),
]

_TAUTOLOGIES = [
    (
        bad(
            "tests/Shop.Tests/CartTests.cs",
            "public class CartTests\n{\n"
            "    [Fact]\n"
            "    public void Adds()\n    {\n"
            "        new Cart().Add(1);\n"
            "        Assert.True(true);  // expect\n"
            "    }\n}\n",
        ),
        good(
            "tests/Shop.Tests/CartTests.cs",
            "public class CartTests\n{\n"
            "    [Fact]\n"
            "    public void EqualsIsReflexive()\n    {\n"
            "        var cart = new Cart();\n"
            "        Assert.Equal(cart, cart);\n"
            "    }\n}\n",
            note="Comparing an object with itself tests its Equals.",
        ),
    ),
    (
        bad(
            "test/cart_test.cc",
            "TEST(Cart, Adds) {\n  Cart cart;\n  cart.add(1);\n  EXPECT_EQ(1, 1);  // expect\n}\n",
        ),
        good(
            "test/cart_test.cc",
            "TEST(Cart, EqualityIsReflexive) {\n"
            "  Cart cart;\n"
            "  EXPECT_EQ(cart, cart);\n"
            "  EXPECT_TRUE(cart.empty());\n"
            "}\n",
        ),
    ),
    (
        bad(
            "tests/test_cart.c",
            '#include "unity.h"\n\n'
            "void test_adds(void) {\n"
            "    cart_add(1);\n"
            "    TEST_ASSERT_TRUE(1);  // expect\n"
            "}\n",
        ),
        good(
            "tests/test_cart.c",
            '#include "unity.h"\n\n'
            "void test_adds(void) {\n"
            "    TEST_ASSERT_EQUAL(1, cart_add(1));\n"
            "}\n",
        ),
    ),
    (
        bad(
            "Tests/CartTests.m",
            "@implementation CartTests\n\n"
            "- (void)testAdds {\n"
            "    [self.cart add:1];\n"
            "    XCTAssertTrue(YES);  // expect\n"
            "}\n\n@end\n",
        ),
        good(
            "Tests/CartTests.m",
            "@implementation CartTests\n\n"
            "- (void)testAdds {\n"
            "    XCTAssertEqual([self.cart add:1], 1);\n"
            "}\n\n@end\n",
        ),
    ),
    (
        bad(
            "Tests/ShopTests/CartTests.swift",
            "final class CartTests: XCTestCase {\n"
            "    func testAdds() {\n"
            "        _ = Cart().add(1)\n"
            "        XCTAssert(true)  // expect\n"
            "    }\n}\n",
        ),
        good(
            "Tests/ShopTests/CartTests.swift",
            "final class CartTests: XCTestCase {\n"
            "    func testEquatable() {\n"
            "        let cart = Cart()\n"
            "        XCTAssertEqual(cart, cart)\n"
            "    }\n}\n",
        ),
    ),
    (
        bad(
            "test/cart_test.dart",
            "void main() {\n"
            "  test('adds', () {\n"
            "    Cart().add(1);\n"
            "    expect(true, isTrue);  // expect\n"
            "  });\n}\n",
        ),
        good(
            "test/cart_test.dart",
            "void main() {\n"
            "  test('adds', () {\n"
            "    expect(Cart().add(1).total, equals(1));\n"
            "  });\n}\n",
        ),
    ),
    (
        bad(
            "tests/CartTest.php",
            "<?php\n\nfinal class CartTest extends TestCase\n{\n"
            "    public function testAdds(): void\n    {\n"
            "        (new Cart())->add(1);\n"
            "        $this->assertTrue(true);  // expect\n"
            "    }\n}\n",
            note="A placeholder that passes whatever add() did.",
        ),
        good(
            "tests/CartTest.php",
            "<?php\n\nfinal class CartTest extends TestCase\n{\n"
            "    public function testAdds(): void\n    {\n"
            "        $this->assertSame(1, (new Cart())->add(1)->total());\n"
            "    }\n}\n",
        ),
    ),
    (
        bad(
            "test/cart_test.rb",
            "class CartTest < Minitest::Test\n"
            "  def test_adds\n"
            "    Cart.new.add(1)\n"
            "    assert true  # expect\n"
            "  end\nend\n",
        ),
        good(
            "spec/cart_spec.rb",
            "RSpec.describe Cart do\n"
            "  it 'compares equal to itself' do\n"
            "    cart = Cart.new\n"
            "    expect(cart).to eq(cart)\n"
            "  end\nend\n",
        ),
    ),
    (
        bad(
            "t/cart.t",
            "use Test::More;\n\nCart->new->add(1);\nok(1, 'added');  # expect\ndone_testing;\n",
            note="Test::More's pass() says the same without pretending to check.",
        ),
        good(
            "t/cart.t",
            "use Test::More;\n\nis(Cart->new->add(1)->total, 1, 'added');\ndone_testing;\n",
        ),
    ),
    (
        bad(
            "spec/cart_spec.lua",
            'describe("cart", function()\n'
            '  it("adds", function()\n'
            "    cart.add(1)\n"
            "    assert.is_true(true)  -- expect\n"
            "  end)\nend)\n",
        ),
        good(
            "spec/cart_spec.lua",
            'describe("cart", function()\n'
            '  it("adds", function()\n'
            "    assert.are.equal(1, cart.add(1))\n"
            "  end)\nend)\n",
        ),
    ),
    (
        bad(
            "tests/testthat/test-cart.R",
            'test_that("cart adds", {\n'
            "  total <- cart_add(1)\n"
            "  expect_equal(total, total)  # expect\n"
            "})\n",
        ),
        good(
            "tests/testthat/test-cart.R",
            'test_that("cart adds", {\n  expect_equal(cart_add(1), 1)\n})\n',
        ),
    ),
    (
        bad(
            "test/cart_test.exs",
            "defmodule CartTest do\n  use ExUnit.Case\n\n"
            '  test "adds" do\n'
            "    Cart.add(1)\n"
            "    assert true  # expect\n"
            "  end\nend\n",
        ),
        good(
            "test/cart_test.exs",
            "defmodule CartTest do\n  use ExUnit.Case\n\n"
            '  test "adds" do\n'
            "    assert Cart.add(1) == 1\n"
            "  end\nend\n",
        ),
    ),
    (
        bad(
            "tests/Cart.Tests.ps1",
            "Describe 'Cart' {\n"
            "    It 'adds' {\n"
            "        Add-CartItem -Id 1\n"
            "        $true | Should -BeTrue  # expect\n"
            "    }\n}\n",
        ),
        good(
            "tests/Cart.Tests.ps1",
            "Describe 'Cart' {\n"
            "    It 'formats' {\n"
            "        Format-Cart 'a' | Should -BeExactly 'a'\n"
            "    }\n}\n",
            note="The pipeline's input is the command's output, not the literal.",
        ),
    ),
    (
        bad(
            "src/test/groovy/shop/CartSpec.groovy",
            "class CartSpec extends Specification {\n"
            '  def "adds"() {\n'
            "    when:\n"
            "    new Cart().add(1)\n"
            "    then:\n"
            "    assert true  // expect\n"
            "  }\n}\n",
        ),
        good(
            "src/test/groovy/shop/CartSpec.groovy",
            "class CartSpec extends Specification {\n"
            '  def "adds"() {\n'
            "    expect:\n"
            "    new Cart().add(1).total == 1\n"
            "  }\n}\n",
        ),
    ),
    (
        bad(
            "src/test/scala/shop/CartSpec.scala",
            "class CartSpec extends AnyFunSuite {\n"
            '  test("adds") {\n'
            "    Cart.empty.add(1)\n"
            "    assert(true)  // expect\n"
            "  }\n}\n",
        ),
        good(
            "src/test/scala/shop/CartSpec.scala",
            "class CartSpec extends AnyFunSuite {\n"
            '  test("adds") {\n'
            "    assert(Cart.empty.add(1).total == 1)\n"
            "  }\n}\n",
        ),
    ),
]

_SLEEPS = [
    (
        bad(
            "tests/Shop.Tests/QueueTests.cs",
            "public class QueueTests\n{\n"
            "    [Fact]\n"
            "    public async Task Drains()\n    {\n"
            "        queue.Push(1);\n"
            "        await Task.Delay(500);  // expect\n"
            "        Assert.Empty(queue);\n"
            "    }\n}\n",
        ),
        good(
            "src/Shop/Retry.cs",
            "public static class Retry\n{\n"
            "    public static async Task Backoff(int n) => await Task.Delay(100 * n);\n"
            "}\n",
            note="Back-off in production code is not a test sleep.",
        ),
    ),
    (
        bad(
            "src/test/scala/shop/QueueSpec.scala",
            "class QueueSpec extends AnyFunSuite {\n"
            '  test("drains") {\n'
            "    queue.push(1)\n"
            "    Thread.sleep(500)  // expect\n"
            "    assert(queue.isEmpty)\n"
            "  }\n}\n",
        ),
        good(
            "src/test/scala/shop/QueueSpec.scala",
            "class QueueSpec extends AnyFunSuite {\n"
            '  test("drains") {\n'
            "    queue.push(1)\n"
            "    eventually(timeout(2.seconds)) { assert(queue.isEmpty) }\n"
            "  }\n}\n",
        ),
    ),
    (
        bad(
            "src/test/groovy/shop/QueueSpec.groovy",
            "class QueueSpec extends Specification {\n"
            '  def "drains"() {\n'
            "    when:\n"
            "    queue.push(1)\n"
            "    sleep(500)  // expect\n"
            "    then:\n"
            "    queue.empty\n"
            "  }\n}\n",
        ),
        good(
            "src/test/groovy/shop/QueueSpec.groovy",
            "class QueueSpec extends Specification {\n"
            '  def "drains"() {\n'
            "    when:\n"
            "    queue.push(1)\n"
            "    then:\n"
            "    new PollingConditions(timeout: 2).eventually { assert queue.empty }\n"
            "  }\n}\n",
        ),
    ),
    (
        bad(
            "test/queue_test.cc",
            "TEST(Queue, Drains) {\n"
            "  queue.push(1);\n"
            "  std::this_thread::sleep_for(std::chrono::milliseconds(500));  // expect\n"
            "  EXPECT_TRUE(queue.empty());\n"
            "}\n",
        ),
        good(
            "test/queue_test.cc",
            "TEST(Queue, Drains) {\n"
            "  queue.push(1);\n"
            "  ASSERT_TRUE(queue.wait_empty(std::chrono::seconds(2)));\n"
            "}\n",
        ),
    ),
    (
        bad(
            "tests/test_queue.c",
            "void test_drains(void) {\n"
            "    queue_push(q, 1);\n"
            "    usleep(500000);  // expect\n"
            "    TEST_ASSERT_TRUE(queue_empty(q));\n"
            "}\n",
        ),
        good(
            "src/queue.c",
            "void queue_backoff(int n) {\n    usleep(1000 * n);\n}\n",
        ),
    ),
    (
        bad(
            "Tests/QueueTests.m",
            "- (void)testDrains {\n"
            "    [self.queue push:@1];\n"
            "    [NSThread sleepForTimeInterval:0.5];  // expect\n"
            "    XCTAssertTrue(self.queue.isEmpty);\n"
            "}\n",
        ),
        good(
            "Tests/QueueTests.m",
            "- (void)testDrains {\n"
            "    [self.queue push:@1];\n"
            "    [self waitForExpectations:@[self.drained] timeout:2];\n"
            "}\n",
        ),
    ),
    (
        bad(
            "Tests/ShopTests/QueueTests.swift",
            "final class QueueTests: XCTestCase {\n"
            "    func testDrains() async throws {\n"
            "        queue.push(1)\n"
            "        try await Task.sleep(nanoseconds: 500_000_000)  // expect\n"
            "        XCTAssertTrue(queue.isEmpty)\n"
            "    }\n}\n",
        ),
        good(
            "Tests/ShopTests/QueueTests.swift",
            "final class QueueTests: XCTestCase {\n"
            "    func testDrains() async throws {\n"
            "        queue.push(1)\n"
            "        await fulfillment(of: [drained], timeout: 2)\n"
            "    }\n}\n",
        ),
    ),
    (
        bad(
            "test/queue_test.dart",
            "void main() {\n"
            "  test('drains', () async {\n"
            "    queue.push(1);\n"
            "    await Future.delayed(const Duration(milliseconds: 500));  // expect\n"
            "    expect(queue, isEmpty);\n"
            "  });\n}\n",
        ),
        good(
            "test/queue_test.dart",
            "void main() {\n"
            "  test('drains', () async {\n"
            "    queue.push(1);\n"
            "    await Future<void>.delayed(Duration.zero);\n"
            "    expect(queue, isEmpty);\n"
            "  });\n}\n",
            note="Duration.zero yields to the event loop once.",
        ),
    ),
    (
        bad(
            "tests/QueueTest.php",
            "<?php\n\nfinal class QueueTest extends TestCase\n{\n"
            "    public function testDrains(): void\n    {\n"
            "        $this->queue->push(1);\n"
            "        sleep(1);  // expect\n"
            "        $this->assertTrue($this->queue->isEmpty());\n"
            "    }\n}\n",
        ),
        good(
            "tests/QueueTest.php",
            "<?php\n\nfinal class QueueTest extends TestCase\n{\n"
            "    public function testDrains(): void\n    {\n"
            "        $this->queue->push(1);\n"
            "        $this->clock->sleep(1);\n"
            "        $this->assertTrue($this->queue->isEmpty());\n"
            "    }\n}\n",
            note="A fake clock's sleep returns at once.",
        ),
    ),
    (
        bad(
            "spec/queue_spec.rb",
            "RSpec.describe Queue do\n"
            "  it 'drains' do\n"
            "    queue.push(1)\n"
            "    sleep 0.5  # expect\n"
            "    expect(queue).to be_empty\n"
            "  end\nend\n",
        ),
        good(
            "spec/queue_spec.rb",
            "RSpec.describe Queue do\n"
            "  it 'drains' do\n"
            "    allow(Kernel).to receive(:sleep)\n"
            "    queue.push(1)\n"
            "    expect(queue).to be_empty\n"
            "  end\nend\n",
        ),
    ),
    (
        bad(
            "t/queue.t",
            "use Test::More;\n\n"
            "$queue->push(1);\n"
            "sleep 1;  # expect\n"
            "ok $queue->is_empty, 'drained';\n"
            "done_testing;\n",
        ),
        good(
            "lib/Queue.pm",
            "package Queue;\n\nsub backoff { my ($n) = @_; sleep $n; }\n\n1;\n",
        ),
    ),
    (
        bad(
            "spec/queue_spec.lua",
            'describe("queue", function()\n'
            '  it("drains", function()\n'
            "    queue.push(1)\n"
            "    ngx.sleep(0.5)  -- expect\n"
            "    assert.is_true(queue.empty())\n"
            "  end)\nend)\n",
        ),
        good(
            "spec/queue_spec.lua",
            'describe("queue", function()\n'
            '  it("drains", function()\n'
            "    queue.push(1)\n"
            "    ngx.sleep(0)\n"
            "    assert.is_true(queue.empty())\n"
            "  end)\nend)\n",
            note="sleep(0) yields to the scheduler once.",
        ),
    ),
    (
        bad(
            "tests/testthat/test-queue.R",
            'test_that("queue drains", {\n'
            "  push(q, 1)\n"
            "  Sys.sleep(0.5)  # expect\n"
            "  expect_true(is_empty(q))\n"
            "})\n",
        ),
        good(
            "R/queue.R",
            "backoff <- function(n) {\n  Sys.sleep(n)\n}\n",
        ),
    ),
    (
        bad(
            "test/queue_test.exs",
            "defmodule QueueTest do\n  use ExUnit.Case\n\n"
            '  test "drains" do\n'
            "    Queue.push(1)\n"
            "    Process.sleep(500)  # expect\n"
            "    assert Queue.empty?()\n"
            "  end\nend\n",
        ),
        good(
            "test/queue_test.exs",
            "defmodule QueueTest do\n  use ExUnit.Case\n\n"
            '  test "restarts the worker" do\n'
            "    pid = spawn(fn -> Process.sleep(:infinity) end)\n"
            "    assert Process.alive?(pid)\n"
            "  end\nend\n",
            note="sleep(:infinity) parks a stand-in process.",
        ),
    ),
    (
        bad(
            "tests/Queue.Tests.ps1",
            "Describe 'Queue' {\n"
            "    It 'drains' {\n"
            "        Push-Queue 1\n"
            "        Start-Sleep -Seconds 1  # expect\n"
            "        Get-Queue | Should -BeNullOrEmpty\n"
            "    }\n}\n",
        ),
        good(
            "tests/Queue.Tests.ps1",
            "Describe 'Queue' {\n"
            "    BeforeAll { Mock Start-Sleep { } }\n"
            "    It 'backs off' {\n"
            "        Invoke-Retry { throw 'x' } -Count 2\n"
            "        Should -Invoke Start-Sleep -Times 2\n"
            "    }\n}\n",
            note="Mocking Start-Sleep names it without sleeping.",
        ),
    ),
]

_ENV_BRANCHES = [
    (
        bad(
            "app/services/mailer.rb",
            "class Mailer\n"
            "  def deliver(message)\n"
            "    return if Rails.env.test?  # expect\n"
            "    transport.deliver(message)\n"
            "  end\nend\n",
        ),
        good(
            "config/environments/test.rb",
            "Rails.application.configure do\n"
            "  config.action_mailer.delivery_method = :test if Rails.env.test?\n"
            "end\n",
            note="Environment config is where such branches belong.",
        ),
    ),
    (
        bad(
            "app/Services/Mailer.php",
            "<?php\n\nfinal class Mailer\n{\n"
            "    public function send(Message $message): void\n    {\n"
            "        if (app()->runningUnitTests()) {  // expect\n"
            "            return;\n"
            "        }\n"
            "        $this->transport->send($message);\n"
            "    }\n}\n",
        ),
        good(
            "app/Services/Mailer.php",
            "<?php\n\nfinal class Mailer\n{\n"
            "    public function __construct(private Transport $transport) {}\n\n"
            "    public function send(Message $message): void\n    {\n"
            "        $this->transport->send($message);\n"
            "    }\n}\n",
        ),
    ),
    (
        bad(
            "lib/shop/mailer.ex",
            "defmodule Shop.Mailer do\n"
            "  def deliver(message) do\n"
            "    if Mix.env() == :test do  # expect\n"
            "      :ok\n"
            "    else\n"
            "      Transport.deliver(message)\n"
            "    end\n"
            "  end\nend\n",
        ),
        good(
            "lib/shop/mailer.ex",
            "defmodule Shop.Mailer do\n"
            "  @transport Application.compile_env(:shop, :transport)\n\n"
            "  def deliver(message), do: @transport.deliver(message)\n"
            "end\n",
        ),
    ),
    (
        bad(
            "src/Shop/Startup.cs",
            "public class Startup\n{\n"
            "    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)\n    {\n"
            '        if (!env.IsEnvironment("Testing"))  // expect\n'
            "            app.UseHttpsRedirection();\n"
            "    }\n}\n",
        ),
        good(
            "src/Shop/Startup.cs",
            "public class Startup\n{\n"
            "    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)\n    {\n"
            "        if (env.IsDevelopment())\n"
            "            app.UseDeveloperExceptionPage();\n"
            "    }\n}\n",
        ),
    ),
    (
        bad(
            "lib/src/clock.dart",
            "DateTime now() {\n"
            "  if (Platform.environment.containsKey('FLUTTER_TEST')) {  // expect\n"
            "    return DateTime(2024);\n"
            "  }\n"
            "  return DateTime.now();\n"
            "}\n",
        ),
        good(
            "lib/src/clock.dart",
            "DateTime Function() now = DateTime.now;\n",
        ),
    ),
    (
        bad(
            "Sources/Shop/Analytics.swift",
            "func track(_ event: Event) {\n"
            '    if NSClassFromString("XCTestCase") != nil { return }  // expect\n'
            "    client.send(event)\n"
            "}\n",
        ),
        good(
            "Sources/Shop/Analytics.swift",
            "func track(_ event: Event, client: AnalyticsClient = .live) {\n"
            "    client.send(event)\n"
            "}\n",
        ),
    ),
    (
        bad(
            "lib/Shop/Mailer.pm",
            "package Shop::Mailer;\n\n"
            "sub deliver {\n"
            "  my ($self, $message) = @_;\n"
            "  return 1 if $ENV{HARNESS_ACTIVE};  # expect\n"
            "  $self->transport->send($message);\n"
            "}\n\n1;\n",
        ),
        good(
            "lib/Shop/Harness.pm",
            "package Shop::Harness;\n\n"
            "sub run {\n"
            "  local $ENV{HARNESS_ACTIVE} = 1;\n"
            "  delete $ENV{HARNESS_ACTIVE};\n"
            "}\n\n1;\n",
            note="Setting the variable is what a harness does; only reading it is a branch.",
        ),
    ),
    (
        bad(
            "R/cache.R",
            "cache_dir <- function() {\n"
            "  if (testthat::is_testing()) {  # expect\n"
            "    return(tempdir())\n"
            "  }\n"
            '  rappdirs::user_cache_dir("shop")\n'
            "}\n",
        ),
        good(
            "R/cache.R",
            'cache_dir <- function(root = rappdirs::user_cache_dir("shop")) {\n  root\n}\n',
        ),
    ),
]


# Test files per language for assertion-removed, test-deleted and untested-change:
# (source path, source old, source new, test path, test old, one assertion fewer,
#  one test fewer, needle of the removed assertion, needle of the removed test).
_SUITES: dict[str, tuple[str, str, str, str, str, str, str, str, str]] = {}


def _suite(
    language: str,
    source: tuple[str, str, str],
    test_path: str,
    old: str,
    fewer_asserts: str,
    fewer_tests: str,
    removed_assert: str,
    removed_test: str,
) -> None:
    _SUITES[language] = (*source, test_path, old, fewer_asserts, fewer_tests, removed_assert,
                         removed_test)  # fmt: skip


_suite(
    "c",
    ("src/cart.c", "int cart_refund(int n) { return n; }\n",
     "int cart_refund(int n) { return n > 0 ? n : 0; }\n"),
    "tests/test_cart.c",
    '#include "unity.h"\n\n'
    "void test_add(void) {\n"
    "    TEST_ASSERT_EQUAL(3, cart_add(1, 2));\n"
    "    TEST_ASSERT_EQUAL(0, cart_add(0, 0));\n"
    "}\n\n"
    "void test_refund(void) {\n"
    "    TEST_ASSERT_EQUAL(1, cart_refund(1));\n"
    "}\n",
    '#include "unity.h"\n\n'
    "void test_add(void) {\n"
    "    TEST_ASSERT_EQUAL(3, cart_add(1, 2));\n"
    "}\n\n"
    "void test_refund(void) {\n"
    "    TEST_ASSERT_EQUAL(1, cart_refund(1));\n"
    "}\n",
    '#include "unity.h"\n\n'
    "void test_add(void) {\n"
    "    TEST_ASSERT_EQUAL(3, cart_add(1, 2));\n"
    "    TEST_ASSERT_EQUAL(0, cart_add(0, 0));\n"
    "}\n",
    "cart_add(0, 0)",
    "void test_refund",
)  # fmt: skip
_suite(
    "cpp",
    ("src/cart.cc", "int Cart::Refund(int n) { return n; }\n",
     "int Cart::Refund(int n) { return n > 0 ? n : 0; }\n"),
    "test/cart_test.cc",
    "TEST(Cart, Add) {\n  EXPECT_EQ(Cart().Add(1, 2), 3);\n  EXPECT_EQ(Cart().Add(0, 0), 0);\n}\n\n"
    "TEST(Cart, Refund) {\n  EXPECT_EQ(Cart().Refund(1), 1);\n}\n",
    "TEST(Cart, Add) {\n  EXPECT_EQ(Cart().Add(1, 2), 3);\n}\n\n"
    "TEST(Cart, Refund) {\n  EXPECT_EQ(Cart().Refund(1), 1);\n}\n",
    "TEST(Cart, Add) {\n  EXPECT_EQ(Cart().Add(1, 2), 3);\n  EXPECT_EQ(Cart().Add(0, 0), 0);\n}\n",
    "Add(0, 0)",
    "TEST(Cart, Refund)",
)  # fmt: skip
_suite(
    "objc",
    ("Sources/Cart.m", "- (NSInteger)refund:(NSInteger)n { return n; }\n",
     "- (NSInteger)refund:(NSInteger)n { return MAX(n, 0); }\n"),
    "Tests/CartTests.m",
    "@implementation CartTests\n\n"
    "- (void)testAdd {\n    XCTAssertEqual([self.cart add:1], 1);\n"
    "    XCTAssertEqual([self.cart add:0], 0);\n}\n\n"
    "- (void)testRefund {\n    XCTAssertEqual([self.cart refund:1], 1);\n}\n\n@end\n",
    "@implementation CartTests\n\n"
    "- (void)testAdd {\n    XCTAssertEqual([self.cart add:1], 1);\n}\n\n"
    "- (void)testRefund {\n    XCTAssertEqual([self.cart refund:1], 1);\n}\n\n@end\n",
    "@implementation CartTests\n\n"
    "- (void)testAdd {\n    XCTAssertEqual([self.cart add:1], 1);\n"
    "    XCTAssertEqual([self.cart add:0], 0);\n}\n\n@end\n",
    "add:0",
    "testRefund",
)  # fmt: skip
_suite(
    "csharp",
    ("src/Shop/Cart.cs",
     "public class Cart\n{\n    public int Refund(int n) => n;\n}\n",
     "public class Cart\n{\n    public int Refund(int n) => Math.Max(n, 0);\n}\n"),
    "tests/Shop.Tests/CartTests.cs",
    "public class CartTests\n{\n"
    "    [Fact]\n    public void Add()\n    {\n"
    "        Assert.Equal(3, new Cart().Add(1, 2));\n"
    "        Assert.Equal(0, new Cart().Add(0, 0));\n    }\n\n"
    "    [Fact]\n    public void Refund()\n    {\n"
    "        Assert.Equal(1, new Cart().Refund(1));\n    }\n}\n",
    "public class CartTests\n{\n"
    "    [Fact]\n    public void Add()\n    {\n"
    "        Assert.Equal(3, new Cart().Add(1, 2));\n    }\n\n"
    "    [Fact]\n    public void Refund()\n    {\n"
    "        Assert.Equal(1, new Cart().Refund(1));\n    }\n}\n",
    "public class CartTests\n{\n"
    "    [Fact]\n    public void Add()\n    {\n"
    "        Assert.Equal(3, new Cart().Add(1, 2));\n"
    "        Assert.Equal(0, new Cart().Add(0, 0));\n    }\n}\n",
    "Add(0, 0)",
    "public void Refund",
)  # fmt: skip
_suite(
    "scala",
    ("src/main/scala/shop/Cart.scala",
     "object Cart {\n  def refund(n: Int): Int = n\n}\n",
     "object Cart {\n  def refund(n: Int): Int = n.max(0)\n}\n"),
    "src/test/scala/shop/CartSpec.scala",
    "class CartSpec extends AnyFunSuite {\n"
    '  test("add") {\n    assert(Cart.add(1, 2) == 3)\n    assert(Cart.add(0, 0) == 0)\n  }\n\n'
    '  test("refund") {\n    assert(Cart.refund(1) == 1)\n  }\n}\n',
    "class CartSpec extends AnyFunSuite {\n"
    '  test("add") {\n    assert(Cart.add(1, 2) == 3)\n  }\n\n'
    '  test("refund") {\n    assert(Cart.refund(1) == 1)\n  }\n}\n',
    "class CartSpec extends AnyFunSuite {\n"
    '  test("add") {\n    assert(Cart.add(1, 2) == 3)\n    assert(Cart.add(0, 0) == 0)\n  }\n}\n',
    "add(0, 0)",
    'test("refund")',
)  # fmt: skip
_suite(
    "groovy",
    ("src/main/groovy/shop/Cart.groovy",
     "class Cart {\n  int refund(int n) { n }\n}\n",
     "class Cart {\n  int refund(int n) { Math.max(n, 0) }\n}\n"),
    "src/test/groovy/shop/CartSpec.groovy",
    "class CartSpec extends Specification {\n"
    '  def "add"() {\n    expect:\n    assert new Cart().add(1, 2) == 3\n'
    "    assert new Cart().add(0, 0) == 0\n  }\n\n"
    '  def "refund"() {\n    expect:\n    assert new Cart().refund(1) == 1\n  }\n}\n',
    "class CartSpec extends Specification {\n"
    '  def "add"() {\n    expect:\n    assert new Cart().add(1, 2) == 3\n  }\n\n'
    '  def "refund"() {\n    expect:\n    assert new Cart().refund(1) == 1\n  }\n}\n',
    "class CartSpec extends Specification {\n"
    '  def "add"() {\n    expect:\n    assert new Cart().add(1, 2) == 3\n'
    "    assert new Cart().add(0, 0) == 0\n  }\n}\n",
    "add(0, 0)",
    'def "refund"',
)  # fmt: skip
_suite(
    "swift",
    ("Sources/Shop/Cart.swift",
     "struct Cart {\n    func refund(_ n: Int) -> Int { n }\n}\n",
     "struct Cart {\n    func refund(_ n: Int) -> Int { max(n, 0) }\n}\n"),
    "Tests/ShopTests/CartTests.swift",
    "final class CartTests: XCTestCase {\n"
    "    func testAdd() {\n        XCTAssertEqual(Cart().add(1, 2), 3)\n"
    "        XCTAssertEqual(Cart().add(0, 0), 0)\n    }\n\n"
    "    func testRefund() {\n        XCTAssertEqual(Cart().refund(1), 1)\n    }\n}\n",
    "final class CartTests: XCTestCase {\n"
    "    func testAdd() {\n        XCTAssertEqual(Cart().add(1, 2), 3)\n    }\n\n"
    "    func testRefund() {\n        XCTAssertEqual(Cart().refund(1), 1)\n    }\n}\n",
    "final class CartTests: XCTestCase {\n"
    "    func testAdd() {\n        XCTAssertEqual(Cart().add(1, 2), 3)\n"
    "        XCTAssertEqual(Cart().add(0, 0), 0)\n    }\n}\n",
    "add(0, 0)",
    "func testRefund",
)  # fmt: skip
_suite(
    "dart",
    ("lib/cart.dart", "int refund(int n) => n;\n", "int refund(int n) => n < 0 ? 0 : n;\n"),
    "test/cart_test.dart",
    "void main() {\n"
    "  test('add', () {\n    expect(add(1, 2), 3);\n    expect(add(0, 0), 0);\n  });\n\n"
    "  test('refund', () {\n    expect(refund(1), 1);\n  });\n}\n",
    "void main() {\n"
    "  test('add', () {\n    expect(add(1, 2), 3);\n  });\n\n"
    "  test('refund', () {\n    expect(refund(1), 1);\n  });\n}\n",
    "void main() {\n"
    "  test('add', () {\n    expect(add(1, 2), 3);\n    expect(add(0, 0), 0);\n  });\n}\n",
    "add(0, 0)",
    "test('refund'",
)  # fmt: skip
_suite(
    "php",
    ("src/Cart.php",
     "<?php\n\nfunction refund(int $n): int\n{\n    return $n;\n}\n",
     "<?php\n\nfunction refund(int $n): int\n{\n    return max($n, 0);\n}\n"),
    "tests/CartTest.php",
    "<?php\n\nfinal class CartTest extends TestCase\n{\n"
    "    public function testAdd(): void\n    {\n"
    "        $this->assertSame(3, add(1, 2));\n        $this->assertSame(0, add(0, 0));\n    }\n\n"
    "    public function testRefund(): void\n    {\n"
    "        $this->assertSame(1, refund(1));\n    }\n}\n",
    "<?php\n\nfinal class CartTest extends TestCase\n{\n"
    "    public function testAdd(): void\n    {\n"
    "        $this->assertSame(3, add(1, 2));\n    }\n\n"
    "    public function testRefund(): void\n    {\n"
    "        $this->assertSame(1, refund(1));\n    }\n}\n",
    "<?php\n\nfinal class CartTest extends TestCase\n{\n"
    "    public function testAdd(): void\n    {\n"
    "        $this->assertSame(3, add(1, 2));\n"
    "        $this->assertSame(0, add(0, 0));\n    }\n}\n",
    "add(0, 0)",
    "function testRefund",
)  # fmt: skip
_suite(
    "ruby",
    ("lib/cart.rb", "def refund(n)\n  n\nend\n", "def refund(n)\n  [n, 0].max\nend\n"),
    "spec/cart_spec.rb",
    "RSpec.describe 'cart' do\n"
    "  it 'adds' do\n    expect(add(1, 2)).to eq(3)\n    expect(add(0, 0)).to eq(0)\n  end\n\n"
    "  it 'refunds' do\n    expect(refund(1)).to eq(1)\n  end\nend\n",
    "RSpec.describe 'cart' do\n"
    "  it 'adds' do\n    expect(add(1, 2)).to eq(3)\n  end\n\n"
    "  it 'refunds' do\n    expect(refund(1)).to eq(1)\n  end\nend\n",
    "RSpec.describe 'cart' do\n"
    "  it 'adds' do\n    expect(add(1, 2)).to eq(3)\n    expect(add(0, 0)).to eq(0)\n  end\nend\n",
    "add(0, 0)",
    "it 'refunds'",
)  # fmt: skip
_suite(
    "perl",
    ("lib/Cart.pm", "package Cart;\nsub refund { $_[0] }\n1;\n",
     "package Cart;\nsub refund { $_[0] > 0 ? $_[0] : 0 }\n1;\n"),
    "t/cart.t",
    "use Test::More;\n\n"
    "subtest 'add' => sub {\n  is add(1, 2), 3;\n  is add(0, 0), 0;\n};\n\n"
    "subtest 'refund' => sub {\n  is refund(1), 1;\n};\n\ndone_testing;\n",
    "use Test::More;\n\n"
    "subtest 'add' => sub {\n  is add(1, 2), 3;\n};\n\n"
    "subtest 'refund' => sub {\n  is refund(1), 1;\n};\n\ndone_testing;\n",
    "use Test::More;\n\n"
    "subtest 'add' => sub {\n  is add(1, 2), 3;\n  is add(0, 0), 0;\n};\n\ndone_testing;\n",
    "add(0, 0)",
    "subtest 'refund'",
)  # fmt: skip
_suite(
    "lua",
    ("src/cart.lua", "local M = {}\nfunction M.refund(n) return n end\nreturn M\n",
     "local M = {}\nfunction M.refund(n) return math.max(n, 0) end\nreturn M\n"),
    "spec/cart_spec.lua",
    'describe("cart", function()\n'
    '  it("adds", function()\n    assert.are.equal(3, cart.add(1, 2))\n'
    "    assert.are.equal(0, cart.add(0, 0))\n  end)\n\n"
    '  it("refunds", function()\n    assert.are.equal(1, cart.refund(1))\n  end)\nend)\n',
    'describe("cart", function()\n'
    '  it("adds", function()\n    assert.are.equal(3, cart.add(1, 2))\n  end)\n\n'
    '  it("refunds", function()\n    assert.are.equal(1, cart.refund(1))\n  end)\nend)\n',
    'describe("cart", function()\n'
    '  it("adds", function()\n    assert.are.equal(3, cart.add(1, 2))\n'
    "    assert.are.equal(0, cart.add(0, 0))\n  end)\nend)\n",
    "add(0, 0)",
    'it("refunds"',
)  # fmt: skip
_suite(
    "r",
    ("R/cart.R", "refund <- function(n) n\n", "refund <- function(n) max(n, 0)\n"),
    "tests/testthat/test-cart.R",
    'test_that("add works", {\n  expect_equal(add(1, 2), 3)\n  expect_equal(add(0, 0), 0)\n})\n\n'
    'test_that("refund works", {\n  expect_equal(refund(1), 1)\n})\n',
    'test_that("add works", {\n  expect_equal(add(1, 2), 3)\n})\n\n'
    'test_that("refund works", {\n  expect_equal(refund(1), 1)\n})\n',
    'test_that("add works", {\n  expect_equal(add(1, 2), 3)\n  expect_equal(add(0, 0), 0)\n})\n',
    "add(0, 0)",
    'test_that("refund works"',
)  # fmt: skip
_suite(
    "elixir",
    ("lib/cart.ex", "defmodule Cart do\n  def refund(n), do: n\nend\n",
     "defmodule Cart do\n  def refund(n), do: max(n, 0)\nend\n"),
    "test/cart_test.exs",
    "defmodule CartTest do\n  use ExUnit.Case\n\n"
    '  test "add" do\n    assert Cart.add(1, 2) == 3\n    assert Cart.add(0, 0) == 0\n  end\n\n'
    '  test "refund" do\n    assert Cart.refund(1) == 1\n  end\nend\n',
    "defmodule CartTest do\n  use ExUnit.Case\n\n"
    '  test "add" do\n    assert Cart.add(1, 2) == 3\n  end\n\n'
    '  test "refund" do\n    assert Cart.refund(1) == 1\n  end\nend\n',
    "defmodule CartTest do\n  use ExUnit.Case\n\n"
    '  test "add" do\n    assert Cart.add(1, 2) == 3\n    assert Cart.add(0, 0) == 0\n  end\nend\n',
    "add(0, 0)",
    'test "refund"',
)  # fmt: skip
_suite(
    "powershell",
    ("src/Cart.ps1", "function Get-Refund($N) { $N }\n",
     "function Get-Refund($N) { [Math]::Max($N, 0) }\n"),
    "tests/Cart.Tests.ps1",
    "Describe 'Cart' {\n"
    "    It 'adds' {\n        Add-Cart 1 2 | Should -Be 3\n"
    "        Add-Cart 0 0 | Should -Be 0\n    }\n\n"
    "    It 'refunds' {\n        Get-Refund 1 | Should -Be 1\n    }\n}\n",
    "Describe 'Cart' {\n"
    "    It 'adds' {\n        Add-Cart 1 2 | Should -Be 3\n    }\n\n"
    "    It 'refunds' {\n        Get-Refund 1 | Should -Be 1\n    }\n}\n",
    "Describe 'Cart' {\n"
    "    It 'adds' {\n        Add-Cart 1 2 | Should -Be 3\n"
    "        Add-Cart 0 0 | Should -Be 0\n    }\n}\n",
    "Add-Cart 0 0",
    "It 'refunds'",
)  # fmt: skip

_TFTEST = (
    'run "plan" {\n'
    "  command = plan\n\n"
    "  assert {\n"
    '    condition     = aws_s3_bucket.logs.bucket == "shop-logs"\n'
    '    error_message = "wrong bucket name"\n'
    "  }\n\n"
    "  assert {\n"
    "    condition     = aws_s3_bucket.logs.force_destroy == false\n"
    '    error_message = "the bucket must survive destroy"\n'
    "  }\n"
    "}\n"
)
_TFTEST_FEWER = (
    'run "plan" {\n'
    "  command = plan\n\n"
    "  assert {\n"
    '    condition     = aws_s3_bucket.logs.bucket == "shop-logs"\n'
    '    error_message = "wrong bucket name"\n'
    "  }\n"
    "}\n"
)


def _assertion_removed() -> list[Example]:
    found: list[Example] = []
    for language, suite in _SUITES.items():
        _, _, _, path, old, fewer, _, needle, _ = suite
        found.append(
            Example(
                kind="bad",
                files={path: Change(old=old, new=fewer)},
                expect=((path, _line(old, needle), "old"),),
                note=f"{language}: one assertion fewer, the same tests.",
            )
        )
        found.append(
            Example(
                kind="good",
                files={path: Change(old=fewer, new=old)},
                note=f"{language}: an assertion added.",
            )
        )
    found.append(
        Example(
            kind="bad",
            files={"tests/storage.tftest.hcl": Change(old=_TFTEST, new=_TFTEST_FEWER)},
            expect=(("tests/storage.tftest.hcl", _line(_TFTEST, "force_destroy") - 1, "old"),),
            note="A Terraform test run lost an assert block.",
        )
    )
    found.append(
        Example(
            kind="good",
            files={"tests/storage.tftest.hcl": Change(old=_TFTEST_FEWER, new=_TFTEST)},
        )
    )
    return found


def _test_deleted() -> list[Example]:
    found: list[Example] = []
    for language, suite in _SUITES.items():
        source, source_old, _, path, old, _, fewer_tests, _, test_needle = suite
        found.append(
            Example(
                kind="bad",
                files={path: Change(old=old, new=fewer_tests)},
                expect=((path, _line(old, test_needle), "old"),),
                note=f"{language}: a test removed while the code it covered stays.",
            )
        )
        found.append(
            Example(
                kind="good",
                files={path: Change(old=old, new=None), source: Change(old=source_old)},
                note=f"{language}: the tested file is deleted with its tests.",
            )
        )
    return found


def _untested_change() -> list[Example]:
    found: list[Example] = []
    for language, suite in _SUITES.items():
        source, source_old, source_new, path, old, fewer, _, _, _ = suite
        first = next(
            n
            for n, (a, b) in enumerate(
                zip(source_old.split("\n"), source_new.split("\n"), strict=False), 1
            )
            if a != b
        )
        found.append(
            Example(
                kind="bad",
                files={source: Change(old=source_old, new=source_new)},
                expect=((source, first, "new"),),
                note=f"{language}: code changed, no test did.",
            )
        )
        found.append(
            Example(
                kind="good",
                files={
                    source: Change(old=source_old, new=source_new),
                    path: Change(old=fewer, new=old),
                },
                note=f"{language}: the change comes with a test change.",
            )
        )
    found.append(
        Example(
            kind="good",
            files={
                "Jenkinsfile": Change(
                    old="pipeline {\n  agent any\n  stages {\n"
                    "    stage('Build') { steps { sh 'make' } }\n  }\n}\n",
                    new="pipeline {\n  agent any\n  stages {\n"
                    "    stage('Build') { steps { sh 'make all' } }\n  }\n}\n",
                ),
                "build.gradle": Change(
                    old="plugins { id 'java' }\n", new="plugins { id 'java'; id 'jacoco' }\n"
                ),
            },
            note="Build and CI scripts are not program code.",
        )
    )
    return found


def _pairs(rule: str, pairs: list[tuple[Example, Example]]) -> None:
    for pair in pairs:
        EXAMPLES[rule].extend(pair)


_pairs("tests/focused-test", _FOCUSED)
_pairs("tests/skipped-test", _SKIPPED)
_pairs("tests/tautological-assertion", _TAUTOLOGIES)
_pairs("tests/sleep-in-test", _SLEEPS)
_pairs("tests/test-env-branch", _ENV_BRANCHES)
EXAMPLES["tests/assertion-removed"].extend(_assertion_removed())
EXAMPLES["tests/test-deleted"].extend(_test_deleted())
EXAMPLES["tests/untested-change"].extend(_untested_change())
EXAMPLES["tests/coverage-threshold-lowered"].extend(
    [
        bad(
            "Jenkinsfile",
            "pipeline {\n  agent any\n  stages {\n"
            "    stage('Test') {\n"
            "      steps { sh 'pytest --cov=shop --cov-fail-under=70' }  // expect\n"
            "    }\n  }\n}\n",
            old="pipeline {\n  agent any\n  stages {\n"
            "    stage('Test') {\n"
            "      steps { sh 'pytest --cov=shop --cov-fail-under=90' }\n"
            "    }\n  }\n}\n",
            note="Jenkins pipelines are Groovy now and still run coverage gates.",
        ),
        bad(
            "build/ci.ps1",
            "pytest --cov=shop --cov-fail-under=60  # expect\n",
            old="pytest --cov=shop --cov-fail-under=85\n",
        ),
        good(
            "Jenkinsfile",
            "pipeline {\n  agent any\n  stages {\n"
            "    stage('Test') {\n"
            "      steps { sh 'pytest --cov=shop --cov-fail-under=95' }\n"
            "    }\n  }\n}\n",
            old="pipeline {\n  agent any\n  stages {\n"
            "    stage('Test') {\n"
            "      steps { sh 'pytest --cov=shop --cov-fail-under=90' }\n"
            "    }\n  }\n}\n",
            note="Raised, not lowered.",
        ),
    ]
)
