"""Examples for the tests pack."""

from codeveto.rules.base import Change, Example

EXAMPLES = {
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
