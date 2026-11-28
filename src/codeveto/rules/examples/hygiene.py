"""Examples for the hygiene pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "hygiene/conflict-marker": [
        bad(
            "src/shop/cart.py",
            "def total(items):\n"
            "<<<<<<< HEAD  # expect\n"
            "    return sum(item.price for item in items)\n"
            "=======  # expect\n"
            "    return round(sum(item.price for item in items), 2)\n"
            ">>>>>>> feature/rounding  # expect\n",
            old="def total(items):\n    return sum(item.price for item in items)\n",
            note="An unresolved merge left both versions in a Python module.",
        ),
        bad(
            "README.md",
            "# Setup\n"
            "\n"
            "<<<<<<< HEAD <!-- expect -->\n"
            "Install with pip.\n"
            "======= <!-- expect -->\n"
            "Install with uv.\n"
            ">>>>>>> main <!-- expect -->\n",
            old="# Setup\n\nInstall with pip.\n",
            note="Markers outside a fenced code block in Markdown are real conflicts.",
        ),
        bad(
            "internal/limits/limits.go",
            "package limits\n"
            "\n"
            "<<<<<<< ours  // expect\n"
            "const Max = 10\n"
            "||||||| base  // expect\n"
            "const Max = 5\n"
            "=======  // expect\n"
            "const Max = 20\n"
            ">>>>>>> theirs  // expect\n",
            note="diff3-style conflicts also carry a ||||||| base marker.",
        ),
        good(
            "docs/merging.md",
            "## Resolving conflicts\n"
            "\n"
            "Git marks both versions of a conflicting hunk:\n"
            "\n"
            "```text\n"
            "<<<<<<< HEAD\n"
            "ours\n"
            "=======\n"
            "theirs\n"
            ">>>>>>> branch\n"
            "```\n",
            note="Markers inside a Markdown fenced code block are documentation.",
        ),
        good(
            "CHANGES.md",
            "Release notes\n=======\n\nThe parser accepts trailing commas.\n",
            note="A lone ======= is a heading underline when no other marker is present.",
        ),
        good(
            "tests/test_merge.py",
            'CONFLICTED = """\\\n'
            "<<<<<<< HEAD\n"
            "a = 1\n"
            "=======\n"
            "a = 2\n"
            ">>>>>>> other\n"
            '"""\n'
            "\n"
            "\n"
            "def test_detects_conflict(detector):\n"
            "    assert detector.has_conflict(CONFLICTED)\n",
            note="Markers inside a string literal are test data.",
        ),
        good(
            "notes.txt",
            "<<<<<<< HEAD\nkept as is\n>>>>>>> old\nnew line\n",
            old="<<<<<<< HEAD\nkept as is\n>>>>>>> old\n",
            note="Only changed lines are reported; existing markers are not re-reported.",
        ),
    ],
}
