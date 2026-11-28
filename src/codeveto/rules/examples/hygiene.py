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
        bad(
            "tests/test_merge.py",
            'CONFLICTED = """\\\n'
            "<<<<<<< HEAD  # expect\n"
            "a = 1\n"
            "=======  # expect\n"
            "a = 2\n"
            ">>>>>>> other  # expect\n"
            '"""\n',
            note="The rule cannot tell a fixture from a real conflict: ignore fixture paths in "
            "the trusted config instead.",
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
            note="A lone ======= is a heading underline.",
        ),
        good(
            "docs/thread.txt",
            ">>>>>>> On Tuesday, Ana wrote:\n>>>>>>> Ship it.\n",
            note="A deeply nested mail quote is not a conflict block.",
        ),
        good(
            "docs/git.rst",
            "Merging\n=======\n\nExample::\n\n    <<<<<<< HEAD\n    ours\n    =======\n"
            "    theirs\n    >>>>>>> branch\n",
            note="Indented markers (a literal block, a YAML block scalar) are examples.",
        ),
        good(
            "notes.txt",
            "<<<<<<< HEAD\nkept as is\n=======\nalso kept\n>>>>>>> old\nnew line\n",
            old="<<<<<<< HEAD\nkept as is\n=======\nalso kept\n>>>>>>> old\n",
            note="An existing conflict block whose markers did not change is not re-reported.",
        ),
    ],
}
