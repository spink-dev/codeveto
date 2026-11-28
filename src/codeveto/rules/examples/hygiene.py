"""Examples for the hygiene pack."""

from codeveto.rules.base import Change, Example, bad, good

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
    "hygiene/nul-in-source": [
        bad(
            "src/app/codec.py",
            'MAGIC = b"PK"\nSEP = "a\x00b"  # expect\n',
            old='MAGIC = b"PK"\n',
            note="A raw NUL character, not the escape sequence, in a Python string.",
        ),
        bad(
            "scripts/setup.sh",
            "#!/bin/sh\necho ready\x00  # expect\n",
            note="A shebang keeps the file text even with a NUL byte.",
        ),
        good("src/app/codec.py", 'SEP = "a\\x00b"\n', note="The escape sequence is fine."),
        good("src/app/codec.go", 'package codec\n\nconst Sep = "\\x00"\n'),
    ],
    "hygiene/debug-artifact": [
        Example(
            kind="bad",
            files={"core.48213": Change(new="", binary=True, size=4096)},
            expect=(("core.48213", None, "new"),),
            note="A core dump holds the memory of the crashed process.",
        ),
        bad(
            "npm-debug.log",
            "0 info it worked if it ends with ok\n",
            expect=[("npm-debug.log", None, "new")],
        ),
        bad(
            "src/app/models.py.orig",
            "class Order:\n    pass\n",
            expect=[("src/app/models.py.orig", None, "new")],
            note="A leftover of a merge tool or patch.",
        ),
        Example(
            kind="bad",
            files={"heap/app.heapsnapshot": Change(new='{"snapshot": {}}\n')},
            expect=(("heap/app.heapsnapshot", None, "new"),),
        ),
        good("bin/core", '#!/bin/sh\nexec python -m app.core "$@"\n', note="A script named core."),
        good(
            "third-party/crates/itoa-1.0.19/Cargo.toml.orig",
            '[package]\nname = "itoa"\nversion = "1.0.19"\n',
            note="The original manifest cargo package ships in every crate.",
        ),
        good(
            "tests/fixtures/conflict.rej",
            "--- a/x\n+++ b/x\n",
            note="Patch tools keep .rej fixtures in their tests.",
        ),
        good("src/app/core.py", "def main():\n    return 0\n"),
    ],
    "hygiene/symlink-escapes-repo": [
        Example(
            kind="bad",
            files={"config/credentials": Change(new="/home/ci/.aws/credentials", mode="120000")},
            expect=(("config/credentials", None, "new"),),
            note="An absolute target reads from outside the checkout.",
        ),
        Example(
            kind="bad",
            files={"docs/shared": Change(new="../../shared/docs", mode="120000")},
            expect=(("docs/shared", None, "new"),),
            note="Two levels up from docs/ is above the repository root.",
        ),
        Example(
            kind="good",
            files={"docs/README.md": Change(new="../README.md", mode="120000")},
            note="One level up from docs/ is the repository root.",
        ),
        Example(
            kind="good",
            files={"web/assets/logo.svg": Change(new="./../../brand/logo.svg", mode="120000")},
        ),
    ],
    "hygiene/symlink-added": [
        Example(
            kind="bad",
            files={"docs/README.md": Change(new="../README.md", mode="120000")},
            expect=(("docs/README.md", None, "new"),),
            note="A warning: a link under a documentation name.",
        ),
        Example(
            kind="bad",
            files={"bin/tool": Change(new="../scripts/tool.sh", mode="120000")},
            expect=(("bin/tool", None, "new"),),
            note="A warning: the name has no code language.",
        ),
        Example(
            kind="bad",
            files={"conftest.py": Change(new="docs/notes.txt", mode="120000")},
            expect=(("conftest.py", None, "new"),),
            note=(
                "An error: pytest imports conftest.py, so the target's text runs as Python, "
                "though it was only ever reviewed as a text file."
            ),
        ),
        Example(
            kind="bad",
            files={
                ".github/workflows/release.yml": Change(new="../../ci/release.yml", mode="120000")
            },
            expect=((".github/workflows/release.yml", None, "new"),),
            note="An error: a workflow whose steps live in a file reviewed as something else.",
        ),
        Example(
            kind="bad",
            files={
                "lib/tasks/deploy.rake": Change(
                    old="../../docs/deploy.txt",
                    new="../../docs/deploy.txt",
                    old_path="docs/deploy-link",
                    mode="120000",
                )
            },
            expect=(("lib/tasks/deploy.rake", None, "new"),),
            note="An error: a harmless link renamed to a Rake task counts as added there.",
        ),
        Example(
            kind="good",
            files={
                "docs/guide/README.md": Change(
                    old="../README.md", new="../README.md", old_path="docs/README.md", mode="120000"
                )
            },
            note="Moving a link that keeps a harmless name.",
        ),
        Example(
            kind="good",
            files={
                "docs/README.md": Change(old="../README.md", new="../README.rst", mode="120000")
            },
            note="Retargeting an existing link under a harmless name is not adding one.",
        ),
        Example(
            kind="bad",
            files={
                "conftest.py": Change(
                    old="tests/fixtures/conftest_base.py", new="docs/notes.txt", mode="120000"
                )
            },
            expect=(("conftest.py", None, "new"),),
            note=(
                "An error: retargeting a link named as code changes what runs there as much "
                "as adding it would."
            ),
        ),
        Example(
            kind="good",
            files={"docs/README.md": Change(old="../README.md", mode="120000")},
            note="Removing a link.",
        ),
    ],
    "hygiene/large-file": [
        Example(
            kind="bad",
            files={"data/cities.csv": Change(new="name,country\nZurich,CH\n", size=900 * 1024)},
            expect=(("data/cities.csv", None, "new"),),
        ),
        Example(
            kind="bad",
            files={
                "src/app/fixtures.py": Change(
                    old="ROWS = []\n", new="ROWS = [1, 2, 3]\n", size=600 * 1024
                )
            },
            expect=(("src/app/fixtures.py", 1, "new"),),
            note="A file that grows past 512 KiB.",
        ),
        Example(
            kind="good",
            files={"package-lock.json": Change(new='{"lockfileVersion": 3}\n', size=2048 * 1024)},
            note="Lockfiles are large by nature.",
        ),
        Example(
            kind="good",
            files={"data/cities.csv": Change(new="name,country\nZurich,CH\n", size=500 * 1024)},
        ),
    ],
    "hygiene/blanket-suppression": [
        bad(
            "src/app/views.py",
            "from app.models import *  # noqa  # expect\n",
            note="A bare noqa silences every check on the line.",
        ),
        bad(
            "src/app/client.py",
            "value = payload.get('id')  # type: ignore  # expect\n",
        ),
        bad("web/src/legacy.ts", "// @ts-nocheck  // expect\nexport const x = 1;\n"),
        bad("web/src/legacy.js", "/* eslint-disable */  // expect\nexport const x = 1;\n"),
        bad(
            "internal/run/run.go",
            "package run\n\nfunc Run() {\n\tdefer f.Close() //nolint  // expect\n}\n",
        ),
        bad("src/lib.rs", "#![allow(warnings)]  // expect\npub fn f() {}\n"),
        good(
            "src/app/views.py",
            "from app.models import *  # noqa: F403\n"
            "value = payload.get('id')  # type: ignore[union-attr]\n",
        ),
        good(
            "web/src/legacy.js",
            "// eslint-disable-next-line no-console\nconsole.log('ready');\n",
        ),
        good(
            "internal/run/run.go",
            "package run\n\nfunc Run() {\n\tdefer f.Close() //nolint:errcheck\n}\n",
        ),
        good(
            "src/app/docs.py",
            "# Never write a bare noqa comment in this module.\nVALUE = 1\n",
            note="A comment that only mentions noqa.",
        ),
    ],
    "hygiene/quality-gate-weakened": [
        bad(
            "tsconfig.json",
            '{\n  "compilerOptions": {\n    "strict": false  // expect\n  }\n}\n',
            old='{\n  "compilerOptions": {\n    "strict": true\n  }\n}\n',
        ),
        bad(
            "pyproject.toml",
            '[tool.ruff.lint]\nselect = ["E", "F"]\nignore = ["E501", "F401"]  # expect\n',
            old='[tool.ruff.lint]\nselect = ["E", "F"]\nignore = ["E501"]\n',
        ),
        bad(
            ".eslintrc.json",
            '{\n  "rules": {\n    "eqeqeq": "error",\n    "no-console": "off"  // expect\n  }\n}\n',
            old='{\n  "rules": {\n    "eqeqeq": "error"\n  }\n}\n',
        ),
        bad(
            "eslint.config.js",
            "export default [\n  {\n    rules: {\n"
            "      'no-unused-vars': 'off',  // expect\n    },\n  },\n];\n",
            old="export default [\n  {\n    rules: {\n    },\n  },\n];\n",
        ),
        bad(
            "mypy.ini",
            "[mypy]\nstrict = True\n\n[mypy-app.legacy.*]\nignore_errors = True  # expect\n",
            old="[mypy]\nstrict = True\n",
        ),
        good(
            "tsconfig.json",
            '{\n  "compilerOptions": {\n    "strict": true,\n    "target": "es2022"\n  }\n}\n',
            old='{\n  "compilerOptions": {\n    "strict": true\n  }\n}\n',
        ),
        good(
            "pyproject.toml",
            '[tool.ruff.lint]\nselect = ["E", "F", "B"]\nignore = ["E501"]\n',
            old='[tool.ruff.lint]\nselect = ["E", "F"]\nignore = ["E501"]\n',
            note="Selecting more rules tightens the gate.",
        ),
        good(
            ".eslintrc.json",
            '{\n  "rules": {\n    "no-console": "error"\n  }\n}\n',
            old='{\n  "rules": {\n    "no-console": "off"\n  }\n}\n',
            note="Turning a rule on is the opposite of weakening.",
        ),
    ],
    "hygiene/generated-file-edited": [
        bad(
            "dist/app.js",
            "export const version = '1.2.1';  // expect\n",
            old="export const version = '1.2.0';\n",
            note="A hand edit to a build output.",
        ),
        bad(
            "internal/api/types.go",
            "// Code generated by apigen. DO NOT EDIT.  // expect\n\npackage api\n",
            old="package api\n",
        ),
        good(
            "dist/app.js",
            "export const version = '1.2.0';\n",
            note="Adding a build output is not editing one.",
        ),
        good(
            "internal/api/types.go",
            "// Code generated by apigen. DO NOT EDIT.\n\npackage api\n\ntype ID string\n",
            old="// Code generated by apigen. DO NOT EDIT.\n\npackage api\n",
            note="The marker was already there.",
        ),
        good(
            "src/app/gen.py",
            'MARKER = "@generated"\n',
            note="The marker in a string is data, not a marker.",
        ),
    ],
    "hygiene/minified-file": [
        bad(
            "static/vendor.min.js",
            "!function(e){return e}(window);\n",
            expect=[("static/vendor.min.js", None, "new")],
        ),
        bad(
            "src/widget.js",
            "var a=" + "f(1),g(2),h(3);" * 200 + "\n",
            expect=[("src/widget.js", None, "new")],
            note="Minified JavaScript under an ordinary name.",
        ),
        good("src/widget.js", "export function widget() {\n  return 1;\n}\n"),
        good(
            "src/data.js",
            "export const WORDS = [" + "'alpha', 'beta', " * 150 + "];\n",
            note="A long line of readable code is not minified.",
        ),
    ],
    "hygiene/binary-file": [
        Example(
            kind="bad",
            files={"tools/protoc": Change(new="", binary=True, mode="100755", size=1 << 20)},
            expect=(("tools/protoc", None, "new"),),
            note="An executable binary (error).",
        ),
        Example(
            kind="bad",
            files={"lib/libfast.so": Change(new="", binary=True, size=1 << 16)},
            expect=(("lib/libfast.so", None, "new"),),
            note="A native library (error).",
        ),
        Example(
            kind="bad",
            files={"vendor/plugin.jar": Change(new="", binary=True, size=1 << 16)},
            expect=(("vendor/plugin.jar", None, "new"),),
            note="An archive (warning).",
        ),
        Example(
            kind="bad",
            files={"assets/font.woff2": Change(new="", binary=True, size=1 << 12)},
            expect=(("assets/font.woff2", None, "new"),),
            note="Any other binary (note).",
        ),
        Example(
            kind="good",
            files={"lib/libold.so": Change(old="", binary=True)},
            note="Deleting a binary.",
        ),
        Example(
            kind="good",
            files={
                "lib/libfast.so": Change(old="x", new="x", old_path="bin/libfast.so", binary=True)
            },
            note="A pure rename keeps the same content.",
        ),
    ],
    "hygiene/todo-added": [
        bad(
            "src/app/cart.py",
            "def total(items):\n    # TODO: apply discounts  # expect\n    return 0\n",
        ),
        bad("web/src/cart.ts", "export const x = 1; // FIXME rounding  // expect\n"),
        good("src/app/cart.py", 'TODO_LIST = "todo"\nlabel = "TODO"\n', note="Strings are data."),
        good(
            "src/app/phone.py",
            "# Format: XXX-XXXX\nPATTERN = r'\\d{3}-\\d{4}'\n",
            note="A placeholder pattern is not a TODO.",
        ),
    ],
    "hygiene/commented-out-code": [
        bad(
            "src/app/cart.py",
            "def total(items):\n"
            "    # discount = compute_discount(items)  # expect\n"
            "    # if discount:\n"
            "    #     return sum(items) - discount\n"
            "    return sum(items)\n",
        ),
        bad(
            "web/src/cart.ts",
            "export function total(items: number[]): number {\n"
            "  // const discount = computeDiscount(items);  // expect\n"
            "  // if (discount > 0) {\n"
            "  //   return sum(items) - discount;\n"
            "  // }\n"
            "  return sum(items);\n"
            "}\n",
        ),
        good(
            "src/app/cart.py",
            "def total(items):\n"
            "    # Sum the item prices. Discounts are applied later,\n"
            "    # by the checkout service, so they are not part of\n"
            "    # this total.\n"
            "    return sum(items)\n",
            note="Prose comments.",
        ),
        good(
            "src/lib.rs",
            "/// Adds one.\n///\n/// ```\n/// let x = add_one(1);\n/// assert_eq!(x, 2);\n/// ```\n"
            "pub fn add_one(x: i32) -> i32 {\n    x + 1\n}\n",
            note="Doc comment examples are documentation.",
        ),
        good(
            "src/app/notes.py",
            "# Steps:\n# Parse input\n# Validate fields\n# Save record\nVALUE = 1\n",
        ),
    ],
    "hygiene/executable-bit": [
        Example(
            kind="bad",
            files={
                "config/app.yaml": Change(old="port: 8080\n", new="port: 8080\n", mode="100755")
            },
            expect=(("config/app.yaml", None, "new"),),
        ),
        Example(
            kind="bad",
            files={"README.md": Change(old="# Shop\n", new="# Shop\n", mode="100755")},
            expect=(("README.md", None, "new"),),
        ),
        Example(
            kind="good",
            files={
                "scripts/release": Change(
                    old="#!/bin/sh\necho\n", new="#!/bin/sh\necho\n", mode="100755"
                )
            },
            note="A script with a shebang.",
        ),
        Example(
            kind="good",
            files={
                "scripts/build.sh": Change(old="echo build\n", new="echo build\n", mode="100755")
            },
            note="A shell script by extension.",
        ),
    ],
}
