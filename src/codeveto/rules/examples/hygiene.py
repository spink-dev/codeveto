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


# --- The 0.2.0 languages -----------------------------------------------------------------

_BLANKET = [
    (
        bad(
            "src/main/java/shop/Legacy.java",
            '@SuppressWarnings("all")  // expect\n'
            "class Legacy {\n  List items = new ArrayList();\n}\n",
        ),
        good(
            "src/main/java/shop/Legacy.java",
            '@SuppressWarnings({"rawtypes", "unchecked"})\n'
            "class Legacy {\n  List items = new ArrayList();\n}\n",
        ),
    ),
    (
        bad(
            "src/main/kotlin/shop/Legacy.kt",
            '@file:Suppress("warnings")  // expect\n\npackage shop\n\nval items = listOf(1)\n',
        ),
        good(
            "src/main/kotlin/shop/Legacy.kt",
            '@file:Suppress("UNCHECKED_CAST")\n\npackage shop\n\nval items = listOf(1)\n',
        ),
    ),
    (
        bad(
            "src/ring.c",
            "static int ring_next(int i) { return (i + 1) % SIZE; }  // NOLINT  // expect\n",
            note="clang-tidy's NOLINT without checks silences every check on the line.",
        ),
        good(
            "src/ring.c",
            "static int ring_next(int i) { return (i + 1) % SIZE; }  "
            "// NOLINT(readability-magic-numbers)\n",
        ),
    ),
    (
        bad(
            "src/ring.cc",
            "#pragma clang diagnostic push\n"
            '#pragma clang diagnostic ignored "-Weverything"  // expect\n'
            '#include "legacy.h"\n'
            "#pragma clang diagnostic pop\n",
        ),
        good(
            "src/ring.cc",
            "#pragma clang diagnostic push\n"
            '#pragma clang diagnostic ignored "-Wdeprecated-declarations"\n'
            '#include "legacy.h"\n'
            "#pragma clang diagnostic pop\n",
        ),
    ),
    (
        bad(
            "Sources/Ring.m",
            "// NOLINTNEXTLINE  // expect\n"
            "static NSInteger RingNext(NSInteger i) { return (i + 1) % 8; }\n",
        ),
        good(
            "Sources/Ring.m",
            "// NOLINTNEXTLINE(readability-magic-numbers)\n"
            "static NSInteger RingNext(NSInteger i) { return (i + 1) % 8; }\n",
        ),
    ),
    (
        bad(
            "src/Shop/Legacy.cs",
            "#pragma warning disable  // expect\n"
            "public class Legacy { public int unused; }\n"
            "#pragma warning restore\n",
        ),
        good(
            "src/Shop/Legacy.cs",
            "#pragma warning disable CS0649 // set by the serializer\n"
            "public class Legacy { public int unused; }\n"
            "#pragma warning restore CS0649\n",
        ),
    ),
    (
        bad(
            "src/main/scala/shop/Legacy.scala",
            "@nowarn  // expect\nobject Legacy {\n  val items = List(1)\n}\n",
        ),
        good(
            "src/main/scala/shop/Legacy.scala",
            '@nowarn("cat=deprecation")\nobject Legacy {\n  val items = List(1)\n}\n',
        ),
    ),
    (
        bad(
            "src/main/groovy/shop/Legacy.groovy",
            "// codenarc-disable  // expect\nclass Legacy {\n  def items = [1]\n}\n",
        ),
        good(
            "src/main/groovy/shop/Legacy.groovy",
            "// codenarc-disable UnusedVariable\nclass Legacy {\n  def items = [1]\n}\n",
        ),
    ),
    (
        bad(
            "Sources/Shop/Legacy.swift",
            "// swiftlint:disable all  // expect\nstruct Legacy {\n    let items = [1]\n}\n",
        ),
        good(
            "Sources/Shop/Legacy.swift",
            "// swiftlint:disable:next identifier_name\nstruct Legacy {\n    let x = [1]\n}\n",
        ),
    ),
    (
        bad(
            "lib/legacy.dart",
            "// ignore_for_file: type=lint  // expect\n\nvar items = [1];\n",
        ),
        good(
            "lib/legacy.dart",
            "// ignore_for_file: avoid_print\n\nvoid main() => print([1]);\n",
        ),
    ),
    (
        bad(
            "src/Legacy.php",
            "<?php\n\n// phpcs:ignoreFile  // expect\n\nfunction legacy() { return 1; }\n",
        ),
        good(
            "src/Legacy.php",
            "<?php\n\n"
            "// phpcs:ignore Squiz.Functions.GlobalFunction -- kept for the old API\n"
            "function legacy() { return 1; }\n",
        ),
    ),
    (
        bad(
            "lib/legacy.rb",
            "# rubocop:disable all  # expect\ndef legacy\n  1\nend\n",
        ),
        good(
            "lib/legacy.rb",
            "# rubocop:disable Naming/MethodName\ndef Legacy\n  1\nend\n"
            "# rubocop:enable Naming/MethodName\n",
        ),
    ),
    (
        bad(
            "lib/Legacy.pm",
            "package Legacy;\n\nno strict 'refs';  ## no critic  # expect\n\n1;\n",
            note="Perl::Critic's ## no critic without a policy list silences every policy.",
        ),
        good(
            "lib/Legacy.pm",
            "package Legacy;\n\nno strict 'refs';  ## no critic (ProhibitNoStrict)\n\n1;\n",
        ),
    ),
    (
        bad(
            "src/legacy.lua",
            "local unused = 1  -- luacheck: ignore  -- expect\nreturn {}\n",
        ),
        good(
            "src/legacy.lua",
            "local unused = 1  -- luacheck: ignore 211\nreturn {}\n",
        ),
    ),
    (
        bad(
            "R/legacy.R",
            "legacy_Value <- function() 1  # nolint  # expect\n",
        ),
        good(
            "R/legacy.R",
            "legacy_Value <- function() 1  # nolint: object_name_linter.\n",
        ),
    ),
    (
        bad(
            "lib/legacy.ex",
            "defmodule Legacy do\n"
            "  # credo:disable-for-next-line  # expect\n"
            "  def run, do: IO.inspect(1)\n"
            "end\n",
        ),
        good(
            "lib/legacy.ex",
            "defmodule Legacy do\n"
            "  # credo:disable-for-next-line Credo.Check.Warning.IoInspect\n"
            "  def run, do: IO.inspect(1)\n"
            "end\n",
        ),
    ),
]

_WEAKENED_GOOD_OLD_CSPROJ = (
    '<Project Sdk="Microsoft.NET.Sdk">\n'
    "  <PropertyGroup>\n"
    "    <TargetFramework>net8.0</TargetFramework>\n"
    "    <Nullable>enable</Nullable>\n"
    "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n"
    "    <NoWarn>$(NoWarn);CS1591</NoWarn>\n"
    "  </PropertyGroup>\n"
    "</Project>\n"
)
_CMAKE_OLD = (
    "cmake_minimum_required(VERSION 3.20)\n"
    "project(shop C)\n"
    "add_library(shop src/cart.c)\n"
    "target_compile_options(shop PRIVATE -Wall -Wextra -Werror)\n"
)
_PHPSTAN_OLD = "parameters:\n    level: 8\n    paths:\n        - src\n"
_RUBOCOP_OLD = (
    "AllCops:\n  NewCops: enable\n\nStyle/StringLiterals:\n  EnforcedStyle: double_quotes\n"
)
_DART_OLD = (
    "include: package:lints/recommended.yaml\n\n"
    "analyzer:\n"
    "  language:\n"
    "    strict-casts: true\n\n"
    "linter:\n"
    "  rules:\n"
    "    avoid_print: true\n"
)

_WEAKENED = [
    bad(
        "src/Shop/Shop.csproj",
        _WEAKENED_GOOD_OLD_CSPROJ.replace(
            "<TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n",
            "<TreatWarningsAsErrors>false</TreatWarningsAsErrors>  <!-- expect -->\n",
        ),
        old=_WEAKENED_GOOD_OLD_CSPROJ,
        note="Warnings no longer fail the build.",
    ),
    bad(
        "src/Shop/Shop.csproj",
        _WEAKENED_GOOD_OLD_CSPROJ.replace(
            "<NoWarn>$(NoWarn);CS1591</NoWarn>\n",
            "<NoWarn>$(NoWarn);CS1591;CS8618</NoWarn>  <!-- expect -->\n",
        ),
        old=_WEAKENED_GOOD_OLD_CSPROJ,
        note="A new code in NoWarn silences it for the whole project.",
    ),
    bad(
        "CMakeLists.txt",
        _CMAKE_OLD.replace(" -Werror)", ")"),
        old=_CMAKE_OLD.replace("-Werror)", "-Werror)  # expect"),
        note="-Werror dropped from the compile options.",
    ),
    bad(
        "build.gradle.kts",
        "kotlin {\n  compilerOptions {\n    allWarningsAsErrors = false  // expect\n  }\n}\n",
        old="kotlin {\n  compilerOptions {\n    allWarningsAsErrors = true\n  }\n}\n",
    ),
    bad(
        "phpstan.neon.dist",
        _PHPSTAN_OLD.replace("level: 8", "level: 5  # expect"),
        old=_PHPSTAN_OLD,
    ),
    bad(
        "psalm.xml",
        '<?xml version="1.0"?>\n<psalm errorLevel="4">  <!-- expect -->\n</psalm>\n',
        old='<?xml version="1.0"?>\n<psalm errorLevel="2">\n</psalm>\n',
        note="A higher Psalm errorLevel reports less.",
    ),
    bad(
        ".rubocop.yml",
        _RUBOCOP_OLD + "\nMetrics/MethodLength:  # expect\n  Enabled: false\n",
        old=_RUBOCOP_OLD,
    ),
    bad(
        ".swiftlint.yml",
        "disabled_rules:\n  - todo\n  - force_cast  # expect\n",
        old="disabled_rules:\n  - todo\n",
    ),
    bad(
        "analysis_options.yaml",
        _DART_OLD.replace("strict-casts: true", "strict-casts: false  # expect"),
        old=_DART_OLD,
    ),
    good(
        "src/Shop/Shop.csproj",
        _WEAKENED_GOOD_OLD_CSPROJ.replace(
            "<NoWarn>$(NoWarn);CS1591</NoWarn>\n", "<NoWarn>$(NoWarn)</NoWarn>\n"
        ),
        old=_WEAKENED_GOOD_OLD_CSPROJ,
        note="A NoWarn code removed tightens the build.",
    ),
    good(
        "CMakeLists.txt",
        _CMAKE_OLD.replace("-Wextra -Werror)", "-Wextra -Wpedantic -Werror)")
        + "# -Wno-error was needed for the old compiler\n",
        old=_CMAKE_OLD,
        note="A flag added and a comment that mentions -Wno-error.",
    ),
    good(
        "phpstan.neon",
        _PHPSTAN_OLD.replace("level: 8", "level: max"),
        old=_PHPSTAN_OLD,
    ),
    good(
        ".rubocop.yml",
        _RUBOCOP_OLD + "\nMetrics/MethodLength:\n  Max: 20\n",
        old=_RUBOCOP_OLD,
        note="Configuring a cop is not disabling it.",
    ),
    good(
        "analysis_options.yaml",
        _DART_OLD.replace("avoid_print: true", "avoid_print: true\n    prefer_const: true"),
        old=_DART_OLD,
    ),
]

_COMMENTED = [
    (
        bad(
            "src/cart.c",
            "int cart_total(const int *items, int n) {\n"
            "    int total = 0;\n"
            "    // for (int i = 0; i < n; i++) {  // expect\n"
            "    //     total += items[i];\n"
            "    // }\n"
            "    return total;\n"
            "}\n",
        ),
        good(
            "src/cart.c",
            "int cart_total(const int *items, int n) {\n"
            "    // Sum the items; the caller has already\n"
            "    // checked that n is not negative and that\n"
            "    // the array holds at least n items.\n"
            "    int total = 0;\n"
            "    for (int i = 0; i < n; i++) total += items[i];\n"
            "    return total;\n"
            "}\n",
        ),
    ),
    (
        bad(
            "src/Shop/Cart.cs",
            "public class Cart\n{\n"
            "    // public int Total()  // expect\n"
            "    // {\n"
            "    //     return items.Sum();\n"
            "    // }\n"
            "}\n",
        ),
        good(
            "src/Shop/Cart.cs",
            "public class Cart\n{\n"
            "    /// <example>\n"
            "    /// var total = cart.Total();\n"
            "    /// </example>\n"
            "    public int Total() => items.Sum();\n"
            "}\n",
        ),
    ),
    (
        bad(
            "src/Cart.php",
            "<?php\n\n"
            "function total(array $items): int\n{\n"
            "    # foreach ($items as $item) {  // expect\n"
            "    #     $total += $item;\n"
            "    # }\n"
            "    return array_sum($items);\n"
            "}\n",
        ),
        good(
            "src/Cart.php",
            "<?php\n\n"
            "// Totals are kept in cents: a float would lose\n"
            "// precision on large orders, and the payment\n"
            "// provider expects whole numbers anyway.\n"
            "function total(array $items): int\n{\n    return array_sum($items);\n}\n",
        ),
    ),
    (
        bad(
            "main.tf",
            'resource "aws_s3_bucket" "logs" {\n  bucket = "shop-logs"\n}\n\n'
            '# resource "aws_s3_bucket" "backup" {  # expect\n'
            '#   bucket = "shop-backup"\n'
            "# }\n",
        ),
        good(
            "main.tf",
            "# Logs are kept for 90 days; the lifecycle rule\n"
            "# lives in the logging module so that every\n"
            "# environment gets the same retention.\n"
            'resource "aws_s3_bucket" "logs" {\n  bucket = "shop-logs"\n}\n',
        ),
    ),
    (
        bad(
            "lib/cart.rb",
            "class Cart\n  # def total  # expect\n  #   items.sum(&:price)\n  # end\nend\n",
        ),
        good(
            "lib/cart.rb",
            "class Cart\n"
            "  # Sums the prices.\n"
            "  #\n"
            "  #   cart = Cart.new\n"
            "  #   total = cart.total\n"
            "  #   puts(total)\n"
            "  def total = items.sum(&:price)\n"
            "end\n",
            note="An rdoc example indented under prose is documentation.",
        ),
    ),
    (
        bad(
            "src/cart.lua",
            "local M = {}\n"
            "-- function M.total(items)  -- expect\n"
            "--   local sum = 0\n"
            "--   return sum\n"
            "-- end\n"
            "return M\n",
        ),
        good(
            "src/cart.lua",
            "local M = {}\n"
            "--- Sum the prices.\n"
            "--- @param items table\n"
            "--- @return number\n"
            "function M.total(items) return 0 end\n"
            "return M\n",
        ),
    ),
    (
        bad(
            "R/cart.R",
            "# total <- function(items) {  # expect\n"
            "#   sum(items)\n"
            "# }\n"
            "total <- function(items) sum(items, na.rm = TRUE)\n",
        ),
        good(
            "R/cart.R",
            "#' Sum the prices\n"
            "#' @param items numeric vector\n"
            "#' @examples total(c(1, 2))\n"
            "total <- function(items) sum(items, na.rm = TRUE)\n",
        ),
    ),
    (
        bad(
            "lib/cart.ex",
            "defmodule Cart do\n"
            "  # def total(items) do  # expect\n"
            "  #   Enum.sum(items)\n"
            "  # end\n"
            "end\n",
        ),
        good(
            "lib/cart.ex",
            "defmodule Cart do\n"
            "  # Totals are integers in cents, so that\n"
            "  # rounding never drifts between the cart\n"
            "  # and the invoice.\n"
            "  def total(items), do: Enum.sum(items)\n"
            "end\n",
        ),
    ),
    (
        bad(
            "src/Cart.ps1",
            "function Get-Total($Items) {\n"
            "    # $total = 0  # expect\n"
            "    # foreach ($item in $Items) { $total += $item }\n"
            "    # Write-Output $total\n"
            "    ($Items | Measure-Object -Sum).Sum\n"
            "}\n",
        ),
        good(
            "src/Cart.ps1",
            "function Get-Total($Items) {\n"
            "    # .SYNOPSIS\n"
            "    # Sums the prices.\n"
            "    # .EXAMPLE\n"
            "    ($Items | Measure-Object -Sum).Sum\n"
            "}\n",
        ),
    ),
    (
        bad(
            "lib/Cart.pm",
            "package Cart;\n\n"
            "# sub total {  # expect\n"
            "#   my ($self) = @_;\n"
            "#   return sum @{ $self->{items} };\n"
            "# }\n\n1;\n",
        ),
        good(
            "lib/Cart.pm",
            "package Cart;\n\n"
            "## Totals are kept in cents.\n"
            "## my $total = 0;\n"
            "## return $total;\n\n1;\n",
            note="A ## comment block is a Perl banner, not code.",
        ),
    ),
    (
        bad(
            "lib/cart.dart",
            "int total(List<int> items) {\n"
            "  // var sum = 0;  // expect\n"
            "  // for (final item in items) sum += item;\n"
            "  // return sum;\n"
            "  return items.fold(0, (a, b) => a + b);\n"
            "}\n",
        ),
        good(
            "lib/cart.dart",
            "/// Sums the items.\n"
            "///\n"
            "/// ```dart\n"
            "/// total([1, 2]);\n"
            "/// ```\n"
            "int total(List<int> items) => items.fold(0, (a, b) => a + b);\n",
        ),
    ),
]

for _bad, _good in _BLANKET:
    EXAMPLES["hygiene/blanket-suppression"].extend((_bad, _good))
EXAMPLES["hygiene/quality-gate-weakened"].extend(_WEAKENED)
for _bad, _good in _COMMENTED:
    EXAMPLES["hygiene/commented-out-code"].extend((_bad, _good))
