from __future__ import annotations

import pytest

from codeveto.languages import (
    CODE_LANGUAGES,
    CONFIG_LANGUAGES,
    FILE_CLASSES,
    LANGUAGES,
    FileInfo,
    classify,
    language_of,
    shebang_language,
)
from codeveto.languages import (
    test_regions as find_test_regions,
)


def test_language_ids_are_the_frozen_set() -> None:
    assert LANGUAGES == (
        "python",
        "javascript",
        "typescript",
        "go",
        "rust",
        "java",
        "kotlin",
        "shell",
        "dockerfile",
        "sql",
        "yaml",
        "json",
        "jsonc",
        "toml",
        "markdown",
        "text",
    )
    assert CODE_LANGUAGES | CONFIG_LANGUAGES | {"markdown", "text"} == set(LANGUAGES)
    assert not CODE_LANGUAGES & CONFIG_LANGUAGES


# --- Languages ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("a.py", "python"),
        ("a.pyi", "python"),
        ("a.pyw", "python"),
        ("a.js", "javascript"),
        ("a.mjs", "javascript"),
        ("a.cjs", "javascript"),
        ("a.jsx", "javascript"),
        ("a.ts", "typescript"),
        ("a.d.ts", "typescript"),
        ("a.mts", "typescript"),
        ("a.cts", "typescript"),
        ("a.tsx", "typescript"),
        ("a.go", "go"),
        ("a.rs", "rust"),
        ("A.java", "java"),
        ("a.kt", "kotlin"),
        ("build.gradle.kts", "kotlin"),
        ("a.sh", "shell"),
        ("a.bash", "shell"),
        ("a.zsh", "shell"),
        ("a.ksh", "shell"),
        ("t.bats", "shell"),
        (".bashrc", "shell"),
        ("home/.zshrc", "shell"),
        ("a.sql", "sql"),
        ("a.yml", "yaml"),
        ("a.yaml", "yaml"),
        ("a.json", "json"),
        ("a.geojson", "json"),
        ("site.webmanifest", "json"),
        ("a.jsonc", "jsonc"),
        ("a.toml", "toml"),
        ("README.md", "markdown"),
        ("a.markdown", "markdown"),
        ("a.mdx", "markdown"),
        ("notes.txt", "text"),
        ("a.rst", "text"),
        ("rules.mk", "text"),
        ("LICENSE", "text"),
        (".env", "text"),
        (".gitignore", "text"),
        ("a.unknownext", "text"),
        ("A.PY", "python"),
        ("A.YML", "yaml"),
    ],
)
def test_extensions(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("Dockerfile", "dockerfile"),
        ("dockerfile", "dockerfile"),
        ("Containerfile", "dockerfile"),
        ("docker/Dockerfile.prod", "dockerfile"),
        ("Dockerfile.dev", "dockerfile"),
        ("Containerfile.alpine", "dockerfile"),
        ("api.Dockerfile", "dockerfile"),
        ("api.dockerfile", "dockerfile"),
        ("x.containerfile", "dockerfile"),
        ("Dockerfile.dockerignore", "text"),
        (".dockerignore", "text"),
        ("Makefile", "text"),
        ("makefile", "text"),
        ("GNUmakefile", "text"),
        ("Pipfile", "toml"),
        ("Pipfile.lock", "json"),
        ("Cargo.lock", "toml"),
        ("uv.lock", "toml"),
        ("poetry.lock", "toml"),
        ("composer.lock", "json"),
        ("go.mod", "text"),
        ("go.sum", "text"),
        ("Gemfile", "text"),
        ("Gemfile.lock", "text"),
        ("yarn.lock", "text"),
        ("pnpm-lock.yaml", "yaml"),
        ("package-lock.json", "json"),
    ],
)
def test_special_names(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("tsconfig.json", "jsonc"),
        ("packages/app/tsconfig.build.json", "jsonc"),
        ("jsconfig.json", "jsonc"),
        (".vscode/settings.json", "jsonc"),
        (".vscode/launch.json", "jsonc"),
        ("sub/.vscode/extensions.json", "jsonc"),
        (".devcontainer/devcontainer.json", "jsonc"),
        (".devcontainer/python/devcontainer.json", "jsonc"),
        (".devcontainer.json", "jsonc"),
        ("a.jsonc", "jsonc"),
        ("package.json", "json"),
        ("tsconfig.yaml", "yaml"),
        (".vscode/README.md", "markdown"),
        (".devcontainer/other.json", "json"),
    ],
)
def test_jsonc_files(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("first_line", "language"),
    [
        ("#!/usr/bin/env python3", "python"),
        ("#!/usr/bin/python3.12 -u", "python"),
        ("#!/usr/bin/env pypy3", "python"),
        ("#!/bin/sh", "shell"),
        ("#!/bin/bash -euo pipefail", "shell"),
        ("#!/usr/bin/env bash", "shell"),
        ("#!/usr/bin/env -S bash -e", "shell"),
        ("#!/usr/bin/env -S python3 -X dev", "python"),
        ("#!/usr/bin/env -Spython3", "python"),
        ("#!/usr/bin/env --split-string=node --flag", "javascript"),
        ("#!/usr/bin/env -i PATH=/bin VAR=1 zsh", "shell"),
        ("#!/usr/bin/env -u HOME -- node", "javascript"),
        ("#! /usr/bin/env node", "javascript"),
        ("#!/usr/bin/env nodejs", "javascript"),
        ("#!/usr/bin/env bun", "javascript"),
        ("#!/usr/bin/env -S deno run --allow-net", "typescript"),
        ("#!/usr/bin/env ts-node", "typescript"),
        ("#!/usr/bin/env tsx", "typescript"),
        ("#!/bin/dash", "shell"),
        ("#!/usr/bin/env perl", None),
        ("#!/usr/bin/env", None),
        ("#!", None),
        ("# not a shebang", None),
        ("", None),
    ],
)
def test_shebangs(first_line: str, language: str | None) -> None:
    assert shebang_language(first_line + "\nbody\n") == language


def test_shebang_after_a_byte_order_mark() -> None:
    assert shebang_language("\ufeff#!/usr/bin/env python3\n") == "python"
    assert language_of("bin/tool", text="\ufeff#!/bin/sh\necho\n") == "shell"


def test_shebang_only_for_paths_without_a_language() -> None:
    assert language_of("bin/tool", text="#!/usr/bin/env python3\n") == "python"
    assert language_of("bin/tool.js", text="#!/usr/bin/env python3\n") == "javascript"
    assert language_of("Makefile", text="#!/bin/sh\n") == "text"
    assert language_of("notes.txt", text="#!/bin/sh\n") == "text"
    assert language_of("bin/tool", text="#!/usr/bin/env ruby\n") == "text"
    assert language_of("bin/tool") == "text"


def test_executable_without_shebang_is_shell() -> None:
    assert language_of("bin/run", text="echo hi\n", executable=True) == "shell"
    assert language_of("bin/run", text="echo hi\n") == "text"
    assert language_of("bin/run.cfg", text="x\n", executable=True) == "text"
    assert language_of("bin/run", text="#!/usr/bin/env ruby\n", executable=True) == "text"
    assert language_of("bin/run", executable=True) == "text"


@pytest.mark.parametrize(
    ("text", "language"),
    [
        ('<script setup lang="ts">\nlet a = 1\n</script>\n', "typescript"),
        ("<script lang='typescript'></script>", "typescript"),
        ("<script lang=tsx></script>", "typescript"),
        ("<script>\nlet a = 1\n</script>", "javascript"),
        ('<script>a</script>\n<script setup lang="ts">b</script>', "typescript"),
        ('<!-- <script lang="ts"></script> -->\n<script>a</script>', "javascript"),
        ("<template><p>x</p></template>", "javascript"),
        ('<script type="text/x-template" lang="ts">x</script><script>a</script>', "javascript"),
        (None, "javascript"),
    ],
)
@pytest.mark.parametrize("ext", [".vue", ".svelte"])
def test_vue_and_svelte_take_the_script_language(text: str | None, language: str, ext: str) -> None:
    assert language_of("src/App" + ext, text=text) == language


# --- File classes ---------------------------------------------------------------------


def _class(path: str, **kwargs: object) -> str:
    return classify(path, **kwargs).file_class  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "path",
    [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "pkg/sub/AGENTS.md",
        ".github/copilot-instructions.md",
        ".cursorrules",
        ".cursor/rules/style.mdc",
        ".windsurfrules",
        ".clinerules",
        ".clinerules/01-style.md",
        ".mcp.json",
        ".claude/settings.json",
        ".claude/commands/x.md",
        ".codex/config.toml",
        ".vscode/settings.json",
        ".vscode/tasks.json",
        ".devcontainer/devcontainer.json",
        ".devcontainer/Dockerfile",
    ],
)
def test_agent_config(path: str) -> None:
    assert _class(path) == "agent-config"


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        (".vscode/launch.json", "config"),
        ("docs/copilot-instructions.md", "docs"),
        ("CLAUDE.md.bak", "text"),
    ],
)
def test_not_agent_config(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        (".github/workflows/ci.yml", "workflow"),
        (".github/workflows/release.yaml", "workflow"),
        (".github/workflows/sub/ci.yml", "config"),
        (".github/workflows/README.md", "docs"),
        (".forgejo/workflows/ci.yml", "workflow"),
        (".forgejo/workflows/nested/x.yaml", "config"),
        (".forgejo/workflows/README.md", "docs"),
        (".gitea/workflows/ci.yml", "workflow"),
        ("action.yml", "workflow"),
        ("action.yaml", "workflow"),
        (".github/actions/setup/action.yml", "workflow"),
        ("ci/workflows/ci.yml", "config"),
    ],
)
def test_workflows(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    "path",
    [
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "uv.lock",
        "poetry.lock",
        "Cargo.lock",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
        "web/package-lock.json",
    ],
)
def test_lockfiles(path: str) -> None:
    assert _class(path) == "lockfile"


@pytest.mark.parametrize(
    "path",
    [
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "requirements/base.txt.in",
        "Pipfile",
        "Cargo.toml",
        "go.mod",
        "Gemfile",
        "composer.json",
        "services/api/package.json",
    ],
)
def test_manifests(path: str) -> None:
    expected = "text" if path.endswith(".in") else "manifest"
    assert _class(path) == expected


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("vendor/github.com/x/y.go", "vendored"),
        ("app/vendor/lib.js", "vendored"),
        ("third_party/x.c", "vendored"),
        ("node_modules/x/index.js", "vendored"),
        ("web/node_modules/x/index.js", "vendored"),
        ("dist/app.js", "generated"),
        ("pkg/dist/x.py", "generated"),
        ("proto/a_pb2.py", "generated"),
        ("api/a.pb.go", "generated"),
        ("static/app.min.js", "minified"),
        ("node_modules/x/dist/a.min.js", "vendored"),
        ("dist/a.min.js", "generated"),
        ("src/app.min.css", "text"),
        ("vendored/x.go", "source"),
    ],
)
def test_generated_vendored_minified(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    "path",
    [
        "test_a.py",
        "pkg/test_a.py",
        "a_test.py",
        "conftest.py",
        "tests/x.py",
        "tests/fixtures/data.json",
        "pkg/tests/x.rs",
        "x_test.go",
        "a.test.ts",
        "a.test.js",
        "a.spec.tsx",
        "a.spec.rb",
        "__tests__/a.js",
        "src/__tests__/b.ts",
        "src/test/java/A.java",
        "test/a.js",
        "pkg/test/helpers.go",
        "module/src/test/kotlin/B.kt",
    ],
)
def test_test_files(path: str) -> None:
    assert _class(path) == "test"


@pytest.mark.parametrize("path", ["testing.py", "attest.py", "src/tests.py", "contest/a.js"])
def test_not_test_files(path: str) -> None:
    assert _class(path) != "test"


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("README.md", "docs"),
        ("guide.rst", "docs"),
        ("notes.txt", "docs"),
        ("docs/conf.py", "docs"),
        ("docs/index.html", "docs"),
        ("CMakeLists.txt", "docs"),
        ("a.markdown", "text"),
    ],
)
def test_docs(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("src/a.py", "source"),
        ("main.go", "source"),
        ("Dockerfile", "source"),
        ("db/schema.sql", "source"),
        ("bin/run.sh", "source"),
        ("config.yml", "config"),
        ("settings.json", "config"),
        ("tsconfig.json", "config"),
        ("ruff.toml", "config"),
        ("LICENSE", "text"),
        ("Makefile", "text"),
        (".env", "text"),
    ],
)
def test_defaults(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "cls", "why"),
    [
        ("tests/CLAUDE.md", "agent-config", "agent-config beats test"),
        ("node_modules/x/AGENTS.md", "agent-config", "agent-config beats vendored"),
        (".devcontainer/package.json", "agent-config", "agent-config beats manifest"),
        (".claude/workflows/x.yml", "agent-config", "agent-config beats everything"),
        ("tests/action.yml", "workflow", "workflow beats test"),
        ("vendor/x/action.yml", "workflow", "workflow beats vendored"),
        ("tests/fixtures/package-lock.json", "lockfile", "lockfile beats test"),
        ("node_modules/x/package.json", "manifest", "manifest beats vendored"),
        ("tests/fixtures/requirements.txt", "manifest", "manifest beats test and docs"),
        ("docs/requirements.txt", "manifest", "manifest beats docs"),
        ("vendor/tests/x_test.go", "vendored", "vendored beats test"),
        ("dist/tests/a.js", "generated", "generated beats test"),
        ("tests/README.md", "test", "test beats docs"),
        ("docs/tests/x.md", "test", "test beats docs"),
        ("vendor/README.md", "vendored", "vendored beats docs"),
    ],
)
def test_class_precedence(path: str, cls: str, why: str) -> None:
    assert _class(path) == cls, why


def test_in_file_markers_never_change_the_class() -> None:
    generated = "# @generated by protoc. DO NOT EDIT.\nx = 1\n"
    assert classify("src/a.py", text=generated) == FileInfo("python", "source")
    assert classify("src/a.go", text="// Code generated by x. DO NOT EDIT.\n") == FileInfo(
        "go", "source"
    )


def test_classify_returns_frozen_info_and_known_values() -> None:
    info = classify("src/main.rs")
    assert info == FileInfo("rust", "source")
    with pytest.raises(AttributeError):
        info.language = "go"  # type: ignore[misc]
    for path in ("a.py", "README.md", "Cargo.lock", ".github/workflows/x.yml", "x.toml", "z"):
        result = classify(path)
        assert result.language in LANGUAGES
        assert result.file_class in FILE_CLASSES


def test_classify_is_deterministic() -> None:
    paths = ["a.py", "tests/b.py", "docs/c.md", "bin/tool", "x.vue"]
    first = [classify(p, text="#!/bin/sh\n") for p in paths]
    assert first == [classify(p, text="#!/bin/sh\n") for p in paths]


def test_shebang_script_is_source() -> None:
    assert classify("bin/deploy", text="#!/usr/bin/env bash\nset -e\n") == FileInfo(
        "shell", "source"
    )
    assert classify("tests/run", text="#!/bin/sh\n") == FileInfo("shell", "test")


# --- In-file test regions --------------------------------------------------------------


def test_rust_cfg_test_regions() -> None:
    text = (
        "fn main() {}\n"  # 1
        "\n"  # 2
        "#[cfg(test)]\n"  # 3
        "mod tests {\n"  # 4
        '    const S: &str = "} #[cfg(test)]";\n'  # 5
        "    // }\n"  # 6
        "    fn t() { let c = '}'; }\n"  # 7
        "}\n"  # 8
        "fn after() {}\n"  # 9
        "# [ cfg ( test ) ]\n"  # 10
        "use super::*;\n"  # 11
        '/* #[cfg(test)] */ const X: &str = "#[cfg(test)]";\n'  # 12
    )
    assert find_test_regions("rust", text) == ((3, 8), (10, 11))


def test_rust_inner_cfg_test_covers_the_whole_file() -> None:
    text = "//! Tests.\n#![cfg(test)]\nuse super::*;\nfn t() {}\n"
    assert find_test_regions("rust", text) == ((1, 4),)


def test_rust_cfg_all_and_any_with_test() -> None:
    text = (
        "fn a() {}\n"  # 1
        '#[cfg(all(test, feature = "x"))]\n'  # 2
        "mod t {\n"  # 3
        "}\n"  # 4
        "#[cfg(not(test))]\n"  # 5
        "fn b() {}\n"  # 6
        "#[cfg(any(unix, test))]\n"  # 7
        "fn c() {}\n"  # 8
        "#[cfg(all(not(test), unix))]\n"  # 9
        "fn d() {}\n"  # 10
        '#[cfg(feature = "test")]\n'  # 11
        "fn e() {}\n"  # 12
        "#[cfg_attr(test, derive(Debug))]\n"  # 13
        "struct S;\n"  # 14
    )
    assert find_test_regions("rust", text) == ((2, 4), (7, 8))


def test_rust_cfg_scan_is_linear() -> None:
    import time

    started = time.perf_counter()
    find_test_regions("rust", "#[cfg(" * 50_000 + "#[cfg(all(" * 20_000)
    assert time.perf_counter() - started < 2.0


def test_rust_unterminated_cfg_test_runs_to_the_end() -> None:
    text = "#[cfg(test)]\nmod tests {\n    fn t() {\n"
    assert find_test_regions("rust", text) == ((1, 3),)


def test_go_test_function_regions() -> None:
    text = (
        "package x\n"  # 1
        "func TestAdd(t *testing.T) {\n"  # 2
        '\ts := "}"\n'  # 3
        '\tif s != "" {\n'  # 4
        "\t}\n"  # 5
        "}\n"  # 6
        "func Testify() {}\n"  # 7
        "func BenchmarkX(b *testing.B) { _ = 1 }\n"  # 8
        "func FuzzY(f *testing.F) {\n"  # 9
        "}\n"  # 10
        "func Example_hello() {\n"  # 11
        "}\n"  # 12
        "func (s *Suite) TestMethod() {\n"  # 13
        "}\n"  # 14
        "func Test(t *testing.T) {}\n"  # 15
        "// func TestComment() {}\n"  # 16
        "func helper() {}\n"  # 17
    )
    assert find_test_regions("go", text) == ((2, 6), (8, 8), (9, 10), (11, 12), (13, 14), (15, 15))


def test_test_regions_other_languages_and_empty() -> None:
    assert find_test_regions("python", "def test_x(): pass\n") == ()
    assert find_test_regions("go", None) == ()
    assert find_test_regions("rust", "") == ()
