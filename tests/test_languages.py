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
        "c",
        "cpp",
        "objc",
        "csharp",
        "scala",
        "groovy",
        "swift",
        "dart",
        "php",
        "ruby",
        "perl",
        "lua",
        "r",
        "elixir",
        "powershell",
        "hcl",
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
        ("Dockerfile-prod", "dockerfile"),  # docker build -f takes any name
        ("docker/Dockerfile_api", "dockerfile"),
        ("Containerfile-ubi", "dockerfile"),
        ("dockerfile_dev", "dockerfile"),
        ("Dockerfiles", "text"),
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
        ("Gemfile", "ruby"),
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
        ("#!/usr/bin/env tclsh", None),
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
    assert language_of("bin/tool", text="#!/usr/bin/env tclsh\n") == "text"
    assert language_of("bin/tool", text="#!/usr/bin/env ruby\n") == "ruby"
    assert language_of("bin/tool") == "text"


def test_executable_without_shebang_is_shell() -> None:
    assert language_of("bin/run", text="echo hi\n", executable=True) == "shell"
    assert language_of("bin/run", text="echo hi\n") == "text"
    assert language_of("bin/run.cfg", text="x\n", executable=True) == "text"
    assert language_of("bin/run", text="#!/usr/bin/env tclsh\n", executable=True) == "text"
    assert language_of("bin/run", text="#!/usr/bin/env ruby\n", executable=True) == "ruby"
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
        # The agent pack's other instruction files
        "AGENT.md",
        "pkg/CLAUDE.local.md",
        ".github/instructions/python.instructions.md",
        ".github/prompts/release.prompt.md",
        ".github/chatmodes/review.chatmode.md",
        ".github/agents/triage.md",
        ".windsurf/rules/style.md",
        ".kiro/steering/rules.md",
        ".roo/rules-code/01.md",
        ".roorules",
        ".roorules-code",
        ".roomodes",
        ".rules",
        "CONVENTIONS.md",
        ".junie/guidelines.md",
        ".continue/rules/style.md",
        ".amazonq/rules/style.md",
        ".augment-guidelines",
        ".augment/rules/style.md",
        "web/.goosehints",
        # and its agent and editor tool config
        ".cursor/mcp.json",
        ".gemini/settings.json",
        ".zed/settings.json",
        ".opencode/plugin/notify.ts",
        "opencode.json",
        "opencode.jsonc",
        ".aider.conf.yml",
        ".aider.conf.yaml",
        ".vscode/launch.json",
        ".vscode/mcp.json",
        ".devcontainer.json",
        ".idea/runConfigurations/Server.xml",
        ".run/App.run.xml",
        ".envrc",
        "web/.envrc",
    ],
)
def test_agent_config(path: str) -> None:
    assert _class(path) == "agent-config"


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        (".vscode/extensions.json", "config"),
        ("docs/copilot-instructions.md", "docs"),
        # .rules and CONVENTIONS.md are read at the repository root only
        ("docs/CONVENTIONS.md", "docs"),
        ("src/.rules", "text"),
        ("src/instructions/x.md", "docs"),
        (".run/notes.md", "docs"),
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
    assert find_test_regions("go", text) == ((2, 6), (8, 8), (9, 10), (11, 12), (15, 15))


@pytest.mark.parametrize(
    "header",
    [
        "func TestConnection(host string) {",  # not a test signature
        "func (s *Server) TestConnection(t *testing.T) {",  # a method
        "func ExampleRun(cmd string) {",  # an example takes no parameters
        "func Testing(t *testing.T) {",  # "Testing" is not Test + upper case
        "func TestX(t *testing.T, cmd string) {",
    ],
)
def test_go_functions_named_like_tests_are_not_test_regions(header: str) -> None:
    # go test never runs these, so findings inside them keep their severity.
    text = f'package main\n{header}\n\texec.Command("sh", "-c", "ping "+host).Run()\n}}\n'
    assert find_test_regions("go", text) == ()


def test_test_regions_other_languages_and_empty() -> None:
    assert find_test_regions("python", "def test_x(): pass\n") == ()
    assert find_test_regions("go", None) == ()
    assert find_test_regions("rust", "") == ()


# --- Languages added in 0.2.0 (SPEC 14.1) ------------------------------------------------

NEW_LANGUAGES = (
    "c",
    "cpp",
    "objc",
    "csharp",
    "scala",
    "groovy",
    "swift",
    "dart",
    "php",
    "ruby",
    "perl",
    "lua",
    "r",
    "elixir",
    "powershell",
    "hcl",
)

_TABLE_EXTENSIONS = {
    "c": (".c", ".h"),
    "cpp": (
        ".cc",
        ".cpp",
        ".cxx",
        ".c++",
        ".hpp",
        ".hh",
        ".hxx",
        ".h++",
        ".ipp",
        ".tpp",
        ".inl",
        ".cppm",
        ".ixx",
    ),
    "objc": (".m", ".mm"),
    "csharp": (".cs", ".csx"),
    "scala": (".scala", ".sc", ".sbt"),
    "groovy": (".groovy", ".gvy", ".gy", ".gsh", ".gradle", ".jenkinsfile"),
    "swift": (".swift",),
    "dart": (".dart",),
    "php": (".php", ".phtml"),
    "ruby": (".rb", ".rake", ".gemspec", ".ru"),
    "perl": (".pl", ".pm", ".t"),
    "lua": (".lua", ".rockspec", ".nse"),
    "r": (".r", ".R"),
    "elixir": (".ex", ".exs"),
    "powershell": (".ps1", ".psm1", ".psd1"),
    "hcl": (".tf", ".tfvars", ".hcl"),
}


def test_new_languages_are_code_languages() -> None:
    assert set(NEW_LANGUAGES) == set(_TABLE_EXTENSIONS)
    assert set(NEW_LANGUAGES) <= CODE_LANGUAGES
    assert set(NEW_LANGUAGES) <= set(LANGUAGES)
    assert not set(NEW_LANGUAGES) & CONFIG_LANGUAGES


@pytest.mark.parametrize(
    ("ext", "language"),
    [(ext, lang) for lang, exts in _TABLE_EXTENSIONS.items() for ext in exts],
)
def test_new_extensions(ext: str, language: str) -> None:
    assert language_of("src/file" + ext) == language
    cls = "manifest" if ext == ".rockspec" else "source"  # every *.rockspec is a manifest
    assert classify("src/file" + ext) == FileInfo(language, cls)


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("Jenkinsfile", "groovy"),
        ("ci/Jenkinsfile", "groovy"),
        ("deploy.jenkinsfile", "groovy"),
        ("Gemfile", "ruby"),
        ("Rakefile", "ruby"),
        ("ios/Podfile", "ruby"),
        ("fastlane/Fastfile", "ruby"),
        ("Vagrantfile", "ruby"),
        ("Brewfile", "ruby"),
        ("Guardfile", "ruby"),
        ("Capfile", "ruby"),
        ("Berksfile", "ruby"),
        ("Dangerfile", "ruby"),
        ("config.ru", "ruby"),
        ("cpanfile", "perl"),
        ("build.gradle", "groovy"),
        ("settings.gradle", "groovy"),
        ("build.gradle.kts", "kotlin"),
        ("build.sbt", "scala"),
        # Names and near misses that stay text.
        ("Gemfile.lock", "text"),
        ("Podfile.lock", "text"),
        ("cpanfile.snapshot", "text"),
        ("Jenkinsfile.prod", "groovy"),
        ("Jenkinsfile.txt", "text"),
        ("rakefile.txt", "text"),
    ],
)
def test_new_names(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("ext", "language", "why"),
    [
        (".h", "c", "C header, not C++ or Objective-C"),
        (".m", "objc", "Objective-C, not MATLAB"),
        (".pl", "perl", "Perl, not Prolog"),
        (".t", "perl", "Perl test, not another tool's transcript"),
        (".sc", "scala", "Scala script, not SuperCollider"),
    ],
)
def test_extension_clashes(ext: str, language: str, why: str) -> None:
    assert language_of("lib/x" + ext) == language, why


@pytest.mark.parametrize(
    ("first_line", "language"),
    [
        ("#!/usr/bin/env dotnet-script", "csharp"),
        ("#!/usr/bin/env scala", "scala"),
        ("#!/usr/bin/env -S scala -save", "scala"),
        ("#!/usr/bin/env groovy", "groovy"),
        ("#!/usr/bin/swift", "swift"),
        ("#!/usr/bin/env swift", "swift"),
        ("#!/usr/bin/env dart", "dart"),
        ("#!/usr/bin/php", "php"),
        ("#!/usr/bin/env php8.2", "php"),
        ("#!/usr/bin/ruby -w", "ruby"),
        ("#!/usr/bin/env ruby", "ruby"),
        ("#!/usr/bin/env ruby3.3", "ruby"),
        ("#!/usr/bin/env -S ruby --disable-gems", "ruby"),
        ("#!/usr/bin/perl", "perl"),
        ("#!/usr/bin/perl -wT", "perl"),
        ("#!/usr/bin/env perl", "perl"),
        ("#!/usr/bin/env perl5.36", "perl"),
        ("#!/usr/bin/env lua", "lua"),
        ("#!/usr/bin/env lua5.4", "lua"),
        ("#!/usr/bin/env luajit", "lua"),
        ("#!/usr/bin/env -S luajit -O3", "lua"),
        ("#!/usr/bin/env Rscript", "r"),
        ("#!/usr/lib/R/bin/Rscript --vanilla", "r"),
        ("#!/usr/bin/env elixir", "elixir"),
        ("#!/usr/bin/env pwsh", "powershell"),
        ("#!/usr/bin/env -S pwsh -NoProfile", "powershell"),
        ("#!/usr/bin/powershell", "powershell"),
        # Near misses: not in the table.
        ("#!/usr/bin/env rscript", None),
        ("#!/usr/bin/env R", None),
        ("#!/usr/bin/env escript", None),
        ("#!/usr/bin/env scala-cli", None),
        ("#!/usr/bin/env dotnet", None),
        ("#!/usr/bin/env rubyx", None),
    ],
)
def test_new_shebangs(first_line: str, language: str | None) -> None:
    assert shebang_language(first_line + "\nbody\n") == language


def test_new_shebang_scripts_are_source() -> None:
    assert classify("bin/rails", text="#!/usr/bin/env ruby\nrequire 'x'\n") == FileInfo(
        "ruby", "source"
    )
    assert classify("script/tool", text="#!/usr/bin/env -S perl -w\n") == FileInfo("perl", "source")
    # A path language still wins over the shebang.
    assert language_of("tool.py", text="#!/usr/bin/env ruby\n") == "python"


@pytest.mark.parametrize("language", NEW_LANGUAGES)
def test_new_languages_are_lexed(language: str) -> None:
    # Every 0.2.0 language has a lexer family (F2a: C family and PHP, F2b: script family);
    # their behaviour is pinned in tests/test_lexers_cfamily.py and tests/test_lexers_script.py.
    from codeveto import lexers

    assert lexers.family(language) != "none"
    assert lexers.family(language, "src/file" + _TABLE_EXTENSIONS[language][0]) != "none"


@pytest.mark.parametrize(
    ("path", "test"),
    [
        # JUnit and Kotlin
        ("core/src/main/java/a/FooTest.java", True),
        ("app/FooTests.java", True),
        ("app/FooIT.java", True),
        ("app/FooTest.kt", True),
        ("app/FooTests.kt", True),
        ("app/src/main/java/a/Attest.java", False),
        ("app/src/main/java/a/TestUtils.java", False),
        ("app/src/main/java/a/Commit.java", False),
        ("app/FooTesting.kt", False),
        # Scala and Groovy
        ("core/FooSpec.scala", True),
        ("core/FooTest.scala", True),
        ("core/FooSuite.scala", True),
        ("core/Specs.scala", False),
        ("core/FooSuites.scala", False),
        ("src/FooSpec.groovy", True),
        ("src/FooTest.groovy", True),
        ("src/Specification.groovy", False),
        # C#
        ("src/FooTests.cs", True),
        ("src/FooTest.cs", True),
        ("Foo.Tests/Helpers.cs", True),
        ("src/Foo.UnitTests/Fixtures/Data.cs", True),
        ("src/Foo.Testing/Helpers.cs", False),
        ("src/FooTests/Helpers.cs", False),
        ("src/Contest.cs", False),
        # Ruby
        ("lib/foo_spec.rb", True),
        ("lib/foo_test.rb", True),
        ("lib/test_foo.rb", True),
        ("spec/models/user.rb", True),
        ("engines/billing/spec/support/helpers.rb", True),
        ("lib/latest.rb", False),
        ("lib/inspect.rb", False),
        ("spec/openapi.yaml", False),
        ("pkg/spec/types.go", False),
        ("src/spec/parser.js", False),
        # PHP
        ("src/FooTest.php", True),
        ("src/Attest.php", False),
        ("src/TestCase.php", False),
        # Swift
        ("Sources/App/FooTests.swift", True),
        ("Sources/App/FooTest.swift", True),
        ("Tests/AppTests/Helpers.swift", True),
        ("Sources/App/Testing.swift", False),
        ("Sources/AppTests.json", False),
        # Dart, Elixir, PowerShell, Perl, Lua, R
        ("lib/foo_test.dart", True),
        ("lib/foo_tests.dart", False),
        ("lib/foo_test.exs", True),
        ("lib/foo_test.ex", False),
        ("Module/Foo.Tests.ps1", True),
        ("Module/Foo.Test.ps1", False),
        ("Module/Tests.ps1", False),
        ("t/basic.t", True),
        ("Foo-Bar/t/unit/basic.t", True),
        ("t/lib/Helper.pm", False),
        ("xt/author/pod.t", False),
        ("lib/foo_spec.lua", True),
        ("lib/spec.lua", False),
        ("tests/testthat/test-model.R", True),
        ("pkg/tests/testthat/helper.R", True),
        ("R/testthat.R", False),
        # C and C++
        ("src/foo_test.c", True),
        ("src/foo_test.cc", True),
        ("src/foo_test.cpp", True),
        ("src/foo_unittest.cc", True),
        ("src/foo_test.h", False),
        ("src/latest.c", False),
        ("src/foo_unittest.cpp", False),
        # HCL
        ("modules/vpc/main.tftest.hcl", True),
        ("modules/vpc/main.tf", False),
        ("modules/vpc/tftest.hcl", False),
    ],
)
def test_new_test_file_patterns(path: str, test: bool) -> None:
    assert (_class(path) == "test") is test, _class(path)


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("ios/Pods/AFNetworking/AFNetworking/AFURLSessionManager.m", "vendored"),
        ("Pods/Alamofire/Source/Session.swift", "vendored"),
        ("Pods/Manifest.lock", "vendored"),
        ("Pods/Target Support Files/Pods-App/Pods-App.debug.xcconfig", "vendored"),
        ("Pods/Pods.xcodeproj/project.pbxproj", "vendored"),
        ("Pods/Headers/Public/X/X.h", "vendored"),
        ("web/src/components/Pods/PodList.tsx", "source"),
        ("internal/Pods/watch.go", "source"),
        ("Carthage/Checkouts/Nimble/Sources/Nimble/Expectation.swift", "vendored"),
        ("Carthage/Build/iOS/X.framework/Headers/X.h", "vendored"),
        ("Carthage/README.md", "docs"),
        (".terraform/modules/vpc/main.tf", "vendored"),
        ("infra/.terraform/providers/x/y.hcl", "vendored"),
        ("infra/terraform/main.tf", "source"),
        (".build/checkouts/swift-nio/Sources/NIO/Channel.swift", "generated"),
        ("build/x.swift", "source"),
        ("src/App/obj/Debug/net8.0/App.AssemblyInfo.cs", "generated"),
        ("src/App/obj/Release/net8.0/App.GlobalUsings.g.cs", "generated"),
        ("src/App/obj/project.assets.json", "generated"),
        ("src/App/obj/project.nuget.cache", "generated"),
        ("src/App/obj/App.csproj.nuget.g.props", "generated"),
        ("src/App/obj/App.csproj.nuget.dgspec.json", "generated"),
        ("src/obj/clone.js", "source"),
        ("pkg/obj/object.go", "source"),
        ("src/obj/Debugger.cs", "source"),
        ("lib/models/user.g.dart", "generated"),
        ("lib/models/user.freezed.dart", "generated"),
        ("lib/models/user.dart", "source"),
        ("lib/models/g.dart", "source"),
        ("Forms/Main.Designer.cs", "generated"),
        ("Forms/Main.designer.cs", "source"),
        ("Forms/Main.cs", "source"),
        ("Generated/Api.g.cs", "generated"),
        ("src/Config.cs", "source"),
        ("proto/api.pb.cc", "generated"),
        ("proto/api.pb.h", "generated"),
        ("proto/api.grpc.pb.cc", "generated"),
        ("proto/api.cc", "source"),
        ("proto/pb.h", "source"),
        ("target/classes/A.java", "source"),
        ("bin/deploy.rb", "source"),
    ],
)
def test_new_generated_and_vendored(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("pom.xml", "manifest"),
        ("module/pom.xml", "manifest"),
        ("build.gradle", "manifest"),
        ("app/build.gradle.kts", "manifest"),
        ("src/App/App.csproj", "manifest"),
        ("packages.config", "manifest"),
        ("Directory.Packages.props", "manifest"),
        ("Package.swift", "manifest"),
        ("ios/Podfile", "manifest"),
        ("pubspec.yaml", "manifest"),
        ("mix.exs", "manifest"),
        ("cpanfile", "manifest"),
        ("DESCRIPTION", "manifest"),
        ("luasocket-3.1.0-1.rockspec", "manifest"),
        ("build.sbt", "manifest"),
        ("tests/fixtures/pom.xml", "manifest"),
        # Near misses.
        ("pom.xml.orig", "text"),
        ("settings.gradle", "source"),
        ("gradle/wrapper.gradle", "source"),
        ("Directory.Build.props", "text"),
        ("Sources/Package.swift.bak", "text"),
        ("pubspec_overrides.yaml", "config"),
        ("lib/mix.ex", "source"),
        ("DESCRIPTION.md", "docs"),
        ("project/plugins.sbt", "source"),
        ("App.csproj.user", "text"),
    ],
)
def test_new_manifests(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "cls"),
    [
        ("gradle.lockfile", "lockfile"),
        ("app/gradle.lockfile", "lockfile"),
        ("src/App/packages.lock.json", "lockfile"),
        ("Package.resolved", "lockfile"),
        ("App.xcworkspace/xcshareddata/swiftpm/Package.resolved", "lockfile"),
        ("ios/Podfile.lock", "lockfile"),
        ("pubspec.lock", "lockfile"),
        ("mix.lock", "lockfile"),
        ("cpanfile.snapshot", "lockfile"),
        ("renv.lock", "lockfile"),
        (".terraform.lock.hcl", "lockfile"),
        ("infra/.terraform.lock.hcl", "lockfile"),
        ("tests/fixtures/mix.lock", "lockfile"),
        # Near misses.
        ("buildscript-gradle.lockfile.txt", "docs"),
        ("packages.json", "config"),
        ("terraform.lock.hcl", "source"),
        ("renv.lock.bak", "text"),
    ],
)
def test_new_lockfiles(path: str, cls: str) -> None:
    assert _class(path) == cls


@pytest.mark.parametrize(
    ("path", "info"),
    [
        ("Gemfile", FileInfo("ruby", "manifest")),
        ("Podfile", FileInfo("ruby", "manifest")),
        ("build.gradle.kts", FileInfo("kotlin", "manifest")),
        ("mix.exs", FileInfo("elixir", "manifest")),
        (".terraform.lock.hcl", FileInfo("hcl", "lockfile")),
        ("main.tftest.hcl", FileInfo("hcl", "test")),
        ("Jenkinsfile", FileInfo("groovy", "source")),
        ("vars.tfvars", FileInfo("hcl", "source")),
        ("Module.psd1", FileInfo("powershell", "source")),
    ],
)
def test_new_language_and_class_together(path: str, info: FileInfo) -> None:
    assert classify(path) == info


@pytest.mark.parametrize(
    ("path", "cls", "why"),
    [
        ("Pods/Manifest.lock", "vendored", "not a lockfile name: only Podfile.lock is"),
        ("tests/Podfile", "manifest", "manifest beats test"),
        ("Pods/Nimble/Tests/NimbleTests.swift", "vendored", "vendored beats test"),
        ("Carthage/Checkouts/x/Package.swift", "manifest", "manifest beats vendored"),
        (".terraform/x/.terraform.lock.hcl", "lockfile", "lockfile beats vendored"),
        ("obj/Debug/FooTests.cs", "generated", "generated beats test"),
        ("dist/Foo-Bar/t/basic.t", "generated", "generated beats test"),
        ("docs/examples/FooTest.java", "test", "test beats docs"),
        ("spec/README.md", "docs", "spec/ is a test directory for Ruby files only"),
    ],
)
def test_new_class_precedence(path: str, cls: str, why: str) -> None:
    assert _class(path) == cls, why


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("Jenkinsfile", "groovy"),
        ("ci/JenkinsFile", "groovy"),
        ("jenkinsfile", "groovy"),
        ("Jenkinsfile.release", "groovy"),
        ("pipelines/Jenkinsfile-deploy", "groovy"),
        ("Jenkinsfile_nightly", "groovy"),
        ("Jenkinsfile.groovy", "groovy"),
        ("deploy.jenkinsfile", "groovy"),
        ("docs/Jenkinsfile.md", "markdown"),
        ("Jenkinsfile.yml", "yaml"),
        ("JenkinsfileHelper.java", "java"),
    ],
)
def test_jenkinsfile_variants(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("Dockerfile.dev", "dockerfile"),
        ("docker/Containerfile.base", "dockerfile"),
        ("dockerfile.prod", "dockerfile"),
        ("lib/App/dockerfile.pm", "perl"),
        ("docs/Dockerfile.md", "markdown"),
        ("Dockerfile.dockerignore", "text"),
        ("Dockerfile-prod", "dockerfile"),
        ("docker/Dockerfile_api", "dockerfile"),
        ("lib/App/dockerfile_util.pm", "perl"),
        ("scripts/Dockerfile-lint.sh", "shell"),
    ],
)
def test_dockerfile_prefix_yields_to_known_extensions(path: str, language: str) -> None:
    assert language_of(path) == language


@pytest.mark.parametrize(
    ("path", "text", "language"),
    [
        ("tools/build.command", "echo hi\n", "shell"),
        (".envrc", "export A=1\n", "shell"),
        ("web/.envrc", "use flake\n", "shell"),
        ("SConstruct", "env = Environment()\n", "python"),
        ("src/SConscript", "Import('env')\n", "python"),
        ("bin/tool", "#!/usr/bin/env -S uv run --script\nimport os\n", "python"),
        ("bin/tool", "#!/usr/bin/env zx\nawait $`ls`\n", "javascript"),
    ],
)
def test_files_runtimes_execute_get_their_language(path: str, text: str, language: str) -> None:
    # Code rules only run on code languages: these files are run as code.
    assert language_of(path, text=text) == language


@pytest.mark.parametrize(
    "path",
    [
        "claude.md",
        "pkg/Agents.md",
        "gemini.MD",
        ".Claude/settings.json",
        "x/.CURSORRULES",
        ".Kiro/steering/rules.md",
        "conventions.md",
        "OpenCode.json",
    ],
)
def test_agent_config_names_match_whatever_their_case(path: str) -> None:
    # macOS and Windows file systems ignore case: agents load claude.md as CLAUDE.md.
    assert classify(path, text="x\n").file_class == "agent-config"


@pytest.mark.parametrize(
    ("path", "language"),
    [
        (".envrc", "shell"),
        ("opencode.jsonc", "jsonc"),
        ("opencode.json", "json"),
        (".vscode/launch.json", "jsonc"),
        (".aider.conf.yml", "yaml"),
        (".opencode/plugin/notify.ts", "typescript"),
        (".kiro/steering/rules.md", "markdown"),
        (".roomodes", "text"),
    ],
)
def test_agent_config_class_keeps_the_language(path: str, language: str) -> None:
    # Class and language are independent: code rules still run on agent-config code.
    assert classify(path, text="x\n") == FileInfo(language, "agent-config")
