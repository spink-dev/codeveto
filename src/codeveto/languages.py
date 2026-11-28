"""Language IDs and file classes (SPEC 5.4): a frozen table and :func:`classify`.

Every changed file gets exactly one language and one file class. The class is
the first that matches, in this order: ``agent-config``, ``workflow``,
``lockfile``, ``manifest``, ``vendored``/``generated``/``minified``, ``test``,
``docs``; otherwise ``source`` for code languages, ``config`` for YAML, JSON,
JSONC and TOML, and ``text`` for everything else. Detection uses only the path
(and, for the language, the first line and ``<script>`` tags of the text and
the executable bit): in-file markers such as ``@generated`` and
``.gitattributes`` never change the class.

:func:`test_regions` finds in-file test code: Rust ``#[cfg(test)]`` items and
Go ``Test``/``Benchmark``/``Fuzz``/``Example`` functions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from codeveto import lexers
from codeveto.globs import Glob, compile_glob

__all__ = [
    "CODE_LANGUAGES",
    "CONFIG_LANGUAGES",
    "FILE_CLASSES",
    "LANGUAGES",
    "FileInfo",
    "classify",
    "language_of",
    "shebang_language",
    "test_regions",
]

LANGUAGES: tuple[str, ...] = (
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
CODE_LANGUAGES = frozenset(
    {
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
    }
)
CONFIG_LANGUAGES = frozenset({"yaml", "json", "jsonc", "toml"})

FILE_CLASSES: tuple[str, ...] = (
    "agent-config",
    "workflow",
    "lockfile",
    "manifest",
    "vendored",
    "generated",
    "minified",
    "test",
    "docs",
    "source",
    "config",
    "text",
)


@dataclass(frozen=True, slots=True)
class FileInfo:
    """The language ID and file class of one path."""

    language: str
    file_class: str


# --- Language table --------------------------------------------------------------

_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ksh": "shell",
    ".bats": "shell",
    ".command": "shell",  # macOS runs it in Terminal on a double click
    ".sql": "sql",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".geojson": "json",
    ".webmanifest": "json",
    ".jsonc": "jsonc",
    ".toml": "toml",
    ".md": "markdown",
    ".markdown": "markdown",
    ".mdx": "markdown",
    ".txt": "text",
    ".rst": "text",
    ".mk": "text",
    ".dockerfile": "dockerfile",
    ".containerfile": "dockerfile",
    # SPEC 14.1. Accepted clashes: .h is C (not C++ or Objective-C), .m is
    # Objective-C (not MATLAB), .pl and .t are Perl (not Prolog), .sc is Scala.
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".c++": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".h++": "cpp",
    ".ipp": "cpp",
    ".tpp": "cpp",
    ".inl": "cpp",
    ".cppm": "cpp",
    ".ixx": "cpp",
    ".m": "objc",
    ".mm": "objc",
    ".cs": "csharp",
    ".csx": "csharp",
    ".scala": "scala",
    ".sc": "scala",
    ".sbt": "scala",
    ".groovy": "groovy",
    ".gvy": "groovy",
    ".gy": "groovy",
    ".gsh": "groovy",
    ".gradle": "groovy",
    ".jenkinsfile": "groovy",
    ".swift": "swift",
    ".dart": "dart",
    ".php": "php",
    ".phtml": "php",
    ".rb": "ruby",
    ".rake": "ruby",
    ".gemspec": "ruby",
    ".ru": "ruby",
    ".pl": "perl",
    ".pm": "perl",
    ".t": "perl",
    ".lua": "lua",
    ".rockspec": "lua",
    ".nse": "lua",
    ".r": "r",
    ".R": "r",
    ".ex": "elixir",
    ".exs": "elixir",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".tf": "hcl",
    ".tfvars": "hcl",
    ".hcl": "hcl",
}

_NAMES: dict[str, str] = {
    "Dockerfile": "dockerfile",
    "dockerfile": "dockerfile",
    "Containerfile": "dockerfile",
    "containerfile": "dockerfile",
    "Makefile": "text",
    "makefile": "text",
    "GNUmakefile": "text",
    "Pipfile": "toml",
    "Pipfile.lock": "json",
    "Cargo.lock": "toml",
    "uv.lock": "toml",
    "poetry.lock": "toml",
    "composer.lock": "json",
    "go.mod": "text",
    "go.sum": "text",
    "Gemfile": "ruby",
    "Gemfile.lock": "text",
    "yarn.lock": "text",
    ".bashrc": "shell",
    ".bash_profile": "shell",
    ".bash_login": "shell",
    ".bash_logout": "shell",
    ".profile": "shell",
    ".zshrc": "shell",
    ".zshenv": "shell",
    ".zprofile": "shell",
    ".zlogin": "shell",
    ".zlogout": "shell",
    ".kshrc": "shell",
    ".envrc": "shell",  # direnv sources it on entering the directory
    "SConstruct": "python",  # SCons runs these as Python
    "SConscript": "python",
    "Jenkinsfile": "groovy",
    "Rakefile": "ruby",
    "Podfile": "ruby",
    "Fastfile": "ruby",
    "Vagrantfile": "ruby",
    "Brewfile": "ruby",
    "Guardfile": "ruby",
    "Capfile": "ruby",
    "Berksfile": "ruby",
    "Dangerfile": "ruby",
    "cpanfile": "perl",
}

# JSON files that are JSON with comments by convention.
_JSONC = tuple(
    compile_glob(p)
    for p in (
        "**/tsconfig*.json",
        "**/jsconfig*.json",
        "**/.vscode/**",
        "**/.devcontainer/devcontainer.json",
        "**/.devcontainer/*/devcontainer.json",
        "**/.devcontainer.json",
    )
)

_INTERPRETERS: dict[str, str] = {
    "python": "python",
    "pypy": "python",
    "uv": "python",  # #!/usr/bin/env -S uv run --script (PEP 723)
    "node": "javascript",
    "nodejs": "javascript",
    "bun": "javascript",
    "deno": "typescript",
    "ts-node": "typescript",
    "tsx": "typescript",
    "zx": "javascript",
    "sh": "shell",
    "bash": "shell",
    "dash": "shell",
    "ash": "shell",
    "zsh": "shell",
    "ksh": "shell",
    "mksh": "shell",
    "dotnet-script": "csharp",
    "scala": "scala",
    "groovy": "groovy",
    "swift": "swift",
    "dart": "dart",
    "php": "php",
    "ruby": "ruby",
    "perl": "perl",
    "lua": "lua",
    "luajit": "lua",
    "Rscript": "r",
    "elixir": "elixir",
    "pwsh": "powershell",
    "powershell": "powershell",
}
_ENV_OPTIONS_WITH_ARG = frozenset({"-u", "-C", "-P", "--unset", "--chdir"})


_DOCKERFILE_NAME = re.compile(r"[Dd]ockerfile[-_.]|[Cc]ontainerfile[-_.]")


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _extension(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""


def shebang_language(text: str | None) -> str | None:
    """Language named by a ``#!`` first line, ``None`` if there is none or it is unknown.

    Handles ``/usr/bin/env`` with options, ``-S`` split strings and variable
    assignments, and versioned names such as ``python3.12``.
    """
    if text and text.startswith("\ufeff"):
        text = text[1:]
    if not text or not text.startswith("#!"):
        return None
    newline = text.find("\n", 0, 512)
    first = text[2 : newline if newline >= 0 else min(len(text), 512)]
    words = first.replace("\t", " ").split()
    if not words:
        return None
    program = _basename(words[0])
    rest = words[1:]
    if program == "env":
        program = ""
        i = 0
        while i < len(rest):
            word = rest[i]
            if word == "--":
                i += 1
                break
            if word in ("-S", "--split-string"):
                i += 1
                continue
            if word.startswith("-S") and len(word) > 2:
                rest[i] = word[2:]
                continue
            if word.startswith("--split-string="):
                rest[i] = word.split("=", 1)[1]
                continue
            if word in _ENV_OPTIONS_WITH_ARG:
                i += 2
                continue
            if word.startswith("-"):
                i += 1
                continue
            if "=" in word:
                i += 1
                continue
            break
        if i < len(rest):
            program = _basename(rest[i])
    name = program.rstrip("0123456789.")
    return _INTERPRETERS.get(name)


def _sfc_language(text: str | None) -> str:
    if text:
        for block in lexers.script_blocks(text):
            if block.is_code and block.lang in ("ts", "typescript", "tsx"):
                return "typescript"
    return "javascript"


def _path_language(path: str, text: str | None) -> str | None:
    name = _basename(path)
    known = _NAMES.get(name)
    if known is not None:
        return known
    # Dockerfile.prod, Dockerfile-prod, Dockerfile_api and the like; a known extension
    # of another language (dockerfile.pm, a Perl module) still wins.
    if (
        _DOCKERFILE_NAME.match(name)
        and not name.endswith(".dockerignore")
        and _EXTENSIONS.get(_extension(name)) in (None, "dockerfile")
    ):
        return "dockerfile"
    if name.endswith((".Dockerfile", ".Containerfile")):
        return "dockerfile"
    # Jenkins pipeline variants (JenkinsFile, Jenkinsfile.release, Jenkinsfile-deploy);
    # a known extension of another language (Jenkinsfile.md) still wins.
    lower = name.lower()
    if lower == "jenkinsfile" or (
        lower.startswith(("jenkinsfile.", "jenkinsfile-", "jenkinsfile_"))
        and _EXTENSIONS.get(_extension(lower)) in (None, "groovy")
    ):
        return "groovy"
    ext = _extension(name)
    if ext == ".astro":
        return "typescript"  # the frontmatter is TypeScript
    if ext in (".vue", ".svelte", ".html", ".htm"):
        return _sfc_language(text)
    if ext == ".jsonc" or (ext == ".json" and any(g.match(path) for g in _JSONC)):
        return "jsonc"
    language = _EXTENSIONS.get(ext)
    if language is None and ext:
        language = _EXTENSIONS.get(ext.lower())
    return language


def language_of(path: str, *, text: str | None = None, executable: bool = False) -> str:
    """Language ID of ``path``: name and extension, then shebang, then ``text``.

    An executable file whose path and first line name no language is ``shell``,
    since that is what ``exec`` runs it with.
    """
    language = _path_language(path, text)
    if language is not None:
        return language
    from_shebang = shebang_language(text)
    if from_shebang is not None:
        return from_shebang
    if executable and text and not text.startswith("#!") and not _extension(_basename(path)):
        return "shell"
    return "text"


# --- File classes -------------------------------------------------------------------


def _globs(*patterns: str) -> tuple[Glob, ...]:
    return tuple(compile_glob(p) for p in patterns)


_CLASS_TABLE: tuple[tuple[str, tuple[Glob, ...]], ...] = (
    (
        "agent-config",
        _globs(
            "**/AGENTS.md",
            "**/CLAUDE.md",
            "**/GEMINI.md",
            ".github/copilot-instructions.md",
            "**/.cursorrules",
            "**/.cursor/rules/**",
            "**/.windsurfrules",
            "**/.clinerules",
            "**/.clinerules/**",
            "**/.mcp.json",
            "**/.claude/**",
            "**/.codex/**",
            "**/.vscode/settings.json",
            "**/.vscode/tasks.json",
            "**/.devcontainer/**",
            # The agent pack's instruction files (rules/agent.py, _INSTRUCTION_FILES):
            # AGENT.md, Claude local memory, Copilot instructions, prompts, chat modes and
            # custom agents, Windsurf, Kiro, Roo Code, Zed, aider, Junie, Continue, Amazon Q,
            # Augment and Goose
            "**/AGENT.md",
            "**/CLAUDE.local.md",
            ".github/instructions/**",
            ".github/prompts/**",
            ".github/chatmodes/**",
            ".github/agents/**",
            "**/.windsurf/rules/**",
            "**/.kiro/**",
            "**/.roo/**",
            "**/.roorules",
            "**/.roorules-*",
            "**/.roomodes",
            ".rules",
            "CONVENTIONS.md",
            "**/.junie/**",
            "**/.continue/**",
            "**/.amazonq/**",
            "**/.augment-guidelines",
            "**/.augment/rules/**",
            "**/.goosehints",
            # Its agent and editor tool config (_TOOL_CONFIG_FILES): Cursor, Gemini, Zed,
            # opencode, aider, VS Code launch and MCP, JetBrains run configurations, the
            # one-file devcontainer and direnv, all read or run by an agent or editor
            "**/.cursor/**",
            "**/.gemini/**",
            "**/.zed/**",
            "**/.opencode/**",
            "**/opencode.json",
            "**/opencode.jsonc",
            "**/.aider.conf.yml",
            "**/.aider.conf.yaml",
            "**/.vscode/launch.json",
            "**/.vscode/mcp.json",
            "**/.devcontainer.json",
            "**/.idea/runConfigurations/**",
            "**/.run/*.run.xml",
            "**/.envrc",
        ),
    ),
    (
        "workflow",
        _globs(
            ".github/workflows/*.y*ml",
            ".forgejo/workflows/*.y*ml",
            ".gitea/workflows/*.y*ml",
            "**/action.y*ml",
        ),
    ),
    (
        "lockfile",
        _globs(
            "**/package-lock.json",
            "**/yarn.lock",
            "**/pnpm-lock.yaml",
            "**/uv.lock",
            "**/poetry.lock",
            "**/Cargo.lock",
            "**/go.sum",
            "**/Gemfile.lock",
            "**/composer.lock",
            "**/gradle.lockfile",
            "**/packages.lock.json",
            "**/Package.resolved",
            "**/Podfile.lock",
            "**/pubspec.lock",
            "**/mix.lock",
            "**/cpanfile.snapshot",
            "**/renv.lock",
            "**/.terraform.lock.hcl",
        ),
    ),
    (
        "manifest",
        _globs(
            "**/package.json",
            "**/pyproject.toml",
            "**/requirements*.txt",
            "**/Pipfile",
            "**/Cargo.toml",
            "**/go.mod",
            "**/Gemfile",
            "**/composer.json",
            "**/pom.xml",
            "**/build.gradle",
            "**/build.gradle.kts",
            "**/*.csproj",
            "**/packages.config",
            "**/Directory.Packages.props",
            "**/Package.swift",
            "**/Podfile",
            "**/pubspec.yaml",
            "**/mix.exs",
            "**/cpanfile",
            "**/DESCRIPTION",
            "**/*.rockspec",
            "**/build.sbt",
        ),
    ),
    (
        "vendored",
        _globs(
            "**/vendor/**",
            "**/third_party/**",
            "**/node_modules/**",
            "**/.terraform/**",
            "**/Carthage/Build/**",
            "**/Carthage/Checkouts/**",
            # CocoaPods: only what pod install writes, since other projects name
            # source directories Pods/ (a Kubernetes UI, say).
            "**/Pods/Manifest.lock",
            "**/Pods/Pods.xcodeproj/**",
            "**/Pods/Headers/**",
            "**/Pods/Local Podspecs/**",
            "**/Pods/Target Support Files/**",
            "**/Pods/**/*.h",
            "**/Pods/**/*.m",
            "**/Pods/**/*.mm",
            "**/Pods/**/*.swift",
            "**/Pods/**/*.c",
            "**/Pods/**/*.cc",
            "**/Pods/**/*.cpp",
            "**/Pods/**/*.hpp",
            "**/Pods/**/*.hh",
            "**/Pods/**/*.hxx",
        ),
    ),
    (
        "generated",
        _globs(
            "**/dist/**",
            "**/*_pb2.py",
            "**/*.pb.go",
            "**/.build/**",
            # .NET writes only these to obj/; a bare obj/ could hide hand-written code
            # in other ecosystems (an obj/ package or module).
            "**/obj/Debug/**",
            "**/obj/Release/**",
            "**/obj/project.assets.json",
            "**/obj/project.nuget.cache",
            "**/obj/*.nuget.*",
            "**/*.g.dart",
            "**/*.freezed.dart",
            "**/*.Designer.cs",
            "**/*.g.cs",
            "**/*.pb.cc",
            "**/*.pb.h",
        ),
    ),
    ("minified", _globs("**/*.min.js")),
    (
        "test",
        _globs(
            "**/test_*.py",
            "**/*_test.py",
            "**/conftest.py",
            "**/tests/**",
            "**/test/**",
            "**/*_test.go",
            "**/*.test.*",
            "**/*.spec.*",
            "**/__tests__/**",
            "**/src/test/**",
            # JUnit and Kotlin (Surefire and Failsafe naming)
            "**/*Test.java",
            "**/*Tests.java",
            "**/*IT.java",
            "**/*Test.kt",
            "**/*Tests.kt",
            # Scala, Groovy (Spock)
            "**/*Spec.scala",
            "**/*Test.scala",
            "**/*Suite.scala",
            "**/*Spec.groovy",
            "**/*Test.groovy",
            # C# (test projects are named *.Tests or *.UnitTests)
            "**/*Tests.cs",
            "**/*Test.cs",
            "**/*.Tests/**",
            "**/*.UnitTests/**",
            # Ruby (RSpec and Minitest); spec/ only for Ruby, since other ecosystems
            # keep source in spec/ packages
            "**/*_spec.rb",
            "**/*_test.rb",
            "**/test_*.rb",
            "**/spec/**/*.rb",
            # PHP, Swift, Dart, Elixir, PowerShell (Pester), Perl, Lua (busted)
            "**/*Test.php",
            "**/*Tests.swift",
            "**/*Test.swift",
            "**/Tests/**",
            "**/*_test.dart",
            "**/*_test.exs",
            "**/*.Tests.ps1",
            "**/t/**/*.t",
            "**/*_spec.lua",
            # R testthat (also under tests/), C and C++ (GoogleTest naming), Terraform
            "**/tests/testthat/**",
            "**/*_test.c",
            "**/*_test.cc",
            "**/*_test.cpp",
            "**/*_unittest.cc",
            "**/*.tftest.hcl",
        ),
    ),
    ("docs", _globs("**/*.md", "**/*.rst", "**/*.txt", "**/docs/**")),
)


# Agents find their instruction and settings files on case-insensitive file
# systems (macOS, Windows) whatever the case: claude.md is read as CLAUDE.md.
_AGENT_CONFIG_CASELESS = tuple(
    compile_glob(g.pattern.lower())
    for name, globs in _CLASS_TABLE
    if name == "agent-config"
    for g in globs
)


@lru_cache(maxsize=8192)
def _path_class(path: str) -> str | None:
    if any(g.match(path.lower()) for g in _AGENT_CONFIG_CASELESS):
        return "agent-config"
    for name, patterns in _CLASS_TABLE:
        if any(g.match(path) for g in patterns):
            return name
    return None


def classify(path: str, *, text: str | None = None, executable: bool = False) -> FileInfo:
    """Language and file class of ``path`` (a Git POSIX path); pure and deterministic.

    ``text`` is the file content when available (for shebangs and Vue/Svelte
    ``<script lang>``); ``executable`` is the Git executable bit.
    """
    language = language_of(path, text=text, executable=executable)
    file_class = _path_class(path)
    if file_class is None:
        if language in CODE_LANGUAGES:
            file_class = "source"
        elif language in CONFIG_LANGUAGES:
            file_class = "config"
        else:
            file_class = "text"
    return FileInfo(language, file_class)


# --- In-file test regions ------------------------------------------------------------

_RUST_CFG = re.compile(r"#(!?)[ \t]*\[[ \t]*cfg[ \t]*\(")
_CFG_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\"[^\"\n]*\"|[(),=\]]|[ \t\r\n]+|.")
_CFG_MAX = 1024


def _cfg_test(masked: str, pos: int) -> tuple[bool, int] | None:
    """Read the cfg predicate whose ``(`` ends at ``pos``.

    Returns whether it implies ``test`` (``test`` itself, or inside ``all(...)``
    or ``any(...)``, never under ``not(...)``) and the index after the
    attribute's ``]``; ``None`` if it is malformed or longer than 1024
    characters.
    """
    funcs: list[str] = []
    implied = False
    last_word = ""
    depth = 1
    for m in _CFG_TOKEN.finditer(masked, pos, min(len(masked), pos + _CFG_MAX)):
        tok = m.group()
        if tok[0] in " \t\r\n":
            continue
        if tok in ("#", "{", "}", ";", "]"):
            return None  # not a cfg predicate: stop early, keeping this linear
        if tok == "(":
            funcs.append(last_word)
            depth += 1
            last_word = ""
            continue
        if last_word == "test" and tok != "=" and all(f in ("all", "any") for f in funcs):
            implied = True
        last_word = ""
        if tok == ")":
            depth -= 1
            if depth == 0:
                close = masked.find("]", m.end(), m.end() + 64)
                return (implied, close + 1) if close >= 0 else None
            if funcs:
                funcs.pop()
        elif tok[0].isalpha() or tok[0] == "_":
            last_word = tok
    return None


# What "go test" runs: a top-level TestX(t *testing.T), BenchmarkX(b *testing.B) or
# FuzzX(f *testing.F), or a parameterless ExampleX(). A method or a function
# with other parameters is ordinary code whatever its name.
_GO_TEST_FUNC = re.compile(
    r"^func[ \t]+(?:"
    r"(?:Test|Benchmark|Fuzz)(?![a-z])[A-Za-z0-9_]*[ \t]*"
    r"\([ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]+\*[ \t]*testing[ \t]*\.[ \t]*[TBF][ \t]*\)"
    r"|Example(?![a-z])[A-Za-z0-9_]*[ \t]*\([ \t]*\)"
    r")",
    re.MULTILINE,
)


def _item_end(masked: str, pos: int) -> int:
    """End offset of the item starting at ``pos``: its matching ``}`` or ``;``."""
    depth = 0
    i = pos
    n = len(masked)
    while i < n:
        c = masked[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth = max(depth - 1, 0)
        elif c == ";" and depth == 0:
            return i + 1
        elif c == "{" and depth == 0:
            braces = 1
            i += 1
            while i < n:
                c = masked[i]
                if c == "{":
                    braces += 1
                elif c == "}":
                    braces -= 1
                    if braces == 0:
                        return i + 1
                i += 1
            return n
        i += 1
    return n


def test_regions(
    language: str, text: str | None, *, masked: str | None = None
) -> tuple[tuple[int, int], ...]:
    """1-based inclusive line ranges of in-file test code.

    Rust: each ``#[cfg(test)]`` attribute (also ``cfg(all(test, …))`` and
    ``cfg(any(test, …))``) through the end of the item after it; an inner
    ``#![cfg(test)]`` makes the whole file a test region. Go: each top-level
    ``func TestX(t *testing.T)`` (``BenchmarkX(b *testing.B)``,
    ``FuzzX(f *testing.F)``, parameterless ``ExampleX()``) through its closing
    brace; methods and functions with other parameters are not tests.
    Strings and comments are skipped via the lexer; pass ``masked`` to reuse
    an existing masked text.
    """
    if not text or language not in ("rust", "go"):
        return ()
    if masked is None:
        masked = lexers.mask(text, lexers.lex(text, language))
    index = lexers.LineIndex(text)
    regions: list[tuple[int, int]] = []
    pos = 0
    while True:
        if language == "go":
            m = _GO_TEST_FUNC.search(masked, pos)
            if m is None:
                break
            item = m.end()
        else:
            m = _RUST_CFG.search(masked, pos)
            if m is None:
                break
            found = _cfg_test(masked, m.end())
            if found is None or not found[0]:
                pos = m.end()
                continue
            if m.group(1):  # #![cfg(test)]: the whole module is test code
                return ((1, max(index.line_count, 1)),)
            item = found[1]
        end = _item_end(masked, item)
        regions.append((index.line_of(m.start()), index.line_of(max(end - 1, m.start()))))
        pos = max(end, m.end())
    return tuple(regions)
