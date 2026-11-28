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
    "Gemfile": "text",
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
    "node": "javascript",
    "nodejs": "javascript",
    "bun": "javascript",
    "deno": "typescript",
    "ts-node": "typescript",
    "tsx": "typescript",
    "sh": "shell",
    "bash": "shell",
    "dash": "shell",
    "ash": "shell",
    "zsh": "shell",
    "ksh": "shell",
    "mksh": "shell",
}
_ENV_OPTIONS_WITH_ARG = frozenset({"-u", "-C", "-P", "--unset", "--chdir"})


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
    if name.startswith(
        ("Dockerfile.", "Containerfile.", "dockerfile.", "containerfile.")
    ) and not name.endswith(".dockerignore"):
        return "dockerfile"
    if name.endswith((".Dockerfile", ".Containerfile")):
        return "dockerfile"
    ext = _extension(name)
    if ext in (".vue", ".svelte"):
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
        ),
    ),
    (
        "workflow",
        _globs(
            ".github/workflows/*.y*ml",
            ".forgejo/workflows/",
            ".gitea/workflows/",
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
        ),
    ),
    ("vendored", _globs("**/vendor/**", "**/third_party/**", "**/node_modules/**")),
    ("generated", _globs("**/dist/**", "**/*_pb2.py", "**/*.pb.go")),
    ("minified", _globs("**/*.min.js")),
    (
        "test",
        _globs(
            "**/test_*.py",
            "**/*_test.py",
            "**/conftest.py",
            "**/tests/**",
            "**/*_test.go",
            "**/*.test.*",
            "**/*.spec.*",
            "**/__tests__/**",
            "**/src/test/**",
        ),
    ),
    ("docs", _globs("**/*.md", "**/*.rst", "**/*.txt", "**/docs/**")),
)


@lru_cache(maxsize=8192)
def _path_class(path: str) -> str | None:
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

_RUST_CFG_TEST = re.compile(r"#[ \t]*\[[ \t]*cfg[ \t]*\([ \t]*test[ \t]*\)[ \t]*\]")
_GO_TEST_FUNC = re.compile(
    r"^func[ \t]*(?:\([^)\n]*\)[ \t]*)?(?:Test|Benchmark|Fuzz|Example)(?![a-z])", re.MULTILINE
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

    Rust: each ``#[cfg(test)]`` attribute through the end of the item after it.
    Go: each top-level ``func Test…``/``Benchmark…``/``Fuzz…``/``Example…``
    (methods included) through its closing brace. Strings and comments are
    skipped via the lexer; pass ``masked`` to reuse an existing masked text.
    """
    if not text or language not in ("rust", "go"):
        return ()
    if masked is None:
        masked = lexers.mask(text, lexers.lex(text, language))
    index = lexers.LineIndex(text)
    regions: list[tuple[int, int]] = []
    pattern = _RUST_CFG_TEST if language == "rust" else _GO_TEST_FUNC
    pos = 0
    while True:
        m = pattern.search(masked, pos)
        if m is None:
            break
        end = _item_end(masked, m.end())
        regions.append((index.line_of(m.start()), index.line_of(max(end - 1, m.start()))))
        pos = max(end, m.end())
    return tuple(regions)
