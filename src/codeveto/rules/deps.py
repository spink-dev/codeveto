"""Deps pack (SPEC 6.1): manifests, lockfiles, registry configuration and submodules.

Structured files are read with the context's parsers (``json``, ``toml``,
``yaml``; ``tomllib`` and ``yamlish`` for the other side of a change or a
lockfile in a text-named file), text formats (``requirements*.txt``,
``go.mod``, ``go.sum``, ``Gemfile``, ``Gemfile.lock``, ``yarn.lock`` v1,
``.npmrc``, ``pip.conf``, ``.gitmodules``) line by line. Parsed values only
locate their lines through bounded per-line patterns.

Most rules are ``line`` rules with ``evidence`` (the engine drops findings
that already existed on the old side); the rules that compare old and new
themselves are ``file`` or ``change`` rules.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto import jsonsafe, yamlish
from codeveto.model import FileKind, FileStatus, git_lines
from codeveto.rules.base import ChangeContext, FileContext, Hit, PartialCoverage, rule
from codeveto.yamlish import YamlMap, YamlScalar, YamlSeq

# --- Paths --------------------------------------------------------------------------


def _base(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _dir(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _is_requirements(path: str) -> bool:
    name = _base(path)
    if name.endswith(".txt") and name.startswith("requirements"):
        return True
    return name.endswith(".txt") and "/requirements/" in "/" + path


MANIFESTS = {
    "package.json": "npm",
    "composer.json": "composer",
    "pyproject.toml": "python",
    "Pipfile": "python",
    "Cargo.toml": "cargo",
    "go.mod": "go",
    "Gemfile": "ruby",
}
LOCKFILES = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "uv.lock": "python",
    "poetry.lock": "python",
    "pdm.lock": "python",
    "Pipfile.lock": "python",
    "Cargo.lock": "cargo",
    "go.sum": "go",
    "Gemfile.lock": "ruby",
    "composer.lock": "composer",
}


def manifest_kind(path: str) -> str | None:
    """The manifest format of ``path`` (``requirements`` for requirements files)."""
    name = _base(path)
    if name in MANIFESTS:
        return name
    return "requirements" if _is_requirements(path) else None


# --- Small parsing helpers -------------------------------------------------------------


def _json(text: str | None) -> object:
    if not text:
        return None
    try:
        return jsonsafe.loads(text.removeprefix("﻿"))
    except (ValueError, RecursionError):
        return None


def _toml(text: str | None) -> dict[str, object] | None:
    if not text:
        return None
    try:
        return tomllib.loads(text.removeprefix("﻿"))
    except (ValueError, RecursionError):
        return None


def _dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _pyname(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_TOML_HEADER = re.compile(r"\s{0,40}(\[\[?)\s{0,5}([^\]\n]{1,500}?)\s{0,5}\]\]?\s{0,40}(?:#.*)?\Z")


def _split_key(text: str) -> tuple[str, ...]:
    parts: list[str] = []
    buf = ""
    quote = ""
    for c in text:
        if quote:
            if c == quote:
                quote = ""
            else:
                buf += c
        elif c in "\"'":
            quote = c
        elif c == ".":
            parts.append(buf.strip())
            buf = ""
        else:
            buf += c
    parts.append(buf.strip())
    return tuple(parts)


@dataclass(frozen=True, slots=True)
class TomlTable:
    path: tuple[str, ...]
    array: bool
    header: int
    end: int


class TomlLines:
    """Where each TOML table starts and ends, to locate values ``tomllib`` returned.

    Line 0 stands for the root table (before the first header).
    """

    def __init__(self, lines: tuple[str, ...]) -> None:
        self.lines = lines
        tables: list[TomlTable] = []
        current: tuple[tuple[str, ...], bool, int] = ((), False, 0)
        multiline = ""
        for number, line in enumerate(lines, start=1):
            if multiline:
                if line.count(multiline) % 2 == 1:
                    multiline = ""
                continue
            for delim in ('"""', "'''"):
                if line.count(delim) % 2 == 1:
                    multiline = delim
            m = _TOML_HEADER.match(line) if line.lstrip().startswith("[") else None
            if m is None or "=" in line.split("]", 1)[0]:
                continue
            tables.append(TomlTable(current[0], current[1], current[2], number - 1))
            current = (_split_key(m.group(2)), m.group(1) == "[[", number)
        tables.append(TomlTable(current[0], current[1], current[2], len(lines)))
        self.tables = tuple(tables)

    def find(self, path: tuple[str, ...], index: int | None = None) -> list[TomlTable]:
        found = [t for t in self.tables if t.path == path]
        if index is not None:
            return found[index : index + 1]
        return found

    def key_line(self, table: TomlTable, key: str) -> int | None:
        pattern = re.compile(
            r"\s{0,40}(?:"
            + re.escape(json.dumps(key))
            + "|'"
            + re.escape(key)
            + "'|"
            + re.escape(key)
            + r")\s{0,10}="
        )
        for number in range(table.header + 1, table.end + 1):
            if pattern.match(self.lines[number - 1]):
                return number
        return None

    def locate(self, path: tuple[str, ...], key: str, value: str | None = None) -> int | None:
        """Line of ``key`` in table ``path`` (or of ``value`` in its array, or of a subtable)."""
        for table in self.find(path):
            line = self.key_line(table, key)
            if line is not None and value is not None:
                quoted = (json.dumps(value), "'" + value + "'")
                for number in range(line, table.end + 1):
                    if any(q in self.lines[number - 1] for q in quoted):
                        return number
            if line is not None:
                return line
        for table in self.find((*path, key)):
            return table.header
        if len(path) >= 1:
            # a dotted key in the parent table: [project] ... dependencies = [...]
            parent = path[:-1]
            for table in self.find(parent):
                line = self.key_line(table, f"{path[-1]}.{key}")
                if line is not None:
                    return line
        return None


_JSON_KEY = re.compile(r'\s{0,80}("(?:[^"\\\n]|\\.){1,400}")\s{0,10}:')


def json_key_lines(lines: tuple[str, ...]) -> list[tuple[int, str, int]]:
    """``(line, key, indent)`` of each line that starts with a JSON object key."""
    out: list[tuple[int, str, int]] = []
    for number, line in enumerate(lines, start=1):
        m = _JSON_KEY.match(line)
        if m is not None:
            try:
                key = json.loads(m.group(1))
            except ValueError:
                continue
            out.append((number, key, len(line) - len(line.lstrip())))
    return out


def json_locate(keys: list[tuple[int, str, int]], section: str, name: str) -> int | None:
    """Line of key ``name`` after the first key ``section`` (deeper than it)."""
    start = None
    indent = 0
    for number, key, ind in keys:
        if start is None:
            if key == section:
                start, indent = number, ind
            continue
        if ind <= indent:
            break
        if key == name:
            return number
    return None


# --- Dependencies ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Dep:
    """One dependency declaration.

    ``kind`` is ``version`` (from a registry), ``url``, ``git``, ``path``
    (local or workspace) or ``source`` (an override that does not declare
    a dependency itself, like ``tool.uv.sources``).
    """

    ecosystem: str
    section: str
    name: str
    spec: str
    kind: str
    line: int | None

    @property
    def key(self) -> str:
        return _pyname(self.name) if self.ecosystem == "python" else self.name


_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_LOCAL = ("file:", "link:", "workspace:", "portal:", "patch:")
_NPM_URL = re.compile(r"(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|https?:)")
_NPM_SHORTHAND = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}(?:#\S{0,200})?")


def _npm_kind(spec: str) -> str:
    s = spec.strip()
    if s.startswith(_NPM_LOCAL):
        return "path"
    if _NPM_URL.match(s):
        return "git" if not s.startswith(("http:", "https:")) or ".git" in s else "url"
    if not s.startswith(("npm:", "@")) and _NPM_SHORTHAND.fullmatch(s):
        return "git"
    return "version"


def _npm_deps(data: object, lines: tuple[str, ...]) -> list[Dep]:
    keys = json_key_lines(lines)
    out: list[Dep] = []
    for section in _NPM_SECTIONS:
        for name, spec in _dict(_dict(data).get(section)).items():
            if isinstance(spec, str):
                line = json_locate(keys, section, name)
                out.append(Dep("npm", section, name, spec, _npm_kind(spec), line))
    return out


_COMPOSER_PLATFORM = re.compile(r"(?:php|hhvm|composer(?:-[a-z-]{1,40})?|(?:ext|lib)-.{1,100})")


def _composer_deps(data: object, lines: tuple[str, ...]) -> list[Dep]:
    keys = json_key_lines(lines)
    out: list[Dep] = []
    for section in ("require", "require-dev"):
        for name, spec in _dict(_dict(data).get(section)).items():
            if isinstance(spec, str) and not _COMPOSER_PLATFORM.fullmatch(name):
                line = json_locate(keys, section, name)
                out.append(Dep("composer", section, name, spec, "version", line))
    return out


_PEP508 = re.compile(
    r"\s{0,20}([A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?)\s{0,20}(\[[^\]]{0,500}\])?(.*)"
)


def pep508(text: str) -> tuple[str, str, str] | None:
    """``(name, spec, kind)`` of a PEP 508 requirement (``spec`` is the URL for URL ones)."""
    m = _PEP508.match(text)
    if m is None:
        return None
    rest = m.group(3).split(";", 1)[0].strip()
    if rest.startswith("@"):
        url = rest[1:].strip()
        kind = "git" if url.startswith("git+") else "path" if url.startswith("file:") else "url"
        return m.group(1), url, kind
    return m.group(1), rest, "version"


def _py_list(
    out: list[Dep], index: TomlLines, items: object, path: tuple[str, ...], key: str, section: str
) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, str):
            continue
        parsed = pep508(item)
        if parsed is not None:
            line = index.locate(path, key, item)
            out.append(Dep("python", section, parsed[0], parsed[1], parsed[2], line))


def _table_kind(value: object) -> tuple[str, str]:
    """``(spec, kind)`` of a Poetry, Pipfile or Cargo dependency value."""
    if isinstance(value, str):
        return value, "version"
    table = _dict(value)
    if "git" in table:
        return _str(table["git"]), "git"
    if "url" in table or "file" in table:
        return _str(table.get("url") or table.get("file")), "url"
    if "path" in table or table.get("workspace") is True:
        return _str(table.get("path")), "path"
    return _str(table.get("version")), "version"


def _named_tables(
    out: list[Dep], index: TomlLines, table: object, path: tuple[str, ...], eco: str, skip=()
) -> None:
    for name, value in _dict(table).items():
        if name in skip:
            continue
        spec, kind = _table_kind(value)
        out.append(Dep(eco, ".".join(path), name, spec, kind, index.locate(path, name)))


def _pyproject_deps(data: object, lines: tuple[str, ...]) -> list[Dep]:
    index = TomlLines(lines)
    root = _dict(data)
    out: list[Dep] = []
    project = _dict(root.get("project"))
    _py_list(out, index, project.get("dependencies"), ("project",), "dependencies", "project")
    for group, items in _dict(project.get("optional-dependencies")).items():
        _py_list(out, index, items, ("project", "optional-dependencies"), group, f"extra {group}")
    for group, items in _dict(root.get("dependency-groups")).items():
        _py_list(out, index, items, ("dependency-groups",), group, f"group {group}")
    tool = _dict(root.get("tool"))
    poetry = _dict(tool.get("poetry"))
    for key in ("dependencies", "dev-dependencies"):
        _named_tables(
            out, index, poetry.get(key), ("tool", "poetry", key), "python", skip=("python",)
        )
    for group, body in _dict(poetry.get("group")).items():
        path = ("tool", "poetry", "group", group, "dependencies")
        _named_tables(out, index, _dict(body).get("dependencies"), path, "python")
    uv = _dict(tool.get("uv"))
    _py_list(out, index, uv.get("dev-dependencies"), ("tool", "uv"), "dev-dependencies", "uv dev")
    local: set[str] = set()
    for name, value in _dict(uv.get("sources")).items():
        spec, kind = _table_kind(value)
        if kind in ("git", "url"):
            line = index.locate(("tool", "uv", "sources"), name)
            out.append(Dep("python", "tool.uv.sources", name, spec, f"source-{kind}", line))
        elif kind == "path":
            local.add(_pyname(name))
    # A dependency that uv takes from the workspace or a local path is local.
    return [
        Dep(d.ecosystem, d.section, d.name, d.spec, "path", d.line)
        if d.kind == "version" and d.key in local
        else d
        for d in out
    ]


def _pipfile_deps(data: object, lines: tuple[str, ...]) -> list[Dep]:
    index = TomlLines(lines)
    out: list[Dep] = []
    for section in ("packages", "dev-packages"):
        _named_tables(out, index, _dict(data).get(section), (section,), "python")
    return out


_CARGO_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def _cargo_deps(data: object, lines: tuple[str, ...]) -> list[Dep]:
    index = TomlLines(lines)
    root = _dict(data)
    out: list[Dep] = []
    for section in _CARGO_SECTIONS:
        _named_tables(out, index, root.get(section), (section,), "cargo")
    _named_tables(
        out,
        index,
        _dict(root.get("workspace")).get("dependencies"),
        ("workspace", "dependencies"),
        "cargo",
    )
    for cfg, body in _dict(root.get("target")).items():
        for section in _CARGO_SECTIONS:
            _named_tables(out, index, _dict(body).get(section), ("target", cfg, section), "cargo")
    return out


def _strip_hash_comment(line: str) -> str:
    m = re.search(r"(?:^|\s)#", line)
    return line[: m.start()] if m else line


def requirement_lines(lines: tuple[str, ...]) -> Iterator[tuple[int, str]]:
    """``(first line, logical line)`` of a requirements file, comments and continuations removed."""
    buf = ""
    first = 0
    for number, raw in enumerate(lines, start=1):
        text = _strip_hash_comment(raw).rstrip()
        if not buf:
            first = number
        if text.endswith("\\"):
            buf += text[:-1] + " "
            continue
        buf += text
        if buf.strip():
            yield first, buf.strip()
        buf = ""
    if buf.strip():
        yield first, buf.strip()


_REQ_OPTION = re.compile(r"(--?[A-Za-z][A-Za-z-]{0,40})(?:[ =]\s{0,5}(\S{1,4000}))?")
_EGG = re.compile(r"#egg=([A-Za-z0-9._-]{1,200})")


def _requirements_deps(lines: tuple[str, ...]) -> list[Dep]:
    out: list[Dep] = []
    for number, text in requirement_lines(lines):
        editable = False
        if text.startswith("-"):
            m = _REQ_OPTION.match(text)
            if m is None or m.group(1) not in ("-e", "--editable"):
                continue
            editable = True
            text = (m.group(2) or "").strip()
        text = re.split(r"\s--?[A-Za-z]", " " + text, maxsplit=1)[0].strip()
        if not text:
            continue
        if "://" in text.split("@", 1)[0] or text.startswith(("git+", "file:")):
            name = _EGG.search(text)
            kind = (
                "git" if text.startswith("git+") else "path" if text.startswith("file:") else "url"
            )
            out.append(
                Dep("python", "requirements", name.group(1) if name else text, text, kind, number)
            )
            continue
        if text.startswith((".", "/", "~")) or (editable and "/" in text):
            out.append(Dep("python", "requirements", text, text, "path", number))
            continue
        parsed = pep508(text)
        if parsed is not None:
            out.append(Dep("python", "requirements", parsed[0], parsed[1], parsed[2], number))
    return out


_GO_REQUIRE = re.compile(r"\s{0,40}(?:require\s{1,20})?([^\s()]{1,500})\s{1,20}(v[^\s]{1,200})")
_GO_REPLACE = re.compile(
    r"\s{0,40}(?:replace\s{1,20})?([^\s()]{1,500})(?:\s{1,20}v\S{1,200})?\s{1,20}=>\s{1,20}"
    r"([^\s]{1,500})(?:\s{1,20}(v\S{1,200}))?"
)


def _gomod_deps(lines: tuple[str, ...]) -> list[Dep]:
    out: list[Dep] = []
    block = ""
    for number, raw in enumerate(lines, start=1):
        line = raw.split("//", 1)[0].rstrip()
        stripped = line.strip()
        if block:
            if stripped == ")":
                block = ""
                continue
        elif stripped.startswith(("require (", "replace (")) or stripped in (
            "require(",
            "replace(",
        ):
            block = stripped.split("(", 1)[0].strip()
            continue
        directive = block or (stripped.split(None, 1)[0] if stripped else "")
        if directive == "require":
            m = _GO_REQUIRE.match(line)
            if m is not None and m.group(1) != "require":
                out.append(Dep("go", "require", m.group(1), m.group(2), "version", number))
        elif directive == "replace":
            m = _GO_REPLACE.match(line)
            if m is not None:
                target = m.group(2)
                local = target.startswith((".", "/"))
                spec = f"{target} {m.group(3) or ''}".strip()
                out.append(
                    Dep(
                        "go", "replace", m.group(1), spec, "path" if local else "source-git", number
                    )
                )
    return out


_GEM = re.compile(r"\s{0,40}gem\s{1,10}[\"']([^\"']{1,200})[\"'](.{0,2000})")
_GEM_VERSION = re.compile(r"\s{0,10},\s{0,10}[\"']([^\"']{1,100})[\"']")


def _gemfile_deps(lines: tuple[str, ...]) -> list[Dep]:
    out: list[Dep] = []
    for number, raw in enumerate(lines, start=1):
        m = _GEM.match(_strip_hash_comment(raw))
        if m is None:
            continue
        rest = m.group(2)
        if re.search(r"\b(?:git|github|gist|bitbucket)\s{0,3}(?::|=>)", rest):
            kind = "git"
        elif re.search(r"\bpath\s{0,3}(?::|=>)", rest):
            kind = "path"
        else:
            kind = "version"
        versions = []
        pos = 0
        while True:
            v = _GEM_VERSION.match(rest, pos)
            if v is None:
                break
            versions.append(v.group(1))
            pos = v.end()
        out.append(Dep("ruby", "gems", m.group(1), ", ".join(versions), kind, number))
    return out


def manifest_deps(path: str, text: str | None, parsed: object = None) -> list[Dep] | None:
    """The dependencies ``text`` declares, or ``None`` when it is no manifest or unreadable.

    ``parsed`` is the context's parse of ``text`` (JSON or TOML) when there
    is one; otherwise the text is parsed here.
    """
    kind = manifest_kind(path)
    if kind is None or text is None:
        return None
    lines = git_lines(text)
    if kind in ("package.json", "composer.json"):
        data = parsed if parsed is not None else _json(text)
        if not isinstance(data, dict):
            return None
        return _npm_deps(data, lines) if kind == "package.json" else _composer_deps(data, lines)
    if kind in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        data = parsed if parsed is not None else _toml(text)
        if not isinstance(data, dict):
            return None
        if kind == "pyproject.toml":
            return _pyproject_deps(data, lines)
        return _pipfile_deps(data, lines) if kind == "Pipfile" else _cargo_deps(data, lines)
    if kind == "go.mod":
        return _gomod_deps(lines)
    if kind == "Gemfile":
        return _gemfile_deps(lines)
    return _requirements_deps(lines)


def _ctx_deps(ctx: FileContext) -> list[Dep]:
    kind = manifest_kind(ctx.path)
    if kind is None or ctx.new_text is None:
        return []
    parsed: object = None
    if kind in ("package.json", "composer.json"):
        parsed = ctx.json
    elif kind in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        parsed = ctx.toml
    return manifest_deps(ctx.path, ctx.new_text, parsed) or []


def _dep_hit(ctx: FileContext, dep: Dep, evidence: str, message: str) -> Hit:
    if dep.line is None:
        return Hit(1, end_line=max(len(ctx.lines), 1), evidence=evidence, message=message)
    return Hit(
        dep.line, column=_column(ctx, dep.line, dep.name), evidence=evidence, message=message
    )


def _column(ctx: FileContext, line: int, needle: str) -> int | None:
    if not needle or line > len(ctx.lines):
        return None
    index = ctx.lines[line - 1].find(needle)
    return index + 1 if index >= 0 else None


# --- new-dependency / unpinned-version / url-dependency -----------------------------


@rule(
    id="deps/new-dependency",
    severity="note",
    title="New dependency",
    rationale=(
        "Every new dependency brings its maintainers, its own dependencies and its install-time "
        "code into the project."
    ),
    hint="Check that the package is the intended one (spelling, owner) and is maintained.",
    tags={"deps", "supply-chain"},
)
def new_dependency(ctx: FileContext) -> Iterator[Hit]:
    """A dependency name added to a manifest (moving or re-versioning one is not new).

    Local path and workspace dependencies are the project's own code and are
    not reported.
    """
    for dep in _ctx_deps(ctx):
        if dep.kind.startswith("source") or dep.kind == "path":
            continue
        yield _dep_hit(ctx, dep, f"{dep.ecosystem}:{dep.key}", f"New dependency {dep.name}")


_UPPER_BOUND = re.compile(r"(?:==|~=|<|\^|~(?!>)|~>|===)")


def _unpinned(dep: Dep, manifest: str) -> bool:
    spec = dep.spec.strip()
    if dep.kind != "version":
        return False
    if manifest == "package.json":
        if spec in ("", "*", "x", "X", "latest", "next") or re.fullmatch(
            r"[A-Za-z][\w.-]{0,40}", spec
        ):
            return True
        return spec.startswith((">", ">=")) and "<" not in spec
    if manifest in ("Pipfile", "Cargo.toml", "composer.json"):
        return spec in ("", "*") or spec.startswith("dev-")
    if manifest == "pyproject.toml":
        return spec == ""
    if manifest == "requirements":
        return spec == "" or not _UPPER_BOUND.search(spec)
    return False


@rule(
    id="deps/unpinned-version",
    severity="note",
    title="Dependency without a version bound",
    rationale=(
        "A dependency that accepts any version (or any newer one) installs whatever is "
        "published next, including a compromised or breaking release, wherever no lockfile "
        "applies."
    ),
    hint="Give the dependency an upper bound or an exact version, or rely on a lockfile.",
    tags={"deps", "supply-chain"},
)
def unpinned_version(ctx: FileContext) -> Iterator[Hit]:
    """``*``, ``latest``, a dist-tag or a lower bound only (npm); ``*`` (Pipfile, Cargo,
    Composer); no specifier (pyproject); no specifier or no upper bound (requirements files).
    """
    manifest = manifest_kind(ctx.path) or ""
    for dep in _ctx_deps(ctx):
        if _unpinned(dep, manifest):
            spec = dep.spec.strip() or "any version"
            yield _dep_hit(ctx, dep, f"{dep.key} {spec}", f"{dep.name} accepts {spec}")


@rule(
    id="deps/url-dependency",
    severity="warning",
    title="Dependency installed from a URL or Git repository",
    rationale=(
        "A Git or URL dependency bypasses the registry: no immutable version, no registry "
        "malware scanning, and the content can change at the source unless pinned to a commit "
        "or checksum."
    ),
    hint="Use a published registry version, or pin the Git dependency to a full commit hash.",
    tags={"deps", "supply-chain"},
)
def url_dependency(ctx: FileContext) -> Iterator[Hit]:
    """Git, GitHub-shorthand and URL dependencies in every manifest format.

    Includes ``tool.uv.sources`` Git and URL sources and ``go.mod``
    ``replace`` directives that point at another module; local path and
    workspace dependencies are not reported.
    """
    for dep in _ctx_deps(ctx):
        if dep.kind in ("git", "url", "source-git", "source-url"):
            what = "Git" if "git" in dep.kind else "URL"
            yield _dep_hit(
                ctx, dep, f"{dep.key} {dep.spec}", f"{dep.name} comes from a {what} source"
            )


# --- install-script-added --------------------------------------------------------------

_NPM_HOOKS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish"}
)
_COMPOSER_HOOKS = frozenset(
    {
        "pre-install-cmd",
        "post-install-cmd",
        "pre-update-cmd",
        "post-update-cmd",
        "pre-autoload-dump",
        "post-autoload-dump",
        "post-root-package-install",
        "post-create-project-cmd",
    }
)
_BUILD_FILES = frozenset({"build.rs", "binding.gyp"})


@rule(
    id="deps/install-script-added",
    severity="warning",
    title="Install-time script added or changed",
    scope="file",
    rationale=(
        "Install hooks run automatically on every machine and CI job that installs the "
        "project, before any review of what they do."
    ),
    hint="Review the script as code that runs on install; prefer an explicit build step.",
    tags={"deps", "supply-chain"},
)
def install_script_added(ctx: FileContext) -> Iterator[Hit]:
    """A new or changed install hook.

    npm lifecycle scripts (``preinstall``, ``install``, ``postinstall``,
    ``prepare`` and the like) and Composer install/update hooks, compared
    with the old side; a Cargo ``package.build`` setting; an added
    ``build.rs`` or ``binding.gyp`` (npm runs ``node-gyp`` for it);
    ``build-system.backend-path`` (an in-tree build backend).
    """
    name = _base(ctx.path)
    if name in _BUILD_FILES and ctx.change.status is FileStatus.ADDED:
        yield Hit(None, message=f"{name} added; it runs at build or install time")
        return
    if name in ("package.json", "composer.json"):
        hooks = _NPM_HOOKS if name == "package.json" else _COMPOSER_HOOKS
        new = _dict(_dict(ctx.json).get("scripts"))
        old = _dict(_dict(ctx.old_json).get("scripts"))
        keys = json_key_lines(ctx.lines)
        for hook, command in new.items():
            if hook in hooks and old.get(hook) != command:
                line = json_locate(keys, "scripts", hook)
                if line is not None:
                    yield Hit(
                        line,
                        column=_column(ctx, line, hook),
                        message=f"Install hook {hook} added or changed",
                    )
    elif name in ("Cargo.toml", "pyproject.toml"):
        section, key = (
            ("package", "build") if name == "Cargo.toml" else ("build-system", "backend-path")
        )
        new_value = _dict(_dict(ctx.toml).get(section)).get(key)
        old_value = _dict(_dict(ctx.old_toml).get(section)).get(key)
        if new_value is not None and new_value != old_value and new_value is not False:
            line = TomlLines(ctx.lines).locate((section,), key)
            if line is not None:
                yield Hit(
                    line,
                    column=_column(ctx, line, key),
                    message=f"{section}.{key} added or changed",
                )


# --- Registry configuration -----------------------------------------------------------------

_DEFAULT_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "pypi.python.org",
        "files.pythonhosted.org",
        "index.crates.io",
        "crates.io",
        "rubygems.org",
        "repo.packagist.org",
        "packagist.org",
    }
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]", "::1"})
_URL = re.compile(
    r"(?:[a-z0-9+]{1,20}\+)?([a-z][a-z0-9+.-]{0,20})://(?:[^@/\s]{1,200}@)?([^/:\s?#]{1,253})(?::[0-9]{1,5})?([^\s?#]{0,2000})",
    re.I,
)


def url_host(url: str) -> str | None:
    m = _URL.match(url.strip())
    return m.group(2).lower() if m is not None else None


def is_default_registry(url: str) -> bool:
    m = _URL.match(url.strip())
    if m is None:
        return False
    host = m.group(2).lower()
    if host == "github.com":
        return m.group(3).rstrip("/").lower() == "/rust-lang/crates.io-index"
    return host in _DEFAULT_HOSTS


def is_plain_http(url: str) -> bool:
    m = _URL.match(url.strip())
    return m is not None and m.group(1).lower() == "http" and m.group(2).lower() not in _LOCAL_HOSTS


@dataclass(frozen=True, slots=True)
class Setting:
    """A registry setting: ``kind`` is ``url`` (a registry or index), ``name`` (a
    replacement registry chosen by name) or ``insecure`` (TLS or host checks off).

    ``scoped`` marks a registry that only serves packages that name it (an npm
    scope, an explicit uv index, a Cargo alternate registry) and so cannot
    shadow a public package.
    """

    line: int
    key: str
    value: str
    kind: str
    scoped: bool = False


def _placeholder(value: str) -> bool:
    return "${" in value or value.startswith("$") or "%(" in value


def _ini_settings(lines: tuple[str, ...], url_keys, insecure) -> Iterator[Setting]:
    """``key = value`` (``key value`` for .yarnrc) lines; continuation lines extend a value."""
    last: str | None = None
    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped[0] in "#;[":
            last = None
            continue
        if raw[:1] in " \t" and last is not None:
            key, value = last, stripped
        else:
            m = re.match(r"([^=\s]{1,200})\s{0,10}(?:=\s{0,10}|\s{1,10})(.{0,4000})", stripped)
            if m is None:
                continue
            key, value = m.group(1).strip("\"'").lower(), m.group(2).strip().strip("\"'")
            last = key
        if any(key == k or key.endswith(":" + k) for k in url_keys):
            for part in value.split():
                if not _placeholder(part):
                    yield Setting(number, key, part, "url", scoped=key.startswith("@"))
        elif key in insecure and value and (insecure[key] == "*" or value.lower() in insecure[key]):
            yield Setting(number, key, value, "insecure")


def _requirements_settings(lines: tuple[str, ...]) -> Iterator[Setting]:
    for number, text in requirement_lines(lines):
        for m in re.finditer(
            r"(?:^|\s)(-i|--index-url|--extra-index-url|-f|--find-links|"
            r"--trusted-host)(?:\s{1,10}|=)(\S{1,4000})",
            text,
        ):
            key, value = m.group(1), m.group(2)
            if key == "--trusted-host":
                yield Setting(number, key, value, "insecure")
            elif "://" in value and not _placeholder(value):
                yield Setting(number, key, value, "url")


def _toml_settings(ctx: FileContext, name: str) -> Iterator[Setting]:
    data = ctx.toml
    if data is None:
        return
    index = TomlLines(ctx.lines)

    def at(
        path: tuple[str, ...],
        key: str,
        value: str,
        kind: str,
        i: int | None = None,
        scoped: bool = False,
    ) -> None:
        tables = index.find(path, i) if i is not None else index.find(path)
        line = None
        for table in tables:
            line = index.key_line(table, key)
            if line is not None:
                break
        if line is None:
            line = index.locate(path, key)
        if line is not None and not _placeholder(value):
            found.append(Setting(line, key, value, kind, scoped))

    found: list[Setting] = []
    if name in ("pyproject.toml", "uv.toml"):
        uv = _dict(_dict(data.get("tool")).get("uv")) if name == "pyproject.toml" else data
        base = ("tool", "uv") if name == "pyproject.toml" else ()
        for key in ("index-url", "extra-index-url", "find-links"):
            values = uv.get(key)
            for value in values if isinstance(values, list) else [values]:
                if isinstance(value, str):
                    at(base, key, value, "url")
        indexes = uv.get("index")
        for i, entry in enumerate(indexes if isinstance(indexes, list) else []):
            table = _dict(entry)
            if isinstance(table.get("url"), str):
                # explicit = true: used only by packages that name it in tool.uv.sources
                scoped = table.get("explicit") is True and table.get("default") is not True
                at((*base, "index"), "url", table["url"], "url", i, scoped)  # type: ignore[arg-type]
        hosts = uv.get("allow-insecure-host")
        for value in hosts if isinstance(hosts, list) else []:
            if isinstance(value, str):
                at(base, "allow-insecure-host", value, "insecure")
        tool = _dict(data.get("tool")) if name == "pyproject.toml" else {}
        for tool_name in ("poetry", "pdm"):
            sources = _dict(tool.get(tool_name)).get("source")
            for i, entry in enumerate(sources if isinstance(sources, list) else []):
                url = _dict(entry).get("url")
                priority = _str(_dict(entry).get("priority")).lower()
                # Poetry: explicit sources serve only packages that name them, and
                # supplemental ones only packages no primary source has.
                scoped = tool_name == "poetry" and priority in ("explicit", "supplemental")
                if isinstance(url, str):
                    at(("tool", tool_name, "source"), "url", url, "url", i, scoped)
    elif name == "Pipfile":
        sources = data.get("source")
        for i, entry in enumerate(sources if isinstance(sources, list) else []):
            table = _dict(entry)
            if isinstance(table.get("url"), str):
                at(("source",), "url", table["url"], "url", i)  # type: ignore[arg-type]
            if table.get("verify_ssl") is False:
                at(("source",), "verify_ssl", "false", "insecure", i)
    else:  # .cargo/config.toml
        for source, table in _dict(data.get("source")).items():
            table = _dict(table)
            if source == "crates-io" and isinstance(table.get("replace-with"), str):
                at(("source", source), "replace-with", table["replace-with"], "name")  # type: ignore[arg-type]
            for key in ("registry", "local-registry", "directory"):
                if isinstance(table.get(key), str):
                    kind = "url" if key == "registry" else "name"
                    # a source is inert until crates-io's replace-with names it
                    scoped = source != "crates-io"
                    at(("source", source), key, table[key], kind, None, scoped)  # type: ignore[arg-type]
        for registry, table in _dict(data.get("registries")).items():
            if isinstance(_dict(table).get("index"), str):
                index_url = _dict(table)["index"]
                at(("registries", registry), "index", index_url, "url", None, True)  # type: ignore[arg-type]
    yield from found


def _yarnrc_yml_settings(ctx: FileContext) -> Iterator[Setting]:
    result = ctx.yaml
    if result is None:
        return
    for document in result.documents:
        root = document.root
        if not isinstance(root, YamlMap):
            continue
        maps = [(root, False)]
        scopes = root.get("npmScopes")
        if isinstance(scopes, YamlMap):
            maps.extend((e.value, True) for e in scopes.entries if isinstance(e.value, YamlMap))
        for node, scoped in maps:
            server = node.get("npmRegistryServer")
            if isinstance(server, YamlScalar) and not _placeholder(server.value):
                yield Setting(
                    server.start_line, "npmRegistryServer", server.value.strip(), "url", scoped
                )
        ssl = root.get("enableStrictSsl")
        if isinstance(ssl, YamlScalar) and ssl.value.strip().lower() == "false":
            yield Setting(ssl.start_line, "enableStrictSsl", "false", "insecure")
        allow = root.get("unsafeHttpWhitelist")
        if isinstance(allow, YamlSeq):
            for item in allow.items:
                if isinstance(item, YamlScalar):
                    yield Setting(item.start_line, "unsafeHttpWhitelist", item.value, "insecure")


_GEM_SOURCE = re.compile(r"\s{0,40}source\s{1,10}\(?\s{0,5}[\"']([^\"']{1,2000})[\"']")


def registry_settings(ctx: FileContext) -> Iterator[Setting]:
    """Every registry or index setting of a registry config file or manifest."""
    path, name = ctx.path, _base(ctx.path)
    lines = ctx.lines
    if name == ".npmrc" or name == ".yarnrc":
        yield from _ini_settings(lines, ("registry",), {"strict-ssl": ("false",)})
    elif name == ".yarnrc.yml":
        yield from _yarnrc_yml_settings(ctx)
    elif name in ("pip.conf", "pip.ini"):
        yield from _ini_settings(
            lines, ("index-url", "extra-index-url", "find-links"), {"trusted-host": "*"}
        )
    elif _is_requirements(path):
        yield from _requirements_settings(lines)
    elif name in ("pyproject.toml", "uv.toml", "Pipfile"):
        yield from _toml_settings(ctx, name)
    elif name in ("config.toml", "config") and _dir(path).rsplit("/", 1)[-1] == ".cargo":
        yield from _toml_settings(ctx, "cargo")
    elif name == "Gemfile":
        for number, raw in enumerate(lines, start=1):
            m = _GEM_SOURCE.match(raw)
            if m is not None:
                # source "..." do ... end serves only the gems inside the block
                scoped = bool(re.search(r"\bdo\s{0,10}(?:\|[^|]{0,100}\|)?\s{0,10}\Z", raw))
                yield Setting(number, "source", m.group(1), "url", scoped)


@rule(
    id="deps/registry-override",
    severity="error",
    title="Package registry redirected",
    rationale=(
        "Pointing installs at another registry or index (or adding an extra index, which "
        "enables dependency confusion) decides where every dependency's code comes from; one "
        "line can swap the whole supply chain. A registry that only serves packages naming it "
        "(an npm scope, an explicit index) cannot shadow public packages and is a warning."
    ),
    hint=(
        "Confirm the registry is the organization's own; prefer scoped or explicit per-package "
        "indexes over replacing or extending the default."
    ),
    tags={"deps", "supply-chain"},
)
def registry_override(ctx: FileContext) -> Iterator[Hit]:
    """A registry, index or source replacement other than the public default.

    ``error`` for settings that replace or extend the default for every
    package: npm/Yarn ``registry`` and root ``npmRegistryServer``, pip
    ``index-url``, ``extra-index-url`` and ``find-links`` (dependency
    confusion), uv ``index-url``/``extra-index-url`` and indexes that are
    not ``explicit``, Poetry sources other than ``explicit``/``supplemental``,
    PDM and Pipfile sources (both merge with PyPI), Cargo crates.io
    ``replace-with``, and a global Gemfile ``source``. ``warning`` for
    registries only packages that name them use: npm ``@scope:registry``
    and Yarn ``npmScopes``, uv ``explicit = true`` indexes, Poetry
    ``explicit``/``supplemental`` sources (a supplemental source is asked
    only for packages no primary source has), Cargo ``[registries]`` and
    ``[source.*]`` entries without ``replace-with``, and Gemfile
    ``source ... do`` blocks. A scope that also exists publicly is still
    redirected; the warning asks a human to confirm it.

    Read from ``.npmrc`` (``registry``, ``@scope:registry``), ``.yarnrc``,
    ``.yarnrc.yml`` (``npmRegistryServer``, also under ``npmScopes``),
    ``pip.conf``/``pip.ini`` and requirements files (``index-url``,
    ``extra-index-url``, ``find-links``), ``pyproject.toml``/``uv.toml``
    (uv indexes, Poetry and PDM sources), ``Pipfile`` sources,
    ``.cargo/config.toml`` (crates.io ``replace-with``, ``[registries]``)
    and Gemfile ``source``. Values from environment variables are not
    judged. Default registries (npmjs, PyPI, crates.io, RubyGems,
    Packagist) and local test registries (``localhost``, ``127.0.0.1``)
    are not reported.
    """
    for setting in registry_settings(ctx):
        if setting.kind == "insecure":
            continue
        if setting.kind == "url" and (
            "://" not in setting.value
            or is_default_registry(setting.value)
            or url_host(setting.value) in _LOCAL_HOSTS
        ):
            continue  # a local directory (find-links), the default, or a test registry
        yield Hit(
            setting.line,
            column=_column(ctx, setting.line, setting.value),
            evidence=f"{setting.key} {setting.value}",
            message=f"{setting.key} set to {setting.value}"
            + (" (only for packages that name it)" if setting.scoped else ""),
            severity="warning" if setting.scoped else None,
        )


@rule(
    id="deps/insecure-registry",
    severity="warning",
    title="Packages fetched without TLS or host verification",
    rationale=(
        "Plain http registries, disabled certificate checks and trusted hosts let anyone on "
        "the network path replace packages during install."
    ),
    hint="Use https registries and keep TLS verification on.",
    tags={"deps", "supply-chain", "tls"},
)
def insecure_registry(ctx: FileContext) -> Iterator[Hit]:
    """``http://`` registries and indexes (not localhost), ``strict-ssl=false``,
    ``enableStrictSsl: false``, ``unsafeHttpWhitelist``, ``trusted-host``,
    uv ``allow-insecure-host``, Pipfile ``verify_ssl = false``, and lockfile
    entries resolved over ``http://``.
    """
    for setting in registry_settings(ctx):
        if setting.kind == "insecure" or (setting.kind == "url" and is_plain_http(setting.value)):
            yield Hit(
                setting.line,
                column=_column(ctx, setting.line, setting.value),
                evidence=f"{setting.key} {setting.value}",
                message=f"{setting.key} {setting.value} turns off transport security",
            )
    if _base(ctx.path) in LOCKFILES and ctx.new_text is not None:
        entries = lock_entries(ctx.path, ctx.new_text, ctx)
        for entry in entries or ():
            if entry.line is not None and is_plain_http(entry.raw.removeprefix("git+")):
                yield Hit(
                    entry.line,
                    evidence=f"{entry.key} {entry.raw}",
                    message=f"{entry.key} is downloaded over plain http",
                )


# --- Lockfiles --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LockEntry:
    """One locked package: its key, raw source text and where that text is."""

    key: str
    raw: str
    line: int | None


_NPM_HOST_ALIASES = {"registry.yarnpkg.com": "registry.npmjs.org"}
_CRATES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)


def normalize_source(raw: str) -> str:
    """The part of a source that names where code comes from (host, or Git repository)."""
    s = raw.strip()
    if s.rstrip("/") in (c.rstrip("/") for c in _CRATES):
        return "crates.io"
    s = s.split("#", 1)[0]
    git = s.startswith(("git+", "git://", "git@", "ssh://")) or s.endswith(".git")
    if git:
        s = s.removeprefix("git+").split("?", 1)[0]
        m = re.match(
            r"(?:[a-z0-9+.-]{1,20}://)?(?:[^@/\s]{1,200}@)?([^/:\s]{1,253})(?::[0-9]{1,5}(?=/))?[:/]?(.{0,2000})",
            s,
            re.I,
        )
        if m is None:
            return "git:" + s
        return (
            "git:" + m.group(1).lower() + "/" + m.group(2).removesuffix(".git").strip("/").lower()
        )
    for prefix in ("registry+", "sparse+"):
        if s.startswith(prefix):
            return "registry:" + s[len(prefix) :].rstrip("/").lower()
    host = url_host(s)
    if host is not None:
        return _NPM_HOST_ALIASES.get(host, host)
    return s


_RESOLVED = re.compile(r'\s{0,80}"resolved"\s{0,5}:\s{0,5}"([^"\n]{1,4000})"')
_JSON_URL = re.compile(r'\s{0,80}"url"\s{0,5}:\s{0,5}"([^"\n]{1,4000})"')


def _first_lines(lines: tuple[str, ...], pattern: re.Pattern[str]) -> dict[str, int]:
    found: dict[str, int] = {}
    for number, line in enumerate(lines, start=1):
        m = pattern.match(line)
        if m is not None:
            found.setdefault(m.group(1).replace("\\/", "/"), number)
    return found


def _npm_lock(data: object, lines: tuple[str, ...]) -> list[LockEntry]:
    where = _first_lines(lines, _RESOLVED)
    out: list[LockEntry] = []
    packages = _dict(data).get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            resolved = _dict(entry).get("resolved")
            if key and isinstance(resolved, str):
                out.append(LockEntry(key, resolved, where.get(resolved)))
        return out

    def walk(deps: object, prefix: str, depth: int) -> None:
        if depth > 64:
            return
        for name, entry in _dict(deps).items():
            resolved = _dict(entry).get("resolved")
            key = f"{prefix}{name}"
            if isinstance(resolved, str):
                out.append(LockEntry(key, resolved, where.get(resolved)))
            walk(_dict(entry).get("dependencies"), key + ">", depth + 1)

    walk(_dict(data).get("dependencies"), "", 0)
    return out


_YARN_RESOLVED = re.compile(r"\s{2,8}resolved\s{1,5}\"?([^\"\s]{1,4000})\"?")


def _yarn_lock(text: str, lines: tuple[str, ...]) -> list[LockEntry] | None:
    if any(line.startswith("__metadata:") for line in lines[:50]):
        result = yamlish.parse(text.removeprefix("﻿"))
        if result.errors or result.unsupported:
            return None
        out: list[LockEntry] = []
        for document in result.documents:
            if not isinstance(document.root, YamlMap):
                continue
            for entry in document.root.entries:
                if entry.key_text == "__metadata" or not isinstance(entry.value, YamlMap):
                    continue
                resolution = entry.value.get("resolution")
                if not isinstance(resolution, YamlScalar):
                    continue
                value = resolution.value
                at = value.find("@", 1)
                source = value[at + 1 :] if at > 0 else value
                protocol = source.split(":", 1)[0]
                if protocol in ("workspace", "patch", "portal", "link", "file", "exec"):
                    continue
                raw = "npm" if protocol == "npm" else source
                out.append(LockEntry(entry.key_text, raw, resolution.start_line))
        return out
    out = []
    key = ""
    for number, line in enumerate(lines, start=1):
        if (
            line
            and not line[0].isspace()
            and not line.startswith("#")
            and line.rstrip().endswith(":")
        ):
            key = line.rstrip()[:-1].strip()
            continue
        m = _YARN_RESOLVED.match(line)
        if m is not None and key:
            out.append(LockEntry(key, m.group(1), number))
    return out


def _pnpm_lock(result: yamlish.YamlResult | None) -> list[LockEntry] | None:
    if result is None or result.errors:
        return None
    out: list[LockEntry] = []
    for document in result.documents:
        if not isinstance(document.root, YamlMap):
            continue
        packages = document.root.get("packages")
        if not isinstance(packages, YamlMap):
            continue
        for entry in packages.entries:
            body = entry.value
            resolution = body.get("resolution") if isinstance(body, YamlMap) else None
            if not isinstance(resolution, YamlMap):
                continue
            for field in ("tarball", "repo"):
                node = resolution.get(field)
                if isinstance(node, YamlScalar):
                    out.append(LockEntry(entry.key_text, node.value, node.start_line))
                    break
            else:
                out.append(LockEntry(entry.key_text, "registry", entry.key_line))
    return out


def _toml_packages(data: object, lines: tuple[str, ...], eco: str) -> list[LockEntry]:
    index = TomlLines(lines)
    blocks = index.find(("package",))
    out: list[LockEntry] = []
    packages = _dict(data).get("package")
    for i, package in enumerate(packages if isinstance(packages, list) else []):
        package = _dict(package)
        name = _str(package.get("name"))
        version = _str(package.get("version"))
        source = package.get("source")
        raw = ""
        if eco == "cargo":
            raw = _str(source)
        elif eco == "uv":
            table = _dict(source)
            for field in ("registry", "git", "url"):
                if isinstance(table.get(field), str):
                    raw = table[field] if field != "git" else "git+" + table[field]  # type: ignore[operator]
                    break
        else:  # poetry
            table = _dict(source)
            if isinstance(table.get("url"), str):
                raw = ("git+" if table.get("type") == "git" else "") + table["url"]  # type: ignore[operator]
            elif not table:
                raw = "pypi"
        if not name or not raw:
            continue
        line = None
        if i < len(blocks):
            block = blocks[i]
            line = index.key_line(block, "source")
            if line is None:
                for sub in index.find(("package", "source")):
                    if (
                        block.header
                        < sub.header
                        <= (blocks[i + 1].header if i + 1 < len(blocks) else len(lines) + 1)
                    ):
                        line = index.key_line(sub, "url") or sub.header
                        break
            if line is None:
                line = block.header
        out.append(LockEntry(f"{name} {version}", raw, line))
    return out


def _go_sum(lines: tuple[str, ...]) -> list[LockEntry]:
    out: list[LockEntry] = []
    for number, line in enumerate(lines, start=1):
        parts = line.split()
        if len(parts) == 3:
            out.append(LockEntry(f"{parts[0]} {parts[1]}", "checksum " + parts[2], number))
    return out


def _gemfile_lock(lines: tuple[str, ...]) -> list[LockEntry]:
    out: list[LockEntry] = []
    section = ""
    remote = ""
    remote_line = 0
    in_specs = False
    for number, line in enumerate(lines, start=1):
        if line and not line[0].isspace():
            section, remote, in_specs = line.strip(), "", False
            continue
        stripped = line.strip()
        if stripped.startswith("remote:"):
            remote, remote_line = stripped[len("remote:") :].strip(), number
        elif stripped == "specs:":
            in_specs = True
        elif in_specs and line.startswith("    ") and not line.startswith("     "):
            name = stripped.split(" ", 1)[0]
            if section in ("GEM", "GIT", "PLUGIN SOURCE") and remote:
                raw = remote if section == "GEM" else "git+" + remote
                out.append(LockEntry(name, raw, remote_line))
            elif section == "PATH":
                out.append(LockEntry(name, "path:" + remote, remote_line or number))
    return out


def _composer_lock(data: object, lines: tuple[str, ...]) -> list[LockEntry]:
    where = _first_lines(lines, _JSON_URL)
    out: list[LockEntry] = []
    for section in ("packages", "packages-dev"):
        items = _dict(data).get(section)
        for package in items if isinstance(items, list) else []:
            package = _dict(package)
            name = _str(package.get("name"))
            url = _str(_dict(package.get("source")).get("url")) or _str(
                _dict(package.get("dist")).get("url")
            )
            if name and url:
                out.append(LockEntry(name, url, where.get(url)))
    return out


def lock_entries(path: str, text: str, ctx: FileContext | None = None) -> list[LockEntry] | None:
    """The locked packages of ``text``, or ``None`` when it cannot be read.

    ``ctx`` (whose new side is ``text``) lends its cached JSON/TOML/YAML parse.
    """
    name = _base(path)
    lines = git_lines(text)
    if name in ("package-lock.json", "npm-shrinkwrap.json", "composer.lock"):
        data = ctx.json if ctx is not None else _json(text)
        if not isinstance(data, dict):
            return None
        return _composer_lock(data, lines) if name == "composer.lock" else _npm_lock(data, lines)
    if name == "yarn.lock":
        return _yarn_lock(text, lines)
    if name == "pnpm-lock.yaml":
        return _pnpm_lock(ctx.yaml if ctx is not None else yamlish.parse(text.removeprefix("﻿")))
    if name in ("uv.lock", "poetry.lock", "Cargo.lock"):
        data = ctx.toml if ctx is not None else _toml(text)
        if not isinstance(data, dict):
            return None
        eco = {"uv.lock": "uv", "poetry.lock": "poetry", "Cargo.lock": "cargo"}[name]
        return _toml_packages(data, lines, eco)
    if name == "go.sum":
        return _go_sum(lines)
    if name == "Gemfile.lock":
        return _gemfile_lock(lines)
    return []


_SOURCE_CHECKED = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "uv.lock",
        "poetry.lock",
        "Cargo.lock",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
    }
)


@rule(
    id="deps/lockfile-source-changed",
    severity="error",
    title="Locked package now comes from another source",
    scope="file",
    rationale=(
        "Lockfile diffs are rarely read. Changing where an already-locked package is downloaded "
        "from (another registry host or Git repository), or its go.sum checksum, swaps its code "
        "without any visible version change."
    ),
    hint="Regenerate the lockfile from the manifest with the official registry and compare.",
    tags={"deps", "supply-chain"},
)
def lockfile_source_changed(ctx: FileContext) -> Iterator[Hit]:
    """An existing lockfile entry whose source changed.

    Entries are keyed per format (install path in ``package-lock.json``,
    descriptor in ``yarn.lock`` v1 and Berry, package key in
    ``pnpm-lock.yaml``, name and version in ``uv.lock``/``poetry.lock``/
    ``Cargo.lock``, module and version in ``go.sum``, gem name in
    ``Gemfile.lock``, package name in ``composer.lock``). The source is the
    registry host or Git repository (``registry.yarnpkg.com`` counts as
    npmjs, the crates.io Git and sparse indexes as one); for ``go.sum`` it
    is the checksum. Version bumps on the same source are not reported. A
    new side that cannot be read makes coverage partial.
    """
    if _base(ctx.path) not in _SOURCE_CHECKED or ctx.old_text is None or ctx.new_text is None:
        return
    new = lock_entries(ctx.path, ctx.new_text, ctx)
    if new is None:
        raise PartialCoverage("lockfile could not be read")
    old = lock_entries(ctx.old_path or ctx.path, ctx.old_text)
    if not old:
        return
    before: dict[str, str] = {}
    for entry in old:
        before.setdefault(entry.key, normalize_source(entry.raw))
    for entry in new:
        if entry.key not in before:
            continue
        was, now = before[entry.key], normalize_source(entry.raw)
        if was != now:
            line = entry.line or 1
            end = None if entry.line else max(len(ctx.lines), 1)
            yield Hit(
                line,
                end_line=end,
                evidence=f"{entry.key}: {was} -> {now}",
                message=f"{entry.key} changed source from {was} to {now}",
            )


# --- lockfile-mismatch ---------------------------------------------------------------------


def _parsed(f: FileContext, side: str) -> object:
    kind = manifest_kind(f.path)
    if kind in ("package.json", "composer.json"):
        return f.json if side == "new" else f.old_json
    if kind in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        return f.toml if side == "new" else f.old_toml
    return None


def _dep_set(f: FileContext, side: str) -> frozenset[tuple[str, str, str, str]]:
    text = f.new_text if side == "new" else f.old_text
    path = f.path if side == "new" else (f.old_path or f.path)
    deps = manifest_deps(path, text, _parsed(f, side)) or []
    return frozenset((d.section, d.key, d.spec.strip(), d.kind) for d in deps)


def _expects_lock(f: FileContext) -> bool:
    name = _base(f.path)
    if name != "pyproject.toml":
        return name in MANIFESTS
    for data in (f.toml, f.old_toml):
        tool = _dict(_dict(data).get("tool"))
        if any(k in tool for k in ("poetry", "uv", "pdm")):
            return True
    return False


def _within(child_dir: str, parent_dir: str) -> bool:
    return not parent_dir or child_dir == parent_dir or child_dir.startswith(parent_dir + "/")


def _first_change(f: FileContext) -> int | None:
    if f.change.status is not FileStatus.MODIFIED:
        return None
    changed = f.added_lines | f.deletion_points
    return min(changed) if changed else None


@rule(
    id="deps/lockfile-mismatch",
    severity="warning",
    title="Manifest and lockfile changed apart",
    scope="change",
    rationale=(
        "A dependency change without the lockfile change installs something nobody reviewed "
        "(or fails a frozen install); a lockfile change without a manifest change alters "
        "installed code where reviewers seldom look."
    ),
    hint=(
        "Change dependencies through the package manager and commit manifest and lockfile together."
    ),
    tags={"deps", "supply-chain"},
)
def lockfile_mismatch(ctx: ChangeContext) -> Iterator[Hit]:
    """Per ecosystem (npm, Python, Cargo, Go, Ruby, Composer).

    A manifest whose declared dependencies changed needs a lockfile change
    of its ecosystem in its directory or an ancestor (workspaces); a
    ``pyproject.toml`` only when it configures Poetry, uv or PDM, and
    requirements files never (they are their own lock). A changed lockfile
    needs some change to a manifest of its ecosystem (or a ``.gemspec``
    for ``Gemfile.lock``) in its directory or below. The change only shows
    changed files, so a project that keeps no lockfile at all is reported
    too: the message says so.
    """
    files = [f for f in ctx.files if f.kind is FileKind.TEXT]
    locks = [(f, LOCKFILES[_base(f.path)]) for f in files if _base(f.path) in LOCKFILES]
    manifests = [(f, MANIFESTS[_base(f.path)]) for f in files if _base(f.path) in MANIFESTS]
    gemspecs = [f for f in files if f.path.endswith(".gemspec")]
    for f, eco in manifests:
        if not _expects_lock(f) or _dep_set(f, "new") == _dep_set(f, "old"):
            continue
        here = _dir(f.path)
        if any(e == eco and _within(here, _dir(lock.path)) for lock, e in locks):
            continue
        names = sorted({n for n, e in LOCKFILES.items() if e == eco and n != "Pipfile.lock"})
        if _base(f.path) == "Pipfile":
            names = ["Pipfile.lock"]
        yield Hit(
            _first_change(f),
            path=f.path,
            message=f"Dependencies changed without a lockfile change ({', '.join(names)}); "
            "fine only if the project keeps no lockfile",
        )
    for f, eco in locks:
        here = _dir(f.path)
        related = [m for m, e in manifests if e == eco and _within(_dir(m.path), here)]
        if eco == "ruby":
            related += [g for g in gemspecs if _within(_dir(g.path), here)]
        if related:
            continue
        yield Hit(
            _first_change(f),
            path=f.path,
            message=f"{_base(f.path)} changed without any manifest change",
        )


# --- Submodules -----------------------------------------------------------------------------

_SUBMODULE_HEADER = re.compile(r"\s{0,40}\[\s{0,5}submodule\s{1,10}\"([^\"\n]{1,500})\"\s{0,5}\]")
_SUBMODULE_KEY = re.compile(r"\s{0,40}(path|url)\s{0,10}=\s{0,10}(.{1,4000}?)\s{0,40}\Z")


def gitmodules(lines: tuple[str, ...]) -> dict[str, dict[str, tuple[str, int]]]:
    """``{name: {"path"|"url": (value, line)}}`` of a ``.gitmodules`` file."""
    out: dict[str, dict[str, tuple[str, int]]] = {}
    current: dict[str, tuple[str, int]] | None = None
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        m = _SUBMODULE_HEADER.match(line)
        if m is not None:
            current = out.setdefault(m.group(1), {})
            continue
        if stripped.startswith("["):
            current = None
            continue
        k = _SUBMODULE_KEY.match(line)
        if k is not None and current is not None:
            current[k.group(1)] = (k.group(2).strip().strip('"'), number)
    return out


def normalize_repo(url: str) -> str:
    """``host/path`` of a Git URL (scheme, user, ``.git`` and case of the host dropped)."""
    s = url.strip()
    m = re.match(
        r"(?:[a-z][a-z0-9+.-]{0,20}://)?(?:[^@/\s]{1,200}@)?([^/:\s]{1,253})(?::[0-9]{1,5}(?=/))?[:/](.{0,2000})",
        s,
        re.I,
    )
    if m is None or s.startswith((".", "/")):
        return s.rstrip("/")
    return m.group(1).lower() + "/" + m.group(2).rstrip("/").removesuffix(".git")


@rule(
    id="deps/submodule-url-changed",
    severity="error",
    title="Submodule now points at another repository",
    scope="file",
    rationale=(
        "Changing a submodule's URL swaps the repository its code is fetched from; the commit "
        "pointer may look unchanged while the code behind it now comes from someone else."
    ),
    hint="Confirm the new repository is the intended, trusted source.",
    tags={"deps", "supply-chain"},
)
def submodule_url_changed(ctx: FileContext) -> Iterator[Hit]:
    """A ``.gitmodules`` URL changed for a submodule of the same name or path.

    URLs are compared as host and path, so switching between HTTPS and SSH,
    adding ``.git`` or changing the host's case is not a change. New and
    removed submodules are ``deps/submodule-changed``.
    """
    if _base(ctx.path) != ".gitmodules" or ctx.old_text is None or ctx.new_text is None:
        return
    old = gitmodules(ctx.old_lines)
    old_by_path = {v["path"][0]: v for v in old.values() if "path" in v}
    for name, entry in gitmodules(ctx.lines).items():
        if "url" not in entry:
            continue
        before = old.get(name)
        if before is None and "path" in entry:
            before = old_by_path.get(entry["path"][0])
        if before is None or "url" not in before:
            continue
        url, line = entry["url"]
        if normalize_repo(url) != normalize_repo(before["url"][0]):
            yield Hit(
                line,
                column=_column(ctx, line, url),
                evidence=f"{name}: {before['url'][0]} -> {url}",
                message=f"Submodule {name} URL changed from {before['url'][0]} to {url}",
            )


@rule(
    id="deps/submodule-changed",
    severity="warning",
    title="Submodule added, removed or moved to another commit",
    scope="file",
    kinds={"submodule"},
    rationale=(
        "A submodule pointer change pulls in another commit of an external repository; the diff "
        "shows only two hashes, none of the code."
    ),
    hint="Review the submodule's own history between the two commits.",
    tags={"deps", "supply-chain"},
)
def submodule_changed(ctx: FileContext) -> Iterator[Hit]:
    """Any submodule (gitlink) change: added, removed, renamed or a new commit."""
    change = ctx.change
    old, new = change.submodule_old, change.submodule_new
    if change.status is FileStatus.ADDED:
        message = f"Submodule {ctx.path} added at {(new or '?')[:12]}"
    elif change.status is FileStatus.DELETED:
        message = f"Submodule {ctx.path} removed"
    elif old and new and old != new:
        message = f"Submodule {ctx.path} moved from {old[:12]} to {new[:12]}"
    else:
        message = f"Submodule {ctx.path} {change.status.value}"
    yield Hit(None, message=message)
