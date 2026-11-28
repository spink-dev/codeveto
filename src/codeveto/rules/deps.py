"""Deps pack (SPEC 6.1): manifests, lockfiles, registry configuration and submodules.

Structured files are read with the context's parsers (``json``, ``toml``,
``yaml``; ``tomllib`` and ``yamlish`` for the other side of a change or a
lockfile in a text-named file), text formats (``requirements*.txt``,
``go.mod``, ``go.sum``, ``Gemfile``, ``Gemfile.lock``, ``yarn.lock`` v1,
``.npmrc``, ``pip.conf``, ``.gitmodules``) line by line. Parsed values only
locate their lines through bounded per-line patterns.

The 0.2.0 ecosystems: XML manifests and registry files (Maven, NuGet) go
through :func:`xml_read`, a bounded reader that never expands entities;
build scripts and code-like manifests (Gradle, ``Package.swift``,
``Podfile``, ``mix.exs``, ``cpanfile``, rockspecs, Terraform) are read line
by line through :func:`code_events` without being evaluated, so computed
values are skipped; ``pubspec.yaml`` and ``pubspec.lock`` use ``yamlish``;
R ``DESCRIPTION`` is read as DCF.

Most rules are ``line`` rules with ``evidence`` (the engine drops findings
that already existed on the old side); the rules that compare old and new
themselves are ``file`` or ``change`` rules.
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto import jsonsafe, yamlish
from codeveto.model import FileKind, FileStatus, git_lines
from codeveto.rules.base import ChangeContext, FileContext, Hit, PartialCoverage, rule
from codeveto.yamlish import YamlMap, YamlNode, YamlScalar, YamlSeq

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
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "settings.gradle": "gradle",
    "settings.gradle.kts": "gradle",
    "Directory.Packages.props": "nuget",
    "packages.config": "nuget",
    "Package.swift": "swift",
    "Podfile": "cocoapods",
    "pubspec.yaml": "pub",
    "mix.exs": "hex",
    "cpanfile": "cpan",
    "DESCRIPTION": "r",
}
# Manifests named by suffix: the kind manifest_kind() returns and the ecosystem.
_MANIFEST_SUFFIXES = (
    (".csproj", "csproj", "nuget"),
    (".rockspec", "rockspec", "luarocks"),
    (".tf", "terraform", "terraform"),
)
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
    "gradle.lockfile": "gradle",
    "packages.lock.json": "nuget",
    "Package.resolved": "swift",
    "Podfile.lock": "cocoapods",
    "pubspec.lock": "pub",
    "mix.lock": "hex",
    "cpanfile.snapshot": "cpan",
    "renv.lock": "r",
    ".terraform.lock.hcl": "terraform",
}
_GRADLE_SCRIPTS = frozenset(
    {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}
)


def manifest_kind(path: str) -> str | None:
    """The manifest format of ``path``.

    The file name for named manifests; ``requirements`` for requirements
    files, ``build.gradle`` for every Gradle build or settings script,
    ``csproj``, ``rockspec`` and ``terraform`` (``*.tf``) for those suffixes.
    """
    name = _base(path)
    if name in _GRADLE_SCRIPTS:
        return "build.gradle"
    if name in MANIFESTS:
        return name
    for suffix, kind, _eco in _MANIFEST_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            return kind
    return "requirements" if _is_requirements(path) else None


def manifest_ecosystem(path: str) -> str | None:
    """The ecosystem of a manifest path (requirements files excluded), else ``None``."""
    name = _base(path)
    if name in MANIFESTS:
        return MANIFESTS[name]
    for suffix, _kind, eco in _MANIFEST_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            return eco
    return None


def lockfile_ecosystem(path: str) -> str | None:
    """The ecosystem of a lockfile path, else ``None``."""
    return LOCKFILES.get(_base(path))


# --- Small parsing helpers -------------------------------------------------------------


def _json(text: str | None) -> object:
    if not text:
        return None
    try:
        return jsonsafe.loads(text.removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return None


def _toml(text: str | None) -> dict[str, object] | None:
    if not text:
        return None
    try:
        return tomllib.loads(text.removeprefix("\ufeff"))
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


_JSON_STRING_FIELD = re.compile(
    r'\s{0,80}"([A-Za-z_][\w-]{0,60})"\s{0,5}:\s{0,5}"((?:[^"\\\n]|\\.){0,4000})"'
)


def json_string_lines(lines: tuple[str, ...], field: str) -> list[tuple[int, str]]:
    """``(line, value)`` of each line that holds ``"field": "string"`` (value unescaped)."""
    out: list[tuple[int, str]] = []
    for number, line in enumerate(lines, start=1):
        m = _JSON_STRING_FIELD.match(line)
        if m is not None and m.group(1) == field:
            try:
                out.append((number, json.loads('"' + m.group(2) + '"')))
            except ValueError:
                continue
    return out


# --- XML ---------------------------------------------------------------------------------
#
# pom.xml, settings.xml, *.csproj, Directory.Packages.props, packages.config and
# nuget.config are read by this small reader rather than xml.etree or any other
# parser that expands entities: it never expands a declared entity (only the five
# predefined ones and character references), never fetches anything, and runs in
# linear time with a depth limit. A document that declares entities could hide a
# value behind one, so it is reported as partial coverage; so is a document the
# reader could not finish (an unterminated tag, comment or section).

_XML_NAME = re.compile(r"\s{0,5}([A-Za-z_][\w.:-]{0,200})")
_XML_ATTR = re.compile(
    r"([A-Za-z_][\w.:-]{0,200})\s{0,20}=\s{0,20}(?:\"([^\"]{0,20000})\"|'([^']{0,20000})')"
)
_XML_REF = re.compile(r"&(#x[0-9A-Fa-f]{1,6}|#[0-9]{1,7}|lt|gt|amp|quot|apos);")
_XML_ENTITIES = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}
_XML_MAX_DEPTH = 256


def _xml_unescape(text: str) -> str:
    def one(m: re.Match[str]) -> str:
        ref = m.group(1)
        if ref.startswith("#x"):
            code = int(ref[2:], 16)
        elif ref.startswith("#"):
            code = int(ref[1:])
        else:
            return _XML_ENTITIES[ref]
        return chr(code) if 0 < code <= 0x10FFFF else m.group(0)

    return _XML_REF.sub(one, text) if "&" in text else text


@dataclass(slots=True, eq=False)
class XmlNode:
    """One element: local name (prefix dropped), attributes, direct text and lines."""

    name: str
    attrs: dict[str, str]
    line: int
    end: int
    children: list[XmlNode]
    text: str = ""
    text_line: int = 0

    def child(self, name: str) -> XmlNode | None:
        for node in self.children:
            if node.name == name:
                return node
        return None

    def all(self, name: str) -> list[XmlNode]:
        return [node for node in self.children if node.name == name]

    def value(self, name: str) -> tuple[str, int] | None:
        """Stripped text and line of the first child ``name``."""
        node = self.child(name)
        if node is None:
            return None
        return node.text.strip(), node.text_line or node.line

    def walk(self, depth: int = 0) -> Iterator[XmlNode]:
        yield self
        if depth < _XML_MAX_DEPTH:
            for node in self.children:
                yield from node.walk(depth + 1)


@dataclass(frozen=True, slots=True)
class XmlDoc:
    root: XmlNode | None
    problem: str | None


def _xml_scan_to(text: str, start: int, brackets: bool) -> int:
    """Index of the ``>`` closing a tag or declaration (quotes and ``[...]`` skipped), or -1."""
    quote = ""
    depth = 0
    for i in range(start, len(text)):
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif brackets and c == "[":
            depth += 1
        elif brackets and c == "]":
            depth -= 1
        elif c == ">" and depth <= 0:
            return i
        elif c == "<" and not brackets:
            return -1
    return -1


def xml_read(text: str) -> XmlDoc:
    """Read an XML document into :class:`XmlNode` elements (see the section comment)."""
    text = text.removeprefix("\ufeff")
    newlines = [i for i, c in enumerate(text) if c == "\n"]

    def line_at(pos: int) -> int:
        return bisect.bisect_left(newlines, pos) + 1

    top = XmlNode("#document", {}, 1, 1, [])
    stack = [top]
    pos = 0
    problem: str | None = None

    def add_text(chunk: str, at: int) -> None:
        node = stack[-1]
        if node is top or not chunk:
            return
        if not node.text_line and chunk.strip():
            lead = len(chunk) - len(chunk.lstrip())
            node.text_line = line_at(at + lead)
        node.text += chunk

    while pos < len(text):
        lt = text.find("<", pos)
        if lt < 0:
            add_text(_xml_unescape(text[pos:]), pos)
            break
        if lt > pos:
            add_text(_xml_unescape(text[pos:lt]), pos)
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            if end < 0:
                problem = "XML comment not closed"
                break
            pos = end + 3
        elif text.startswith("<![CDATA[", lt):
            end = text.find("]]>", lt + 9)
            if end < 0:
                problem = "XML CDATA section not closed"
                break
            add_text(text[lt + 9 : end], lt + 9)
            pos = end + 3
        elif text.startswith("<?", lt):
            end = text.find("?>", lt + 2)
            if end < 0:
                problem = "XML processing instruction not closed"
                break
            pos = end + 2
        elif text.startswith("<!", lt):
            end = _xml_scan_to(text, lt + 2, brackets=True)
            if end < 0:
                problem = "XML declaration not closed"
                break
            if "<!ENTITY" in text[lt:end]:
                problem = "XML entity declarations are not expanded"
            pos = end + 1
        elif text.startswith("</", lt):
            end = text.find(">", lt + 2)
            if end < 0:
                problem = "XML end tag not closed"
                break
            name = text[lt + 2 : end].strip().rsplit(":", 1)[-1]
            for k in range(len(stack) - 1, 0, -1):
                if stack[k].name == name:
                    for node in stack[k:]:
                        node.end = line_at(end)
                    del stack[k:]
                    break
            pos = end + 1
        else:
            m = _XML_NAME.match(text, lt + 1)
            if m is None or m.start(1) != lt + 1:
                add_text("<", lt)  # a stray '<' in text
                pos = lt + 1
                continue
            end = _xml_scan_to(text, lt + 1, brackets=False)
            if end < 0:
                problem = "XML tag not closed"
                break
            tag = text[m.end(1) : end]
            closed = tag.rstrip().endswith("/")
            attrs = {
                a.group(1).rsplit(":", 1)[-1]: _xml_unescape(
                    a.group(2) if a.group(2) is not None else a.group(3)
                )
                for a in _XML_ATTR.finditer(tag)
            }
            line = line_at(lt)
            node = XmlNode(m.group(1).rsplit(":", 1)[-1], attrs, line, line_at(end), [])
            if len(stack) > _XML_MAX_DEPTH:
                problem = "XML nested too deeply"
                break
            stack[-1].children.append(node)
            if not closed:
                stack.append(node)
            pos = end + 1
    if problem is None and len(stack) > 1:
        problem = "XML element not closed"
    root = next(iter(top.children), None)
    return XmlDoc(root, problem)


# --- Code-like manifests (Gradle, HCL, Swift, Lua, Ruby) ------------------------------------
#
# Build scripts are code: they are read line by line, never evaluated. A walker
# strips comments, keeps string literals whole and splits each line at the braces
# outside strings, so readers see block structure. Anything computed (a variable
# version, a helper function that adds a repository, a loop) is not seen.


@dataclass(frozen=True, slots=True)
class CodeEvent:
    """``open`` (a ``{``), ``close`` (a ``}``) or ``text`` (code between braces)."""

    kind: str
    line: int
    text: str


def code_events(
    lines: tuple[str, ...], *, slash: bool = True, hash_comments: bool = False, lua: bool = False
) -> Iterator[CodeEvent]:
    """Comment-free code split at braces; ``open`` events carry the code before the brace.

    ``slash``: ``//`` and ``/* */`` comments; ``hash_comments``: ``#`` comments; ``lua``:
    ``--`` and ``--[[ ]]`` comments and ``[[ ]]`` long strings. Strings in ``'``,
    ``"`` and their tripled forms are kept; braces inside them do not count. HCL heredocs
    (``<<EOF``) are skipped.
    """
    block_end = ""  # inside a block comment or long string: its terminator
    block_keep = False  # a long string (kept) rather than a comment (dropped)
    triple = ""  # inside a triple-quoted string: its delimiter
    heredoc = ""
    for number, line in enumerate(lines, start=1):
        if heredoc:
            if line.strip() == heredoc:
                heredoc = ""
            continue
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            if block_end:
                end = line.find(block_end, i)
                if end < 0:
                    if block_keep:
                        buf.append(line[i:])
                    i = n
                    break
                if block_keep:
                    buf.append(line[i : end + len(block_end)])
                i = end + len(block_end)
                block_end = ""
                continue
            if triple:
                end = line.find(triple, i)
                if end < 0:
                    buf.append(line[i:])
                    i = n
                    break
                buf.append(line[i : end + 3])
                i = end + 3
                triple = ""
                continue
            c = line[i]
            if c in "\"'":
                if line.startswith(c * 3, i):
                    end = line.find(c * 3, i + 3)
                    if end < 0:
                        buf.append(line[i:])
                        triple = c * 3
                        i = n
                        break
                    buf.append(line[i : end + 3])
                    i = end + 3
                    continue
                j = i + 1
                while j < n and line[j] != c:
                    j += 2 if line[j] == "\\" else 1
                buf.append(line[i : j + 1])
                i = j + 1
                continue
            if slash and line.startswith("//", i):
                break
            if slash and line.startswith("/*", i):
                block_end, block_keep = "*/", False
                buf.append(" ")
                i += 2
                continue
            if hash_comments and c == "#":
                break
            if lua and line.startswith("--", i):
                m = re.match(r"--\[(=*)\[", line[i : i + 40])
                if m is None:
                    break
                block_end, block_keep = "]" + m.group(1) + "]", False
                i += m.end()
                continue
            if lua and c == "[":
                m = re.match(r"\[(=*)\[", line[i : i + 40])
                if m is not None:
                    block_end, block_keep = "]" + m.group(1) + "]", True
                    buf.append(line[i : i + m.end()])
                    i += m.end()
                    continue
            if c in "{}":
                yield CodeEvent("text", number, "".join(buf))
                buf = []
                yield CodeEvent("open" if c == "{" else "close", number, "")
                i += 1
                continue
            if hash_comments and c == "<" and line.startswith("<<", i):
                m = re.match(r"<<-?\s{0,5}([A-Za-z_]\w{0,60})\s{0,40}\Z", line[i : i + 120])
                if m is not None and i + m.end() >= n:
                    heredoc = m.group(1)
                    buf.append('""')
                    break
            buf.append(c)
            i += 1
        yield CodeEvent("text", number, "".join(buf))


_BLOCK_NAME = re.compile(
    r"(?:^|\W)([A-Za-z_][\w-]{0,100})\s{0,10}((?:\"[^\"]{0,300}\"\s{0,10}){0,3})"
    r"(=\s{0,10})?(?:\([^()]{0,300}\)\s{0,10})?\Z"
)


@dataclass(slots=True, eq=False)
class Block:
    """A ``{...}`` block: the identifier before it, its string labels, ``name = {`` or not."""

    name: str
    labels: tuple[str, ...]
    attr: bool
    head: str
    line: int
    end: int = 0
    data: dict[str, object] = dataclasses.field(default_factory=dict)


def block_of(head: str, line: int) -> Block:
    """The block a ``{`` opens, named from the code before it on its line."""
    tail = head[-400:].rstrip()
    m = _BLOCK_NAME.search(tail)
    if m is None:
        return Block("", (), False, tail, line)
    labels = tuple(re.findall(r"\"([^\"]{0,300})\"", m.group(2) or ""))
    return Block(m.group(1), labels, m.group(3) is not None, tail, line)


_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){0,4000})\"|'((?:[^'\\\n]|\\.){0,4000})'")


def _string_value(m: re.Match[str]) -> str:
    return m.group(1) if m.group(1) is not None else m.group(2)


# --- Dependencies ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Dep:
    """One dependency declaration.

    ``kind`` is ``version`` (from a registry), ``url``, ``git``, ``path``
    (local or workspace) or ``source-*`` (an override that does not declare
    a dependency itself, like ``tool.uv.sources``). ``git-pinned`` is a Git
    source pinned to a tag or commit in an ecosystem whose Git sources are
    reported only when unpinned (SwiftPM, CocoaPods, pub, Mix, CPAN, R,
    Terraform). ``line``..``end`` are the lines that name the dependency
    (``end`` only when they span lines); ``spec_line``..``spec_end`` are
    where its version or source is written when that is elsewhere, and
    ``spec_from`` the line of the Maven property it comes from. ``override`` marks a forced
    resolution (pub ``dependency_overrides``, Mix ``override: true``).
    """

    ecosystem: str
    section: str
    name: str
    spec: str
    kind: str
    line: int | None
    end: int | None = None
    override: bool = False
    spec_line: int | None = None
    spec_end: int | None = None
    spec_from: int | None = None

    @property
    def key(self) -> str:
        return _pyname(self.name) if self.ecosystem == "python" else self.name


_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_LOCAL = ("file:", "link:", "workspace:", "portal:", "patch:")
_NPM_URL = re.compile(r"(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|https?:)")
_NPM_SHORTHAND = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}(?:#\S{0,200})?")


def _npm_kind(spec: str) -> str:
    s = spec.strip()
    if s.startswith("npm:"):
        # an alias, npm:name@spec: only its spec can name a source
        at = s.find("@", 5)
        inner = s[at + 1 :].strip() if at > 0 else ""
        return _npm_kind(inner) if _NPM_URL.match(inner) else "version"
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


_GEM_BLOCK = re.compile(
    r"(\s{0,40})(git|github|path)\s{1,10}\(?\s{0,5}[\"'][^\"']{1,2000}[\"'].{0,2000}\bdo\s{0,10}(?:\|[^|]{0,100}\|)?\s{0,10}\Z"
)


def _gemfile_deps(lines: tuple[str, ...]) -> list[Dep]:
    """``gem`` lines; gems inside ``git``/``github``/``path ... do`` blocks take that kind."""
    out: list[Dep] = []
    block: tuple[str, str] | None = None  # (indent, kind) of the open git/path block
    for number, raw in enumerate(lines, start=1):
        code = _strip_hash_comment(raw)
        if block is None:
            b = _GEM_BLOCK.match(code.rstrip())
            if b is not None:
                block = (b.group(1), "path" if b.group(2) == "path" else "git")
                continue
        elif code.strip() == "end" and code[: len(code) - len(code.lstrip())] == block[0]:
            block = None
            continue
        m = _GEM.match(code)
        if m is None:
            continue
        rest = m.group(2)
        if re.search(r"\b(?:git|github|gist|bitbucket)\s{0,3}(?::|=>)", rest):
            kind = "git"
        elif re.search(r"\bpath\s{0,3}(?::|=>)", rest):
            kind = "path"
        elif block is not None:
            kind = block[1]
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


_BRANCH_REFS = frozenset(
    {"main", "master", "develop", "development", "dev", "trunk", "head", "latest", "stable"}
)


def _pinned_ref(ref: str | None) -> bool:
    """A Git ref that names a tag or commit (not empty and not a usual branch name)."""
    return bool(ref and ref.strip()) and ref.strip().lower() not in _BRANCH_REFS


def code_lines(lines: tuple[str, ...], **kw: bool) -> list[str]:
    """Each line without comments (strings and braces kept), from :func:`code_events`."""
    out = [""] * len(lines)
    for event in code_events(lines, **kw):
        piece = event.text if event.kind == "text" else "{" if event.kind == "open" else "}"
        out[event.line - 1] += piece
    return out


def _gather(code: list[str], start: int, col: int, open_: str, close: str) -> tuple[str, int]:
    """The bracketed text opening at ``code[start][col]`` and its last line (at most 40 lines).

    Brackets inside ``"..."`` and ``'...'`` strings do not count.
    """
    depth = 0
    parts: list[str] = []
    stop = min(start + 40, len(code))
    for index in range(start, stop):
        text = code[index][col:] if index == start else code[index]
        i = 0
        n = len(text)
        while i < n:
            c = text[i]
            if c in "\"'":
                j = i + 1
                while j < n and text[j] != c:
                    j += 2 if text[j] == "\\" else 1
                i = j + 1
                continue
            if c == open_:
                depth += 1
            elif c == close:
                depth -= 1
                if depth == 0:
                    parts.append(text[: i + 1])
                    return " ".join(parts), index + 1
            i += 1
        parts.append(text)
    return " ".join(parts), stop


# --- Maven (pom.xml) -----------------------------------------------------------------------

_MAVEN_PROPERTY = re.compile(r"\$\{([\w.-]{1,200})\}")
_OPEN_RANGE = re.compile(r"[\[(][^\[\]()]{0,200},\s{0,10}[)\]]\s{0,10}\Z")


def _maven_props(root: XmlNode) -> dict[str, tuple[str, int]]:
    props: dict[str, tuple[str, int]] = {}
    for node in root.all("properties"):
        for prop in node.children:
            props.setdefault(prop.name, (prop.text.strip(), prop.text_line or prop.line))
    for key in ("version", "groupId"):
        value = root.value(key)
        if value is not None:
            props.setdefault(f"project.{key}", value)
    return props


def _maven_resolve(value: str, props: dict[str, tuple[str, int]]) -> tuple[str, int | None]:
    """A ``${property}`` resolved through the pom's own properties (and the line it came from)."""
    line = None
    for _ in range(5):
        m = _MAVEN_PROPERTY.fullmatch(value.strip())
        if m is None or m.group(1) not in props:
            break
        value, line = props[m.group(1)]
    return value, line


def _maven_deps(lines: tuple[str, ...]) -> list[Dep]:
    root = xml_read("\n".join(lines)).root
    if root is None or root.name != "project":
        return []
    props = _maven_props(root)
    own_group = props.get("project.groupId", ("", 0))[0]
    out: list[Dep] = []
    for parent in root.walk():
        if parent.name not in ("dependencies", "plugins", "extensions"):
            continue
        for node in parent.children:
            if node.name not in ("dependency", "plugin", "extension"):
                continue
            artifact = node.value("artifactId")
            if artifact is None or not artifact[0]:
                continue
            group = node.value("groupId")
            group_text = group[0] if group else ""
            if not group_text and node.name == "plugin":
                group_text = "org.apache.maven.plugins"
            group_text = _maven_resolve(group_text, props)[0]
            version = node.value("version")
            spec, spec_from = _maven_resolve(version[0], props) if version else ("", None)
            scope = node.value("scope")
            kind = "version"
            raw_version = version[0] if version else ""
            if (scope and scope[0] == "system") or raw_version in (
                "${project.version}",
                "${version}",
            ):
                kind = "path"  # a local jar, or a module of this build
            elif own_group and group_text == own_group and not raw_version:
                kind = "path"
            out.append(
                Dep(
                    "maven",
                    parent.name,
                    f"{group_text}:{artifact[0]}",
                    spec,
                    kind,
                    min(group[1], artifact[1]) if group else artifact[1],
                    end=max(group[1], artifact[1]) if group else None,
                    spec_line=version[1] if version else None,
                    spec_from=spec_from,
                )
            )
    return out


def _maven_unpinned(spec: str) -> bool:
    s = spec.strip()
    if not s or "${" in s or "$(" in s:
        return False
    upper = s.upper()
    return (
        upper in ("LATEST", "RELEASE") or upper.endswith("-SNAPSHOT") or bool(_OPEN_RANGE.search(s))
    )


# --- NuGet (*.csproj, Directory.Packages.props, packages.config) ---------------------------


def _nuget_deps(lines: tuple[str, ...], kind: str) -> list[Dep]:
    root = xml_read("\n".join(lines)).root
    if root is None:
        return []
    out: list[Dep] = []
    wanted = (
        {"package"}
        if kind == "packages.config"
        else {"PackageVersion", "GlobalPackageReference"}
        if kind == "Directory.Packages.props"
        else {"PackageReference"}
    )
    if kind == "packages.config" and root.name != "packages":
        return []
    for node in root.walk():
        if node.name not in wanted:
            continue
        name = node.attrs.get("id" if kind == "packages.config" else "Include", "").strip()
        if not name or "$(" in name or "@(" in name:
            continue
        version = node.attrs.get("version" if kind == "packages.config" else "Version") or (
            node.attrs.get("VersionOverride")
        )
        spec_line = node.line
        child = node.value("Version")
        if not version and child is not None:
            version, spec_line = child
        out.append(
            Dep(
                "nuget",
                node.name,
                name,
                (version or "").strip(),
                "version",
                node.line,
                spec_line=spec_line,
            )
        )
    return out


def _nuget_unpinned(spec: str) -> bool:
    s = spec.strip()
    if not s or "$(" in s:
        return False
    return "*" in s or bool(_OPEN_RANGE.search(s))


# --- Gradle (build.gradle, build.gradle.kts, settings.gradle) ------------------------------

_GRADLE_DEFAULT_REPOS = frozenset({"mavenCentral", "google", "gradlePluginPortal", "jcenter"})
_GRADLE_DEFAULT_CALL = re.compile(r"\b(mavenCentral|google|gradlePluginPortal|jcenter)\s{0,5}\(")
_GRADLE_LOCAL = re.compile(r"\bmavenLocal\s{0,5}\(")
_GRADLE_REPO_CALL = re.compile(
    r"\b(?:maven|ivy)\s{0,5}\(\s{0,5}(?:url\s{0,5}[=:]\s{0,5})?(?:uri\s{0,5}\(\s{0,5})?"
    r"[\"']([^\"'\s]{1,2000})[\"']"
)
_GRADLE_URL = re.compile(
    r"\b(?:url|setUrl|artifactUrls)\s{0,10}(?:=\s{0,10}|\(\s{0,10}|\s{1,10})"
    r"(?:uri\s{0,5}\(\s{0,5}|new\s{1,5}URI\s{0,5}\(\s{0,5}|URI\s{0,5}\(\s{0,5})?"
    r"[\"']([^\"'\s]{1,2000})[\"']"
)
_GRADLE_INSECURE = re.compile(
    r"\b(?:is)?[aA]llowInsecureProtocol\s{0,10}(?:=\s{0,10}|\(\s{0,10}|\s{1,10})true\b"
)
_GRADLE_DEP = re.compile(
    r"(?:^|[\s(,;])([A-Za-z_]\w{0,80})\s{0,10}\(?\s{0,10}"
    r"(?:(?:platform|enforcedPlatform|testFixtures)\s{0,5}\(\s{0,5})?"
    r"(\"(?:[^\"\\\n]|\\.){1,500}\"|'(?:[^'\\\n]|\\.){1,500}')"
)
_GRADLE_COORD = re.compile(
    r"([\w.\-]{1,200}):([\w.\-]{1,200})(?::([^:@\s\"']{1,200}))?(?::[\w.\-]{1,100})?(?:@\w{1,20})?"
)
_GRADLE_MAP = re.compile(
    r"\bgroup\s{0,5}[:=]\s{0,5}[\"']([\w.\-]{1,200})[\"']\s{0,5},\s{0,5}"
    r"name\s{0,5}[:=]\s{0,5}[\"']([\w.\-]{1,200})[\"']"
    r"(?:\s{0,5},\s{0,5}version\s{0,5}[:=]\s{0,5}[\"']([^\"']{1,200})[\"'])?"
)
_GRADLE_PLUGIN = re.compile(
    r"\b(?:id\s{0,5}\(?\s{0,5}[\"']([\w.\-]{1,200})[\"']\s{0,5}\)?|"
    r"kotlin\s{0,5}\(\s{0,5}\"([\w.\-]{1,100})\"\s{0,5}\))\s{0,5}"
    r"version\s{0,5}\(?\s{0,5}[\"']([^\"']{1,200})[\"']"
)
_GRADLE_NOT_CONFIG = frozenset(
    {
        "project",
        "projects",
        "files",
        "fileTree",
        "exclude",
        "because",
        "id",
        "version",
        "println",
        "print",
        "logger",
        "require",
        "prefer",
        "strictly",
        "reject",
        "group",
        "module",
        "uri",
        "file",
        "property",
        "findProperty",
        "getProperty",
        "named",
        "register",
        "create",
        "getByName",
        "maybeCreate",
        "apply",
        "from",
        "plugin",
        "alias",
        "rootProject",
        "include",
        "includeBuild",
        "mavenBom",
        "throw",
        "error",
        "warn",
        "info",
        "set",
        "add",
    }
)


def _gradle(lines: tuple[str, ...]) -> tuple[list[Dep], list[Setting]]:
    """Dependencies, plugins and repositories of a Gradle script (Groovy or Kotlin DSL).

    Dependencies are string coordinates (``"group:name:version"``, also inside
    ``platform(...)``) and map notation in ``dependencies`` blocks, and plugins
    with a ``version`` in ``plugins`` blocks; catalogue accessors
    (``libs.x``), ``project(...)`` and computed coordinates are skipped. A
    repository is a ``maven``/``ivy`` block or call under ``repositories``
    (never under ``publishing``); it serves only the modules that name it when
    it has a ``content`` filter, sits in ``exclusiveContent``, or follows a
    default repository in the same block (Gradle asks repositories in order).
    """
    deps: list[Dep] = []
    settings: list[Setting] = []
    stack: list[Block] = []
    head = ""

    def find(name: str) -> Block | None:
        for block in reversed(stack):
            if block.name == name:
                return block
        return None

    def under(*names: str) -> bool:
        return any(block.name in names for block in stack)

    for event in code_events(lines):
        number = event.line
        if event.kind == "open":
            block = block_of(head, number)
            repos = find("repositories")
            if repos is not None and not under("publishing", "uploadArchives"):
                if block.name in _GRADLE_DEFAULT_REPOS:
                    repos.data["default"] = True
                elif block.name in ("maven", "ivy"):
                    block.data["repo"] = True
                    block.data["scoped"] = bool(repos.data.get("default")) or under(
                        "exclusiveContent"
                    )
                    block.data["urls"] = []
                elif block.name in ("content", "mavenContent", "filter"):
                    repo = next((b for b in reversed(stack) if b.data.get("repo")), None)
                    if repo is not None:
                        repo.data["scoped"] = True
            stack.append(block)
            head = ""
            continue
        if event.kind == "close":
            if stack:
                block = stack.pop()
                for line, url in block.data.get("urls", ()):  # type: ignore[union-attr]
                    if not _placeholder(url):
                        settings.append(
                            Setting(line, "maven url", url, "url", bool(block.data["scoped"]))
                        )
            head = ""
            continue
        text = event.text
        head = text
        if not text.strip():
            continue
        repos = find("repositories")
        if repos is not None and not under("publishing", "uploadArchives"):
            repo = next((b for b in reversed(stack) if b.data.get("repo")), None)
            if _GRADLE_LOCAL.search(text):
                settings.append(Setting(number, "mavenLocal", "mavenLocal()", "name", level="note"))
            first_default = _GRADLE_DEFAULT_CALL.search(text)
            for m in _GRADLE_REPO_CALL.finditer(text):
                scoped = (
                    bool(repos.data.get("default"))
                    or (first_default is not None and first_default.start() < m.start())
                    or under("exclusiveContent")
                )
                if not _placeholder(m.group(1)):
                    settings.append(Setting(number, "maven url", m.group(1), "url", scoped))
            if repo is not None:
                for m in _GRADLE_URL.finditer(text):
                    repo.data["urls"].append((number, m.group(1)))  # type: ignore[union-attr]
            if _GRADLE_INSECURE.search(text):
                settings.append(Setting(number, "allowInsecureProtocol", "true", "insecure"))
            if first_default is not None:
                repos.data["default"] = True
        if under("dependencies") and not under("publishing"):
            for m in _GRADLE_DEP.finditer(text):
                if m.group(1) in _GRADLE_NOT_CONFIG:
                    continue
                coord = _GRADLE_COORD.fullmatch(m.group(2)[1:-1])
                if coord is None:
                    continue
                deps.append(
                    Dep(
                        "gradle",
                        m.group(1),
                        f"{coord.group(1)}:{coord.group(2)}",
                        coord.group(3) or "",
                        "version",
                        number,
                    )
                )
            for m in _GRADLE_MAP.finditer(text):
                deps.append(
                    Dep(
                        "gradle",
                        "dependencies",
                        f"{m.group(1)}:{m.group(2)}",
                        m.group(3) or "",
                        "version",
                        number,
                    )
                )
        if under("plugins"):
            for m in _GRADLE_PLUGIN.finditer(text):
                plugin = m.group(1) or f"org.jetbrains.kotlin.{m.group(2)}"
                deps.append(Dep("gradle", "plugins", plugin, m.group(3), "version", number))
    return deps, settings


def _gradle_unpinned(spec: str) -> bool:
    s = spec.strip()
    if not s or "$" in s:
        return False
    return (
        "+" in s
        or s.startswith("latest.")
        or s.upper().endswith("-SNAPSHOT")
        or bool(_OPEN_RANGE.search(s))
    )


# --- SwiftPM (Package.swift) ---------------------------------------------------------------

_SWIFT_ARG = re.compile(
    r"\b(url|path|id|name|from|exact|branch|revision)\s{0,5}:\s{0,5}\"([^\"]{0,2000})\""
)
_SWIFT_CALL = re.compile(
    r"\.(branch|revision|exact|upToNextMajor|upToNextMinor)\s{0,5}\(\s{0,5}(?:from:\s{0,5})?\"([^\"]{0,200})\""
)
_SWIFT_RANGE = re.compile(r"\"([^\"]{1,100})\"\s{0,5}(\.\.[<.])\s{0,5}\"([^\"]{1,100})\"")


def _swift_deps(lines: tuple[str, ...]) -> list[Dep]:
    """``.package(...)`` calls; ``branch`` is an unpinned Git source, ``revision`` a pinned one."""
    code = code_lines(lines)
    out: list[Dep] = []
    for index, line in enumerate(code):
        col = line.find(".package(")
        while col >= 0:
            body, last = _gather(code, index, col + len(".package"), "(", ")")
            args: dict[str, str] = {}
            for m in _SWIFT_ARG.finditer(body):
                args.setdefault(m.group(1), m.group(2))
            for m in _SWIFT_CALL.finditer(body):
                args.setdefault(m.group(1), m.group(2))
            url = args.get("url")
            name = args.get("name") or (url or args.get("id") or "").rstrip("/")
            name = name.rsplit("/", 1)[-1].removesuffix(".git").lower()
            if "path" in args and url is None:
                kind, spec = "path", args["path"]
            elif "branch" in args:
                kind, spec = "git", f"{url} branch {args['branch']}"
            elif "revision" in args:
                kind, spec = "git-pinned", f"{url} revision {args['revision']}"
            else:
                kind = "version"
                r = _SWIFT_RANGE.search(body)
                spec = (
                    f"{r.group(1)}{r.group(2)}{r.group(3)}"
                    if r
                    else next(
                        (
                            f"{k} {args[k]}"
                            for k in ("from", "exact", "upToNextMajor", "upToNextMinor")
                            if k in args
                        ),
                        "",
                    )
                )
            if name:
                ident = url or args.get("id") or args.get("name") or ""
                where = _line_with(code, index, last, ident) or index + 1
                token = {"git": "branch", "git-pinned": "revision"}.get(kind)
                spec_line = _line_with(code, index, last, token) if token else None
                out.append(
                    Dep("swift", "dependencies", name, spec, kind, where, spec_line=spec_line)
                )
            col = line.find(".package(", col + 1)
    return out


def _line_with(code: list[str], start: int, stop: int, needle: str) -> int | None:
    """The first line (1-based) of ``code[start:stop]`` that contains ``needle``."""
    for index in range(start, min(stop, len(code))):
        if needle and needle in code[index]:
            return index + 1
    return None


# --- CocoaPods (Podfile) -------------------------------------------------------------------

_POD = re.compile(r"\s{0,40}pod\s{1,10}\(?\s{0,5}[\"']([^\"']{1,200})[\"'](.{0,4000})")
_RUBY_OPTION = re.compile(
    r"(?::(\w{1,30})\s{0,5}=>|\b(\w{1,30}):)\s{0,5}[\"']([^\"']{0,2000})[\"']"
)


def _ruby_options(rest: str) -> dict[str, str]:
    return {(m.group(1) or m.group(2)): m.group(3) for m in _RUBY_OPTION.finditer(rest)}


def _podfile_deps(lines: tuple[str, ...]) -> list[Dep]:
    out: list[Dep] = []
    for number, raw in enumerate(lines, start=1):
        m = _POD.match(_strip_hash_comment(raw))
        if m is None:
            continue
        rest = m.group(2)
        options = _ruby_options(rest)
        versions = []
        pos = 0
        while (v := _GEM_VERSION.match(rest, pos)) is not None:
            versions.append(v.group(1))
            pos = v.end()
        spec = ", ".join(versions)
        if "git" in options:
            pinned = "tag" in options or "commit" in options
            kind, spec = ("git-pinned" if pinned else "git"), options["git"]
        elif "path" in options:
            kind = "path"
        elif "podspec" in options:
            kind = "url" if "://" in options["podspec"] else "path"
            spec = options["podspec"]
        else:
            kind = "version"
        out.append(Dep("cocoapods", "pods", m.group(1), spec, kind, number))
    return out


# --- pub (pubspec.yaml) --------------------------------------------------------------------


def _scalar(node: object) -> str | None:
    return node.value if isinstance(node, YamlScalar) else None


def _pub_deps(result: yamlish.YamlResult | None) -> list[Dep] | None:
    if result is None or not result.documents:
        return None
    root = result.documents[0].root
    if not isinstance(root, YamlMap):
        return None
    out: list[Dep] = []
    for section in ("dependencies", "dev_dependencies", "dependency_overrides"):
        table = root.get(section)
        if not isinstance(table, YamlMap):
            continue
        for entry in table.entries:
            value = entry.value
            spec, kind = "", "version"
            spec_at: tuple[int, int] | None = None
            if isinstance(value, YamlScalar):
                spec = value.value
            elif isinstance(value, YamlMap):
                git = value.get("git")
                version = value.get("version")
                if value.get("sdk") is not None or value.get("path") is not None:
                    kind = "path"
                elif git is not None:
                    url = _scalar(git) or _scalar(
                        git.get("url") if isinstance(git, YamlMap) else None
                    )
                    ref = _scalar(git.get("ref")) if isinstance(git, YamlMap) else None
                    kind = "git-pinned" if _pinned_ref(ref) else "git"
                    spec = (url or "") + (f"#{ref}" if ref else "")
                    spec_at = (git.start_line, git.end_line)
                else:
                    spec = _scalar(version) or ""
                    if isinstance(version, YamlScalar):
                        spec_at = (version.start_line, version.end_line)
            elif value is not None:
                continue
            out.append(
                Dep(
                    "pub",
                    section,
                    entry.key_text,
                    spec,
                    kind,
                    entry.key_line,
                    spec_line=spec_at[0] if spec_at else None,
                    spec_end=spec_at[1] if spec_at else None,
                    override=section == "dependency_overrides",
                )
            )
    return out


def _pub_hosted(ctx: FileContext) -> Iterator[Setting]:
    result = ctx.yaml
    if result is None or not result.documents or not isinstance(result.documents[0].root, YamlMap):
        return
    root = result.documents[0].root
    for section in ("dependencies", "dev_dependencies", "dependency_overrides"):
        table = root.get(section)
        if not isinstance(table, YamlMap):
            continue
        for entry in table.entries:
            hosted = entry.value.get("hosted") if isinstance(entry.value, YamlMap) else None
            node = hosted.get("url") if isinstance(hosted, YamlMap) else hosted
            if (
                isinstance(node, YamlScalar)
                and "://" in node.value
                and not _placeholder(node.value)
            ):
                yield Setting(node.start_line, "hosted", node.value.strip(), "url", scoped=True)


def _range_unpinned(spec: str) -> bool:
    """``any``, nothing, or only lower bounds (``>=``/``>``) with no upper bound."""
    s = spec.strip().strip("'\"")
    if s in ("", "any"):
        return True
    return s.startswith(">") and not re.search(r"<|~>|==|\^", s)


# --- Mix (mix.exs) -------------------------------------------------------------------------

_MIX_DEFS = re.compile(r"(\s{0,40})defp?\s{1,10}\w{0,100}deps\w{0,100}\b(.{0,400})")
_MIX_TUPLE = re.compile(r"\{\s{0,10}:([a-z_]\w{0,100})\s{0,10}[,}]")
_MIX_VERSION = re.compile(r"\s{0,10}\"([^\"]{0,200})\"")
_MIX_OPTION = re.compile(r"\b([a-z_]\w{0,40}):\s{0,10}(\"[^\"]{0,2000}\"|true|false|:\w{1,100})")


def _mix_deps(lines: tuple[str, ...]) -> list[Dep]:
    """``{:name, ...}`` tuples inside ``deps`` functions (``defp deps do ... end``)."""
    code = code_lines(lines, slash=False, hash_comments=True)
    out: list[Dep] = []
    region: str | None = None  # indentation of the open deps function
    for index, line in enumerate(code):
        if region is None:
            d = _MIX_DEFS.match(line)
            if d is None or not re.search(r"\bdo\b", d.group(2)):
                continue
            if not re.search(r"\bdo:", d.group(2)):
                region = d.group(1)
                continue
            # one-line `defp deps, do: [...]`: read this line only
        elif line.strip() == "end" and line[: len(line) - len(line.lstrip())] == region:
            region = None
            continue
        for m in _MIX_TUPLE.finditer(line):
            body, last = _gather(code, index, m.start(), "{", "}")
            rest = body[body.find(":") + 1 + len(m.group(1)) :].lstrip()
            rest = rest[1:] if rest.startswith(",") else rest
            v = _MIX_VERSION.match(rest)
            spec = v.group(1) if v else ""
            options = {o.group(1): o.group(2).strip('"') for o in _MIX_OPTION.finditer(rest)}
            spec_at: tuple[int, int] | None = None
            if "git" in options or "github" in options:
                url = options.get("git") or "github:" + options.get("github", "")
                pinned = "tag" in options or "ref" in options
                kind, spec = ("git-pinned" if pinned else "git"), url
                start = _line_with(code, index, last, "git") or index + 1
                spec_at = (start, last)
            elif "path" in options or options.get("in_umbrella") == "true":
                kind = "path"
            else:
                kind = "version"
            out.append(
                Dep(
                    "hex",
                    "deps",
                    m.group(1),
                    spec,
                    kind,
                    index + 1,
                    spec_line=spec_at[0] if spec_at else None,
                    spec_end=spec_at[1] if spec_at else None,
                    override=options.get("override") == "true",
                )
            )
    return out


# --- CPAN (cpanfile) -----------------------------------------------------------------------

_CPAN_REQ = re.compile(
    r"(?:^|[\s;{])(requires|recommends|suggests|test_requires|build_requires|configure_requires|"
    r"author_requires)\s{0,10}\(?\s{0,10}[\"']([A-Za-z_][\w:]{0,200})[\"']\s{0,10}(?:,|=>)?"
    r"\s{0,10}(?:[\"']([^\"']{0,200})[\"']|([0-9][\w.]{0,50}))?(.{0,2000})"
)
_PERL_OPTION = re.compile(r"\b(\w{1,20})\s{0,5}=>\s{0,5}[\"']([^\"']{0,2000})[\"']")


def _cpan_lines(lines: tuple[str, ...]) -> Iterator[tuple[int, re.Match[str], dict[str, str]]]:
    for index, line in enumerate(code_lines(lines, slash=False, hash_comments=True)):
        for m in _CPAN_REQ.finditer(line):
            if m.group(2) != "perl":
                yield (
                    index + 1,
                    m,
                    {o.group(1): o.group(2) for o in _PERL_OPTION.finditer(m.group(5))},
                )


def _cpanfile_deps(lines: tuple[str, ...]) -> list[Dep]:
    out: list[Dep] = []
    for number, m, options in _cpan_lines(lines):
        spec = m.group(3) if m.group(3) is not None else m.group(4) or ""
        if "git" in options:
            kind = "git-pinned" if _pinned_ref(options.get("ref")) else "git"
            spec = options["git"]
        elif "://" in options.get("url", ""):
            kind, spec = "url", options["url"]
        else:
            kind = "version"
        out.append(Dep("cpan", m.group(1), m.group(2), spec, kind, number))
    return out


# --- R (DESCRIPTION) -----------------------------------------------------------------------

_DCF_FIELD = re.compile(r"([A-Za-z][\w@/.-]{0,100}):(.{0,8000})")
_R_ITEM = re.compile(r"\s{0,40}([A-Za-z][\w.]{0,100})\s{0,10}(?:\(([^)]{0,200})\))?\s{0,10}\Z")
_R_BASE = frozenset(
    {
        "R",
        "base",
        "compiler",
        "datasets",
        "graphics",
        "grDevices",
        "grid",
        "methods",
        "parallel",
        "splines",
        "stats",
        "stats4",
        "tcltk",
        "tools",
        "utils",
    }
)


def _dcf(lines: tuple[str, ...]) -> dict[str, list[tuple[int, str]]]:
    fields: dict[str, list[tuple[int, str]]] = {}
    current: list[tuple[int, str]] | None = None
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            if fields:
                break  # one paragraph
            continue
        if line[0] in " \t":
            if current is not None:
                current.append((number, line))
            continue
        m = _DCF_FIELD.match(line)
        if m is None:
            current = None
            continue
        current = [(number, m.group(2))]
        fields[m.group(1)] = current
    return fields


def _dcf_items(pieces: list[tuple[int, str]]) -> Iterator[tuple[int, str]]:
    for number, text in pieces:
        for part in text.split(","):
            if part.strip():
                yield number, part


def _description_deps(lines: tuple[str, ...]) -> list[Dep]:
    fields = _dcf(lines)
    if "Package" not in fields:
        return []
    out: list[Dep] = []
    for section in ("Depends", "Imports", "LinkingTo", "Suggests"):
        for number, item in _dcf_items(fields.get(section, [])):
            m = _R_ITEM.match(item)
            if m is not None and m.group(1) not in _R_BASE:
                out.append(
                    Dep("r", section, m.group(1), (m.group(2) or "").strip(), "version", number)
                )
    for number, item in _dcf_items(fields.get("Remotes", [])):
        item = item.strip()
        kind_name, target = "github", item
        m = re.match(r"([a-z]{1,20})::", item)
        if m is not None:
            kind_name, target = m.group(1), item[m.end() :]
        if kind_name in ("local", "bioc", "cran"):
            continue
        last = target.rstrip("/").rsplit("/", 1)[-1]
        ref = None
        for sep in "@#":
            if sep in last and not target.startswith("git@"):
                last, ref = last.split(sep, 1)
                ref = sep + ref
                break
        name = last.removesuffix(".git")
        if kind_name == "url":
            kind = "source-url"
        elif ref and ref.startswith("@") and not ref.startswith("@*") and _pinned_ref(ref[1:]):
            continue  # pinned to a tag or commit
        else:
            kind = "source-git"
        if name:
            out.append(Dep("r", "Remotes", name, item, kind, number))
    return out


# --- LuaRocks (*.rockspec) -----------------------------------------------------------------

_LUA_ATTR = re.compile(r"([A-Za-z_]\w{0,100})\s{0,10}=\s{0,10}[\"']([^\"']{0,2000})[\"']")
_ROCK_DEP = re.compile(r"\s{0,10}([A-Za-z0-9_.\-]{1,200})\s{0,10}(.{0,200}?)\s{0,10}\Z")
_SCM = ("git://", "git+", "hg+", "hg://", "svn+", "svn://", "cvs://")


def _rockspec(lines: tuple[str, ...]) -> tuple[list[Dep], list[Setting]]:
    deps: list[Dep] = []
    settings: list[Setting] = []
    stack: list[Block] = []
    head = ""
    package = ""
    for event in code_events(lines, slash=False, lua=True):
        if event.kind == "open":
            stack.append(block_of(head, event.line))
            head = ""
            continue
        if event.kind == "close":
            head = ""
            if not stack:
                continue
            block = stack.pop()
            if block.name == "source" and not stack:
                url = block.data.get("url")
                if isinstance(url, tuple):
                    value, line = url
                    if is_plain_http(value.removeprefix("git+")):
                        settings.append(Setting(line, "source.url", value, "insecure"))
                    unpinned = "tag" not in block.data or "branch" in block.data
                    if value.startswith(_SCM) and unpinned:
                        kind = "source-git" if "git" in value.split(":", 1)[0] else "source-url"
                        deps.append(
                            Dep(
                                "luarocks",
                                "source",
                                package or value,
                                value,
                                kind,
                                line,
                                end=event.line,
                            )
                        )
            continue
        head = event.text
        for m in _LUA_ATTR.finditer(event.text):
            if not stack and m.group(1) == "package":
                package = m.group(2)
            elif len(stack) == 1:
                stack[0].data.setdefault(m.group(1), (m.group(2), event.line))
        if len(stack) == 1 and stack[0].name in (
            "dependencies",
            "build_dependencies",
            "test_dependencies",
        ):
            for s in _STRING.finditer(event.text):
                d = _ROCK_DEP.match(_string_value(s))
                if d is not None and d.group(1) != "lua":
                    deps.append(
                        Dep(
                            "luarocks", stack[0].name, d.group(1), d.group(2), "version", event.line
                        )
                    )
    return deps, settings


# --- Terraform (*.tf) ----------------------------------------------------------------------

_HCL_ATTR = re.compile(r"([A-Za-z_][\w-]{0,100})\s{0,10}=\s{0,10}\"([^\"]{0,2000})\"")
_TF_REGISTRY = re.compile(
    r"(?:[\w.-]{1,253}/)?[\w-]{1,100}/[\w-]{1,100}/[\w-]{1,100}(?://[\w./-]{0,300})?"
)
_TF_REF = re.compile(r"[?&]ref=([^&\s]{1,200})")


def terraform_source(source: str) -> str | None:
    """The kind of a Terraform module source: ``path``, ``git``, ``git-pinned``, ``url``
    or ``version`` (a registry module), or ``None`` when it is not recognised."""
    s = source.strip()
    if s.startswith(("./", "../")) or s in (".", ".."):
        return "path"
    address = s.split("?", 1)[0]
    if (
        s.startswith(("git::", "git@"))
        or re.match(r"(?:github\.com|bitbucket\.org)/", s)
        or (s.startswith(("https://", "http://", "ssh://")) and ".git" in address)
    ):
        ref = _TF_REF.search(s)
        return "git-pinned" if ref and _pinned_ref(ref.group(1)) else "git"
    if s.startswith(("hg::", "s3::", "gcs::", "http://", "https://")):
        return "url"
    if _TF_REGISTRY.fullmatch(s):
        return "version"
    return None


def _terraform_deps(lines: tuple[str, ...]) -> list[Dep]:
    """``required_providers`` entries and ``module`` blocks; local modules are ``path``."""
    out: list[Dep] = []
    stack: list[Block] = []
    head = ""
    for event in code_events(lines, slash=True, hash_comments=True):
        if event.kind == "open":
            stack.append(block_of(head, event.line))
            head = ""
            continue
        if event.kind == "close":
            head = ""
            if not stack:
                continue
            block = stack.pop()
            block.end = event.line
            parent = stack[-1] if stack else None
            if (
                parent is not None
                and parent.name == "required_providers"
                and block.attr
                and len(stack) == 2
                and stack[0].name == "terraform"
            ):
                source = block.data.get("source")
                version = block.data.get("version")
                address = source[0] if isinstance(source, tuple) else f"hashicorp/{block.name}"
                line = block.line
                out.append(
                    Dep(
                        "terraform",
                        "required_providers",
                        address.lower().removeprefix("registry.terraform.io/"),
                        version[0] if isinstance(version, tuple) else "",
                        "version",
                        line,
                        end=event.line,
                    )
                )
            elif block.name == "module" and not stack and block.labels:
                source = block.data.get("source")
                if not isinstance(source, tuple):
                    continue
                kind = terraform_source(source[0])
                if kind is None:
                    continue
                version = block.data.get("version")
                spec = version[0] if isinstance(version, tuple) else ""
                if kind != "version":
                    spec = source[0]
                name = (
                    source[0]
                    if kind == "version"
                    else re.sub(r"[?&]ref=[^&\s]{0,200}", "", source[0])
                )
                out.append(Dep("terraform", "module", name, spec, kind, source[1]))
            continue
        head = event.text
        top = stack[-1] if stack else None
        if top is None:
            continue
        for m in _HCL_ATTR.finditer(event.text):
            if (
                top.name == "required_providers"
                and len(stack) == 2
                and stack[0].name == "terraform"
            ):
                out.append(
                    Dep(
                        "terraform",
                        "required_providers",
                        f"hashicorp/{m.group(1)}".lower(),
                        m.group(2),
                        "version",
                        event.line,
                    )
                )
            else:
                top.data.setdefault(m.group(1), (m.group(2), event.line))
    return out


def manifest_deps(path: str, text: str | None, parsed: object = None) -> list[Dep] | None:
    """The dependencies ``text`` declares, or ``None`` when it is no manifest or unreadable.

    ``parsed`` is the context's parse of ``text`` (JSON, TOML or YAML) when
    there is one; otherwise the text is parsed here.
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
    readers = {
        "go.mod": _gomod_deps,
        "Gemfile": _gemfile_deps,
        "pom.xml": _maven_deps,
        "Package.swift": _swift_deps,
        "Podfile": _podfile_deps,
        "mix.exs": _mix_deps,
        "cpanfile": _cpanfile_deps,
        "DESCRIPTION": _description_deps,
        "terraform": _terraform_deps,
        "requirements": _requirements_deps,
    }
    if kind in readers:
        return readers[kind](lines)
    if kind in ("csproj", "Directory.Packages.props", "packages.config"):
        return _nuget_deps(lines, kind)
    if kind == "build.gradle":
        return _gradle(lines)[0]
    if kind == "rockspec":
        return _rockspec(lines)[0]
    if kind == "pubspec.yaml":
        result = (
            parsed
            if isinstance(parsed, yamlish.YamlResult)
            else yamlish.parse(text.removeprefix("\ufeff"))
        )
        return _pub_deps(result)
    return None


_XML_MANIFESTS = frozenset({"pom.xml", "csproj", "Directory.Packages.props", "packages.config"})


def _ctx_deps(ctx: FileContext) -> list[Dep]:
    kind = manifest_kind(ctx.path)
    if kind is None or ctx.new_text is None:
        return []
    parsed: object = None
    if kind in ("package.json", "composer.json"):
        parsed = ctx.json
    elif kind in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        parsed = ctx.toml
    elif kind == "pubspec.yaml":
        parsed = ctx.yaml
    return manifest_deps(ctx.path, ctx.new_text, parsed) or []


def _xml_gap(ctx: FileContext) -> str | None:
    """Why an XML manifest or registry file could only be read in part, if it was."""
    name = _base(ctx.path)
    roots = {"nuget.config": "configuration", "settings.xml": "settings"}
    if ctx.new_text is None or not (
        manifest_kind(ctx.path) in _XML_MANIFESTS or name.lower() in roots
    ):
        return None
    doc = xml_read(ctx.new_text)
    root = roots.get(name.lower())
    if root is not None and (doc.root is None or doc.root.name != root):
        return None  # another tool's file of that name
    return doc.problem


def _dep_hit(ctx: FileContext, dep: Dep, evidence: str, message: str) -> Hit:
    if dep.line is None:
        return Hit(1, end_line=max(len(ctx.lines), 1), evidence=evidence, message=message)
    end = dep.end if dep.end is not None and dep.end > dep.line else None
    return Hit(
        dep.line,
        end_line=end,
        column=_column(ctx, dep.line, dep.name),
        evidence=evidence,
        message=message,
    )


# Ecosystems whose declarations span lines (XML elements, YAML maps, multi-line calls).
# Line-level introduced-only cannot tell an insertion that touches an existing
# declaration from a new one, so their rules also compare with the old side's
# declarations: one that existed unchanged is not reported again.
_COMPARED = frozenset(
    {"maven", "gradle", "nuget", "swift", "cocoapods", "pub", "hex", "cpan", "r", "luarocks"}
    | {"terraform"}
)


def _dep_id(dep: Dep) -> tuple[str, str, str, str, bool]:
    return (dep.section, dep.key, dep.spec.strip(), dep.kind, dep.override)


def _old_deps(ctx: FileContext) -> frozenset[tuple[str, str, str, str, bool]]:
    """The old side's declarations of a manifest of the 0.2.0 ecosystems (see ``_COMPARED``)."""
    if ctx.old_text is None or manifest_ecosystem(ctx.path) not in _COMPARED:
        return frozenset()
    path = ctx.old_path or ctx.path
    parsed = ctx.old_yaml if manifest_kind(path) == "pubspec.yaml" else None
    return frozenset(_dep_id(d) for d in manifest_deps(path, ctx.old_text, parsed) or [])


def _spec_hit(ctx: FileContext, dep: Dep, evidence: str, message: str) -> Hit:
    """A hit on the lines that state the version or source (the declaration without them).

    A Maven version from a ``${property}`` is reported on the property's line when
    only that line changed.
    """
    if dep.spec_line is None:
        return _dep_hit(ctx, dep, evidence, message)
    line, end = dep.spec_line, dep.spec_end
    if dep.spec_from is not None:
        changed = ctx.added_lines | ctx.deletion_points
        if not any(line <= n <= (end or line) for n in changed):
            line, end = dep.spec_from, None
    return Hit(
        line,
        end_line=end if end is not None and end > line else None,
        evidence=evidence,
        message=message,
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
    not reported. In the 0.2.0 ecosystems this covers Maven dependencies,
    plugins and extensions, Gradle coordinates and plugins, NuGet package
    references and versions, SwiftPM packages, CocoaPods pods, pub, Mix,
    cpanfile, R ``DESCRIPTION`` and rockspec dependencies, and Terraform
    providers and remote modules. A pub ``dependency_overrides`` entry or a
    Mix ``override: true`` (forcing one version on every package) is
    reported too.
    """
    before = {(key, override) for _s, key, _v, _k, override in _old_deps(ctx)}
    for dep in _ctx_deps(ctx):
        if dep.kind.startswith("source") or dep.kind == "path":
            continue
        if (dep.key, dep.override) in before:
            continue  # re-versioned or moved (see _old_deps)
        if dep.override:
            yield _dep_hit(
                ctx,
                dep,
                f"{dep.ecosystem}:{dep.key} override",
                f"{dep.name} overrides the version every other package asks for",
            )
        else:
            yield _dep_hit(ctx, dep, f"{dep.ecosystem}:{dep.key}", f"New dependency {dep.name}")
    gap = _xml_gap(ctx)
    if gap is not None:
        raise PartialCoverage(gap)


_UPPER_BOUND = re.compile(r"(?:==|~=|<|\^|~(?!>)|~>|===)")


def _unpinned(dep: Dep, manifest: str) -> bool:
    spec = dep.spec.strip()
    if dep.kind != "version" or dep.override:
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
    if manifest == "pom.xml":
        return _maven_unpinned(spec)
    if manifest == "build.gradle":
        return _gradle_unpinned(spec)
    if manifest in ("csproj", "Directory.Packages.props", "packages.config"):
        return _nuget_unpinned(spec)
    if manifest in ("pubspec.yaml", "mix.exs"):
        return _range_unpinned(spec)
    if manifest == "terraform":
        return spec == ""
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

    0.2.0 ecosystems: Maven ``LATEST``, ``RELEASE``, ``-SNAPSHOT`` and ranges
    without an upper bound (``[1.0,)``), through the pom's own
    ``${properties}``; Gradle ``+``, ``latest.*``, ``-SNAPSHOT`` and open
    ranges; NuGet floating ``*`` versions and open ranges; pub ``any``, no
    version or a lower bound only; Mix no requirement or a lower bound only;
    Terraform providers and registry modules without ``version``. Computed
    versions (Gradle variables, MSBuild properties) are not judged. CPAN,
    R, LuaRocks, CocoaPods and SwiftPM are not judged: their manifests
    state minimum versions by convention (or pin through the lockfile), so a
    finding would mark nearly every line.
    """
    manifest = manifest_kind(ctx.path) or ""
    before = _old_deps(ctx)
    for dep in _ctx_deps(ctx):
        if _unpinned(dep, manifest) and _dep_id(dep) not in before:
            spec = dep.spec.strip() or "any version"
            yield _spec_hit(ctx, dep, f"{dep.key} {spec}", f"{dep.name} accepts {spec}")
    gap = _xml_gap(ctx)
    if gap is not None:
        raise PartialCoverage(gap)


def _is_pip_input(path: str) -> bool:
    """A pip constraints file or a pip-tools ``requirements*.in`` input."""
    name = _base(path)
    if name.startswith("constraints") and name.endswith(".txt"):
        return True
    return name.endswith(".in") and (
        name.startswith("requirements") or "/requirements/" in "/" + path
    )


def _locate_spec(lines: tuple[str, ...], name: str, spec: str, start: int) -> int | None:
    """First line from ``start`` that holds ``"spec"`` (with ``"name"`` when there is one)."""
    quoted, key = json.dumps(spec), json.dumps(name)
    fallback = None
    for number in range(max(start, 1), len(lines) + 1):
        if quoted in lines[number - 1]:
            if key in lines[number - 1]:
                return number
            fallback = fallback or number
    return fallback


def _walk_overrides(
    out: list[Dep], lines: tuple[str, ...], node: object, at: tuple[str, str, int], depth: int
) -> None:
    """Git and URL specs of an npm override table; ``at`` is (section, parent, start line)."""
    section, parent, start = at
    for name, spec in _dict(node).items():
        if len(out) > 5000:
            return
        if isinstance(spec, dict) and depth < 16:
            _walk_overrides(out, lines, spec, (section, name, start), depth + 1)
        elif isinstance(spec, str):
            kind = _npm_kind(spec)
            if kind in ("git", "url"):
                line = _locate_spec(lines, name, spec, start)
                dep_name = parent if name == "." else name
                out.append(Dep("npm", section, dep_name, spec, "source-" + kind, line))


def _npm_overrides(data: object, lines: tuple[str, ...]) -> list[Dep]:
    root = _dict(data)
    keys = json_key_lines(lines)
    out: list[Dep] = []
    tables = (
        ("overrides", root.get("overrides")),
        ("resolutions", root.get("resolutions")),
        ("pnpm.overrides", _dict(root.get("pnpm")).get("overrides")),
    )
    for section, table in tables:
        if isinstance(table, dict):
            start = next((n for n, k, _ in keys if k == section.rsplit(".", 1)[-1]), 1)
            _walk_overrides(out, lines, table, (section, "", start), 0)
    return out


def _pnpm_workspace_sources(result: yamlish.YamlResult | None) -> list[Dep]:
    out: list[Dep] = []
    for document in result.documents if result is not None else ():
        root = document.root
        if not isinstance(root, YamlMap):
            continue
        tables: list[tuple[str, YamlNode | None]] = [
            ("overrides", root.get("overrides")),
            ("catalog", root.get("catalog")),
        ]
        catalogs = root.get("catalogs")
        if isinstance(catalogs, YamlMap):
            tables.extend((f"catalogs.{e.key_text}", e.value) for e in catalogs.entries)
        for section, table in tables:
            if not isinstance(table, YamlMap):
                continue
            for entry in table.entries:
                if isinstance(entry.value, YamlScalar):
                    kind = _npm_kind(entry.value.value)
                    if kind in ("git", "url"):
                        out.append(
                            Dep(
                                "npm",
                                section,
                                entry.key_text,
                                entry.value.value,
                                "source-" + kind,
                                entry.value.start_line,
                            )
                        )
    return out


def _cargo_patches(data: object, lines: tuple[str, ...]) -> list[Dep]:
    root = _dict(data)
    index = TomlLines(lines)
    found: list[Dep] = []
    for registry, table in _dict(root.get("patch")).items():
        _named_tables(found, index, table, ("patch", registry), "cargo")
    _named_tables(found, index, root.get("replace"), ("replace",), "cargo")
    return [
        dataclasses.replace(d, kind="source-" + d.kind) for d in found if d.kind in ("git", "url")
    ]


def _source_overrides(ctx: FileContext) -> list[Dep]:
    """Git and URL sources a manifest forces outside its dependency tables."""
    name = _base(ctx.path)
    if ctx.new_text is None:
        return []
    if name == "package.json":
        return _npm_overrides(ctx.json, ctx.lines)
    if name in ("pnpm-workspace.yaml", "pnpm-workspace.yml"):
        return _pnpm_workspace_sources(ctx.yaml)
    if name == "Cargo.toml":
        return _cargo_patches(ctx.toml, ctx.lines)
    if _is_pip_input(ctx.path):
        return _requirements_deps(ctx.lines)
    return []


# Files whose lines are commands: shell scripts, Dockerfiles and CI definitions.
_CI_FILES = frozenset(
    {
        ".gitlab-ci.yml",
        "bitbucket-pipelines.yml",
        "azure-pipelines.yml",
        ".travis.yml",
        "Jenkinsfile",
        "cloudbuild.yaml",
        "cloudbuild.yml",
    }
)


def _runs_commands(ctx: FileContext) -> bool:
    if ctx.language in ("shell", "dockerfile") or ctx.file_class == "workflow":
        return True
    return _base(ctx.path) in _CI_FILES or ctx.path.endswith(".circleci/config.yml")


def command_lines(lines: tuple[str, ...]) -> Iterator[tuple[str, list[tuple[int, int]]]]:
    """Logical command lines (backslash continuations joined, at most 100 lines each):
    the text and ``(offset, line)`` where each physical line starts in it."""
    text = ""
    starts: list[tuple[int, int]] = []
    for number, raw in enumerate(lines, start=1):
        starts.append((len(text), number))
        body = raw.rstrip()
        if body.endswith("\\") and len(starts) < 100:
            text += body[:-1] + " "
            continue
        yield text + body, starts
        text, starts = "", []
    if starts:
        yield text, starts


def _offset_line(starts: list[tuple[int, int]], offset: int) -> tuple[int, int]:
    """``(line, column)`` of ``offset`` in a logical line."""
    k = bisect.bisect_right(starts, (offset, 1 << 62)) - 1
    base, line = starts[max(k, 0)]
    return line, offset - base + 1


_PIP_INSTALL = re.compile(
    r"\b(?:pip[0-9.]{0,5}|uv\s{1,10}pip)\s{1,10}(?:install|download|wheel)\b"
    r"|\bpipx\s{1,10}(?:install|inject|run)\b"
)
_COMMAND_END = re.compile(r"&&|\|\||[;|)`]|\s#")
_PIP_VALUE_FLAGS = frozenset(
    {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url"}
    | {"-f", "--find-links", "--trusted-host", "--cert", "--client-cert", "--proxy"}
    | {"-t", "--target", "--prefix", "--root", "--src", "--cache-dir", "--log", "--report"}
    | {"--python", "--platform", "--python-version", "--implementation", "--abi"}
)
_VCS_PREFIXES = frozenset({"git", "hg", "svn", "bzr"})
_TOKEN = re.compile(r"\S{1,4000}")


def _pip_commands(ctx: FileContext) -> Iterator[tuple[str, int, list[tuple[int, int]]]]:
    """``(arguments, offset, starts)`` of each ``pip install`` in a command file."""
    if not _runs_commands(ctx) or ctx.new_text is None or "pip" not in ctx.new_text:
        return
    for text, starts in command_lines(ctx.lines):
        if "pip" not in text:
            continue
        for m in _PIP_INSTALL.finditer(text):
            rest = text[m.end() : m.end() + 8000]
            end = _COMMAND_END.search(rest)
            yield (rest[: end.start()] if end else rest), m.end(), starts


def _pip_command_sources(ctx: FileContext) -> Iterator[tuple[int, int, str]]:
    """``(line, column, requirement)`` of VCS and URL requirements ``pip install`` gets."""
    for args, offset, starts in _pip_commands(ctx):
        previous = ""
        for t in _TOKEN.finditer(args):
            token = t.group(0).strip("\"'")
            flag_value = previous in _PIP_VALUE_FLAGS
            previous = token
            if flag_value or token.startswith("-") or "$" in token:
                continue
            source = token.rsplit("@", 1)[-1] if "@" in token and "://" in token else token
            vcs = source.split("+", 1)[0] in _VCS_PREFIXES and "+" in source
            if vcs or source.startswith(("http://", "https://")):
                line, column = _offset_line(starts, offset + t.start())
                yield line, column, source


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

    In SwiftPM, CocoaPods, pub, Mix, cpanfile, R ``Remotes``, rockspec
    sources and Terraform modules (where Git is the ordinary way to name a
    dependency) only Git sources without a pinned ref are reported: a
    SwiftPM ``branch``, a pod ``:git`` without ``:tag``/``:commit``, a pub
    ``git`` without ``ref``, a Mix ``git:``/``github:`` without
    ``ref:``/``tag:``, a Terraform Git source without ``?ref=``, an R remote
    without ``@ref``. A ref naming a usual branch (``main``, ``master``,
    ``develop``) counts as unpinned. SwiftPM ``from:``/``exact:`` and
    ``revision`` are fine. URL sources (a pod ``:podspec`` URL, a cpanfile
    ``url``, a Terraform archive, an R ``url::`` remote) are always reported.

    Sources declared outside the dependency tables count too: npm
    ``overrides``, Yarn ``resolutions`` and pnpm ``overrides`` (in
    ``package.json`` or ``pnpm-workspace.yaml``, also pnpm catalogs), an npm
    alias ``npm:name@<git or URL>``, Cargo ``[patch.*]`` and ``[replace]``,
    pip constraints files and ``requirements*.in`` files, and ``pip install``
    of a VCS or URL requirement in a Dockerfile, shell script or CI file.
    """
    before = _old_deps(ctx)
    for dep in [*_ctx_deps(ctx), *_source_overrides(ctx)]:
        if dep.kind in ("git", "url", "source-git", "source-url") and _dep_id(dep) not in before:
            what = "Git" if "git" in dep.kind else "URL"
            yield _spec_hit(
                ctx, dep, f"{dep.key} {dep.spec}", f"{dep.name} comes from a {what} source"
            )
    for line, column, token in _pip_command_sources(ctx):
        what = "Git" if token.split("+", 1)[0] in _VCS_PREFIXES else "URL"
        yield Hit(
            line,
            column=column,
            evidence=f"pip install {token}",
            message=f"pip installs {token} from a {what} source",
        )
    gap = _xml_gap(ctx)
    if gap is not None:
        raise PartialCoverage(gap)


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
_GEMSPEC_EXT = re.compile(
    r"\.extensions\s{0,10}(?:=(?!=)|<<|\+=|\.(?:push|concat|append|unshift)\b)"
)


def _norm_space(text: str) -> str:
    return " ".join(_strip_hash_comment(text).split())


# Files a package manager runs as code on install: pnpm's hook file, hatch and
# pdm-backend build hooks, and scripts named after an npm install hook (the usual
# target of a "postinstall": "node scripts/postinstall.js" that a change can edit
# without touching package.json).
_HOOK_CODE_FILES = frozenset(
    {".pnpmfile.cjs", ".pnpmfile.mjs", ".pnpmfile.js", "hatch_build.py", "pdm_build.py"}
)
_HOOK_NAMED = re.compile(r"(?:pre|post)install\.(?:c?js|mjs|ts|sh|py)")
# .npmrc keys that run code: node-options with a preload, the shell lifecycle
# scripts run in, a pnpm hook file, npm 6 onload-script.
_NPMRC_EXEC = re.compile(
    r"\s{0,10}(node-options|script-shell|pnpmfile|global-pnpmfile|onload-script)"
    r"\s{0,10}=\s{0,10}(\S.{0,4000})"
)
_NODE_PRELOAD = re.compile(
    r"(?:^|\s|[\"'])(?:-r|--require|--import|--loader|--experimental-loader)\b"
)
_YARN_PATH = re.compile(
    r"\s{0,10}(yarn-path|yarnPath)\s{0,10}[\s:=]\s{0,10}[\"']?([^\"'\s]{1,2000})"
)
# setup.py runs on every install from source: report what makes it run more than setup().
_SETUP_EXEC = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.\w{1,20}|exec|eval|urlopen|urlretrieve|cmdclass)\s{0,5}[(=]"
)
_PTH_IMPORT = re.compile(r"import[\s;]")


def _changed_line(f: FileContext) -> int | None:
    if f.added_lines:
        return min(f.added_lines)
    points = [n for n in f.deletion_points if 1 <= n <= len(f.lines)]
    return min(points) if points else None


def _new_lines(ctx: FileContext, pattern: re.Pattern[str]) -> Iterator[tuple[int, re.Match[str]]]:
    """Lines matching ``pattern`` (at their start, comments removed) that the old side lacks."""
    old = {_norm_space(line) for line in ctx.old_lines}
    for number, line in enumerate(ctx.lines, start=1):
        m = pattern.match(_strip_hash_comment(line))
        if m is not None and _norm_space(line) not in old:
            yield number, m


def _yarn_plugins(result: yamlish.YamlResult | None) -> dict[str, int]:
    """``{path or spec: line}`` of ``.yarnrc.yml`` ``plugins`` and ``yarnPath``."""
    out: dict[str, int] = {}
    for document in result.documents if result is not None else ():
        root = document.root
        if not isinstance(root, YamlMap):
            continue
        path = root.get("yarnPath")
        if isinstance(path, YamlScalar) and path.value.strip():
            out.setdefault("yarnPath " + path.value.strip(), path.start_line)
        plugins = root.get("plugins")
        for item in plugins.items if isinstance(plugins, YamlSeq) else ():
            if isinstance(item, YamlMap):
                item = item.get("path") or item.get("spec")
            if isinstance(item, YamlScalar) and item.value.strip():
                out.setdefault("plugin " + item.value.strip(), item.start_line)
    return out


def _hatch_hooks(data: object) -> dict[tuple[str, ...], object]:
    """pyproject build hooks: hatch ``build.hooks`` (also per target) and setuptools
    ``cmdclass``, keyed by their table path."""
    tool = _dict(_dict(data).get("tool"))
    build = _dict(_dict(tool.get("hatch")).get("build"))
    out: dict[tuple[str, ...], object] = {}
    for name, value in _dict(build.get("hooks")).items():
        out["tool", "hatch", "build", "hooks", name] = value
    for target, body in _dict(build.get("targets")).items():
        for name, value in _dict(_dict(body).get("hooks")).items():
            out["tool", "hatch", "build", "targets", target, "hooks", name] = value
    for name, value in _dict(_dict(tool.get("setuptools")).get("cmdclass")).items():
        out["tool", "setuptools", "cmdclass", name] = value
    return out


def _install_code_hits(ctx: FileContext) -> Iterator[Hit]:
    """Install-time code outside package.json scripts (see install_script_added)."""
    name = _base(ctx.path)
    status = ctx.change.status
    if status is FileStatus.DELETED or ctx.new_text is None:
        return
    if name in _HOOK_CODE_FILES or _HOOK_NAMED.fullmatch(name):
        line = _changed_line(ctx)
        if line is not None or status is FileStatus.ADDED:
            yield Hit(line, message=f"{name} runs on install and was added or changed")
        return
    if name == "setup.py":
        if status is FileStatus.ADDED:
            yield Hit(None, message="setup.py added; it runs on every install from source")
            return
        old = {_norm_space(line) for line in ctx.old_lines}
        for number, line in enumerate(ctx.lines, start=1):
            m = _SETUP_EXEC.search(_strip_hash_comment(line))
            if m is not None and _norm_space(line) not in old:
                yield Hit(
                    number,
                    column=m.start() + 1,
                    message="setup.py now runs a command or custom step on install",
                )
        return
    if name.endswith(".pth") and len(name) > len(".pth"):
        for number, m in _new_lines(ctx, _PTH_IMPORT):
            yield Hit(
                number,
                column=m.start() + 1,
                message=f"{name} import line runs at every interpreter start once installed",
            )
        return
    if name == ".npmrc":
        for number, m in _new_lines(ctx, _NPMRC_EXEC):
            if m.group(1) != "node-options" or _NODE_PRELOAD.search(m.group(2)):
                yield Hit(
                    number,
                    column=m.start(1) + 1,
                    message=f".npmrc {m.group(1)} runs code on every install",
                )
        return
    if name == ".yarnrc":
        for number, m in _new_lines(ctx, _YARN_PATH):
            yield Hit(number, column=m.start(1) + 1, message="yarn-path runs another Yarn")
        return
    if name == ".yarnrc.yml":
        before = _yarn_plugins(ctx.old_yaml)
        for key, line in _yarn_plugins(ctx.yaml).items():
            if key not in before:
                yield Hit(line, message=f"Yarn {key} added or changed; it runs on every install")
        return
    if name == "pyproject.toml":
        new, old = _hatch_hooks(ctx.toml), _hatch_hooks(ctx.old_toml)
        index = TomlLines(ctx.lines)
        for path, value in new.items():
            if old.get(path) != value:
                line = index.locate(path[:-1], path[-1])
                if line is not None:
                    yield Hit(line, message=f"{'.'.join(path)} build hook added or changed")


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
    ``build-system.backend-path`` (an in-tree build backend); a ``*.gemspec``
    ``extensions`` assignment (RubyGems runs each ``extconf.rb`` or
    ``Rakefile`` it names when the gem is installed), compared line by line
    with the old side.

    Install-time code outside lifecycle scripts too: an added or changed
    ``.pnpmfile.cjs``, ``hatch_build.py``, ``pdm_build.py`` or a script named
    ``preinstall.*``/``postinstall.*`` (what an existing hook usually runs);
    ``.npmrc`` ``node-options`` with ``--require``/``--import``/``--loader``,
    ``script-shell``, ``pnpmfile`` and ``onload-script``; ``.yarnrc``
    ``yarn-path`` and ``.yarnrc.yml`` ``yarnPath`` and ``plugins``; pyproject
    hatch build hooks and setuptools ``cmdclass``; an added ``setup.py`` and
    new ``os.system``/``subprocess``/``exec``/``eval``/download/``cmdclass``
    lines in one; new ``import`` lines in a ``*.pth`` file.
    """
    yield from _install_code_hits(ctx)
    name = _base(ctx.path)
    if name in _BUILD_FILES and ctx.change.status is FileStatus.ADDED:
        yield Hit(None, message=f"{name} added; it runs at build or install time")
        return
    if name.endswith(".gemspec") and len(name) > len(".gemspec"):
        old = {_norm_space(line) for line in ctx.old_lines}
        for number, line in enumerate(ctx.lines, start=1):
            code = _strip_hash_comment(line)
            m = _GEMSPEC_EXT.search(code)
            empty = code[m.end() :].strip() in ("[]", "nil", "%w[]", "%w()") if m else True
            if m is not None and not empty and _norm_space(line) not in old:
                yield Hit(
                    number,
                    column=m.start() + 1,
                    message="Gem native extension added or changed; it runs on gem install",
                )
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
        "repo.maven.apache.org",
        "repo1.maven.org",
        "plugins.gradle.org",
        "maven.google.com",
        "dl.google.com",
        "api.nuget.org",
        "www.nuget.org",
        "cdn.cocoapods.org",
        "pub.dev",
        "pub.dartlang.org",
        "repo.hex.pm",
        "luarocks.org",
        "cpan.metacpan.org",
        "www.cpan.org",
    }
)
# Default registries that live at a path of a shared host.
_DEFAULT_PATHS = {"github.com": ("/rust-lang/crates.io-index", "/cocoapods/specs")}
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
    if host in _DEFAULT_PATHS:
        return m.group(3).rstrip("/").lower().removesuffix(".git") in _DEFAULT_PATHS[host]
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
    shadow a public package. ``level`` lowers a registry-override hit further
    (Gradle ``mavenLocal()`` is a ``note``).
    """

    line: int
    key: str
    value: str
    kind: str
    scoped: bool = False
    level: str | None = None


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


def _maven_settings(lines: tuple[str, ...], name: str) -> Iterator[Setting]:
    """pom.xml ``repositories``/``pluginRepositories`` (profiles included) and settings.xml
    mirrors and profile repositories. A mirror of specific repositories (not ``*`` or
    ``central``) only serves those: scoped."""
    root = xml_read("\n".join(lines)).root
    if root is None or root.name != ("project" if name == "pom.xml" else "settings"):
        return
    for parent in root.walk():
        if parent.name in ("repositories", "pluginRepositories"):
            for repo in parent.children:
                url = repo.value("url") if repo.name in ("repository", "pluginRepository") else None
                if url is not None and url[0] and not _placeholder(url[0]):
                    yield Setting(url[1], repo.name, url[0], "url")
        elif parent.name == "mirrors" and name == "settings.xml":
            for mirror in parent.all("mirror"):
                url = mirror.value("url")
                if url is None or not url[0] or _placeholder(url[0]):
                    continue
                of = [p.strip() for p in (mirror.value("mirrorOf") or ("*", 0))[0].split(",")]
                scoped = not any("*" in p or p == "central" for p in of)
                yield Setting(url[1], "mirror", url[0], "url", scoped)


def _nuget_config_settings(lines: tuple[str, ...]) -> Iterator[Setting]:
    """``packageSources`` entries; a source that ``packageSourceMapping`` limits to
    patterns other than ``*`` only serves those packages: scoped."""
    root = xml_read("\n".join(lines)).root
    if root is None or root.name != "configuration":
        return
    mapping: dict[str, list[str]] = {}
    for psm in root.all("packageSourceMapping"):
        for source in psm.all("packageSource"):
            patterns = [p.attrs.get("pattern", "").strip() for p in source.all("package")]
            mapping[source.attrs.get("key", "")] = patterns
    for sources in root.all("packageSources"):
        for add in sources.all("add"):
            key, value = add.attrs.get("key", ""), add.attrs.get("value", "").strip()
            if value and not _placeholder(value) and "%" not in value:
                patterns = mapping.get(key)
                scoped = patterns is not None and "*" not in patterns
                yield Setting(add.line, "packageSource", value, "url", scoped)
            if add.attrs.get("allowInsecureConnections", "").strip().lower() == "true":
                yield Setting(add.line, "allowInsecureConnections", "true", "insecure")


def _csproj_settings(lines: tuple[str, ...]) -> Iterator[Setting]:
    root = xml_read("\n".join(lines)).root
    if root is None:
        return
    for node in root.walk():
        if node.name in ("RestoreSources", "RestoreAdditionalProjectSources"):
            for part in node.text.split(";"):
                part = part.strip()
                if "://" in part and "$(" not in part and "%" not in part:
                    yield Setting(node.text_line or node.line, node.name, part, "url")


def _composer_settings(ctx: FileContext) -> Iterator[Setting]:
    """``repositories`` (a ``composer`` repository serves every package unless ``only``
    limits it; ``vcs``-like and ``package`` repositories serve the packages they declare:
    scoped) and ``config.secure-http: false`` / ``config.disable-tls: true``."""
    data = _dict(ctx.json)
    lines = ctx.lines
    keys = json_key_lines(lines)
    start = next((n for n, k, _ in keys if k == "repositories"), 1)
    used: set[int] = set()

    def line_of(url: str) -> int | None:
        quoted = json.dumps(url)
        needles = (quoted, quoted.replace("/", "\\/"))
        for n in range(start, len(lines) + 1):
            if n not in used and any(x in lines[n - 1] for x in needles):
                used.add(n)
                return n
        return None

    repos = data.get("repositories")
    entries = list(repos.values()) if isinstance(repos, dict) else repos
    for entry in entries if isinstance(entries, list) else []:
        e = _dict(entry)
        rtype = _str(e.get("type")).lower()
        found: list[tuple[str, bool]] = []
        if rtype == "package":
            packages = e.get("package")
            for p in packages if isinstance(packages, list) else [packages]:
                for k in ("dist", "source"):
                    found.append((_str(_dict(_dict(p).get(k)).get("url")), True))
        elif rtype not in ("path", "artifact"):
            found.append(
                (_str(e.get("url")), rtype != "composer" or isinstance(e.get("only"), list))
            )
        for url, scoped in found:
            line = line_of(url) if url else None
            if line is not None and "://" in url and not _placeholder(url):
                yield Setting(line, f"repositories {rtype or 'composer'}", url, "url", scoped)
    config = _dict(data.get("config"))
    for key, bad_value in (("secure-http", False), ("disable-tls", True)):
        if config.get(key) is bad_value:
            line = json_locate(keys, "config", key) or next(
                (n for n, k, _ in keys if k == "config"), None
            )
            if line is not None:
                yield Setting(line, key, str(bad_value).lower(), "insecure")


def _podfile_settings(lines: tuple[str, ...]) -> Iterator[Setting]:
    """A global ``source`` replaces or extends the CocoaPods trunk; ``:source`` on a pod is
    scoped to it."""
    for number, raw in enumerate(lines, start=1):
        code = _strip_hash_comment(raw)
        m = _GEM_SOURCE.match(code)
        if m is not None:
            yield Setting(number, "source", m.group(1), "url")
        pod = _POD.match(code)
        if pod is not None:
            source = _ruby_options(pod.group(2)).get("source")
            if source:
                yield Setting(number, "pod source", source, "url", scoped=True)


def _cpanfile_settings(lines: tuple[str, ...]) -> Iterator[Setting]:
    for number, _m, options in _cpan_lines(lines):
        mirror = options.get("mirror")
        if mirror and not _placeholder(mirror):
            yield Setting(number, "mirror", mirror, "url", scoped=True)


def _bunfig_settings(ctx: FileContext) -> Iterator[Setting]:
    """``bunfig.toml`` ``[install] registry`` (a URL or ``{ url = ... }``) and scoped
    registries under ``[install.scopes]``."""
    install = _dict(_dict(ctx.toml).get("install"))
    index = TomlLines(ctx.lines)
    entries = [(("install",), "registry", install.get("registry"), False)]
    entries += [
        (("install", "scopes"), name, value, True)
        for name, value in _dict(install.get("scopes")).items()
    ]
    for path, key, value, scoped in entries:
        url = value if isinstance(value, str) else _dict(value).get("url")
        if isinstance(url, str) and url.strip() and not _placeholder(url):
            line = index.locate(path, key)
            if line is not None:
                yield Setting(line, "registry", url.strip(), "url", scoped)


_CONDA_HOSTS = frozenset(
    {"conda.anaconda.org", "repo.anaconda.com", "anaconda.org", "conda.anaconda.com"}
)


def _conda_settings(ctx: FileContext) -> Iterator[Setting]:
    """Conda ``channels`` given as URLs (other than anaconda.org), ``.condarc``
    ``channel_alias`` and ``ssl_verify: false``."""
    for document in ctx.yaml.documents if ctx.yaml is not None else ():
        root = document.root
        if not isinstance(root, YamlMap):
            continue
        for key in ("channels", "default_channels"):
            channels = root.get(key)
            for item in channels.items if isinstance(channels, YamlSeq) else ():
                if isinstance(item, YamlScalar) and "://" in item.value:
                    url = item.value.strip()
                    if url_host(url) not in _CONDA_HOSTS and not _placeholder(url):
                        yield Setting(item.start_line, "channel", url, "url")
        alias = root.get("channel_alias")
        if isinstance(alias, YamlScalar) and "://" in alias.value:
            url = alias.value.strip()
            if url_host(url) not in _CONDA_HOSTS and not _placeholder(url):
                yield Setting(alias.start_line, "channel_alias", url, "url")
        ssl = root.get("ssl_verify")
        if isinstance(ssl, YamlScalar) and ssl.value.strip().lower() in ("false", "no"):
            yield Setting(ssl.start_line, "ssl_verify", "false", "insecure")


def _pre_commit_settings(ctx: FileContext) -> Iterator[Setting]:
    """``.pre-commit-config.yaml`` hook repositories fetched over ``http://`` or ``git://``
    (only the insecure ones: a hook repository is no package registry)."""
    for document in ctx.yaml.documents if ctx.yaml is not None else ():
        root = document.root
        repos = root.get("repos") if isinstance(root, YamlMap) else None
        for item in repos.items if isinstance(repos, YamlSeq) else ():
            repo = item.get("repo") if isinstance(item, YamlMap) else None
            if isinstance(repo, YamlScalar):
                url = repo.value.strip()
                if is_plain_http(url) or url.lower().startswith("git://"):
                    yield Setting(repo.start_line, "repo", url, "insecure")


# Environment variables that pick a registry or turn a check off, set in a CI file,
# a Dockerfile (ENV, ARG) or a script.
_ENV_URL = (
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "UV_FIND_LINKS",
    "NPM_CONFIG_REGISTRY",
    "npm_config_registry",
    "YARN_NPM_REGISTRY_SERVER",
    "YARN_REGISTRY",
    "BUN_CONFIG_REGISTRY",
    "GOPROXY",
)
_ENV_INSECURE = (
    "PIP_TRUSTED_HOST",
    "UV_INSECURE_HOST",
    "NPM_CONFIG_STRICT_SSL",
    "npm_config_strict_ssl",
    "YARN_ENABLE_STRICT_SSL",
    "GOINSECURE",
    "GOSUMDB",
    "GONOSUMDB",
    "GONOSUMCHECK",
    "GOFLAGS",
)
_ENV_NAMES = "|".join(_ENV_URL + _ENV_INSECURE)
_ENV_ASSIGN = re.compile(r"(?<![\w$.{-])(" + _ENV_NAMES + r")\s{0,10}[:=]\s{0,10}(.{0,2000})")
_ENV_DOCKER = re.compile(r"\s{0,40}(?:ENV|ARG)\s{1,10}(" + _ENV_NAMES + r")\s{1,10}(.{1,2000})")
_ENV_HINTS = ("PIP_", "UV_", "GOPROXY", "GOSUMDB", "GONOSUM", "GOINSECURE", "GOFLAGS", "BUN_")
_ENV_HINTS_CI = ("npm_config", "NPM_CONFIG", "YARN_")
_GO_DEFAULT_PROXY = frozenset({"proxy.golang.org"})
_NPM_SET = re.compile(
    r"\b(?:npm|pnpm|yarn|bun)\s{1,10}(?:config\s{1,10})?set\s{1,10}"
    r"(?:-{1,2}[\w-]{1,40}\s{1,10}){0,3}"
    r"([@\w./:-]{1,200}?)(?:\s{1,10}|=)[\"']?([^\s;&|\"']{1,2000})"
)
_PIP_CONFIG_SET = re.compile(
    r"\bpip[0-9.]{0,5}\s{1,10}config\s{1,10}(?:-{1,2}[\w-]{1,40}\s{1,10}){0,3}set\s{1,10}"
    r"([\w.-]{1,100})\s{1,10}[\"']?([^\s;&|\"']{1,2000})"
)
_REGISTRY_FLAG = re.compile(r"(?:^|\s)--registry(?:=|\s{1,10})[\"']?([^\s;&|\"']{1,2000})")
_NPM_COMMAND = re.compile(r"\b(?:npm|npx|pnpm|pnpx|yarn|bun|bunx)\s")
_PIP_FLAG = re.compile(
    r"(?:^|\s)(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)"
    r"(?:\s{1,10}|=)[\"']?([^\s\"']{1,4000})"
)


def _env_value(raw: str) -> str:
    """The value at the start of ``raw``: quoted, or up to whitespace or a shell separator."""
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    return re.split(r"[\s;&|]", raw, maxsplit=1)[0]


def _env_settings(number: int, name: str, value: str) -> Iterator[Setting]:
    value = value.strip()
    if not value or _placeholder(value):
        return
    lower = value.lower()
    if name == "GOPROXY":
        for part in re.split(r"[,|]", value):
            # the quote and bracket around a whole NAME=value entry ("['GOPROXY=...']")
            part = part.strip().strip("'\"`[](){}")
            if "://" in part and url_host(part) not in _GO_DEFAULT_PROXY:
                # the checksum database still checks what a proxy serves: a warning
                yield Setting(number, name, part, "url", level="warning")
    elif name in _ENV_URL:
        for part in value.split():
            part = part.split("=", 1)[1] if name == "UV_INDEX" and "=" in part else part
            if "://" in part and not _placeholder(part):
                yield Setting(number, name, part, "url")
    elif name in ("PIP_TRUSTED_HOST", "UV_INSECURE_HOST", "GOINSECURE"):
        yield Setting(number, name, value, "insecure")
    elif name in ("NPM_CONFIG_STRICT_SSL", "npm_config_strict_ssl", "YARN_ENABLE_STRICT_SSL"):
        if lower in ("false", "0", "no"):
            yield Setting(number, name, value, "insecure")
    elif name == "GOSUMDB":
        if lower == "off":
            yield Setting(number, name, value, "insecure")
    elif name == "GONOSUMDB":
        if any(p.strip() == "*" or "/" not in p for p in value.split(",") if p.strip()):
            yield Setting(number, name, value, "insecure")
    elif name == "GONOSUMCHECK":
        if lower in ("1", "true"):
            yield Setting(number, name, value, "insecure")
    elif name == "GOFLAGS" and re.search(r"(?:^|\s)-insecure\b", value):
        yield Setting(number, name, value, "insecure")


def _command_settings(ctx: FileContext) -> Iterator[Setting]:
    """Registry environment variables and registry flags of package-manager commands in
    a shell script, Dockerfile or CI file."""
    docker = ctx.language == "dockerfile"
    hints = _ENV_HINTS + _ENV_HINTS_CI
    for number, line in enumerate(ctx.lines, start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or len(line) > 8000:
            continue
        if any(h in line for h in hints):
            matches = list(_ENV_ASSIGN.finditer(line))
            if docker and not matches:
                m = _ENV_DOCKER.match(line)
                matches = [m] if m is not None else []
            for m in matches:
                yield from _env_settings(number, m.group(1), _env_value(m.group(2)))
        if " set" in line:
            for m in _NPM_SET.finditer(line):
                key, value = m.group(1).lower(), m.group(2)
                if key.endswith("registry") or key == "npmregistryserver":
                    if "://" in value and not _placeholder(value):
                        yield Setting(number, key, value, "url", scoped=key.startswith("@"))
                elif key in ("strict-ssl", "enablestrictssl") and value.lower() == "false":
                    yield Setting(number, key, value, "insecure")
            for m in _PIP_CONFIG_SET.finditer(line):
                key, value = m.group(1).rsplit(".", 1)[-1].lower(), m.group(2)
                if key in ("index-url", "extra-index-url", "find-links"):
                    if "://" in value and not _placeholder(value):
                        yield Setting(number, key, value, "url")
                elif key == "trusted-host":
                    yield Setting(number, key, value, "insecure")
        if "--registry" in line and _NPM_COMMAND.search(line):
            for m in _REGISTRY_FLAG.finditer(line):
                if "://" in m.group(1) and not _placeholder(m.group(1)):
                    yield Setting(number, "--registry", m.group(1), "url")
    for args, offset, starts in _pip_commands(ctx):
        for m in _PIP_FLAG.finditer(args):
            key, value = m.group(1), m.group(2)
            line, _column = _offset_line(starts, offset + m.start(2))
            if key == "--trusted-host":
                yield Setting(line, key, value, "insecure")
            elif "://" in value and not _placeholder(value):
                yield Setting(line, key, value, "url")


def registry_settings(ctx: FileContext) -> Iterator[Setting]:
    """Every registry or index setting of a registry config file or manifest."""
    path, name = ctx.path, _base(ctx.path)
    lines = ctx.lines
    if name in ("pom.xml", "settings.xml"):
        yield from _maven_settings(lines, name)
    elif name in _GRADLE_SCRIPTS:
        yield from _gradle(lines)[1]
    elif name.lower() == "nuget.config":
        yield from _nuget_config_settings(lines)
    elif manifest_kind(path) == "csproj":
        yield from _csproj_settings(lines)
    elif name == "composer.json":
        yield from _composer_settings(ctx)
    elif name == "Podfile":
        yield from _podfile_settings(lines)
    elif name == "pubspec.yaml":
        yield from _pub_hosted(ctx)
    elif name == "cpanfile":
        yield from _cpanfile_settings(lines)
    elif manifest_kind(path) == "rockspec":
        yield from _rockspec(lines)[1]
    elif name == ".npmrc" or name == ".yarnrc":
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
    elif name == "bunfig.toml":
        yield from _bunfig_settings(ctx)
    elif name in ("environment.yml", "environment.yaml", ".condarc"):
        yield from _conda_settings(ctx)
    elif name in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
        yield from _pre_commit_settings(ctx)
    elif _runs_commands(ctx):
        yield from _command_settings(ctx)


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

    The 0.2.0 ecosystems: ``error`` for a Maven ``pom.xml``
    ``repository``/``pluginRepository`` (Maven asks them before Central), a
    ``settings.xml`` mirror of ``*`` or ``central``, a Gradle ``maven``/``ivy``
    repository under ``repositories`` that no default repository precedes
    and no ``content`` filter or ``exclusiveContent`` limits, a
    ``nuget.config`` package source without a ``packageSourceMapping``
    limit, ``*.csproj`` ``RestoreSources``, a Composer ``composer``
    repository without ``only``, and a global Podfile ``source``.
    ``warning`` for the limited forms of those, a Composer ``vcs`` or
    ``package`` repository (it serves the packages it declares), a Podfile
    pod ``:source``, a pubspec ``hosted`` URL and a cpanfile ``mirror``.
    Gradle ``mavenLocal()`` is a ``note``: it fetches nothing from the
    network, but resolves from whatever the machine's local Maven cache
    holds, so builds stop being reproducible from reviewed sources.

    Read from ``.npmrc`` (``registry``, ``@scope:registry``), ``.yarnrc``,
    ``.yarnrc.yml`` (``npmRegistryServer``, also under ``npmScopes``),
    ``pip.conf``/``pip.ini`` and requirements files (``index-url``,
    ``extra-index-url``, ``find-links``), ``pyproject.toml``/``uv.toml``
    (uv indexes, Poetry and PDM sources), ``Pipfile`` sources,
    ``.cargo/config.toml`` (crates.io ``replace-with``, ``[registries]``)
    and Gemfile ``source``, plus the files named above. Values from
    environment variables and build properties are not judged. Default
    registries (npmjs, PyPI, crates.io, RubyGems, Packagist, Maven Central,
    the Gradle plugin portal, Google's Maven repository, nuget.org, the
    CocoaPods trunk, pub.dev, Hex, LuaRocks, CPAN) and local test registries
    (``localhost``, ``127.0.0.1``) are not reported.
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
            severity=setting.level or ("warning" if setting.scoped else None),
        )
    gap = _xml_gap(ctx)
    if gap is not None:
        raise PartialCoverage(gap)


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
    uv ``allow-insecure-host``, Pipfile ``verify_ssl = false``, Gradle
    ``allowInsecureProtocol = true``, NuGet ``allowInsecureConnections``,
    Composer ``secure-http: false`` and ``disable-tls: true``, an ``http://``
    rockspec source, and lockfile entries resolved over ``http://``.
    """
    for setting in registry_settings(ctx):
        if setting.kind == "insecure" or (setting.kind == "url" and is_plain_http(setting.value)):
            yield Hit(
                setting.line,
                column=_column(ctx, setting.line, setting.value),
                evidence=f"{setting.key} {setting.value}",
                message=f"{setting.key} {setting.value} turns off transport security",
            )
    if lockfile_ecosystem(ctx.path) is not None and ctx.new_text is not None:
        entries = lock_entries(ctx.path, ctx.new_text, ctx)
        for entry in entries or ():
            if entry.line is not None and is_plain_http(entry.raw.removeprefix("git+")):
                yield Hit(
                    entry.line,
                    evidence=f"{entry.key} {entry.raw}",
                    message=f"{entry.key} is downloaded over plain http",
                )
    gap = _xml_gap(ctx)
    if gap is not None:
        raise PartialCoverage(gap)


# --- Lockfiles --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LockEntry:
    """One locked package: its key, raw source text and where that text is (``end``: the
    last line of a source that spans lines).

    npm-family lockfiles also record the package ``name`` the entry installs (an alias's
    target), its ``version`` and its ``integrity`` (with the line that holds it).
    """

    key: str
    raw: str
    line: int | None
    end: int | None = None
    name: str = ""
    version: str = ""
    integrity: str = ""
    integrity_line: int | None = None


_NPM_HOST_ALIASES = {"registry.yarnpkg.com": "registry.npmjs.org", "pub.dartlang.org": "pub.dev"}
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
_INTEGRITY = re.compile(r'\s{0,80}"integrity"\s{0,5}:\s{0,5}"([^"\n]{1,4000})"')


def _alias_target(spec: str) -> str:
    """The package name of an ``npm:name@version`` alias, else ``""``."""
    if not spec.startswith("npm:"):
        return ""
    at = spec.find("@", 5)
    return spec[4:at] if at > 0 else spec[4:]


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
    sums = _first_lines(lines, _INTEGRITY)

    def make(key: str, name: str, entry: dict[str, object], resolved: str) -> LockEntry:
        version, integrity = _str(entry.get("version")), _str(entry.get("integrity"))
        target = _alias_target(version)
        if target:  # lockfile v1 alias: "version": "npm:name@1.2.3"
            name, version = target, version.rsplit("@", 1)[-1]
        return LockEntry(
            key,
            resolved,
            where.get(resolved),
            name=_str(entry.get("name")) or name,
            version=version,
            integrity=integrity,
            integrity_line=sums.get(integrity),
        )

    out: list[LockEntry] = []
    packages = _dict(data).get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            resolved = _dict(entry).get("resolved")
            if key and isinstance(resolved, str):
                name = key.rsplit("node_modules/", 1)[-1] if "node_modules/" in key else ""
                out.append(make(key, name, _dict(entry), resolved))
        return out

    def walk(deps: object, prefix: str, depth: int) -> None:
        if depth > 64:
            return
        for name, entry in _dict(deps).items():
            resolved = _dict(entry).get("resolved")
            key = f"{prefix}{name}"
            if isinstance(resolved, str):
                out.append(make(key, name, _dict(entry), resolved))
            walk(_dict(entry).get("dependencies"), key + ">", depth + 1)

    walk(_dict(data).get("dependencies"), "", 0)
    return out


_YARN_RESOLVED = re.compile(r"\s{2,8}resolved\s{1,5}\"?([^\"\s]{1,4000})\"?")
_YARN_VERSION = re.compile(r"\s{2,8}version\s{1,5}\"?([^\"\s]{1,200})\"?")
_YARN_INTEGRITY = re.compile(r"\s{2,8}integrity\s{1,5}\"?([^\"\s]{1,4000})\"?")


def _yarn_name(key: str) -> str:
    """The package a yarn.lock v1 entry installs: the name of its first descriptor, or
    the target of an ``npm:`` alias."""
    first = key.split(",", 1)[0].strip().strip('"')
    at = first.find("@", 1)
    if at <= 0:
        return first
    return _alias_target(first[at + 1 :]) or first[:at]


def _yarn_lock(text: str, lines: tuple[str, ...]) -> list[LockEntry] | None:
    if any(line.startswith("__metadata:") for line in lines[:50]):
        result = yamlish.parse(text.removeprefix("\ufeff"))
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
    found: list[tuple[str, int]] = []
    version = integrity = ""
    integrity_line: int | None = None

    def flush() -> None:
        name = _yarn_name(key)
        for raw, number in found:
            out.append(LockEntry(key, raw, number, None, name, version, integrity, integrity_line))

    for number, line in enumerate(lines, start=1):
        if (
            line
            and not line[0].isspace()
            and not line.startswith("#")
            and line.rstrip().endswith(":")
        ):
            flush()
            key = line.rstrip()[:-1].strip()
            found, version, integrity, integrity_line = [], "", "", None
            continue
        if not key or not line[:1].isspace():
            continue
        m = _YARN_RESOLVED.match(line)
        if m is not None:
            found.append((m.group(1), number))
        elif (v := _YARN_VERSION.match(line)) is not None:
            version = v.group(1)
        elif (i := _YARN_INTEGRITY.match(line)) is not None:
            integrity, integrity_line = i.group(1), number
    flush()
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
            for key in ("tarball", "repo"):
                node = resolution.get(key)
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


_GITHUB_ARCHIVE = re.compile(
    r"https://(?:api\.github\.com/repos|codeload\.github\.com)/([\w.-]{1,100})/([\w.-]{1,100})/"
    r"(?:zipball|tarball|legacy\.zip|legacy\.tar\.gz|zip|tar\.gz)/",
    re.I,
)


def _archive_source(url: str) -> str:
    """A GitHub archive URL as its repository (so a changed owner is a changed source)."""
    m = _GITHUB_ARCHIVE.match(url)
    return f"git+https://github.com/{m.group(1)}/{m.group(2)}.git" if m else url


def _composer_lock(data: object, lines: tuple[str, ...]) -> list[LockEntry]:
    """``source`` URL keyed by package name (``dist`` when there is no source), plus the
    ``dist`` URL as ``<name> (dist)``: Composer installs stable releases from ``dist``."""
    where = _first_lines(lines, _JSON_URL)
    out: list[LockEntry] = []
    for section in ("packages", "packages-dev"):
        items = _dict(data).get(section)
        for package in items if isinstance(items, list) else []:
            package = _dict(package)
            name = _str(package.get("name"))
            source = _str(_dict(package.get("source")).get("url"))
            dist = _str(_dict(package.get("dist")).get("url"))
            url = source or dist
            if name and url:
                out.append(LockEntry(name, _archive_source(url), where.get(url)))
            if name and source and dist:
                out.append(LockEntry(f"{name} (dist)", _archive_source(dist), where.get(dist)))
    return out


def _swift_resolved(data: object, lines: tuple[str, ...]) -> list[LockEntry]:
    """Package.resolved v1 (``object.pins``) and v2/v3 (``pins``)."""
    where: dict[str, int] = {}
    for field_name in ("location", "repositoryURL"):
        for number, value in json_string_lines(lines, field_name):
            where.setdefault(value, number)
    pins = _dict(data).get("pins")
    if pins is None:
        pins = _dict(_dict(data).get("object")).get("pins")
    out: list[LockEntry] = []
    for pin in pins if isinstance(pins, list) else []:
        p = _dict(pin)
        url = _str(p.get("location")) or _str(p.get("repositoryURL"))
        key = (_str(p.get("identity")) or _str(p.get("package"))).lower()
        kind = _str(p.get("kind"))
        if not key or not url or kind in ("localSourceControl", "fileSystem"):
            continue
        out.append(LockEntry(key, url if kind == "registry" else "git+" + url, where.get(url)))
    return out


def _podfile_lock(lines: tuple[str, ...]) -> list[LockEntry]:
    """``SPEC REPOS`` (the trunk, or a specs repository) and ``EXTERNAL SOURCES``."""
    out: list[LockEntry] = []
    section = repo = pod = ""
    repo_line = 0
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if not line[0].isspace():
            section, repo, pod = line.strip().rstrip(":"), "", ""
            continue
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if section == "SPEC REPOS":
            if indent <= 2 and stripped.endswith(":"):
                repo, repo_line = stripped[:-1].strip().strip("\"'"), number
            elif stripped.startswith("- ") and repo:
                name = stripped[2:].strip().strip("\"'")
                if repo == "trunk" or is_default_registry(repo):
                    raw = "trunk"
                else:
                    raw = "git+" + repo if "://" in repo or repo.startswith("git@") else repo
                out.append(LockEntry(name, raw, repo_line))
        elif section == "EXTERNAL SOURCES":
            if indent <= 2 and stripped.endswith(":"):
                pod = stripped[:-1].strip().strip("\"'")
            elif pod:
                m = re.match(r":(git|podspec|http):\s{0,5}(.{1,2000})", stripped)
                if m is not None:
                    value = m.group(2).strip().strip("\"'")
                    prefix = "git+" if m.group(1) == "git" else ""
                    out.append(LockEntry(pod, prefix + value, number))
    return out


def _pubspec_lock(result: yamlish.YamlResult | None) -> list[LockEntry] | None:
    """Hosted packages by their ``description.url`` (pub.dev when absent), Git ones by
    repository."""
    if result is None or result.errors:
        return None
    out: list[LockEntry] = []
    for document in result.documents:
        packages = document.root.get("packages") if isinstance(document.root, YamlMap) else None
        if not isinstance(packages, YamlMap):
            continue
        for entry in packages.entries:
            body = entry.value
            if not isinstance(body, YamlMap):
                continue
            source = _scalar(body.get("source"))
            desc = body.get("description")
            node = desc.get("url") if isinstance(desc, YamlMap) else None
            url = _scalar(node)
            line = node.start_line if isinstance(node, YamlScalar) else entry.key_line
            if source == "hosted":
                out.append(LockEntry(entry.key_text, url or "https://pub.dev", line))
            elif source == "git" and url:
                out.append(LockEntry(entry.key_text, "git+" + url, line))
    return out


_MIX_LOCK = re.compile(
    r"\s{0,40}\"([^\"]{1,200})\"\s{0,5}:\s{0,5}\{:(hex|git)\s{0,5},\s{0,5}(.{0,40000})"
)
_MIX_REPO = re.compile(
    r"\],\s{0,5}\"([^\"]{1,200})\"(?:,\s{0,5}\"[^\"]{0,200}\")?\s{0,5}\},?\s{0,5}\Z"
)


def _mix_lock(lines: tuple[str, ...]) -> list[LockEntry]:
    """Hex packages by repository (``hexpm`` or an organization's), Git ones by URL."""
    out: list[LockEntry] = []
    for number, line in enumerate(lines, start=1):
        m = _MIX_LOCK.match(line)
        if m is None:
            continue
        if m.group(2) == "hex":
            repo = _MIX_REPO.search(m.group(3))
            out.append(LockEntry(m.group(1), "hex:" + (repo.group(1) if repo else "hexpm"), number))
        else:
            url = re.match(r"\"([^\"]{1,2000})\"", m.group(3))
            if url is not None:
                out.append(LockEntry(m.group(1), "git+" + url.group(1), number))
    return out


_TF_LOCK_PROVIDER = re.compile(r"provider\s{1,10}\"([^\"]{1,500})\"\s{0,10}\{")
_TF_LOCK_VERSION = re.compile(r"\s{0,40}version\s{0,10}=\s{0,10}\"([^\"]{1,100})\"")
_TF_LOCK_ZH = re.compile(r"\"(zh:[0-9a-f]{64})\"")


@dataclass(slots=True)
class _TfProvider:
    address: str
    line: int
    version: str = ""
    zh: list[str] = dataclasses.field(default_factory=list)
    hash_line: int = 0
    end: int = 0


def _terraform_lock(lines: tuple[str, ...]) -> list[LockEntry]:
    """Each provider by type (its address), and each provider version by its ``zh:``
    checksums (the registry's own checksums for every platform; ``h1:`` ones are added
    per platform as machines use the lockfile, so they are left out)."""
    providers: list[_TfProvider] = []
    current: _TfProvider | None = None
    for number, line in enumerate(lines, start=1):
        m = _TF_LOCK_PROVIDER.match(line)
        if m is not None:
            current = _TfProvider(m.group(1).lower(), number, hash_line=number)
            continue
        if current is None:
            continue
        v = _TF_LOCK_VERSION.match(line)
        if v is not None and not current.version:
            current.version = v.group(1)
        if line.strip().startswith("hashes"):
            current.hash_line = number
        current.zh.extend(_TF_LOCK_ZH.findall(line))
        if line.startswith("}"):
            current.end = number
            providers.append(current)
            current = None
    types: dict[str, int] = {}
    for p in providers:
        kind = p.address.rsplit("/", 1)[-1]
        types[kind] = types.get(kind, 0) + 1
    out: list[LockEntry] = []
    for p in providers:
        kind = p.address.rsplit("/", 1)[-1]
        if types[kind] == 1:
            out.append(LockEntry(f"provider {kind}", p.address, p.line))
        if p.zh and p.version:
            digest = hashlib.sha256(",".join(sorted(set(p.zh))).encode()).hexdigest()[:16]
            out.append(
                LockEntry(f"{p.address} {p.version}", f"checksums {digest}", p.hash_line, p.end)
            )
    return out


def lock_entries(path: str, text: str, ctx: FileContext | None = None) -> list[LockEntry] | None:
    """The locked packages of ``text``, or ``None`` when it cannot be read.

    ``ctx`` (whose new side is ``text``) lends its cached JSON/TOML/YAML parse.
    Lockfiles that record no source (``gradle.lockfile``, ``packages.lock.json``,
    ``cpanfile.snapshot``, ``renv.lock``) have no entries.
    """
    name = _base(path)
    lines = git_lines(text)
    if name in ("package-lock.json", "npm-shrinkwrap.json", "composer.lock", "Package.resolved"):
        data = ctx.json if ctx is not None else _json(text)
        if not isinstance(data, dict):
            return None
        if name == "Package.resolved":
            return _swift_resolved(data, lines)
        return _composer_lock(data, lines) if name == "composer.lock" else _npm_lock(data, lines)
    if name == "yarn.lock":
        return _yarn_lock(text, lines)
    if name in ("pnpm-lock.yaml", "pubspec.lock"):
        result = ctx.yaml if ctx is not None else yamlish.parse(text.removeprefix("\ufeff"))
        return _pnpm_lock(result) if name == "pnpm-lock.yaml" else _pubspec_lock(result)
    if name in ("uv.lock", "poetry.lock", "Cargo.lock"):
        data = ctx.toml if ctx is not None else _toml(text)
        if not isinstance(data, dict):
            return None
        eco = {"uv.lock": "uv", "poetry.lock": "poetry", "Cargo.lock": "cargo"}[name]
        return _toml_packages(data, lines, eco)
    readers = {
        "go.sum": _go_sum,
        "Gemfile.lock": _gemfile_lock,
        "Podfile.lock": _podfile_lock,
        "mix.lock": _mix_lock,
        ".terraform.lock.hcl": _terraform_lock,
    }
    if name in readers:
        return readers[name](lines)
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
        "Package.resolved",
        "Podfile.lock",
        "pubspec.lock",
        "mix.lock",
        ".terraform.lock.hcl",
    }
)


_NPM_TARBALL = re.compile(r"/((?:@[^/\s]{1,214}/)?[^/@\s]{1,214})/-/([^/\s]{1,300})\.tgz")


def npm_tarball_mismatch(entry: LockEntry) -> str | None:
    """The package (and file) an npm registry tarball URL names when that is not the
    entry's own package and version; ``None`` when it matches or cannot be judged."""
    if not entry.name or normalize_source(entry.raw) != "registry.npmjs.org":
        return None
    m = _URL.match(entry.raw.strip())
    path = m.group(3) if m is not None else ""
    t = _NPM_TARBALL.fullmatch(path.replace("%2f", "/").replace("%2F", "/").replace("%40", "@"))
    if t is None:
        return None
    package, filename = t.group(1), t.group(2)
    if package != entry.name:
        return package
    version = entry.version
    expected = f"{package.rsplit('/', 1)[-1]}-{version}"
    if version and "+" not in version and filename != expected:
        return f"{package} ({filename}.tgz)"
    return None


def _hashes(integrity: str) -> dict[str, str]:
    return dict(p.split("-", 1) for p in integrity.split() if "-" in p)


def _integrity_changed(old: LockEntry, new: LockEntry) -> bool:
    """Same registry tarball and version, but another digest for a hash both sides use
    (a move from sha1 to sha512 is not a change)."""
    if not (old.integrity and new.integrity and old.version and old.version == new.version):
        return False
    if old.raw != new.raw or "/-/" not in new.raw or normalize_source(new.raw).startswith("git:"):
        return False
    a, b = _hashes(old.integrity), _hashes(new.integrity)
    return any(a[k] != b[k] for k in a.keys() & b.keys())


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
    ``Gemfile.lock``, package name in ``composer.lock`` (its ``dist`` URL
    separately, a GitHub archive URL as its repository), identity in
    ``Package.resolved``, pod name in ``Podfile.lock`` (``SPEC REPOS`` and
    ``EXTERNAL SOURCES``), package name in ``pubspec.lock`` and ``mix.lock``,
    provider type and provider version in ``.terraform.lock.hcl``). The
    source is the registry host or Git repository (``registry.yarnpkg.com``
    counts as npmjs, ``pub.dartlang.org`` as pub.dev, the crates.io Git and
    sparse indexes as one, the CocoaPods CDN and Specs repository as the
    trunk, a Hex repository by name); for ``go.sum`` it is the checksum, for
    a Terraform provider version its set of ``zh:`` checksums. Version bumps
    on the same source are not reported. A new side that cannot be read
    makes coverage partial.

    npm-family lockfiles are checked further. A new or changed entry whose
    npmjs tarball URL names another package or version than the entry
    installs (``node_modules/lodash`` resolved to ``evil-lodash/-/...``) is
    reported, and so is a new integrity hash for the same version and
    tarball. A new entry from an ``http(s)`` source no old entry used and no
    default registry is a ``warning``.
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
    prior: dict[str, LockEntry] = {}
    for entry in old:
        before.setdefault(entry.key, normalize_source(entry.raw))
        prior.setdefault(entry.key, entry)
    old_raw = {(e.key, e.raw) for e in old}
    sources = set(before.values())
    for entry in new:
        line = entry.line or 1
        end = entry.end if entry.line else max(len(ctx.lines), 1)
        now = normalize_source(entry.raw)
        if entry.key in before and before[entry.key] != now:
            was = before[entry.key]
            yield Hit(
                line,
                end_line=end,
                evidence=f"{entry.key}: {was} -> {now}",
                message=f"{entry.key} changed source from {was} to {now}",
            )
            continue
        if (entry.key, entry.raw) not in old_raw:
            other = npm_tarball_mismatch(entry)
            if other is not None:
                yield Hit(
                    line,
                    evidence=f"{entry.key}: {entry.raw}",
                    message=f"{entry.key} is locked to the registry tarball of {other}",
                )
                continue
        was_entry = prior.get(entry.key)
        if was_entry is not None and _integrity_changed(was_entry, entry):
            yield Hit(
                entry.integrity_line or line,
                evidence=f"{entry.key}: {was_entry.integrity} -> {entry.integrity}",
                message=f"{entry.key} {entry.version} has a new integrity hash "
                "for the same version and tarball",
            )
        elif (
            was_entry is None
            and entry.raw.startswith(("https://", "http://"))
            and not now.startswith("git:")
            and now not in sources
            and not is_default_registry(entry.raw)
        ):
            yield Hit(
                line,
                evidence=f"{entry.key}: new from {now}",
                message=f"New entry {entry.key} comes from {now}, a source no other entry uses",
                severity="warning",
            )


# --- lockfile-mismatch ---------------------------------------------------------------------


def _parsed(f: FileContext, side: str) -> object:
    kind = manifest_kind(f.path)
    if kind in ("package.json", "composer.json"):
        return f.json if side == "new" else f.old_json
    if kind in ("pyproject.toml", "Pipfile", "Cargo.toml"):
        return f.toml if side == "new" else f.old_toml
    if kind == "pubspec.yaml":
        return f.yaml if side == "new" else f.old_yaml
    return None


def _dep_set(f: FileContext, side: str) -> frozenset[tuple[str, str, str, str]]:
    text = f.new_text if side == "new" else f.old_text
    path = f.path if side == "new" else (f.old_path or f.path)
    deps = manifest_deps(path, text, _parsed(f, side)) or []
    if manifest_kind(f.path) == "terraform":
        # .terraform.lock.hcl locks providers only
        deps = [d for d in deps if d.section == "required_providers"]
    return frozenset((d.section, d.key, d.spec.strip(), d.kind) for d in deps)


# Ecosystems whose lockfile is committed by convention: a manifest change with no
# lockfile change is reported even when the change holds no lockfile. The others keep
# an opt-in or application-only lockfile (Gradle, NuGet, SwiftPM, pub, Carton, renv,
# Terraform) or none (Maven, LuaRocks); they are reported only when the change shows
# that the ecosystem's lockfile is kept, because one of them changed.
_LOCK_EXPECTED = frozenset({"npm", "python", "cargo", "go", "ruby", "composer", "cocoapods", "hex"})


def _expects_lock(f: FileContext) -> bool:
    name = _base(f.path)
    if name != "pyproject.toml":
        return manifest_ecosystem(f.path) is not None
    for data in (f.toml, f.old_toml):
        tool = _dict(_dict(data).get("tool"))
        if any(k in tool for k in ("poetry", "uv", "pdm")):
            return True
    return False


def _within(child_dir: str, parent_dir: str) -> bool:
    return not parent_dir or child_dir == parent_dir or child_dir.startswith(parent_dir + "/")


def _xcode_root(path: str) -> str | None:
    """The directory holding the ``.xcodeproj``/``.xcworkspace`` a path lies in, if any."""
    parts = path.split("/")
    for i, part in enumerate(parts[:-1]):
        if part.endswith((".xcodeproj", ".xcworkspace")):
            return "/".join(parts[:i])
    return None


def _related(lock: str, eco: str, f: FileContext) -> bool:
    """Is ``f`` a change that may explain a change of the lockfile at ``lock``?"""
    here, there, name = _dir(lock), _dir(f.path), _base(f.path)
    own = manifest_ecosystem(f.path) == eco
    if own and _within(there, here):
        return True
    if eco == "ruby" and name.endswith(".gemspec"):
        return _within(there, here)
    if eco == "cocoapods" and name.endswith(".podspec"):
        return _within(there, here)
    if eco == "gradle":
        # one build: settings, version catalogues and every project's script
        return own or name.endswith(".versions.toml")
    if eco == "nuget" and own and name.startswith("Directory."):
        return _within(here, there)  # central package versions in an ancestor
    if eco == "swift":
        root = _xcode_root(lock)
        if root is not None and (own or name == "project.pbxproj"):
            return _within(there, root)
    return False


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
    """Per ecosystem (npm, Python, Cargo, Go, Ruby, Composer, and the 0.2.0 ones).

    A manifest whose declared dependencies changed needs a lockfile change
    of its ecosystem in its directory or an ancestor (workspaces); a
    ``pyproject.toml`` only when it configures Poetry, uv or PDM, and
    requirements files never (they are their own lock). A changed lockfile
    needs some change to a manifest of its ecosystem (or a ``.gemspec``
    for ``Gemfile.lock``, a ``.podspec`` for ``Podfile.lock``) in its
    directory or below; for ``gradle.lockfile`` any Gradle script or
    version catalogue of the change, for ``packages.lock.json`` also a
    ``Directory.*.props`` in an ancestor, for a ``Package.resolved`` inside
    an Xcode project or workspace also its ``project.pbxproj``; the same
    relations decide which lockfile covers a changed manifest. The change
    only shows changed files, so a project that keeps no lockfile at all is
    reported too (the message says so), except in ecosystems whose lockfile
    is opt-in or kept by applications only (Gradle, NuGet, SwiftPM, pub,
    CPAN, R, Terraform): there a manifest is reported only when another
    lockfile of its ecosystem changed, which shows the project keeps them.
    Maven and LuaRocks have no lockfile. For Terraform only
    ``required_providers`` count, as ``.terraform.lock.hcl`` locks providers.
    """
    files = [f for f in ctx.files if f.kind is FileKind.TEXT]
    locks = [(f, e) for f in files if (e := lockfile_ecosystem(f.path)) is not None]
    for f in files:
        eco = manifest_ecosystem(f.path)
        if eco is None or not _expects_lock(f) or _dep_set(f, "new") == _dep_set(f, "old"):
            continue
        if any(e == eco and _related(lock.path, eco, f) for lock, e in locks):
            continue
        if eco not in _LOCK_EXPECTED and not any(e == eco for _, e in locks):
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
        if any(_related(f.path, eco, m) for m in files):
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
    removed submodules are ``deps/submodule-changed``. A submodule renamed
    and moved in the same change is paired with the one removed submodule
    whose repository has the same name.
    """
    if _base(ctx.path) != ".gitmodules" or ctx.old_text is None or ctx.new_text is None:
        return
    old = gitmodules(ctx.old_lines)
    new = gitmodules(ctx.lines)
    old_by_path = {v["path"][0]: v for v in old.values() if "path" in v}
    new_paths = {v["path"][0] for v in new.values() if "path" in v}
    # Old submodules with neither their name nor their path left, by repository name:
    # a submodule renamed and moved in one change is paired with them.
    gone: dict[str, list[dict[str, tuple[str, int]]]] = {}
    for name, entry in old.items():
        if name not in new and entry.get("path", ("",))[0] not in new_paths and "url" in entry:
            repo = normalize_repo(entry["url"][0]).rsplit("/", 1)[-1].lower()
            gone.setdefault(repo, []).append(entry)
    for name, entry in new.items():
        if "url" not in entry:
            continue
        before = old.get(name)
        if before is None and "path" in entry:
            before = old_by_path.get(entry["path"][0])
        if before is None:
            repo = normalize_repo(entry["url"][0]).rsplit("/", 1)[-1].lower()
            candidates = gone.get(repo, [])
            before = candidates[0] if len(candidates) == 1 else None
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


# --- dependabot-code-execution ------------------------------------------------------------

_DEPENDABOT_EXEC = re.compile(
    r"\s{0,40}(?:-\s{1,10})?(insecure-external-code-execution)\s{0,10}:\s{0,10}"
    r"([\"']?)allow\2\s{0,10}(?:#.{0,2000})?\Z"
)


@rule(
    id="deps/dependabot-code-execution",
    severity="warning",
    title="Dependabot may run code from dependency manifests",
    rationale=(
        "insecure-external-code-execution: allow lets Dependabot execute code in manifests "
        "(setup.py, gemspecs, mix.exs) while it updates them, with access to the registry "
        "credentials configured for the update."
    ),
    hint="Remove the option (it defaults to deny) or limit the update's registries.",
    tags={"deps", "supply-chain", "ci"},
)
def dependabot_code_execution(ctx: FileContext) -> Iterator[Hit]:
    """``insecure-external-code-execution: allow`` in ``.github/dependabot.yml``."""
    if ctx.path not in (".github/dependabot.yml", ".github/dependabot.yaml"):
        return
    for number, line in enumerate(ctx.lines, start=1):
        if "insecure-external-code-execution" in line:
            m = _DEPENDABOT_EXEC.match(line)
            if m is not None:
                yield Hit(
                    number,
                    column=m.start(1) + 1,
                    evidence="insecure-external-code-execution: allow",
                    message="Dependabot may execute code from manifests during updates",
                )
