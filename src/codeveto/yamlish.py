"""A bounded reader for the YAML subset that configuration files use.

:func:`parse` reads block mappings and sequences (including sequences at
their parent key's indentation), flow collections, plain, single- and
double-quoted scalars (multi-line too), block scalars (``|``/``>`` with
chomping and indentation indicators), comments and multiple documents. Tags
are kept as text; anchors and aliases are recorded and never expanded, so
alias bombs cost nothing. Scalars are strings: there is no type resolution.

Every node carries 1-based ``start_line``/``end_line`` (Git numbering) and
mapping entries carry ``key_line``.

The result separates three things:

- ``errors``: hard syntax errors only, the ones a YAML parser certainly
  rejects: tab indentation outside block scalars (``tab-indent``),
  inconsistent indentation (``indent``), an unterminated quoted scalar
  (``unterminated-quote``) or flow collection (``unterminated-flow``), and a
  mapping key where a value is required, as in ``a: b: c`` (``key-in-value``).
- ``duplicates``: duplicate keys in one mapping, with both lines.
- ``unsupported``: constructs this reader does not handle (explicit ``?``
  keys, complex keys, other malformed structure) and bound overruns. The
  caller treats them as partial coverage, never as a syntax error.

A document with an error or an unsupported construct is left out of
``documents``; reading resumes at the next ``---``. Bounds: nesting depth 64,
100,000 nodes, and input over 1 MiB is refused with an ``unsupported`` note.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field, replace

__all__ = [
    "MAX_BYTES",
    "MAX_DEPTH",
    "MAX_NODES",
    "Resolver",
    "YamlAlias",
    "YamlDocument",
    "YamlDuplicate",
    "YamlEntry",
    "YamlError",
    "YamlMap",
    "YamlNode",
    "YamlResult",
    "YamlScalar",
    "YamlSeq",
    "parse",
    "templated",
    "to_python",
]

MAX_DEPTH = 64
MAX_NODES = 100_000
MAX_BYTES = 1 << 20


# --- Nodes ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class YamlScalar:
    """A scalar; ``value`` is the decoded string, ``style`` how it was written.

    ``style`` is ``plain``, ``single``, ``double``, ``literal`` or ``folded``.
    For a block scalar, ``start_line`` is the header line and ``content_line``
    the first non-empty body line (``None`` for an empty body). ``line_map``
    holds ``(offset in value, file line)`` pairs where each source line's text
    starts, so :meth:`line_of` maps any offset of ``value`` to its line.
    """

    value: str
    style: str
    start_line: int
    end_line: int
    tag: str | None = None
    anchor: str | None = None
    content_line: int | None = None
    line_map: tuple[tuple[int, int], ...] = ()

    def line_of(self, offset: int) -> int:
        """1-based file line of ``value[offset]`` (exact for literal block scalars)."""
        if not self.line_map:
            return self.start_line
        k = bisect.bisect_right(self.line_map, (offset, 1 << 62)) - 1
        return self.line_map[max(k, 0)][1]


@dataclass(frozen=True, slots=True)
class YamlAlias:
    """An alias ``*name``; never expanded."""

    name: str
    start_line: int
    end_line: int
    tag: str | None = None
    anchor: str | None = None


@dataclass(frozen=True, slots=True)
class YamlEntry:
    """One ``key: value`` pair; ``value`` is ``None`` when empty."""

    key: YamlScalar | YamlAlias
    value: YamlNode | None
    key_line: int

    @property
    def key_text(self) -> str:
        return _key_text(self.key)


@dataclass(frozen=True, slots=True)
class YamlMap:
    """A mapping; entries keep source order, duplicates included."""

    entries: tuple[YamlEntry, ...]
    start_line: int
    end_line: int
    flow: bool = False
    tag: str | None = None
    anchor: str | None = None

    def get(self, key: str) -> YamlNode | None:
        """The value of the last entry with ``key`` (``None`` if absent or empty)."""
        entry = self.entry(key)
        return None if entry is None else entry.value

    def entry(self, key: str) -> YamlEntry | None:
        """The last entry with ``key``, or ``None``."""
        found = None
        for item in self.entries:
            if item.key_text == key:
                found = item
        return found

    def keys(self) -> tuple[str, ...]:
        return tuple(e.key_text for e in self.entries)


@dataclass(frozen=True, slots=True)
class YamlSeq:
    """A sequence; an empty item (a bare ``-``) is ``None``."""

    items: tuple[YamlNode | None, ...]
    start_line: int
    end_line: int
    flow: bool = False
    tag: str | None = None
    anchor: str | None = None


YamlNode = YamlScalar | YamlAlias | YamlMap | YamlSeq


@dataclass(frozen=True, slots=True)
class YamlDocument:
    """One document; ``anchors`` and ``aliases`` are ``(name, line)`` in order."""

    root: YamlNode | None
    start_line: int
    end_line: int
    anchors: tuple[tuple[str, int], ...] = ()
    aliases: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True, slots=True)
class YamlError:
    """A hard syntax error at a 1-based line."""

    line: int
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class YamlDuplicate:
    """A key repeated in one mapping: first seen at ``first_line``, again at ``line``."""

    key: str
    first_line: int
    line: int


@dataclass(frozen=True, slots=True)
class YamlResult:
    documents: tuple[YamlDocument, ...] = ()
    errors: tuple[YamlError, ...] = ()
    duplicates: tuple[YamlDuplicate, ...] = ()
    unsupported: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """No hard error and nothing unsupported."""
        return not self.errors and not self.unsupported


def _key_text(key: YamlScalar | YamlAlias) -> str:
    return "*" + key.name if isinstance(key, YamlAlias) else key.value


_TEMPLATE = re.compile(r"(?<![$\\])\{\{|\{%")


_COMMENT_START = re.compile(r"(?:^|[ \t])#")


def templated(text: str) -> bool:
    """Does ``text`` hold template markup that is rendered before YAML is read?

    A ``{{`` or ``{%`` (Helm charts, Jinja, Ansible) outside a YAML comment;
    a GitHub expression ``${{`` and an escaped ``\\{{`` do not count. Such a
    file is not YAML until it is rendered, so its syntax errors and
    unsupported constructs are expected. A marker only in a comment does not
    make a file a template.
    """
    for line in text.splitlines():
        comment = _COMMENT_START.search(line)
        if _TEMPLATE.search(line, 0, len(line) if comment is None else comment.start()):
            return True
    return False


def to_python(node: YamlNode | None) -> object:
    """Plain ``dict``/``list``/``str`` view; an alias becomes ``"*name"``; later keys win."""
    if node is None:
        return None
    if isinstance(node, YamlScalar):
        return node.value
    if isinstance(node, YamlAlias):
        return "*" + node.name
    if isinstance(node, YamlSeq):
        return [to_python(item) for item in node.items]
    return {e.key_text: to_python(e.value) for e in node.entries}


class Resolver:
    """Node access that follows aliases and ``<<`` merge keys, for one document.

    The reader never expands aliases; readers that must see what a runner
    sees (GitHub supports anchors and aliases, Go's yaml.v3 behind Forgejo and
    act also merges ``<<``) look values up through this. An alias names the
    latest anchor of that name before it; resolution is bounded, and nothing
    is copied, so alias bombs stay cheap.
    """

    _DEPTH = 16

    def __init__(self, root: YamlNode | None) -> None:
        self.anchors: dict[str, list[tuple[int, YamlNode]]] = {}
        pending: list[YamlNode | None] = [root]
        while pending:
            node = pending.pop()
            if node is None or isinstance(node, YamlAlias):
                continue
            if node.anchor:
                self.anchors.setdefault(node.anchor, []).append((node.start_line, node))
            if isinstance(node, YamlMap):
                pending.extend(e.value for e in node.entries)
            elif isinstance(node, YamlSeq):
                pending.extend(node.items)
        for found in self.anchors.values():
            found.sort(key=lambda pair: pair[0])

    def deref(self, node: YamlNode | None) -> YamlNode | None:
        for _ in range(self._DEPTH):
            if not isinstance(node, YamlAlias):
                return node
            found = self.anchors.get(node.name, ())
            before = [n for line, n in found if line <= node.start_line]
            node = before[-1] if before else None
        return None

    def scalar(self, node: YamlNode | None) -> YamlScalar | None:
        node = self.deref(node)
        return node if isinstance(node, YamlScalar) else None

    def map(self, node: YamlNode | None) -> YamlMap | None:
        node = self.deref(node)
        return node if isinstance(node, YamlMap) else None

    def get(self, owner: YamlMap | None, key: str, depth: int = 0) -> YamlNode | None:
        """``owner[key]``: its own entry first, then the maps merged in with ``<<``."""
        if owner is None:
            return None
        if owner.entry(key) is not None:
            return owner.get(key)
        merge = self.deref(owner.get("<<"))
        sources = merge.items if isinstance(merge, YamlSeq) else (merge,)
        for source in sources:
            found = self.map(source)
            if found is not None and depth < self._DEPTH:
                value = self.get(found, key, depth + 1)
                if value is not None:
                    return value
        return None


# --- Parser --------------------------------------------------------------------------


class _Stop(Exception):
    """Abandon the current document (``error`` or unsupported ``note``)."""

    def __init__(self, line: int, *, code: str = "", message: str = "", note: str = "") -> None:
        super().__init__(message or note)
        self.line = line
        self.code = code
        self.message = message
        self.note = note


class _Limit(Exception):
    """A global bound was hit; stop reading."""


_ODD_BREAK = re.compile("\r(?!\n)|[\x85\u2028\u2029]")
_KEY_INDICATOR = re.compile(r":(?:[ \t]|$)|[ \t]#")
_RESERVED = frozenset("@`%")
_FLOW_PLAIN_STOP = re.compile(r"[,\[\]{}]|:(?:[ \t,\[\]{}]|$)|[ \t]#")


def _flow_plain_end(row: str, k: int) -> int | None:
    """Where a plain scalar in a flow collection stops (``None``: end of row)."""
    m = _FLOW_PLAIN_STOP.search(row, k)
    return None if m is None else m.start()


_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}
_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


def _is_doc_marker(line: str) -> bool:
    return line.startswith(("---", "...")) and (len(line) == 3 or line[3] in " \t")


@dataclass
class _Doc:
    anchors: list[tuple[str, int]] = field(default_factory=list)
    aliases: list[tuple[str, int]] = field(default_factory=list)


class _Parser:
    def __init__(self, text: str) -> None:
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        self.lines = [row[:-1] if row.endswith("\r") else row for row in lines]
        self.n = len(self.lines)
        self.i = 0
        self.depth = 0
        self.nodes = 0
        self.doc = _Doc()
        self.errors: list[YamlError] = []
        self.duplicates: list[YamlDuplicate] = []
        self.unsupported: list[str] = []

    # Helpers.

    def count(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise _Limit

    def enter(self, line: int) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _Stop(line, note=f"nesting deeper than {MAX_DEPTH}")

    def leave(self) -> None:
        self.depth -= 1

    def unsupported_at(self, li: int, what: str) -> _Stop:
        return _Stop(li + 1, note=f"line {li + 1}: {what}")

    def error_at(self, li: int, code: str, message: str) -> _Stop:
        return _Stop(li + 1, code=code, message=message)

    def properties(
        self, row: str, col: int, li: int, props: tuple[str | None, str | None], stops: str
    ) -> tuple[tuple[str | None, str | None], int]:
        """Anchor and tag tokens at ``col``; a node may have one of each."""
        tag, anchor = props
        while col < len(row) and row[col] in "&!":
            stop = col
            while stop < len(row) and row[stop] not in stops:
                stop += 1
            token = row[col:stop]
            if token.startswith("&"):
                if anchor is not None:
                    raise self.error_at(li, "properties", "a node has two anchors")
                anchor = token[1:]
                self.doc.anchors.append((anchor, li + 1))
            else:
                if tag is not None:
                    raise self.error_at(li, "properties", "a node has two tags")
                tag = token
            col = self.skip_space(row, stop)
        return (tag, anchor), col

    def check_plain_start(self, li: int, c: str) -> None:
        if c in _RESERVED:
            raise self.error_at(li, "indicator", f"{c!r} cannot start a plain scalar")

    def skip_blank(self) -> int | None:
        """Advance to the next content line (not blank, not only a comment)."""
        while self.i < self.n:
            row = self.lines[self.i]
            stripped = row.lstrip(" \t")
            if stripped and not stripped.startswith("#"):
                return self.i
            self.i += 1
        return None

    def indent(self, li: int) -> int:
        row = self.lines[li]
        n = len(row) - len(row.lstrip(" "))
        if n < len(row) and row[n] == "\t":
            k = self.skip_space(row, n)
            c = row[k : k + 1]
            if c in ("-", "?", ":") and (k + 1 == len(row) or row[k + 1] in " \t"):
                block = True
            else:
                block = self.key_line(row, k)
            if block:
                raise self.error_at(li, "tab-indent", "tab character in indentation")
            # A tab before a plain scalar's continuation or flow content: the
            # yaml npm package and Go's yaml.v3 accept some of these, PyYAML
            # none, so this reader cannot tell what a runner sees.
            raise self.unsupported_at(li, "tab before content in indentation; readers disagree")
        return n

    def at_doc_marker(self, li: int) -> bool:
        return _is_doc_marker(self.lines[li])

    @staticmethod
    def is_seq_entry(row: str, col: int) -> bool:
        return row.startswith("-", col) and (col + 1 == len(row) or row[col + 1] in " \t")

    @staticmethod
    def skip_space(row: str, col: int) -> int:
        while col < len(row) and row[col] in " \t":
            col += 1
        return col

    @staticmethod
    def rest_empty(row: str, col: int) -> bool:
        return col >= len(row) or row[col] == "#"

    # Documents.

    def parse(self) -> YamlResult:
        documents: list[YamlDocument] = []
        try:
            while True:
                li = self.skip_blank()
                if li is None:
                    break
                row = self.lines[li]
                if row.startswith("%"):
                    self.i = li + 1
                    continue
                if row.startswith("...") and _is_doc_marker(row):
                    self.i = li + 1
                    continue
                doc = self.document(li)
                if doc is not None:
                    documents.append(doc)
        except _Limit:
            self.unsupported.append(f"more than {MAX_NODES} nodes; reading stopped")
        return YamlResult(
            tuple(documents),
            tuple(self.errors),
            tuple(self.duplicates),
            tuple(self.unsupported),
        )

    def document(self, li: int) -> YamlDocument | None:
        self.doc = _Doc()
        self.depth = 0
        start = li
        try:
            row = self.lines[li]
            root_indent = len(row) - len(row.lstrip(" "))
            if row.startswith("---") and _is_doc_marker(row):
                col = self.skip_space(row, 3)
                nxt_li = li + 1
                while nxt_li < self.n and not self.lines[nxt_li].strip(" \t"):
                    nxt_li += 1
                if self.rest_empty(row, col) and nxt_li < self.n:
                    nrow = self.lines[nxt_li]
                    root_indent = len(nrow) - len(nrow.lstrip(" "))
                if self.rest_empty(row, col):
                    self.i = li + 1
                    root = self.block_node(-1)
                else:
                    root = self.node_at(li, col, -1, "doc")
            else:
                root = self.block_node(-1)
            nxt = self.skip_blank()
            if nxt is not None and not self.at_doc_marker(nxt):
                if self.indent(nxt) < root_indent:
                    raise self.error_at(nxt, "indent", "inconsistent indentation")
                raise self.unsupported_at(nxt, "unexpected content after the document root")
            end = (nxt if nxt is not None else self.n) - 1
            if nxt is not None and self.lines[nxt].startswith("..."):
                self.i = nxt + 1
            return YamlDocument(
                root,
                start + 1,
                max(end, start) + 1,
                tuple(self.doc.anchors),
                tuple(self.doc.aliases),
            )
        except _Stop as stop:
            if stop.code:
                self.errors.append(YamlError(stop.line, stop.code, stop.message))
            else:
                self.unsupported.append(stop.note)
            self.resync(start)
            return None
        except RecursionError:
            self.unsupported.append(f"line {start + 1}: document too deeply nested")
            self.resync(start)
            return None

    def resync(self, start: int) -> None:
        # Skip to the next document start (a "---" line is never inside a scalar).
        i = max(self.i, start + 1)
        while i < self.n and not (
            self.lines[i].startswith("---") and _is_doc_marker(self.lines[i])
        ):
            i += 1
        self.i = i

    # Block structure.

    def block_node(
        self,
        parent: int,
        *,
        compact: int | None = None,
        props: tuple[str | None, str | None] = (None, None),
    ) -> YamlNode | None:
        """A node on the following lines, indented more than ``parent``.

        ``compact`` allows a sequence at exactly that indentation (a mapping
        value whose ``-`` entries line up with the key).
        """
        li = self.skip_blank()
        if li is None or self.at_doc_marker(li):
            return self.empty(props, self.i)
        ind = self.indent(li)
        if ind <= parent:
            if compact is not None and ind == compact and self.is_seq_entry(self.lines[li], ind):
                return self.block_seq(li, ind, props)
            return self.empty(props, li)
        return self.node_at(li, ind, parent, "block", props)

    def empty(self, props: tuple[str | None, str | None], li: int) -> YamlNode | None:
        tag, anchor = props
        if tag is None and anchor is None:
            return None
        self.count()
        line = max(li, 1)
        return YamlScalar("", "plain", line, line, tag, anchor)

    def node_at(
        self,
        li: int,
        col: int,
        parent: int,
        ctx: str,
        props: tuple[str | None, str | None] = (None, None),
    ) -> YamlNode | None:
        """The node whose first token is at ``(li, col)``.

        ``ctx`` is ``block`` (line start), ``seq`` (after ``- ``), ``value``
        (after ``key: ``) or ``doc`` (after ``--- ``).
        """
        row = self.lines[li]
        if self.alias_has_colon(row, col):
            raise self.unsupported_at(li, "alias name containing ':'")
        if self.key_line(row, col):
            if ctx in ("value", "doc"):
                raise self.error_at(li, "key-in-value", "mapping key where a value is required")
            # Properties on the first key's line belong to that key.
            return self.block_map(li, col, props)
        try:
            props, col = self.properties(row, col, li, props, " \t")
        except _Stop:
            # "&map" alone on a line, then "&key [a, b]: v": the first anchor
            # belongs to a mapping whose key is a flow collection.
            if props != (None, None):
                self.flow_key_ahead(li, col)
            raise
        tag, anchor = props
        if self.rest_empty(row, col):
            self.i = li + 1
            self.enter(li + 1)
            node = self.block_node(parent, compact=parent if ctx == "value" else None, props=props)
            self.leave()
            return self.empty(props, li + 1) if node is None else node
        c = row[col]
        if self.is_seq_entry(row, col):
            if ctx in ("value", "doc"):
                raise self.unsupported_at(li, "block sequence entry where a value is expected")
            return self.block_seq(li, col, props)
        if c in "|>":
            return self.block_scalar(li, col, parent, props)
        if c in "[{":
            node, end_li, end_col = self.flow(li, col, props)
            tail = self.lines[end_li]
            rest = self.skip_space(tail, end_col)
            if rest < len(tail) and tail[rest] == ":":
                raise self.unsupported_at(end_li, "flow collection used as a mapping key")
            if not self.rest_empty(tail, rest):
                raise self.unsupported_at(end_li, "unexpected text after a flow collection")
            self.i = end_li + 1
            return node
        if c == "?" and (col + 1 == len(row) or row[col + 1] in " \t"):
            raise self.unsupported_at(li, "explicit mapping key ('? ')")
        self.check_plain_start(li, c)
        if c == "*":
            stop = col + 1
            while stop < len(row) and row[stop] not in " \t,[]{}":
                stop += 1
            name = row[col + 1 : stop]
            if not name:
                raise self.unsupported_at(li, "empty alias")
            if not self.rest_empty(row, self.skip_space(row, stop)):
                raise self.unsupported_at(li, "unexpected text after an alias")
            self.count()
            self.doc.aliases.append((name, li + 1))
            self.i = li + 1
            return YamlAlias(name, li + 1, li + 1, tag, anchor)
        if c in "\"'":
            scalar, end_li, end_col = self.quoted(li, col, props)
            tail = self.lines[end_li]
            rest = self.skip_space(tail, end_col)
            if rest < len(tail) and tail[rest] == ":":
                raise self.unsupported_at(li, "multi-line implicit key")
            if not self.rest_empty(tail, rest):
                raise self.unsupported_at(end_li, "unexpected text after a quoted scalar")
            self.i = end_li + 1
            return scalar
        return self.plain(li, col, parent, props)

    def flow_key_ahead(self, li: int, col: int) -> None:
        """Report a flow collection used as a mapping key after the properties at ``col``."""
        _, col = self.properties(self.lines[li], col, li, (None, None), " \t")
        if not self.lines[li].startswith(("[", "{"), col):
            return
        _, end_li, end_col = self.flow(li, col, (None, None))
        tail = self.lines[end_li]
        rest = self.skip_space(tail, end_col)
        if rest < len(tail) and tail[rest] == ":":
            raise self.unsupported_at(end_li, "flow collection used as a mapping key")

    @classmethod
    def alias_has_colon(cls, row: str, col: int) -> bool:
        """Is the node at ``col`` an alias whose name holds ``:`` (``*a:``)?

        YAML reads the ``:`` as part of the name; libyaml-based parsers read
        it as a key indicator, so the reader cannot tell what the line means.
        """
        while col < len(row) and row[col] in "&!":
            while col < len(row) and row[col] not in " \t":
                col += 1
            col = cls.skip_space(row, col)
        if not row.startswith("*", col):
            return False
        stop = col + 1
        while stop < len(row) and row[stop] not in " \t,[]{}":
            stop += 1
        return ":" in row[col + 1 : stop]

    def key_line(self, row: str, col: int) -> bool:
        """Does ``row`` hold an implicit mapping key starting at ``col``?"""
        while col < len(row) and row[col] in "&!":
            while col < len(row) and row[col] not in " \t":
                col += 1
            col = self.skip_space(row, col)
        if col >= len(row):
            return False
        c = row[col]
        if c in "[{#|>" or self.is_seq_entry(row, col):
            return False
        if c == "?" and (col + 1 == len(row) or row[col + 1] in " \t"):
            return False
        if c in "\"'":
            stop = self.quote_end(row, col)
            if stop is None:
                return False
        elif c == "*":
            stop = col + 1
            while stop < len(row) and row[stop] not in " \t,[]{}:":
                stop += 1
        else:
            found = _KEY_INDICATOR.search(row, col)
            return found is not None and found.group()[0] == ":"
        rest = self.skip_space(row, stop)
        return (
            rest < len(row)
            and row[rest] == ":"
            and (rest + 1 == len(row) or row[rest + 1] in " \t")
        )

    @staticmethod
    def quote_end(row: str, col: int) -> int | None:
        """Index after the quote that closes the scalar at ``col`` on the same row."""
        q = row[col]
        k = col + 1
        while k < len(row):
            ch = row[k]
            if q == '"' and ch == "\\":
                k += 2
                continue
            if ch == q:
                if q == "'" and row.startswith("''", k):
                    k += 2
                    continue
                return k + 1
            k += 1
        return None

    def parse_key(self, li: int, col: int) -> tuple[YamlScalar | YamlAlias, int]:
        """The key at ``(li, col)``; return it and the column after its ``:``."""
        row = self.lines[li]
        (tag, anchor), col = self.properties(row, col, li, (None, None), " \t")
        if col >= len(row):
            raise self.unsupported_at(li, "empty mapping key")
        c = row[col]
        self.check_plain_start(li, c)
        self.count()
        key: YamlScalar | YamlAlias
        if c in "\"'":
            key, end_li, end_col = self.quoted(li, col, (tag, anchor))
            if end_li != li:
                raise self.unsupported_at(li, "multi-line implicit key")
            colon = self.skip_space(row, end_col)
        elif c == "*":
            if self.alias_has_colon(row, col):
                raise self.unsupported_at(li, "alias name containing ':'")
            stop = col + 1
            while stop < len(row) and row[stop] not in " \t:":
                stop += 1
            key = YamlAlias(row[col + 1 : stop], li + 1, li + 1, tag, anchor)
            self.doc.aliases.append((key.name, li + 1))
            colon = self.skip_space(row, stop)
        elif c in "[{":
            raise self.unsupported_at(li, "flow collection used as a mapping key")
        elif c == "?":
            raise self.unsupported_at(li, "explicit mapping key ('? ')")
        else:
            found = _KEY_INDICATOR.search(row, col)
            if found is None or found.group()[0] != ":":
                raise self.unsupported_at(li, "expected a mapping key")
            text = row[col : found.start()].rstrip(" \t")
            if not text:
                raise self.unsupported_at(li, "empty mapping key")
            key = YamlScalar(text, "plain", li + 1, li + 1, tag, anchor)
            colon = found.start()
        if colon >= len(row) or row[colon] != ":":
            raise self.unsupported_at(li, "expected ':' after a mapping key")
        return key, colon + 1

    def block_map(self, li: int, m: int, props: tuple[str | None, str | None]) -> YamlMap:
        """A block mapping whose keys sit at column ``m``, the first on line ``li``."""
        self.enter(li + 1)
        self.count()
        entries: list[YamlEntry] = []
        seen: dict[str, int] = {}
        last = cur = li
        while True:
            key, after = self.parse_key(cur, m)
            name = _key_text(key)
            if name in seen:
                self.duplicates.append(YamlDuplicate(name, seen[name], cur + 1))
            else:
                seen[name] = cur + 1
            row = self.lines[cur]
            col = self.skip_space(row, after)
            if self.rest_empty(row, col):
                self.i = cur + 1
                value = self.block_node(m, compact=m)
            else:
                value = self.node_at(cur, col, m, "value")
            entries.append(YamlEntry(key, value, cur + 1))
            last = max(cur, self.i - 1)
            nxt = self.skip_blank()
            if nxt is None or self.at_doc_marker(nxt):
                break
            ind = self.indent(nxt)
            if ind < m:
                break
            if ind > m:
                raise self.error_at(nxt, "indent", "inconsistent indentation")
            if self.is_seq_entry(self.lines[nxt], ind):
                raise self.unsupported_at(nxt, "sequence entry inside a mapping")
            cur = nxt
        self.leave()
        tag, anchor = props
        return YamlMap(tuple(entries), li + 1, self.end_line(last), False, tag, anchor)

    def end_line(self, last: int) -> int:
        # The last consumed content line (skipping trailing blank lines).
        i = min(last, self.n - 1)
        while i > 0 and not self.lines[i].strip(" \t"):
            i -= 1
        return i + 1

    def block_seq(self, li: int, d: int, props: tuple[str | None, str | None]) -> YamlSeq:
        self.enter(li + 1)
        self.count()
        items: list[YamlNode | None] = []
        cur = li
        last = li
        while True:
            row = self.lines[cur]
            col = self.skip_space(row, d + 1)
            if self.rest_empty(row, col):
                self.i = cur + 1
                item = self.block_node(d)
            else:
                item = self.node_at(cur, col, d, "seq")
            items.append(item)
            last = max(cur, self.i - 1)
            nxt = self.skip_blank()
            if nxt is None or self.at_doc_marker(nxt):
                break
            ind = self.indent(nxt)
            if ind < d:
                break
            if ind > d:
                raise self.error_at(nxt, "indent", "inconsistent indentation")
            if not self.is_seq_entry(self.lines[nxt], d):
                break
            cur = nxt
        self.leave()
        tag, anchor = props
        return YamlSeq(tuple(items), li + 1, self.end_line(last), False, tag, anchor)

    def plain(
        self, li: int, col: int, parent: int, props: tuple[str | None, str | None]
    ) -> YamlScalar:
        row = self.lines[li]
        cut = _KEY_INDICATOR.search(row, col)
        first = row[col : cut.start() if cut is not None else len(row)].rstrip(" \t")
        parts = [first]
        line_map = [(0, li + 1)]
        length = len(first)
        last = li
        blank = 0
        j = li + 1
        if cut is None:
            while j < self.n:
                line = self.lines[j]
                stripped = line.strip(" \t")
                if not stripped:
                    blank += 1
                    j += 1
                    continue
                ind = len(line) - len(line.lstrip(" "))
                if ind <= parent or line[ind] in "\t#" or (ind == 0 and _is_doc_marker(line)):
                    break
                found = _KEY_INDICATOR.search(line, ind)
                if found is not None and found.group()[0] == ":":
                    raise self.error_at(j, "key-in-value", "mapping key where a value is required")
                text = line[ind : found.start() if found is not None else len(line)].strip(" \t")
                sep = "\n" * blank if blank else " "
                parts.append(sep)
                line_map.append((length + len(sep), j + 1))
                length += len(sep) + len(text)
                parts.append(text)
                blank = 0
                last = j
                j += 1
                if found is not None:
                    break
        self.i = last + 1
        self.count()
        tag, anchor = props
        return YamlScalar(
            "".join(parts), "plain", li + 1, last + 1, tag, anchor, line_map=tuple(line_map)
        )

    def block_scalar(
        self, li: int, col: int, parent: int, props: tuple[str | None, str | None]
    ) -> YamlScalar:
        row = self.lines[li]
        style = "literal" if row[col] == "|" else "folded"
        k = col + 1
        chomp = ""
        explicit = 0
        while k < len(row) and row[k] in "+-123456789":
            if row[k] in "+-":
                chomp = row[k]
            else:
                explicit = int(row[k])
            k += 1
        k2 = self.skip_space(row, k)
        if k2 < len(row) and (row[k2] != "#" or k2 == k):
            raise self.unsupported_at(li, "unexpected text after a block scalar header")
        content_indent = max(parent, -1) + explicit if explicit else -1
        j = li + 1
        body: list[str] = []
        first_content: int | None = None
        last_content = li
        while j < self.n:
            line = self.lines[j]
            spaces = len(line) - len(line.lstrip(" "))
            if not line.strip(" \t"):
                body.append(line[content_indent:] if content_indent > 0 else "")
                j += 1
                continue
            if content_indent < 0:
                if spaces <= parent:
                    break
                content_indent = spaces
            if spaces < content_indent:
                break
            if first_content is None:
                first_content = j
            body.append(line[content_indent:])
            last_content = j
            j += 1
        kept = body[: (last_content - li)] if first_content is not None else []
        trailing = len(body) - len(kept)
        # Body line k (0-based) is file line li + 2 + k.
        if style == "literal":
            value = "\n".join(kept)
            line_map: list[tuple[int, int]] = []
            length = 0
            for k_line, text in enumerate(kept):
                line_map.append((length, li + 2 + k_line))
                length += len(text) + 1
        else:
            value, line_map = _fold(kept, li + 2)
        if kept:
            if chomp == "+":
                value += "\n" * (1 + trailing)
            elif chomp != "-":
                value += "\n"
        self.i = last_content + 1 if first_content is not None else li + 1
        self.count()
        tag, anchor = props
        return YamlScalar(
            value,
            style,
            li + 1,
            last_content + 1,
            tag,
            anchor,
            None if first_content is None else first_content + 1,
            tuple(line_map),
        )

    # Scalars and flow collections.

    def quoted(
        self, li: int, col: int, props: tuple[str | None, str | None]
    ) -> tuple[YamlScalar, int, int]:
        """A quoted scalar from ``(li, col)``; return it and where it ends."""
        q = self.lines[li][col]
        out: list[str] = []
        marks = [(0, li + 1)]  # (index into out, file line) where each line starts
        j = li
        k = col + 1
        pending_break = False
        while True:
            row = self.lines[j]
            if pending_break:
                k = self.skip_space(row, 0)
                pending_break = False
                marks.append((len(out), j + 1))
            if q == "'":
                close = row.find("'", k)
                if close >= 0 and row.startswith("''", close):
                    out.append(row[k:close] + "'")
                    k = close + 2
                    continue
                if close >= 0:
                    out.append(row[k:close])
                    end_col = close + 1
                    break
                out.append(row[k:].rstrip(" \t"))
            else:
                stop = k
                done = False
                escaped_break = False
                while stop < len(row):
                    ch = row[stop]
                    if ch == '"':
                        out.append(row[k:stop])
                        end_col = stop + 1
                        done = True
                        break
                    if ch == "\\":
                        out.append(row[k:stop])
                        if stop + 1 >= len(row):
                            escaped_break = True
                            stop += 1
                            k = stop
                            break
                        decoded, width = self.escape(row, stop, j)
                        out.append(decoded)
                        stop += width
                        k = stop
                        continue
                    stop += 1
                if done:
                    break
                if not escaped_break:
                    out.append(row[k:].rstrip(" \t"))
                elif out and out[-1] == "":
                    out.pop()
            # The scalar continues on the next line.
            j += 1
            blank = 0
            while j < self.n and not self.lines[j].strip(" \t"):
                blank += 1
                j += 1
            if j >= self.n or (_is_doc_marker(self.lines[j])):
                raise self.error_at(li, "unterminated-quote", "unterminated quoted scalar")
            if not (q == '"' and escaped_break):
                out.append("\n" * blank if blank else " ")
            elif blank:
                out.append("\n" * blank)
            pending_break = True
            k = 0
        self.count()
        tag, anchor = props
        style = "single" if q == "'" else "double"
        offsets = [0]
        for piece in out:
            offsets.append(offsets[-1] + len(piece))
        line_map = tuple((offsets[min(i, len(out))], line) for i, line in marks)
        scalar = YamlScalar("".join(out), style, li + 1, j + 1, tag, anchor, line_map=line_map)
        return scalar, j, end_col

    def escape(self, row: str, at: int, li: int) -> tuple[str, int]:
        ch = row[at + 1]
        simple = _ESCAPES.get(ch)
        if simple is not None:
            return simple, 2
        size = _HEX_ESCAPES.get(ch)
        if size is not None:
            digits = row[at + 2 : at + 2 + size]
            if len(digits) == size and all(c in "0123456789abcdefABCDEF" for c in digits):
                code = int(digits, 16)
                if code <= 0x10FFFF:
                    return chr(code), 2 + size
        raise self.unsupported_at(li, f"invalid escape '\\{ch}' in a double-quoted scalar")

    def flow(
        self, li: int, col: int, props: tuple[str | None, str | None]
    ) -> tuple[YamlNode, int, int]:
        """A flow collection from ``(li, col)``; return it and where it ends."""
        self.enter(li + 1)
        row = self.lines[li]
        opener = row[col]
        closer = "]" if opener == "[" else "}"
        j, k = li, col + 1
        items: list[YamlNode | None] = []
        entries: list[YamlEntry] = []
        seen: dict[str, int] = {}
        while True:
            j, k = self.flow_space(j, k, li)
            row = self.lines[j]
            c = row[k]
            if c == closer:
                k += 1
                break
            if c == ",":
                raise self.error_at(j, "flow-entry", "empty entry in a flow collection")
            if c in "]}":
                raise self.unsupported_at(j, f"mismatched {c!r} in a flow collection")
            key_line = j
            node, j, k = self.flow_item(j, k, li)
            j, k = self.flow_space(j, k, li)
            row = self.lines[j]
            value: YamlNode | None = None
            is_pair = row[k] == ":" and (
                k + 1 >= len(row)
                or row[k + 1] in " \t,[]{}"
                or not isinstance(node, YamlScalar)
                or node.style != "plain"
            )
            if is_pair:
                k += 1
                j, k = self.flow_space(j, k, li)
                if self.lines[j][k] not in ",]}":
                    value, j, k = self.flow_item(j, k, li)
            if opener == "{" or is_pair:
                if isinstance(node, (YamlMap, YamlSeq)) or node is None:
                    raise self.unsupported_at(key_line, "complex key in a flow collection")
                entry = YamlEntry(node, value, key_line + 1)
                if opener == "{":
                    name = _key_text(node)
                    if name in seen:
                        self.duplicates.append(YamlDuplicate(name, seen[name], key_line + 1))
                    else:
                        seen[name] = key_line + 1
                    entries.append(entry)
                else:
                    self.count()
                    items.append(YamlMap((entry,), key_line + 1, j + 1, True))
            else:
                items.append(node)
            j, k = self.flow_space(j, k, li)
            c = self.lines[j][k]
            if c == ",":
                k += 1
            elif c != closer:
                if not self.closes_later(j, k, closer):
                    raise self.error_at(li, "unterminated-flow", "unterminated flow collection")
                raise self.unsupported_at(j, "expected ',' in a flow collection")
        self.leave()
        self.count()
        tag, anchor = props
        result: YamlNode
        if opener == "[":
            result = YamlSeq(tuple(items), li + 1, j + 1, True, tag, anchor)
        else:
            result = YamlMap(tuple(entries), li + 1, j + 1, True, tag, anchor)
        return result, j, k

    def closes_later(self, j: int, k: int, closer: str) -> bool:
        # Is ``closer`` anywhere before the end of the document?
        i = j
        while i < self.n:
            row = self.lines[i]
            if i > j and _is_doc_marker(row):
                return False
            if closer in (row[k:] if i == j else row):
                return True
            i += 1
        return False

    def flow_space(self, j: int, k: int, start: int) -> tuple[int, int]:
        """Skip whitespace, line breaks and comments inside a flow collection."""
        while True:
            row = self.lines[j]
            while k < len(row) and row[k] in " \t":
                k += 1
            if k < len(row) and not (row[k] == "#" and (k == 0 or row[k - 1] in " \t")):
                return j, k
            j += 1
            k = 0
            if j >= self.n or _is_doc_marker(self.lines[j]):
                raise self.error_at(start, "unterminated-flow", "unterminated flow collection")

    def flow_item(self, j: int, k: int, start: int) -> tuple[YamlNode | None, int, int]:
        row = self.lines[j]
        tag = anchor = None
        while row[k] in "&!":
            (tag, anchor), stop = self.properties(row, k, j, (tag, anchor), " \t,[]{}")
            j, k = self.flow_space(j, stop, start)
            row = self.lines[j]
        c = row[k]
        if c == "?" and (k + 1 >= len(row) or row[k + 1] in " \t,[]{}"):
            raise self.unsupported_at(j, "explicit key ('? ') in a flow collection")
        if c in "[{":
            node, j, k = self.flow(j, k, (tag, anchor))
            return node, j, k
        if c in "\"'":
            scalar, j, k = self.quoted(j, k, (tag, anchor))
            return scalar, j, k
        if c == "*":
            stop = k + 1
            while stop < len(row) and row[stop] not in " \t,[]{}":
                stop += 1
            self.count()
            self.doc.aliases.append((row[k + 1 : stop], j + 1))
            return YamlAlias(row[k + 1 : stop], j + 1, j + 1, tag, anchor), j, stop
        if c in ",]}":
            return self.empty((tag, anchor), j + 1), j, k
        self.check_plain_start(j, c)
        if row.startswith("${{", k) or "${{" in row[k : (_flow_plain_end(row, k) or len(row)) + 2]:
            # GitHub reads ${{ }} here; YAML does not (its braces are flow
            # indicators), so the structure is not certain: partial coverage.
            raise self.unsupported_at(j, "${{ }} expression inside a flow collection")
        first = j
        found = _flow_plain_end(row, k)
        stop = len(row) if found is None else found
        parts = [row[k:stop].rstrip(" \t")]
        line_map = [(0, j + 1)]
        length = len(parts[0])
        # A plain scalar in a flow collection may go on over line breaks.
        while found is None:
            nj = j + 1
            while nj < self.n and not self.lines[nj].strip(" \t"):
                nj += 1
            if nj >= self.n or _is_doc_marker(self.lines[nj]):
                break
            nrow = self.lines[nj]
            nk = self.skip_space(nrow, 0)
            if nrow[nk] in ",[]{}#:\"'&!*":
                break
            j, row = nj, nrow
            found = _flow_plain_end(row, nk)
            stop = len(row) if found is None else found
            parts.append(row[nk:stop].rstrip(" \t"))
            line_map.append((length + 1, j + 1))
            length += 1 + len(parts[-1])
        self.count()
        text = " ".join(parts)
        scalar = YamlScalar(text, "plain", first + 1, j + 1, tag, anchor, line_map=tuple(line_map))
        return scalar, j, stop


def _fold(lines: list[str], first_line: int) -> tuple[str, list[tuple[int, int]]]:
    """Fold a ``>`` body (lines with indentation removed, ``""`` when empty).

    A break between two text lines becomes a space; one followed by empty
    lines becomes those lines' breaks; breaks around more-indented lines are
    kept; leading empty lines are kept. Returns the text and its line map.
    """
    out: list[str] = []
    line_map: list[tuple[int, int]] = []
    length = 0
    prev: str | None = None
    breaks = 0
    for index, line in enumerate(lines):
        if not line.strip(" \t"):
            breaks += 1
            continue
        if prev is None:
            sep = "\n" * breaks
        elif not prev.startswith((" ", "\t")) and not line.startswith((" ", "\t")):
            sep = "\n" * breaks if breaks else " "
        else:
            sep = "\n" * (breaks + 1)
        out.append(sep)
        length += len(sep)
        line_map.append((length, first_line + index))
        out.append(line)
        length += len(line)
        prev = line
        breaks = 0
    return "".join(out), line_map


def parse(text: str) -> YamlResult:
    """Read ``text``; never raises. One leading byte order mark is ignored."""
    text = text.removeprefix("\ufeff")
    if len(text) > MAX_BYTES or (
        len(text) * 4 > MAX_BYTES and len(text.encode("utf-8", "surrogateescape")) > MAX_BYTES
    ):
        return YamlResult(unsupported=(f"input over {MAX_BYTES} bytes; not read",))
    try:
        result = _Parser(text).parse()
    except Exception as exc:  # a reader bug must not become a crash
        return YamlResult(unsupported=(f"internal reader error ({type(exc).__name__})",))
    odd = _ODD_BREAK.search(text)
    if odd is not None:
        # PyYAML, libyaml and YamlDotNet break lines there, the yaml npm
        # package does not: a comment or scalar may end early for a runner.
        line = text.count("\n", 0, odd.start()) + 1
        note = (
            f"line {line}: line break U+{ord(odd.group()[0]):04X} other than LF; readers disagree"
        )
        result = replace(result, unsupported=(*result.unsupported, note))
    return result
