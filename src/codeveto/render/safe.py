"""The one sanitizer for untrusted text in every output format (SPEC 8.1).

Paths, snippets, messages, evidence, hints, issue and config-note strings and
AI text can all come from the change under review or from a model. Renderers
never write them raw: they pass every such field through the function for
their medium here, and only the renderer itself emits colour codes or markup.

- Terminal text and ``--format agent`` (:func:`text`): every character of
  Unicode category Cc, Cf, Zl or Zp (ESC and other C0/C1 controls, bidi
  embeddings, overrides and isolates, zero-width characters, tag characters,
  U+2028/U+2029) becomes a visible escape (``\\x1b``, ``\\u202e``, ``\\n``).
  Lone surrogates (Cs, from ``surrogateescape`` decoding) and unassigned code
  points (Cn, which a later Unicode version may make Cf) are escaped too, so
  the output always encodes and never reorders or hides text.
- JSON (:func:`json_text`): the same characters become ``\\uXXXX`` escapes in
  the serialized document; the data is unchanged for a JSON reader.
- GitHub workflow commands (:func:`workflow_data`, :func:`workflow_property`):
  ``%``, CR and LF are percent-encoded in data, plus ``:`` and ``,`` in
  properties; other unsafe characters get visible escapes.
- Markdown (:func:`md_code`, :func:`md_pre`, :func:`html_code`): untrusted
  text appears only inside code: a code span or a fenced block whose fence is
  longer than any backtick run in the text, or an HTML-escaped ``<code>``
  element for HTML blocks. ``@`` and ``#`` are followed by U+200C so they can
  never form a mention or an issue reference, ``<!--`` and ``-->`` get a U+200C
  inside so no HTML comment (or publisher marker) can form, every field is capped, and
  :func:`cap_comment` keeps a whole comment below 65,000 characters without
  ever cutting through a code span or block.
"""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Iterable

__all__ = [
    "MD_COMMENT_CAP",
    "MD_FIELD_CAP",
    "MD_SNIPPET_CAP",
    "UNSAFE_CATEGORIES",
    "break_markers",
    "break_mentions",
    "cap_comment",
    "escape_char",
    "html_code",
    "is_unsafe",
    "json_text",
    "md_code",
    "md_pre",
    "text",
    "truncate",
    "workflow_data",
    "workflow_property",
]

#: Unicode categories that never reach output unescaped.
UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"})

#: Longest untrusted field in Markdown (messages, paths, reasons).
MD_FIELD_CAP = 500
#: Longest snippet in Markdown.
MD_SNIPPET_CAP = 2_000
#: Longest Markdown comment body; GitHub refuses bodies over 65,536 characters.
MD_COMMENT_CAP = 64_000

_ZWNJ = "\u200c"
_NAMED = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
_BACKTICKS = re.compile(r"`+")
_MENTION = re.compile(r"[@#]")


def is_unsafe(ch: str) -> bool:
    """Is ``ch`` a character that output must never carry raw?"""
    return unicodedata.category(ch) in UNSAFE_CATEGORIES


def escape_char(ch: str) -> str:
    """The visible escape of one character: ``\\t``, ``\\x1b``, ``\\u202e``, ``\\U000e0041``."""
    named = _NAMED.get(ch)
    if named is not None:
        return named
    code = ord(ch)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _escape(value: str) -> str:
    # str.isprintable() is False for every C* and Z* character except the
    # space, so it is a cheap superset test of what needs escaping.
    if value.isprintable():
        return value
    return "".join(escape_char(ch) if is_unsafe(ch) else ch for ch in value)


def truncate(value: str, limit: int, ellipsis: str = "…") -> str:
    """``value`` cut to at most ``limit`` characters, ending in ``ellipsis`` when cut."""
    if limit <= 0:
        return ""
    if len(value) <= limit:
        return value
    keep = max(0, limit - len(ellipsis))
    return value[:keep] + ellipsis[: limit - keep]


def text(value: object, limit: int | None = None, ellipsis: str = "…") -> str:
    """Terminal-safe single-line text: unsafe characters escaped, then capped.

    ``None`` becomes the empty string; other non-strings are converted with
    ``str`` first. The result never contains a line break or a control
    character, so a renderer can place it on one line.
    """
    if value is None:
        return ""
    escaped = _escape(value if isinstance(value, str) else str(value))
    return escaped if limit is None else truncate(escaped, limit, ellipsis)


def _json_escape_char(ch: str) -> str:
    code = ord(ch)
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"


def json_text(serialized: str) -> str:
    """Escape unsafe characters in serialized JSON as ``\\uXXXX`` (data unchanged).

    ``json.dumps(..., ensure_ascii=False)`` escapes C0 controls but writes DEL,
    C1 controls (including CSI), bidi and other format characters, line and
    paragraph separators and lone surrogates raw. Outside strings a JSON
    document holds none of those, so every occurrence is inside a string,
    where the escape decodes to the same character.
    """
    if serialized.isprintable():
        return serialized
    return "".join(
        _json_escape_char(ch) if ch not in "\n" and is_unsafe(ch) else ch for ch in serialized
    )


# --- GitHub workflow commands ---------------------------------------------------------


def workflow_data(value: object) -> str:
    """Text for the data part of a workflow command (``::error ...::<data>``)."""
    raw = "" if value is None else (value if isinstance(value, str) else str(value))
    encoded = raw.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return _escape(encoded)


def workflow_property(value: object) -> str:
    """Text for a workflow command property value (``file=<value>,line=...``)."""
    return workflow_data(value).replace(":", "%3A").replace(",", "%2C")


# --- Markdown -----------------------------------------------------------------------


def break_mentions(value: str) -> str:
    """Put U+200C after every ``@`` and ``#`` so no mention or reference forms."""
    return _MENTION.sub(lambda m: m.group(0) + _ZWNJ, value)


def break_markers(value: str) -> str:
    """Put U+200C inside every ``<!--`` and ``-->``: untrusted text never forms an HTML
    comment, so it can never carry or imitate a marker a publisher writes."""
    return value.replace("<!--", f"<{_ZWNJ}!--").replace("-->", f"--{_ZWNJ}>")


def _fence_for(value: str, minimum: int) -> str:
    longest = max((len(m.group(0)) for m in _BACKTICKS.finditer(value)), default=0)
    return "`" * max(minimum, longest + 1)


def md_code(value: object, limit: int = MD_FIELD_CAP, *, table: bool = False) -> str:
    """An inline code span holding ``value`` literally (never Markdown, HTML or a link).

    Unsafe characters (line breaks included) are escaped, the text is capped,
    mentions are broken and the backtick fence is one longer than the longest
    backtick run inside. ``table=True`` also escapes ``|`` for a table cell.
    An empty value becomes an empty-looking span of one space.
    """
    body = break_markers(break_mentions(text(value, limit)))
    if table:
        body = body.replace("|", "\\|")
    fence = _fence_for(body, 1)
    if not body:
        body = " "
    elif body[0] in " `" or body[-1] in " `":
        body = f" {body} "
    return f"{fence}{body}{fence}"


def md_pre(value: object, limit: int = MD_SNIPPET_CAP, *, info: str = "") -> str:
    """A fenced code block holding ``value`` literally, line breaks kept.

    Each line has its unsafe characters escaped; the text is capped; the
    fence is longer than any backtick run inside, so the content can never
    close it. ``info`` must be trusted text (a language name).
    """
    raw = "" if value is None else (value if isinstance(value, str) else str(value))
    lines = raw.replace("\r\n", "\n").split("\n")
    body = truncate("\n".join(break_markers(break_mentions(text(line))) for line in lines), limit)
    fence = _fence_for(body, 3)
    return f"{fence}{info}\n{body}\n{fence}"


def html_code(value: object, limit: int = MD_FIELD_CAP) -> str:
    """An HTML ``<code>`` element for use inside an HTML block (``<table>``, ``<details>``).

    The text is escaped for HTML, quotes included, and Markdown punctuation
    becomes character references, so the content is inert whether or not
    the surrounding block is parsed as Markdown.
    """
    body = html.escape(break_mentions(text(value, limit)), quote=True)
    for ch in "`*_[]()!~|\\:":
        body = body.replace(ch, f"&#{ord(ch)};")
    return f"<code>{body}</code>"


def cap_comment(
    parts: Iterable[str], cap: int = MD_COMMENT_CAP, *, omitted: str = "{n} more item(s) omitted"
) -> str:
    """Join Markdown ``parts`` with newlines, dropping whole parts that would pass ``cap``.

    Parts are never cut, so a code span or fenced block is never left open.
    When parts are dropped, a final line from the trusted ``omitted`` template
    (``{n}`` is the count) says so; room for it is kept below ``cap``.
    """
    items = list(parts)
    reserve = len(omitted) + 24
    kept: list[str] = []
    size = 0
    for index, part in enumerate(items):
        extra = len(part) + (1 if kept else 0)
        last = index == len(items) - 1
        if size + extra <= (cap if last else cap - reserve):
            kept.append(part)
            size += extra
            continue
        dropped = len(items) - index
        kept.append(omitted.format(n=dropped))
        break
    return "\n".join(kept)
