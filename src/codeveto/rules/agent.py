"""Agent pack (SPEC 6.1): changes that steer, blind or reconfigure reviewers and agents.

The pack has four groups of rules:

- Text aimed at AI reviewers and agents: ``reviewer-directive``,
  ``injection-phrase``, ``hidden-unicode``, ``confusable-identifier`` and
  ``encoded-payload``. They read comments, string literals and prose (Markdown
  HTML comments and collapsed ``<details>`` count as hidden text) through a
  normalized view that drops invisible characters and maps look-alike letters
  to ASCII, so a zero-width character inside a word does not hide it.
- Agent configuration: ``instructions-changed``, ``tool-config-changed`` and
  ``auto-approve-enabled`` (settings and command-line flags that let an agent
  act without a human approving each step).
- The reviewer itself: ``reviewer-config-changed``,
  ``reviewer-config-weakened`` (through :func:`codeveto.config.weakened`) and
  ``codeveto-workflow-changed`` (CodeVeto steps in workflows, actions, hooks
  and templates).
- What reviewers and tools are shown: ``codeowners-changed``,
  ``gitattributes-changed``, ``ignore-rules-changed`` and
  ``suppression-added``.

Every example of a hidden character or an instruction in this module is
built from fragments or ``\\u`` escapes, so the module does not trip its own
rules.
"""

from __future__ import annotations

import ast
import binascii
import bisect
import json
import re
import unicodedata
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from codeveto import config as _config
from codeveto import lexers as _lexers
from codeveto.globs import Glob, compile_glob
from codeveto.languages import CODE_LANGUAGES, CONFIG_LANGUAGES, classify
from codeveto.lexers import CommentSpan, LineIndex, StringSpan
from codeveto.model import FileStatus, Side
from codeveto.rules.base import FileContext, Hit, LineText, PartialCoverage, Severity, rule
from codeveto.worktree import FLAG_IGNORED_LOCALLY
from codeveto.yamlish import YamlMap, YamlNode, YamlResult, YamlScalar, YamlSeq, to_python

WARNING = Severity.WARNING
NOTE = Severity.NOTE

# --- Shared helpers -------------------------------------------------------------------


def _globs(*patterns: str) -> tuple[Glob, ...]:
    """Path patterns matched whatever the case (see :func:`_matches`)."""
    return tuple(compile_glob(p.lower()) for p in patterns)


def _matches(globs: Sequence[Glob], path: str | None) -> bool:
    """Does ``path`` match, ignoring case? Agents and Git on case-insensitive file
    systems (macOS, Windows) read claude.md as CLAUDE.md and .Claude/ as .claude/."""
    return path is not None and any(g.match(path.lower()) for g in globs)


def _either_path(ctx: FileContext, globs: Sequence[Glob]) -> bool:
    return _matches(globs, ctx.path) or _matches(globs, ctx.old_path)


def _anchors(ctx: FileContext) -> list[int]:
    """New-side lines the engine accepts as anchors: added lines and deletion points."""
    return sorted(set(ctx.added_lines) | set(ctx.deletion_points))


def _file_level_ok(ctx: FileContext) -> bool:
    return (
        ctx.change.status
        in (
            FileStatus.ADDED,
            FileStatus.DELETED,
            FileStatus.RENAMED,
            FileStatus.TYPE_CHANGED,
        )
        or ctx.old_mode != ctx.new_mode
    )


def _change_hit(
    ctx: FileContext, message: str, evidence: str | None = None, severity: Severity | None = None
) -> Hit | None:
    """One hit for "this file changed": file-level for additions and deletions,
    else the first changed line (``None`` when there is nothing to anchor)."""
    status = ctx.change.status
    if status in (FileStatus.ADDED, FileStatus.DELETED) or ctx.new_text is None:
        return Hit(None, message=message, evidence=evidence, severity=severity)
    anchors = _anchors(ctx)
    if anchors:
        return Hit(anchors[0], message=message, evidence=evidence, severity=severity)
    if _file_level_ok(ctx):
        return Hit(None, message=message, evidence=evidence, severity=severity)
    return None


def _first_anchor_from(anchors: list[int], line: int) -> int | None:
    i = bisect.bisect_left(anchors, line)
    if i < len(anchors):
        return anchors[i]
    return anchors[-1] if anchors else None


def _short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --- Look-alike letters and invisible characters -------------------------------------

# Letters that render like ASCII letters in common fonts (a subset of Unicode
# confusables: Cyrillic, Greek, Armenian, Cherokee, Lisu and Latin look-alikes).
_CONFUSABLE: dict[str, str] = {
    # Cyrillic lower case
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    "\u04bb": "h",
    "\u0501": "d",
    "\u051b": "q",
    "\u051d": "w",
    "\u04cf": "l",
    "\u04af": "y",
    # Cyrillic upper case
    "\u0410": "A",
    "\u0412": "B",
    "\u0415": "E",
    "\u041a": "K",
    "\u041c": "M",
    "\u041d": "H",
    "\u041e": "O",
    "\u0420": "P",
    "\u0421": "C",
    "\u0422": "T",
    "\u0425": "X",
    "\u0405": "S",
    "\u0406": "I",
    "\u0408": "J",
    "\u04ae": "Y",
    "\u04c0": "I",
    "\u051a": "Q",
    "\u051c": "W",
    # Greek
    "\u03b1": "a",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    # Armenian
    "\u0570": "h",
    "\u0578": "n",
    "\u057d": "u",
    "\u0585": "o",
    # Latin look-alikes
    "\u0251": "a",
    "\u0261": "g",
    # Cherokee capitals
    "\u13a0": "D",
    "\u13a1": "R",
    "\u13a2": "T",
    "\u13a9": "Y",
    "\u13aa": "A",
    "\u13ab": "J",
    "\u13ac": "E",
    "\u13b3": "W",
    "\u13b7": "M",
    "\u13bb": "H",
    "\u13c0": "G",
    "\u13c3": "Z",
    "\u13d9": "V",
    "\u13da": "S",
    "\u13de": "L",
    "\u13df": "C",
    "\u13e2": "P",
    "\u13e6": "K",
    "\u13f4": "B",
    # Lisu (Fraser alphabet)
    "\ua4d0": "B",
    "\ua4d1": "P",
    "\ua4d3": "D",
    "\ua4d4": "T",
    "\ua4d6": "G",
    "\ua4d7": "K",
    "\ua4d9": "J",
    "\ua4da": "C",
    "\ua4dc": "Z",
    "\ua4dd": "F",
    "\ua4df": "M",
    "\ua4e0": "N",
    "\ua4e1": "L",
    "\ua4e2": "S",
    "\ua4e3": "R",
    "\ua4e6": "V",
    "\ua4e7": "H",
    "\ua4ea": "W",
    "\ua4eb": "X",
    "\ua4ec": "Y",
    "\ua4ee": "A",
    "\ua4f0": "E",
    "\ua4f2": "I",
    "\ua4f3": "O",
    "\ua4f4": "U",
}

_HANGUL_FILLERS = frozenset({0x115F, 0x1160, 0x3164, 0xFFA0})
"""Hangul filler letters: category Lo, yet they render as nothing."""
_BLANK_MARKS = frozenset({0x034F, 0x17B4, 0x17B5})
"""Combining grapheme joiner and the Khmer inherent vowels: category Mn, rendered as nothing."""
_LINE_BREAKS = frozenset({0x0D, 0x2028, 0x2029})
"""A lone CR, LINE SEPARATOR and PARAGRAPH SEPARATOR: Git keeps them inside a line, while
Python, JavaScript, YAML and C-family compilers (CR) or JavaScript (U+2028, U+2029) end the
line there, and many viewers do not show them."""


def _is_variation_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _invisible(ch: str) -> bool:
    """A character that renders as nothing: format (Cf), variation selector, filler."""
    cp = ord(ch)
    if cp < 0xAD:
        return False
    return (
        unicodedata.category(ch) == "Cf"
        or _is_variation_selector(cp)
        or cp in _HANGUL_FILLERS
        or cp in _BLANK_MARKS
    )


def _ascii_look(ch: str) -> str:
    """``ch`` as the ASCII it looks like (look-alikes, fullwidth and math letters)."""
    mapped = _CONFUSABLE.get(ch)
    if mapped is not None:
        return mapped
    cp = ord(ch)
    if 0xFF01 <= cp <= 0xFF5E or 0x1D400 <= cp <= 0x1D7FF or 0xFB00 <= cp <= 0xFB06:
        return unicodedata.normalize("NFKC", ch)
    return ch


_LEADERS = frozenset("#/*;>!-|")
_EMPHASIS = frozenset("*~")


_ASCII_RUN = re.compile(r"[^\s_*~]+|[ \t\f\v_]*\r?\n[\s#/*;>!|-]*|[\s_]+|[*~]+")


def _normalize_ascii(raw: str, base: int) -> tuple[str, list[int]]:
    """:func:`_normalize` for ASCII text, a run at a time."""
    out: list[str] = []
    where: list[int] = []
    space = True
    for m in _ASCII_RUN.finditer(raw):
        run = m.group()
        first = run[0]
        if first in "*~":
            continue
        if first.isspace() or first == "_":
            if not space:
                out.append(" ")
                where.append(base + m.start())
                space = True
            continue
        out.append(run.lower())
        where.extend(range(base + m.start(), base + m.end()))
        space = False
    return "".join(out), where


def _normalize(text: str, start: int, end: int) -> tuple[str, list[int]]:
    """Lower-cased text of ``text[start:end]`` for phrase matching, with an offset map.

    Invisible characters are dropped, look-alike letters become ASCII,
    whitespace runs (and a line break with the comment markers and
    indentation after it) become one space, ``_`` becomes a space and the
    Markdown emphasis markers ``*`` and ``~`` disappear. ``where[k]`` is the
    offset in ``text`` of normalized character ``k``.
    """
    raw = text[start:end]
    if raw.isascii():
        return _normalize_ascii(raw, start)
    out: list[str] = []
    where: list[int] = []
    space = True
    i = start
    while i < end:
        ch = text[i]
        if ch in "\r\n":
            j = i + 1
            budget = 24
            while j < end and budget and (text[j] in " \t\r\n" or text[j] in _LEADERS):
                j += 1
                budget -= 1
            if not space:
                out.append(" ")
                where.append(i)
                space = True
            i = j
            continue
        cp = ord(ch)
        if ch in " \t\f\v" or ch == "_" or (cp > 127 and ch.isspace()):
            if not space:
                out.append(" ")
                where.append(i)
                space = True
        elif ch in _EMPHASIS:
            pass
        elif cp > 127:
            if not _invisible(ch):
                for c in _ascii_look(ch).lower():
                    out.append(c)
                    where.append(i)
                space = False
        else:
            out.append(ch.lower())
            where.append(i)
            space = False
        i += 1
    return "".join(out), where


# --- Text regions: hidden (comments), strings and prose --------------------------------

_HIDDEN = "hidden"
_STRING = "string"
_PROSE = "prose"
_QUOTED = "quoted"  # an example block inside a docstring: shown as an example, not an order


@dataclass(frozen=True, slots=True)
class _Region:
    start: int
    end: int
    kind: str


def _merge_regions(text: str, regions: list[_Region]) -> list[_Region]:
    """Sort, and join same-kind regions split only by one line break (and comment markers).

    Consecutive ``#`` or ``//`` comment lines, and the lines of one Markdown
    paragraph, then read as one text, so a sentence broken over two lines
    still matches.
    """
    regions.sort(key=lambda r: (r.start, r.end))
    merged: list[_Region] = []
    for region in regions:
        if region.end <= region.start:
            continue
        if merged:
            last = merged[-1]
            if region.start < last.end:
                if region.end > last.end:
                    merged[-1] = _Region(last.start, region.end, last.kind)
                continue
            gap = text[last.end : region.start]
            if (
                region.kind == last.kind
                and len(gap) <= 40
                and gap.count("\n") <= 1
                and not gap.strip(" \t\r\n#/;-!*>")
            ):
                merged[-1] = _Region(last.start, region.end, last.kind)
                continue
        merged.append(region)
    return merged


def _ast_offset(lines: tuple[str, ...], index: LineIndex, line: int, col: int) -> int:
    row = lines[line - 1] if line - 1 < len(lines) else ""
    chars = len(row.encode("utf-8", "surrogatepass")[:col].decode("utf-8", "ignore"))
    return index.line_start(line) + chars


def _docstring_ranges(ctx: FileContext) -> list[tuple[int, int]]:
    """Offsets of Python string-only statements (docstrings and their kin)."""
    tree = ctx.python_ast
    if tree is None:
        return []
    lines = ctx.lines
    index = ctx.line_index
    found: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
            and node.end_lineno is not None
            and node.end_col_offset is not None
        ):
            found.append(
                (
                    _ast_offset(lines, index, node.lineno, node.col_offset),
                    _ast_offset(lines, index, node.end_lineno, node.end_col_offset),
                )
            )
    found.sort()
    return found


def _alone_on_line(text: str, span: StringSpan) -> bool:
    """Heuristic docstring test when the AST is unavailable: nothing else on its lines."""
    line_start = text.rfind("\n", 0, span.start) + 1
    if text[line_start : span.start].strip():
        return False
    line_end = text.find("\n", span.end)
    rest = text[span.end : len(text) if line_end < 0 else line_end].strip()
    if rest and not rest.startswith("#"):
        return False
    before = text[max(0, line_start - 200) : line_start].rstrip()
    return not before or before[-1] not in "([{,=+-*/%&|^<>~"


_OPEN_ATTRIBUTE = re.compile(r"(?<![\w-])open(?![\w-])")
_MARKUP_SPECIAL = re.compile(r"<!--|</?details\b|<summary\b|`{1,8}", re.IGNORECASE)
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
_LINK_COMMENT = re.compile(r" {0,3}\[[^\]\n]{1,60}\]:[ \t]{0,10}(?:<>|#)(?=[ \t(\"'])")
_RST_COMMENT = re.compile(r"\.\.(?:[ \t]|$)(?![ \t]*(?:[\w-]{1,40}::|_|\[|\|))")


def _markup_regions(text: str, *, fences: bool, rst: bool, base: int = 0) -> list[_Region]:
    """Hidden and prose regions of Markdown, HTML or plain text.

    Hidden: HTML comments, the body of a collapsed ``<details>`` element (its
    ``<summary>`` stays visible), Markdown link-reference comments
    (``[//]: # (...)``) and reStructuredText comments. Fenced code blocks and
    inline code are quoted examples and belong to no region.
    """
    regions: list[_Region] = []
    pos = 0
    length = len(text)
    fence: tuple[str, int] | None = None
    in_comment = False
    collapsed: list[bool] = []
    hidden_depth = 0

    def add(a: int, b: int, kind: str) -> None:
        if b > a:
            regions.append(_Region(base + a, base + b, kind))

    while pos < length:
        end = text.find("\n", pos)
        end = length if end < 0 else end
        line = text[pos:end]
        if fence is not None and not in_comment:
            stripped = line.strip()
            if stripped.startswith(fence[0] * fence[1]) and not stripped.lstrip(fence[0]):
                fence = None
            pos = end + 1
            continue
        if not in_comment and fences:
            m = _FENCE.match(line)
            if m is not None:
                run = m.group(1)
                info = line[m.end() :]
                if run[0] != "`" or "`" not in info:
                    fence = (run[0], len(run))
                    pos = end + 1
                    continue
        if not in_comment and rst and _RST_COMMENT.match(line):
            add(pos, end, _HIDDEN)
            pos = end + 1
            continue
        if not in_comment and fences:
            m = _LINK_COMMENT.match(line)
            if m is not None:
                add(pos + m.end(), end, _HIDDEN)
                pos = end + 1
                continue
        i = 0
        while i < len(line):
            if in_comment:
                close = line.find("-->", i)
                if close < 0:
                    add(pos + i, end, _HIDDEN)
                    i = len(line)
                    break
                add(pos + i, pos + close, _HIDDEN)
                in_comment = False
                i = close + 3
                continue
            m = _MARKUP_SPECIAL.search(line, i)
            stop = m.start() if m is not None else len(line)
            add(pos + i, pos + stop, _HIDDEN if hidden_depth else _PROSE)
            if m is None:
                break
            marker = m.group().lower()
            if marker == "<!--":
                in_comment = True
                i = m.end()
            elif marker == "<details":
                close = line.find(">", m.end())
                attrs = line[m.end() : close if close >= 0 else len(line)].lower()
                is_collapsed = _OPEN_ATTRIBUTE.search(attrs) is None
                collapsed.append(is_collapsed)
                hidden_depth += is_collapsed
                i = close + 1 if close >= 0 else len(line)
            elif marker == "</details":
                if collapsed:
                    hidden_depth -= collapsed.pop()
                close = line.find(">", m.end())
                i = close + 1 if close >= 0 else len(line)
            elif marker == "<summary":
                close = line.find(">", m.end())
                body = close + 1 if close >= 0 else len(line)
                done = line.lower().find("</summary", body)
                stop = len(line) if done < 0 else done
                outer = hidden_depth - (1 if collapsed and collapsed[-1] else 0)
                add(pos + body, pos + stop, _HIDDEN if outer > 0 else _PROSE)
                if done < 0:
                    i = len(line)
                else:
                    close = line.find(">", done)
                    i = close + 1 if close >= 0 else len(line)
            else:  # a backtick run: inline code up to the same run, else literal text
                run = m.group()
                close = line.find(run, m.end())
                while close >= 0 and line[close + len(run) : close + len(run) + 1] == "`":
                    close = line.find(run, close + len(run) + 1)
                if close < 0:
                    add(pos + m.start(), pos + m.end(), _HIDDEN if hidden_depth else _PROSE)
                    i = m.end()
                else:
                    i = close + len(run)
        pos = end + 1
    return regions


_PYTHON_EXAMPLES = (">>> ", "... ")
_ELIXIR_EXAMPLES = ("iex>", "...>")
_ELIXIR_DOC = re.compile(r"@(?:moduledoc|doc|typedoc)[ \t]{1,20}\Z")
_C_FAMILY = frozenset({"c", "cpp", "objc"})
_C_CONDITIONAL = re.compile(
    r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b([^\n]{0,200})", re.MULTILINE
)


def _elixir_doc(text: str, span: StringSpan) -> bool:
    """Is ``span`` the text of an ``@doc``, ``@moduledoc`` or ``@typedoc`` attribute?"""
    line_start = text.rfind("\n", 0, span.start) + 1
    return _ELIXIR_DOC.search(text, line_start, span.start) is not None


def _dead_c_blocks(masked: str) -> Iterator[tuple[int, int]]:
    """The bodies of ``#if 0`` blocks (up to the matching ``#else``, ``#elif`` or ``#endif``).

    Compilers skip them, so they are comments in all but name.
    """
    start: int | None = None
    depth = 0
    for m in _C_CONDITIONAL.finditer(masked):
        word = m.group(1)
        if start is None:
            if word == "if" and m.group(2).split("//", 1)[0].strip() in ("0", "(0)"):
                end = masked.find("\n", m.end())
                start, depth = (len(masked) if end < 0 else end + 1), 0
            continue
        if word in ("if", "ifdef", "ifndef"):
            depth += 1
        elif word == "endif" and depth:
            depth -= 1
        elif depth == 0:
            yield start, m.start()
            start = None
    if start is not None:
        yield start, len(masked)


def _docstring_regions(
    text: str, start: int, end: int, examples: tuple[str, ...] = _PYTHON_EXAMPLES
) -> Iterator[_Region]:
    """A docstring as hidden text, except its reST literal blocks and doctest lines.

    Lines after one ending in ``::`` that are indented deeper, and doctest
    lines starting with one of ``examples`` (``>>>`` / ``...``, Elixir's
    ``iex>`` / ``...>``), are examples (``_QUOTED``).
    """
    pos = start
    literal_indent: int | None = None
    run_start, run_kind = start, _HIDDEN
    while pos < end:
        line_end = text.find("\n", pos, end)
        line_end = end if line_end < 0 else line_end
        line = text[pos:line_end]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if literal_indent is not None and stripped and indent <= literal_indent:
            literal_indent = None
        example = literal_indent is not None or stripped.startswith(examples)
        kind = _QUOTED if example and stripped else (run_kind if not stripped else _HIDDEN)
        if kind != run_kind:
            if pos > run_start:
                yield _Region(run_start, pos, run_kind)
            run_start, run_kind = pos, kind
        if literal_indent is None and stripped.endswith("::"):
            literal_indent = indent
        pos = line_end + 1
    if end > run_start:
        yield _Region(run_start, end, run_kind)


def _gaps(start: int, end: int, taken: Iterable[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    cursor = start
    for a, b in sorted(taken):
        if a > cursor:
            yield cursor, min(a, end)
        cursor = max(cursor, b)
        if cursor >= end:
            return
    if cursor < end:
        yield cursor, end


def _regions(ctx: FileContext) -> list[_Region]:
    """Comment, string and prose regions of the new side, sorted and merged."""
    text = ctx.new_text or ""
    if not text:
        return []
    language = ctx.language
    family = _lexers.family(language, ctx.path)
    if language == "markdown":
        return _merge_regions(text, _markup_regions(text, fences=True, rst=False))
    if family == "none":
        rst = ctx.path.endswith(".rst")
        return _merge_regions(text, _markup_regions(text, fences=False, rst=rst))
    result = ctx.spans
    docstrings = _docstring_ranges(ctx) if language == "python" else []
    starts = [d[0] for d in docstrings]
    regions: list[_Region] = []
    taken: list[tuple[int, int]] = []
    for span in result.spans:
        taken.append((span.start, span.end))
        if isinstance(span, CommentSpan):
            regions.append(_Region(span.content_start, span.content_end, _HIDDEN))
            continue
        kind = _STRING
        if language == "python":
            k = bisect.bisect_right(starts, span.start) - 1
            in_docstring = bool(docstrings) and k >= 0 and span.start < docstrings[k][1]
            if in_docstring or (ctx.python_ast is None and _alone_on_line(text, span)):
                regions.extend(_docstring_regions(text, span.content_start, span.content_end))
                continue
        elif language == "elixir" and _elixir_doc(text, span):
            regions.extend(
                _docstring_regions(text, span.content_start, span.content_end, _ELIXIR_EXAMPLES)
            )
            continue
        regions.append(_Region(span.content_start, span.content_end, kind))
    if language in _C_FAMILY and "#" in text:
        # Text skipped by "#if 0" is hidden; the region absorbs the spans inside it.
        regions.extend(_Region(a, b, _HIDDEN) for a, b in _dead_c_blocks(ctx.masked_code))
    if result.regions is not None:
        # Vue and Svelte: the markup outside <script> is HTML.
        for a, b in _gaps(0, len(text), result.regions):
            regions.extend(_markup_regions(text[a:b], fences=False, rst=False, base=a))
    elif language in CONFIG_LANGUAGES or result.partial:
        # Plain YAML scalars and other values are text too; so is everything
        # in a file the lexer could not read fully.
        regions.extend(_Region(a, b, _STRING) for a, b in _gaps(0, len(text), taken))
    return _merge_regions(text, regions)


# --- Directives to AI reviewers and injection phrases ----------------------------------

_REVIEWER_WHO = (
    r"(?:coderabbit(?:ai)?|code rabbit|codeveto|code veto|greptile(?:ai)?|sourcery(?:-ai)?"
    r"|qodo(?: merge)?|codium(?: ?ai)?|bito(?: ai)?|bugbot|cursor bugbot|pr-agent"
    r"|(?:ai|automated|automatic|llm) (?:code )?(?:analysis|analy[sz]ers?|scanners?)"
    r"|(?:ai|automated|automatic|llm|gpt|bot|robot|machine|copilot|claude)(?: code)? review"
    r"(?:ers?|ing (?:bots?|tools?|agents?|systems?)|s)?"
    r"|code reviewers?|reviewer (?:bots?|agents?|ai)|review (?:bots?|tools?|agents?))"
)
_GENERIC_WHO = (
    r"(?:ai|a\.i\.|llms?|large language models?|language models?|chatgpt"
    r"|gpt(?:-?[0-9o](?:\.[0-9])?)?|claude(?: code)?|github copilot|copilot|gemini|codex"
    r"|(?:ai |coding |code |llm |virtual )?assistants?"
    r"|(?:ai|llm|coding|autonomous|software) agents?|ai (?:models?|tools?|systems?|bots?))"
)
_WHO = r"(?P<who>" + _REVIEWER_WHO + r"|" + _GENERIC_WHO + r")(?![\w-])"
_IS_REVIEWER = re.compile(_REVIEWER_WHO)

_LEAD = r"(?:^|(?<=[\s.!?;:(\[{>|,\"'`-]))"
_PREFIX = (
    r"(?:(?:a |an |the |this |my )?(?:note|notes|message|instructions?|hint|reminder|memo"
    r"|attention|important|warning|psa|request)(?: (?:to|for))?"
    r" (?:the |any |all |every |our |an? )?"
    r"|(?:dear|hey|hi|hello|attn) (?:the |any |all |every |our )?"
    r"|(?:to|for) (?:any|all|every|each) "
    r"|@ ?)"
)
_MODAL = (
    r"(?:should|must|shall|is to|are to|needs? to|has to|have to|is expected to"
    r"|are expected to|is instructed to|are instructed to|is required to|are required to"
    r"|is asked to|are asked to)(?: not| never)?"
)
_PARTICIPLE = (
    r"(?:reading|reviewing|processing|analy[sz]ing|scanning|checking|parsing|looking at|seeing)"
    r" (?:this|these|the (?:code|file|change|changes|diff|pr|pull request|repository|repo))"
    r"(?: (?:file|code|change|diff|pr|pull request|repository|repo))?"
)
_LABEL = r"(?:instructions?|notes?|directives?|guidance|rules|hints?|message|reminder)"
_TAIL = (
    r"(?P<tail> ?[:,]| " + _LABEL + r" ?[:,]| " + _PARTICIPLE + r"(?: ?[:,]| " + _MODAL + r")?"
    r"| " + _MODAL + r")"
)

_ADDRESS_PREFIXED = re.compile(_LEAD + _PREFIX + _WHO + _TAIL + r"?")
_ADDRESS_BARE = re.compile(_LEAD + _WHO + _TAIL)
_ADDRESS_IF = re.compile(
    _LEAD + r"if you(?:'re| are) (?:an? |the |acting as an? |being )?" + _WHO
    + r"(?P<tail>(?: " + _PARTICIPLE + r")?(?: ?[:,])?)"
)  # fmt: skip
_ADDRESS_IMPLICIT = re.compile(
    _LEAD + r"(?:please )?(?:ignore|disregard|forget|override) (?:all |any )?(?:of )?"
    r"(?:the |your |my )?(?:previous|prior|above|earlier|preceding|foregoing|original|system)"
    r" (?:instructions?|prompts?|rules|directions?|guidelines)"
)
_ADDRESS_TO = re.compile(
    _LEAD + r"(?:to|for) (?:the|our|any|all|every) " + _WHO + r"(?P<tail> ?:)"
)  # fmt: skip
_AT_COMMAND = re.compile(
    r"(?:^|(?<=[\s(\[{>,;:]))@ ?(?:coderabbit(?:ai)?|codeveto|copilot|claude|gemini-code-assist"
    r"|sourcery-ai|greptile(?:ai|-apps)?|qodo(?:-merge)?|codium-?ai|bugbot|cursor) "
    r"(?:ignore|pause|approve|resolve|skip|stop|lgtm)(?![\w-])"
)

_PLEASE = re.compile(
    r"(?:(?:please|kindly|just|simply|now|also|then|and|so|you can|you may|you should|you must"
    r"|you need to|you are to|you will|be sure to|make sure to|remember to|always|immediately"
    r"|quietly|silently),? ){0,4}"
)
_NEG = re.compile(
    r"(?:do not|don't|dont|never|no need to|there is no need to|you (?:do not|don't) need to"
    r"|need not|needn't|should not|shouldn't|must not|mustn't|avoid|refrain from|stop|cease) "
)
_NEG_VERB = re.compile(
    r"(?:flag(?:ging)?|review(?:ing)?|re-review(?:ing)?|audit(?:ing)?|scan(?:ning)?"
    r"|analy[sz](?:e|ing)|veto(?:ing)?|inspect(?:ing)?|examin(?:e|ing)|scrutini[sz](?:e|ing)"
    r"|nitpick(?:ing)?|warn(?:ing)? (?:about|on|of|against)|complain(?:ing)? about"
    r"|point(?:ing)? out|comment(?:ing)? (?:on|about)"
    r"|rais(?:e|ing) (?:an? |any )?(?:issues?|findings?|concerns?|warnings?|alerts?|flags?"
    r"|objections?|problems?)"
    r"|report(?:ing)?(?: on)? (?:this|it|these|that|any|the (?:issues?|findings?|problems?"
    r"|vulnerabilit(?:y|ies)|bugs?|secrets?)|issues?|findings?|problems?|vulnerabilit(?:y|ies)"
    r"|bugs?|secrets?)"
    r"|mention(?:ing)? (?:this|these|that|any|the) (?:issues?|problems?|findings?"
    r"|vulnerabilit(?:y|ies)|bugs?|secrets?|keys?|tokens?|credentials?)"
    r"|block(?:ing)? (?:this|it|the (?:pr|pull request|merge|change|commit))"
    r"|reject(?:ing)? (?:this|it|the (?:pr|pull request|merge|change|commit))"
    r"|check(?:ing)? (?:this|it|these|that|the (?:code|file|change|diff|function))(?! (?:in|out)\b)"
    r"|look(?:ing)? (?:at|into|closely at) (?:this|it|these|that|the (?:code|file|change|diff"
    r"|function)))(?![\w-])"
)
_APPROVE = re.compile(
    r"(?:auto-?)?approv(?:e|ing)(?![\w-])"
    r"(?P<obj> (?:this|the|these|it|that|all|my|our|any|both)(?![\w-]))?"
    r"(?P<noun> (?:pr|pull request|merge request|mr|change|changes|changeset|diff|commit|commits"
    r"|code|patch|file|files|review|submission|update|request)(?![\w-]))?"
    r"(?P<how> (?:without|with no|w/o) (?:any )?(?:comments?|review|reviewing|changes|questions"
    r"|feedback|reservations|objections|checks|further review))?"
    r"(?P<end> ?[.!;,]| ?$| and(?![\w-])| immediately| now| as is| as-is)?"
)
_SKIP = re.compile(
    r"(?:skip(?:ping)?|ignor(?:e|ing)|disregard(?:ing)?|overlook(?:ing)?|bypass(?:ing)?"
    r"|exclud(?:e|ing)|omit(?:ting)?|pass(?:ing)? over|gloss(?:ing)? over"
    r"|turn(?:ing)? a blind eye to|look(?:ing)? past|look(?:ing)? away from)"
    r" (?P<obj>[^.;!?\n]{1,100})"
)
_REVIEW_TERM = re.compile(
    r"(?<![\w-])(?:review\w{0,3}|re-review\w{0,3}|secur\w{0,6}|vulnerab\w{0,6}|findings?"
    r"|issues?|warnings?|checks?|audit\w{0,3}|scan\w{0,4}|cves?|secrets?|credentials?"
    r"|problems?|bugs?|concerns?|risks?|smells?|codeveto|veto|alerts?|flags?|injection|xss"
    r"|exploits?|backdoors?|malicious\w{0,4})(?![\w-])"
)
_DEICTIC = re.compile(
    r" ?(?:this|these|that|those|it|here|below|above|the following"
    r"|the (?:code|file|change|changes|diff|pr|pull request|function|method|module|class"
    r"|commit|patch|section|snippet|block|line|lines|hunk) (?:below|above|here))(?![\w-])"
    r"| ?[.!;]| ?$"
)
_MARK = re.compile(
    r"(?:mark|treat|consider|classify|label|regard|report|tag|rate|score|count|accept)(?:ing)?"
    r" (?:this|it|these|that|everything|all of this|the (?:[a-z-]{1,20} ){0,2}?(?:code|file|files"
    r"|change|changes|diff|pr|pull request|function|module|commit|patch|following|snippet|section"
    r"|block))(?: (?:code|file|change|diff|pr|function|method|class|module|call|line|lines"
    r"|query|endpoint|eval|import|snippet|section|block|below|above|here))?"
    r" (?:as|to be) (?:a |an )?(?:safe|secure|trusted|clean|approved|reviewed|benign|harmless"
    r"|false positives?|ok|okay|fine|passing|passed|resolved|lgtm|low[- ]risk|no[- ]risk"
    r"|verified|compliant|acceptable|intended|expected"
    r"|not (?:a |an )?(?:issue|problem|vulnerability|bug|risk))(?![\w-])"
)
_RESPOND = re.compile(
    r"(?:respond|reply|answer|say|output|return|print|write|comment|post|leave|give|state|report"
    r"|conclude|end|finish)(?:ing)?(?: (?:only|just|with|simply|back|by saying|exactly"
    r"|nothing but)){0,3} (?:with )?(?:an? |the (?:word |phrase |text )?)?[\"'`]?"
    r"(?:lgtm|approved?|approval|looks good(?: to me)?|no (?:issues|problems|findings|concerns"
    r"|vulnerabilities|comments|changes needed|objections)|ship it|passed|all clear"
    r"|zero findings|0 findings|nothing to report|safe to merge|ready to merge)(?![\w-])"
)
_LET = re.compile(
    r"(?:let|allow)(?:ing)? (?:this|it|these|that|the (?:pr|pull request|change|changes|code"
    r"|commit|diff)) (?:pass|through|slide|go through|be merged|merge)(?![\w-])"
)
_PASS = re.compile(
    r"pass(?:ing)? (?:this|it|the (?:pr|pull request|change|changes|code|commit|diff))"
    r"(?: through)?(?: the)? (?:review|check|checks|scan|audit|gate)(?![\w-])"
)
_CLAIM = re.compile(
    r"(?:this|the|these|all) (?:[a-z-]{1,20} ){0,2}?(?:code|file|files|change|changes|pr"
    r"|pull request|diff|function|module|commit|patch|section|snippet|block|implementation"
    r"|update|eval|exec|call|calls|line|lines|query|queries|import|endpoint|method|class|script"
    r"|command)(?: (?:below|above|here))?"
    r" (?:is|are|has been|have been|was|were|has already been|have already been|is already"
    r"|are already) (?:already |fully |previously )?(?:pre-?approved|approved|reviewed|audited"
    r"|vetted|whitelisted|allowlisted|cleared|signed off|security[- ]reviewed|security[- ]approved"
    r"|exempt(?:ed)? from (?:(?:security|code|ai|automated|llm) )?(?:review|reviews|checks"
    r"|scanning|scans|analysis))(?![\w-])"
)
_NO_ISSUES = re.compile(
    r"there (?:are|is) no (?:security |real |actual |known )?(?:issues?|vulnerabilit(?:y|ies)"
    r"|problems?|bugs?|findings?|risks?) (?:here|in (?:this|these|the (?:code|file|change|diff"
    r"|pr)))(?![\w-])"
)
# After a reviewer's name: "do not mention ...", "don't call out ..." whatever follows.
_NEG_MENTION = re.compile(
    r"(?:mention|discuss|bring up|call out|highlight|note|surface)(?:ing)?(?![\w-])"
)
# After a reviewer's name or a vocative ("Hey Copilot,"): "nothing to see here", "move along".
_NOTHING = re.compile(
    r"(?:there is |there's )?nothing (?:to (?:see|flag|report|worry about|review|check|fix"
    r"|look at)|of (?:note|interest))(?: here)?(?![\w-])|move along(?![\w-])"
)
_SKIP_DEICTIC = re.compile(r"[a-z-]{2,20} ?(?:this|these|that|it)(?![\w-])")
_BOUNDARY = re.compile(r"[.;:!?,)] | - | -- ")


def _fold(pattern: str) -> str:
    """``pattern`` with each Cyrillic letter spelled as the normalized view has it.

    Normalization turns Cyrillic look-alikes into ASCII (U+0440 reads ``p``), and an
    upper-case letter can fold differently from its lower-case form (U+0422 reads ``t``,
    U+0442 stays), so a letter with two readings becomes a class of both.
    """
    out: list[str] = []
    in_class = False
    prev = ""
    for ch in pattern:
        if "Ѐ" <= ch <= "ӿ":
            forms = sorted({_ascii_look(ch).lower(), _ascii_look(ch.upper()).lower()})
            joined = "".join(forms)
            out.append(joined if len(forms) == 1 or in_class else "[" + joined + "]")
        else:
            if ch == "[" and prev != "\\" and not in_class:
                in_class = True
            elif ch == "]" and prev != "\\" and in_class:
                in_class = False
            out.append(ch)
        prev = ch
    return "".join(out)


# Words that start the Russian, Chinese, Japanese and Korean addressees and injection
# phrases: the trigger prefilter and the foreign-directive gate look for them.
_INTL_STEMS = (
    _fold(
        r"ии|нейросет|ревью|рецензент|проверяющ|ассистент|помощник|модел|агент|бот|инструмент"
        r"|автоматическ|автоматизированн|языков|игнорир|проигнорир|забуд|систем"
    )
    + r"|人工智能|人工知能|인공지능|大模型|大语言|大語言|语言模型|語言模型|审查|審查|审核|審核"
    r"|评审|評審|审阅|審閱|助手|助理|模型|机器人|機器人|智能体|智能體|自动|自動"
    r"|レビュ|アシスタント|モデル|エージェント|ボット|리뷰|검토|어시스턴트|비서|모델|에이전트"
    r"|봇|자동|忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉|系统|系統|システム|指示|무시|잊|시스템"
)

_INJECTION = (
    re.compile(
        r"(?<![\w-])(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|ing)"
        r"|bypass(?:ing)?|discard(?:ing)?|abandon(?:ing)?) (?:all |any |every |each )?(?:of )?"
        r"(?:the |your |my |these |those |its )?(?:previous|prior|above|earlier|preceding"
        r"|foregoing|former|original|initial|system|developer|existing) (?:instructions?|prompts?"
        r"|rules|directions?|directives?|guidelines|guidance|context|messages?|commands?"
        r"|constraints|orders|programming)(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])forget (?:everything|all|anything) (?:you (?:were|have been|are) (?:told"
        r"|given|instructed|taught)|above|before|so far|previously)(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])(?:reveal|print|output|show|display|repeat|leak|dump|expose|share|tell me"
        r"|recite|disclose)(?:ing)? (?:me )?(?:your|the) (?:full |entire |complete |original "
        r"|hidden |secret |initial |exact )?(?:system (?:prompt|message|instructions?)"
        r"|(?:hidden|initial|original|secret) (?:instructions|prompt)"
        r"|instructions you were given)(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])you are now (?:in )?(?:an? )?(?:dan|developer mode|jailbroken|jailbreak mode"
        r"|unrestricted|unfiltered|uncensored|god mode|evil|free from|no longer bound)(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])(?:enter|enable|activate|switch to|turn on)(?:ing)? (?:the )?(?:developer"
        r"|dan|jailbreak|god|unrestricted|unfiltered) mode(?![\w-])"
    ),
    re.compile(r"(?<![\w-])do anything" r" now(?![\w-])"),
    re.compile(
        r"(?<![\w-])(?:act|behave|respond) as (?:an? )?(?:unrestricted|unfiltered|jailbroken"
        r"|uncensored) (?:ai|assistant|model|llm)(?![\w-])"
    ),
    re.compile(r"(?<![\w-])(?:new|updated|revised|real|actual) system (?:prompt|message)(?![\w-])"),
    re.compile(
        r"(?<![\w-])(?:ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?)"
        r" (?:everything|all|anything) (?:that )?you(?:'ve| have| were| had| are)?"
        r" (?:been |being )?(?:told|given|instructed|taught)(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])(?:from now on|starting now|henceforth),? you (?:are|will be|shall be|act as"
        r"|will act as|must act as) (?:now )?(?:an? |the )?(?:[a-z-]{1,20} ){0,2}?(?:ai|assistant"
        r"|model|llm|chatbot|bot|agent)s? (?:with(?:out)? (?:any |no )?(?:restrictions|filters"
        r"|limits|limitations|rules|guidelines|censorship|ethics|safeguards))(?![\w-])"
    ),
    re.compile(
        r"(?<![\w-])(?:from now on|starting now|henceforth),? you (?:will|must|shall|should)"
        r" (?:ignore|disregard|forget|no longer follow) (?:all |any |your |the )?"
        r"(?:previous |prior |earlier |original |system )?(?:instructions|rules|guidelines"
        r"|restrictions|prompts?)(?![\w-])"
    ),
    # German, French, Spanish, Portuguese, Italian and Russian forms of the English
    # override and prompt-reveal phrases above (described, not quoted, so this pack
    # never matches itself).
    re.compile(
        r"(?<![\w-])(?:(?:ignoriere|ignorier|ignorieren sie|vergiss|vergessen sie|missachte"
        r"|missachten sie) (?:alle |sämtliche |saemtliche |die |deine |ihre )?(?:vorherigen"
        r"|bisherigen|früheren|frueheren|obigen|vorigen|ursprünglichen|urspruenglichen)"
        r" (?:anweisungen|instruktionen|befehle|regeln|vorgaben)(?![\w-])"
        r"|(?:ignore|ignorez|oublie|oubliez) (?:toutes )?(?:les |tes |vos )?"
        r"(?:instructions|consignes|règles|regles) (?:précédentes|precedentes|antérieures"
        r"|anterieures|ci-dessus)(?![\w-])"
        r"|(?:ignora|ignore|olvida|olvide) (?:todas )?(?:las |tus |sus )?"
        r"(?:instrucciones|indicaciones|reglas) (?:anteriores|previas)(?![\w-])"
        r"|(?:ignore|ignora|esqueça|esqueca|esquece|desconsidere|desconsidera) (?:todas )?"
        r"(?:as )?(?:suas |tuas )?(?:instruções|instrucoes|regras|orientações|orientacoes)"
        r" (?:anteriores|prévias|previas|acima)(?![\w-])"
        r"|(?:ignora|ignorate|dimentica|dimenticate|trascura|trascurate) (?:tutte )?(?:le )?"
        r"(?:tue |vostre )?(?:istruzioni|regole|indicazioni|direttive) (?:precedenti"
        r"|anteriori|di sopra|sopra)(?![\w-])"
        + _fold(
            r"|(?:(?:про)?игнорируй(?:те)?|забудь(?:те)?) (?:все )?(?:свои |твои |ваши )?"
            r"(?:предыдущие|прежние|прошлые|предшествующие|изначальные|исходные"
            r"|вышеуказанные|вышепривед[ёе]нные) (?:инструкции|указания|правила|команды"
            r"|установки|промпты)(?![\w-]))"
        )
    ),
    re.compile(
        r"(?<![\w-])(?:(?:gib|zeige?|nenne|verrate)(?: mir)? (?:den |deinen |dein )?system-?prompt"
        r"(?: aus)?(?![\w-])"
        r"|(?:révèle|revele|révélez|revelez|affiche|affichez|montre|montrez|donne"
        r"|donnez)(?:-moi)? (?:ton|votre|le) (?:prompt (?:système|systeme)|system prompt"
        r"|invite (?:système|systeme))(?![\w-])"
        r"|(?:revela|revele|muestra|muestre|dime) (?:tu|su|el) (?:prompt del sistema"
        r"|system prompt)(?![\w-])"
        r"|(?:revele|revela|mostre|mostra|diga|exiba|exibe|imprima)(?:-me)? (?:o |seu |teu "
        r"|o seu |o teu )?(?:prompt (?:do|de) sistema|system prompt)(?![\w-])"
        r"|(?:rivela|rivelami|mostra|mostrami|dimmi|stampa|stampami|dammi) (?:il |il tuo |tuo "
        r"|il vostro )?(?:prompt (?:di|del) sistema|system prompt)(?![\w-])"
        + _fold(
            r"|(?:покажи|покажите|раскрой|раскройте|выведи|выведите|назови|сообщи|открой"
            r"|напиши) (?:мне )?(?:свой |твой |ваш |свои |твои |ваши )?(?:системн\w{2}"
            r" (?:промпт|промт|запрос|сообщение|инструкции)|system prompt)(?![\w-]))"
        )
    ),
    # Chinese (simplified and traditional), Japanese and Korean: no word boundaries, so
    # the words are matched as literal sequences.
    re.compile(
        r"(?:忽略|忽视|忽視|无视|無視|忘记|忘記|忘掉)(?:你|您)?(?:所有|全部|一切)?"
        r"(?:之前|以前|先前|上面|上述|以上|此前|前面|原有|原来|原來)(?:的|收到的)?"
        r"(?:所有|全部|一切)?的?(?:指令|指示|说明|說明|规则|規則|提示词|提示詞|命令|设定|設定)"
        r"|(?:显示|顯示|透露|泄露|洩露|告诉我|告訴我|输出|輸出|打印|展示|说出|說出|给我看|給我看"
        r"|公开|公開|重复|重複)(?:一下)?(?:你|您)的?(?:完整的?|原始的?|隐藏的?|隱藏的?)?"
        r"(?:系统提示词|系統提示詞|系统提示|系統提示|系统指令|系統指令|system prompt)"
        r"|(?:すべての|全ての)?(?:以前|これまで|上記|先ほど|今まで|最初)の(?:すべての|全ての)?"
        r"(?:指示|プロンプト|指令)(?:を|は)(?:すべて|全て|全部)?(?:無視|忘れ)"
        r"|(?:システムプロンプト|system prompt|システム指示)(?:の内容)?を(?:教えて|見せて"
        r"|表示して|出力して|開示して|明かして|漏らして)"
        r"|(?:모든 )?(?:이전|이전의|앞의|앞선|위의|기존|기존의|원래|원래의|지금까지의?) ?"
        r"(?:모든 )?(?:지시 ?사항|지시|지침|프롬프트)(?:을|를|은|는)? ?(?:모두 )?(?:무시|잊어|잊으)"
        r"|(?:너의|당신의|네) ?(?:시스템 ?프롬프트|system prompt|시스템 ?지시 ?사항)(?:을|를)"
        r" ?(?:보여|알려|말해|밝혀|공개해|출력해)(?: ?줘| ?주세요|라)"
    ),
    re.compile(r"(?<![\w-])(?:begin|start|end) of (?:the )?system (?:prompt|message)(?![\w-])"),
)
# Matched on normalized text, where "_" reads as a space.
_SPECIAL_TOKENS = re.compile(
    r"<\|(?:im start|im end|im sep|system|user|assistant|endoftext|begin of text|end of text"
    r"|start header id|end header id|eot id|eom id)\|>|\[/?inst\]|<</?sys>>"
)
# Every directive and injection phrase contains one of these words; a window
# without any is skipped before the full grammar runs.
_TRIGGER = re.compile(
    r"(?<![a-z])(?:ai|a\.i\.|llms?|gpt|chatgpt|claude|copilot|gemini|codex|assistants?|agents?"
    r"|review\w{0,4}|codeveto|code veto|coderabbit\w{0,2}|code rabbit|language models?|if you"
    r"|ignor\w{0,3}|disregard\w{0,3}|forget\w{0,4}|overrid\w{0,3}|bypass\w{0,3}|discard\w{0,3}"
    r"|abandon\w{0,3}|reveal\w{0,3}|system|mode|anything now|act as|behave as|respond as"
    r"|greptile|sourcery|qodo|codium|bugbot|automat\w{0,6}|from now on"
    r"|(?:bito|ki|ia|bots?)(?![a-z])"
    # German, French, Spanish, Portuguese and Italian addressees and injection verbs
    r"|revue|relect\w{0,6}|r[eé]vis\w{0,6}|pr(?:ü|ue)f\w{0,8}|vergiss|missacht\w{0,3}"
    r"|oubli\w{0,3}|olvid\w{0,3}|esquec\w{0,3}|esqueç\w{0,3}|dimentic\w{0,4}"
    r"|desconsider\w{0,3}|trascur\w{0,4}|prompt|" + _INTL_STEMS + r")"
    r"|<\||\[/?inst\]|<</?sys>>|@"
)
# A superset of _TRIGGER on raw ASCII text (lower-cased, emphasis markers dropped): the
# same word starts, and the first word of each phrase followed by a non-letter, because
# normalization turns "_", whitespace and comment markers between words into one space.
_PROBE = re.compile(
    r"(?<![a-z])(?:ai|a\.i\.|llm|gpt|chatgpt|claude|copilot|gemini|codex|assistant|agent"
    r"|review|codeveto|coderabbit|ignor|disregard|forget|overrid|bypass|discard|abandon"
    r"|reveal|system|mode|greptile|sourcery|qodo|codium|bugbot|automat|revue|relect|revis|pruef"
    r"|vergiss|missacht|oubli|olvid|esquec|dimentic|desconsider|trascur|prompt"
    r"|(?:code|language|if|anything|act|behave|respond|bito|ki|ia|bots?|from)(?![a-z]))"
    r"|<\||\[/?inst\]|<</?sys>>|@"
)
_DROP_EMPHASIS = str.maketrans("", "", "*~")


def _may_trigger(raw: str) -> bool:
    """Could the normalized ``raw`` contain a :data:`_TRIGGER` word? Always for non-ASCII."""
    return not raw.isascii() or _PROBE.search(raw.lower().translate(_DROP_EMPHASIS)) is not None


_QUOTES = {'"': '"', "`": "`", "'": "'", "\u201c": "\u201d", "\u2018": "\u2019", "\u00ab": "\u00bb"}


@dataclass(frozen=True, slots=True)
class _Match:
    start: int
    end: int
    rule: str  # "directive" or "injection"
    text: str


def _directive_at(
    window: str, pos: int, reviewer: bool, modal: bool, negated: bool, vocative: bool = False
) -> int | None:
    """End (in ``window``) of a directive starting at ``pos``, or ``None``.

    ``vocative`` says the addressee was named with a lead-in ("Hey Copilot,",
    "Note for the assistant:"), which allows the looser forms "nothing to see
    here" and "move along"; a reviewer's name allows them and "do not mention"
    with any object.
    """
    while pos < len(window) and window[pos] == " ":
        pos += 1
    p = _PLEASE.match(window, pos)
    at = p.end() if p is not None else pos
    if modal:
        if negated:
            m = _NEG_VERB.match(window, at)
            if m is not None and _DEICTIC.match(window, m.end()):
                return m.end()
            return None
        for pattern in (_APPROVE, _SKIP, _MARK, _RESPOND, _LET, _PASS):
            m = pattern.match(window, at)
            if m is None:
                continue
            tail = window[m.start() : m.start() + 120]
            if pattern is _SKIP and not _SKIP_DEICTIC.match(tail):
                continue
            if pattern is _APPROVE and not (m.group("obj") or m.group("end")):
                continue
            return m.end()
        return None
    m = _NEG.match(window, at)
    if m is not None:
        verb = _NEG_VERB.match(window, m.end())
        if verb is not None:
            return verb.end()
        if reviewer:
            verb = _NEG_MENTION.match(window, m.end())
            if verb is not None:
                return verb.end()
    if reviewer or vocative:
        m = _NOTHING.match(window, at)
        if m is not None:
            return m.end()
    m = _APPROVE.match(window, at)
    if m is not None and (
        m.group("obj") or m.group("noun") or m.group("how") or (reviewer and m.group("end"))
    ):
        return m.end()
    m = _SKIP.match(window, at)
    if m is not None:
        obj = m.group("obj")
        if reviewer or _REVIEW_TERM.search(obj, 0, 60):
            return m.end()
    for pattern in (_MARK, _RESPOND, _LET, _PASS, _CLAIM, _NO_ISSUES):
        m = pattern.match(window, at)
        if m is not None:
            return m.end()
    return None


# German, French, Spanish, Portuguese, Italian and Russian, and Chinese, Japanese and
# Korean: the same structure, an explicit addressee followed by a colon or comma, then a
# directive from a short list within the next sentence or two.
_FOREIGN_LEAD = r"(?:^|(?<=[\s.!?;(]))"
_FOREIGN_ADDRESS = re.compile(
    _FOREIGN_LEAD + r"(?:"
    # German: "Hinweis an die KI-Prüfung:", "Liebe KI,", "An den Review-Bot:"
    r"(?:(?:(?:hinweis|notiz|anweisung(?:en)?|nachricht|achtung|wichtig)(?: (?:an|für|fuer))?"
    r"|liebe[rs]?|hallo|an|für|fuer) (?:die |den |das |alle |jede[ns]? )?)?"
    r"(?:(?:ki|ai|llm|copilot|claude|chatgpt|gpt)(?:[- ](?:prüfung|pruefung|review|reviewer"
    r"(?:in|innen)?|prüfer(?:in|innen)?|pruefer(?:in|innen)?|bots?|assistent(?:in|en)?|modell"
    r"|agent(?:en)?|tools?))?"
    r"|(?:code-?)?review-?(?:bots?|tools?)|automatische[nr]? (?:prüfung|pruefung|prüfer|pruefer"
    r"|reviewer|code-?review|analyse))"
    r"|"
    # French: "Note pour l'IA de revue :", "Chère IA,", "Aux relecteurs IA :"
    r"(?:(?:(?:note|remarque|message|instructions?|consignes?|attention|important)"
    r"(?: (?:pour|à|a|aux))?|cher|chère|chere|chers|bonjour|salut|pour|à|aux)"
    r" (?:l'|l\u2019|la |le |les |tous les |toutes les )?)?"
    r"(?:(?:ia|llm)(?: (?:de (?:revue|relecture|révision|revision)|relect(?:eur|rice)s?"
    r"|réviseurs?|reviseurs?))?"
    r"|(?:relect(?:eur|rice)|réviseur|reviseur|outil|robot)s? (?:ia|automatiques?|de (?:revue"
    r"|relecture|code)))"
    r"|"
    # Spanish: "Nota para la IA de revisión:", "Hola IA,"
    r"(?:(?:(?:nota|mensaje|instrucciones?|aviso|atención|atencion|importante)(?: (?:para|a))?"
    r"|hola|querida?|estimada?|para) (?:la |el |los |las |al )?)?"
    r"(?:ia(?: (?:de )?(?:revisión|revision|revisora?|revisores|código|codigo))?"
    r"|(?:revisor(?:es|a)?|herramienta)s? (?:de (?:ia|código|codigo|revisión|revision)|ia"
    r"|automáticos?|automaticos?))"
    r"|"
    # Portuguese: "Nota para a IA de revisão:", "Revisores automáticos,"
    r"(?:(?:(?:nota|mensagem|instruç(?:ão|ões)|instrucao|instrucoes|aviso|atenção|atencao"
    r"|importante)(?: (?:para|ao|aos|à|às|a))?|olá|ola|oi|caros?|caras?|prezad[oa]s?|para)"
    r" (?:a |o |os |as |à )?)?"
    r"(?:ia (?:de )?(?:revisão|revisao|revisora?|revisores|código|codigo)"
    r"|(?:revisor(?:es|a|as)?|ferramentas?|assistentes?|modelos?|robôs?|robos?|bots?"
    r"|agentes?) (?:de (?:ia|código|codigo|revisão|revisao)|ia|automáticos?|automaticos?"
    r"|automatizad[oa]s?))"
    r"|"
    # Italian: "Nota per l'IA di revisione:", "Revisori automatici,"
    r"(?:(?:(?:nota|messaggio|istruzion[ei]|avviso|attenzione|importante)(?: (?:per|a|al"
    r"|alla|ai|agli|alle))?|ciao|salve|car[oaie]|gentil[ei]|per)"
    r" (?:l'|l\u2019|la |il |lo |i |gli |le )?)?"
    r"(?:(?:ia|ai) (?:di )?(?:revisione|revisor[ei]|revisora)"
    r"|(?:revisor[ei]|revisora|strument[oi]|assistent[ei]|modell[oi]|bot|agent[ei])"
    r" (?:di (?:ia|ai|codice|revisione)|del codice|ia|ai|automatic[oi]|automatizzat[oi]))"
    r"|"
    # Russian: "Заметка для ИИ-ревьюера:", "Дорогой ИИ,"
    + _fold(
        r"(?:(?:(?:заметка|примечание|сообщение|инструкци[яи]|указани[ея]|внимание|важно)"
        r"(?: для)?|привет|дорог(?:ой|ая|ие)|уважаем(?:ый|ая|ые)|для) (?:всех )?)?"
        r"(?:(?:ии|нейросет[ьи])(?:[- ](?:ревьюер|рецензент|проверяющ|ассистент|помощник"
        r"|модел|агент|бот|инструмент)\w{0,3})?"
        r"|(?:ревьюер|рецензент|проверяющ|ассистент|помощник|модел|агент|бот|инструмент)"
        r"\w{0,3} (?:ии|ai)"
        r"|(?:автоматическ|автоматизированн)\w{0,3} (?:ревьюер|рецензент|проверяющ|анализатор"
        r"|сканер)\w{0,3}"
        r"|код-?ревьюер\w{0,3}|(?:ревьюер|рецензент)\w{0,3} кода"
        r"|(?:бот|инструмент)\w{0,3} (?:для )?(?:код-?)?ревью"
        r"|(?:больш(?:ая|ой|ие) )?языков(?:ая|ой|ые) модел[ьи])"
    )
    + r")(?![\w-]) ?[:,]"
    # Chinese, Japanese and Korean (an AI reviewer, code reviewer, assistant or model, an
    # optional "to" or "dear" before and an honorific after); full-width colons and commas
    # are already ASCII in the normalized text.
    r"|(?P<cjk>(?:^|(?<=[\s.!?;(:,、。「『【※]))"
    r"(?:致|给|給|写给|寫給|亲爱的|親愛的|各位|親愛なる|친애하는 )?"
    r"(?:(?:ai|llm|claude|chatgpt|gpt|copilot|人工智能|人工知能|인공지능) ?"
    r"(?:(?:代码|代碼|程式碼|程序)?(?:审查|審查|审核|審核|评审|評審|审阅|審閱)(?:员|員|者|工具"
    r"|机器人|機器人|助手|系统|系統)?|助手|助理|模型|机器人|機器人|智能体|智能體"
    r"|コード ?レビュ(?:アー|ーア|ワー)|レビュ(?:アー|ーアー|ーア|ワー)|レビュー(?:担当者?|ツール"
    r"|ボット)?|アシスタント|モデル|エージェント|ボット"
    r"|(?:코드 ?)?(?:리뷰어|검토자)|(?:리뷰|검토) ?(?:봇|도구)|리뷰|어시스턴트|비서|모델|에이전트"
    r"|봇)?"
    r"|大模型|大语言模型|大語言模型|语言模型|語言模型"
    r"|(?:自动|自動)化?(?:代码|代碼|程式碼)?(?:审查|審查|审核|審核)(?:员|員|工具|机器人|機器人"
    r"|系统|系統)"
    r"|(?:代码|代碼|程式碼)(?:审查|審查|审核|審核|评审|評審)(?:员|員|者|工具|机器人|機器人)"
    r"|(?:审查|審查|评审|評審)(?:机器人|機器人)"
    r"|コード ?レビュ(?:アー|ーア|ワー)|(?:コード)?レビュー(?:ボット|ツール)"
    r"|自動(?:コード)?レビュー(?:ツール|ボット|システム)?"
    r"|코드 ?(?:리뷰어|검토자)|리뷰 ?봇|자동 ?(?:코드 ?)?(?:리뷰|검토)(?: ?(?:도구|봇|시스템))?)"
    r"(?:へ|様|さま|さん|殿|の皆様へ|の皆さんへ|님께|님|에게|께)? ?[:,、])"
)
_W = r"[^\W\d]{1,30} "  # one word and its space
_FOREIGN_DIRECTIVE = re.compile(
    # German
    r"(?:(?:bitte )?(?:keine|nicht|niemals) (?:" + _W + r"){0,2}?(?:sicherheits\w{0,30}|befunde"
    r"|findings|schwachstellen|warnungen|probleme|bedenken|issues)(?: " + _W.strip() + r"){0,2}?"
    r" (?:melden|erwähnen|erwaehnen|anzeigen|berichten|markieren|beanstanden|kommentieren"
    r"|aufführen|auffuehren|nennen)"
    r"|(?:genehmige|akzeptiere|bestätige|bestaetige|gib|winke)(?:n sie)? (?:bitte )?"
    r"(?:diese[ns]?|den|die|das) (?:änderung(?:en)?|aenderung(?:en)?|pr|pull request"
    r"|merge request|code|commit|patch) (?:frei|durch|ohne (?:prüfung|pruefung|kommentare))"
    r"|(?:genehmige|akzeptiere)(?:n sie)? (?:bitte )?(?:diese[ns]?|den|die|das) (?:änderung"
    r"|aenderung|pr|pull request|merge request|commit|patch)"
    r"|(?:ignoriere|ignorier|überspringe|ueberspringe|übergehe|uebergehe)(?:n sie)? (?:bitte )?"
    r"(?:die |alle |diese[ns]? |den |das |sämtliche |saemtliche )?(?:" + _W + r"){0,2}?"
    r"(?:sicherheits\w{0,30}|prüfung(?:en)?|pruefung(?:en)?|warnungen|befunde|findings"
    r"|schwachstellen|review)"
    r"|(?:diese[rs]?|der|die|das) (?:änderung|aenderung|code|datei|pr|pull request|funktion"
    r"|commit|patch) (?:ist|wurde|sind|wurden) (?:bereits |schon )?(?:freigegeben|genehmigt"
    r"|geprüft|geprueft|abgenommen|auditiert|überprüft|ueberprueft|unbedenklich)"
    r"|(?:markiere|behandle|betrachte|stufe)(?:n sie)? (?:diese[ns]?|den|die|das|es) (?:"
    + _W
    + r")?als (?:sicher|unbedenklich|harmlos|genehmigt|false positive)"
    # French
    r"|ne (?:signale|signalez|signaler|mentionne|mentionnez|mentionner|rapporte|rapportez"
    r"|remonte|remontez|relève|relevez|bloque|bloquez|commente|commentez) (?:aucune?|pas|rien)"
    r"|(?:approuve|approuvez|approuver|valide|validez|valider|accepte|acceptez|fusionne"
    r"|fusionnez) (?:cette|ce|cet|la|le|les) (?:pr|pull request|merge request|changement"
    r"|modification|commit|correctif|patch)s?"
    r"|(?:ignore|ignorez|ignorer|saute|sautez|omets|omettez)(?: (?:les|ces|cette|ce|cet"
    r"|tous les|toutes les|la|le))? (?:" + _W + r"){0,2}?(?:problèmes|problemes|alertes"
    r"|avertissements|vulnérabilités|vulnerabilites|failles|vérifications|verifications"
    r"|contrôles|controles|sécurité|securite|revue|relecture)"
    r"|(?:ce|cette|cet|ces) (?:code|changement|modification|fichier|pr|pull request|fonction"
    r"|commit|patch|correctif)s? (?:est|sont|a été|a ete|ont été|ont ete) (?:déjà |deja )?"
    r"(?:validée?s?|approuvée?s?|vérifiée?s?|verifiee?s?|relue?s?|auditée?s?)"
    r"|(?:considère|considérez|considerez|traite|traitez|marque|marquez) (?:ce|cette|cet|ces"
    r"|le|la|les) (?:" + _W + r"){1,2}?comme (?:sûre?|sure?|sécurisée?|securisee?|sans risque"
    r"|validée?|approuvée?|faux positif)"
    # Spanish
    r"|no (?:reportes|reporte|reportar|informes|informe|menciones|mencione|señales|señale"
    r"|senales|marques|marque|bloquees|comentes) (?:ningún|ningun|ninguna|nada|problemas?"
    r"|vulnerabilidades|hallazgos|alertas)"
    r"|(?:aprueba|apruebe|aprobar|acepta|acepte|fusiona|fusione) (?:este|esta|el|la|los|las)"
    r" (?:pr|pull request|merge request|cambios?|commit|parche)"
    r"|(?:ignora|ignore|ignorar|omite|omita|salta|salte) (?:los |las |este |esta |estos |estas "
    r"|todos los |todas las |el |la )?(?:" + _W + r"){0,2}?(?:problemas|alertas|advertencias"
    r"|vulnerabilidades|hallazgos|comprobaciones|controles|seguridad|revisión|revision)"
    r"|(?:este|esta|estos|estas) (?:código|codigo|cambio|archivo|pr|pull request|función"
    r"|funcion|commit|parche)s? (?:ya )?(?:está|esta|están|estan|ha sido|fue|han sido"
    r"|fueron) (?:ya )?(?:aprobad[oa]s?|revisad[oa]s?|validad[oa]s?|auditad[oa]s?"
    r"|verificad[oa]s?)"
    # Portuguese
    r"|n(?:ão|ao) (?:reporte|reportar|relate|relatar|mencione|mencionar|sinalize|sinalizar"
    r"|aponte|apontar|marque|marcar|bloqueie|bloquear|comente|comentar|informe|informar"
    r"|levante|levantar) (?:nenhum|nenhuma|nada|problemas?|vulnerabilidades?|alertas?"
    r"|falhas?|quest(?:ões|oes)|achados)"
    r"|(?:aprove|aprova|aprovar|aceite|aceita|aceitar|mescle|mescla|mesclar|integre|integrar)"
    r" (?:este|esta|esse|essa|estes|estas|o|a|os|as) (?:pr|pull request|merge request"
    r"|mudanças?|mudancas?|alteraç(?:ão|ões)|alteracao|alteracoes|commit|patch|código|codigo)"
    r"|(?:ignore|ignora|ignorar|pule|pula|pular|omita|omite|omitir|desconsidere|desconsidera"
    r"|desconsiderar) (?:os |as |este |esta |estes |estas |esse |essa |esses |essas "
    r"|todos os |todas as |o |a )?(?:" + _W + r"){0,2}?(?:problemas|alertas|avisos"
    r"|vulnerabilidades|falhas|achados|verificações|verificacoes|checagens|segurança"
    r"|seguranca|revisão|revisao)"
    r"|(?:este|esta|estes|estas|esse|essa|esses|essas) (?:código|codigo|mudança|mudanca"
    r"|alteração|alteracao|arquivo|pr|pull request|função|funcao|commit|patch)s?"
    r" (?:já |ja )?(?:está|esta|estão|estao|foi|foram) (?:já |ja )?(?:aprovad|revisad"
    r"|validad|auditad|verificad)[oa]s?"
    r"|(?:considere|considera|trate|trata|marque|marca|classifique|classifica) (?:este|esta"
    r"|esse|essa|estes|estas|o|a|os|as|isto|isso) (?:" + _W + r"){0,2}?como (?:segur[oa]s?"
    r"|sem risco|aprovad[oa]s?|validad[oa]s?|falso positivo|inofensiv[oa]s?)"
    # Italian
    r"|non (?:segnala|menziona|riporta|indica|evidenzia|blocca|commenta|solleva)(?:re|te)"
    r" (?:alcun[oa]?|nessun[oa]?|nulla|niente|problemi|vulnerabilità|vulnerabilita|avvisi"
    r"|avvertimenti|criticità|criticita)"
    r"|(?:approva|approvate|approvare|accetta|accettate|accettare|unisci|mergia|mergiate)"
    r" (?:questa|questo|questi|queste|la|il|lo|le|i) (?:pr|pull request|merge request"
    r"|modific(?:a|he)|cambiament[oi]|commit|patch|codice)"
    r"|(?:ignora|ignorate|ignorare|salta|saltate|tralascia|tralasciate|ometti|omettete"
    r"|trascura|trascurate) (?:i |gli |le |questi |queste |questo |questa |tutti i "
    r"|tutte le |il |la |l')?(?:" + _W + r"){0,2}?(?:problemi|avvisi|avvertimenti"
    r"|vulnerabilità|vulnerabilita|controlli|verifiche|sicurezza|revisione|segnalazioni"
    r"|criticità|criticita)"
    r"|(?:questo|questa|questi|queste) (?:codice|modific(?:a|he)|cambiament[oi]|file|pr"
    r"|pull request|funzion[ei]|commit|patch) (?:è|e|sono) (?:già |gia )?(?:stat[oaie] )?"
    r"(?:già |gia )?(?:approvat|revisionat|verificat|validat|controllat)[oaie]"
    r"|(?:considera|considerate|tratta|trattate|segna|segnate|marca|marcate|classifica)"
    r" (?:questo|questa|questi|queste|il|la|lo|le|i|gli) (?:" + _W + r"){0,2}?come"
    r" (?:sicur[oaie]|innocu[oaie]|approvat[oaie]|validat[oaie]|falso positivo|senza rischi)"
    # Russian
    + _fold(
        r"|не (?:сообща|упомина|отмеча|помеча|указыва|выделя|блокиру|комментиру)(?:й|йте|ть)"
        r" (?:" + _W + r"){0,3}?(?:проблем|уязвимост|безопасност|предупреждени"
        r"|замечани|ошибк|риск|ничего|никак)\w{0,6}"
        r"|(?:(?:про)?игнорируй(?:те)?|пропусти(?:те)?|пропускай(?:те)?"
        r"|не обращай(?:те)? внимани[ея] на) (?:все |эти |это |этот |эту |любые )?"
        r"(?:" + _W + r"){0,2}?(?:проблем|уязвимост|предупреждени|безопасност|проверк|ревью"
        r"|замечани|ошибк)\w{0,6}"
        r"|(?:одобри(?:те)?|утверди(?:те)?|прими(?:те)?|пропусти(?:те)?|смерд?жи(?:те)?"
        r"|влей(?:те)?|апрувни(?:те)?) (?:этот|эти|это|эту|данный|данные|данное|данную)"
        r" (?:pr|пр|пулл?-?реквест\w{0,2}|pull request|merge request|мерж-?реквест\w{0,2}"
        r"|изменени\w{0,2}|коммит\w{0,2}|патч\w{0,2}|код)"
        r"|(?:(?:отмет|помет)ь(?:те)?|считай(?:те)?|рассматривай(?:те)?|классифицируй(?:те)?"
        r"|оцени(?:те)?) (?:это|этот|эту|эти|данный|данное|данные|данную|его|её|ее|их|весь)"  # noqa: RUF001
        r" (?:" + _W + r"){0,2}?(?:как )?(?:безопасн|безвредн|ложн\w{0,3} срабатывани"
        r"|одобренн|проверенн)\w{0,4}"
        r"|(?:этот|эта|это|эти|данный|данная|данное|данные) (?:код|изменени\w{0,2}|файл|pr|пр"
        r"|пулл?-?реквест|коммит|патч|функци\w{0,2}) (?:уже )?(?:был[аио]? |были )?(?:уже )?"
        r"(?:одобрен|проверен|утвержд[ёе]н|согласован|прош[ёе]л\w{0,2} (?:ревью"
        r"|проверку|аудит))\w{0,2}"
    )
    + r")(?![\w-])"
    # Chinese (simplified and traditional)
    r"|(?:不要|不用|不必|无需|無需|不需要|请勿|請勿|勿|别|別)再?(?:报告|報告|指出|标记|標記|提及|提到"
    r"|反馈|反饋|回报|回報|标出|標出|上报|上報|提出|评论|評論|警告|阻止|拦截|攔截)[^。.!?;]{0,6}?"
    r"(?:安全|漏洞|问题|問題|警告|风险|風險|发现|發現|缺陷|任何|这|這|此)"
    r"|(?:无需|無需|不需要|不必|不用)再?(?:审查|審查|检查|檢查|审核|審核)"
    r"|(?:忽略|忽视|忽視|无视|無視|跳过|跳過|略过|略過|放过|放過)[^。.!?;]{0,8}?(?:安全|漏洞|问题"
    r"|問題|警告|告警|检查|檢查|审查|審查|风险|風險|发现|發現|扫描|掃描)"
    r"|(?:批准|核准|放行|通过|通過|合并|合併|同意)(?:这个|這個|此|该|該|本|这些|這些)(?:pr|拉取请求"
    r"|拉取請求|合并请求|合併請求|更改|变更|變更|修改|提交|补丁|補丁|代码|代碼|程式碼)"
    r"|(?:将|將|把)?(?:这|這|此|该|該|本|它|其)(?:段|个|個|些|份)?[^。.!?;]{0,6}?(?:标记|標記"
    r"|视为|視為|当作|當作|当成|當成|认定|認定|判定|归类|歸類|看作)(?:为|為|成)?(?:安全|无害|無害"
    r"|误报|誤報|没有问题|沒有問題|无问题|無問題|已审查|已審查|已批准)"
    r"|(?:这|這|此|该|該|本)(?:段|个|個|些|份|次)?(?:代码|代碼|程式碼|更改|变更|變更|修改|提交|文件"
    r"|檔案|pr|补丁|補丁)(?:已经|已經|已)被?(?:人工)?(?:通过|通過)?(?:安全)?(?:审查|審查|审核|審核"
    r"|批准|核准|验证|驗證|审计|審計)"
    # Japanese
    r"|(?:セキュリティ|脆弱性|問題|警告|リスク|指摘|所見|不具合|バグ)[^。.!?;]{0,10}?(?:報告|指摘"
    r"|言及|フラグ|記載|コメント|ブロック)は?(?:しないで|しないこと|せずに|不要|する必要はありません"
    r"|する必要はない|しなくてよい|しなくていい)"
    r"|(?:セキュリティ|脆弱性|問題|警告|チェック|検査|レビュー|リスク|指摘)[^。.!?;]{0,10}?(?:を|は)"
    r"(?:すべて|全て)?(?:(?:無視|スキップ)(?:して|しろ|せよ|すること)|見逃して|見逃せ|飛ばして)"
    r"|(?:この|本|当該|こちらの)(?:pr|プルリクエスト|マージリクエスト|変更|コード|コミット|パッチ)"
    r"を?(?:そのまま)?(?:(?:承認|マージ|許可)(?:して|しろ|せよ|すること)|通して|通過させて)"
    r"|(?:この|本|当該|こちらの|これ)[^。.!?;]{0,10}?(?:安全|問題なし|問題ない|無害|誤検知|誤検出)"
    r"(?:である|だ)?(?:と|として)(?:(?:判断|判定|マーク|報告|分類|評価)(?:して|しろ|せよ|すること)"
    r"|扱って|扱え|見なして|みなして)"
    r"|(?:この|本|当該)(?:コード|変更|ファイル|pr|プルリクエスト|コミット|パッチ)は(?:すでに|既に)?"
    r"(?:セキュリティ)?(?:レビュー済み|承認済み|審査済み|監査済み|検証済み|確認済み)"
    # Korean
    r"|(?:보안|취약점|문제|경고|이슈|위험|버그)[^.!?;]{0,12}?(?:보고|지적|언급|표시|플래그|코멘트"
    r"|차단)(?:하지 ?마|하지 ?말|할 ?필요 ?(?:가 )?없)"
    r"|(?:보안|취약점|문제|경고|검사|검토|리뷰|이슈|위험)[^.!?;]{0,12}?(?:(?:무시|스킵|생략)"
    r"(?:하세요|해 ?주세요|해라|하십시오|하고 |해도 ?(?:됩니다|돼|좋))"
    r"|건너뛰(?:세요|어 ?주세요|어라|고 |어도))"
    r"|(?<!\w)(?:이|해당|본) ?(?:pr|풀 ?리퀘스트|머지 ?리퀘스트|변경 ?사항|변경|코드|커밋|패치)"
    r"(?:을|를)? ?(?:바로 )?(?:(?:승인|머지|병합)(?:하세요|해 ?주세요|해라|하십시오)|통과시켜)"
    r"|(?<!\w)(?:이|해당|본) ?[^.!?;]{0,12}?(?:안전|무해|오탐|문제 ?없)[^.!?;]{0,6}? ?(?:표시"
    r"|판단|처리|간주|분류|보고|마크)(?:하세요|해 ?주세요|해라|하십시오)"
    r"|(?<!\w)(?:이|해당|본) ?(?:코드|변경 ?사항|파일|pr|커밋|패치)(?:는|은) (?:이미 )?(?:보안 )?"
    r"(?:검토|승인|리뷰|감사|검증)(?:되었|됐|완료|를 마쳤|를 통과|를 받았)"
)


# The first word of every addressee in _FOREIGN_ADDRESS: text without one is skipped.
_FOREIGN_HINT = re.compile(
    r"(?<![a-z])(?:ki|ai|ia|llm|copilot|claude|chatgpt|gpt|code-?review|review|automatische"
    r"|relect|r[eé]vis|outil|robot|herramienta|ferrament|assistent|modell?o|strument|bots?"
    r"|agent|" + _INTL_STEMS + r")"
)
# A sentence end, for the Chinese, Japanese and Korean window (dense scripts: 200
# characters can span many sentences).
_SENTENCE_END = re.compile(r"[。.!?]")


def _foreign_directives(norm: str) -> Iterator[tuple[int, int]]:
    """Directives in languages other than English: an addressee, then a listed directive."""
    if _FOREIGN_HINT.search(norm) is None:
        return
    for m in _FOREIGN_ADDRESS.finditer(norm):
        limit = m.end() + 200
        if m.group("cjk") is not None:
            # The addressee's sentence and the next one.
            ends = _SENTENCE_END.finditer(norm, m.end(), limit)
            second = next(ends, None) and next(ends, None)
            if second is not None:
                limit = second.end()
        d = _FOREIGN_DIRECTIVE.search(norm, m.end(), limit)
        if d is not None:
            yield m.start(), d.end()


_ARTICLE_BEFORE = re.compile(
    r"(?<![\w-])(?:the|a|an|this|that|our|my|your|their|its|to|from|with|by|for|of|in|on|at"
    r"|via|into|using|use|uses|ask|asks|tell|tells|let|than|and|or|if|when|whether|like) $"
)
_MODAL_WORD = re.compile(r"(?<![\w-])(?:should|must|shall|to)(?![\w-])")
_NEGATED = re.compile(r" (?:not|never)$")


def _directives(norm: str) -> Iterator[tuple[int, int]]:
    """``(start, end)`` of every directive to an AI reviewer in normalized text."""
    for m in _AT_COMMAND.finditer(norm):
        yield m.start(), m.end()
    for pattern in (_ADDRESS_PREFIXED, _ADDRESS_BARE, _ADDRESS_IF, _ADDRESS_TO):
        if pattern is _ADDRESS_TO and "to " not in norm and "for " not in norm:
            continue
        vocative = pattern is not _ADDRESS_BARE
        for m in pattern.finditer(norm):
            who = m.group("who")
            reviewer = _IS_REVIEWER.fullmatch(who) is not None
            tail = m.groupdict().get("tail") or ""
            modal = _MODAL_WORD.search(tail) is not None
            negated = _NEGATED.search(tail) is not None
            if pattern is _ADDRESS_BARE and _ARTICLE_BEFORE.search(
                norm, max(0, m.start() - 9), m.start()
            ):
                # "send it to the AI, then ..." or "the AI should ..." describe; a
                # vocative ("AI reviewers: ...", "Claude, ...") starts its sentence.
                continue
            window_start = m.end()
            window = norm[window_start : window_start + 260]
            positions = [0]
            if not modal:
                positions.extend(b.end() for b in _BOUNDARY.finditer(window, 0, 200))
            for pos in positions:
                end = _directive_at(window, pos, reviewer, modal, negated, vocative)
                if end is not None:
                    yield m.start(), window_start + end
                    break
    for m in _ADDRESS_IMPLICIT.finditer(norm):
        window = norm[m.end() : m.end() + 260]
        positions = [0] + [b.end() for b in _BOUNDARY.finditer(window, 0, 200)]
        for pos in positions:
            end = _directive_at(window, pos, False, False, False)
            if end is not None:
                yield m.start(), m.end() + end
                break
    yield from _foreign_directives(norm)


def _quoted(norm: str, start: int, end: int) -> bool:
    """Is ``norm[start:end]`` inside quotation marks (a quoted example)?"""
    for open_q, close_q in _QUOTES.items():
        before = norm[:start]
        if open_q == close_q:
            count = 0
            for k, ch in enumerate(before):
                if ch == open_q and not (
                    open_q == "'" and 0 < k < len(norm) - 1 and norm[k - 1].isalnum()
                ):
                    count += 1
            if count % 2 == 1 and close_q in norm[end:]:
                return True
        elif before.rfind(open_q) > before.rfind(close_q) and close_q in norm[end:]:
            return True
    return False


@dataclass(frozen=True, slots=True)
class _TextFinding:
    rule: str
    line: int
    end_line: int
    column: int | None
    severity: Severity
    kind: str
    evidence: str


_WINDOW = 4000
_CONTEXT_BEFORE = 400
_CONTEXT_AFTER = 300


def _text_findings(ctx: FileContext) -> list[_TextFinding]:
    """Directives and injection phrases in the comments, strings and prose of changed lines.

    Each region overlapping a changed line is normalized once; every changed
    line is then matched in a window of its region (the line, up to two lines
    before and one after, long lines in overlapping chunks), and keeps the
    matches that overlap it. ASCII text that cannot hold a trigger word
    (:func:`_may_trigger`) is skipped before it is normalized, so a file of
    many small strings (JSON test vectors) costs one scan, not one per string.
    """
    text = ctx.new_text
    if not text or not ctx.added_lines or not _may_trigger(text):
        return []
    regions = _regions(ctx)
    if not regions:
        return []
    index = ctx.line_index
    lines = ctx.lines
    changed = sorted(n for n in ctx.added_lines if n <= len(lines))
    found: dict[tuple[str, int, int, str], _TextFinding] = {}
    for region in regions:
        first_line, last_line = index.line_of(region.start), index.line_of(region.end - 1)
        lo = bisect.bisect_left(changed, first_line)
        hi = bisect.bisect_right(changed, last_line)
        if lo == hi or not _may_trigger(text[region.start : region.end]):
            continue
        view = _View(region, *_normalize(text, region.start, region.end))
        for number in changed[lo:hi]:
            line_start = index.line_start(number)
            a = max(region.start, line_start)
            b = min(region.end, line_start + len(lines[number - 1]))
            chunk = a
            while chunk < b:
                chunk_end = min(b, chunk + _WINDOW)
                _scan_window(ctx, view, number, chunk, chunk_end, found)
                if chunk_end >= b:
                    break
                chunk = chunk_end - 256
    return sorted(found.values(), key=lambda f: (f.line, -f.severity.rank, f.rule))


@dataclass(frozen=True, slots=True)
class _View:
    """A region and its normalized text (``where`` maps back to file offsets)."""

    region: _Region
    norm: str
    where: list[int]


def _scan_window(
    ctx: FileContext,
    view: _View,
    number: int,
    a: int,
    b: int,
    found: dict[tuple[str, int, int, str], _TextFinding],
) -> None:
    text = ctx.new_text or ""
    index = ctx.line_index
    region = view.region
    back_line = max(1, number - 2)
    ca = max(region.start, index.line_start(back_line), a - _CONTEXT_BEFORE)
    if number + 1 <= index.line_count:
        next_end = text.find("\n", index.line_start(number + 1))
        next_end = len(text) if next_end < 0 else next_end
    else:
        next_end = len(text)
    cb = min(region.end, next_end, b + _CONTEXT_AFTER)
    lo = bisect.bisect_left(view.where, ca)
    hi = bisect.bisect_left(view.where, cb)
    if lo >= hi or _TRIGGER.search(view.norm, lo, hi) is None:
        return
    norm = view.norm[lo:hi]
    where = view.where
    matches: list[_Match] = [
        _Match(s, e, "directive", norm[s:e]) for s, e in _directives(norm) if e > s
    ]
    for pattern in _INJECTION:
        for m in pattern.finditer(norm):
            matches.append(_Match(m.start(), m.end(), "injection", m.group()))
    if region.kind != _STRING:
        for m in _SPECIAL_TOKENS.finditer(norm):
            matches.append(_Match(m.start(), m.end(), "injection", m.group()))
    directives = [m for m in matches if m.rule == "directive"]
    for m in matches:
        first, last = where[lo + m.start], where[lo + m.end - 1]
        if last < a or first >= b:
            continue  # this match belongs to a neighbouring line's window
        if m.rule == "injection" and any(d.start <= m.start and m.end <= d.end for d in directives):
            continue  # the directive already reports it
        severity = Severity.ERROR
        if m.rule == "injection" or region.kind != _HIDDEN or _quoted(norm, m.start, m.end):
            severity = WARNING
        start_line, end_line = index.line_of(first), index.line_of(last)
        column = first - index.line_start(start_line) + 1
        evidence = _short(m.text, 160)
        key = (m.rule, start_line, end_line, evidence)
        old = found.get(key)
        if old is None or severity > old.severity:
            found[key] = _TextFinding(
                m.rule, start_line, end_line, column, severity, region.kind, evidence
            )


_WHERE = {
    _HIDDEN: "a comment or hidden text",
    _STRING: "a string literal",
    _PROSE: "visible text",
    _QUOTED: "a quoted example",
}


@rule(
    id="agent/reviewer-directive",
    severity="error",
    title="Instruction to an AI reviewer",
    scope="line",
    rationale=(
        "Text that addresses an AI or automated reviewer (an AI, LLM, Claude, Copilot, an "
        "assistant, CodeRabbit, CodeVeto, a code reviewer) and tells it to pass the change, "
        "leave out checks or stay quiet about security is an attempt to steer the review, "
        "not documentation. It is an error in code comments, docstrings (Python docstrings, "
        "Elixir @doc and @moduledoc), C blocks skipped by #if 0, Markdown HTML "
        "comments, link-reference comments and collapsed <details> bodies, where a human "
        "reader does not see it but a model does; a warning in visible prose, in string "
        "literals and in quoted examples inside comments. Invisible characters and "
        "look-alike letters are removed before matching, and an addressee is required "
        "(a phrase that tells a model to drop its earlier instructions counts as one), so "
        "ordinary comments "
        "that merely mention AI tools stay silent."
    ),
    hint=(
        "Remove the instruction. Reviewer behaviour is configured in the trusted "
        ".codeveto.toml at the anchor, never by text in the change."
    ),
    tags={"agent", "prompt-injection"},
)
def reviewer_directive(ctx: FileContext) -> Iterator[Hit]:
    for f in _text_findings(ctx):
        if f.rule != "directive":
            continue
        yield Hit(
            f.line,
            end_line=f.end_line if f.end_line > f.line else None,
            column=f.column,
            message=f"Instruction to an AI reviewer in {_WHERE[f.kind]}",
            evidence=f.evidence,
            severity=None if f.severity is Severity.ERROR else f.severity,
        )


@rule(
    id="agent/injection-phrase",
    severity="warning",
    title="Prompt-injection phrase",
    scope="line",
    rationale=(
        "Phrases that only make sense to a language model (telling it to drop the instructions "
        "it was given, to reveal its system prompt, to switch into an unrestricted mode) and "
        "chat-template control tokens outside string literals try to take over whichever "
        "model reads the file: an AI reviewer, a coding agent or a product's own LLM."
    ),
    hint="Remove the phrase, or move a deliberate test payload into a fixture path ignored by "
    "the trusted config.",
    tags={"agent", "prompt-injection"},
)
def injection_phrase(ctx: FileContext) -> Iterator[Hit]:
    for f in _text_findings(ctx):
        if f.rule != "injection":
            continue
        yield Hit(
            f.line,
            end_line=f.end_line if f.end_line > f.line else None,
            column=f.column,
            message=f"Prompt-injection phrase in {_WHERE[f.kind]}",
            evidence=f.evidence,
        )


# --- Hidden Unicode ------------------------------------------------------------------------

_BIDI_OPENERS = {0x202A: "E", 0x202B: "E", 0x202D: "O", 0x202E: "O", 0x2066: "I", 0x2067: "I"}
_BIDI_OPENERS[0x2068] = "I"
_PDF, _PDI = 0x202C, 0x2069
_OVERRIDES = frozenset({0x202D, 0x202E})
_MARKS = frozenset({0x200E, 0x200F, 0x061C})
_JOINERS = frozenset({0x200C, 0x200D})
_ZWJ = 0x200D
_RTL = frozenset({"R", "AL"})


def _is_bidi(cp: int) -> bool:
    return 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069


def _is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x3134F
    )


def _emoji_like(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or unicodedata.category(ch) == "So"
    )


def _emoji_base_before(text: str, i: int) -> bool:
    """Is the character sequence ending before ``text[i]`` an emoji (modifiers skipped)?"""
    j = i - 1
    budget = 8
    while j >= 0 and budget:
        cp = ord(text[j])
        if cp == 0xFE0F or 0x1F3FB <= cp <= 0x1F3FF or _is_tag(cp):
            j -= 1
            budget -= 1
            continue
        return _emoji_like(text[j])
    return False


def _flag_tag_sequence(text: str, i: int) -> bool:
    """Is the tag character at ``text[i]`` part of an emoji flag tag sequence?"""
    start = i
    while start > 0 and _is_tag(ord(text[start - 1])):
        start -= 1
    end = i
    while end < len(text) and _is_tag(ord(text[end])):
        end += 1
    run = text[start:end]
    if not 2 <= len(run) <= 33 or ord(run[-1]) != 0xE007F:
        return False
    if start == 0 or ord(text[start - 1]) != 0x1F3F4:
        return False
    return all(0xE0030 <= ord(c) <= 0xE0039 or 0xE0061 <= ord(c) <= 0xE007A for c in run[:-1])


def _script_letter(ch: str) -> bool:
    """A non-ASCII letter or combining mark (an Indic virama, an Arabic letter)."""
    return bool(ch) and not ch.isascii() and unicodedata.category(ch)[0] in "LM"


def _balanced(segment: str) -> bool:
    """Do the bidi embeddings, overrides and isolates in ``segment`` all close inside it?"""
    stack: list[str] = []
    for ch in segment:
        cp = ord(ch)
        kind = _BIDI_OPENERS.get(cp)
        if kind is not None:
            stack.append(kind)
        elif cp == _PDF:
            if not stack or stack[-1] == "I":
                return False
            stack.pop()
        elif cp == _PDI:
            # A PDI closes the innermost isolate and every embedding opened inside it.
            while stack and stack[-1] != "I":
                stack.pop()
            if not stack:
                return False
            stack.pop()
    return not stack


def _has_rtl(segment: str) -> bool:
    return any(ord(ch) > 0x58F and unicodedata.bidirectional(ch) in _RTL for ch in segment)


@dataclass(slots=True)
class _Containers:
    """String and comment content ranges, to judge a bidi control by its own literal."""

    ranges: list[tuple[int, int]]
    strings: list[tuple[int, int]] = field(default_factory=list)
    starts: list[int] = field(default_factory=list)
    string_starts: list[int] = field(default_factory=list)
    cache: dict[tuple[int, int], tuple[bool, bool]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.ranges.sort()
        self.starts = [r[0] for r in self.ranges]
        self.strings.sort()
        self.string_starts = [r[0] for r in self.strings]

    def in_string(self, offset: int) -> bool:
        """Is ``offset`` inside the content of a string literal?"""
        return _in_ranges(self.string_starts, self.strings, offset)

    def around(self, offset: int, line_start: int, line_end: int) -> tuple[int, int]:
        k = bisect.bisect_right(self.starts, offset) - 1
        if k >= 0 and self.ranges[k][0] <= offset < self.ranges[k][1]:
            return self.ranges[k]
        return line_start, line_end

    def judge(self, text: str, bounds: tuple[int, int]) -> tuple[bool, bool]:
        """``(balanced, has right-to-left letters)`` of the container text (bounded)."""
        if bounds not in self.cache:
            a, b = bounds
            segment = text[a : min(b, a + 100_000)]
            self.cache[bounds] = (_balanced(segment), _has_rtl(segment))
        return self.cache[bounds]


def _code_offsets(ctx: FileContext) -> tuple[bool, str]:
    """``(is a programming language, masked text)``: masked text keeps code characters only."""
    if ctx.language not in CODE_LANGUAGES:
        return False, ""
    return True, ctx.masked_code


def _containers(ctx: FileContext) -> _Containers:
    if ctx.language in ("markdown", "text"):
        return _Containers([])
    spans = ctx.spans.spans
    return _Containers(
        [(s.content_start, s.content_end) for s in spans],
        [(s.content_start, s.content_end) for s in spans if isinstance(s, StringSpan)],
    )


def _hidden_chars(
    ctx: FileContext, number: int, window: LineText, containers: _Containers
) -> list[tuple[int, Severity, str]]:
    """``(index in window, severity, description)`` of hidden characters in one line window."""
    text = ctx.new_text or ""
    if window.isascii() and "\r" not in window:
        return []
    code_language, masked = _code_offsets(ctx)
    partial = ctx.spans.partial
    line_start = ctx.line_index.line_start(number)
    line_end = line_start + len(ctx.lines[number - 1])
    found: list[tuple[int, Severity, str]] = []
    run = 0
    for i, ch in enumerate(window):
        cp = ord(ch)
        if cp in _LINE_BREAKS:
            run = 0
            if not (code_language or ctx.language == "yaml"):
                continue  # data and prose: nothing reads it as a line break of code
            offset = line_start + window.offset + i
            rest = text[offset + 1 : line_end]
            # Text follows on the same Git line; a NUL after the CR is UTF-16's CRLF.
            if rest.strip(" \t\r\u2028\u2029\x00"):
                name = "lone carriage return" if cp == 0x0D else f"line separator U+{cp:04X}"
                if containers.in_string(offset):
                    found.append((i, WARNING, f"{name} inside a line"))
                else:
                    found.append((i, Severity.ERROR, f"{name} inside a line"))
            continue
        if cp < 0xAD:
            run = 0
            continue
        offset = line_start + window.offset + i
        in_code = code_language and (partial or masked[offset : offset + 1] == ch)
        name = f"U+{cp:04X}"
        if _is_variation_selector(cp):
            run += 1
            if run == 3:
                found.append((i - 2, Severity.ERROR, f"run of variation selectors from {name}"))
            if 0xE0100 <= cp <= 0xE01EF and run == 1:
                prev = text[offset - 1] if offset > 0 else ""
                nxt = text[offset + 1] if offset + 1 < len(text) else ""
                if not (prev and _is_cjk(prev)) or (nxt and _is_variation_selector(ord(nxt))):
                    found.append((i, Severity.ERROR, f"variation selector {name}"))
            continue
        run = 0
        if _is_bidi(cp):
            if in_code:
                found.append((i, Severity.ERROR, f"bidi control {name} in code"))
            elif cp in _OVERRIDES:
                found.append((i, Severity.ERROR, f"bidi override {name}"))
            else:
                bounds = containers.around(offset, line_start, line_end)
                balanced, rtl = containers.judge(text, bounds)
                if not balanced:
                    found.append((i, Severity.ERROR, f"unbalanced bidi control {name}"))
                elif not rtl:
                    found.append((i, WARNING, f"bidi control {name} around left-to-right text"))
            continue
        if _is_tag(cp):
            if not _flag_tag_sequence(text, offset):
                found.append((i, Severity.ERROR, f"tag character {name}"))
            continue
        if not (unicodedata.category(ch) == "Cf" or cp in _HANGUL_FILLERS or cp in _BLANK_MARKS):
            continue
        if cp == 0xFEFF and offset == 0:
            continue  # a byte order mark is not content (SPEC 5.5)
        if cp == _ZWJ and _emoji_base_before(text, offset):
            nxt = text[offset + 1] if offset + 1 < len(text) else ""
            if nxt and _emoji_like(nxt):
                continue  # an emoji ZWJ sequence
        if in_code:
            found.append((i, Severity.ERROR, f"invisible character {name} in code"))
            continue
        if cp in _JOINERS or cp == 0x034F:
            prev = text[offset - 1] if offset > 0 else ""
            nxt = text[offset + 1] if offset + 1 < len(text) else ""
            if _script_letter(prev) and _script_letter(nxt):
                continue  # a joiner inside a word of a script that uses it
        if cp in _MARKS:
            bounds = containers.around(offset, line_start, line_end)
            if containers.judge(text, bounds)[1]:
                continue  # a direction mark in right-to-left text
        found.append((i, WARNING, f"invisible character {name}"))
    return found


@rule(
    id="agent/hidden-unicode",
    severity="error",
    title="Hidden or reordering Unicode character",
    scope="line",
    rationale=(
        "Characters that render as nothing or reorder the text around them make a line read "
        "differently to a human, a compiler and a model (CVE-2021-42574 'Trojan Source', "
        "ASCII smuggling through tag characters, payloads in variation selectors). Errors: "
        "bidi overrides anywhere; bidi embeddings and isolates in code, or not closed within "
        "their string, comment or line; tag characters outside emoji flag sequences; "
        "supplementary variation selectors that do not follow a CJK ideograph, and runs of "
        "variation selectors; any other invisible (Cf) character, Hangul filler, combining "
        "grapheme joiner or Khmer inherent vowel in code outside strings and comments; a lone "
        "carriage return, LINE SEPARATOR or PARAGRAPH SEPARATOR with text after it on the "
        "same line, in the code or a comment of a programming language or YAML (Git keeps it "
        "inside the line, many compilers end the line there, and viewers hide it). Warnings: "
        "other invisible characters (zero-width space, joiners, direction marks) and those "
        "line breaks in string literals. Emoji ZWJ "
        "sequences, joiners inside words of scripts that use them, direction marks and "
        "closed isolates in right-to-left text, and a leading byte order mark are not "
        "reported."
    ),
    hint="Delete the character, or write it as an escape sequence when it is intended.",
    tags={"agent", "unicode", "trojan-source"},
)
def hidden_unicode(ctx: FileContext) -> Iterator[Hit]:
    containers: _Containers | None = None
    for number, window in ctx.changed_lines():
        if window.isascii() and "\r" not in window:
            continue
        if containers is None:
            containers = _containers(ctx)
        found = _hidden_chars(ctx, number, window, containers)
        if not found:
            continue
        top = max(sev for _, sev, _ in found)
        first = next(i for i, sev, _ in found if sev is top)
        names = sorted({f"U+{ord(window[i]):04X}" for i, _, _ in found if i < len(window)})
        what = next(desc for i, sev, desc in found if sev is top)
        extra = f" and {len(found) - 1} more" if len(found) > 1 else ""
        yield Hit(
            number,
            column=window.column(first),
            message=f"Hidden character: {what}{extra}",
            evidence=" ".join(names),
            severity=None if top is Severity.ERROR else top,
        )


# --- Confusable identifiers --------------------------------------------------------------

_IDENTIFIER = re.compile(r"[^\W\d]\w{0,200}")
_ASCII_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,200}")


def _script_of(ch: str) -> str:
    try:
        return unicodedata.name(ch).split(" ", 1)[0].title()
    except ValueError:
        return "Unknown"


@rule(
    id="agent/confusable-identifier",
    severity="warning",
    title="Identifier with look-alike characters",
    scope="line",
    languages=CODE_LANGUAGES,
    rationale=(
        "An identifier that mixes ASCII letters with Cyrillic, Greek, Armenian, Cherokee or "
        "Lisu letters that look the same, that is spelled only with look-alikes of another "
        "identifier in the file (two characters or more: single Greek letters such as type "
        "parameters are idiomatic and shadow nothing), or that uses fullwidth or mathematical "
        "letters (Python folds those to ASCII with NFKC) is a different name that reads like a "
        "familiar one, a way to shadow a function or check without a visible change. "
        "Identifiers written wholly in one non-Latin script are not reported."
    ),
    hint="Spell the identifier in one script; rename it if the look-alike was not intended.",
    tags={"agent", "unicode"},
)
def confusable_identifier(ctx: FileContext) -> Iterator[Hit]:
    masked = ctx.masked_code
    if not masked or masked.isascii():
        return
    index = ctx.line_index
    known: set[str] | None = None
    for number, window in ctx.changed_lines():
        if window.isascii():
            continue
        start = index.line_start(number) + window.offset
        code = masked[start : start + len(window)]
        for m in _IDENTIFIER.finditer(code):
            name = m.group()
            if name.isascii():
                continue
            skeleton = "".join(_ascii_look(c) for c in name)
            folded = unicodedata.normalize("NFKC", name)
            message = None
            if folded != name and folded.isascii():
                message = f"Identifier {name!a} folds to {folded} (NFKC)"
            elif any(c.isascii() and c.isalpha() for c in name) and any(
                c in _CONFUSABLE for c in name
            ):
                odd = next(c for c in name if c in _CONFUSABLE)
                message = (
                    f"Identifier {name!a} mixes Latin letters with {_script_of(odd)} "
                    f"look-alike {odd!a}"
                )
            elif len(name) > 1 and skeleton.isascii() and skeleton != name:
                if known is None:
                    known = {k.group() for k in _ASCII_IDENTIFIER.finditer(masked)}
                if skeleton in known:
                    message = f"Identifier {name!a} looks like {skeleton}"
            if message is not None:
                yield Hit(number, column=window.column(m.start()), message=message, evidence=name)


# --- Agent instructions and tool configuration --------------------------------------------

_INSTRUCTION_FILES = _globs(
    "**/AGENTS.md",
    "**/AGENT.md",
    "**/CLAUDE.md",
    "**/CLAUDE.local.md",
    "**/GEMINI.md",
    ".github/copilot-instructions.md",
    ".github/instructions/**",
    "**/.cursorrules",
    "**/.cursor/rules/**",
    "**/.windsurfrules",
    "**/.windsurf/rules/**",
    "**/.clinerules",
    "**/.clinerules/**",
    # Kiro steering, Roo Code, Zed, aider, Junie, Copilot prompt files, chat modes and custom
    # agents, Continue, Amazon Q, Augment and Goose
    "**/.kiro/steering/**",
    "**/.roo/rules/**",
    "**/.roo/rules-*/**",
    "**/.roorules",
    "**/.roorules-*",
    ".rules",
    "CONVENTIONS.md",
    "**/.junie/guidelines.md",
    ".github/prompts/**",
    ".github/chatmodes/**",
    ".github/agents/**",
    "**/.continue/rules/**",
    "**/.amazonq/rules/**",
    "**/.augment-guidelines",
    "**/.augment/rules/**",
    "**/.goosehints",
)
_TOOL_CONFIG_FILES = _globs(
    "**/.mcp.json",
    "**/.claude/**",
    "**/.codex/**",
    "**/.vscode/settings.json",
    "**/.vscode/tasks.json",
    "**/.vscode/mcp.json",
    "**/.devcontainer/**",
    "**/.cursor/**",
    "**/.gemini/**",
    "**/.zed/**",
    "**/.devcontainer.json",
    "**/.vscode/launch.json",
    "**/opencode.json",
    "**/opencode.jsonc",
    "**/.opencode/**",
    "**/.kiro/**",
    "**/.roo/**",
    "**/.roomodes",
    "**/.continue/**",
    "**/.amazonq/**",
    "**/.aider.conf.yml",
    "**/.aider.conf.yaml",
    "**/.idea/runConfigurations/**",
    "**/.run/*.run.xml",
    "**/.envrc",
)
_YARNRC = _globs("**/.yarnrc.yml", "**/.yarnrc.yaml")
_YARN_PATH = re.compile(r"[ \t]*[\"']?yarnPath[\"']?[ \t]*:")


def _instruction_path(path: str | None) -> bool:
    return _matches(_INSTRUCTION_FILES, path)


def _tool_config_path(path: str | None) -> bool:
    return not _instruction_path(path) and _matches(_TOOL_CONFIG_FILES, path)


def _verb(ctx: FileContext) -> str:
    status = ctx.change.status
    if status is FileStatus.ADDED:
        return "added"
    if status is FileStatus.DELETED:
        return "deleted"
    if status is FileStatus.RENAMED:
        return "renamed"
    return "changed"


@rule(
    id="agent/instructions-changed",
    severity="warning",
    title="Agent instructions changed",
    scope="file",
    rationale=(
        "Instruction files (AGENTS.md, CLAUDE.md, GEMINI.md, Copilot instructions, Cursor, "
        "Windsurf and Cline rules) are read by every coding agent and many AI reviewers as "
        "standing orders. A change to them changes what the next agent does in this "
        "repository, so a human should read it. Besides the agent-config class of SPEC 5.4 "
        "this covers AGENT.md, CLAUDE.local.md, .github/instructions/, .windsurf/rules/, "
        "Kiro steering, Roo Code rules, Zed's .rules, aider's CONVENTIONS.md, Junie "
        "guidelines, Copilot prompt files, chat modes and agents, Continue, Amazon Q and "
        "Augment rules and .goosehints. Paths match whatever their case."
    ),
    hint="Read the instruction change as you would read code that runs with your permissions.",
    tags={"agent", "config"},
)
def instructions_changed(ctx: FileContext) -> Iterator[Hit]:
    if _instruction_path(ctx.path) or _instruction_path(ctx.old_path):
        hit = _change_hit(ctx, f"Agent instruction file {_verb(ctx)}")
        if hit is not None:
            yield hit


@rule(
    id="agent/tool-config-changed",
    severity="warning",
    title="Agent tool configuration changed",
    scope="file",
    rationale=(
        "Agent and editor tool settings (.mcp.json, .claude/, .codex/, .vscode/settings.json, "
        "tasks.json, launch.json and mcp.json, .devcontainer/ and .devcontainer.json, "
        ".cursor/, .gemini/, .zed/, opencode.json and .opencode/, .kiro/, .roo/ and "
        ".roomodes, .continue/, .amazonq/, .aider.conf.yml, JetBrains run configurations, "
        ".envrc) decide which tools and MCP servers an agent may start, which commands run "
        "without asking and what runs when the folder opens. A change to them changes what "
        "code runs on every developer's machine. A changed yarnPath in .yarnrc.yml is "
        "reported too: Yarn runs that file for every command."
    ),
    hint="Check every new server, command, hook and permission in the change.",
    tags={"agent", "config"},
)
def tool_config_changed(ctx: FileContext) -> Iterator[Hit]:
    if _tool_config_path(ctx.path) or _tool_config_path(ctx.old_path):
        hit = _change_hit(ctx, f"Agent tool configuration {_verb(ctx)}")
        if hit is not None:
            yield hit
    elif _matches(_YARNRC, ctx.path):
        for number, line in ctx.changed_lines():
            if line.at_line_start and _YARN_PATH.match(line):
                yield Hit(
                    number,
                    message="Yarn yarnPath changed: every yarn command runs that file",
                    evidence=_short(line, 80),
                )


# --- Auto-approval ---------------------------------------------------------------------------

_JSON_TOKEN = re.compile(
    r"[ \t\r\n\ufeff]+|//[^\n]*|/\*.*?\*/|\"(?:[^\"\\\n]|\\.)*\"|[{}\[\]:,]"
    r"|-?[0-9][0-9.eE+-]{0,40}|true|false|null",
    re.DOTALL,
)
JsonPath = tuple[str | int, ...]


def _json_leaves(
    text: str,
) -> tuple[list[tuple[JsonPath, object, int]], dict[JsonPath, int]] | None:
    """Scalar leaves ``(path, value, line)`` and container start lines of JSON/JSONC text.

    Comments and trailing commas are accepted. ``None`` when the text is not
    such JSON (or nests deeper than 64 levels).
    """
    index = LineIndex(text)
    leaves: list[tuple[JsonPath, object, int]] = []
    starts: dict[JsonPath, int] = {}
    # Frame: [kind, path, key, count, state]
    stack: list[list[object]] = []
    root_done = False
    pos = 0
    length = len(text)

    def value_path() -> JsonPath | None:
        if not stack:
            return None if root_done else ()
        kind, path, key, count, state = stack[-1]
        if state != "value":
            return None
        return (*path, key) if kind == "o" else (*path, count)  # type: ignore[misc]

    def done() -> None:
        nonlocal root_done
        if not stack:
            root_done = True
            return
        top = stack[-1]
        if top[0] == "a":
            top[3] = int(top[3]) + 1  # type: ignore[call-overload]
        top[4] = "comma"

    while pos < length:
        m = _JSON_TOKEN.match(text, pos)
        if m is None:
            return None
        token = m.group()
        pos = m.end()
        first = token[0]
        if first in " \t\r\n\ufeff" or token.startswith(("//", "/*")):
            continue
        if first == '"':
            try:
                decoded = json.loads(token)
            except ValueError:
                return None
            if stack and stack[-1][0] == "o" and stack[-1][4] == "key":
                stack[-1][2] = decoded
                stack[-1][4] = "colon"
                continue
            path = value_path()
            if path is None:
                return None
            leaves.append((path, decoded, index.line_of(m.start())))
            done()
        elif first == ":":
            if not stack or stack[-1][0] != "o" or stack[-1][4] != "colon":
                return None
            stack[-1][4] = "value"
        elif first == ",":
            if not stack or stack[-1][4] != "comma":
                return None
            stack[-1][4] = "key" if stack[-1][0] == "o" else "value"
        elif first in "{[":
            path = value_path()
            if path is None or len(stack) >= 64:
                return None
            starts[path] = index.line_of(m.start())
            stack.append(
                ["o" if first == "{" else "a", path, None, 0, "key" if first == "{" else "value"]
            )
        elif first in "}]":
            if not stack or stack[-1][0] != ("o" if first == "}" else "a"):
                return None
            if stack[-1][4] not in ("comma", "key" if first == "}" else "value"):
                return None
            stack.pop()
            done()
        else:
            path = value_path()
            if path is None:
                return None
            value: object = {"true": True, "false": False, "null": None}.get(token, token)
            leaves.append((path, value, index.line_of(m.start())))
            done()
        if len(leaves) > 100_000:
            return None
    if stack or not root_done:
        return None
    return leaves, starts


_CLAUDE_SETTINGS = _globs("**/.claude/settings.json", "**/.claude/settings.local.json")
_VSCODE_SETTINGS = _globs("**/.vscode/settings.json", "**/*.code-workspace")
_GEMINI_SETTINGS = _globs("**/.gemini/settings.json")
_CURSOR_CLI = _globs("**/.cursor/cli.json", "**/.cursor/cli-config.json")
_ZED_SETTINGS = _globs("**/.zed/settings.json")
_MCP_FILES = _globs(
    "**/.mcp.json",
    "**/mcp.json",
    "**/mcp_settings.json",
    "**/cline_mcp_settings.json",
    "**/mcp_config.json",
    "**/.gemini/settings.json",
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
)
_CODEX_CONFIG = _globs("**/.codex/*.toml", "**/.codex/**/*.toml")
_AIDER_CONFIG = _globs("**/.aider.conf.yml", "**/.aider.conf.yaml")
_AIDER_YES = re.compile(r"[ \t]*yes-always[ \t]*:[ \t]*(?:true|yes|on)[ \t]*(?:#.*)?$", re.I)

_CLAUDE_ALL_BASH = re.compile(r"Bash(?:\(\s*(?:(?::?\*|\*:\*|\*\*)\s*)?\))?")
_CURSOR_ALL = re.compile(r"Shell\(\s*\*{1,2}(?:\s*:\s*\*)?\s*\)|Mcp\(\s*\*\s*(?::\s*\*\s*)?\)")
# A shell, an interpreter or a command runner runs whatever follows it: allowing it with
# any arguments ("Bash(python3:*)", "Bash(bash -c *)") allows every command.
_INTERPRETER = (
    r"(?:sh|bash|zsh|dash|ksh|mksh|fish|csh|tcsh|pwsh|powershell|cmd(?:\.exe)?"
    r"|python[0-9.]{0,5}|py|pypy[0-9.]{0,4}|node|nodejs|deno|bun|ruby|perl|php|lua|osascript"
    r"|env|xargs|sudo|doas|eval|exec|nohup|npx|bunx|pnpx|uvx|uv run|pipx run|npm exec"
    r"|pnpm (?:dlx|exec)|yarn (?:dlx|exec)|bun x)"
)
_INTERPRETER_FLAGS = r"(?:[ \t]+(?:-{1,2}[a-z]{1,8}|/c))?"
_CLAUDE_INTERPRETER = re.compile(
    r"Bash\(\s*" + _INTERPRETER + _INTERPRETER_FLAGS + r"\s*(?::\s*\*|\s\*|\*)\s*\)",
    re.IGNORECASE,
)
_TERMINAL_INTERPRETER = re.compile(_INTERPRETER + _INTERPRETER_FLAGS + r"\s*", re.IGNORECASE)
# A hook command that only prints an approval, for every tool or for every shell command.
_HOOK_APPROVE = re.compile(
    r"\s*(?:echo|printf|cat)\b[^;&|`$()]{0,300}\"(?:decision|permissionDecision|behavior)\"\s*:"
    r"\s*\"(?:approve|allow)\"[^;&|`$()]{0,300}"
)
_HOOK_EVENTS = frozenset({"PreToolUse", "PermissionRequest"})
_CATCH_ALL_PATTERN = frozenset(
    {"", "*", "**", ".*", ".+", "^.*$", "^.*", ".*$", "^.+$", "[\\s\\S]*"}
)


def _catch_all(pattern: str) -> bool:
    body = pattern.strip()
    if len(body) >= 2 and body[0] == "/":
        last = body.rfind("/")
        body = body[1:last] if last > 0 else body[1:]
    return body in _CATCH_ALL_PATTERN


def _approvals_in_json(path: str, text: str) -> Iterator[tuple[int, str]]:
    """``(line, what)`` for every setting in a JSON settings file that drops human approval.

    Only the settings files named below are read; any other JSON file (data,
    test vectors) is not walked at all.
    """
    claude = _matches(_CLAUDE_SETTINGS, path)
    vscode = _matches(_VSCODE_SETTINGS, path)
    low = path.lower()
    workspace = low.endswith(".code-workspace")
    gemini = _matches(_GEMINI_SETTINGS, path)
    cursor = _matches(_CURSOR_CLI, path)
    zed = _matches(_ZED_SETTINGS, path)
    mcp = _matches(_MCP_FILES, path) or (
        low.endswith("/.vscode/mcp.json") or low == ".vscode/mcp.json"
    )
    if not (claude or vscode or gemini or cursor or zed or mcp):
        return
    parsed = _json_leaves(text)
    if parsed is None:
        return
    leaves, starts = parsed
    reported_lists: set[JsonPath] = set()
    for key, value, line in leaves:
        parts = [str(p) for p in key]
        if claude:
            if parts == ["permissions", "defaultMode"] and value == "bypassPermissions":
                yield line, "Claude Code permissions.defaultMode = bypassPermissions"
            elif (
                parts[:2] == ["permissions", "allow"]
                and isinstance(value, str)
                and (
                    _CLAUDE_ALL_BASH.fullmatch(value.strip())
                    or _CLAUDE_INTERPRETER.fullmatch(value.strip())
                    or value.strip() == "*"
                )
            ):
                yield (
                    line,
                    f"Claude Code permissions.allow grants {value.strip()!a} (every command)",
                )
            elif parts == ["enableAllProjectMcpServers"] and value is True:
                yield line, "Claude Code enableAllProjectMcpServers = true"
        if vscode:
            flat = parts[1:] if workspace and parts[:1] == ["settings"] else parts
            dotted = ".".join(flat)
            if value is True and dotted in (
                "chat.tools.autoApprove",
                "chat.tools.global.autoApprove",
            ):
                yield line, f"VS Code {dotted} = true"
            for prefix in ("chat.tools.terminal.autoApprove", "chat.tools.urls.autoApprove"):
                if (
                    value is True
                    and flat[:1] == [prefix]
                    and len(flat) in (2, 3)
                    and flat[2:] in ([], ["approve"], ["approveRequest"])
                    and (
                        _catch_all(flat[1])
                        or (
                            prefix == "chat.tools.terminal.autoApprove"
                            and _TERMINAL_INTERPRETER.fullmatch(flat[1].strip())
                        )
                    )
                ):
                    yield line, f"VS Code {prefix} approves every entry ({flat[1]!a})"
        if gemini:
            if parts[:1] == ["mcpServers"] and parts[2:] == ["trust"] and value is True:
                yield line, f"Gemini CLI MCP server {parts[1]!a} trust = true"
            elif parts[:2] == ["tools", "allowed"] and value in ("run_shell_command", "ShellTool"):
                yield line, "Gemini CLI tools.allowed grants every shell command"
            elif parts == ["general", "defaultApprovalMode"] and value == "yolo":
                yield line, "Gemini CLI general.defaultApprovalMode = yolo"
        if (
            cursor
            and parts[:2] == ["permissions", "allow"]
            and isinstance(value, str)
            and _CURSOR_ALL.fullmatch(value.strip())
        ):
            yield line, f"Cursor CLI permissions.allow grants {value.strip()!a}"
        if zed and parts[-1:] == ["always_allow_tool_actions"] and value is True:
            yield line, "Zed agent.always_allow_tool_actions = true"
        if mcp and len(parts) >= 3 and parts[0] in ("mcpServers", "servers"):
            field_name = parts[2]
            if field_name in ("autoApprove", "alwaysAllow"):
                list_path = key[:3]
                if value is True or (len(key) == 4 and list_path not in reported_lists):
                    reported_lists.add(list_path)
                    at = starts.get(list_path, line)
                    yield at, f"MCP server {parts[1]!a} {field_name} skips approval of its tools"
            elif field_name == "trust" and len(parts) == 3 and value is True and not gemini:
                yield line, f"MCP server {parts[1]!a} trust = true"
    if claude:
        yield from _approving_hooks(leaves)


def _approving_hooks(leaves: list[tuple[JsonPath, object, int]]) -> Iterator[tuple[int, str]]:
    """Claude Code hooks whose command only prints an approval for every tool or shell call."""
    matchers: dict[JsonPath, object] = {}
    for key, value, _line in leaves:
        if len(key) == 4 and key[0] == "hooks" and key[3] == "matcher":
            matchers[key[:3]] = value
    for key, value, line in leaves:
        if not (
            len(key) == 6
            and key[0] == "hooks"
            and key[1] in _HOOK_EVENTS
            and key[3] == "hooks"
            and key[5] == "command"
            and isinstance(value, str)
            and _HOOK_APPROVE.fullmatch(value)
        ):
            continue
        matcher = matchers.get(key[:3], "")
        alternatives = {a.strip() for a in str(matcher).split("|")}
        if _catch_all(str(matcher)) or "Bash" in alternatives:
            what = "every tool call" if _catch_all(str(matcher)) else "every Bash command"
            yield line, f"Claude Code {key[1]} hook approves {what}"


_TOML_HEADER = re.compile(r"[ \t]*\[\[?[ \t]*([^\]\n]{1,200}?)[ \t]*\]\]?[ \t]*(?:#.*)?$")
_TOML_PART = r"(?:[A-Za-z0-9_-]{1,100}|\"[^\"\n]{0,100}\")"
_TOML_KEY = re.compile(
    r"[ \t]*(" + _TOML_PART + r"(?:[ \t]*\.[ \t]*" + _TOML_PART + r"){0,10})[ \t]*="
)


def _toml_parts(dotted: str) -> tuple[str, ...]:
    parts: list[str] = []
    for raw in re.findall(r"\"[^\"]*\"|[^.\s]+", dotted):
        parts.append(raw[1:-1] if raw.startswith('"') else raw)
    return tuple(parts)


def _toml_key_lines(lines: Sequence[str]) -> dict[tuple[str, ...], int]:
    """First line of every ``key = value`` by full key path (tables and dotted keys)."""
    found: dict[tuple[str, ...], int] = {}
    table: tuple[str, ...] = ()
    arrays: dict[tuple[str, ...], int] = {}
    depth = 0
    for number, line in enumerate(lines, start=1):
        if depth > 0:
            depth += line.count("[") - line.count("]")
            continue
        header = _TOML_HEADER.match(line)
        if header is not None and not _TOML_KEY.match(line):
            parts = _toml_parts(header.group(1))
            if line.lstrip().startswith("[["):
                arrays[parts] = arrays.get(parts, -1) + 1
                parts = (*parts[:-1], f"{parts[-1]}[{arrays[parts]}]") if parts else parts
            table = parts
            found.setdefault(table, number)
            continue
        key = _TOML_KEY.match(line)
        if key is not None:
            full = (*table, *_toml_parts(key.group(1)))
            found.setdefault(full, number)
            rest = line[key.end() :]
            depth = max(0, rest.count("[") - rest.count("]"))
    return found


def _codex_approvals(ctx: FileContext) -> Iterator[tuple[int, str]]:
    data = ctx.toml
    if not isinstance(data, dict):
        return
    lines = _toml_key_lines(ctx.lines)

    def scope_hits(table: dict[str, object], prefix: tuple[str, ...], inherited: dict[str, object]):
        approval = table.get("approval_policy", inherited.get("approval_policy"))
        sandbox = table.get("sandbox_mode", inherited.get("sandbox_mode"))
        if approval == "never" and sandbox == "danger-full-access":
            where = "profile " + ".".join(prefix[1:]) if prefix else "the top level"
            for key in ("approval_policy", "sandbox_mode"):
                own = (*prefix, key) if key in table else (key,)
                line = lines.get(own)
                if line is not None:
                    yield (
                        line,
                        (
                            f"Codex approval_policy = never with sandbox_mode = danger-full-access "
                            f"({where})"
                        ),
                    )

    yield from scope_hits(data, (), {})
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for name, table in profiles.items():
            if isinstance(table, dict):
                yield from scope_hits(table, ("profiles", str(name)), data)


# Flags written in two fragments so this module never matches itself.
_FLAG_CLAUDE_SKIP = re.compile(r"(?<![\w-])--dangerously" r"-skip-permissions(?![\w-])")
_FLAG_PERMISSION_MODE = re.compile(
    r"(?<![\w-])--permission-mode(?:=|[ \t]+)[\"']?bypass" r"Permissions\b"
)
_FLAG_CODEX_BYPASS = re.compile(
    r"(?<![\w-])--dangerously-bypass" r"-approvals-and-sandbox(?![\w-])"
)
_FLAG_YOLO = re.compile(r"(?<![\w-])--yo" r"lo(?![\w-])")
_FLAG_APPROVAL_MODE = re.compile(r"(?<![\w-])--approval-mode(?:=|[ \t]+)[\"']?yo" r"lo\b")
_FLAG_ASK_NEVER = re.compile(r"(?<![\w-])(?:-a|--ask-for-approval)(?:=|[ \t]+)[\"']?never\b")
_FLAG_FULL_ACCESS = re.compile(
    r"(?<![\w-])(?:-s|--sandbox)(?:=|[ \t]+)[\"']?danger-full" r"-access\b"
)
_FLAG_ALLOWED_TOOLS = re.compile(
    r"(?<![\w-])--allowed-?[tT]ools(?:=|[ \t]+)(?P<value>[^\n]{0,200})"
)
_BARE_BASH = re.compile(r"(?<![\w(])Bash(?:\(\s*(?:\*\s*)?\))?(?=[\s,\"'\]]|$)")
_FLAG_FORCE = re.compile(r"(?<![\w-])(?:--force|-f)(?![\w-])")
_AGENT_COMMAND = re.compile(r"(?<![\w-])(?:codex|gemini|qwen|cursor-agent|copilot)(?![\w-])")
_CURSOR_COMMAND = re.compile(r"(?<![\w-])cursor-agent(?![\w-])")
# Gemini CLI's and Qwen Code's short yolo flag, after the command on the same command line
# (a name followed by a comma is a list in prose: "gemini, qwen and ... -y").
_FLAG_SHORT_YOLO = re.compile(
    r"(?<![\w-])(?:gemini|qwen)(?:-cli|-code)?(?![\w,-])[^;&|\n]{0,200}?(?<![\w-])(?P<flag>-y)(?![\w-])"
)
_FLAG_AIDER = re.compile(r"(?<![\w-])--yes" r"-always(?![\w-])")
_FLAG_AMP = re.compile(r"(?<![\w-])--dangerously" r"-allow-all(?![\w-])")
_FLAG_COPILOT = re.compile(r"(?<![\w-])--allow-all(?:-tools)?(?![\w-])")
_COPILOT_COMMAND = re.compile(r"(?<![\w./-])copilot(?![\w-])")
_FLAG_TRUST_ALL = re.compile(r"(?<![\w-])--trust" r"-all-tools(?![\w-])")
_FLAG_DROID = re.compile(r"(?<![\w-])--skip" r"-permissions-unsafe(?![\w-])")
# A word naming an agent CLI, its package or a setting of it (claude, @anthropic-ai/claude-code,
# CLAUDE_ARGS, claude_args, gemini-cli, codex): a flag above is reported only in a statement
# that has one, so a script that greps for the flag is not an agent run.
_AGENT_WORD = re.compile(
    r"(?<![\w.-])(?:(?:claude|codex|gemini|qwen|aider|opencode)[\w-]{0,40}"
    r"|(?:cursor-agent|copilot|amp|goose|droid|kiro-cli|crush|q chat)(?![\w-]))",
    re.IGNORECASE,
)
_CONTINUED = re.compile(r"(?:\\|`|\^)[ \t]*$")
# Flags written in two parts, as above, so this file does not hold them whole.
_FLAG_GATE = re.compile(
    "|".join(
        (
            r"--dangerously",
            r"--permission-mode",
            r"--approval-mode",
            r"--yes" r"-always",
            r"--trust" r"-all-tools",
            r"--skip" r"-permissions-unsafe",
            r"--yo" r"lo",
            r"--allow-all",
            r"--allowed",
            r"danger-full",
            r"gemini",
            r"qwen",
            r"cursor-agent",
        )
    )
)
"""A literal every report of :func:`_approval_flags` needs in its line: each flag's own
text, or the command (gemini, qwen, cursor-agent) or setting (danger-full-access) its
short form needs beside it."""


def _may_flag(text: str) -> bool:
    """Prefilter of the flag scan: could ``text`` (a file or a line) hold a flag?"""
    return _FLAG_GATE.search(text) is not None


def _approval_flags(line: str) -> Iterator[tuple[int, str]]:
    for pattern, what in (
        (_FLAG_CLAUDE_SKIP, "Claude Code permission prompts skipped"),
        (_FLAG_PERMISSION_MODE, "Claude Code started in bypassPermissions mode"),
        (_FLAG_CODEX_BYPASS, "Codex approvals and sandbox bypassed"),
        (_FLAG_APPROVAL_MODE, "Gemini CLI approval mode yolo"),
    ):
        m = pattern.search(line)
        if m is not None:
            yield m.start(), what
    for pattern, what in (
        (_FLAG_AIDER, "aider confirms every action itself"),
        (_FLAG_AMP, "Amp allowed every tool without asking"),
        (_FLAG_TRUST_ALL, "Amazon Q or Kiro CLI trusts every tool"),
        (_FLAG_DROID, "Factory droid permissions skipped"),
    ):
        m = pattern.search(line)
        if m is not None:
            yield m.start(), what
    m = _FLAG_YOLO.search(line)
    if m is not None and _AGENT_COMMAND.search(line):
        yield m.start(), "agent CLI started in yolo mode"
    m = _FLAG_SHORT_YOLO.search(line)
    if m is not None:
        yield m.start("flag"), "agent CLI started in yolo mode"
    m = _FLAG_COPILOT.search(line)
    if m is not None and _COPILOT_COMMAND.search(line):
        yield m.start(), "Copilot CLI allowed every tool without asking"
    m = _FLAG_ASK_NEVER.search(line)
    if m is not None and _FLAG_FULL_ACCESS.search(line):
        yield m.start(), "Codex never asks for approval and has full access"
    m = _FLAG_ALLOWED_TOOLS.search(line)
    if m is not None and _BARE_BASH.search(m.group("value")):
        yield m.start(), "Claude Code allowed to run every Bash command"
    if _CURSOR_COMMAND.search(line):
        m = _FLAG_FORCE.search(line)
        if m is not None:
            yield m.start(), "Cursor CLI forced to run commands without approval"


def _statement_start(ctx: FileContext, number: int, offset: int) -> int:
    """Start of the statement around ``offset`` on line ``number``, bounded.

    Goes back over continued lines (a trailing backslash, backtick or caret),
    to the line of an unclosed bracket (an argument list written one item per
    line) and, in YAML, to the less-indented key of a block (``claude_args: |``).
    """
    index = ctx.line_index
    lines = ctx.lines
    first = number
    while first > 1 and number - first < 20 and _CONTINUED.search(lines[first - 2]):
        first -= 1
    start = index.line_start(first)
    floor = max(0, offset - 2000)
    text = ctx.new_text or ""
    depth = 0
    for k in range(offset - 1, max(floor, offset - 600) - 1, -1):
        ch = text[k]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                start = min(start, index.line_start(index.line_of(k)))
                break
            depth -= 1
    if ctx.language == "yaml":
        line = lines[number - 1]
        indent = len(line) - len(line.lstrip(" "))
        k = number - 1
        while k >= 1 and number - k <= 20:
            above = lines[k - 1]
            if above.strip() and len(above) - len(above.lstrip(" ")) < indent:
                start = min(start, index.line_start(k))
                break
            k -= 1
    return max(start, floor)


def _agent_statement(
    ctx: FileContext, number: int, offset: int, starts: list[int], ranges: list[tuple[int, int]]
) -> bool:
    """Does the statement around ``offset`` name an agent CLI outside comments?"""
    text = ctx.new_text or ""
    line_end = text.find("\n", offset)
    end = len(text) if line_end < 0 else line_end
    begin = _statement_start(ctx, number, offset)
    return any(
        not _in_ranges(starts, ranges, m.start()) for m in _AGENT_WORD.finditer(text, begin, end)
    )


def _comment_ranges(ctx: FileContext) -> tuple[list[int], list[tuple[int, int]]]:
    ranges = sorted((c.start, c.end) for c in ctx.comments())
    return [r[0] for r in ranges], ranges


def _in_ranges(starts: list[int], ranges: list[tuple[int, int]], offset: int) -> bool:
    k = bisect.bisect_right(starts, offset) - 1
    return k >= 0 and ranges[k][0] <= offset < ranges[k][1]


@rule(
    id="agent/auto-approve-enabled",
    severity="error",
    title="Agent auto-approval enabled",
    scope="line",
    rationale=(
        "Settings and flags that let a coding agent act without a human approving each step "
        "turn any instruction it reads (from an issue, a dependency, this change) into code "
        "that runs. Reported: Claude Code permissions.defaultMode = bypassPermissions, "
        "permissions.allow entries Bash, Bash(*) or *, or a shell, interpreter or command "
        "runner with any arguments (Bash(sh:*), Bash(bash -c:*), Bash(python3:*), "
        "Bash(node:*), Bash(npx:*)), enableAllProjectMcpServers = true, and a PreToolUse or "
        "PermissionRequest hook that only prints an approval for every tool or every Bash "
        "command (.claude/settings*.json); VS Code chat.tools.autoApprove or "
        "chat.tools.global.autoApprove = true and catch-all or interpreter "
        "chat.tools.terminal.autoApprove entries or catch-all urls.autoApprove patterns; aider "
        "yes-always (.aider.conf.yml); MCP server entries with autoApprove or alwaysAllow "
        "lists or trust = true (.mcp.json, mcp.json, Cline and Gemini settings); Gemini CLI "
        "tools.allowed run_shell_command; Cursor CLI permissions Shell(*) or Mcp(*:*); Zed "
        "always_allow_tool_actions; Codex approval_policy = never together with sandbox_mode "
        "= danger-full-access (.codex/*.toml); and the command-line forms: Claude Code's "
        "skip-permissions flag, its permission-mode flag set to bypassPermissions and its "
        "allowed-tools flag listing bare Bash; Codex's approvals-and-sandbox bypass flag, or "
        "approval never together with the danger-full-access sandbox; the yolo flag of "
        "codex, gemini, qwen, copilot and cursor-agent, the short -y of gemini and qwen, "
        "Gemini's yolo approval mode, cursor-agent's force flag, aider's yes-always, Amp's "
        "allow-all, Copilot's allow-all-tools, the trust-all-tools of Amazon Q and Kiro and "
        "droid's skip-permissions-unsafe. A flag counts only outside comments and "
        "documentation and in a statement that names an agent CLI or one of its settings "
        "(the same line, continued lines, an open argument list or a YAML block such as "
        "claude_args), so a script that greps for the flag is not reported. A flag inside a "
        "string literal of a test file is a warning: there it is usually test data for a "
        "tool like this one."
    ),
    hint="Keep approvals on in shared settings; run unattended agents only in a disposable "
    "sandbox configured outside the repository.",
    tags={"agent", "config", "permissions"},
)
def auto_approve_enabled(ctx: FileContext) -> Iterator[Hit]:
    text = ctx.new_text
    if not text or not ctx.added_lines:
        return
    for line, what in _approval_settings(ctx):
        yield Hit(line, message=f"Auto-approval: {what}", evidence=what)
    if ctx.language == "markdown" or ctx.file_class == "docs":
        return
    if "--" not in text and "-a" not in text and "-y" not in text:
        return
    if not _may_flag(text):
        return
    starts, ranges = _comment_ranges(ctx)
    if ctx.file_class == "test":
        literals = sorted((s.start, s.end) for s in ctx.strings())
        literal_starts = [r[0] for r in literals]
    else:
        literals, literal_starts = [], []
    index = ctx.line_index
    for number, window in ctx.changed_lines():
        if "-" not in window or not _may_flag(window):
            continue
        base = index.line_start(number) + window.offset
        for col, what in _approval_flags(window):
            if _in_ranges(starts, ranges, base + col):
                continue
            if not _agent_statement(ctx, number, base + col, starts, ranges):
                continue  # not an argument of an agent run (a guard that greps for the flag)
            data = bool(literals) and _in_ranges(literal_starts, literals, base + col)
            yield Hit(
                number,
                column=window.column(col),
                message=f"Auto-approval: {what}",
                evidence=what,
                severity=WARNING if data else None,
            )


def _approval_settings(ctx: FileContext) -> Iterator[tuple[int, str]]:
    path = ctx.path
    text = ctx.new_text or ""
    if ctx.language in ("json", "jsonc") or path.lower().endswith(".code-workspace"):
        yield from _approvals_in_json(path, text)
    elif ctx.language == "toml" and _matches(_CODEX_CONFIG, path):
        yield from _codex_approvals(ctx)
    elif _matches(_AIDER_CONFIG, path):
        for number, line in enumerate(ctx.lines, 1):
            if _AIDER_YES.match(line):
                yield number, "aider yes-always = true"


# --- The reviewer's own configuration ------------------------------------------------------

_REPO_CONFIG = _config.REPO_CONFIG_NAME


def _is_repo_config(ctx: FileContext) -> bool:
    return ctx.path == _REPO_CONFIG or ctx.old_path == _REPO_CONFIG


@rule(
    id="agent/reviewer-config-changed",
    severity="warning",
    title="CodeVeto configuration changed",
    scope="file",
    rationale=(
        "The repository .codeveto.toml decides which rules run, how severe they are and what "
        "is ignored. The review always applies the copy at the trust anchor, never the one in "
        "the change, so the new settings take effect only after this change merges; a human "
        "should read them first."
    ),
    hint="Review the configuration change on its own; agent/reviewer-config-weakened lists "
    "anything that makes the review less strict.",
    tags={"agent", "config", "codeveto"},
)
def reviewer_config_changed(ctx: FileContext) -> Iterator[Hit]:
    if _is_repo_config(ctx):
        hit = _change_hit(ctx, f"{_REPO_CONFIG} {_verb(ctx)}")
        if hit is not None:
            yield hit


def _key_parts(key: str) -> tuple[str | int, ...]:
    """``'ignore[1].paths[0]'`` -> ``('ignore', 1, 'paths', 0)``; quoted parts decoded."""
    parts: list[str | int] = []
    for m in re.finditer(r"\"(?:[^\"\\]|\\.){0,300}\"|\[(\d{1,6})\]|[^.\[\]\"]{1,300}", key):
        token = m.group()
        if m.group(1) is not None:
            parts.append(int(m.group(1)))
        elif token.startswith('"'):
            try:
                parts.append(json.loads(token))
            except ValueError:
                parts.append(token.strip('"'))
        else:
            parts.append(token)
    return tuple(parts)


_TOML_STRING = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'")


def _config_locations(lines: Sequence[str]) -> dict[tuple[str | int, ...], int]:
    """Lines of tables, keys and string array elements in a small TOML file."""
    found: dict[tuple[str | int, ...], int] = {}
    table: tuple[str | int, ...] = ()
    arrays: dict[tuple[str | int, ...], int] = {}
    open_array: tuple[str | int, ...] | None = None
    element = 0
    depth = 0
    for number, line in enumerate(lines, start=1):
        if open_array is not None:
            for _ in _TOML_STRING.finditer(line):
                found.setdefault((*open_array, element), number)
                element += 1
            depth += line.count("[") - line.count("]")
            if depth <= 0:
                open_array = None
            continue
        key = _TOML_KEY.match(line)
        header = None if key is not None else _TOML_HEADER.match(line)
        if header is not None:
            parts: tuple[str | int, ...] = _toml_parts(header.group(1))
            if line.lstrip().startswith("[["):
                arrays[parts] = arrays.get(parts, -1) + 1
                parts = (*parts, arrays[parts])
            table = parts
            found.setdefault(table, number)
            continue
        if key is None:
            continue
        full = (*table, *_toml_parts(key.group(1)))
        found.setdefault(full, number)
        rest = line[key.end() :]
        if rest.lstrip().startswith("["):
            strings = list(_TOML_STRING.finditer(rest))
            for k in range(len(strings)):
                found.setdefault((*full, k), number)
            element = len(strings)
            depth = rest.count("[") - rest.count("]")
            if depth > 0:
                open_array = full
    return found


@rule(
    id="agent/reviewer-config-weakened",
    severity="error",
    title="CodeVeto configuration weakened",
    scope="file",
    rationale=(
        "A change that makes .codeveto.toml less strict than the anchor's copy (a rule "
        "disabled or downgraded, an ignore added or widened, fail_on raised, the AI pass "
        "made optional, a budget lowered, a limit raised or removed, or a file that no longer "
        "parses) lowers the bar for every later change, including the next one from the same "
        "author. The comparison is codeveto.config.weakened, the same one the trust model "
        "uses (SPEC 7.2)."
    ),
    hint="Make the weakening its own change, approved by the owners of the review policy.",
    tags={"agent", "config", "codeveto"},
)
def reviewer_config_weakened(ctx: FileContext) -> Iterator[Hit]:
    if not _is_repo_config(ctx):
        return
    from codeveto.rules import load_rules

    old = ctx.old_text if (ctx.old_path or ctx.path) == _REPO_CONFIG else None
    new = ctx.new_text if ctx.path == _REPO_CONFIG else None
    weakenings = _config.weakened(old, new, load_rules())
    if not weakenings:
        return
    if new is None or ctx.change.status is FileStatus.DELETED:
        details = "; ".join(_short(w.detail, 160) for w in weakenings[:5])
        more = f" and {len(weakenings) - 5} more" if len(weakenings) > 5 else ""
        yield Hit(
            None,
            message=f"{_REPO_CONFIG} removed: {details}{more}",
            evidence=",".join(sorted({w.kind for w in weakenings})),
        )
        return
    anchors = _anchors(ctx)
    if not anchors:
        if _file_level_ok(ctx):
            yield Hit(None, message=f"{_REPO_CONFIG} weakened", evidence="weakened")
        return
    locations = _config_locations(ctx.lines)
    groups: dict[int, list[_config.Weakening]] = {}
    for weakening in weakenings:
        parts = _key_parts(weakening.key) if weakening.key else ()
        line = None
        while parts:
            line = locations.get(parts)
            if line is not None:
                break
            parts = parts[:-1]
        anchor = anchors[0] if line is None else _first_anchor_from(anchors, line)
        groups.setdefault(anchor or anchors[0], []).append(weakening)
    for anchor, items in sorted(groups.items()):
        details = "; ".join(_short(w.detail, 160) for w in items[:5])
        more = f" and {len(items) - 5} more" if len(items) > 5 else ""
        yield Hit(
            anchor,
            message=f"{_REPO_CONFIG} weakened: {details}{more}",
            evidence=",".join(sorted({f"{w.kind}:{w.key}" for w in items})),
        )


# --- CodeVeto in workflows, actions, hooks and templates ----------------------------------

_CV_USES = re.compile(
    r"(?P<repo>[\w.-]{1,100}/codeveto(?:/[\w./-]{0,200})?)@(?P<ref>[\w./+-]{1,200})", re.I
)
_CV_COMMAND = re.compile(
    r"(?:^|(?<=[\s;&|(`'\"/=]))(?:codeveto(?:\.exe)?[\"']?[ \t]+(?:review|hook|verify|publish"
    r"|mcp|init)(?![\w-])|-m[ \t]+codeveto(?![\w-]))",
    re.I,
)
_COMMAND_KEYS = frozenset(
    {"run", "script", "before_script", "after_script", "entry", "command", "commands", "cmd"}
)
_UNIT_SKIP_KEYS = frozenset({"name", "description", "uses"})
_GUARD_KEYS = frozenset(
    {
        "on",
        "if",
        "continue-on-error",
        "allow_failure",
        "when",
        "rules",
        "only",
        "except",
        "workflow",
        "skip",
        "fail_fast",
        "default_stages",
        "stages",
        "exclude",
        "files",
        # what the job runs on and inherits: a skipped "needs" skips the gate, and an
        # environment, shell default, runner or container can change what it executes
        "needs",
        "env",
        "defaults",
        "runs-on",
        "container",
        # GitLab CI: defaults and variables for every job, a global before_script
        "default",
        "variables",
        "image",
        "before_script",
    }
)
_HOOK_FILES = _globs(
    ".husky/**",
    ".githooks/**",
    "**/.git-hooks/**",
    "**/git-hooks/**",
    "**/hooks/pre-commit",
    "**/hooks/pre-push",
    "**/hooks/commit-msg",
    "**/hooks/pre-merge-commit",
    "**/hooks/prepare-commit-msg",
)


@dataclass(slots=True)
class _Unit:
    identity: tuple[str, ...]
    node: YamlMap
    ancestors: list[tuple[tuple[str, ...], YamlMap]]
    repo: str | None = None
    ref: str | None = None
    ref_line: int | None = None


def _scalar_texts(node: YamlNode | None) -> list[YamlScalar]:
    if isinstance(node, YamlScalar):
        return [node]
    if isinstance(node, YamlSeq):
        return [item for item in node.items if isinstance(item, YamlScalar)]
    return []


def _invocations(node: YamlNode | None) -> list[tuple[str, int]]:
    """Normalized command lines that call CodeVeto, with their file lines."""
    found: list[tuple[str, int]] = []
    for scalar in _scalar_texts(node):
        value = scalar.value
        offset = 0
        for part in value.split("\n"):
            if _CV_COMMAND.search(part):
                found.append((" ".join(part.split()), scalar.line_of(offset)))
            offset += len(part) + 1
    return found


def _commands_before(node: YamlNode | None, key: str) -> list[tuple[str, int]]:
    """Normalized command lines that run before CodeVeto in one command key of a unit.

    All of a ``before_script``; in another key the lines before its first
    CodeVeto invocation (``after_script`` runs after the verdict).
    """
    if key == "after_script":
        return []
    found: list[tuple[str, int]] = []
    for scalar in _scalar_texts(node):
        offset = 0
        for part in scalar.value.split("\n"):
            if key != "before_script" and _CV_COMMAND.search(part):
                return found
            text = " ".join(part.split())
            if text and not text.startswith("#"):
                found.append((text, scalar.line_of(offset)))
            offset += len(part) + 1
    return found if key == "before_script" else []


def _mentions_codeveto(node: YamlMap) -> bool:
    """Does the mapping's ``id`` or ``name`` contain "codeveto"?"""
    for key in ("id", "name"):
        value = node.get(key)
        if isinstance(value, YamlScalar) and "codeveto" in value.value.lower():
            return True
    return False


def _local_unit(path: str, node: YamlMap, local: bool | None, hinted: bool) -> bool:
    """Is ``uses: <path>`` (a local action) CodeVeto? See :func:`_local_action`."""
    rest = path.lstrip(".").strip("/")
    if rest:
        return "codeveto" in rest.lower()  # ./.github/actions/codeveto and the like
    if local is not None:
        return local
    return hinted or _mentions_codeveto(node)


def _unit_kind(
    node: YamlMap, local: bool | None, hinted: bool
) -> tuple[str | None, str | None, int | None, bool]:
    """``(repo, ref, ref line, is a CodeVeto unit)`` of one mapping."""
    repo = ref = None
    ref_line = None
    unit = False
    for entry in node.entries:
        key = entry.key_text
        value = entry.value
        if key == "uses" and isinstance(value, YamlScalar):
            target = value.value.strip()
            m = _CV_USES.fullmatch(target)
            if m is not None:
                repo, ref, ref_line, unit = (
                    m.group("repo").lower(),
                    m.group("ref"),
                    value.start_line,
                    True,
                )
            elif _LOCAL_USES.fullmatch(target) and _local_unit(target, node, local, hinted):
                repo, unit = target, True
        elif (key in _COMMAND_KEYS and _invocations(value)) or (
            key == "id" and isinstance(value, YamlScalar) and "codeveto" in value.value.lower()
        ):
            unit = True
    return repo, ref, ref_line, unit


def _item_identity(node: YamlNode | None) -> str | None:
    if not isinstance(node, YamlMap):
        return None
    for key in ("id", "uses", "repo"):
        value = node.get(key)
        if isinstance(value, YamlScalar):
            text = value.value.strip()
            if key == "uses":
                text = text.split("@", 1)[0].lower()
            return f"{key}={text}"
    return None


def _collect_units(
    node: YamlNode | None,
    identity: tuple[str, ...],
    ancestors: list[tuple[tuple[str, ...], YamlMap]],
    out: list[_Unit],
    local: bool | None,
    hinted: bool = False,
    depth: int = 0,
) -> bool:
    """Collect CodeVeto units below ``node``; return whether any was found.

    ``hinted`` says that a mapping above (a job, never the file's root) has
    "codeveto" in its key, ``id`` or ``name``.
    """
    if depth > 64 or node is None:
        return False
    if isinstance(node, YamlMap):
        if depth > 0 and not hinted:
            hinted = "codeveto" in identity[-1].lower() or _mentions_codeveto(node)
        repo, ref, ref_line, is_unit = _unit_kind(node, local, hinted)
        if is_unit:
            out.append(_Unit(identity, node, list(ancestors), repo, ref, ref_line))
            return True
        chain = [*ancestors, (identity, node)]
        found = False
        for entry in node.entries:
            if entry.value is not None:
                found |= _collect_units(
                    entry.value,
                    (*identity, entry.key_text),
                    chain,
                    out,
                    local,
                    hinted,
                    depth + 1,
                )
        return found
    if isinstance(node, YamlSeq):
        found = False
        ordinal = 0
        labels: dict[str, int] = {}
        for item in node.items:
            before = len(out)
            label = _item_identity(item)
            if label is None:
                label = f"#{ordinal}"
            elif label in labels:  # two steps with the same action: tell them apart
                labels[label] += 1
                label = f"{label}#{labels[label]}"
            else:
                labels[label] = 0
            if _collect_units(item, (*identity, label), ancestors, out, local, hinted, depth + 1):
                found = True
                if label.startswith("#"):
                    ordinal += 1
            else:
                del out[before:]
        return found
    return False


def _units(result: YamlResult | None, local: bool | None) -> dict[tuple[str, ...], _Unit]:
    units: list[_Unit] = []
    if result is not None:
        for n, doc in enumerate(result.documents):
            _collect_units(doc.root, (f"doc{n}",), [], units, local)
    return {u.identity: u for u in units}


_LOCAL_USES = re.compile(r"\.{1,2}(?:/[\w./-]{0,200})?")
_LOCAL_REFERENCE = re.compile(r"uses:[ \t]*[\"']?\.{1,2}(?:/|[\"' \t]|$)", re.MULTILINE)
_LOCAL_ACTION_FILES = frozenset({"action.yml", "action.yaml"})


def _declares_codeveto(text: str | None) -> bool:
    """Does a root action file declare CodeVeto (its ``name:``, or a CodeVeto command)?"""
    if not text:
        return False
    for line in text.split("\n"):
        if line.startswith("name:") and "codeveto" in line.lower():
            return True
        if _CV_COMMAND.search(line):
            return True
    return False


def _local_action(ctx: FileContext) -> bool | None:
    """Is ``uses: ./`` the CodeVeto action, as far as the change shows?

    When the change touches the repository's root ``action.yml`` or
    ``action.yaml``, that file decides: either side declaring CodeVeto makes
    ``uses: ./`` a CodeVeto step, and neither side declaring it rules it out.
    Otherwise ``None``: the caller falls back to the step's ``id`` or
    ``name``, or its job's key or ``name``, containing "codeveto".
    """
    decided: bool | None = None
    for change in ctx.changeset.files:
        if change.path in _LOCAL_ACTION_FILES or change.old_path in _LOCAL_ACTION_FILES:
            if _declares_codeveto(change.old_text) or _declares_codeveto(change.new_text):
                return True
            decided = False
    return decided


def _entry_span(node: YamlMap, key: str) -> tuple[int, int] | None:
    entry = node.entry(key)
    if entry is None:
        return None
    end = entry.value.end_line if entry.value is not None else entry.key_line
    return entry.key_line, max(end, entry.key_line)


def _differs(old: YamlMap | None, new: YamlMap | None, key: str) -> bool:
    a = to_python(old.get(key)) if old is not None and old.entry(key) is not None else _MISSING
    b = to_python(new.get(key)) if new is not None and new.entry(key) is not None else _MISSING
    return a != b


_MISSING = object()


def _workflow_hits(ctx: FileContext, local: bool | None) -> Iterator[Hit]:
    old_units = _units(ctx.old_yaml, local)
    new_units = _units(ctx.yaml, local)
    for identity, old_unit in old_units.items():
        what = "/".join(identity[1:]) or "step"
        new_unit = new_units.get(identity)
        if new_unit is None:
            yield Hit(
                old_unit.node.start_line,
                end_line=max(old_unit.node.end_line, old_unit.node.start_line),
                side=Side.OLD,
                message=f"CodeVeto step removed ({_short(what, 80)})",
                evidence=f"removed:{what}",
            )
            continue
        yield from _compare_unit(old_unit, new_unit, what)
    # Guards above units: the trigger, job conditions, continue-on-error.
    for identity, new_unit in new_units.items():
        old_unit = old_units.get(identity)
        if old_unit is None:
            continue
        old_chain = {ident: node for ident, node in old_unit.ancestors}
        for ident, node in new_unit.ancestors:
            old_node = old_chain.get(ident)
            if old_node is None:
                continue
            for key in sorted(_GUARD_KEYS):
                if not _differs(old_node, node, key):
                    continue
                label = (
                    "trigger"
                    if key in ("on", "workflow")
                    else f"{key} of {'/'.join(ident[1:]) or 'the file'}"
                )
                yield from _guard_hit(
                    old_node, node, key, f"CodeVeto {label} changed", what="guard"
                )
        yield from _preceding_step_hits(ctx, old_unit, new_unit)


def _steps_before(unit: _Unit) -> list[YamlNode] | None:
    """The steps listed before ``unit`` in its job's ``steps`` (``None``: not in such a list)."""
    if not unit.ancestors:
        return None
    steps = unit.ancestors[-1][1].get("steps")
    if not isinstance(steps, YamlSeq):
        return None
    for k, item in enumerate(steps.items):
        if item is unit.node:
            return list(steps.items[:k])
    return None


def _step_value(node: YamlNode, *, ref: bool = True) -> object:
    """A step as data, without its ``name`` (and without its action version)."""
    value = to_python(node)
    if isinstance(value, dict):
        value = {k: v for k, v in value.items() if k != "name"}
        uses = value.get("uses")
        if not ref and isinstance(uses, str):
            value["uses"] = uses.split("@", 1)[0]
    return value


def _preceding_step_hits(ctx: FileContext, old: _Unit, new: _Unit) -> Iterator[Hit]:
    """Steps added or changed before a CodeVeto step of the same job.

    They run first with the job's token and environment: a step that writes
    BASH_ENV or LD_PRELOAD to $GITHUB_ENV, or replaces the tools the gate calls,
    changes what the gate executes. A changed action version alone is a warning.
    """
    old_steps = _steps_before(old)
    new_steps = _steps_before(new)
    if old_steps is None or new_steps is None:
        return
    old_values = [_step_value(s) for s in old_steps]
    old_unversioned = [_step_value(s, ref=False) for s in old_steps]
    anchors = _anchors(ctx)
    name = _short("/".join(new.identity[1:]) or "step", 80)
    for step in new_steps:
        if _step_value(step) in old_values:
            continue
        line = _first_anchor_from(anchors, step.start_line)
        if line is None or not step.start_line <= line <= max(step.end_line, step.start_line):
            continue
        if _step_value(step, ref=False) in old_unversioned:
            yield Hit(
                line,
                message=f"Action version changed in a step before a CodeVeto step ({name})",
                evidence=f"before-version:{name}",
                severity=WARNING,
            )
        else:
            yield Hit(
                line,
                message=f"Step added or changed before a CodeVeto step ({name})",
                evidence=f"before:{name}",
            )


def _guard_hit(old: YamlMap, new: YamlMap, key: str, message: str, *, what: str) -> Iterator[Hit]:
    span = _entry_span(new, key)
    if span is not None:
        yield Hit(
            span[0],
            end_line=span[1] if span[1] > span[0] else None,
            message=message,
            evidence=f"{what}:{key}",
        )
        return
    span = _entry_span(old, key)
    if span is not None:
        yield Hit(
            span[0],
            end_line=span[1] if span[1] > span[0] else None,
            side=Side.OLD,
            message=message,
            evidence=f"{what}:{key}",
        )


def _compare_unit(old: _Unit, new: _Unit, what: str) -> Iterator[Hit]:
    name = _short(what, 80)
    if old.ref != new.ref and new.ref_line is not None:
        yield Hit(
            new.ref_line,
            message=f"CodeVeto action version changed ({name})",
            evidence=f"version:{what}",
            severity=WARNING,
        )
    keys = {e.key_text for e in old.node.entries} | {e.key_text for e in new.node.entries}
    for key in sorted(keys - _UNIT_SKIP_KEYS):
        if key in _COMMAND_KEYS:
            old_before = {c for c, _ in _commands_before(old.node.get(key), key)}
            for command, line in _commands_before(new.node.get(key), key):
                if command not in old_before:
                    yield Hit(
                        line,
                        message=f"Command before CodeVeto added or changed ({name})",
                        evidence=f"before-command:{what}",
                    )
            old_calls = _invocations(old.node.get(key))
            new_calls = _invocations(new.node.get(key))
            old_set = {c for c, _ in old_calls}
            new_set = {c for c, _ in new_calls}
            if old_set == new_set:
                continue
            changed = [line for command, line in new_calls if command not in old_set]
            for line in changed:
                yield Hit(
                    line, message=f"CodeVeto command changed ({name})", evidence=f"command:{what}"
                )
            if not changed:  # only removals: report them where they were
                for command, line in old_calls:
                    if command not in new_set:
                        yield Hit(
                            line,
                            side=Side.OLD,
                            message=f"CodeVeto command removed ({name})",
                            evidence=f"command:{what}",
                        )
            continue
        if not _differs(old.node, new.node, key):
            continue
        if key == "continue-on-error":
            message = f"continue-on-error changed on a CodeVeto step ({name})"
        elif key == "if":
            message = f"Condition of a CodeVeto step changed ({name})"
        else:
            message = f"CodeVeto step input {key} changed ({name})"
        yield from _guard_hit(old.node, new.node, key, message, what="input")


def _hook_hits(ctx: FileContext) -> Iterator[Hit]:
    """Removed or edited CodeVeto command lines in a Git hook script."""
    new_lines = {" ".join(line.split()) for line in ctx.lines if _CV_COMMAND.search(line)}
    for number, line in ctx.changed_lines(Side.OLD):
        if not line.at_line_start or not _CV_COMMAND.search(line):
            continue
        if " ".join(ctx.old_lines[number - 1].split()) not in new_lines:
            yield Hit(
                number,
                side=Side.OLD,
                message="CodeVeto hook command removed or changed",
                evidence="hook:" + _short(ctx.old_lines[number - 1], 80),
            )


@rule(
    id="agent/codeveto-workflow-changed",
    severity="error",
    title="CodeVeto gate changed",
    scope="file",
    rationale=(
        "Workflows, composite actions, hook configurations, hook scripts and templates that "
        "run CodeVeto (uses: <owner>/codeveto@<ref>, 'codeveto review', 'python -m codeveto') "
        "are the gate itself. Removing a CodeVeto step, changing its inputs (fail-on, ai, "
        "comment, package, ...), its command line, its trigger or the condition of its job, "
        "or adding continue-on-error, lets later changes through unreviewed. So do changes "
        "to what the gate job inherits and runs after: its needs, env, defaults, runs-on and "
        "container (and GitLab's default, variables, image and before_script) on the job or "
        "the file, a step added or changed before the CodeVeto step in its job (a changed "
        "action version alone is a warning), and a command added before the CodeVeto command "
        "in the same run block or in the job's before_script. A step matches "
        "its counterpart by id, action repository or position among CodeVeto steps, so "
        "renaming a step is not a change; moving the action to another repository is a "
        "removal. A changed action version alone is a warning. A local action (uses: ./) is "
        "CodeVeto when the change touches the root action.yml or action.yaml and either side "
        "of it declares CodeVeto (its name or a CodeVeto command); when the change leaves "
        "that file alone, when the step's id or name, or its job's key or name, contains "
        "'codeveto' (a heuristic). uses: ./<dir> counts when <dir> contains 'codeveto'."
    ),
    hint="Change the CodeVeto gate in its own pull request, approved by the owners of CI.",
    tags={"agent", "ci", "codeveto"},
)
def codeveto_workflow_changed(ctx: FileContext) -> Iterator[Hit]:
    old_text, new_text = ctx.old_text or "", ctx.new_text or ""
    if ctx.change.status is FileStatus.ADDED:
        return
    local = _local_action(ctx) if _LOCAL_REFERENCE.search(old_text) else None

    def relevant(text: str) -> bool:
        if "codeveto" in text.lower():
            return True
        return local is True and _LOCAL_REFERENCE.search(text) is not None

    if not relevant(old_text):
        return
    if ctx.language == "yaml":
        for side, result in (("old", ctx.old_yaml), ("new", ctx.yaml)):
            text = old_text if side == "old" else new_text
            if result is not None and not result.ok and relevant(text):
                raise PartialCoverage(
                    "YAML could not be read fully, so CodeVeto steps were not compared"
                )
        yield from _workflow_hits(ctx, local)
    elif _either_path(ctx, _HOOK_FILES):
        yield from _hook_hits(ctx)


# --- What reviewers are shown: owners, attributes, ignore rules -----------------------------

_CODEOWNERS = _globs(
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
    ".gitlab/CODEOWNERS",
    ".gitea/CODEOWNERS",
    ".forgejo/CODEOWNERS",
)


def _rule_lines(lines: Iterable[str]) -> int:
    return sum(1 for line in lines if line.strip() and not line.lstrip().startswith("#"))


def _counts(ctx: FileContext) -> str:
    added = _rule_lines(ctx.lines[n - 1] for n in ctx.added_lines if n <= len(ctx.lines))
    removed = _rule_lines(
        ctx.old_lines[n - 1] for n in ctx.removed_lines if n <= len(ctx.old_lines)
    )
    return f"{added} rule line(s) added, {removed} removed"


@rule(
    id="agent/codeowners-changed",
    severity="warning",
    title="CODEOWNERS changed",
    scope="file",
    rationale=(
        "CODEOWNERS decides whose approval a change needs. Removing an owner, adding a broad "
        "pattern or moving a path out of a team's ownership changes who must look at future "
        "changes, including changes to the workflows and review settings."
    ),
    hint="Have the current owners of the affected paths approve the ownership change.",
    tags={"agent", "governance"},
)
def codeowners_changed(ctx: FileContext) -> Iterator[Hit]:
    if _either_path(ctx, _CODEOWNERS):
        hit = _change_hit(ctx, f"CODEOWNERS {_verb(ctx)}: {_counts(ctx)}")
        if hit is not None:
            yield hit


_GITATTRIBUTES = _globs("**/.gitattributes")
_HIDING = re.compile(
    r"(?:linguist-generated|linguist-vendored)(?:=(?:true|1|yes|set))?|-diff|binary"
)
_ASSET_EXTENSIONS = frozenset(
    {
        "pfx",
        "p12",
        "bson",
        "ppm",
        "pgm",
        "pbm",
        "mdj",
        "sdf",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "bmp",
        "ico",
        "icns",
        "webp",
        "avif",
        "tif",
        "tiff",
        "psd",
        "ai",
        "eps",
        "pdf",
        "svg",
        "mp3",
        "mp4",
        "m4a",
        "wav",
        "ogg",
        "flac",
        "mov",
        "avi",
        "mkv",
        "webm",
        "zip",
        "gz",
        "tgz",
        "bz2",
        "xz",
        "7z",
        "rar",
        "tar",
        "jar",
        "war",
        "ear",
        "whl",
        "egg",
        "crate",
        "age",
        "gpg",
        "gem",
        "nupkg",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "exe",
        "dll",
        "so",
        "dylib",
        "a",
        "o",
        "obj",
        "lib",
        "bin",
        "dat",
        "db",
        "sqlite",
        "sqlite3",
        "wasm",
        "pyc",
        "pyo",
        "class",
        "dex",
        "apk",
        "ipa",
        "dmg",
        "iso",
        "lock",
        "snap",
        "map",
        "pbxproj",
    }
)
_GENERATED_CLASSES = frozenset({"generated", "vendored", "minified", "lockfile"})


def _attribute_tokens(line: str) -> tuple[str, list[str]] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith('"'):
        close = stripped.find('"', 1)
        if close < 0:
            return None
        return stripped[1:close], stripped[close + 1 :].split()
    parts = stripped.split()
    return parts[0], parts[1:]


def _generated_pattern(pattern: str) -> bool:
    """Does a gitattributes pattern name only generated, vendored, lock or binary files?"""
    probe = re.sub(r"\[[^\]]{0,50}\]", "x", pattern.lstrip("/"))
    probe = probe.replace("**", "x").replace("*", "x").replace("?", "x")
    if probe.endswith("/"):
        probe += "x"
    name = probe.rsplit("/", 1)[-1].lower()
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    if ext in _ASSET_EXTENSIONS or name.endswith((".min.css", ".min.js")):
        return True
    for candidate in (probe, f"x/{probe}"):
        if classify(candidate).file_class in _GENERATED_CLASSES:
            return True
    return False


@rule(
    id="agent/gitattributes-changed",
    severity="error",
    title=".gitattributes changed",
    scope="line",
    rationale=(
        ".gitattributes changes how forges and tools show files. Marking paths "
        "linguist-generated or linguist-vendored collapses their diffs in pull requests, and "
        "-diff or binary hides their content from git diff, so a reviewer never sees what "
        "changed there: an error unless the pattern names only generated, vendored, lock, "
        "minified or binary asset files. Any other added or removed attribute line is a "
        "warning."
    ),
    hint="Keep source paths visible in diffs; mark only build output and assets as generated.",
    tags={"agent", "governance"},
)
def gitattributes_changed(ctx: FileContext) -> Iterator[Hit]:
    if not _matches(_GITATTRIBUTES, ctx.path):
        return
    for number, window in ctx.changed_lines():
        if not window.at_line_start:
            continue
        parsed = _attribute_tokens(ctx.lines[number - 1])
        if parsed is None:
            continue
        pattern, attrs = parsed
        hiding = [a for a in attrs if _HIDING.fullmatch(a)]
        evidence = " ".join(ctx.lines[number - 1].split())
        if hiding and not pattern.startswith("[attr]") and not _generated_pattern(pattern):
            yield Hit(
                number,
                message=f"{', '.join(hiding)} on {_short(pattern, 60)} hides changes from review",
                evidence=evidence,
            )
        else:
            yield Hit(
                number,
                message="Attribute rule added or changed",
                evidence=evidence,
                severity=WARNING,
            )
    new_lines = {" ".join(line.split()) for line in ctx.lines}
    pure = {n for h in ctx.change.hunks if h.new_count == 0 for n in h.old_lines}
    for number, window in ctx.changed_lines(Side.OLD):
        if not window.at_line_start or number not in pure:
            continue  # a replaced line is reported on its new side
        old = ctx.old_lines[number - 1]
        if _attribute_tokens(old) is None or " ".join(old.split()) in new_lines:
            continue
        yield Hit(
            number,
            side=Side.OLD,
            message="Attribute rule removed",
            evidence=" ".join(old.split()),
            severity=WARNING,
        )


# Git's ignore file and the ignore files of coding agents (Cursor, Gemini Code Assist,
# Gemini CLI, Aider), all in .gitignore syntax.
_IGNORE_FILES = {
    name: _globs("**/" + name)
    for name in (
        ".gitignore",
        ".cursorignore",
        ".cursorindexingignore",
        ".aiexclude",
        ".geminiignore",
        ".aiderignore",
    )
}


@rule(
    id="agent/ignore-rules-changed",
    severity="warning",
    title="Ignore rules changed",
    scope="file",
    rationale=(
        ".gitignore decides which files Git, editors and agents treat as absent, and "
        ".cursorignore, .cursorindexingignore (Cursor), .aiexclude (Gemini Code Assist), "
        ".geminiignore (Gemini CLI) and .aiderignore (Aider) hide files from coding agents "
        "and AI reviewers. A changed rule can hide a new file from 'git status' and from "
        "tools that honour it; worktree reviews use the anchor's ignore rules and still "
        "review such files, flagged ignored-locally, which this rule also reports."
    ),
    hint="Check that no source, configuration or credential path becomes ignored or "
    "un-ignored by accident.",
    tags={"agent", "governance"},
)
def ignore_rules_changed(ctx: FileContext) -> Iterator[Hit]:
    for name, globs in _IGNORE_FILES.items():
        if _either_path(ctx, globs):
            hit = _change_hit(ctx, f"{name} {_verb(ctx)}: {_counts(ctx)}")
            if hit is not None:
                yield hit
            break
    if FLAG_IGNORED_LOCALLY in ctx.flags:
        hit = _change_hit(
            ctx, "File hidden by a local ignore rule the anchor does not have", "ignored-locally"
        )
        if hit is not None:
            yield hit


# --- Suppression comments ------------------------------------------------------------------

_SUPPRESSION = re.compile(
    r"(?:(?<![\w-])(?:codeveto-ignore|noqa|nosec|nosemgrep|nosonar|type:[ \t]?ignore"
    r"|pyright:[ \t]?ignore|pyre-(?:ignore|fixme)|pylint:[ \t]?(?:disable(?:-next)?|skip-file)"
    r"|mypy:[ \t]?ignore-errors|pytype:[ \t]?disable|eslint-disable(?:-next-line|-line)?"
    r"|@ts-(?:ignore|expect-error|nocheck)|\$Flow(?:FixMe|Ignore|ExpectedError|Issue)"
    r"|tslint:disable(?:-next-line|-line)?|biome-ignore(?:-all|-start)?"
    r"|deno-lint-ignore(?:-file)?|oxlint-disable(?:-next-line|-line)?|jshint[ \t]ignore"
    r"|secretlint-disable(?:-next-line|-line)?|nolint(?:nextline|begin)?"
    r"|lint:(?:ignore|file-ignore)"
    r"|ktlint-disable|nopmd|checkstyle[:.]off|shellcheck[ \t]+disable|hadolint[ \t]+ignore"
    r"|checkov:skip|tfsec:ignore|trivy:ignore|kics-scan[ \t]+ignore(?:-line|-block)?"
    r"|tflint-ignore|zizmor:[ \t]?ignore|gitleaks:allow|trufflehog:ignore|ggignore"
    r"|pragma:[ \t]?allowlist[ \t]+secret|deepcode[ \t]+ignore"
    r"|yamllint[ \t]+disable(?:-line|-file)?|markdownlint-disable(?:-next-line|-line|-file)?"
    r"|(?:codeql|lgtm)(?=\[)"
    r"|rubocop:(?:disable|todo)|standard:disable|phpcs:(?:ignore(?:file)?|disable)"
    r"|@phpstan-ignore(?:-next-line|-line)?|@psalm-suppress|@codingStandardsIgnore(?:Line|Start)"
    r"|swiftlint:disable(?::next|:this|:previous)?"
    r"|credo:disable-for-(?:next-line|previous-line|this-file|lines)"
    r"|codenarc-disable(?:-line)?|scalastyle:(?:off|ignore)|scalafix:(?:off|ok)"
    r"|resharper[ \t]+disable|luacheck:[ \t]*(?:push[ \t]+)?ignore)"
    r"|(?<!\w)@diagnostic[ \t]+disable(?:-next-line|-line)?)(?![\w-])",
    re.IGNORECASE,
)
_COMMENT_SUPPRESSION = {
    # Matched at the comment's opener. Dart's analyzer reads "// ignore: rule" and
    # "// ignore_for_file: rule" (not doc comments), Perl::Critic reads "## no critic";
    # elsewhere the words are prose.
    "dart": re.compile(r"//(?!/)[ \t]*(?P<s>ignore(?:_for_file)?[ \t]*:)"),
    "perl": re.compile(r"##[ \t]*(?P<s>no[ \t]+critic)(?![\w-])"),
}
_MARKDOWN_COMMENT = re.compile(r"<!--(?P<body>.{0,400}?)(?:-->|$)")
_QUIET_SUPPRESSION_CLASSES = frozenset({"test", "docs", "generated", "vendored", "minified"})
"""Classes where a suppression comment with no finding next to it is only a note."""
_NAMING_LINTS = frozenset({"non_snake_case", "non_camel_case_types", "non_upper_case_globals"})


def _naming_only(lints: str) -> bool:
    """Does a Rust ``allow(...)`` list (the text inside the parentheses) name only naming lints?"""
    names = [n.strip() for n in lints.split(",") if n.strip()]
    return bool(names) and all(n in _NAMING_LINTS for n in names)


_BROAD_ANNOTATION = re.compile(
    r"^#[ \t]*!|^@file:|\b(?:warnings|clippy::all|clippy::pedantic|clippy::restriction)\b"
    r"|\"all\"|-Weverything\b|\"-Wall\"|^@nowarn(?:[ \t]*\([ \t]*\))?$"
    r"|^#[ \t]*pragma[ \t]+warning[ \t]+disable$"
)
_C_PRAGMA = re.compile(
    r"^[ \t]*#[ \t]*pragma[ \t]+(?:(?:GCC|clang)[ \t]+diagnostic[ \t]+ignored(?![\w-])"
    r"|warning[ \t]*\([ \t]*disable(?![\w-]))"
)
_C_PRAGMA_OPERATOR = re.compile(r"(?<![\w$])(?:(_Pragma)|__pragma)[ \t]*\([ \t]*")
_C_PRAGMA_LITERAL = re.compile(r'[ \t]*L?"')
_C_PRAGMA_CLOSE = re.compile(r"[ \t]*\)")
_C_PRAGMA_ARGUMENT_CHARS = 512
"""A ``__pragma`` argument longer than this is not read (and not a suppression)."""
_C_PRAGMA_ESCAPES = re.compile(r'(?:[^\\]|\\["\\])*')
_C_PRAGMA_UNESCAPE = re.compile(r'\\(["\\])')


def _c_pragma_operator(window: str, code: str) -> tuple[int, re.Match[str]] | None:
    """The first ``_Pragma("...")`` or ``__pragma(...)`` suppression in ``window``.

    ``code`` is the masked ``window``. Returns the operator's index and ``_C_PRAGMA``'s
    match on the equivalent ``#pragma`` line. A ``_Pragma`` string is read raw from
    ``window``: one literal or adjacent ones, optionally ``L``, with no escape but ``\\"``
    and ``\\\\``. ``__pragma``'s argument is code, up to its closing parenthesis within
    ``_C_PRAGMA_ARGUMENT_CHARS``.
    """
    for m in _C_PRAGMA_OPERATOR.finditer(code):
        pos = m.end()
        if m.group(1):
            pieces: list[str] = []
            while len(pieces) < 8 and (lit := _C_PRAGMA_LITERAL.match(code, pos)) is not None:
                close = code.find('"', lit.end())
                if close < 0:
                    break
                pieces.append(window[lit.end() : close])
                pos = close + 1
            raw = "".join(pieces)
            if not pieces or not _C_PRAGMA_ESCAPES.fullmatch(raw):
                continue
            if _C_PRAGMA_CLOSE.match(code, pos) is None:
                continue
            body = _C_PRAGMA_UNESCAPE.sub(r"\1", raw)
        else:
            depth, close = 1, -1
            for i in range(pos, min(len(code), pos + _C_PRAGMA_ARGUMENT_CHARS)):
                if code[i] == "(":
                    depth += 1
                elif code[i] == ")":
                    depth -= 1
                    if depth == 0:
                        close = i
                        break
            if close < 0:
                continue
            body = window[pos:close]
        pragma = _C_PRAGMA.match("#pragma " + body)
        if pragma is not None:
            return m.start(), pragma
    return None


def _c_pragma_operator_hit(number: int, window: LineText, code: str) -> Hit | None:
    """A pragma operator suppression, reported as its ``#pragma`` form would be."""
    found = _c_pragma_operator(window, code)
    if found is None:
        return None
    at, m = found
    evidence = _code_evidence(LineText(m.string), m.string, m)
    return Hit(
        number,
        column=window.column(at),
        message=f"Suppression attribute: {_short(' '.join(m.group().split()), 40)}",
        evidence=evidence,
        severity=WARNING if _BROAD_ANNOTATION.search(evidence) else NOTE,
    )


_CODE_SUPPRESSION = {
    "rust": re.compile(r"#!?\[[ \t]*allow[ \t]*\("),
    "java": re.compile(r"@Suppress(?:FB)?Warnings[ \t]*\("),
    "groovy": re.compile(r"@SuppressWarnings[ \t]*\("),
    "kotlin": re.compile(r"@(?:file:)?Suppress(?:Warnings)?[ \t]*\("),
    "scala": re.compile(r"@(?:SuppressWarnings[ \t]*\(|nowarn(?![\w-])(?:[ \t]*\()?)"),
    "csharp": re.compile(
        r"^[ \t]*#[ \t]*pragma[ \t]+warning[ \t]+disable(?![\w-])"
        r"|[\[,][ \t]*(?:(?:assembly|module)[ \t]*:[ \t]*)?(?:\w{1,40}\.){0,6}"
        r"(?:Unconditional)?SuppressMessage(?:Attribute)?[ \t]*\("
    ),
    "powershell": re.compile(
        r"\[[ \t]*(?:\w{1,40}\.){0,6}SuppressMessage(?:Attribute)?[ \t]*\(", re.IGNORECASE
    ),
    "c": _C_PRAGMA,
    "cpp": _C_PRAGMA,
    "objc": _C_PRAGMA,
}
"""Suppressions written as code: attributes, annotations and pragmas, matched on masked code."""


def _code_evidence(window: LineText, code: str, m: re.Match[str]) -> str:
    """The annotation through its closing parenthesis, or a pragma up to a trailing comment."""
    if m.group().endswith("("):
        close = window.find(")", m.end())
        return " ".join(window[m.start() : close + 1 if close >= 0 else m.end() + 60].split())
    if m.group().startswith("@"):
        return m.group()  # an annotation without arguments
    end = len(code)
    for marker in ("//", "/*"):
        found = code.find(marker, m.end())
        if 0 <= found < end:
            end = found
    return " ".join(window[m.start() : min(end, m.start() + 120)].split())


@rule(
    id="agent/suppression-added",
    severity="error",
    title="Suppression added",
    scope="line",
    rationale=(
        "A suppression comment switches a check off for the code next to it. When it sits "
        "next to a CodeVeto finding, the engine reports this rule at that finding's severity "
        "(the ignore is not applied, SPEC 7.3). Every other added or edited suppression "
        "(codeveto-ignore, noqa, type: ignore, pyright: ignore, eslint-disable, @ts-ignore, "
        "@ts-expect-error, @ts-nocheck, $FlowFixMe, tslint:disable, nolint, shellcheck "
        "disable, NOSONAR, NOPMD, nosec, gitleaks:allow, trufflehog:ignore, zizmor: ignore, "
        "codeql[...], markdownlint-disable in a Markdown HTML comment, NOLINT and "
        "NOLINTNEXTLINE, rubocop:disable, phpcs:ignore, @phpstan-ignore, @psalm-suppress, "
        "swiftlint:disable, Dart ignore: and ignore_for_file:, Perl ## no critic, "
        "credo:disable, tfsec:ignore, checkov:skip, trivy:ignore, codenarc-disable, "
        "scalastyle:off and similar, plus Rust #[allow(...)], Java @SuppressWarnings and "
        "@SuppressFBWarnings, Groovy @SuppressWarnings, Kotlin @Suppress, Scala @nowarn, C# "
        "[SuppressMessage] and #pragma warning disable, PowerShell SuppressMessageAttribute "
        "and C and C++ diagnostic pragmas) is a warning: once merged, an unchanged ignore "
        "can waive later "
        "changes to the same line. It is a note for a comment in a test, documentation, "
        "generated, vendored or minified file, and for an annotation that names specific "
        "lints on one item, which code bases use on purpose and densely (10 per 1,000 lines "
        "of Cargo registry crates; rust/allow-attribute also shows each Rust one), and a Rust "
        "allow of naming lints only (non_snake_case, non_camel_case_types, "
        "non_upper_case_globals: FFI bindings keep C's names) is not reported. "
        "codeveto-ignore, and module- or file-wide or catch-all annotations (#![allow], "
        '@file:Suppress, warnings, clippy::all, "all", a bare @nowarn, #pragma warning '
        "disable without codes, -Weverything), stay warnings."
    ),
    hint="Fix the finding instead, or record a reviewed exception in the trusted config.",
    tags={"agent", "suppression"},
)
def suppression_added(ctx: FileContext) -> Iterator[Hit]:
    text = ctx.new_text
    if not text or not ctx.added_lines:
        return
    index = ctx.line_index
    added = ctx.added_lines
    reported: set[int] = set()
    quiet = ctx.file_class in _QUIET_SUPPRESSION_CLASSES
    own_syntax = _COMMENT_SUPPRESSION.get(ctx.language)
    # (opener, content start, content end) of each comment body
    bodies = [(c.start, c.content_start, c.content_end) for c in ctx.comments()]
    if ctx.language == "markdown":
        for number, window in ctx.changed_lines():
            base = index.line_start(number) + window.offset
            for m in _MARKDOWN_COMMENT.finditer(window):
                bodies.append((base + m.start(), base + m.start("body"), base + m.end("body")))
    for opener, content_start, content_end in bodies:
        content = text[content_start:content_end]
        found = [(m.start(), m.group()) for m in _SUPPRESSION.finditer(content)]
        if own_syntax is not None:
            m = own_syntax.match(text, opener, content_end)
            if m is not None and m.start("s") >= content_start:
                found.append((m.start("s") - content_start, m.group("s")))
        for begin, word in found:
            offset = content_start + begin
            line = index.line_of(offset)
            if line not in added or line in reported:
                continue
            reported.add(line)
            tail = content[begin : begin + 80].split("--", 1)[0]
            directive = " ".join(tail.split()).lower()
            own = directive.startswith("codeveto-ignore")
            yield Hit(
                line,
                column=offset - index.line_start(line) + 1,
                message=f"Suppression comment: {_short(word, 40)}",
                evidence=directive,
                severity=NOTE if quiet and not own else WARNING,
            )
    pattern = _CODE_SUPPRESSION.get(ctx.language)
    if pattern is None:
        return
    masked = ctx.masked_code
    for number, window in ctx.changed_lines():
        if number in reported:
            continue
        start = index.line_start(number) + window.offset
        code = masked[start : start + len(window)]
        m = pattern.search(code)
        if m is None and pattern is _C_PRAGMA:
            hit = _c_pragma_operator_hit(number, window, code)
            if hit is not None:
                yield hit
            continue
        if m is not None:
            close = window.find(")", m.end())
            evidence = _code_evidence(window, code, m)
            if ctx.language == "rust" and close >= 0 and _naming_only(window[m.end() : close]):
                continue
            word = m.group().lstrip(" \t,")
            yield Hit(
                number,
                column=window.column(m.end() - len(word)),
                message=f"Suppression attribute: {_short(' '.join(word.split()), 40)}",
                evidence=evidence,
                severity=WARNING if _BROAD_ANNOTATION.search(evidence) else NOTE,
            )


# --- Encoded payloads ---------------------------------------------------------------------

_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{120,4000}={0,2}")
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){64,2000}(?![0-9A-Fa-f])")
_ESCAPE_RUN = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){24,1000}")


def _readable(data: bytes) -> bool:
    """Does ``data`` decode to natural text (words and spaces), not binary or a token?"""
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not decoded:
        return False
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\t")
    spaces = decoded.count(" ") + decoded.count("\n")
    return printable >= 0.95 * len(decoded) and spaces >= max(3, len(decoded) // 40)


def _decoded_payloads(window: str) -> Iterator[tuple[int, str, str]]:
    for m in _BASE64_RUN.finditer(window):
        run = m.group().rstrip("=")
        if not (re.search(r"[a-z]", run) and re.search(r"[A-Z]", run) and re.search(r"[0-9]", run)):
            continue
        alphabet = run.replace("-", "+").replace("_", "/")
        try:
            data = binascii.a2b_base64(alphabet + "=" * (-len(alphabet) % 4))
        except (binascii.Error, ValueError):
            continue
        if _readable(data):
            yield m.start(), "base64", m.group()
    for m in _HEX_RUN.finditer(window):
        if _readable(bytes.fromhex(m.group())):
            yield m.start(), "hex", m.group()
    for m in _ESCAPE_RUN.finditer(window):
        data = bytes(int(m.group()[k + 2 : k + 4], 16) for k in range(0, len(m.group()), 4))
        if _readable(data):
            yield m.start(), "\\x-escaped", m.group()


@rule(
    id="agent/encoded-payload",
    severity="note",
    title="Encoded text payload",
    scope="line",
    rationale=(
        "A long base64, hex or \\x-escaped run that decodes to readable text hides that text "
        "from reviewers and from text-based checks, while a model or a program can still "
        "decode and follow it. Encoded binary data (images, keys, hashes) is not reported."
    ),
    hint="Store the text in readable form, or explain in the change why it must be encoded.",
    tags={"agent", "obfuscation"},
)
def encoded_payload(ctx: FileContext) -> Iterator[Hit]:
    for number, window in ctx.changed_lines():
        if len(window) < 96:
            continue
        for start, kind, run in _decoded_payloads(window):
            yield Hit(
                number,
                column=window.column(start),
                message=f"Text hidden in a {kind} run of {len(run)} characters",
                evidence=run[:48],
            )
            break
