"""CI pack (SPEC 6.1): GitHub Actions, Forgejo and Gitea workflows and composite actions.

Workflow structure comes from ``FileContext.yaml`` (the bounded ``yamlish``
reader) and ``run:`` scripts from ``FileContext.embedded_scripts()``, lexed
as shell where the step's shell is a POSIX shell. Nothing here regexes the
raw YAML for structure. A file ``yamlish`` cannot read fully is already
``partial`` (the engine reports that); rules check what it did read.

Most rules are ``line`` rules with ``evidence``: the engine runs them on the
old side too and drops findings that already existed, so editing a line next
to old debt does not re-report it. ``ci/*`` findings cannot be ignored inline
(SPEC 7.3), so the ``error`` rules are deliberately narrow.
"""

from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property

from codeveto import lexers
from codeveto.embedded import Embedded
from codeveto.lexers import CommentSpan, StringSpan
from codeveto.model import FileStatus
from codeveto.rules._placeholders import is_placeholder
from codeveto.rules.base import FileContext, Hit, PartialCoverage, rule
from codeveto.yamlish import (
    Resolver,
    YamlAlias,
    YamlEntry,
    YamlMap,
    YamlNode,
    YamlResult,
    YamlScalar,
    YamlSeq,
)

_WORKFLOW = {"workflow"}
_YAML = {"yaml"}

# --- Workflow model -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Step:
    """One step of a job or of a composite action."""

    node: YamlMap
    line: int
    uses: YamlScalar | None
    run: YamlScalar | None
    with_: YamlMap | None
    env: YamlMap | None
    cond: str


@dataclass(frozen=True, slots=True)
class Job:
    """One job (``id`` is ``""`` for the steps of a composite action)."""

    id: str
    line: int
    end_line: int
    node: YamlMap
    steps: tuple[Step, ...]
    env: YamlMap | None
    cond: str


@dataclass(frozen=True, slots=True)
class Workflow:
    """One YAML document of a workflow or action file."""

    root: YamlMap
    triggers: tuple[tuple[str, int], ...]
    jobs: tuple[Job, ...]
    env: YamlMap | None
    is_action: bool

    def has_trigger(self, *names: str) -> bool:
        return any(name in names for name, _ in self.triggers)


def _scalar(node: YamlNode | None) -> YamlScalar | None:
    return node if isinstance(node, YamlScalar) else None


def _map(node: YamlNode | None) -> YamlMap | None:
    return node if isinstance(node, YamlMap) else None


def _text(node: YamlNode | None) -> str:
    scalar = _scalar(node)
    return scalar.value if scalar is not None else ""


def _triggers(node: YamlNode | None, line: int) -> tuple[tuple[str, int], ...]:
    if isinstance(node, YamlScalar):
        return ((node.value.strip(), node.start_line),) if node.value.strip() else ()
    if isinstance(node, YamlSeq):
        return tuple(
            (item.value.strip(), item.start_line)
            for item in node.items
            if isinstance(item, YamlScalar) and item.value.strip()
        )
    if isinstance(node, YamlMap):
        return tuple((e.key_text, e.key_line) for e in node.entries)
    return ()


def _steps(node: YamlNode | None) -> tuple[Step, ...]:
    if not isinstance(node, YamlSeq):
        return ()
    out: list[Step] = []
    for item in node.items:
        step = _map(item)
        if step is None:
            continue
        out.append(
            Step(
                node=step,
                line=step.start_line,
                uses=_scalar(step.get("uses")),
                run=_scalar(step.get("run")),
                with_=_map(step.get("with")),
                env=_map(step.get("env")),
                cond=_text(step.get("if")),
            )
        )
    return tuple(out)


# Nodes visited while resolving one document's aliases and merge keys, as a multiple
# of the nodes written; past it the rest stays unresolved and the file is partial
# (an alias bomb, not a workflow).
_RESOLVE_FACTOR = 8
_RESOLVE_MIN = 2_000


class _Expander:
    """A copy of a document with aliases replaced by their anchors and ``<<`` merged.

    GitHub Actions accepts anchors, aliases and merge keys, so ``run: *script``
    and ``- <<: *step`` must read like the text they stand for. Nodes keep the
    lines of their definitions (as ``FileContext.embedded_scripts()`` does).
    """

    def __init__(self, nodes: Resolver, budget: int) -> None:
        self.nodes = nodes
        self.budget = budget

    def node(self, node: YamlNode | None, depth: int = 0) -> YamlNode | None:
        node = self.nodes.deref(node)
        if node is None or isinstance(node, YamlScalar) or depth > 64:
            return node
        if self.budget <= 0:
            return node
        self.budget -= 1
        if isinstance(node, YamlSeq):
            return dataclasses.replace(
                node, items=tuple(self.node(item, depth + 1) for item in node.items)
            )
        if not isinstance(node, YamlMap):
            return node
        entries: list[YamlEntry] = []
        seen: set[str] = set()
        merges: list[YamlNode | None] = []
        for entry in node.entries:
            if entry.key_text == "<<" and isinstance(entry.key, YamlScalar):
                merge = self.nodes.deref(entry.value)
                merges.extend(merge.items if isinstance(merge, YamlSeq) else (merge,))
                continue
            seen.add(entry.key_text)
            entries.append(dataclasses.replace(entry, value=self.node(entry.value, depth + 1)))
        for source in merges:
            merged = self.node(source, depth + 1)
            for entry in merged.entries if isinstance(merged, YamlMap) else ():
                if entry.key_text not in seen:
                    seen.add(entry.key_text)
                    entries.append(entry)
        return dataclasses.replace(node, entries=tuple(entries))


def _references(root: YamlNode | None) -> tuple[bool, int]:
    """``(holds an alias or a << key, number of nodes)`` of the tree as written."""
    pending: list[YamlNode | None] = [root]
    found = False
    count = 0
    while pending:
        node = pending.pop()
        count += 1
        if isinstance(node, YamlAlias):
            found = True
        elif isinstance(node, YamlMap):
            for entry in node.entries:
                found = found or entry.key_text == "<<"
                pending.append(entry.value)
        elif isinstance(node, YamlSeq):
            pending.extend(node.items)
    return found, count


def _resolved(root: YamlNode | None) -> tuple[YamlNode | None, bool]:
    """``(root with aliases and merge keys resolved, complete)``."""
    found, count = _references(root)
    if not found:
        return root, True
    expander = _Expander(Resolver(root), max(_RESOLVE_MIN, _RESOLVE_FACTOR * count))
    resolved = expander.node(root)
    return resolved, expander.budget > 0


def workflows(result: YamlResult | None) -> Iterator[Workflow]:
    """The workflow or action documents ``yamlish`` could read, aliases resolved.

    Raises :class:`PartialCoverage` after the last document when a document's
    aliases expand past the resolution budget.
    """
    if result is None:
        return
    incomplete = False
    for document in result.documents:
        resolved, complete = _resolved(document.root)
        incomplete = incomplete or not complete
        root = _map(resolved)
        if root is None:
            continue
        on = root.entry("on")
        triggers = _triggers(on.value, on.key_line) if on is not None else ()
        jobs: list[Job] = []
        jobs_map = _map(root.get("jobs"))
        if jobs_map is not None:
            for entry in jobs_map.entries:
                job = _map(entry.value)
                if job is None:
                    continue
                jobs.append(
                    Job(
                        id=entry.key_text,
                        line=entry.key_line,
                        end_line=job.end_line,
                        node=job,
                        steps=_steps(job.get("steps")),
                        env=_map(job.get("env")),
                        cond=_text(job.get("if")),
                    )
                )
        runs = _map(root.get("runs"))
        is_action = runs is not None and jobs_map is None
        if runs is not None and jobs_map is None:
            jobs.append(
                Job(
                    id="",
                    line=root.entry("runs").key_line,  # type: ignore[union-attr]
                    end_line=runs.end_line,
                    node=runs,
                    steps=_steps(runs.get("steps")),
                    env=None,
                    cond="",
                )
            )
        yield Workflow(
            root=root,
            triggers=triggers,
            jobs=tuple(jobs),
            env=_map(root.get("env")),
            is_action=is_action,
        )
    if incomplete:
        raise PartialCoverage("workflow aliases expand past the resolution limit")


def _column(ctx: FileContext, line: int, needle: str) -> int | None:
    if not needle or line > len(ctx.lines):
        return None
    index = ctx.lines[line - 1].find(needle)
    return index + 1 if index >= 0 else None


def _action_name(uses: str) -> str:
    """``owner/repo[/path]`` of a ``uses:`` value, lower-cased, without ``@ref`` or host."""
    name = uses.strip().split("@", 1)[0].strip().lower()
    for prefix in ("https://", "http://"):
        if name.startswith(prefix):
            name = name[len(prefix) :].split("/", 1)[-1]
    return name.rstrip("/")


def _is_action(step: Step, name: str) -> bool:
    return step.uses is not None and _action_name(step.uses.value) == name


# --- Expressions ----------------------------------------------------------------------

_EXPR_OPEN = "${{"
_EXPR_CLOSE = "}}"
_MAX_EXPR = 2000


@dataclass(frozen=True, slots=True)
class Expr:
    start: int
    end: int
    inner: str


def expressions(text: str) -> Iterator[Expr]:
    """Each ``${{ ... }}`` in ``text`` (an unterminated one runs to the end)."""
    pos = 0
    while True:
        start = text.find(_EXPR_OPEN, pos)
        if start < 0:
            return
        close = text.find(_EXPR_CLOSE, start + 3, start + 3 + _MAX_EXPR)
        end = len(text) if close < 0 else close + 2
        yield Expr(start, end, text[start + 3 : end - 2 if close >= 0 else end])
        pos = end


_INDEX = re.compile(r"\[\s{0,3}(?:'([^'\]]{1,100})'|\"([^\"\]]{1,100})\"|(\*|[0-9]{1,6}))\s{0,3}\]")
_STRING_LITERAL = re.compile(r"'[^']{0,500}'")
_NOT_TEXT = re.compile(r"==|!=|<|>|&&|!")
_CALL = re.compile(r"([A-Za-z_][A-Za-z0-9_]{0,50})\s{0,5}\(")
_TEXT_FUNCTIONS = frozenset({"tojson", "fromjson", "format", "join"})


def _normalize(inner: str) -> str:
    """``a['b'][0]`` as ``a.b.*`` so one pattern covers both spellings."""

    def repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2)
        return "." + name if name else ".*"

    return _INDEX.sub(repl, inner)


def yields_text(inner: str) -> bool:
    """Does the expression evaluate to text taken from its operands?

    A comparison, ``&&``, ``!`` or a call other than ``toJSON``,
    ``fromJSON``, ``format`` and ``join`` makes it a condition or a derived
    value (``contains(...)`` is a boolean); those are not injectable. Apply
    it to the operands of :func:`value_operands`, not to a whole
    ``a && b || c`` chain.
    """
    code = _STRING_LITERAL.sub("''", inner)
    if _NOT_TEXT.search(code):
        return False
    return all(m.group(1).lower() in _TEXT_FUNCTIONS for m in _CALL.finditer(code))


def _scan(text: str, start: int = 0) -> Iterator[tuple[int, int]]:
    """``(offset, depth)`` of each character outside ``'...'`` literals, depth before it."""
    depth = 0
    i = start
    n = len(text)
    while i < n:
        c = text[i]
        if c == "'":
            j = text.find("'", i + 1)
            while 0 <= j < n - 1 and text[j + 1] == "'":
                j = text.find("'", j + 2)
            i = n if j < 0 else j + 1
            continue
        yield i, depth
        if c in "([":
            depth += 1
        elif c in ")]":
            depth = max(depth - 1, 0)
        i += 1


def split_top(text: str, op: str) -> list[str]:
    """``text`` split at ``op`` (``&&`` or ``||``) outside parentheses and string literals."""
    parts: list[str] = []
    start = 0
    skip = -1
    for i, depth in _scan(text):
        if i < skip or depth or not text.startswith(op, i):
            continue
        parts.append(text[start:i])
        start = skip = i + len(op)
    parts.append(text[start:])
    return parts


def unwrap(text: str) -> str:
    """``text`` without whitespace and parentheses that enclose all of it."""
    s = text.strip()
    for _ in range(8):
        if not (s.startswith("(") and s.endswith(")")):
            break
        closes = [i for i, depth in _scan(s) if depth == 1 and s[i] == ")"]
        if not closes or closes[0] != len(s) - 1:
            break
        s = s[1:-1].strip()
    return s


def value_operands(inner: str, depth: int = 0) -> list[str]:
    """The operands an expression's value can come from.

    ``a || b`` yields ``a`` or ``b``; ``a && b`` yields ``b`` (or a falsy
    ``a``), so ``cond && value || default``, GitHub's ternary idiom, yields
    ``value`` or ``default``. Anything else is one operand.
    """
    out: list[str] = []
    for part in split_top(inner, "||"):
        last = unwrap(split_top(part, "&&")[-1])
        nested = len(split_top(last, "||")) > 1 or len(split_top(last, "&&")) > 1
        if nested and depth < 4:
            out.extend(value_operands(last, depth + 1))
        else:
            out.append(last)
    return out


def text_operands(inner: str) -> list[str]:
    """The operands of :func:`value_operands` that put text into the result."""
    return [operand for operand in value_operands(inner) if yields_text(operand)]


_CONTEXT_REF = re.compile(
    r"(?<![A-Za-z0-9_.])(?:github|gitea|forgejo|forge)\.((?:event|head_ref)(?:\.[A-Za-z0-9_*-]{1,64}){0,8})",
    re.IGNORECASE,
)
_UNTRUSTED = re.compile(
    r"event\.(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|event\.(?:comment|review|review_comment)\.body"
    r"|event\.pull_request\.head\.(?:ref|label|repo\.default_branch)"
    r"|head_ref"
    r"|event\.(?:[a-z_]{1,40}\.)?head_commit\.(?:message|(?:author|committer)(?:\.[a-z_]{1,20})?)"
    r"|event\.commits(?:\.\*|\.[0-9]{1,6})?(?:\.(?:message|author|committer)(?:\.[a-z_]{1,20})?)?"
    r"|event\.pages(?:\.\*|\.[0-9]{1,6})?\.page_name"
    r"|event\.workflow_run\.(?:head_branch|display_title|head_repository\.description)"
    r"|event\.workflow_run\.pull_requests(?:\.\*|\.[0-9]{1,6})?\.head\.ref"
)
# Objects whose JSON (toJSON(github.event), ${{ github.event.issue }}) holds untrusted text.
_UNTRUSTED_PARENT = re.compile(
    r"event"
    r"|event\.(?:issue|pull_request|discussion|comment|review|review_comment|commits|pages)"
    r"|event\.(?:pull_request\.head|pull_request\.head\.repo)"
    r"|event\.(?:commits|pages)(?:\.\*|\.[0-9]{1,6})"
    r"|event\.(?:[a-z_]{1,40}\.)?head_commit"
    r"|event\.workflow_run(?:\.head_repository|\.pull_requests(?:\.\*|\.[0-9]{1,6})?(?:\.head)?)?"
)
# Other event text by GitHub's naming (body, title, message, ...): a warning.
_WEAK_UNTRUSTED = re.compile(
    r"event(?:\.[a-z0-9_*-]{1,64}){0,8}\.(?:body|title|message|email|label|head_ref"
    r"|default_branch|page_name|description|display_title|head_branch)"
    r"|event(?:\.[a-z0-9_*-]{1,64}){0,7}\.head\.ref"
)
_TRUSTED_EVENT = re.compile(
    r"event\.(?:repository|organization|enterprise|installation|inputs|sender|release|deployment"
    r"|deployment_status|label|milestone|client_payload|registry_package|package)\b"
    r"|.{0,500}\.base\."
)


def _context_paths(inner: str) -> Iterator[str]:
    for operand in text_operands(inner):
        for m in _CONTEXT_REF.finditer(_normalize(operand)):
            yield m.group(1).lower()


def untrusted_refs(inner: str) -> list[str]:
    """Attacker-controlled contexts the expression puts into its text, as ``github.<path>``."""
    return [
        "github." + path
        for path in _context_paths(inner)
        if _UNTRUSTED.fullmatch(path) or _UNTRUSTED_PARENT.fullmatch(path)
    ]


def weak_refs(inner: str) -> list[str]:
    """Other event text (by its name) the expression puts into its text: a weaker signal."""
    return [
        "github." + path
        for path in _context_paths(inner)
        if not (_UNTRUSTED.fullmatch(path) or _UNTRUSTED_PARENT.fullmatch(path))
        and _WEAK_UNTRUSTED.fullmatch(path)
        and not _TRUSTED_EVENT.match(path)
    ]


_SECRET_REF = re.compile(
    r"(?<![A-Za-z0-9_.])(?:secrets\.([A-Za-z_][A-Za-z0-9_-]{0,100})|github\.(token)\b)"
)


def secret_refs(inner: str) -> list[str]:
    """``secrets.NAME`` (and ``github.token``) the expression puts into its text."""
    out = []
    for operand in text_operands(inner):
        for m in _SECRET_REF.finditer(_normalize(operand)):
            out.append("secrets." + m.group(1) if m.group(1) else "github.token")
    return out


def _env_taint(*envs: YamlMap | None, refs: object) -> dict[str, str]:
    """Env names bound to an expression with a matching context, to that context."""
    found: dict[str, str] = {}
    for env in envs:
        if env is None:
            continue
        for entry in env.entries:
            value = _scalar(entry.value)
            if value is None:
                continue
            for expr in expressions(value.value):
                hits = refs(expr.inner)  # type: ignore[operator]
                if hits:
                    found[entry.key_text] = hits[0]
                    break
    return found


# --- Shell scripts --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Segment:
    """One simple command of a script: ``work[start:end]``, and what follows it."""

    start: int
    end: int
    sep: str
    words: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class Group:
    """A ``( )``/``{ }`` group or ``$( )``/backtick substitution around some segments.

    ``after`` indexes the segment that follows the group's closing (it
    holds the group's redirections and the separator after it); ``outer``
    indexes the segment that opens a substitution (the command it is part
    of). ``kind`` is ``(``, ``{``, ``$(``, a backtick, or ``?`` for a
    structure that cannot be placed (``<(``, ``f()``, unbalanced groups).
    """

    kind: str
    outer: int
    after: int


_UNCLEAR = Group("?", -1, -1)


class Script:
    """A ``run:`` script lexed as shell, with ``${{ }}`` expressions held aside.

    ``work`` is the text with each expression replaced by ``Q`` characters
    of the same length (so the lexer sees a plain word and offsets stay);
    ``masked`` is ``work`` with string and comment interiors blanked.
    """

    def __init__(self, embedded: Embedded) -> None:
        text = embedded.text
        self.embedded = embedded
        self.text = text
        self.exprs = tuple(expressions(text))
        self.expr_starts = [e.start for e in self.exprs]
        work = list(text)
        for e in self.exprs:
            for i in range(e.start, e.end):
                if work[i] not in "\r\n":
                    work[i] = "Q"
        self.work = "".join(work)
        self.lex = lexers.lex(self.work, "shell")
        self.masked = lexers.mask(self.work, self.lex)
        strings, comments = lexers.flatten(self.lex)
        self._spans: list[StringSpan | CommentSpan] = sorted(
            [*strings, *comments], key=lambda s: s.start
        )
        self._starts = [s.start for s in self._spans]
        reach = 0
        self._reach: list[int] = []
        for span in self._spans:
            reach = max(reach, span.end)
            self._reach.append(reach)
        top = [s for s in self.lex.spans if isinstance(s, StringSpan)]
        self._top = [(s.start, s.end) for s in top]
        self._top_starts = [s.start for s in top]
        self.heredocs = [s for s in strings if s.kind == "heredoc"]
        self.segments = tuple(self._split())

    def line_of(self, offset: int) -> int:
        return self.embedded.line_of(offset)

    def in_string(self, pos: int) -> bool:
        k = bisect.bisect_right(self._top_starts, pos) - 1
        return k >= 0 and self._top[k][0] <= pos < self._top[k][1]

    def context(self, pos: int) -> str:
        """``code``, ``comment``, ``expanded`` (inside a string, expanded) or ``literal``."""
        k = bisect.bisect_right(self._starts, pos) - 1
        inner: StringSpan | CommentSpan | None = None
        while k >= 0 and self._reach[k] > pos:
            span = self._spans[k]
            if span.start <= pos < span.end:
                inner = span  # the containing span that starts last is the innermost
                break
            k -= 1
        if inner is None:
            return "code"
        if isinstance(inner, CommentSpan):
            return "comment"
        if any(i.start <= pos + 2 and pos < i.end for i in inner.interpolations):
            return "expanded"
        return "literal"

    def var_refs(self, start: int = 0, end: int | None = None) -> Iterator[tuple[int, str]]:
        """``(offset, name)`` of each ``$NAME``/``${NAME}`` the shell expands."""
        end = len(self.work) if end is None else end
        for m in _VAR.finditer(self.work, start, end):
            if self.context(m.start()) in ("code", "expanded"):
                yield m.start(), m.group(1) or m.group(2)

    def word(self, span: tuple[int, int]) -> str:
        return _unquote(self.work[span[0] : span[1]])

    def _words(self, start: int, end: int) -> tuple[tuple[int, int], ...]:
        words: list[tuple[int, int]] = []
        i = start
        masked = self.masked
        while i < end:
            while i < end and masked[i] in " \t\r\n" and not self.in_string(i):
                i += 1
            if i >= end:
                break
            j = i
            while j < end and not (masked[j] in " \t\r\n" and not self.in_string(j)):
                j += 1
            words.append((i, j))
            i = j
        return tuple(words)

    def _split(self) -> Iterator[Segment]:
        masked = self.masked
        n = len(masked)
        start = i = 0
        while i < n:
            c = masked[i]
            sep = ""
            width = 1
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c in "\n;()`":
                sep = c
            elif c == "|":
                if masked.startswith("||", i):
                    sep, width = "||", 2
                else:
                    sep, width = "|", 2 if masked.startswith("|&", i) else 1
            elif c == "&":
                if masked.startswith("&&", i):
                    sep, width = "&&", 2
                elif not (i + 1 < n and masked[i + 1] == ">") and not (
                    i > 0 and masked[i - 1] in "<>"
                ):
                    sep = "&"
            if sep and not self.in_string(i):
                yield Segment(start, i, sep, self._words(start, i))
                start = i + width
            i += width if sep else 1
        if start < n:
            yield Segment(start, n, "", self._words(start, n))

    def enclosing(self, k: int) -> Group | None:
        """The innermost group around ``segments[k]``, ``None`` at top level."""
        return self._groups[k]

    @cached_property
    def _groups(self) -> tuple[Group | None, ...]:
        segments = self.segments
        opened: list[tuple[str, int]] = []  # kind and outer of each group, by id
        after: list[int] = []
        stack: list[int] = []  # ids of the groups open at this segment
        owner: list[int] = []  # the innermost one, -1 at top level
        unclear = (_UNCLEAR,) * len(segments)

        def push(kind: str, outer: int) -> None:
            stack.append(len(opened))
            opened.append((kind, outer))
            after.append(-1)

        for i, seg in enumerate(segments):
            words = [self.work[a:b] for a, b in seg.words]
            if words and words[0] == "}":
                if not stack or opened[stack[-1]][0] != "{":
                    return unclear
                after[stack.pop()] = i
            for w in words:
                if w == "{":
                    push("{", i)
                elif w not in _PREFIX_WORDS:
                    break
            owner.append(stack[-1] if stack else -1)
            if seg.sep == "(":
                if self.masked[seg.start : seg.end].rstrip(" \t").endswith("$"):
                    push("$(", i)
                else:
                    push("(" if all(w in _PREFIX_WORDS for w in words) else "?", i)
            elif seg.sep == ")":
                if not stack or opened[stack[-1]][0] in ("{", "`"):
                    return unclear
                after[stack.pop()] = i + 1
            elif seg.sep == "`":
                if stack and opened[stack[-1]][0] == "`":
                    after[stack.pop()] = i + 1
                else:
                    push("`", i)
        if stack:
            return unclear
        groups = [Group(kind, outer, after[g]) for g, (kind, outer) in enumerate(opened)]
        return tuple(groups[g] if g >= 0 else None for g in owner)

    def chain(self, k: int) -> tuple[int, bool, Command | None]:
        """The simple command ``segments[k]`` belongs to, across substitutions.

        A segment that starts where a ``$( )`` or backtick substitution
        closes continues the command that opened it (``echo $(date) "$S"``),
        back through chained substitutions. Returns the index of the
        command's first segment, whether a segment of it before ``k``
        redirects standard output, and the command once its name has been
        reached by ``k`` (else ``None``); its ``args`` are the whole
        command's.
        """
        return self._chains[k]

    @cached_property
    def _chains(self) -> tuple[tuple[int, bool, Command | None], ...]:
        segments = self.segments
        first: list[int] = []  # the chain's first segment, per segment
        redirected: list[bool] = []  # a stdout redirect before this segment
        counts: list[int] = []  # words of the chain up to this segment
        words: dict[int, list[tuple[int, int]]] = {}  # every word of each chain
        for k, seg in enumerate(segments):
            prev = -1
            if k > 0 and segments[k - 1].sep in (")", "`"):
                group = self.enclosing(k - 1)
                if group is not None and group.kind in ("$(", "`") and group.after == k:
                    prev = group.outer
            if prev < 0:
                first.append(k)
                redirected.append(False)
                counts.append(0)
            else:
                p = segments[prev]
                first.append(first[prev])
                redirected.append(
                    redirected[prev] or _stdout_redirected(self.masked[p.start : p.end])
                )
                counts.append(counts[prev])
            words.setdefault(first[k], []).extend(seg.words)
            counts[k] += len(seg.words)
        cmds: dict[int, Command | None] = {}
        for o, ws in words.items():
            last = segments[o]
            cmds[o] = command(self, Segment(last.start, last.end, last.sep, tuple(ws)))
        out = []
        for k in range(len(segments)):
            cmd = cmds[first[k]]
            reached = cmd is not None and cmd.index < counts[k]
            out.append((first[k], redirected[k], cmd if reached else None))
        return tuple(out)


_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]{0,100})|([A-Za-z_][A-Za-z0-9_]{0,100}))")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,100}=")
_PREFIX_WORDS = frozenset(
    {"command", "builtin", "exec", "nohup", "time", "!", "{", "then", "do", "else", "elif", "if"}
    | {"while", "until", "xargs", "busybox"}
)
_SUDO_ARG_OPTIONS = frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"})


def _unquote(word: str) -> str:
    return word.replace('"', "").replace("'", "").lstrip("\\")


@dataclass(frozen=True, slots=True)
class Command:
    """The command word of a segment: its name, argument words and whether sudo ran it."""

    name: str
    index: int
    args: tuple[str, ...]
    sudo: bool


def command(script: Script, seg: Segment) -> Command | None:
    words = [script.word(w) for w in seg.words]
    i = 0
    sudo = False
    while i < len(words):
        w = words[i]
        if _ASSIGNMENT.match(w) or w in _PREFIX_WORDS:
            i += 1
        elif w in ("sudo", "doas"):
            sudo = True
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in _SUDO_ARG_OPTIONS else 1
        elif w == "env":
            i += 1
            while i < len(words) and (words[i].startswith("-") or _ASSIGNMENT.match(words[i])):
                i += 1
        else:
            name = w.rsplit("/", 1)[-1]
            return Command(name, i, tuple(words[i + 1 :]), sudo)
    return None


def shell_scripts(ctx: FileContext) -> Iterator[Script]:
    """The ``run:`` scripts of the file that run in a POSIX shell."""
    for embedded in ctx.embedded_scripts():
        if embedded.source == "workflow-run" and embedded.language == "shell":
            yield Script(embedded)


def _scripts_by_line(ctx: FileContext) -> dict[int, Embedded]:
    return {e.start_line: e for e in ctx.embedded_scripts() if e.source == "workflow-run"}


def _run_start(run: YamlScalar) -> int:
    return run.line_map[0][1] if run.line_map else run.start_line


def _offset_line(scalar: YamlScalar, offset: int) -> int:
    return scalar.line_of(offset)


# --- untrusted-checkout -------------------------------------------------------------

_HEAD_REF = re.compile(
    r"(?<![A-Za-z0-9_.])(?:github|gitea|forgejo|forge)\.(?:"
    r"event\.pull_request\.head\.(?:sha|ref)"
    r"|event\.pull_request\.merge_commit_sha"
    r"|head_ref"
    r"|event\.workflow_run\.head_(?:sha|branch)"
    r"|event\.workflow_run\.head_commit\.id"
    r")\b"
    r"|refs/pull/[^/\s]{1,80}/(?:merge|head)"
)
_MUTABLE_HEAD = re.compile(r"head\.ref|head_ref|head_branch|pull/")
_PULL_REF = re.compile(r"(?<![A-Za-z0-9_-])(?:refs/)?pull/[^/\s]{1,80}/(merge|head)\b")
_API_HEAD = re.compile(
    r"(?<![A-Za-z0-9_.])steps\.([A-Za-z0-9_-]{1,100})\.outputs\.[A-Za-z0-9_.*-]{0,200}"
)
# A step that reads a pull request's head from the API (gh pr view, pulls.get).
_API_HEAD_STEP = re.compile(
    r"headRef(?:Oid|Name)|\bhead\.(?:sha|ref)\b|\bhead_(?:sha|ref)\b|\.head\b"
)
_API_PR_READ = re.compile(r"\bgh\s{1,10}(?:pr\s{1,10}view|api\b)|\bpulls\.get\b|/pulls/")
_PRIVILEGED = ("pull_request_target", "workflow_run", "issue_comment")
_HEAD_REPO = re.compile(
    r"(?<![A-Za-z0-9_.])github\.event\.(?:pull_request\.head\.repo\.full_name"
    r"|workflow_run\.head_repository\.full_name)\b"
)
_RUN_CHECKOUT = re.compile(
    r"\bgh\s{1,10}pr\s{1,10}checkout\b"
    r"|\bgit\s{1,10}(?:fetch|checkout|switch|reset|pull)\b[^\n;&|]{0,300}"
    r"(?:(?<![A-Za-z0-9_-])pull/[^/\s]{1,80}/(?:head|merge)\b|\x01\x01)"
)
_SAME_REPO_GUARD = re.compile(
    r"(?:[^\s!=|&]{0,200}\.)?head\.repo\.full_name\s{0,5}==\s{0,5}github\.repository"
    r"|github\.repository\s{0,5}==\s{0,5}github\.event\.pull_request\.head\.repo\.full_name"
    r"|(?:[^\s!=|&]{0,200}\.)?head\.repo\.fork\s{0,5}==\s{0,5}false"
    r"|false\s{0,5}==\s{0,5}github\.event\.pull_request\.head\.repo\.fork"
    r"|!\s{0,5}github\.event\.pull_request\.head\.repo\.fork"
)
_LABEL_GATE = re.compile(r"labels\b|\blabel\.name\b")
_BUILD_ACTIONS = frozenset(
    {
        "docker/build-push-action",
        "github/codeql-action/autobuild",
        "cypress-io/github-action",
        "bahmutov/npm-install",
        "pre-commit/action",
        "goreleaser/goreleaser-action",
        "gradle/gradle-build-action",
        "borales/actions-yarn",
        "actions-rs/cargo",
    }
)


def strip_expression(cond: str) -> str:
    """An ``if:`` value without the ``${{ }}`` around all of it."""
    text = cond.strip()
    exprs = list(expressions(text))
    if len(exprs) == 1 and exprs[0].start == 0 and exprs[0].end == len(text):
        return exprs[0].inner.strip()
    return text


def same_repo_guarded(cond: str) -> bool:
    """Does the ``if:`` require a same-repository pull request?

    Only a top-level conjunct counts: ``guard || x`` and ``!(guard)`` do not.
    """
    text = unwrap(strip_expression(cond))
    if not text or len(split_top(text, "||")) > 1:
        return False
    return any(_SAME_REPO_GUARD.fullmatch(unwrap(c)) for c in split_top(text, "&&"))


def _head_refs(inner: str) -> list[str]:
    m = _HEAD_REF.search(_normalize(inner))
    return [m.group()] if m is not None else []


def _api_steps(job: Job) -> frozenset[str]:
    """Ids of the job's steps that read a pull request's head ref or SHA from the API."""
    ids: set[str] = set()
    for step in job.steps:
        step_id = _text(step.node.get("id")).strip()
        if not step_id:
            continue
        text = step.run.value if step.run is not None else ""
        if _is_action(step, "actions/github-script") and step.with_ is not None:
            text += "\n" + _text(step.with_.get("script"))
        if _API_PR_READ.search(text) and _API_HEAD_STEP.search(text):
            ids.add(step_id)
    return frozenset(ids)


@dataclass(frozen=True, slots=True)
class HeadContext:
    """What makes a ref the pull request head in one step: env bindings and API steps."""

    env: dict[str, str]
    api: frozenset[str]


def _head_checkout(step: Step, head: HeadContext) -> tuple[int, str, str] | None:
    """``(line, evidence, path)`` when an ``actions/checkout`` step checks out the PR head."""
    if not _is_action(step, "actions/checkout") or step.with_ is None:
        return None
    path = _text(step.with_.get("path")).strip()
    for key, pattern in (("ref", _HEAD_REF), ("repository", _HEAD_REPO)):
        value = _scalar(step.with_.get(key))
        if value is None:
            continue
        for expr in expressions(value.value):
            normalized = _normalize(expr.inner)
            m = pattern.search(normalized)
            if m is not None:
                return value.start_line, m.group(), path
            if key != "ref":
                continue
            if _api_head(expr.inner, head.api):
                return value.start_line, "pull request head from the API", path
            for env in _ENV_EXPR.finditer(normalized):
                if env.group(1) in head.env:
                    return value.start_line, head.env[env.group(1)], path
        if key == "ref":
            plain = value.value
            for expr in reversed(list(expressions(plain))):
                plain = plain[: expr.start] + "N" + plain[expr.end :]
            m = _PULL_REF.search(plain)
            if m is not None:
                return value.start_line, "refs/pull/*/" + m.group(1), path
    unsafe = _scalar(step.with_.get("allow-unsafe-pr-checkout"))
    if unsafe is not None and _literal_bool(unsafe.value) == "true":
        return unsafe.start_line, "allow-unsafe-pr-checkout", path
    return None


def _api_head(inner: str, api: frozenset[str] = frozenset()) -> bool:
    """Does the expression read a PR head ref or SHA from an earlier step (the PR API)?"""
    normalized = _normalize(inner)
    m = _API_HEAD.search(normalized)
    if m is None:
        return False
    return m.group(1) in api or "head" in normalized[m.start() :].lower()


def _runs_code(step: Step, path: str) -> bool:
    """Does this later step run code, from ``path`` when the head went to a subdirectory?"""
    if step.run is not None and step.run.value.strip():
        if not path or path in (".", "./"):
            return True
        return path.strip("./") in step.run.value or (
            step.node.entry("working-directory") is not None
            and path.strip("./") in _text(step.node.get("working-directory"))
        )
    if step.uses is None:
        return False
    name = _action_name(step.uses.value)
    if step.uses.value.strip().startswith("./"):
        return True
    if name in _BUILD_ACTIONS:
        return True
    return (
        name == "ruby/setup-ruby"
        and step.with_ is not None
        and _text(step.with_.get("bundler-cache")).strip().lower() == "true"
    )


def _trigger_types(wf: Workflow, name: str) -> set[str]:
    on = _map(wf.root.get("on"))
    spec = _map(on.get(name)) if on is not None else None
    types = spec.get("types") if spec is not None else None
    if isinstance(types, YamlScalar):
        return {types.value.strip()}
    if isinstance(types, YamlSeq):
        return {i.value.strip() for i in types.items if isinstance(i, YamlScalar)}
    return set()


def head_checkouts(wf: Workflow, job: Job) -> Iterator[tuple[int, int, str, bool]]:
    """``(step index, line, evidence, runs)`` of each pull request head checkout in ``job``.

    ``runs`` says whether code runs after it in the job. Steps under a
    same-repository ``if:`` are skipped (the caller checks the job's).
    """
    api = _api_steps(job)
    for i, step in enumerate(job.steps):
        if same_repo_guarded(step.cond):
            continue
        head = HeadContext(_env_taint(wf.env, job.env, step.env, refs=_head_refs), api)
        later = job.steps[i + 1 :]
        found = _head_checkout(step, head)
        if found is not None:
            line, evidence, path = found
            yield i, line, evidence, any(_runs_code(s, path) for s in later)
        elif step.run is not None:
            in_run = _run_head_checkout(step.run, head)
            if in_run is None:
                continue
            line, evidence, end = in_run
            rest = step.run.value[end:].split("\n")[1:]
            runs = any(row.strip() for row in rest) or any(_runs_code(s, "") for s in later)
            yield i, line, evidence, runs


@rule(
    id="ci/untrusted-checkout",
    severity="error",
    title="Privileged workflow runs code from the pull request head",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "pull_request_target, workflow_run and issue_comment jobs run with the base "
        "repository's secrets and a write token. Checking out the pull request head and then "
        "running a script, build or install from it lets anyone who opens a pull request run "
        "code with those privileges."
    ),
    hint=(
        "Run untrusted code in a pull_request workflow without secrets, or check out the head "
        "only as data (no later run step) and pass results through artifacts."
    ),
    tags={"ci", "security", "supply-chain"},
)
def untrusted_checkout(ctx: FileContext) -> Iterator[Hit]:
    """A head checkout followed by code execution in a privileged workflow.

    Heuristic: the workflow is triggered by ``pull_request_target``,
    ``workflow_run`` or ``issue_comment`` (a comment on a pull request runs
    in the base context); a job checks out the head (``actions/checkout``
    with ``ref`` set to ``github.event.pull_request.head.sha``/``head.ref``/
    ``merge_commit_sha``, ``github.head_ref``, ``[refs/]pull/*/merge|head``
    (also built from ``github.event.issue.number``), the ``workflow_run``
    head, ``${{ env.NAME }}`` bound to one of those, or a head ref or SHA an
    earlier step read from the PR API (``steps.<id>.outputs`` naming
    ``head``, or of a step that runs ``gh pr view``/``pulls.get`` for the
    head), ``repository`` set to the head repository, or
    ``allow-unsafe-pr-checkout: true``; or a ``run`` step with ``gh pr
    checkout`` or a ``git fetch``/``checkout`` of a pull ref, a head
    expression or a ``$VAR`` that ``env:`` binds to one); and a later step of
    the same job runs code: any ``run`` step (one that names the checkout's
    ``path`` when the head went to a subdirectory), a local ``./`` action,
    or a known build or install action. A head checkout with no later
    execution is reported as a ``warning`` (data only, still worth a look),
    and so is any head checkout in a reusable (``workflow_call``) workflow,
    whose callers decide the trigger. A job or step whose ``if:`` requires
    a same-repository pull request (``head.repo.full_name ==
    github.repository``, ``head.repo.fork == false``) as a top-level ``&&``
    conjunct, not negated or or-ed, is not reported. A mutable head ref
    (``head.ref``, ``head_ref``) in a label-gated job gets a
    time-of-check/time-of-use message.
    """
    for wf in workflows(ctx.yaml):
        privileged = wf.has_trigger(*_PRIVILEGED)
        if not privileged and not wf.has_trigger("workflow_call"):
            continue
        labeled = any("labeled" in _trigger_types(wf, t) for t in _PRIVILEGED)
        for job in wf.jobs:
            if same_repo_guarded(job.cond):
                continue
            for _i, line, evidence, runs in head_checkouts(wf, job):
                gated = labeled or bool(_LABEL_GATE.search(job.cond))
                if not privileged:
                    message = (
                        f"Pull request head ({evidence}) checked out in a reusable workflow; "
                        "a pull_request_target or workflow_run caller runs it with secrets"
                    )
                elif runs:
                    message = (
                        f"Pull request head ({evidence}) checked out and run with base "
                        "repository privileges"
                    )
                else:
                    message = (
                        f"Pull request head ({evidence}) checked out in a privileged workflow; "
                        "make sure nothing runs it"
                    )
                if gated and _MUTABLE_HEAD.search(evidence):
                    message += (
                        "; the branch can move after the label or approval, so pin "
                        "github.event.pull_request.head.sha"
                    )
                yield Hit(
                    line,
                    column=_column(ctx, line, evidence),
                    evidence=f"checkout {evidence}",
                    message=message,
                    severity=None if runs and privileged else "warning",
                )


def _run_head_checkout(run: YamlScalar, head: HeadContext) -> tuple[int, str, int] | None:
    text = run.value
    work = list(text)
    is_head = False
    for e in expressions(text):
        # Head expressions become \x01...; others a space-free word, so that
        # pull/${{ github.event.issue.number }}/head reads as one ref.
        mark = bool(_HEAD_REF.search(_normalize(e.inner))) or _api_head(e.inner, head.api)
        is_head = is_head or mark
        for i in range(e.start, e.end):
            work[i] = "\x01" if mark else "N"
    for m in _VAR.finditer(text):
        if (m.group(1) or m.group(2)) in head.env and work[m.start()] == "$":
            is_head = True
            end = m.end() + (1 if text.startswith("}", m.end()) else 0)
            for i in range(m.start(), end):
                work[i] = "\x01"
    joined = "".join(work)
    for m in _RUN_CHECKOUT.finditer(joined):
        if "\x01\x01" in m.group() and not is_head:
            continue
        line = _offset_line(run, m.start())
        evidence = "gh pr checkout" if m.group().startswith("gh") else "git pull ref"
        return line, evidence, m.end()
    return None


# --- script-injection --------------------------------------------------------------


_ENV_FILE = re.compile(
    r"(?:>{1,2}\s{0,5}[\"']?|\btee\b[^|;&\n]{0,200}?[\"']?)\$\{?(GITHUB_(?:ENV|OUTPUT|PATH))\b"
)
_PWSH_ENV_FILE = re.compile(r"\$\{?env:(GITHUB_(?:ENV|OUTPUT|PATH))\b", re.IGNORECASE)
_PWSH_VAR = re.compile(r"\$\{?env:([A-Za-z_][A-Za-z0-9_]{0,100})", re.IGNORECASE)
_ENV_EXPR = re.compile(r"(?<![A-Za-z0-9_.])env\.([A-Za-z_][A-Za-z0-9_-]{0,100})")
_INPUT_EXPR = re.compile(
    r"(?<![A-Za-z0-9_.])(?:github\.event\.)?inputs\.([A-Za-z_][A-Za-z0-9_-]{0,100})", re.IGNORECASE
)
_SAFE_INPUT_TYPES = frozenset({"boolean", "number", "choice", "environment"})

# Actions that run an input as code: action name -> inputs.
_SCRIPT_ACTIONS: dict[str, tuple[str, ...]] = {
    "actions/github-script": ("script",),
    "amadevus/pwsh-script": ("script",),
    "jannekem/run-python-script-action": ("script",),
    "cardinalby/js-eval-action": ("expression",),
    "addnab/docker-run-action": ("run", "options"),
    "azure/cli": ("inlinescript",),
    "azure/powershell": ("inlinescript",),
    "appleboy/ssh-action": ("script",),
}
# Inputs of any other action that by their name hold a script: a warning.
_SCRIPT_INPUTS = ("run", "script")

_SEVERITY_RANK = {None: 3, "warning": 2, "note": 1}


def _weaker(a: str | None, b: str | None) -> str | None:
    return a if _SEVERITY_RANK[a] <= _SEVERITY_RANK[b] else b


def _input_severity(wf: Workflow) -> tuple[str | None, frozenset[str]]:
    """Severity for ``${{ inputs.* }}`` in a script, and the inputs whose type makes them safe.

    A composite action's inputs and a reusable workflow's (``workflow_call``)
    come from callers that may pass event text: ``warning``. A
    ``workflow_dispatch``-only workflow's come from people with write
    access: ``note``. ``None`` severity means inputs are not reported.
    """
    safe: set[str] = set()
    on = _map(wf.root.get("on"))
    for trigger in ("workflow_call", "workflow_dispatch"):
        spec = _map(on.get(trigger)) if on is not None else None
        inputs = _map(spec.get("inputs")) if spec is not None else None
        for entry in inputs.entries if inputs is not None else ():
            kind = _text(_map(entry.value).get("type")) if _map(entry.value) else ""
            if kind.strip().lower() in _SAFE_INPUT_TYPES:
                safe.add(entry.key_text.lower())
    if wf.is_action or wf.has_trigger("workflow_call"):
        return "warning", frozenset(safe)
    if wf.has_trigger("workflow_dispatch"):
        return "note", frozenset(safe)
    return "", frozenset(safe)


@dataclass(frozen=True, slots=True)
class Injected:
    ref: str
    evidence: str
    severity: str | None


def injected(
    inner: str, tainted: dict[str, str], inputs: tuple[str | None, frozenset[str]]
) -> Injected | None:
    """The strongest untrusted value the expression puts into its text, if any."""
    refs = untrusted_refs(inner)
    if refs:
        return Injected(refs[0], refs[0], None)
    for operand in text_operands(inner):
        for m in _ENV_EXPR.finditer(_normalize(operand)):
            ref = tainted.get(m.group(1))
            if ref is not None:
                return Injected(f"{ref} (via env.{m.group(1)})", f"{ref} via env", None)
    weak = weak_refs(inner)
    if weak:
        return Injected(weak[0], weak[0], "warning")
    severity, safe = inputs
    if severity:
        for operand in text_operands(inner):
            for m in _INPUT_EXPR.finditer(_normalize(operand)):
                if m.group(1).lower() not in safe:
                    name = f"inputs.{m.group(1)}"
                    return Injected(name, name, severity)
    return None


def _injection_sinks(step: Step) -> Iterator[tuple[YamlScalar, str | None]]:
    """Values of the step that run as code, each with the highest severity it supports."""
    if step.run is not None:
        yield step.run, None
    if step.uses is None or step.with_ is None:
        return
    name = _action_name(step.uses.value)
    known = _SCRIPT_ACTIONS.get(name)
    for entry in step.with_.entries:
        value = _scalar(entry.value)
        key = entry.key_text.strip().lower()
        if value is None:
            continue
        if known is not None and key in known:
            yield value, None
        elif known is None and key in _SCRIPT_INPUTS and not step.uses.value.startswith("./"):
            yield value, "warning"


@rule(
    id="ci/script-injection",
    severity="error",
    title="Untrusted event text expanded into a script",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "${{ }} expressions are pasted into the script text before the shell runs it, so an "
        "issue title, comment, branch name or commit message containing $(...) or a quote runs "
        "as code in the job. Writing such text to $GITHUB_ENV, $GITHUB_OUTPUT or $GITHUB_PATH "
        "lets a newline in it set variables or the PATH for every later step."
    ),
    hint=(
        'Pass the value through env: (NAME: ${{ github.event.issue.title }}) and use "$NAME" '
        "in the script; never write it to $GITHUB_ENV, $GITHUB_OUTPUT or $GITHUB_PATH."
    ),
    tags={"ci", "security", "cwe-78"},
)
def script_injection(ctx: FileContext) -> Iterator[Hit]:
    """Attacker-controlled contexts reaching a script.

    Contexts: issue, pull request and discussion ``title``/``body``, comment,
    review and review comment ``body``, ``pull_request.head.ref``/``label``/
    ``repo.default_branch``, ``github.head_ref``, ``head_commit`` and
    ``commits.*`` messages, authors and committers, ``pages.*.page_name``,
    ``workflow_run.head_branch``/``display_title``/
    ``pull_requests.*.head.ref``/``head_repository.description``, and the
    objects that hold them (``toJSON(github.event)``); ``github.``,
    ``gitea.``, ``forgejo.`` and ``forge.`` prefixes, dotted or bracket form,
    any case. ``${{ env.NAME }}`` counts when ``env:`` binds ``NAME`` to such
    a context. Other event text by GitHub's naming (``*.body``,
    ``*.title``, ``*.head.ref``, ...) outside the repository, sender, release
    and base objects is a ``warning``, as are ``${{ inputs.* }}`` in a
    composite action or reusable workflow (a ``note`` in a
    ``workflow_dispatch``-only workflow; boolean, number and choice inputs
    are skipped).

    Sinks: a ``run:`` value; the script inputs of ``actions/github-script``,
    ``amadevus/pwsh-script``, ``jannekem/run-python-script-action``,
    ``cardinalby/js-eval-action``, ``addnab/docker-run-action``,
    ``azure/cli``, ``azure/powershell`` and ``appleboy/ssh-action``;
    ``with.run``/``with.script`` of other actions (``warning``); and a write
    to ``$GITHUB_ENV``/``$GITHUB_OUTPUT``/``$GITHUB_PATH`` (``>>``/``>`` or
    ``tee``, the pipeline feeding a ``tee`` and heredoc bodies included, and
    PowerShell's ``$env:GITHUB_ENV``) of a shell variable that ``env:``
    binds to an untrusted context. The value of an ``a && b || c`` chain is
    one of its operands; expressions that only test the value (``==``,
    ``!``, ``contains()`` and other calls besides
    ``toJSON``/``fromJSON``/``format``/``join``) are not text and not
    reported. A ``{ ...; } >> $GITHUB_ENV`` group is not followed.
    """
    scripts = _scripts_by_line(ctx)
    for wf in workflows(ctx.yaml):
        inputs = _input_severity(wf)
        for job in wf.jobs:
            for step in job.steps:
                tainted = _env_taint(wf.env, job.env, step.env, refs=untrusted_refs)
                for sink, cap in _injection_sinks(step):
                    for expr in expressions(sink.value):
                        found = injected(expr.inner, tainted, inputs)
                        if found is None:
                            continue
                        line = _offset_line(sink, expr.start)
                        yield Hit(
                            line,
                            column=_column(ctx, line, sink.value[expr.start : expr.end]),
                            evidence=found.evidence,
                            message=f"{found.ref} is expanded into the script text",
                            severity=_weaker(found.severity, cap),
                        )
                if step.run is None or not tainted:
                    continue
                embedded = scripts.get(_run_start(step.run))
                if embedded is None:
                    continue
                if embedded.language == "shell":
                    yield from _env_file_writes(Script(embedded), tainted)
                elif _is_pwsh(embedded):
                    yield from _pwsh_env_file_writes(embedded, tainted)


def _is_pwsh(embedded: Embedded) -> bool:
    """A PowerShell step (``shell: pwsh``/``powershell``, or the default on Windows)."""
    return embedded.language == "powershell"


def _env_file_writes(script: Script, tainted: dict[str, str]) -> Iterator[Hit]:
    heredocs = sorted(script.heredocs, key=lambda s: s.start)
    segments = script.segments
    for k, seg in enumerate(segments):
        m = _ENV_FILE.search(script.work, seg.start, seg.end)
        if m is None:
            continue
        regions = [(seg.start, seg.end)]
        if m.group(0).startswith("tee"):
            j = k - 1
            while j >= 0 and segments[j].sep == "|":
                regions.append((segments[j].start, segments[j].end))
                j -= 1
        if "<<" in script.masked[seg.start : seg.end]:
            regions.extend((h.start, h.end) for h in heredocs if seg.end <= h.start <= seg.end + 2)
        found = False
        for lo, hi in regions:
            for offset, name in script.var_refs(lo, hi):
                if name in tainted:
                    ref = tainted[name]
                    yield Hit(
                        script.line_of(offset),
                        evidence=f"{ref} -> {m.group(1)}",
                        message=f"{ref} (via ${name}) is written to ${m.group(1)}",
                    )
                    found = True
                    break
            if found:
                break


def _pwsh_env_file_writes(embedded: Embedded, tainted: dict[str, str]) -> Iterator[Hit]:
    """``$env:GITHUB_ENV`` written on a line that also expands a tainted ``$env:NAME``."""
    offset = 0
    for row in embedded.text.split("\n"):
        target = _PWSH_ENV_FILE.search(row)
        if target is not None:
            for m in _PWSH_VAR.finditer(row):
                name = next((t for t in tainted if t.lower() == m.group(1).lower()), None)
                if name is not None:
                    ref = tainted[name]
                    file = target.group(1).upper()
                    yield Hit(
                        embedded.line_of(offset + m.start()),
                        evidence=f"{ref} -> {file}",
                        message=f"{ref} (via $env:{name}) is written to $env:{file}",
                    )
                    break
        offset += len(row) + 1


# --- untrusted-artifact --------------------------------------------------------------

_WORKSPACE_PATHS = frozenset({"", ".", "${{ github.workspace }}", "${{github.workspace}}"})


def _in_workspace(path: str) -> bool:
    return path.strip().rstrip("/").strip() in _WORKSPACE_PATHS


@rule(
    id="ci/untrusted-artifact",
    severity="error",
    title="Artifact from the triggering run unpacked into the workspace and run",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "A workflow_run job runs with secrets and a write token, but the artifacts of the run "
        "that triggered it were produced by pull request code. Unpacking them over the "
        "workspace and then running anything lets the pull request replace the scripts and "
        "files that run."
    ),
    hint=(
        "Download the artifact into a dedicated directory (path: ${{ runner.temp }}/artifact), "
        "treat its content as untrusted data and never execute it."
    ),
    tags={"ci", "security", "supply-chain"},
)
def untrusted_artifact(ctx: FileContext) -> Iterator[Hit]:
    """A ``workflow_run`` job downloads the triggering run's artifacts into the workspace.

    The download is ``actions/download-artifact`` with a ``run-id`` input
    (another run's artifacts) or ``dawidd6/action-download-artifact`` with
    ``path`` unset, ``.`` or ``${{ github.workspace }}`` (a trailing ``/``
    allowed); ``gh run download`` without ``--dir`` in a ``run`` step; or an
    ``actions/github-script`` ``downloadArtifact`` call whose archive a later
    ``unzip`` without ``-d`` extracts. Reported when code runs afterwards in
    the job (the rest of the same script, a ``run`` step, a local ``./``
    action or a known build action). Downloads into a dedicated directory
    are not reported.
    """
    scripts = _scripts_by_line(ctx)
    for wf in workflows(ctx.yaml):
        if not wf.has_trigger("workflow_run"):
            continue
        for job in wf.jobs:
            api_download = False
            for i, step in enumerate(job.steps):
                later = job.steps[i + 1 :]
                if step.run is not None:
                    embedded = scripts.get(_run_start(step.run))
                    if embedded is None or embedded.language != "shell":
                        continue
                    for line, evidence, rest in _run_downloads(Script(embedded), api_download):
                        if rest or any(_runs_code(s, "") for s in later):
                            yield Hit(
                                line,
                                evidence=evidence,
                                message="Artifact of the triggering run is unpacked into the "
                                "workspace before code runs",
                            )
                    continue
                if step.uses is None:
                    continue
                name = _action_name(step.uses.value)
                with_ = step.with_ or YamlMap((), step.line, step.line)
                if name == "actions/github-script":
                    api_download = api_download or "downloadArtifact" in _text(with_.get("script"))
                    continue
                if name == "actions/download-artifact":
                    if with_.entry("run-id") is None:
                        continue
                elif name != "dawidd6/action-download-artifact":
                    continue
                if not _in_workspace(_text(with_.get("path"))):
                    continue
                if any(_runs_code(s, "") for s in later):
                    line = step.uses.start_line
                    yield Hit(
                        line,
                        column=_column(ctx, line, step.uses.value),
                        evidence=f"{name} into the workspace",
                        message="Artifact of the triggering run is unpacked into the workspace "
                        "before code runs",
                    )


def _run_downloads(script: Script, api_download: bool) -> Iterator[tuple[int, str, bool]]:
    """``(line, evidence, code follows in the script)`` of workspace downloads in a script."""
    segments = script.segments
    for k, seg in enumerate(segments):
        cmd = command(script, seg)
        if cmd is None:
            continue
        if cmd.name == "gh" and cmd.args[:2] == ("run", "download"):
            if any(a in ("-D", "--dir") or a.startswith("--dir=") for a in cmd.args):
                continue
            evidence = "gh run download into the workspace"
        elif cmd.name == "unzip" and api_download:
            if any(a.startswith("-d") for a in cmd.args):
                continue
            evidence = "github-script artifact unzipped into the workspace"
        else:
            continue
        rest = any(command(script, s) is not None for s in segments[k + 1 :])
        yield script.line_of(seg.words[cmd.index][0]), evidence, rest


# --- write-all-permissions ----------------------------------------------------------


def _permission_entries(wf: Workflow) -> Iterator[tuple[str, YamlNode | None, int]]:
    entry = wf.root.entry("permissions")
    if entry is not None:
        yield "workflow", entry.value, entry.key_line
    for job in wf.jobs:
        if job.id:
            entry = job.node.entry("permissions")
            if entry is not None:
                yield f"job {job.id}", entry.value, entry.key_line


@rule(
    id="ci/write-all-permissions",
    severity="error",
    title="Workflow token granted write-all",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "permissions: write-all gives the job's token write access to code, releases, packages, "
        "issues and more, so any compromised step or dependency can push to the repository."
    ),
    hint="List only the scopes the job needs, for example permissions: { contents: read }.",
    tags={"ci", "security", "least-privilege"},
)
def write_all_permissions(ctx: FileContext) -> Iterator[Hit]:
    """``permissions: write-all`` at workflow or job level."""
    for wf in workflows(ctx.yaml):
        for _where, value, _key_line in _permission_entries(wf):
            scalar = _scalar(value)
            if scalar is not None and scalar.value.strip().lower() == "write-all":
                line = scalar.start_line
                yield Hit(
                    line,
                    column=_column(ctx, line, scalar.value.strip()),
                    evidence="permissions: write-all",
                )


# --- secret-echo ---------------------------------------------------------------------

_LOGGING_PIPES = frozenset(
    {"base64", "base32", "basenc", "xxd", "od", "hexdump", "rev", "tee", "cat"}
    | {"sed", "tr", "fold", "awk", "gawk", "cut"}
)
_REDIRECT = re.compile(r"([0-9]?)>{1,2}\s{0,5}(&?)")


def _stdout_redirected(masked: str) -> bool:
    return any(m.group(1) in ("", "1") and not m.group(2) for m in _REDIRECT.finditer(masked))


@rule(
    id="ci/secret-echo",
    severity="error",
    title="Secret printed to the job log",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "Log masking only hides the exact secret value; printed secrets leak through encoded, "
        "split or multi-line forms, and anyone who can read the logs can read them."
    ),
    hint="Pass the secret to the command that needs it (env or stdin), never print it.",
    tags={"ci", "security", "secrets"},
)
def secret_echo(ctx: FileContext) -> Iterator[Hit]:
    """A secret printed to standard output in a shell ``run`` step.

    The secret is a ``${{ secrets.NAME }}`` (or ``github.token``) expression
    in the command, or a ``$NAME`` that ``env:`` binds to one. Printing is
    ``echo``/``printf``, ``printenv NAME``, or a here-string (``<<<``) fed
    to an encoder or filter. Reported when the command's standard output is
    not redirected to a file and is not piped, or is piped only through
    encoders, filters and ``tee`` (``base64``, ``xxd``, ``rev``, ``sed``,
    ``tr``, ``cut`` and the like), which defeat log masking, with the last
    stage's output neither redirected nor piped into another command
    (``base64 -d > key.gpg``, ``base64 -d | gpg --import`` and
    ``base64 | docker login --password-stdin`` print nothing). A command
    inside a ``( )`` or ``{ }`` group is judged by the group's output as
    well; one inside ``$( )`` or backticks only when ``echo``/``printf``
    prints the substitution (or it is run as a command). ``::add-mask::``
    commands are not reported.
    """
    scripts = _scripts_by_line(ctx)
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            for step in job.steps:
                if step.run is None:
                    continue
                embedded = scripts.get(_run_start(step.run))
                if embedded is None or embedded.language != "shell":
                    continue
                script = Script(embedded)
                tainted = _env_taint(wf.env, job.env, step.env, refs=secret_refs)
                yield from _secret_echoes(script, tainted)


def _secret_in(
    script: Script, seg: Segment, tainted: dict[str, str], start: int
) -> tuple[int, str] | None:
    k = bisect.bisect_left(script.expr_starts, start)
    while k < len(script.exprs) and script.exprs[k].start < seg.end:
        refs = secret_refs(script.exprs[k].inner)
        if refs:
            return script.exprs[k].start, refs[0]
        k += 1
    for offset, name in script.var_refs(start, seg.end):
        if name in tainted:
            return offset, tainted[name]
    return None


def _group_output(script: Script, segments: tuple[Segment, ...], k: int) -> int | bool:
    """Where the output of ``segments[k]``, neither redirected nor piped, goes next.

    ``True``: the job log (top level, or a structure that cannot be placed).
    ``False``: captured by a substitution that is assigned or passed to a
    command other than ``echo``/``printf``. Otherwise the index of the
    segment whose redirections and pipe now apply: the one after the
    enclosing group, or after the substitution that ``echo``/``printf``
    prints.
    """
    group = script.enclosing(k)
    if group is None or group.kind == "?":
        return True
    if group.kind in ("$(", "`"):
        outer = segments[group.outer]
        cmd = command(script, outer)
        head = script.masked[outer.start : outer.end]
        word = script.work[slice(*outer.words[-1])] if outer.words and head[-1:].strip() else ""
        if cmd is None:  # the output is assigned, or is itself the command (then unclear)
            return not _ASSIGNMENT.match(word)
        if cmd.name not in ("echo", "printf"):
            return cmd.name == "eval" or (bool(word) and cmd.index == len(outer.words) - 1)
        if _stdout_redirected(head):
            return False
    return group.after if group.after < len(segments) else True


def _reaches_log(script: Script, segments: tuple[Segment, ...], k: int) -> bool:
    """Does the output of ``segments[k]`` reach the job log, through filters at most?"""
    while True:
        seg = segments[k]
        if _stdout_redirected(script.masked[seg.start : seg.end]):
            return False
        if seg.sep == "|" and k + 1 >= len(segments):
            return True
        if seg.sep != "|":
            out = _group_output(script, segments, k)
            if isinstance(out, bool):
                return out
            k = out
            continue
        nxt = command(script, segments[k + 1])
        if nxt is None or nxt.name not in _LOGGING_PIPES:
            return False  # a consumer reads it (gpg, docker login), or it is decoded to a file
        k += 1


def _secret_echoes(script: Script, tainted: dict[str, str]) -> Iterator[Hit]:
    segments = script.segments
    for k, seg in enumerate(segments):
        _first, redirected, chained = script.chain(k)
        if redirected:
            continue
        found: tuple[int, str] | None = None
        if chained is not None and chained.name in ("echo", "printf"):
            cmd = chained  # across substitutions: ``echo $(date) "$S"``
            if "::add-mask::" in script.text[seg.start : seg.end]:
                continue
            found = _secret_in(script, seg, tainted, seg.start)
        else:
            own = command(script, seg)  # printenv and here-strings: the segment's own words
            if own is None:
                continue
            cmd = own
            if cmd.name == "printenv":
                for n, arg in enumerate(cmd.args):
                    if arg in tainted:
                        found = (seg.words[cmd.index + 1 + n][0], tainted[arg])
                        break
            elif cmd.name in _LOGGING_PIPES:
                here = script.masked.find("<<<", seg.start, seg.end)
                if here >= 0:
                    found = _secret_in(script, seg, tainted, here)
        if found is None or not _reaches_log(script, segments, k):
            continue
        yield Hit(
            script.line_of(found[0]),
            evidence=f"{cmd.name} {found[1]}",
            message=f"{found[1]} is printed to the job log",
        )


# --- curl-pipe-shell -----------------------------------------------------------------

_FETCHERS = frozenset({"curl", "wget"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"})
_INTERPRETERS = _SHELLS | {"python", "python3", "perl", "ruby", "node"}
_SUBST_EXEC = re.compile(
    r"(?<![A-Za-z0-9_./-])(?:(?:ba|z|da|k)?sh|source|eval|\.|python[0-9.]{0,5}|perl|ruby|node)"
    r"\s{1,10}(?:-[A-Za-z]{1,4}\s{1,10}){0,3}"
    r"(?:<\(|[\"']?\$\()\s{0,5}(?:sudo\s{1,5})?(?:busybox\s{1,5})?(curl|wget)\b"
)
_VERIFIERS = frozenset(
    {"sha256sum", "sha512sum", "sha384sum", "sha1sum", "shasum", "md5sum", "b2sum", "cksum"}
    | {"gpg", "gpgv", "cosign", "minisign", "signify", "slsa-verifier", "openssl", "sigstore"}
)
# curl short options that take a value (the rest of the word, or the next word).
_CURL_VALUE_FLAGS = frozenset("deEHKmouxXAbcCDFrTUwyYzPQ")
_WGET_VALUE_FLAGS = frozenset("OoaPtTweiBUQlARDIX")
_PWSH_FETCH = (
    r"(?:(?:irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget)\b"
    r"|\(?\s{0,5}new-object\s{1,5}(?:system\.)?net\.webclient\s{0,5}\)?\s{0,5}\.downloadstring\b)"
)
_PWSH_IEX = re.compile(
    rf"(?<![A-Za-z0-9_-]){_PWSH_FETCH}[^|\n]{{0,300}}\|\s{{0,5}}(?:iex|invoke-expression)\b"
    rf"|(?<![A-Za-z0-9_-])(?:iex|invoke-expression)\s{{0,5}}(?:-command\s{{1,5}})?"
    rf"[(&]?\s{{0,5}}\(?\s{{0,5}}{_PWSH_FETCH}",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class PipeFinding:
    """A download run by a shell: where, its identity, and whether it is the strong case."""

    offset: int
    evidence: str
    message: str
    strong: bool


def curl_pipe_findings(script: Script) -> Iterator[PipeFinding]:
    """Each download piped or substituted into a shell in ``script``.

    Shared policy for workflow ``run`` scripts: a ``curl``/``wget``
    pipeline whose later command is a shell or script interpreter reading
    the download (not one given ``-c``/``-e`` code), and ``sh <(curl ...)``,
    ``sh -c "$(curl ...)"``, ``source <(curl ...)`` and
    ``eval "$(curl ...)"``. ``strong`` when the URL is plain ``http://``,
    no literal URL is given but a variable or expression is, or the shell
    runs under ``sudo``.
    """
    segments = script.segments
    k = 0
    while k < len(segments):
        group = [segments[k]]
        while group[-1].sep == "|" and k + 1 < len(segments):
            k += 1
            group.append(segments[k])
        k += 1
        first = command(script, group[0])
        if first is None or first.name not in _FETCHERS or len(group) < 2:
            continue
        for seg in group[1:]:
            cmd = command(script, seg)
            if cmd is None or cmd.name.rstrip("0123456789.") not in _INTERPRETERS:
                continue
            if any(a in ("-c", "-e") for a in cmd.args):
                continue
            notes = _fetch_notes(first.args, sudo=cmd.sudo)
            yield PipeFinding(
                group[0].words[first.index][0],
                f"{first.name} | {cmd.name}",
                f"Download piped into {'sudo ' if cmd.sudo else ''}{cmd.name}{_detail(notes)}",
                bool(notes),
            )
            break
    for m in _SUBST_EXEC.finditer(script.work):
        if script.context(m.start()) != "code":
            continue
        stop = script.work.find("\n", m.end())
        rest = script.work[m.end() : stop if stop >= 0 else len(script.work)]
        args = tuple(_unquote(w).rstrip(")") for w in rest.split())
        notes = _fetch_notes(args, sudo="sudo" in script.work[m.start() : m.end()])
        yield PipeFinding(
            m.start(),
            f"{m.group(1)} substituted into a shell",
            f"Download substituted into a shell{_detail(notes)}",
            bool(notes),
        )
    yield from _download_then_run(script)


def _short_flag_value(word: str, flags: frozenset[str], want: str) -> tuple[bool, str] | None:
    """In a short-option word (``-fsSLo``), ``(found, value)`` of option ``want``.

    ``None`` when the word holds no ``want``; ``value`` is ``""`` when it is
    the next word. Parsing stops at another option that takes a value.
    """
    for k, c in enumerate(word[1:], 1):
        if c == want:
            return True, word[k + 1 :]
        if c in flags:
            return None
    return None


def download_target(cmd: Command) -> str | None:
    """The file a ``curl``/``wget`` command saves to (``None``: standard output or unknown)."""
    args = cmd.args
    urls = [a for a in args if "://" in a]
    remote = urls[0].split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1] if urls else None
    long_opt = "--output" if cmd.name == "curl" else "--output-document"
    short, flags = ("o", _CURL_VALUE_FLAGS) if cmd.name == "curl" else ("O", _WGET_VALUE_FLAGS)
    target: str | None = None
    saves_remote = cmd.name == "wget"
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a == long_opt:
            target = nxt
            i += 2
            continue
        if a.startswith(long_opt + "="):
            target = a.split("=", 1)[1]
        elif cmd.name == "curl" and a in ("-O", "--remote-name"):
            saves_remote = True
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
            found = _short_flag_value(a, flags, short)
            if found is not None:
                target = found[1] or nxt
                i += 1 if found[1] else 2
                continue
            if cmd.name == "curl" and "O" in a[1:] and not any(c in flags for c in a[1:]):
                saves_remote = True
        i += 1
    if target is not None:
        return None if target in ("", "-", "/dev/stdout") else target
    return remote if saves_remote else None


def _runs_file(script: Script, seg: Segment, cmd: Command, target: str) -> bool:
    name = target.rsplit("/", 1)[-1]
    raw = script.word(seg.words[cmd.index])
    if "/" in raw and cmd.name == name:
        return True
    base = cmd.name.rstrip("0123456789.")
    if base not in _INTERPRETERS and cmd.name not in ("source", "."):
        return False
    if any(a in ("-c", "-e") for a in cmd.args):
        return False
    operands = [a for a in cmd.args if not a.startswith("-")]
    return bool(operands) and operands[0].rsplit("/", 1)[-1] == name


_RUN_WINDOW = 200  # segments after a download searched for the run, to stay linear


def _download_then_run(script: Script) -> Iterator[PipeFinding]:
    """A file downloaded by ``curl -o``/``wget`` and run later in the script, unverified."""
    segments = script.segments
    for k, seg in enumerate(segments):
        first = command(script, seg)
        if first is None or first.name not in _FETCHERS or seg.sep == "|":
            continue
        target = download_target(first)
        if not target:
            continue
        for later in segments[k + 1 : k + 1 + _RUN_WINDOW]:
            cmd = command(script, later)
            if cmd is None:
                continue
            if cmd.name in _VERIFIERS or "--verify" in cmd.args or "verify" in cmd.args[:1]:
                break
            if _runs_file(script, later, cmd, target):
                notes = _fetch_notes(first.args, sudo=cmd.sudo)
                yield PipeFinding(
                    later.words[cmd.index][0],
                    f"{first.name} -o then {cmd.name}",
                    f"Downloaded file run without a checksum or signature check{_detail(notes)}",
                    bool(notes),
                )
                break


def pwsh_findings(embedded: Embedded) -> Iterator[PipeFinding]:
    """``irm URL | iex`` and ``iex (irm URL)`` in a PowerShell script."""
    offset = 0
    for row in embedded.text.split("\n"):
        m = _PWSH_IEX.search(row) if not row.lstrip().startswith("#") else None
        if m is not None:
            urls = re.findall(r"[A-Za-z]{2,10}://", row)
            strong = any(u.lower() == "http://" for u in urls) or (not urls and "$" in row)
            notes = ["over plain http"] if any(u.lower() == "http://" for u in urls) else []
            if strong and not notes:
                notes = ["from a variable URL"]
            yield PipeFinding(
                offset + m.start(),
                "download | iex",
                f"Download piped into Invoke-Expression{_detail(notes)}",
                strong,
            )
        offset += len(row) + 1


def _fetch_notes(args: tuple[str, ...], *, sudo: bool) -> list[str]:
    urls = [a for a in args if "://" in a]
    notes = []
    if any(a.lower().startswith("http://") for a in urls):
        notes.append("over plain http")
    elif not urls and any("$" in a or "QQQ" in a for a in args):
        notes.append("from a variable URL")
    if sudo:
        notes.append("as root")
    return notes


def _detail(notes: list[str]) -> str:
    return f" ({', '.join(notes)})" if notes else ""


@rule(
    id="ci/curl-pipe-shell",
    severity="error",
    title="Downloaded script piped into a shell",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "curl | sh runs whatever the server returns at that moment, unverified, with the job's "
        "token and secrets; a compromised or spoofed host owns the job. Over plain http, from a "
        "variable URL or under sudo the risk is higher."
    ),
    hint=(
        "Download to a file, verify a pinned checksum or signature, then run it; or use a "
        "pinned action or package instead."
    ),
    tags={"ci", "security", "supply-chain"},
)
def curl_pipe_shell(ctx: FileContext) -> Iterator[Hit]:
    """See :func:`curl_pipe_findings`; shell ``run`` steps of workflows and actions.

    ``error`` for plain ``http://``, a variable URL or ``sudo``; ``warning``
    for a literal ``https://`` URL.
    """
    for embedded in ctx.embedded_scripts():
        if embedded.source != "workflow-run":
            continue
        if embedded.language == "shell":
            findings = curl_pipe_findings(Script(embedded))
        elif _is_pwsh(embedded):
            findings = pwsh_findings(embedded)
        else:
            continue
        for found in findings:
            yield Hit(
                embedded.line_of(found.offset),
                evidence=found.evidence,
                message=found.message,
                severity=None if found.strong else "warning",
            )


# --- unpinned-action / unpinned-image -------------------------------------------------

_FULL_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\Z")


def _uses_nodes(wf: Workflow) -> Iterator[YamlScalar]:
    for job in wf.jobs:
        if job.id:
            uses = _scalar(job.node.get("uses"))
            if uses is not None:
                yield uses
        for step in job.steps:
            if step.uses is not None:
                yield step.uses


@rule(
    id="ci/unpinned-action",
    severity="warning",
    title="Action not pinned to a commit SHA",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "Tags and branches can be moved: whoever controls the action's repository can change "
        "the code that runs in this workflow, with its secrets and token, without any change "
        "here."
    ),
    hint="Pin to the full 40-character commit SHA and keep the version in a comment.",
    tags={"ci", "supply-chain"},
)
def unpinned_action(ctx: FileContext) -> Iterator[Hit]:
    """A step or reusable-workflow ``uses:`` without a full commit SHA.

    First-party ``actions/*`` count too. Local ``./`` actions are pinned by
    the repository itself; ``docker://`` references are images, left to
    ``ci/unpinned-image``. Expressions are not judged.
    """
    for wf in workflows(ctx.yaml):
        for uses in _uses_nodes(wf):
            value = uses.value.strip()
            if not value or value.startswith(("./", "docker://")) or "${{" in value:
                continue
            ref = value.rsplit("@", 1)[1] if "@" in value else ""
            if _FULL_SHA.fullmatch(ref.strip()):
                continue
            line = uses.start_line
            yield Hit(
                line,
                column=_column(ctx, line, value),
                evidence=value,
                message=f"{value} is not pinned to a commit SHA",
            )


def _images(wf: Workflow) -> Iterator[YamlScalar]:
    for job in wf.jobs:
        if job.id:
            container = job.node.get("container")
            if isinstance(container, YamlScalar):
                yield container
            elif isinstance(container, YamlMap) and _scalar(container.get("image")):
                yield _scalar(container.get("image"))  # type: ignore[misc]
            services = _map(job.node.get("services"))
            if services is not None:
                for entry in services.entries:
                    service = entry.value
                    if isinstance(service, YamlScalar):
                        yield service
                    elif isinstance(service, YamlMap) and _scalar(service.get("image")):
                        yield _scalar(service.get("image"))  # type: ignore[misc]
        else:
            image = _scalar(job.node.get("image"))
            if image is not None and image.value.strip().startswith("docker://"):
                yield image
        for step in job.steps:
            if step.uses is not None and step.uses.value.strip().startswith("docker://"):
                yield step.uses


@rule(
    id="ci/unpinned-image",
    severity="warning",
    title="Container image not pinned to a digest",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "An image tag can be re-pushed: whoever controls the registry repository can change "
        "what runs in the job without any change here."
    ),
    hint="Reference the image by digest (image@sha256:...) and keep the tag in a comment.",
    tags={"ci", "supply-chain"},
)
def unpinned_image(ctx: FileContext) -> Iterator[Hit]:
    """``container``, ``services`` and ``docker://`` images without an ``@sha256:`` digest.

    Images given by an expression and Dockerfile-built action images are
    not judged.
    """
    for wf in workflows(ctx.yaml):
        for node in _images(wf):
            value = node.value.strip()
            if not value or "${{" in value or _IMAGE_DIGEST.search(value):
                continue
            line = node.start_line
            yield Hit(
                line,
                column=_column(ctx, line, value),
                evidence=value,
                message=f"{value.removeprefix('docker://')} is not pinned to a digest",
            )


# --- persist-credentials / secrets-inherit / self-hosted-pr / continue-on-error -------


@rule(
    id="ci/persist-credentials",
    severity="warning",
    title="Checkout keeps the token in the Git config",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "actions/checkout stores the job's token in .git/config unless persist-credentials is "
        "false; every later step, and any artifact that includes the checkout, can read it."
    ),
    hint="Set with: persist-credentials: false unless a later step must push.",
    tags={"ci", "security", "secrets"},
)
def persist_credentials(ctx: FileContext) -> Iterator[Hit]:
    """An ``actions/checkout`` step without ``persist-credentials: false``.

    ``false`` may be written as a literal, quoted or as ``${{ false }}``.
    When a later ``actions/upload-artifact`` step of the same job uploads
    the workspace root (``.``, ``${{ github.workspace }}``, ``**``) or
    ``.git`` with hidden files included (``include-hidden-files: true``, or
    a release before v4.4 that included them), the upload step is reported
    too: the token in ``.git/config`` ends up in the artifact.
    """
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            keeps = False
            for step in job.steps:
                if _is_action(step, "actions/checkout") and step.uses is not None:
                    setting = _scalar(step.with_.get("persist-credentials")) if step.with_ else None
                    if setting is not None and _literal_bool(setting.value) == "false":
                        continue
                    keeps = True
                    node = setting if setting is not None else step.uses
                    yield Hit(
                        node.start_line,
                        column=_column(ctx, node.start_line, node.value.strip()),
                        evidence="actions/checkout persist-credentials",
                    )
                elif keeps and _uploads_git_config(step):
                    line = step.uses.start_line  # type: ignore[union-attr]
                    yield Hit(
                        line,
                        column=_column(ctx, line, step.uses.value.strip()),  # type: ignore[union-attr]
                        evidence="persisted credentials uploaded as an artifact",
                        message="The artifact includes .git/config with the token that "
                        "actions/checkout persisted",
                    )


_UPLOAD_WITH_HIDDEN = re.compile(r"v[1-3](?:\.[0-9.]{1,10})?|v4\.[0-3](?:\.[0-9]{1,5})?")
_WORKSPACE_GLOBS = frozenset({"**", "./**", "*", "./*", "${{ github.workspace }}/**"})


def _uploads_git_config(step: Step) -> bool:
    if not _is_action(step, "actions/upload-artifact") or step.with_ is None:
        return False
    paths = [row.strip() for row in _text(step.with_.get("path")).splitlines() if row.strip()]
    if any(".git" in row.split("/") or row.startswith(".git/") for row in paths):
        return True
    if not any(_in_workspace(row) or row in _WORKSPACE_GLOBS for row in paths):
        return False
    hidden = _scalar(step.with_.get("include-hidden-files"))
    if hidden is not None and _literal_bool(hidden.value) == "true":
        return True
    ref = step.uses.value.rsplit("@", 1)[-1].strip() if step.uses and "@" in step.uses.value else ""
    return bool(_UPLOAD_WITH_HIDDEN.fullmatch(ref))


@rule(
    id="ci/secrets-inherit",
    severity="warning",
    title="Reusable workflow inherits every secret",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "secrets: inherit hands the called workflow every secret of the repository and "
        "organization, not only the ones it needs."
    ),
    hint="Pass the secrets the called workflow needs explicitly under secrets:.",
    tags={"ci", "security", "secrets"},
)
def secrets_inherit(ctx: FileContext) -> Iterator[Hit]:
    """``secrets: inherit`` on a job that calls a reusable workflow."""
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            if not job.id:
                continue
            value = _scalar(job.node.get("secrets"))
            if value is not None and value.value.strip().lower() == "inherit":
                yield Hit(
                    value.start_line,
                    column=_column(ctx, value.start_line, "inherit"),
                    evidence="secrets: inherit",
                )


# GitHub-hosted images, and hosted runner services that name their machines by label.
_HOSTED_LABEL = re.compile(
    r"(?:ubuntu|windows|macos)-[A-Za-z0-9._-]{1,60}"
    r"|(?:blacksmith|buildjet|depot|namespace-profile|nscloud|warp|ubicloud|cirrus-runner"
    r"|runs-on)[=-][A-Za-z0-9.,=/_-]{1,100}",
    re.IGNORECASE,
)


def _self_hosted(node: YamlNode | None, *, custom: bool) -> YamlNode | None:
    """The node naming a self-hosted runner in a ``runs-on`` value, if any.

    ``self-hosted`` and runner groups always count; with ``custom``, so does
    any literal label that is not a GitHub-hosted image name.
    """
    if isinstance(node, YamlScalar):
        value = node.value.strip()
        if value.lower() == "self-hosted":
            return node
        if custom and value and "${{" not in value and not _HOSTED_LABEL.fullmatch(value):
            return node
        return None
    if isinstance(node, YamlSeq):
        items = [i for i in node.items if isinstance(i, YamlScalar)]
        for item in items:
            if item.value.strip().lower() == "self-hosted":
                return item
        for item in items:
            found = _self_hosted(item, custom=custom)
            if found is not None:
                return found
        return None
    if isinstance(node, YamlMap):
        group = node.entry("group")
        if group is not None and _scalar(group.value) is not None:
            return group.value
        return _self_hosted(node.get("labels"), custom=custom)
    return None


_MATRIX_REF = re.compile(r"^\s{0,5}matrix\.([A-Za-z0-9_-]{1,100})\s{0,5}$")


def _matrix_runner(job: Job, runs_on: YamlScalar, *, custom: bool) -> bool:
    """Does ``runs-on: ${{ matrix.X }}`` take a self-hosted value from the job's matrix?"""
    template = runs_on.value.strip()
    exprs = list(expressions(template))
    if len(exprs) != 1:
        return False
    m = _MATRIX_REF.match(exprs[0].inner)
    before, after = template[: exprs[0].start], template[exprs[0].end :]
    strategy = _map(job.node.get("strategy"))
    matrix = _map(strategy.get("matrix")) if strategy is not None else None
    if m is None or matrix is None:
        return False
    values: list[YamlNode | None] = []
    axis = matrix.get(m.group(1))
    values.extend(axis.items if isinstance(axis, YamlSeq) else [axis])
    include = matrix.get("include")
    for item in include.items if isinstance(include, YamlSeq) else ():
        if isinstance(item, YamlMap):
            values.append(item.get(m.group(1)))
    for value in values:
        if isinstance(value, YamlScalar) and (before or after):
            label = YamlScalar(before + value.value.strip() + after, "plain", 1, 1)
            if _self_hosted(label, custom=custom) is not None:
                return True
        elif value is not None and _self_hosted(value, custom=custom) is not None:
            return True
    return False


# Events anyone can cause on a public repository.
_PR_TRIGGERS = (
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
    "workflow_run",
    "fork",
    "watch",
)


@rule(
    id="ci/self-hosted-pr",
    severity="warning",
    title="Pull request jobs run on a self-hosted runner",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "A pull request from a fork can run its own code on a self-hosted runner, and issue, "
        "comment and discussion events let anyone start a job there; unless the runner is "
        "ephemeral and isolated, that code can persist on the machine and reach later jobs, "
        "secrets and the internal network."
    ),
    hint=(
        "Run pull request jobs on hosted or ephemeral runners, or require approval for "
        "outside contributors."
    ),
    tags={"ci", "security"},
)
def self_hosted_pr(ctx: FileContext) -> Iterator[Hit]:
    """A self-hosted ``runs-on`` in a workflow anyone can trigger.

    Triggers: ``pull_request``, ``pull_request_target``, pull request
    reviews and review comments, ``issues``, ``issue_comment``,
    ``discussion``, ``discussion_comment``, ``workflow_run``, ``fork`` and
    ``watch``. Runners: the ``self-hosted`` label, a runner ``group``, a
    ``${{ matrix.X }}`` whose matrix values are one of those, and in GitHub
    workflows any literal label that is not a GitHub-hosted image name
    (``ubuntu-*``, ``windows-*``, ``macos-*``). Reported at the runner and
    at the trigger, so adding either is a new finding.
    """
    custom = ctx.path.startswith(".github/")
    for wf in workflows(ctx.yaml):
        triggers = [(name, line) for name, line in wf.triggers if name in _PR_TRIGGERS]
        if not triggers:
            continue
        labels: list[YamlNode] = []
        for job in wf.jobs:
            if not job.id:
                continue
            runs_on = job.node.get("runs-on")
            node = _self_hosted(runs_on, custom=custom)
            if node is None and isinstance(runs_on, YamlScalar):
                node = runs_on if _matrix_runner(job, runs_on, custom=custom) else None
            if node is not None:
                labels.append(node)
        if not labels:
            continue
        for node in labels:
            value = node.value.strip() if isinstance(node, YamlScalar) else "self-hosted"
            yield Hit(
                node.start_line,
                column=_column(ctx, node.start_line, value),
                evidence=f"self-hosted on {triggers[0][0]}",
            )
        for name, line in triggers:
            yield Hit(line, column=_column(ctx, line, name), evidence=f"{name} on self-hosted")


@rule(
    id="ci/continue-on-error",
    severity="warning",
    title="Failures are ignored",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "continue-on-error: true lets the job or step fail while the workflow still reports "
        "success, so a broken check can pass unnoticed."
    ),
    hint="Remove it, or limit it to an experimental matrix entry with an expression.",
    tags={"ci", "quality"},
)
def continue_on_error(ctx: FileContext) -> Iterator[Hit]:
    """A literal ``continue-on-error: true`` on a job or step (expressions are not judged)."""
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            nodes = (
                [job.node, *(s.node for s in job.steps)] if job.id else [s.node for s in job.steps]
            )
            for node in nodes:
                value = _scalar(node.get("continue-on-error"))
                if value is not None and _literal_bool(value.value) == "true":
                    yield Hit(
                        value.start_line,
                        column=_column(ctx, value.start_line, "continue-on-error"),
                        evidence="continue-on-error: true",
                    )


def _literal_bool(value: str) -> str:
    text = value.strip().lower()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return text


# --- disabled-check ------------------------------------------------------------------

_CHECK_TOOLS = frozenset(
    {
        "pytest",
        "py.test",
        "tox",
        "nox",
        "unittest",
        "ruff",
        "flake8",
        "pylint",
        "mypy",
        "pyright",
        "black",
        "isort",
        "bandit",
        "jest",
        "vitest",
        "mocha",
        "ava",
        "playwright",
        "cypress",
        "eslint",
        "prettier",
        "tsc",
        "stylelint",
        "biome",
        "golangci-lint",
        "staticcheck",
        "govulncheck",
        "shellcheck",
        "hadolint",
        "actionlint",
        "codeveto",
        "semgrep",
        "trivy",
        "rspec",
        "rubocop",
        "phpunit",
        "phpstan",
        "psalm",
        "ctest",
    }
)
_CHECK_SCRIPTS = re.compile(
    r"(?:test|tests|lint|check|typecheck|type-check|types|verify|audit|e2e|format:check)"
    r"(?::[A-Za-z0-9_-]{1,40})?"
)
_SUBCOMMANDS = {
    "cargo": frozenset({"test", "clippy", "fmt", "check", "audit", "deny", "nextest"}),
    "go": frozenset({"test", "vet"}),
    "make": frozenset({"test", "check", "lint", "ci", "verify"}),
    "gradle": frozenset({"test", "check"}),
    "./gradlew": frozenset({"test", "check"}),
    "gradlew": frozenset({"test", "check"}),
    "mvn": frozenset({"test", "verify"}),
    "dotnet": frozenset({"test"}),
}
_RUNNERS = frozenset({"uv", "poetry", "pipenv", "hatch", "pdm", "rye"})
_NODE_PMS = frozenset({"npm", "pnpm", "yarn", "bun"})


def _is_check(words: tuple[str, ...], depth: int = 0) -> bool:
    if not words or depth > 3:
        return False
    head = words[0].rsplit("/", 1)[-1]
    rest = words[1:]
    if head in _CHECK_TOOLS:
        return True
    if head in _SUBCOMMANDS:
        return bool(rest) and rest[0] in _SUBCOMMANDS[head]
    if head in _NODE_PMS:
        args = [a for a in rest if not a.startswith("-")]
        if args and args[0] in ("run", "run-script"):
            args = args[1:]
        return bool(args) and bool(_CHECK_SCRIPTS.fullmatch(args[0]))
    if head in ("npx", "pnpx", "bunx"):
        return _is_check(tuple(a for a in rest if not a.startswith("-")), depth + 1)
    if head in _RUNNERS and rest and rest[0] == "run":
        return _is_check(tuple(a for a in rest[1:] if not a.startswith("-")), depth + 1)
    if head.rstrip("0123456789.") in ("python", "py") and len(rest) >= 2 and rest[0] == "-m":
        return _is_check(rest[1:], depth + 1)
    return False


def _fails(script: Script, seg: Segment | None) -> bool:
    """Does the segment end the script with a failure (``exit 1``, ``false``)?"""
    cmd = command(script, seg) if seg is not None else None
    if cmd is None:
        return False
    if cmd.name == "false":
        return True
    return cmd.name in ("exit", "return") and cmd.args[:1] != ("0",)


def _neutralized(script: Script, segments: tuple[Segment, ...], k: int) -> bool:
    """Is the failure of ``segments[k]`` swallowed by ``|| true``, ``|| echo ...`` and the like?"""
    seg = segments[k]
    if seg.sep != "||" or k + 1 >= len(segments):
        return False
    nxt = segments[k + 1]
    cmd = command(script, nxt)
    if cmd is None:
        return False
    if cmd.name in ("true", ":") or (cmd.name == "exit" and cmd.args[:1] == ("0",)):
        return True
    if cmd.name in ("echo", "printf"):
        after = segments[k + 2] if k + 2 < len(segments) else None
        return nxt.sep not in ("&&", "|", "||") and not _fails(script, after)
    return False


_HOOK_SKIP = re.compile(
    r"(?:HUSKY|LEFTHOOK)=(?:0|false)|HUSKY_SKIP_HOOKS=(?:1|true)|SKIP_SIMPLE_GIT_HOOKS=(?:1|true)"
    r"|SKIP=.{1,200}"
)
_HOOK_GIT = frozenset({"commit", "push", "merge", "rebase", "am", "cherry-pick"})


def _set_flags(cmd: Command) -> tuple[bool, bool]:
    """``(turns -e off, turns -e on)`` for a ``set`` command."""
    off = any(a.startswith("+") and "e" in a for a in cmd.args)
    on = any(a.startswith("-") and not a.startswith("--") and "e" in a[1:] for a in cmd.args)
    return off, on


# Pipeline stages that pass their input through and exit 0 whatever it holds.
_FILTERS = frozenset(
    {"tee", "cat", "sed", "awk", "gawk", "cut", "head", "tail", "sort", "uniq", "tr", "fold"}
    | {"column", "ts", "less", "more"}
)


def _into_filters(script: Script, segments: tuple[Segment, ...], k: int) -> bool:
    """Is ``segments[k]`` a top-level command piped only into pass-through filters?"""
    if k > 0 and segments[k - 1].sep == "(":
        return False  # inside $(...) or a subshell: its output is the point
    j = k
    while segments[j].sep == "|" and j + 1 < len(segments):
        j += 1
        cmd = command(script, segments[j])
        if cmd is None or cmd.name not in _FILTERS:
            return False
    return True


def _default_shell(script: Script) -> bool:
    """Does the step run in GitHub's default ``bash -e``/``sh -e`` (no pipefail)?"""
    shell = script.embedded.shell
    return shell is None or shell.strip() == "sh"


@rule(
    id="ci/disabled-check",
    severity="warning",
    title="Check disabled or its failure ignored",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "A job or step under if: false never runs, a test or lint command followed by "
        "|| true can never fail, and git --no-verify skips the repository's hooks: the check "
        "still looks present but no longer protects anything."
    ),
    hint="Fix or remove the check deliberately instead of switching it off in place.",
    tags={"ci", "quality"},
)
def disabled_check(ctx: FileContext) -> Iterator[Hit]:
    """``if: false`` jobs and steps, neutralized checks and skipped Git hooks.

    A check is a known test, lint, type or security tool, ``npm test`` and
    ``npm run <test|lint|check|...>`` (pnpm, yarn, bun), ``cargo
    test|clippy``, ``go test|vet``, ``make test|check|lint``, and the same
    under ``npx``, ``uv run``, ``poetry run`` or ``python -m``. ``|| true``,
    ``|| :``, ``|| exit 0`` and ``|| echo ...`` (not followed by a failing
    ``exit``) neutralize it, so does running it after ``set +e`` in a script
    that ends in ``exit 0`` without reading ``$?``, and piping it into
    another command in the default shell (``bash -e`` without
    ``pipefail``). Hooks are skipped by ``git ... --no-verify`` and by
    ``HUSKY=0``, ``LEFTHOOK=0``, ``SKIP=...`` and the like before ``git
    commit|push|merge|rebase``.
    """
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            nodes = (
                [job.node, *(s.node for s in job.steps)] if job.id else [s.node for s in job.steps]
            )
            for node in nodes:
                cond = _scalar(node.get("if"))
                if cond is not None and _literal_bool(cond.value) in ("false", "0"):
                    yield Hit(
                        cond.start_line,
                        column=_column(ctx, cond.start_line, "if"),
                        evidence="if: false",
                        message="Job or step disabled with if: false",
                    )
    for script in shell_scripts(ctx):
        yield from _disabled_in_script(script)


def _disabled_in_script(script: Script) -> Iterator[Hit]:
    segments = script.segments
    commands = [command(script, seg) for seg in segments]
    last = next((c for c in reversed(commands) if c is not None), None)
    ends_ok = last is not None and last.name == "exit" and last.args[:1] == ("0",)
    errexit_off = False
    work = script.work
    status_read = max(work.rfind("$?"), work.rfind("PIPESTATUS"))
    pipefail = work.find("pipefail")
    for k, (seg, cmd) in enumerate(zip(segments, commands, strict=True)):
        if cmd is None:
            continue
        if cmd.name == "set":
            off, on = _set_flags(cmd)
            errexit_off = (errexit_off or off) and not on
            continue
        words = (cmd.name, *cmd.args)
        line = script.line_of(seg.words[cmd.index][0])
        if _is_check(words):
            label = " ".join(words[:3])
            unread = status_read < seg.end
            if _neutralized(script, segments, k):
                yield Hit(
                    line,
                    evidence=f"{label} || true",
                    message=f"Failure of {cmd.name} is ignored",
                )
            elif errexit_off and ends_ok and unread:
                yield Hit(
                    line,
                    evidence=f"{label} under set +e",
                    message=f"Failure of {cmd.name} is ignored (set +e, then exit 0)",
                )
            elif (
                seg.sep == "|"
                and _default_shell(script)
                and _into_filters(script, segments, k)
                and not 0 <= pipefail <= seg.start - len("pipefail")
                and unread
            ):
                yield Hit(
                    line,
                    evidence=f"{label} | without pipefail",
                    message=f"Failure of {cmd.name} is lost in the pipeline: the default "
                    "shell runs without pipefail",
                )
        elif cmd.name == "git" and "--no-verify" in cmd.args:
            yield Hit(
                line,
                evidence="git --no-verify",
                message="git --no-verify skips the repository's hooks",
            )
        elif cmd.name == "git" and cmd.args[:1] and cmd.args[0] in _HOOK_GIT:
            prefix = [script.word(w) for w in seg.words[: cmd.index]]
            skip = next((w for w in prefix if _HOOK_SKIP.fullmatch(w)), None)
            if skip is not None:
                setting = skip.split("=", 1)[0]
                yield Hit(
                    line,
                    evidence=f"{setting} git {cmd.args[0]}",
                    message=f"{setting}= skips the repository's Git hooks",
                )


# --- dangerous-trigger -----------------------------------------------------------------

_DANGEROUS = ("pull_request_target", "workflow_run")


@rule(
    id="ci/dangerous-trigger",
    severity="warning",
    title="Privileged trigger for untrusted events",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "pull_request_target and workflow_run run with the base repository's secrets and a "
        "write token in response to events anyone can cause; any use of the pull request's "
        "code, branch name or artifacts in such a workflow needs careful review."
    ),
    hint=(
        "Prefer pull_request; if a privileged trigger is needed, never check out or run the "
        "pull request's code and keep permissions minimal."
    ),
    tags={"ci", "security"},
)
def dangerous_trigger(ctx: FileContext) -> Iterator[Hit]:
    """A ``pull_request_target`` or ``workflow_run`` trigger."""
    for wf in workflows(ctx.yaml):
        for name, line in wf.triggers:
            if name in _DANGEROUS:
                yield Hit(line, column=_column(ctx, line, name), evidence=name)


# --- git-hooks-changed -----------------------------------------------------------------

_HOOK_DIRS = (".githooks/", ".git-hooks/", ".husky/")
_HOOK_FILES = frozenset(
    {
        "lefthook.yml",
        "lefthook.yaml",
        ".lefthook.yml",
        ".lefthook.yaml",
        "lefthook-local.yml",
        ".lefthook-local.yml",
        ".pre-commit-config.yaml",
        ".pre-commit-config.yml",
        ".simple-git-hooks.json",
        ".simple-git-hooks.js",
        ".simple-git-hooks.cjs",
        "simple-git-hooks.json",
        ".overcommit.yml",
        ".huskyrc",
        ".huskyrc.json",
        ".huskyrc.js",
        "lefthook.toml",
        ".lefthook.toml",
        "lefthook-local.toml",
        ".lefthook-local.toml",
        "lefthook.json",
        ".lefthook.json",
        "lefthook-local.yaml",
        ".lefthook-local.yaml",
    }
)
_PACKAGE_HOOK_KEYS = ("husky", "simple-git-hooks")
_HOOKS_PATH = re.compile(r"\s{0,20}hooksPath\s{0,5}=", re.IGNORECASE)


def is_hook_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if name in _HOOK_FILES:
        return True
    padded = "/" + path
    return any("/" + d in padded for d in _HOOK_DIRS)


def _file_hit(ctx: FileContext, message: str) -> Hit:
    change = ctx.change
    if change.status is not FileStatus.MODIFIED or "mode-change" in change.flags:
        return Hit(None, message=message)
    return Hit(1, end_line=max(len(ctx.lines), 1), message=message)


@rule(
    id="ci/git-hooks-changed",
    severity="warning",
    title="Git hook configuration changed",
    scope="file",
    rationale=(
        "Git hooks and hook managers (Husky, lefthook, pre-commit) run code on every "
        "contributor's machine at commit and push time."
    ),
    hint="Review the hook commands as code that runs on developer machines.",
    tags={"ci", "security"},
)
def git_hooks_changed(ctx: FileContext) -> Iterator[Hit]:
    """A hook file or hook-manager configuration changed.

    Files under ``.githooks/``, ``.git-hooks/`` or ``.husky/``, Husky,
    lefthook, pre-commit, overcommit and simple-git-hooks configuration
    files, the ``husky`` and ``simple-git-hooks`` keys of the root
    ``package.json`` (compared with the old side), and a ``hooksPath`` line
    in a committed ``.gitconfig``.
    """
    if is_hook_path(ctx.path) or (ctx.old_path is not None and is_hook_path(ctx.old_path)):
        yield _file_hit(ctx, "Git hook configuration changed")
        return
    name = ctx.path.rsplit("/", 1)[-1]
    if ctx.path == "package.json":  # Husky v4 and simple-git-hooks read the root package
        new = ctx.json if isinstance(ctx.json, dict) else {}
        old = ctx.old_json if isinstance(ctx.old_json, dict) else {}
        for key in _PACKAGE_HOOK_KEYS:
            if key in new and new.get(key) != old.get(key):
                yield _file_hit(ctx, f"Git hooks in package.json ({key}) changed")
                return
    elif name == ".gitconfig":
        for number, text in ctx.changed_lines():
            if text.at_line_start and _HOOKS_PATH.match(text):
                yield Hit(number, message="Git hooks path set in a committed .gitconfig")


# --- default-permissions / workflow-changed ------------------------------------------------


def _uncovered_jobs(result: YamlResult | None) -> dict[str, Job]:
    out: dict[str, Job] = {}
    for wf in workflows(result):
        if wf.is_action or wf.root.entry("permissions") is not None:
            continue
        for job in wf.jobs:
            if job.id and job.node.entry("permissions") is None:
                out.setdefault(job.id, job)
    return out


@rule(
    id="ci/default-permissions",
    severity="note",
    title="Job runs with the default token permissions",
    scope="file",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "Without a permissions: block the token gets the repository's default, which is "
        "read-write in many repositories and organizations."
    ),
    hint="Add permissions: { contents: read } at the top and widen it per job as needed.",
    tags={"ci", "least-privilege"},
)
def default_permissions(ctx: FileContext) -> Iterator[Hit]:
    """A GitHub workflow job newly left without ``permissions`` (workflow or job level).

    Compared with the old side: reported when the file is added, a job is
    added without permissions, or the permissions that covered a job were
    removed. Forgejo and Gitea workflows are not reported.
    """
    if not ctx.path.startswith(".github/workflows/"):
        return
    new = _uncovered_jobs(ctx.yaml)
    if not new:
        return
    old = _uncovered_jobs(ctx.old_yaml) if ctx.old_text is not None else {}
    if ctx.old_text is not None and ctx.old_yaml is not None and ctx.old_yaml.unsupported:
        return
    fresh = [job for job_id, job in new.items() if job_id not in old]
    if not fresh:
        return
    changed = ctx.added_lines | ctx.deletion_points
    anchored = False
    for job in fresh:
        if any(job.line <= n <= job.end_line for n in changed):
            anchored = True
            yield Hit(
                job.line,
                end_line=job.end_line,
                message=f"Job {job.id} has no permissions: block",
            )
    if not anchored:
        yield Hit(
            1,
            end_line=max(len(ctx.lines), 1),
            message="Jobs lost their permissions: block",
        )


@rule(
    id="ci/workflow-changed",
    severity="note",
    title="CI workflow changed",
    scope="file",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "Workflows decide what runs with the repository's secrets and which checks gate a "
        "merge; every change to them deserves a look."
    ),
    hint="Review the workflow change like code that runs with production credentials.",
    tags={"ci"},
)
def workflow_changed(ctx: FileContext) -> Iterator[Hit]:
    """Any change to a workflow or action file."""
    kind = "Action" if ctx.path.rsplit("/", 1)[-1].startswith("action.") else "Workflow"
    yield _file_hit(ctx, f"{kind} {ctx.change.status.value}")


# --- insecure-commands -----------------------------------------------------------------

_UNSECURE = "ACTIONS_ALLOW_UNSECURE_COMMANDS"
_UNSECURE_RUN = re.compile(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s{0,3}=\s{0,3}[\"']?(?i:true)\b")


def _env_maps(wf: Workflow) -> Iterator[YamlMap]:
    if wf.env is not None:
        yield wf.env
    for job in wf.jobs:
        if job.env is not None:
            yield job.env
        for step in job.steps:
            if step.env is not None:
                yield step.env


@rule(
    id="ci/insecure-commands",
    severity="error",
    title="Deprecated set-env and add-path workflow commands re-enabled",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "ACTIONS_ALLOW_UNSECURE_COMMANDS=true turns the ::set-env:: and ::add-path:: log "
        "commands back on, so any text a step prints (a test name, an issue title, a dependency's "
        "output) can set NODE_OPTIONS, LD_PRELOAD or PATH for every later step."
    ),
    hint="Remove the setting and write to $GITHUB_ENV and $GITHUB_PATH instead.",
    tags={"ci", "security", "cwe-77"},
)
def insecure_commands(ctx: FileContext) -> Iterator[Hit]:
    """``ACTIONS_ALLOW_UNSECURE_COMMANDS`` set to true.

    In a workflow, job or step ``env:`` (composite-action steps included),
    or written to ``$GITHUB_ENV`` by a ``run`` step. A value given by an
    expression other than ``${{ true }}`` is a ``warning``; ``false`` is
    not reported.
    """
    for wf in workflows(ctx.yaml):
        for env in _env_maps(wf):
            entry = env.entry(_UNSECURE)
            value = _scalar(entry.value) if entry is not None else None
            if entry is None or value is None:
                continue
            literal = _literal_bool(value.value)
            if literal == "true":
                severity = None
            elif "${{" in value.value:
                severity = "warning"
            else:
                continue
            yield Hit(
                entry.key_line,
                column=_column(ctx, entry.key_line, _UNSECURE),
                evidence=f"{_UNSECURE}: {value.value.strip()}",
                severity=severity,
            )
        for job in wf.jobs:
            for step in job.steps:
                if step.run is None or "GITHUB_ENV" not in step.run.value:
                    continue
                m = _UNSECURE_RUN.search(step.run.value)
                if m is not None:
                    line = _offset_line(step.run, m.start())
                    yield Hit(
                        line,
                        column=_column(ctx, line, _UNSECURE),
                        evidence=f"{_UNSECURE}=true",
                        message=f"{_UNSECURE}=true is written to $GITHUB_ENV",
                    )


# --- unsound-condition -----------------------------------------------------------------


def _conditions(wf: Workflow) -> Iterator[YamlScalar]:
    for job in wf.jobs:
        nodes = [job.node, *(s.node for s in job.steps)] if job.id else [s.node for s in job.steps]
        for node in nodes:
            cond = _scalar(node.get("if"))
            if cond is not None:
                yield cond


@rule(
    id="ci/unsound-condition",
    severity="warning",
    title="if: condition is always true",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "An if: value that holds ${{ }} but is not exactly one expression is a string "
        "template: ${{ a }} == 'b', two expressions, or a block scalar whose trailing newline "
        "stays in the value all evaluate to a non-empty string, which is true, so the job or "
        "step always runs and a guard written that way protects nothing."
    ),
    hint="Write the whole condition as one expression (if: a == 'b') or use |- for a block.",
    tags={"ci", "quality", "security"},
)
def unsound_condition(ctx: FileContext) -> Iterator[Hit]:
    """A job or step ``if:`` with ``${{`` that is not exactly one ``${{ ... }}``.

    Mixed text (``${{ a }} == 'b'``), several expressions, or a ``|``/``>``
    block scalar without ``-`` (its trailing newline is part of the
    value). GitHub semantics; Forgejo and Gitea workflows are not judged.
    """
    if ctx.path.startswith((".forgejo/", ".gitea/")):
        return
    for wf in workflows(ctx.yaml):
        for cond in _conditions(wf):
            value = cond.value
            if "${{" not in value:
                continue
            exprs = list(expressions(value))
            if len(exprs) == 1 and exprs[0].start == 0 and exprs[0].end == len(value):
                continue
            first = value.strip().split("\n", 1)[0]
            block = cond.style in ("literal", "folded")
            yield Hit(
                cond.start_line,
                column=_column(ctx, cond.start_line, "if"),
                evidence=f"if: {'block ' if block else ''}{first.strip()}"[:200],
                message="The if: block keeps its trailing newline, so it is always true"
                if block and len(exprs) == 1
                else "The if: value mixes ${{ }} with other text, so it is always true",
            )


# --- overprovisioned-secrets -----------------------------------------------------------

_WHOLE_SECRETS = re.compile(r"(?<![A-Za-z0-9_.])secrets\b(?!\s{0,5}(?:\.|\[\s{0,5}'))")


def _all_scalars(node: YamlNode | None) -> Iterator[YamlScalar]:
    stack: list[YamlNode | None] = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, YamlScalar):
            yield item
        elif isinstance(item, YamlMap):
            stack.extend(e.value for e in reversed(item.entries))
        elif isinstance(item, YamlSeq):
            stack.extend(reversed(item.items))


@rule(
    id="ci/overprovisioned-secrets",
    severity="warning",
    title="Whole secrets context exposed",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "toJSON(secrets) and secrets[<expression>] hand a step every secret of the repository, "
        "or let an input or matrix value pick which one; one compromised step or a crafted "
        "input then reads secrets the job never needed."
    ),
    hint="Name each secret the step needs: secrets.NAME or secrets['NAME'].",
    tags={"ci", "security", "secrets", "least-privilege"},
)
def overprovisioned_secrets(ctx: FileContext) -> Iterator[Hit]:
    """``toJSON(secrets)``, ``${{ secrets }}`` or ``secrets[<non-literal>]`` in any value."""
    for wf in workflows(ctx.yaml):
        seen: set[int] = set()
        for scalar in _all_scalars(wf.root):
            if id(scalar) in seen:
                continue  # an aliased value is reported once, at its anchor
            seen.add(id(scalar))
            for expr in expressions(scalar.value):
                code = _STRING_LITERAL.sub("''", expr.inner)
                m = _WHOLE_SECRETS.search(code)
                if m is None:
                    continue
                indexed = code[m.end() :].lstrip().startswith("[")
                line = _offset_line(scalar, expr.start)
                yield Hit(
                    line,
                    column=_column(ctx, line, "secrets"),
                    evidence="secrets[<expression>]" if indexed else "whole secrets context",
                    message="A computed index picks which secret the step gets"
                    if indexed
                    else "Every secret is passed in one value",
                )
                break


# --- cache-poisoning -------------------------------------------------------------------

_SETUP_CACHE = frozenset(
    {"actions/setup-node", "actions/setup-python", "actions/setup-java", "actions/setup-dotnet"}
)
_OLD_MAJOR = re.compile(r"v[1-3](?:\.[0-9.]{1,10})?")
_PUBLISH_ACTIONS = frozenset(
    {"pypa/gh-action-pypi-publish", "goreleaser/goreleaser-action", "rubygems/release-gem"}
)
_PUBLISH_RUN = re.compile(
    r"\b(?:npm|pnpm|yarn)\s{1,10}publish\b|\bcargo\s{1,10}publish\b|\btwine\s{1,10}upload\b"
    r"|\b(?:uv|poetry|hatch|flit|pdm)\s{1,10}publish\b|\bgem\s{1,10}push\b"
)


def _flag(with_: YamlMap, key: str) -> str:
    value = _scalar(with_.get(key))
    return _literal_bool(value.value) if value is not None else ""


def cache_step(step: Step) -> tuple[str, bool, bool] | None:
    """``(name, restores, saves)`` when the step uses a build cache."""
    if step.uses is None:
        return None
    name = _action_name(step.uses.value)
    with_ = step.with_ or YamlMap((), step.line, step.line)
    ref = step.uses.value.rsplit("@", 1)[-1].strip() if "@" in step.uses.value else ""
    if name in ("actions/cache", "actions/cache/restore", "actions/cache/save"):
        if _flag(with_, "lookup-only") == "true":
            return None
        return name, not name.endswith("/save"), not name.endswith("/restore")
    if name in _SETUP_CACHE:
        cache = _text(with_.get("cache")).strip()
        if not cache or _literal_bool(cache) == "false":
            return None
        if _flag(with_, "package-manager-cache") == "false":
            return None
        return f"{name} cache", True, True
    if name == "actions/setup-go":
        if _flag(with_, "cache") == "false" or _OLD_MAJOR.fullmatch(ref):
            return None
        return name, True, True
    if name == "astral-sh/setup-uv":
        return (name, True, True) if _flag(with_, "enable-cache") == "true" else None
    if name == "swatinem/rust-cache":
        return None if _flag(with_, "lookup-only") == "true" else (name, True, True)
    if name == "ruby/setup-ruby":
        return (name, True, True) if _flag(with_, "bundler-cache") == "true" else None
    return None


def _release_workflow(wf: Workflow) -> bool:
    """Does the workflow run only for releases (``release``, tag pushes, manual runs)?

    A workflow that also runs for pull requests or branch pushes is a CI
    workflow: there only jobs that publish count.
    """
    on = _map(wf.root.get("on"))
    push = _map(on.get("push")) if on is not None else None
    tag_push = push is not None and push.entry("tags") is not None
    branch_push = push is None or push.entry("branches") is not None
    release = wf.has_trigger("release") or tag_push
    others = {name for name, _ in wf.triggers} - {"release", "workflow_dispatch", "push"}
    return release and not others and not (wf.has_trigger("push") and branch_push)


def _publishes(job: Job) -> bool:
    for step in job.steps:
        if step.run is not None and _PUBLISH_RUN.search(step.run.value):
            return True
        if step.uses is None:
            continue
        name = _action_name(step.uses.value)
        if name in _PUBLISH_ACTIONS:
            return True
        if (
            name == "docker/build-push-action"
            and step.with_ is not None
            and _flag(step.with_, "push") == "true"
        ):
            return True
    return False


@rule(
    id="ci/cache-poisoning",
    severity="warning",
    title="Build cache shared with untrusted code",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "GitHub Actions caches are shared across workflows of the default branch: a privileged "
        "job that runs pull request code can write cache entries that later jobs restore, and "
        "a release job that restores a cache builds with whatever the last writer put there "
        "(the Ultralytics release was built from a poisoned cache)."
    ),
    hint=(
        "Do not cache in privileged jobs that run pull request code, and build releases "
        "without a cache (cache: false, lookup-only, or no cache step)."
    ),
    tags={"ci", "security", "supply-chain"},
)
def cache_poisoning(ctx: FileContext) -> Iterator[Hit]:
    """A cache step in a job that runs pull request code with privileges, or in a release.

    Cache steps: ``actions/cache`` (``/restore``, ``/save``), ``actions/setup-node``,
    ``setup-python``, ``setup-java`` and ``setup-dotnet`` with ``cache:``,
    ``actions/setup-go`` (caches by default since v4), ``astral-sh/setup-uv``
    with ``enable-cache: true``, ``Swatinem/rust-cache`` and
    ``ruby/setup-ruby`` with ``bundler-cache: true``; ``lookup-only: true``,
    ``cache: false`` and ``package-manager-cache: false`` turn them off.
    Reported (a) in a ``pull_request_target``, ``workflow_run`` or
    ``issue_comment`` job that checks out the pull request head (see
    ``ci/untrusted-checkout``) and saves a cache, and (b) in a release
    workflow (only ``on: release``, ``push: tags`` or manual runs) or a job that publishes
    (``pypa/gh-action-pypi-publish``, goreleaser, ``docker/build-push-action``
    with ``push: true``, ``npm|cargo|uv|poetry publish``, ``twine upload``)
    when the step restores a cache.
    """
    for wf in workflows(ctx.yaml):
        privileged = wf.has_trigger(*_PRIVILEGED)
        release = _release_workflow(wf)
        for job in wf.jobs:
            head = privileged and not same_repo_guarded(job.cond) and any(head_checkouts(wf, job))
            publish = release or _publishes(job)
            if not head and not publish:
                continue
            for step in job.steps:
                found = cache_step(step)
                if found is None or step.uses is None:
                    continue
                name, restores, saves = found
                if head and saves:
                    evidence = f"{name} with the pull request head"
                    message = (
                        f"{name} saves a cache in a privileged job that runs pull request code"
                    )
                elif publish and restores:
                    evidence = f"{name} in a release"
                    message = f"{name} restores a shared cache into a release build"
                else:
                    continue
                line = step.uses.start_line
                yield Hit(
                    line,
                    column=_column(ctx, line, step.uses.value.strip()),
                    evidence=evidence,
                    message=message,
                )


# --- spoofable-bot-check ---------------------------------------------------------------

_ACTOR = r"(?:github|gitea|forgejo)\.(?:triggering_)?actor\b"
_BOT = r"'[^'\n]{0,100}\[bot\]'"
_BOT_CHECK = re.compile(
    rf"{_ACTOR}\s{{0,5}}==\s{{0,5}}{_BOT}|{_BOT}\s{{0,5}}==\s{{0,5}}{_ACTOR}"
    rf"|(?:contains|startsWith|endsWith)\(\s{{0,5}}{_ACTOR}\s{{0,5}},\s{{0,5}}'[^'\n]{{0,100}}bot\]?'"
    rf"|contains\(\s{{0,5}}fromJSON\(\s{{0,5}}'[^'\n]{{0,500}}\[bot\][^'\n]{{0,500}}'\s{{0,5}}\)"
    rf"\s{{0,5}},\s{{0,5}}{_ACTOR}",
    re.IGNORECASE,
)


@rule(
    id="ci/spoofable-bot-check",
    severity="warning",
    title="Privileged job trusts the actor's bot name",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "github.actor is whoever caused the latest event, not the author of the pull request: "
        "an attacker can get Dependabot or another bot to update their pull request and then "
        "trigger the privileged job as that bot."
    ),
    hint=(
        "Check github.event.pull_request.user.login (the author), or use "
        "dependabot/fetch-metadata, instead of github.actor."
    ),
    tags={"ci", "security"},
)
def spoofable_bot_check(ctx: FileContext) -> Iterator[Hit]:
    """An ``if:`` that compares ``github.actor`` or ``github.triggering_actor`` with a bot.

    Only in ``pull_request_target``, ``workflow_run`` and ``issue_comment``
    workflows; jobs that use ``dependabot/fetch-metadata`` are not
    reported, and neither are checks of ``github.event.pull_request.user.login``.
    """
    for wf in workflows(ctx.yaml):
        if not wf.has_trigger(*_PRIVILEGED):
            continue
        for job in wf.jobs:
            if any(_is_action(s, "dependabot/fetch-metadata") for s in job.steps):
                continue
            nodes = [job.node, *(s.node for s in job.steps)] if job.id else []
            for node in nodes:
                cond = _scalar(node.get("if"))
                if cond is None:
                    continue
                m = _BOT_CHECK.search(cond.value)
                if m is None:
                    continue
                actor = "triggering_actor" if "triggering_actor" in m.group().lower() else "actor"
                line = cond.line_of(m.start())
                yield Hit(
                    line,
                    column=_column(ctx, line, "actor"),
                    evidence=f"github.{actor} bot check",
                    message=f"github.{actor} is compared with a bot login in a privileged job",
                )


# --- hardcoded-credentials -------------------------------------------------------------

# Action -> inputs that hold a credential.
_CREDENTIAL_INPUTS: dict[str, tuple[str, ...]] = {
    "docker/login-action": ("password",),
    "azure/docker-login": ("password",),
    "aws-actions/configure-aws-credentials": ("aws-secret-access-key",),
}


def _credential_nodes(wf: Workflow) -> Iterator[tuple[str, str, YamlScalar]]:
    """``(where, key, value)`` of each credential value in container, services and steps."""
    for job in wf.jobs:
        if job.id:
            owners: list[tuple[str, YamlMap | None]] = [
                ("container", _map(job.node.get("container")))
            ]
            services = _map(job.node.get("services"))
            for entry in services.entries if services is not None else ():
                owners.append((f"service {entry.key_text}", _map(entry.value)))
            for where, owner in owners:
                creds = _map(owner.get("credentials")) if owner is not None else None
                value = _scalar(creds.get("password")) if creds is not None else None
                if value is not None:
                    yield where, "password", value
        for step in job.steps:
            if step.uses is None or step.with_ is None:
                continue
            name = _action_name(step.uses.value)
            for key in _CREDENTIAL_INPUTS.get(name, ()):
                value = _scalar(step.with_.get(key))
                if value is not None:
                    yield name, key, value


@rule(
    id="ci/hardcoded-credentials",
    severity="error",
    title="Credential written into the workflow",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "A password or secret key written into a workflow is readable by everyone who can read "
        "the repository and stays in its history after it is removed."
    ),
    hint="Store the value as an encrypted secret and reference it: ${{ secrets.NAME }}.",
    tags={"ci", "security", "secrets", "cwe-798"},
)
def hardcoded_credentials(ctx: FileContext) -> Iterator[Hit]:
    """A literal ``credentials.password`` of a job container or service, or a literal
    ``password`` of ``docker/login-action``/``azure/docker-login`` or
    ``aws-secret-access-key`` of ``aws-actions/configure-aws-credentials``.

    Expressions and placeholders (the secrets pack's list: ``changeme``,
    ``<password>``, ``$VAR``, default words) are not reported.
    """
    for wf in workflows(ctx.yaml):
        for where, key, value in _credential_nodes(wf):
            text = value.value.strip()
            if not text or "${{" in text or is_placeholder(text):
                continue
            line = value.start_line if value.style in ("plain", "single", "double") else None
            if line is None:
                line = value.content_line or value.start_line
                redact: tuple[tuple[int, int, int | None], ...] = ((line, 1, None),)
                column = None
            else:
                column = _column(ctx, line, text)
                start = column or 1
                redact = ((line, start, start + len(text) if column else None),)
            yield Hit(
                line,
                column=column,
                evidence=f"{key}: {text}",
                message=f"Literal {key} for {where}",
                redact=redact,
            )
