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
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property

from codeveto import lexers
from codeveto.embedded import Embedded
from codeveto.lexers import CommentSpan, StringSpan
from codeveto.model import FileStatus
from codeveto.rules.base import FileContext, Hit, rule
from codeveto.yamlish import YamlMap, YamlNode, YamlResult, YamlScalar, YamlSeq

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


def workflows(result: YamlResult | None) -> Iterator[Workflow]:
    """The workflow or action documents ``yamlish`` could read."""
    if result is None:
        return
    for document in result.documents:
        root = _map(document.root)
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
    value (``contains(...)`` is a boolean); those are not injectable.
    """
    code = _STRING_LITERAL.sub("''", inner)
    if _NOT_TEXT.search(code):
        return False
    return all(m.group(1).lower() in _TEXT_FUNCTIONS for m in _CALL.finditer(code))


_CONTEXT_REF = re.compile(
    r"(?<![A-Za-z0-9_.])(?:github|gitea|forgejo|forge)\.((?:event|head_ref)(?:\.[A-Za-z0-9_*-]{1,64}){0,8})"
)
_UNTRUSTED = re.compile(
    r"event\.(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|event\.(?:comment|review|review_comment)\.body"
    r"|event\.pull_request\.head\.(?:ref|label)"
    r"|head_ref"
    r"|event\.(?:[a-z_]{1,40}\.)?head_commit\.(?:message|author(?:\.[a-z_]{1,20})?)"
    r"|event\.commits(?:\.\*|\.[0-9]{1,6})?(?:\.(?:message|author|committer)(?:\.[a-z_]{1,20})?)?"
    r"|event\.pages(?:\.\*|\.[0-9]{1,6})?\.page_name"
    r"|event\.workflow_run\.head_branch"
)


def untrusted_refs(inner: str) -> list[str]:
    """Attacker-controlled contexts the expression puts into its text, as ``github.<path>``."""
    if not yields_text(inner):
        return []
    found: list[str] = []
    for m in _CONTEXT_REF.finditer(_normalize(inner)):
        path = m.group(1)
        if _UNTRUSTED.fullmatch(path):
            found.append("github." + path)
    return found


_SECRET_REF = re.compile(
    r"(?<![A-Za-z0-9_.])(?:secrets\.([A-Za-z_][A-Za-z0-9_-]{0,100})|github\.(token)\b)"
)


def secret_refs(inner: str) -> list[str]:
    """``secrets.NAME`` (and ``github.token``) the expression puts into its text."""
    if not yields_text(inner):
        return []
    out = []
    for m in _SECRET_REF.finditer(_normalize(inner)):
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
    | {"while", "until", "xargs"}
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
    r"|head_ref"
    r"|event\.workflow_run\.head_(?:sha|branch)"
    r"|event\.workflow_run\.head_commit\.id"
    r")\b"
    r"|refs/pull/[^/\s]{1,80}/(?:merge|head)"
)
_PULL_REF = re.compile(r"(?<![A-Za-z0-9_-])(?:refs/)?pull/[^/\s]{1,80}/(merge|head)\b")
_API_HEAD = re.compile(
    r"(?<![A-Za-z0-9_.])steps\.[A-Za-z0-9_-]{1,100}\.outputs\.[A-Za-z0-9_.*-]{0,200}"
)
_PRIVILEGED = ("pull_request_target", "workflow_run", "issue_comment")
_HEAD_REPO = re.compile(
    r"(?<![A-Za-z0-9_.])github\.event\.(?:pull_request\.head\.repo\.full_name"
    r"|workflow_run\.head_repository\.full_name)\b"
)
_RUN_CHECKOUT = re.compile(
    r"\bgh\s{1,10}pr\s{1,10}checkout\b"
    r"|\bgit\s{1,10}(?:fetch|checkout|switch|reset|pull)\b[^\n;&|]{0,300}"
    r"(?:(?<![A-Za-z0-9_-])pull/[^/\s]{1,80}/(?:head|merge)\b|QQQ)"
)
_SAME_REPO_GUARD = re.compile(
    r"head\.repo\.full_name\s{0,5}==\s{0,5}github\.repository\b"
    r"|github\.repository\s{0,5}==\s{0,5}github\.event\.pull_request\.head\.repo\.full_name"
    r"|head\.repo\.fork\s{0,5}==\s{0,5}false"
    r"|!\s{0,5}github\.event\.pull_request\.head\.repo\.fork\b"
)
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


def _head_checkout(step: Step) -> tuple[int, str, str] | None:
    """``(line, evidence, path)`` when an ``actions/checkout`` step checks out the PR head."""
    if not _is_action(step, "actions/checkout") or step.with_ is None:
        return None
    path = _text(step.with_.get("path")).strip()
    for key, pattern in (("ref", _HEAD_REF), ("repository", _HEAD_REPO)):
        value = _scalar(step.with_.get(key))
        if value is None:
            continue
        for expr in expressions(value.value):
            m = pattern.search(_normalize(expr.inner))
            if m is not None:
                return value.start_line, m.group(), path
            if key == "ref" and _api_head(expr.inner):
                return value.start_line, "pull request head from the API", path
        if key == "ref":
            plain = value.value
            for expr in reversed(list(expressions(plain))):
                plain = plain[: expr.start] + "N" + plain[expr.end :]
            m = _PULL_REF.search(plain)
            if m is not None:
                return value.start_line, "refs/pull/*/" + m.group(1), path
    return None


def _api_head(inner: str) -> bool:
    """Does the expression read a PR head ref or SHA from an earlier step (the PR API)?"""
    normalized = _normalize(inner)
    m = _API_HEAD.search(normalized)
    return m is not None and "head" in normalized[m.start() :].lower()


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
    with ``ref`` set to ``github.event.pull_request.head.sha``/``head.ref``,
    ``github.head_ref``, ``[refs/]pull/*/merge|head`` (also built from
    ``github.event.issue.number``), the ``workflow_run`` head, or a head ref
    or SHA an earlier step read from the PR API (``steps.<id>.outputs``
    naming ``head``), or ``repository`` set to the head repository; or a
    ``run`` step with ``gh pr checkout`` or a ``git fetch``/``checkout`` of
    a pull ref or head expression); and a later step of the same job runs code: any
    ``run`` step (one that names the checkout's ``path`` when the head went
    to a subdirectory), a local ``./`` action, or a known build or install
    action. A head checkout with no later execution is reported as a
    ``warning`` (data only, still worth a look); a job or step guarded by a
    same-repository ``if:`` (``head.repo.full_name == github.repository``,
    ``head.repo.fork == false``) is not reported.
    """
    for wf in workflows(ctx.yaml):
        if not wf.has_trigger(*_PRIVILEGED):
            continue
        for job in wf.jobs:
            if _SAME_REPO_GUARD.search(job.cond):
                continue
            for i, step in enumerate(job.steps):
                if _SAME_REPO_GUARD.search(step.cond):
                    continue
                later = job.steps[i + 1 :]
                found = _head_checkout(step)
                if found is not None:
                    line, evidence, path = found
                    runs = any(_runs_code(s, path) for s in later)
                elif step.run is not None:
                    in_run = _run_head_checkout(step.run)
                    if in_run is None:
                        continue
                    line, evidence, end = in_run
                    rest = step.run.value[end:].split("\n")[1:]
                    runs = any(row.strip() for row in rest) or any(_runs_code(s, "") for s in later)
                else:
                    continue
                if runs:
                    message = (
                        f"Pull request head ({evidence}) checked out and run with base "
                        "repository privileges"
                    )
                else:
                    message = (
                        f"Pull request head ({evidence}) checked out in a privileged workflow; "
                        "make sure nothing runs it"
                    )
                yield Hit(
                    line,
                    column=_column(ctx, line, evidence),
                    evidence=f"checkout {evidence}",
                    message=message,
                    severity=None if runs else "warning",
                )


def _run_head_checkout(run: YamlScalar) -> tuple[int, str, int] | None:
    text = run.value
    work = list(text)
    head = False
    for e in expressions(text):
        # Head expressions become QQQ...; others a space-free word, so that
        # pull/${{ github.event.issue.number }}/head reads as one ref.
        is_head = bool(_HEAD_REF.search(_normalize(e.inner))) or _api_head(e.inner)
        head = head or is_head
        for i in range(e.start, e.end):
            work[i] = "Q" if is_head else "N"
    joined = "".join(work)
    for m in _RUN_CHECKOUT.finditer(joined):
        if "QQQ" in m.group() and not head:
            continue
        line = _offset_line(run, m.start())
        evidence = "gh pr checkout" if m.group().startswith("gh") else "git pull ref"
        return line, evidence, m.end()
    return None


# --- script-injection --------------------------------------------------------------


_ENV_FILE = re.compile(
    r"(?:>{1,2}\s{0,5}[\"']?|\btee\b[^|;&\n]{0,200}?[\"']?)\$\{?(GITHUB_(?:ENV|OUTPUT|PATH))\b"
)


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
    review and review comment ``body``, ``pull_request.head.ref``/``label``,
    ``github.head_ref``, ``head_commit.message``/``author``, ``commits.*``
    messages and authors, ``pages.*.page_name`` and
    ``workflow_run.head_branch`` (``github.``, ``gitea.``, ``forgejo.`` and
    ``forge.`` prefixes, dotted or bracket form). Sinks: a ``${{ }}`` in a
    ``run:`` value or in ``actions/github-script``'s ``script``, and a write
    to ``$GITHUB_ENV``/``$GITHUB_OUTPUT``/``$GITHUB_PATH`` (``>>``/``>`` or
    ``tee``, heredoc bodies included) of a shell variable that ``env:``
    binds to such a context. Expressions that only test the value
    (``==``, ``!``, ``&&``, ``contains()`` and other calls besides
    ``toJSON``/``fromJSON``/``format``/``join``) are not text and not
    reported. A ``{ ...; } >> $GITHUB_ENV`` group is not followed.
    """
    scripts = _scripts_by_line(ctx)
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            for step in job.steps:
                sinks: list[YamlScalar] = []
                if step.run is not None:
                    sinks.append(step.run)
                if _is_action(step, "actions/github-script") and step.with_ is not None:
                    script = _scalar(step.with_.get("script"))
                    if script is not None:
                        sinks.append(script)
                for sink in sinks:
                    for expr in expressions(sink.value):
                        for ref in untrusted_refs(expr.inner):
                            line = _offset_line(sink, expr.start)
                            yield Hit(
                                line,
                                column=_column(ctx, line, sink.value[expr.start : expr.end]),
                                evidence=ref,
                                message=f"{ref} is expanded into the script text",
                            )
                            break
                if step.run is None:
                    continue
                embedded = scripts.get(_run_start(step.run))
                if embedded is None or embedded.language != "shell":
                    continue
                tainted = _env_taint(wf.env, job.env, step.env, refs=untrusted_refs)
                if tainted:
                    yield from _env_file_writes(Script(embedded), tainted)


def _env_file_writes(script: Script, tainted: dict[str, str]) -> Iterator[Hit]:
    heredocs = sorted(script.heredocs, key=lambda s: s.start)
    for seg in script.segments:
        m = _ENV_FILE.search(script.work, seg.start, seg.end)
        if m is None:
            continue
        regions = [(seg.start, seg.end)]
        if "<<" in script.masked[seg.start : seg.end]:
            regions.extend((h.start, h.end) for h in heredocs if seg.end <= h.start <= seg.end + 2)
        for lo, hi in regions:
            for offset, name in script.var_refs(lo, hi):
                if name in tainted:
                    ref = tainted[name]
                    yield Hit(
                        script.line_of(offset),
                        evidence=f"{ref} -> {m.group(1)}",
                        message=f"{ref} (via ${name}) is written to ${m.group(1)}",
                    )
                    break


# --- untrusted-artifact --------------------------------------------------------------

_WORKSPACE_PATHS = frozenset({"", ".", "./", "${{ github.workspace }}", "${{github.workspace}}"})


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
    (another run's artifacts) or ``dawidd6/action-download-artifact``; it
    lands in the workspace when ``path`` is unset, ``.`` or
    ``${{ github.workspace }}``; and a later step of the job runs code (a
    ``run`` step, a local ``./`` action or a known build action). Downloads
    into a dedicated directory, and ``github-script`` API downloads, are not
    reported.
    """
    for wf in workflows(ctx.yaml):
        if not wf.has_trigger("workflow_run"):
            continue
        for job in wf.jobs:
            for i, step in enumerate(job.steps):
                if step.uses is None:
                    continue
                name = _action_name(step.uses.value)
                with_ = step.with_ or YamlMap((), step.line, step.line)
                if name == "actions/download-artifact":
                    if with_.entry("run-id") is None:
                        continue
                elif name != "dawidd6/action-download-artifact":
                    continue
                path = _text(with_.get("path")).strip()
                if path not in _WORKSPACE_PATHS:
                    continue
                if any(_runs_code(s, "") for s in job.steps[i + 1 :]):
                    line = step.uses.start_line
                    yield Hit(
                        line,
                        column=_column(ctx, line, step.uses.value),
                        evidence=f"{name} into the workspace",
                        message="Artifact of the triggering run is unpacked into the workspace "
                        "before code runs",
                    )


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

_LOGGING_PIPES = frozenset({"base64", "base32", "basenc", "xxd", "od", "hexdump", "rev", "tee"})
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
    """``echo``/``printf`` of a secret to standard output in a shell ``run`` step.

    The secret is a ``${{ secrets.NAME }}`` (or ``github.token``) expression
    in the command, or a ``$NAME`` that ``env:`` binds to one. Reported when
    the command's standard output is not redirected to a file and is not
    piped, or is piped into an encoder or ``tee`` (``base64``, ``xxd``,
    ``rev`` and the like), which defeats log masking, whose own output is
    neither redirected nor piped into another command (``base64 -d >
    key.gpg``, ``base64 -d | gpg --import`` print nothing). A command inside
    a ``( )`` or ``{ }`` group is judged by the group's output as well; one
    inside ``$( )`` or backticks only when ``echo``/``printf`` prints the
    substitution (or it is run as a command). ``::add-mask::`` commands are
    not reported.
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


def _group_output(script: Script, segments: Sequence[Segment], k: int) -> int | bool:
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


def _command_of(script: Script, segments: Sequence[Segment], k: int) -> Command | None:
    """The simple command ``segments[k]`` belongs to (see ``Script.chain``).

    ``None`` when a piece before ``segments[k]`` already sends standard
    output to a file (``echo > f $(date) "$S"``).
    """
    _first, redirected, cmd = script.chain(k)
    return None if redirected else cmd


def _reaches_log(script: Script, segments: Sequence[Segment], k: int) -> bool:
    """Does the output of ``segments[k]`` reach the job log, directly or through encoders?"""
    while True:
        seg = segments[k]
        if _stdout_redirected(script.masked[seg.start : seg.end]):
            return False
        if seg.sep != "|":
            out = _group_output(script, segments, k)
            if isinstance(out, bool):
                return out
            k = out
            continue
        nxt = command(script, segments[k + 1]) if k + 1 < len(segments) else None
        if nxt is None or nxt.name not in _LOGGING_PIPES:
            return False  # a consumer reads it (gpg, docker login), or it is decoded to a file
        k += 1


def _secret_echoes(script: Script, tainted: dict[str, str]) -> Iterator[Hit]:
    segments = script.segments
    for k, seg in enumerate(segments):
        cmd = _command_of(script, segments, k)
        if cmd is None or cmd.name not in ("echo", "printf"):
            continue
        if "::add-mask::" in script.text[seg.start : seg.end]:
            continue
        found: tuple[int, str] | None = None
        for expr in script.exprs:
            if seg.start <= expr.start < seg.end:
                refs = secret_refs(expr.inner)
                if refs:
                    found = (expr.start, refs[0])
                    break
        if found is None:
            for offset, name in script.var_refs(seg.start, seg.end):
                if name in tainted:
                    found = (offset, tainted[name])
                    break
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
    r"(?<![A-Za-z0-9_./-])(?:(?:ba|z|da|k)?sh|source|eval|\.)\s{1,10}(?:-[A-Za-z]{1,4}\s{1,10}){0,3}"
    r"(?:<\(|[\"']?\$\()\s{0,5}(?:sudo\s{1,5})?(curl|wget)\b"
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
    for script in shell_scripts(ctx):
        for found in curl_pipe_findings(script):
            yield Hit(
                script.line_of(found.offset),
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
    """An ``actions/checkout`` step without ``persist-credentials: false``."""
    for wf in workflows(ctx.yaml):
        for job in wf.jobs:
            for step in job.steps:
                if not _is_action(step, "actions/checkout") or step.uses is None:
                    continue
                setting = _scalar(step.with_.get("persist-credentials")) if step.with_ else None
                if setting is not None and setting.value.strip().lower() == "false":
                    continue
                node = setting if setting is not None else step.uses
                yield Hit(
                    node.start_line,
                    column=_column(ctx, node.start_line, node.value.strip()),
                    evidence="actions/checkout persist-credentials",
                )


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


def _self_hosted(node: YamlNode | None) -> YamlNode | None:
    """The node naming ``self-hosted`` in a ``runs-on`` value, if any."""
    if isinstance(node, YamlScalar):
        return node if node.value.strip().lower() == "self-hosted" else None
    if isinstance(node, YamlSeq):
        for item in node.items:
            if isinstance(item, YamlScalar) and item.value.strip().lower() == "self-hosted":
                return item
        return None
    if isinstance(node, YamlMap):
        return _self_hosted(node.get("labels"))
    return None


_PR_TRIGGERS = ("pull_request", "pull_request_target")


@rule(
    id="ci/self-hosted-pr",
    severity="warning",
    title="Pull request jobs run on a self-hosted runner",
    languages=_YAML,
    classes=_WORKFLOW,
    rationale=(
        "A pull request from a fork can run its own code on a self-hosted runner; unless the "
        "runner is ephemeral and isolated, that code can persist on the machine and reach "
        "later jobs, secrets and the internal network."
    ),
    hint=(
        "Run pull request jobs on hosted or ephemeral runners, or require approval for "
        "outside contributors."
    ),
    tags={"ci", "security"},
)
def self_hosted_pr(ctx: FileContext) -> Iterator[Hit]:
    """A ``runs-on`` with the ``self-hosted`` label in a pull-request-triggered workflow.

    Reported at the label and at the pull request trigger, so adding either
    is a new finding. Runner names given by an expression are not judged.
    """
    for wf in workflows(ctx.yaml):
        triggers = [(name, line) for name, line in wf.triggers if name in _PR_TRIGGERS]
        if not triggers:
            continue
        labels = [
            node for job in wf.jobs if job.id for node in [_self_hosted(job.node.get("runs-on"))]
        ]
        labels = [n for n in labels if n is not None]
        if not labels:
            continue
        for node in labels:
            yield Hit(
                node.start_line,
                column=_column(ctx, node.start_line, "self-hosted"),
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


def _neutralized(script: Script, seg: Segment, nxt: Segment | None) -> bool:
    if seg.sep != "||" or nxt is None:
        return False
    cmd = command(script, nxt)
    if cmd is None:
        return False
    return cmd.name in ("true", ":") or (cmd.name == "exit" and cmd.args[:1] == ("0",))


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
    """``if: false`` jobs and steps, ``<check> || true`` and ``git ... --no-verify``.

    A check is a known test, lint, type or security tool, ``npm test`` and
    ``npm run <test|lint|check|...>`` (pnpm, yarn, bun), ``cargo
    test|clippy``, ``go test|vet``, ``make test|check|lint``, and the same
    under ``npx``, ``uv run``, ``poetry run`` or ``python -m``. ``|| true``,
    ``|| :`` and ``|| exit 0`` neutralize it.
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
        segments = script.segments
        for k, seg in enumerate(segments):
            cmd = command(script, seg)
            if cmd is None:
                continue
            words = (cmd.name, *cmd.args)
            nxt = segments[k + 1] if k + 1 < len(segments) else None
            if _is_check(words) and _neutralized(script, seg, nxt):
                yield Hit(
                    script.line_of(seg.words[cmd.index][0]),
                    evidence=f"{' '.join(words[:3])} || true",
                    message=f"Failure of {cmd.name} is ignored",
                )
            elif cmd.name == "git" and "--no-verify" in cmd.args:
                yield Hit(
                    script.line_of(seg.words[cmd.index][0]),
                    evidence="git --no-verify",
                    message="git --no-verify skips the repository's hooks",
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
    }
)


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
    """A file under ``.githooks/``, ``.git-hooks/`` or ``.husky/``, or a hook-manager config."""
    if is_hook_path(ctx.path) or (ctx.old_path is not None and is_hook_path(ctx.old_path)):
        yield _file_hit(ctx, "Git hook configuration changed")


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
