"""Scripts embedded in other files (``FileContext.embedded_scripts()``).

The masked text of a workflow or Dockerfile blanks the scripts inside it (a
YAML block scalar, a heredoc body), so rules that look at the commands read
them here instead:

- workflow ``run:`` values (``jobs.<id>.steps[*]`` and a composite action's
  ``runs.steps[*]``). The language comes from the step's ``shell:``, else
  ``defaults.run.shell`` of the job, else of the workflow: ``bash``/``sh`` (and
  no shell at all) are ``shell``, ``python`` is ``python``, anything else
  (``pwsh``, ``cmd``, a custom command) is ``text``. Aliases and ``<<``
  merge keys are followed, as runners expand them.
- Dockerfile ``RUN`` commands in shell form, with line continuations
  removed as Docker removes them (escape directive honoured, blank and comment
  lines inside a continuation dropped, leading ``--flags`` skipped). They are
  ``shell`` unless a ``SHELL`` instruction chose a non-POSIX shell (``text``).
- the heredoc bodies of ``RUN`` instructions. A shebang on the body's first
  line, else an interpreter as the command (``RUN python3 <<EOF``) decides
  the language; a bare ``RUN <<EOF`` is the instruction's shell; a heredoc
  fed to another command (``RUN cat <<EOF > file``) is data, ``text``.

Every :class:`Embedded` maps offsets of its ``text`` back to exact file lines.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from codeveto import jsonsafe, languages
from codeveto.lexers import LexResult, LineIndex, StringSpan, docker_escape
from codeveto.yamlish import YamlAlias, YamlMap, YamlNode, YamlResult, YamlScalar, YamlSeq

__all__ = ["Embedded", "dockerfile_scripts", "workflow_scripts"]


@dataclass(frozen=True, slots=True)
class Embedded:
    """A script inside another file.

    ``source`` is ``workflow-run``, ``dockerfile-run`` or
    ``dockerfile-heredoc``; ``shell`` is the declared shell or interpreter
    word when there is one. ``line_map`` holds ``(offset in text, file line)``
    pairs where each source line's text starts.
    """

    language: str
    text: str
    source: str
    start_line: int
    end_line: int
    line_map: tuple[tuple[int, int], ...]
    shell: str | None = None

    def line_of(self, offset: int) -> int:
        """1-based file line of ``text[offset]``."""
        k = bisect.bisect_right(self.line_map, (offset, 1 << 62)) - 1
        return self.line_map[max(k, 0)][1] if self.line_map else self.start_line


# --- Workflows --------------------------------------------------------------------


class _Nodes:
    """Node access that follows aliases and ``<<`` merge keys.

    Runners expand both (GitHub supports anchors and aliases, Go's yaml.v3
    behind Forgejo and act also merges ``<<``), so a ``run:`` reached through
    ``*name`` is a script like any other. An alias names the latest anchor
    of that name before it; resolution is bounded.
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


def _default_shell(nodes: _Nodes, owner: YamlMap | None, inherited: str | None) -> str | None:
    defaults = nodes.map(nodes.get(owner, "defaults"))
    run = nodes.map(nodes.get(defaults, "run"))
    shell = nodes.scalar(nodes.get(run, "shell"))
    return shell.value if shell is not None and shell.value else inherited


def _program(command: str) -> str:
    words = command.split()
    return words[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if words else ""


def _shell_language(shell: str | None) -> str:
    if shell is None:
        return "shell"
    program = _program(shell).removesuffix(".exe")
    if program in ("bash", "sh"):
        return "shell"
    if program.rstrip("0123456789.") == "python":
        return "python"
    return "text"


def _steps(nodes: _Nodes, steps: YamlNode | None, shell: str | None, out: list[Embedded]) -> None:
    seq = nodes.deref(steps)
    if not isinstance(seq, YamlSeq):
        return
    for item in seq.items:
        step = nodes.map(item)
        if step is None:
            continue
        run = nodes.scalar(nodes.get(step, "run"))
        if run is None or not run.value:
            continue
        own = nodes.scalar(nodes.get(step, "shell"))
        chosen = own.value if own is not None and own.value else shell
        line_map = run.line_map or ((0, run.start_line),)
        out.append(
            Embedded(
                language=_shell_language(chosen),
                text=run.value,
                source="workflow-run",
                start_line=line_map[0][1],
                end_line=run.end_line,
                line_map=line_map,
                shell=chosen,
            )
        )


def workflow_scripts(result: YamlResult | None) -> tuple[Embedded, ...]:
    """The ``run:`` scripts of a workflow or composite action, in file order.

    A script reached through an alias is listed once per use, at the lines
    of its anchored definition.
    """
    if result is None:
        return ()
    out: list[Embedded] = []
    for document in result.documents:
        nodes = _Nodes(document.root)
        root = nodes.map(document.root)
        if root is None:
            continue
        top = _default_shell(nodes, root, None)
        jobs = nodes.map(nodes.get(root, "jobs"))
        if jobs is not None:
            for entry in jobs.entries:
                job = nodes.map(entry.value)
                if job is not None:
                    _steps(nodes, nodes.get(job, "steps"), _default_shell(nodes, job, top), out)
        runs = nodes.map(nodes.get(root, "runs"))
        if runs is not None:
            _steps(nodes, nodes.get(runs, "steps"), top, out)
    out.sort(key=lambda e: e.start_line)
    return tuple(out)


# --- Dockerfiles ---------------------------------------------------------------------

_WORD = re.compile(r"[A-Za-z]+")
_SHELL_ARG = re.compile(r'[ \t]*\[[ \t]*"([^"\r\n]*)"')
_POSIX = frozenset({"sh", "bash", "ash", "dash", "zsh", "ksh", "mksh", "busybox"})


def _line_end(text: str, pos: int) -> tuple[int, int]:
    """``(end of the line's content, start of the next line)`` for ``pos``."""
    nl = text.find("\n", pos)
    if nl < 0:
        return len(text), len(text)
    end = nl - 1 if nl > pos and text[nl - 1] == "\r" else nl
    return end, nl + 1


def _blank_or_comment(text: str, start: int, end: int) -> bool:
    stripped = text[start:end].lstrip(" \t")
    return not stripped or stripped.startswith("#")


def _heredoc_language(command: str, body: str, posix: bool) -> tuple[str, str | None]:
    from_shebang = languages.shebang_language(body)
    if from_shebang is not None:
        return from_shebang, None
    program = _program(command)
    if program.startswith("<<"):
        return ("shell" if posix else "text"), None
    found = languages.shebang_language(f"#!{program}\n") if program else None
    if found is not None:
        return found, program
    return "text", program or None


def dockerfile_scripts(text: str, result: LexResult) -> tuple[Embedded, ...]:
    """``RUN`` commands and ``RUN`` heredoc bodies of a Dockerfile, in order.

    ``result`` is the Dockerfile's lexer output; its heredoc spans say where
    the bodies are, so their lines are never read as instructions.
    """
    if not text:
        return ()
    esc = docker_escape(text)
    index = LineIndex(text)
    bodies = sorted(
        (s for s in result.spans if isinstance(s, StringSpan) and s.kind == "heredoc"),
        key=lambda s: s.start,
    )
    body_starts = [s.start for s in bodies]
    out: list[Embedded] = []
    posix = True
    owner: tuple[str, str] | None = None  # (keyword, command) of the last instruction
    pos = 1 if text.startswith("﻿") else 0
    n = len(text)
    while pos < n:
        k = bisect.bisect_left(body_starts, pos)
        if k < len(bodies) and bodies[k].start == pos:
            span = bodies[k]
            if owner is not None and owner[0] == "RUN":
                _add_heredoc(text, index, span, owner[1], posix, out)
            pos = _line_end(text, span.end)[1] if span.end < n else n
            continue
        end, nxt = _line_end(text, pos)
        if _blank_or_comment(text, pos, end):
            pos = nxt
            continue
        # One instruction: its lines up to one that does not end in the escape.
        pieces: list[tuple[int, int]] = []
        start = pos
        while True:
            end, nxt = _line_end(text, start)
            content_end = start + len(text[start:end].rstrip(" \t"))
            if content_end > start and text[content_end - 1] == esc:
                pieces.append((start, content_end - 1))
                start = nxt
                while start < n:  # blank and comment lines inside it are dropped
                    blank_end, after = _line_end(text, start)
                    if not _blank_or_comment(text, start, blank_end):
                        break
                    start = after
                if start >= n:
                    pos = n
                    break
                continue
            pieces.append((start, end))
            pos = nxt
            break
        keyword, command_pieces = _instruction(text, pieces)
        if keyword == "SHELL":
            q = _SHELL_ARG.match(text, pieces[0][0] + len("SHELL"), pieces[0][1])
            if q is not None:
                posix = _program(q.group(1)).removesuffix(".exe") in _POSIX
        command = "".join(text[a:b] for a, b in command_pieces)
        owner = (keyword, command)
        if keyword == "RUN" and command_pieces and _exec_form(command) is None:
            line_map: list[tuple[int, int]] = []
            length = 0
            for a, b in command_pieces:
                line_map.append((length, index.line_of(a)))
                length += b - a
            out.append(
                Embedded(
                    language="shell" if posix else "text",
                    text=command,
                    source="dockerfile-run",
                    start_line=line_map[0][1],
                    end_line=index.line_of(max(command_pieces[-1][1] - 1, command_pieces[-1][0])),
                    line_map=tuple(line_map),
                )
            )
    return tuple(out)


def _exec_form(command: str) -> list[str] | None:
    """The argument list of an exec-form command, ``None`` for shell form.

    Docker reads the command as a JSON array of strings when it parses as
    one; anything else (``RUN [ -f x ] || make``) is shell form.
    """
    body = command.strip(" \t\r\n")
    if not body.startswith("["):
        return None
    try:
        value = jsonsafe.loads(body)
    except ValueError:
        return None
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        return value
    return None


def _instruction(text: str, pieces: list[tuple[int, int]]) -> tuple[str, list[tuple[int, int]]]:
    """The keyword (``ONBUILD`` unwrapped) and the command's pieces after it."""
    if not pieces:
        return "", []
    first_start, first_end = pieces[0]
    i = first_start
    while i < first_end and text[i] in " \t":
        i += 1
    word = _WORD.match(text, i, first_end)
    keyword = word.group().upper() if word is not None else ""
    i = word.end() if word is not None else i
    if keyword == "ONBUILD":
        while i < first_end and text[i] in " \t":
            i += 1
        inner = _WORD.match(text, i, first_end)
        if inner is not None:
            keyword, i = inner.group().upper(), inner.end()
    # Skip whitespace and RUN flags such as --mount=type=cache,target=/x.
    while True:
        while i < first_end and text[i] in " \t":
            i += 1
        if keyword == "RUN" and text.startswith("--", i):
            while i < first_end and text[i] not in " \t":
                i += 1
            continue
        break
    rest = [(i, first_end), *pieces[1:]]
    return keyword, [(a, b) for a, b in rest if b > a]


def _add_heredoc(
    text: str, index: LineIndex, span: StringSpan, command: str, posix: bool, out: list[Embedded]
) -> None:
    body = text[span.content_start : span.content_end]
    if not body:
        return
    language, program = _heredoc_language(command, body, posix)
    line_map: list[tuple[int, int]] = []
    offset = 0
    for row in body.split("\n"):
        if offset >= len(body):
            break
        line_map.append((offset, index.line_of(span.content_start + offset)))
        offset += len(row) + 1
    out.append(
        Embedded(
            language=language,
            text=body,
            source="dockerfile-heredoc",
            start_line=line_map[0][1],
            end_line=index.line_of(max(span.content_end - 1, span.content_start)),
            line_map=tuple(line_map),
            shell=program,
        )
    )
