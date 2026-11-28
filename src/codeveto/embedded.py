"""Scripts embedded in other files (``FileContext.embedded_scripts()``).

The masked text of a workflow or Dockerfile blanks the scripts inside it (a
YAML block scalar, a heredoc body), so rules that look at the commands read
them here instead:

- workflow ``run:`` values (``jobs.<id>.steps[*]`` and a composite action's
  ``runs.steps[*]``). The language comes from the step's ``shell:``, else
  ``defaults.run.shell`` of the job, else of the workflow: ``bash``/``sh`` are
  ``shell``, ``python`` is ``python``, ``pwsh``/``powershell`` are
  ``powershell``, anything else (``cmd``, a custom command) is ``text``.
  Without any shell the runner's default applies: PowerShell for a job whose
  literal ``runs-on`` names Windows (``windows-latest``, a ``windows`` label),
  else ``shell`` (also when ``runs-on`` is an expression). Aliases and ``<<``
  merge keys are followed, as runners expand them.
- Dockerfile ``RUN`` commands in shell form, with line continuations
  removed as Docker removes them (escape directive honoured, blank and comment
  lines inside a continuation dropped, leading ``--flags`` skipped). They are
  ``shell`` unless a ``SHELL`` instruction chose a non-POSIX shell (``text``).
  In exec form (a JSON string array) only a POSIX shell's ``-c`` script is
  read (``RUN ["/bin/sh", "-c", "..."]``), mapped to the line of its string.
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
from codeveto.yamlish import Resolver, YamlMap, YamlNode, YamlResult, YamlSeq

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


def _default_shell(nodes: Resolver, owner: YamlMap | None, inherited: str | None) -> str | None:
    defaults = nodes.map(nodes.get(owner, "defaults"))
    run = nodes.map(nodes.get(defaults, "run"))
    shell = nodes.scalar(nodes.get(run, "shell"))
    return shell.value if shell is not None and shell.value else inherited


def _program(command: str) -> str:
    words = command.split()
    return words[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if words else ""


def _shell_language(shell: str | None, *, windows: bool = False) -> str:
    if shell is None:
        return "powershell" if windows else "shell"
    program = _program(shell).removesuffix(".exe")
    if program in ("bash", "sh"):
        return "shell"
    if program.rstrip("0123456789.") == "python":
        return "python"
    if program in ("pwsh", "powershell"):
        return "powershell"
    return "text"


def _windows(nodes: Resolver, job: YamlMap) -> bool:
    """Does the job's literal ``runs-on`` name a Windows runner?

    GitHub-hosted ``windows-*`` labels, or a self-hosted ``windows`` label; a
    label written as an expression decides nothing.
    """
    runs_on = nodes.deref(nodes.get(job, "runs-on"))
    group = nodes.map(runs_on)
    if group is not None:
        runs_on = nodes.deref(nodes.get(group, "labels"))
    items = runs_on.items if isinstance(runs_on, YamlSeq) else (runs_on,)
    labels = [s.value.strip().lower() for s in map(nodes.scalar, items) if s is not None]
    if not labels or any("${{" in label for label in labels):
        return False
    return any(label == "windows" or label.startswith("windows-") for label in labels)


def _steps(
    nodes: Resolver,
    steps: YamlNode | None,
    shell: str | None,
    out: list[Embedded],
    *,
    windows: bool = False,
) -> None:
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
                language=_shell_language(chosen, windows=windows),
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
        nodes = Resolver(document.root)
        root = nodes.map(document.root)
        if root is None:
            continue
        top = _default_shell(nodes, root, None)
        jobs = nodes.map(nodes.get(root, "jobs"))
        if jobs is not None:
            for entry in jobs.entries:
                job = nodes.map(entry.value)
                if job is not None:
                    shell = _default_shell(nodes, job, top)
                    steps = nodes.get(job, "steps")
                    _steps(nodes, steps, shell, out, windows=_windows(nodes, job))
        runs = nodes.map(nodes.get(root, "runs"))
        if runs is not None:
            _steps(nodes, nodes.get(runs, "steps"), top, out)
    out.sort(key=lambda e: e.start_line)
    return tuple(out)


# --- Dockerfiles ---------------------------------------------------------------------

_WORD = re.compile(r"[A-Za-z]+")
_SHELL_ARG = re.compile(r'[ \t]*\[[ \t]*"([^"\r\n]*)"')
_POSIX = frozenset({"sh", "bash", "ash", "dash", "zsh", "ksh", "mksh", "busybox"})
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)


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
    pos = 1 if text.startswith("\ufeff") else 0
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
        exec_form = _exec_form(command) if keyword == "RUN" else None
        script = _exec_script(exec_form, command) if exec_form is not None else None
        if script is not None:
            line = _piece_line(index, command_pieces, script[1])
            out.append(
                Embedded(
                    language="shell",
                    text=script[0],
                    source="dockerfile-run",
                    start_line=line,
                    end_line=line,
                    line_map=((0, line),),
                    shell=_program(exec_form[0]) if exec_form else None,
                )
            )
        elif keyword == "RUN" and command_pieces and exec_form is None:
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


def _exec_script(args: list[str], command: str) -> tuple[str, int] | None:
    """The ``-c`` script of ``["/bin/sh", "-c", "..."]`` and its offset in ``command``.

    Options before the script may be combined (``-ec``, ``-lc``) and ``-o``/``+o``
    (also last in a group, ``-euo pipefail``) take a value. ``None`` when the
    program is not a POSIX shell or there is no ``-c``.
    """
    if _program(args[0]).removesuffix(".exe") not in _POSIX:
        return None
    k = 1
    command_flag = False
    while k < len(args):
        arg = args[k]
        if arg in ("-o", "+o"):
            k += 2
            continue
        if len(arg) > 1 and arg[0] in "-+" and arg != "--":
            command_flag = command_flag or (arg[0] == "-" and "c" in arg[1:])
            k += 2 if arg[-1] == "o" and arg[1] != "-" else 1
            continue
        if arg == "--":
            k += 1
        break
    if not command_flag or k >= len(args):
        return None
    literals = list(_JSON_STRING.finditer(command))
    return args[k], literals[k].start() if k < len(literals) else 0


def _piece_line(index: LineIndex, pieces: list[tuple[int, int]], offset: int) -> int:
    """File line of ``offset`` into the command text joined from ``pieces``."""
    length = 0
    for a, b in pieces:
        if offset < length + (b - a):
            return index.line_of(a + offset - length)
        length += b - a
    return index.line_of(pieces[-1][0]) if pieces else 1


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
