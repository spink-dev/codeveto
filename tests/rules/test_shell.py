"""Edge cases of the shell pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.shell import commands

REGISTRY = load_rules()
F = FileChange.from_texts
RM = "rm -" + "rf"  # kept apart so tooling that greps for the command leaves this file alone


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _hits(result: EngineResult, rule: str) -> list[tuple[int | None, str]]:
    return [(f.line, str(f.severity)) for f in result.findings if f.rule == rule]


def _lines(text: str, rule: str, path: str = "scripts/x.sh") -> list[int | None]:
    return [line for line, _ in _hits(_review(F(path, None, text)), rule)]


# --- the word reader -----------------------------------------------------------------


def test_commands_split_words_and_drop_redirections() -> None:
    text = 'a "b $c" \'d e\' 2>/dev/null | f ${g:-h} > out; i $(j "k")\n'
    got = [([w.raw for w in c.words], c.sep) for c in commands(text)]
    assert got == [
        (["a", '"b $c"', "'d e'"], "|"),
        (["f", "${g:-h}"], ";"),
        (["i", '$(j "k")'], "\n"),
    ]


def test_braced_expansion_parts() -> None:
    (cmd,) = commands('x "${DIR:?missing}/a" ${#N} ${ARR[@]%/}\n')
    parts = [w.parts[0] for w in cmd.words[1:]]
    assert [(p.kind, p.text, p.op) for p in parts] == [
        ("var", "DIR", ":?"),
        ("var", "N", "#len"),
        ("var", "ARR", "%"),
    ]


def test_unbalanced_input_ends_at_the_text_end() -> None:
    assert [len(c.words) for c in commands('echo "open $(x\n')] == [2]


# --- shell/rm-rf-variable ------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        f'{RM} "${{X:-}}/"*',  # an empty default is still empty
        f"{RM} ${{X:+$X}}/lib",
        f'{RM} "$1/"',
        f'{RM} "${{X%/}}/"*',
        f"echo $({RM} $X/)",
        f"(cd /tmp && {RM} $X/cache)",
    ],
)
def test_rm_unguarded_spellings(line: str) -> None:
    assert _lines(f"#!/bin/sh\n{line}\n", "shell/rm-rf-variable") == [2]


@pytest.mark.parametrize(
    "script",
    [
        f'set -o nounset\n{RM} "$X/"*\n',
        f'set -eu\n{RM} "$X/"*\n',
        f'X="${{1:-/opt/app}}"\n{RM} "$X/"*\n',
        f'for d in build dist; do\n  {RM} "$d/"\ndone\n',
        f'[ -d "$X" ] || exit 1\n{RM} "$X/"*\n',
        f': "${{X:?}}"\n{RM} "$X/"*\n',
        f'{RM} "$X"\n{RM} $X*.tmp\n{RM} "${{#N}}/x"\n',
        f"cat > clean.sh <<EOF\n{RM} $X/\nEOF\n",
        f"echo '{RM} $X/'\n",
    ],
)
def test_rm_guarded_or_harmless(script: str) -> None:
    assert _lines(f"#!/bin/sh\n{script}", "shell/rm-rf-variable") == []


def test_rm_set_u_can_be_turned_off_again() -> None:
    script = f'#!/bin/sh\nset -u\n{RM} "$A/"x\nset +u\n{RM} "$B/"x\n'
    assert _lines(script, "shell/rm-rf-variable") == [5]


def test_rm_shebang_flag_counts_as_set_u() -> None:
    assert _lines(f'#!/bin/bash -eu\n{RM} "$X/"*\n', "shell/rm-rf-variable") == []


def test_rm_reassigning_from_a_bare_variable_loses_the_guarantee() -> None:
    script = f'#!/bin/sh\nX=build\nX="$OTHER"\n{RM} "$X/"*\n'
    assert _lines(script, "shell/rm-rf-variable") == [4]


def test_rm_needs_the_recursive_flag() -> None:
    assert _lines('#!/bin/sh\nrm -f "$X/"*.log\nrm -- "-r"\n', "shell/rm-rf-variable") == []


def test_rm_existing_line_is_not_reported_again() -> None:
    old = f'#!/bin/sh\n{RM} "$X/"*\n'
    new = f'#!/bin/sh\necho start\n{RM}  "$X/"*\n'
    result = _review(F("scripts/x.sh", old, new))
    assert _hits(result, "shell/rm-rf-variable") == []


def test_rm_in_dockerfile_respects_arg_defaults() -> None:
    text = (
        "FROM debian:12.5\n"
        "ARG APP_DIR=/srv/app\n"
        "ENV CACHE /var/cache/app\n"
        f"RUN {RM} $APP_DIR/* $CACHE/tmp\n"
        f"RUN {RM} $LATE/x\n"
        "ARG LATE=/late\n"
        "USER nobody\n"
    )
    assert _lines(text, "shell/rm-rf-variable", path="Dockerfile") == [5]


def test_rm_in_dockerfile_heredoc_body() -> None:
    text = f"FROM debian:12.5\nRUN <<EOF\nset -e\n{RM} $X/cache\nEOF\nUSER nobody\n"
    assert _lines(text, "shell/rm-rf-variable", path="Dockerfile") == [4]


def test_rm_not_read_in_workflows() -> None:
    text = f'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: {RM} "$X/"*\n'
    assert _lines(text, "shell/rm-rf-variable", path=".github/workflows/a.yml") == []


# --- shell/curl-pipe-shell -----------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "severity"),
    [
        ("curl -fsSL https://x.example/i.sh | bash", "warning"),
        ("curl -fsSL https://x.example/i.sh | bash -s -- --yes", "warning"),
        ("curl -fsSL http://x.example/i.sh | bash", "error"),
        ('curl -fsSL "$URL" | sh', "error"),
        ("curl -fsSL https://x.example/i.sh | sudo -E bash -", "error"),
        ("wget -qO- https://x.example/i.sh | env FOO=1 sh", "warning"),
        ('source <(curl -s "$U")', "error"),
        ('eval "$(curl -fsSL https://x.example/env)"', "warning"),
        ("curl -s https://x.example/i.sh | tee i.sh | sh", "warning"),
    ],
)
def test_curl_pipe_shell_severity(line: str, severity: str) -> None:
    result = _review(F("scripts/x.sh", None, f"#!/bin/sh\n{line}\n"))
    assert _hits(result, "shell/curl-pipe-shell") == [(2, severity)]


@pytest.mark.parametrize(
    "line",
    [
        "curl -s https://x.example/a.json | jq .",
        "curl -s https://x.example/i.sh > i.sh && sh i.sh",
        "sh -c 'curl -s https://x.example/i.sh'",
        "echo 'curl https://x | sh'",
        "source <(kubectl completion bash)",
    ],
)
def test_curl_pipe_shell_near_misses(line: str) -> None:
    assert _lines(f"#!/bin/sh\n{line}\n", "shell/curl-pipe-shell") == []


# --- shell/eval --------------------------------------------------------------------------


def test_eval_only_as_a_command() -> None:
    script = '#!/bin/sh\nevaluate "$x"\necho eval "$x"\nif true; then eval "$x"; fi\n'
    assert _lines(script, "shell/eval") == [4]


def test_eval_of_a_fixed_string_is_not_reported() -> None:
    assert _lines("#!/bin/sh\neval 'set -- a b'\neval \"$(pyenv init -)\"\n", "shell/eval") == []


# --- Dockerfile RUN commands -----------------------------------------------------------


@pytest.mark.parametrize(
    ("run", "severity"),
    [
        ("RUN curl -fsSL https://x.example/i.sh | sh", "warning"),
        ("RUN curl -fsSL http://x.example/i.sh | sh", "error"),
        ('RUN wget -qO- "$URL" | bash', "error"),
        ("RUN --mount=type=cache,target=/c curl -s https://x.example/i | bash", "warning"),
        ('RUN bash -c "$(curl -fsSL https://x.example/i.sh)"', "warning"),
    ],
)
def test_curl_pipe_shell_in_dockerfile_run(run: str, severity: str) -> None:
    text = f"FROM debian:12.5\n{run}\nUSER nobody\n"
    result = _review(F("Dockerfile", None, text))
    assert _hits(result, "shell/curl-pipe-shell") == [(2, severity)]


def test_curl_pipe_shell_dockerfile_continuation_line() -> None:
    text = (
        "FROM debian:12.5\n"
        "RUN apt-get update \\\n"
        "    && apt-get install -y curl \\\n"
        "    && curl -fsSL https://x.example/i.sh | sh\n"
        "USER nobody\n"
    )
    assert _lines(text, "shell/curl-pipe-shell", path="Dockerfile") == [4]


def test_dockerfile_exec_form_and_data_heredocs_are_not_shell() -> None:
    text = (
        "FROM debian:12.5\n"
        'RUN ["sh", "-c", "curl -s https://x.example/i | sh"]\n'
        "RUN cat <<EOF > /notes\n"
        "curl https://x.example/i | sh\n"
        'eval "$X"\n'
        "EOF\n"
        "USER nobody\n"
    )
    # The exec form runs sh -c with its script; the heredoc fed to cat is data.
    assert _lines(text, "shell/curl-pipe-shell", path="Dockerfile") == [2]
    assert _lines(text, "shell/eval", path="Dockerfile") == []


def test_eval_in_dockerfile_heredoc() -> None:
    text = 'FROM debian:12.5\nRUN <<EOF\nset -e\neval "$SETUP"\nEOF\nUSER nobody\n'
    assert _lines(text, "shell/eval", path="Dockerfile") == [4]
