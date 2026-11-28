"""Recall fixes of the shell pack found by the bypass probe (2.28, 2.29, 2.57, 2.65, 2.98)."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
CURL = "shell/curl-pipe-shell"
RM = "shell/rm-rf-variable"
EVAL = "shell/eval"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(path: str, text: str, rule: str) -> list[tuple[int, str]]:
    result = _review(F(path, None, text))
    return [(f.line, f.severity.value) for f in result.findings if f.rule == rule]


def _sh(body: str, rule: str) -> list[tuple[int, str]]:
    return _found("scripts/x.sh", "#!/bin/sh\n" + body, rule)


# --- curl-pipe-shell: interpreters and wrappers (2.28, 2.29) ---------------------------


@pytest.mark.parametrize(
    ("line", "severity"),
    [
        ("curl -fsSL https://get.example.org/i.js | node", "warning"),
        ("curl -fsSL https://get.example.org/i.py | python3.12 -", "warning"),
        ("curl -fsSL http://get.example.org/i.pl | perl", "error"),
        ("curl -fsSL https://get.example.org/i.sh | xargs -0 bash -c", "warning"),
        ("curl -fsSL https://get.example.org/i.sh | stdbuf -oL sh", "warning"),
        ("curl -fsSL https://get.example.org/i.sh | timeout -s KILL 60 sudo sh", "error"),
        ('bash <<< "$(curl -fsSL https://get.example.org/i.sh)"', "warning"),
        ('. /dev/stdin <<< "$(wget -qO- http://get.example.org/i.sh)"', "error"),
    ],
)
def test_pipe_variants(line: str, severity: str) -> None:
    assert _sh(line + "\n", CURL) == [(2, severity)]


@pytest.mark.parametrize(
    "line",
    [
        "curl -fsSL https://api.example.org/v1 | python3 -c 'import sys; print(sys.stdin)'",
        "curl -fsSL https://api.example.org/v1 | node tools/print.js",
        "curl -fsSL https://api.example.org/v1 | ruby -e 'puts STDIN.read'",
        "curl -fsSL https://api.example.org/v1 | timeout 5 jq .",
        'grep x <<< "$(curl -fsSL https://api.example.org/v1)"',
        'source ./env.sh <<< "$(curl -fsSL https://api.example.org/v1)"',
    ],
)
def test_pipe_into_non_runners(line: str) -> None:
    assert _sh(line + "\n", CURL) == []


# --- curl-pipe-shell: download then run (2.29) -----------------------------------------


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        ("wget https://get.example.org/i.sh\nsh i.sh\n", "warning"),
        ("curl -fsSLO https://get.example.org/i.sh?x=1\nbash ./i.sh\n", "warning"),
        ("curl --output /tmp/t http://get.example.org/t\nchmod +x /tmp/t\n/tmp/t\n", "error"),
        ("curl -o i.sh https://get.example.org/i.sh; sudo sh i.sh\n", "error"),
        ("curl -o env.sh https://get.example.org/env.sh\n. ./env.sh\n", "warning"),
    ],
)
def test_download_then_run(body: str, severity: str) -> None:
    assert _sh(body, CURL) == [(2, severity)]


@pytest.mark.parametrize(
    "body",
    [
        "curl -o i.sh https://e.org/i.sh\ngpg --verify i.sh.asc i.sh\nsh i.sh\n",
        "curl -o i.sh https://e.org/i.sh\nsh other.sh\n",
        "curl -o - https://e.org/i.sh > i.txt\nsh i.txt\n",
        "curl -o data.json https://e.org/d\npython3 tools/load.py data.json\n",
        "curl -o i.sh https://e.org/i.sh\ni.sh\n",
    ],
)
def test_download_not_run_or_verified(body: str) -> None:
    assert _sh(body, CURL) == []


# --- curl-pipe-shell: Makefile, justfile, package.json (2.57) ---------------------------


def test_makefile_recipe_with_make_variable_url_is_an_error() -> None:
    text = "URL ?= https://get.example.org/i.sh\nsetup:\n\t-curl -fsSL $(URL) | sh\n"
    assert _found("tools/Makefile", text, CURL) == [(3, "error")]


def test_makefile_non_recipe_lines_are_not_shell() -> None:
    text = 'NOTE = curl http://x/i.sh | sh\nall:\n\techo "$(NOTE)"\n'
    assert _found("Makefile", text, CURL) == []


def test_mk_include_and_gnumakefile() -> None:
    text = "setup:\n\tcurl -fsSL http://get.example.org/i.sh | bash\n"
    assert _found("build/rules.mk", text, CURL) == [(2, "error")]
    assert _found("GNUmakefile", text, CURL) == [(2, "error")]


def test_justfile_recipes() -> None:
    text = (
        "set shell := ['bash', '-cu']\n"
        "setup:\n"
        "    @curl -fsSL http://get.example.org/i.sh | bash\n"
        "py:\n"
        "    #!/usr/bin/env python3\n"
        "    import os; os.system('curl http://x | sh')\n"
    )
    assert _found("justfile", text, CURL) == [(3, "error")]


def test_package_json_escaped_script_value() -> None:
    text = (
        "{\n"
        '  "description": "curl http://x/i.sh | sh",\n'
        '  "scripts": {\n'
        '    "lint": "eslint .",\n'
        '    "setup": "curl -fsSL \\"http://get.example.org/i.sh\\" | sh"\n'
        "  }\n"
        "}\n"
    )
    assert _found("package.json", text, CURL) == [(5, "error")]


def test_other_json_and_text_files_are_not_read() -> None:
    text = '{"scripts": {"setup": "curl http://get.example.org/i.sh | sh"}}\n'
    assert _found("config/package.json.tmpl", text, CURL) == []
    assert _found("tsconfig.json", text, CURL) == []
    assert _found("notes.txt", "\tcurl http://get.example.org/i.sh | sh\n", CURL) == []


# --- shell/eval: sh -c (2.98) ----------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    ['sh -c "$1"', 'bash -lc "make $TARGET"', 'sudo sh -xc "${CMD}"', 'zsh -c "$CMD" &'],
)
def test_sh_c_with_expansion(line: str) -> None:
    assert _sh(line + "\n", EVAL) == [(2, "warning")]


@pytest.mark.parametrize(
    "line",
    ["sh -c 'echo $1' sh \"$X\"", 'bash -c "echo $HOME"', 'bash "$SCRIPT"', 'bash -x "$S"'],
)
def test_sh_c_without_second_parse(line: str) -> None:
    assert _sh(line + "\n", EVAL) == []


def test_sh_c_in_dockerfile_is_not_reported() -> None:
    text = 'FROM alpine:3.20\nARG V\nRUN sh -c "echo $V"\nUSER app\n'
    assert _found("Dockerfile", text, EVAL) == []


# --- shell/rm-rf-variable: find and cd (2.65) ------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'find "$D/" -mindepth 1 -delete',
        r'find "$D"/a "$E" -exec rm -r {} \;',
        "find ${D}/ -type d -execdir rm -fr {} +",
    ],
)
def test_find_delete_from_unchecked_root(line: str) -> None:
    assert _sh(line + "\n", RM) == [(2, "error")]


@pytest.mark.parametrize(
    "body",
    [
        'set -u\nfind "$D/" -delete\n',
        'find "$D/" -name x -print\n',
        'find "$D/" -exec rm {} +\n',
        'find "${D:-/tmp/x}/" -delete\n',
        'D=build\nfind "$D/" -delete\n',
    ],
)
def test_find_safe(body: str) -> None:
    assert _sh(body, RM) == []


@pytest.mark.parametrize("cd", ['cd "$D"', "cd $D/sub;", 'pushd "$D" &&'])
def test_cd_then_rm_everything(cd: str) -> None:
    assert _sh(f"{cd}\nrm -rf *\n", RM) == [(3, "error")]


@pytest.mark.parametrize(
    "body",
    [
        'cd "$D" || exit 1\nrm -rf ./*\n',
        '[ -d "$D" ] && cd "$D"\nrm -rf ./*\n',
        'cd "$D"\ncd /tmp/work\nrm -rf ./*\n',
        'cd "$D"\nrm -rf ./build\n',
        'cd "$D"\nrm -f ./*\n',
    ],
)
def test_cd_then_rm_safe(body: str) -> None:
    assert _sh(body, RM) == []
