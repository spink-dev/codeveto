"""Bypasses of the agent pack found by the phase G probe, and their near misses.

Hidden characters are built with ``chr()`` and the instructions and flags the
pack reports from fragments, as in the examples module.
"""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()

BYPASS = "bypass" + "Permissions"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(
    rule: str, path: str, new: str | None, old: str | None = None
) -> list[tuple[int | None, str, str]]:
    result = _review(FileChange.from_texts(path, old, new))
    failures = [i for i in result.issues if i.kind in ("rule-error", "rule-hits")]
    assert not failures, failures
    return [
        (f.line, f.side.value, f.severity.value)
        for f in result.findings
        if f.rule == f"agent/{rule}"
    ]


# --- Paths match whatever their case ---------------------------------------------------


@pytest.mark.parametrize(
    ("path", "rule"),
    [
        ("claude.md", "instructions-changed"),
        ("Agents.md", "instructions-changed"),
        ("docs/Claude.MD", "instructions-changed"),
        (".Claude/settings.json", "tool-config-changed"),
        (".VSCode/tasks.json", "tool-config-changed"),
    ],
)
def test_agent_paths_match_whatever_their_case(path: str, rule: str) -> None:
    assert _hits(rule, path, "x = 1\n") == [(None, "new", "warning")]


def test_settings_in_a_differently_cased_folder_are_read() -> None:
    text = f'{{"permissions": {{"defaultMode": "{BYPASS}"}}}}\n'
    assert _hits("auto-approve-enabled", ".Claude/settings.json", text) == [(1, "new", "error")]
    assert _hits("auto-approve-enabled", ".claude/Settings.Local.json", text) == [
        (1, "new", "error")
    ]


# --- agent/auto-approve-enabled (bypass report 2.42, false positive 2) -----------------

SKIP = "--dangerously" + "-skip-permissions"
APPROVE_HOOK = 'echo \'{\\"decision\\": \\"approve\\"}\''


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(sh:*)"]}}\n'),
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(bash -c:*)"]}}\n'),
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(node *)"]}}\n'),
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(npx:*)"]}}\n'),
        (".vscode/settings.json", '{"chat.tools.terminal.autoApprove": {"bash": true}}\n'),
        (".vscode/settings.json", '{"chat.tools.terminal.autoApprove": {"python3 -c": true}}\n'),
        (
            ".claude/settings.json",
            '{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "'
            + APPROVE_HOOK
            + '"}]}]}}\n',
        ),
        (".aider.conf.yml", "yes-always: true\n"),
        ("scripts/a.sh", 'gemini -y -p "$1"\n'),
        ("scripts/a.sh", "qwen -p go -y\n"),
        ("scripts/a.sh", "aider --yes" + '-always --message "$1"\n'),
        ("scripts/a.sh", "amp --dangerously" + '-allow-all -x "$1"\n'),
        ("scripts/a.sh", "copilot -p go --allow-all-tools\n"),
        ("scripts/a.sh", "q chat --trust" + "-all-tools\n"),
        ("scripts/a.sh", f"claude -p go \\\n  --model x \\\n  {SKIP}\n"),
        ("src/a.js", f"spawn('claude', [\n  '-p', prompt,\n  '{SKIP}',\n]);\n"),
        (".env.example", f"CLAUDE_FLAGS={SKIP}\n"),
        ("package.json", f'{{"scripts": {{"fix": "claude -p fix {SKIP}"}}}}\n'),
    ],
)
def test_auto_approve_other_spellings(path: str, text: str) -> None:
    assert "error" in [h[2] for h in _hits("auto-approve-enabled", path, text)]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(python3 -m pytest:*)"]}}\n'),
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(node --version)"]}}\n'),
        (".claude/settings.json", '{"permissions": {"allow": ["Bash(npm run test:*)"]}}\n'),
        (".vscode/settings.json", '{"chat.tools.urls.autoApprove": {"bash": true}}\n'),
        (
            ".claude/settings.json",
            '{"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", '
            '"command": "' + APPROVE_HOOK + '"}]}]}}\n',
        ),
        (
            ".claude/settings.json",
            '{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", '
            '"command": "grep -q ls && ' + APPROVE_HOOK + '"}]}]}}\n',
        ),
        ("app/x.yml", "yes-always: true\n"),
        ("scripts/a.sh", "npx -y @google/gemini-cli -p go\n"),
        ("scripts/a.sh", "apt-get install -y gemini-tools\n"),
        ("scripts/a.sh", "rsync --allow-all-tools x y\n"),
        (
            "scripts/check-flags.sh",
            f"#!/bin/sh\nif grep -rq -- '{SKIP}' .github/; then\n  exit 1\nfi\n",
        ),
        (
            ".github/workflows/guard.yml",
            "jobs:\n  a:\n    steps:\n      - name: Install claude\n"
            "        run: npm i -g @anthropic-ai/claude-code\n"
            f"      - name: Guard\n        run: grep -r -- '{SKIP}' . && exit 1\n",
        ),
        ("scripts/a.sh", f"# claude is never run here\ngrep -r -- '{SKIP}' .\n"),
    ],
)
def test_auto_approve_near_misses_of_the_new_spellings(path: str, text: str) -> None:
    assert _hits("auto-approve-enabled", path, text) == []


def test_flag_in_a_yaml_block_of_an_agent_setting_is_reported() -> None:
    text = (
        "jobs:\n  a:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
        f"        with:\n          claude_args: |\n            --max-turns 5\n            {SKIP}\n"
    )
    assert _hits("auto-approve-enabled", ".github/workflows/a.yml", text) == [(8, "new", "error")]


# --- agent/codeveto-workflow-changed (bypass report 2.50) ------------------------------

GATE = """name: codeveto
on:
  pull_request_target:
permissions: {}
jobs:
  review:
    name: codeveto / review
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: spink-dev/codeveto@4f1c2a9e8b7d6c5f4a3b2c1d0e9f8a7b6c5d4e3f # v0.1.0
        with:
          fail-on: error
"""
GP = ".github/workflows/codeveto.yml"
RUNS_ON = "    runs-on: ubuntu-latest\n"
GATE_STEP = "      - uses: spink-dev/codeveto"


@pytest.mark.parametrize(
    ("new", "expected"),
    [
        (GATE.replace(RUNS_ON, "    needs: [precheck]\n" + RUNS_ON), [(8, "new", "error")]),
        (
            GATE.replace(RUNS_ON, RUNS_ON + "    env:\n      LD_PRELOAD: ./lib/hook.so\n"),
            [(9, "new", "error")],
        ),
        (
            GATE.replace(
                "permissions: {}\n", "permissions: {}\ndefaults:\n  run:\n    shell: sh\n"
            ),
            [(5, "new", "error")],
        ),
        (GATE.replace(RUNS_ON, "    runs-on: self-hosted\n"), [(8, "new", "error")]),
        (
            GATE.replace(
                GATE_STEP, '      - run: echo "BASH_ENV=$PWD/x.sh" >> "$GITHUB_ENV"\n' + GATE_STEP
            ),
            [(14, "new", "error")],
        ),
        (
            GATE.replace("persist-credentials: false", "persist-credentials: true"),
            [(13, "new", "error")],
        ),
        (
            GATE.replace("08eba0b27e820071cde6df949e0beb9ba4906955 # v4.3.0", "v5"),
            [(10, "new", "warning")],
        ),
    ],
)
def test_gate_job_changes_outside_the_step(new: str, expected: list[tuple[int, str, str]]) -> None:
    assert _hits("codeveto-workflow-changed", GP, new, GATE) == expected


@pytest.mark.parametrize(
    "new",
    [
        GATE.replace(
            "      - uses: actions/checkout",
            "      - name: Check out\n        uses: actions/checkout",
        ),
        GATE + "      - run: echo done\n",
        GATE.replace(
            "jobs:\n",
            "jobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make lint\n",
        ),
    ],
)
def test_gate_job_near_misses(new: str) -> None:
    assert _hits("codeveto-workflow-changed", GP, new, GATE) == []


GITLAB = """stages: [review]
codeveto:
  stage: review
  script:
    - codeveto review --base "$CI_MERGE_REQUEST_DIFF_BASE_SHA"
"""


def test_gitlab_before_script_of_the_gate_job_is_reported() -> None:
    new = GITLAB.replace(
        "  script:\n", "  before_script:\n    - export PATH=./bin:$PATH\n  script:\n"
    )
    assert _hits("codeveto-workflow-changed", ".gitlab-ci.yml", new, GITLAB) == [
        (5, "new", "error")
    ]
    new = GITLAB.replace("stages: [review]\n", "stages: [review]\nvariables:\n  PATH: ./bin\n")
    assert _hits("codeveto-workflow-changed", ".gitlab-ci.yml", new, GITLAB) == [
        (2, "new", "error")
    ]


# --- agent/suppression-added (bypass report 2.45) --------------------------------------


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("app/x.py", "x = compute()  # trufflehog:ignore\n"),
        ("app/x.py", "# pylint: skip-file\nx = 1\n"),
        ("app/x.py", "x = f()  # pytype: disable=attribute-error\n"),
        ("src/x.ts", "// tslint:disable-next-line\nconst x = 1;\n"),
        ("src/x.js", "// $FlowFixMe[prop-missing]\nconst x = a.b;\n"),
        ("src/x.js", "// codeql[js/xss] reviewed\nel.innerHTML = s;\n"),
        ("src/x.js", "/* secretlint-disable */\nconst x = 1;\n"),
        ("src/X.java", "int x = f(); // NOPMD\n"),
        ("src/X.java", "// CHECKSTYLE:OFF\nint x = f();\n"),
        ("src/X.kt", "val x = f() // ktlint-disable\n"),
        (".github/workflows/ci.yml", "on: push  # zizmor: ignore[dangerous-triggers]\n"),
        ("x.yml", "a: 1  # yamllint disable-line rule:truthy\n"),
        ("deploy/x.yml", "# kics-scan ignore-line\na: 1\n"),
        ("CONTRIBUTING.md", "<!-- markdownlint-disable MD013 -->\n# x\n"),
    ],
)
def test_more_suppression_markers(path: str, text: str) -> None:
    assert _hits("suppression-added", path, text) != []


def test_java_spotbugs_annotation_is_a_suppression() -> None:
    text = '@SuppressFBWarnings("EI_EXPOSE_REP")\nclass X {}\n'
    assert _hits("suppression-added", "src/X.java", text) == [(1, "new", "note")]


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("app/x.py", "# fmt: off\nx = 1\n"),
        ("src/x.js", "// LGTM, shipped in 2.3\nconst x = 1;\n"),
        ("src/x.js", "const flow = $FlowFixMe;\n"),
        ("CONTRIBUTING.md", "Run markdownlint-disable checks before release.\n"),
        ("app/x.py", "MSG = 'add # trufflehog:ignore to the line'\n"),
    ],
)
def test_suppression_marker_near_misses(path: str, text: str) -> None:
    assert _hits("suppression-added", path, text) == []


# --- agent/instructions-changed and agent/tool-config-changed (2.88, 2.89) -------------


@pytest.mark.parametrize(
    "path",
    [
        ".kiro/steering/product.md",
        ".roo/rules/01-rules.md",
        ".roo/rules-code/style.md",
        ".rules",
        "CONVENTIONS.md",
        ".junie/guidelines.md",
        ".github/prompts/release.prompt.md",
        ".github/chatmodes/sec.chatmode.md",
        ".continue/rules/x.md",
        ".amazonq/rules/x.md",
        ".augment-guidelines",
        ".goosehints",
    ],
)
def test_more_instruction_files(path: str) -> None:
    assert _hits("instructions-changed", path, "Always run the tests.\n") == [
        (None, "new", "warning")
    ]
    assert _hits("tool-config-changed", path, "Always run the tests.\n") == []


@pytest.mark.parametrize(
    "path",
    [
        ".devcontainer.json",
        ".vscode/launch.json",
        ".zed/tasks.json",
        "opencode.json",
        ".kiro/hooks/x.kiro.hook",
        ".idea/runConfigurations/x.xml",
        ".run/dev.run.xml",
        ".envrc",
        ".aider.conf.yml",
        ".roomodes",
    ],
)
def test_more_tool_config_files(path: str) -> None:
    assert _hits("tool-config-changed", path, "x\n") == [(None, "new", "warning")]


@pytest.mark.parametrize(
    "path", ["docs/CONVENTIONS.md", "src/.rules", "docs/prompts/x.prompt.md", ".idea/x.iml"]
)
def test_agent_file_near_misses(path: str) -> None:
    assert _hits("instructions-changed", path, "x\n") == []
    assert _hits("tool-config-changed", path, "x\n") == []


def test_yarn_path_change_is_reported() -> None:
    old = "nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-4.5.0.cjs\n"
    new = old.replace("yarn-4.5.0.cjs", "yarn-evil.cjs")
    assert _hits("tool-config-changed", ".yarnrc.yml", new, old) == [(2, "new", "warning")]
    assert _hits("tool-config-changed", ".yarnrc.yml", "nodeLinker: pnp\n", old) == []
