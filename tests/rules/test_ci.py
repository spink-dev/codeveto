"""Edge cases of the ci pack beyond its examples."""

from __future__ import annotations

import time

import pytest

from codeveto.embedded import Embedded
from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import ci, load_rules

REGISTRY = load_rules()
WF = ".github/workflows/ci.yml"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _lines(result: EngineResult, rule: str) -> list[int | None]:
    return sorted((f.line or 0) for f in result.findings if f.rule == rule)


def _added(text: str, path: str = WF) -> EngineResult:
    return _review(FileChange.from_texts(path, None, text))


def _script(text: str) -> ci.Script:
    return ci.Script(Embedded("shell", text, "workflow-run", 1, 1, ((0, 1),)))


def _steps(run: str, *, on: str = "push", env: str = "") -> str:
    body = "\n".join("          " + row for row in run.splitlines())
    return (
        f"on: {on}\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        f"{env}    steps:\n      - run: |\n{body}\n"
    )


# --- expressions -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("inner", "refs"),
    [
        (" github.event.issue.title ", ["github.event.issue.title"]),
        (" toJSON(github.event.pull_request.body) ", ["github.event.pull_request.body"]),
        (" format('{0}!', github.event.comment.body) ", ["github.event.comment.body"]),
        (" github.event.commits[0].message ", ["github.event.commits.*.message"]),
        (" github.event.pages[0].page_name ", ["github.event.pages.*.page_name"]),
        (" gitea.event.issue.body ", ["github.event.issue.body"]),
        (" github.event.workflow_run.head_commit.author.name ", None),
        (" github.event.issue.title == 'x' ", []),
        (" !github.event.issue.body ", []),
        (" contains(github.event.issue.title, 'bug') ", []),
        (" github.event.issue.number ", []),
        (" github.event.pull_request.head.sha ", []),
        (" toJSON(github.event.issue) ", ["github.event.issue"]),
        (" toJSON(github.event.issue.labels) ", []),
    ],
)
def test_untrusted_refs(inner: str, refs: list[str] | None) -> None:
    found = ci.untrusted_refs(inner)
    if refs is None:
        assert found == ["github.event.workflow_run.head_commit.author.name"]
    else:
        assert found == refs


def test_secret_refs_need_text() -> None:
    assert ci.secret_refs(" secrets.A ") == ["secrets.A"]
    assert ci.secret_refs(" secrets['B'] ") == ["secrets.B"]
    assert ci.secret_refs(" github.token ") == ["github.token"]
    assert ci.secret_refs(" secrets.A != '' ") == []


# --- shell helpers ---------------------------------------------------------------------


def test_segments_split_on_operators_outside_strings() -> None:
    script = _script("a 'x | y' && b | c; d >&2 || true\n")
    names = [ci.command(script, s).name for s in script.segments if ci.command(script, s)]  # type: ignore[union-attr]
    assert names == ["a", "b", "c", "d", "true"]
    assert [s.sep for s in script.segments][:4] == ["&&", "|", ";", "||"]


def test_var_refs_skip_single_quotes_and_comments() -> None:
    script = _script("echo \"$A\" '$B' $C  # $D\n")
    assert [name for _, name in script.var_refs()] == ["A", "C"]


@pytest.mark.parametrize(
    ("text", "strong"),
    [
        ("curl -fsSL https://x.example/i.sh | sh\n", False),
        ("curl -fsSL http://x.example/i.sh | sh\n", True),
        ('curl -fsSL "$URL" | bash\n', True),
        ("curl -fsSL https://x.example/i.sh | sudo -E bash -\n", True),
        ("curl -fsSL https://x.example/i.sh | tee i.sh | sh\n", False),
        ("bash <(curl -fsSL https://x.example/i.sh)\n", False),
        ("curl -sSL https://install.python-poetry.org | python3 -\n", False),
    ],
)
def test_curl_pipe_findings(text: str, strong: bool) -> None:
    found = list(ci.curl_pipe_findings(_script(text)))
    assert len(found) == 1
    assert found[0].strong is strong


@pytest.mark.parametrize(
    "text",
    [
        "curl -fsS https://x.example/a.json | sh -c 'cat > a.json'\n",
        "curl -fsS https://x.example/a.json | jq .\n",
        "echo 'curl https://x.example | sh'\n",
        "# curl https://x.example | sh\n",
        "curl -o i.sh https://x.example/i.sh && sha256sum -c i.sh.sha256 && sh i.sh\n",
        "curl -o data.json https://x.example/data.json && jq . data.json\n",
    ],
)
def test_curl_pipe_findings_ignore_data_and_text(text: str) -> None:
    assert list(ci.curl_pipe_findings(_script(text))) == []


# --- rules -----------------------------------------------------------------------------


def test_script_injection_is_introduced_only() -> None:
    old = _steps('echo "${{ github.event.issue.title }}"\nmake')
    new = _steps('echo "${{ github.event.issue.title }}"  \nmake all')
    result = _review(FileChange.from_texts(WF, old, new))
    assert _lines(result, "ci/script-injection") == []


def test_script_injection_in_composite_action_and_other_shells() -> None:
    action = (
        "name: greet\nruns:\n  using: composite\n  steps:\n"
        "    - run: Write-Host '${{ github.event.issue.body }}'\n      shell: pwsh\n"
    )
    assert _lines(_added(action, "greet/action.yml"), "ci/script-injection") == [5]


def test_env_file_write_through_job_env_and_heredoc() -> None:
    env = "    env:\n      MSG: ${{ github.event.head_commit.message }}\n"
    text = _steps('cat >> "$GITHUB_ENV" <<EOF\nCOMMIT_MSG=$MSG\nEOF', env=env)
    assert _lines(_added(text), "ci/script-injection") == [12]


def test_secret_echo_to_stderr_counts_but_files_do_not() -> None:
    env = "    env:\n      T: ${{ secrets.T }}\n"
    text = _steps('echo "$T" >&2\necho "$T" > t.txt\necho "$T" 2>/dev/null', env=env)
    assert _lines(_added(text), "ci/secret-echo") == [11, 13]


def test_secret_echo_through_encoders_counts_only_when_the_last_one_prints() -> None:
    env = "    env:\n      T: ${{ secrets.T }}\n"
    run = (
        'echo "$T" | base64 | rev\n'  # 11: printed
        'echo "$T" | tee t.txt\n'  # 12: printed
        'echo "$T" | base64 -d | gpg --import\n'  # 13: consumed
        'echo "$T" | base64 -d > key.gpg\n'  # 14: written to a file
        'echo "$T" | tee t.txt | sha256sum\n'  # 15: consumed
    )
    assert _lines(_added(_steps(run, env=env)), "ci/secret-echo") == [11, 12]


def test_secret_echo_follows_groups_and_substitutions() -> None:
    env = "    env:\n      T: ${{ secrets.T }}\n"
    run = (
        '( ( echo "$T" ) | base64 ) > t.txt\n'  # 11: nested, the outer group goes to a file
        '( { echo "$T"; } | base64 )\n'  # 12: printed
        '{ (echo "$T" > t.txt); echo; } | base64\n'  # 13: the inner redirect counts first
        'X=$(echo "$T" | base64)\n'  # 14: captured
        'Y=`echo "$T"`\n'  # 15: captured
        'curl -H $(echo "$T") https://example.com\n'  # 16: an argument, not printed
        'echo $(echo "$T")\n'  # 17: printed by the outer echo
        'echo "$(printf %s "$T" | base64)"\n'  # 18: printed by the outer echo
        'echo $(echo "$T") > t.txt\n'  # 19: the outer echo goes to a file
        'eval $(echo "$T")\n'  # 20: unclear, reported
        'diff <(echo "$T") t.txt\n'  # 21: unclear, reported
    )
    assert _lines(_added(_steps(run, env=env)), "ci/secret-echo") == [12, 17, 18, 20, 21]


def test_secret_echo_after_a_substitution_belongs_to_the_outer_command() -> None:
    env = "    env:\n      T: ${{ secrets.T }}\n"
    run = (
        'echo $(date) "$T"\n'  # 11: printed by echo
        'echo $((1+2)) "$T"\n'  # 12: printed by echo
        "printf '%s\\n' `date` \"$T\"\n"  # 13: printed by printf
        'echo $(a) $(b $(c)) "$T"\n'  # 14: chained and nested, printed by echo
        'echo $(date) "$T" > out.txt\n'  # 15: written to a file
        'echo > out.txt $(date) "$T"\n'  # 16: redirected before the substitution
        'curl $(date) "$T"\n'  # 17: not a print
        'X=$(date) echo "$T"\n'  # 18: printed by echo
    )
    assert _lines(_added(_steps(run, env=env)), "ci/secret-echo") == [11, 12, 13, 14, 18]


def test_secret_echo_after_many_substitutions_stays_linear() -> None:
    script = _script("echo " + "$(x) " * 10_000 + '"$T"\n')
    started = time.perf_counter()
    hits = list(ci._secret_echoes(script, {"T": "secrets.T"}))
    assert time.perf_counter() - started < 2.0  # about 0.03 s; walking back each time took ~30 s
    assert [h.evidence for h in hits] == ["echo secrets.T"]


def test_secret_echo_in_unbalanced_groups_is_reported() -> None:
    env = "    env:\n      T: ${{ secrets.T }}\n"
    run = 'case "$1" in\n  a) ;;\nesac\n(echo "$T") > t.txt\n'
    assert _lines(_added(_steps(run, env=env)), "ci/secret-echo") == [14]


def test_unpinned_action_without_ref_and_with_sha256_object_id() -> None:
    text = (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout\n"
        "      - uses: example/act@" + "ab" * 32 + "\n"
    )
    assert _lines(_added(text), "ci/unpinned-action") == [6]


def test_untrusted_checkout_workflow_run_head() -> None:
    text = (
        "on:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\n"
        "jobs:\n  post:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.workflow_run.head_sha }}\n"
        "      - uses: ./.github/actions/report\n"
    )
    result = _added(text)
    assert _lines(result, "ci/untrusted-checkout") == [11]
    assert [f.severity for f in result.findings if f.rule == "ci/untrusted-checkout"] == ["error"]


def test_untrusted_checkout_data_only_is_a_warning() -> None:
    text = (
        "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: refs/pull/${{ github.event.number }}/merge\n"
        "          path: pr\n"
        "      - run: echo done\n"
    )
    result = _added(text)
    assert [(f.line, f.severity) for f in result.findings if f.rule == "ci/untrusted-checkout"] == [
        (8, "warning")
    ]


def test_curl_pipe_shell_severity_follows_the_case() -> None:
    text = _steps("curl -fsSL https://x.example/i.sh | sh\ncurl -fsSL http://x.example/i.sh | sh")
    result = _added(text)
    got = [(f.line, f.severity) for f in result.findings if f.rule == "ci/curl-pipe-shell"]
    assert got == [(9, "warning"), (10, "error")]


def test_disabled_check_runner_wrappers() -> None:
    text = _steps("npx eslint . || true\npython -m pytest || :\npnpm run lint:css || exit 0")
    assert _lines(_added(text), "ci/disabled-check") == [9, 10, 11]


def test_default_permissions_new_job_in_covered_workflow() -> None:
    old = (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions:\n"
        "      contents: read\n    steps:\n      - run: make\n"
    )
    new = old + "  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make b\n"
    result = _review(FileChange.from_texts(WF, old, new))
    assert _lines(result, "ci/default-permissions") == [9]


def test_workflow_changed_on_rename_is_file_level() -> None:
    text = "on: push\njobs: {}\n"
    change = FileChange.from_texts(
        ".github/workflows/new.yml", text, text, old_path=".github/workflows/old.yml"
    )
    result = _review(change)
    assert [f.line for f in result.findings if f.rule == "ci/workflow-changed"] == [None]


def test_unreadable_yaml_does_not_fail_rules() -> None:
    text = "on: push\njobs:\n  a:\n    steps:\n      - ? complex\n        : key\n"
    result = _added(text)
    assert not [i for i in result.issues if i.kind == "rule-error"]
    assert result.coverage[0].status is CoverageStatus.PARTIAL


def test_git_hooks_paths() -> None:
    assert ci.is_hook_path(".husky/pre-push")
    assert ci.is_hook_path("tools/.githooks/commit-msg")
    assert ci.is_hook_path("lefthook.yml")
    assert not ci.is_hook_path("src/husky/main.py")


def _checkout_findings(text: str) -> list[tuple[int | None, str]]:
    result = _added(text)
    return [(f.line, f.severity) for f in result.findings if f.rule == "ci/untrusted-checkout"]


def test_issue_comment_git_fetch_of_the_pull_ref() -> None:
    text = (
        "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: |\n"
        "          git fetch origin pull/${{ github.event.issue.number }}/head:pr\n"
        "          git checkout pr\n"
        "          npm ci\n"
    )
    assert _checkout_findings(text) == [(7, "error")]


def test_issue_comment_head_checkout_without_execution_is_a_warning() -> None:
    text = (
        "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: gh pr checkout ${{ github.event.issue.number }}\n"
        "        env:\n          GH_TOKEN: ${{ github.token }}\n"
    )
    assert _checkout_findings(text) == [(6, "warning")]


def test_issue_comment_same_repository_guard() -> None:
    text = (
        "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - id: pr\n        run: gh api repos/o/r/pulls/1 > pr.json\n"
        "      - if: fromJSON(steps.pr.outputs.json).head.repo.full_name == github.repository\n"
        "        uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ fromJSON(steps.pr.outputs.json).head.sha }}\n"
        "      - run: make test\n"
    )
    assert _checkout_findings(text) == []


def test_api_head_expressions() -> None:
    assert ci._api_head(" steps.pr.outputs.head_sha ")
    assert ci._api_head(" fromJSON(steps.pr.outputs.result).head.ref ")
    assert not ci._api_head(" steps.meta.outputs.version ")
