"""Phase G hardening of the ci pack: new rules and the bypass variants beyond the examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import ci, load_rules

REGISTRY = load_rules()
WF = ".github/workflows/ci.yml"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(text: str, rule: str, path: str = WF, old: str | None = None) -> list[tuple[int, str]]:
    result = _review(FileChange.from_texts(path, old, text))
    assert not [i for i in result.issues if i.kind in ("rule-error", "rule-hits")]
    return sorted((f.line or 0, str(f.severity)) for f in result.findings if f.rule == rule)


def _wf(steps: str, *, on: str = "push", head: str = "") -> str:
    return (
        f"on: {on}\npermissions:\n  contents: read\n{head}jobs:\n  j:\n"
        f"    runs-on: ubuntu-latest\n    steps:\n{steps}"
    )


# Step lines start at line 8 of _wf() (line 9 with one head line).

# --- expressions -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("inner", "operands"),
    [
        (" a ", ["a"]),
        (" a || 'x' ", ["a", "'x'"]),
        (" c == 'y' && v || 'd' ", ["v", "'d'"]),
        (" (c && v) || (d && w) ", ["v", "w"]),
        (" f('a || b') ", ["f('a || b')"]),
    ],
)
def test_value_operands(inner: str, operands: list[str]) -> None:
    assert ci.value_operands(inner) == operands


@pytest.mark.parametrize(
    ("inner", "strong", "weak"),
    [
        (" github.event.workflow_run.display_title ", True, False),
        (" github.event.workflow_run.pull_requests[0].head.ref ", True, False),
        (" github.event.head_commit.committer.name ", True, False),
        (" github.event.issue.Title ", True, False),
        (" GitHub.event.issue.title ", True, False),
        (" toJSON(github.event.pull_request) ", True, False),
        (" github.event.pull_request.head.repo.default_branch ", True, False),
        (" github.event.check_suite.pull_requests[0].head.ref ", False, True),
        (" github.event.pull_request.base.ref ", False, False),
        (" github.event.repository.description ", False, False),
        (" github.event.release.body ", False, False),
        (" github.event.pull_request.head.repo.full_name ", False, False),
    ],
)
def test_untrusted_and_weak_contexts(inner: str, strong: bool, weak: bool) -> None:
    assert bool(ci.untrusted_refs(inner)) is strong
    assert bool(ci.weak_refs(inner)) is weak


@pytest.mark.parametrize(
    ("cond", "guarded"),
    [
        ("github.event.pull_request.head.repo.full_name == github.repository", True),
        ("${{ github.event.pull_request.head.repo.fork == false && x }}", True),
        ("(github.event.pull_request.head.repo.full_name == github.repository)", True),
        ("github.event.pull_request.head.repo.full_name == github.repository || x", False),
        ("${{ !(github.event.pull_request.head.repo.full_name == github.repository) }}", False),
        ("contains(github.event.pull_request.labels.*.name, 'ok')", False),
    ],
)
def test_same_repo_guard_is_a_top_level_conjunct(cond: str, guarded: bool) -> None:
    assert ci.same_repo_guarded(cond) is guarded


# --- script-injection ----------------------------------------------------------------------

SI = "ci/script-injection"


def test_script_injection_new_contexts() -> None:
    text = _wf(
        '      - run: echo "${{ github.event.workflow_run.display_title }}"\n'
        '      - run: git checkout "${{ github.event.workflow_run.pull_requests[0].head.ref }}"\n'
        "      - run: echo '${{ toJSON(github.event.pull_request) }}' > pr.json\n"
        '      - run: echo "${{ github.event.issue.Title }}"\n',
        on="workflow_run",
    )
    assert _hits(text, SI) == [(8, "error"), (9, "error"), (10, "error"), (11, "error")]


def test_script_injection_action_sinks() -> None:
    text = _wf(
        "      - uses: azure/cli@v2\n        with:\n"
        "          inlineScript: echo ${{ github.event.issue.title }}\n"
        "      - uses: some/runner-action@v1\n        with:\n"
        '          run: echo "${{ github.event.issue.title }}"\n'
        "      - uses: some/other-action@v1\n        with:\n"
        "          title: ${{ github.event.issue.title }}\n",
        on="issues",
    )
    assert _hits(text, SI) == [(10, "error"), (13, "warning")]


def test_script_injection_weak_context_is_a_warning() -> None:
    text = _wf(
        '      - run: echo "${{ github.event.check_suite.pull_requests[0].head.ref }}"\n'
        '      - run: git fetch origin "${{ github.event.pull_request.base.ref }}"\n',
        on="check_suite",
    )
    assert _hits(text, SI) == [(8, "warning")]


def test_script_injection_inputs_by_trigger_and_type() -> None:
    call = (
        "on:\n  workflow_call:\n    inputs:\n      name:\n        type: string\n"
        "      dry:\n        type: boolean\n"
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        '      - run: echo "${{ inputs.name }}"\n'
        "      - run: ./release.sh --dry-run=${{ inputs.dry }}\n"
    )
    assert _hits(call, SI) == [(12, "warning")]
    dispatch = call.replace("workflow_call", "workflow_dispatch")
    assert _hits(dispatch, SI) == [(12, "note")]
    push = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
    assert _hits(push + '      - run: echo "${{ inputs.name }}"\n', SI) == []


def test_script_injection_pwsh_env_file() -> None:
    text = _wf(
        "      - env:\n          T: ${{ github.event.issue.title }}\n"
        "        shell: pwsh\n"
        '        run: Add-Content -Path $env:GITHUB_ENV -Value "TITLE=$env:T"\n',
        on="issues",
    )
    assert _hits(text, SI) == [(11, "error")]


def test_script_injection_env_reexpansion_needs_a_tainted_binding() -> None:
    text = _wf(
        '      - env:\n          SHA: ${{ github.sha }}\n        run: echo "${{ env.SHA }}"\n',
        on="issues",
    )
    assert _hits(text, SI) == []


# --- untrusted-checkout --------------------------------------------------------------------

UC = "ci/untrusted-checkout"


def test_untrusted_checkout_env_indirection() -> None:
    text = _wf(
        "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ env.HEAD }}\n"
        "      - run: make test\n",
        on="pull_request_target",
        head="env:\n  HEAD: ${{ github.event.pull_request.head.sha }}\n",
    )
    assert _hits(text, UC) == [(12, "error")]


def test_untrusted_checkout_git_fetch_of_an_env_sha() -> None:
    text = _wf(
        "      - env:\n          SHA: ${{ github.event.pull_request.head.sha }}\n"
        '        run: |\n          git fetch origin "$SHA"\n          git checkout "$SHA"\n'
        "          make test\n",
        on="pull_request_target",
    )
    assert _hits(text, UC) == [(11, "error")]


def test_untrusted_checkout_api_step_output() -> None:
    text = _wf(
        "      - id: pr\n"
        '        run: echo "sha=$(gh pr view ${{ github.event.issue.number }} --json headRefOid'
        ' -q .headRefOid)" >> $GITHUB_OUTPUT\n'
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ steps.pr.outputs.sha }}\n"
        "      - run: make test\n",
        on="issue_comment",
    )
    assert _hits(text, UC) == [(12, "error")]


@pytest.mark.parametrize(
    "guard",
    [
        "github.event.pull_request.head.repo.full_name == github.repository || github.actor != 'x'",
        "${{ !(github.event.pull_request.head.repo.full_name == github.repository) }}",
    ],
)
def test_untrusted_checkout_broken_guards(guard: str) -> None:
    text = (
        "on: pull_request_target\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
        f"    if: {guard}\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: make test\n"
    )
    assert _hits(text, UC) == [(9, "error")]


def test_untrusted_checkout_label_gate_mentions_the_moving_ref() -> None:
    text = (
        "on:\n  pull_request_target:\n    types: [labeled]\njobs:\n  j:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.ref }}\n"
        "      - run: make test\n"
    )
    result = _review(FileChange.from_texts(WF, None, text))
    messages = [f.message for f in result.findings if f.rule == UC]
    assert len(messages) == 1
    assert "head.sha" in messages[0]


def test_untrusted_checkout_unsafe_opt_out_without_execution_is_a_warning() -> None:
    text = _wf(
        "      - uses: actions/checkout@v4\n        with:\n"
        "          allow-unsafe-pr-checkout: true\n",
        on="pull_request_target",
    )
    assert _hits(text, UC) == [(10, "warning")]


# --- untrusted-artifact --------------------------------------------------------------------

UA = "ci/untrusted-artifact"


def test_untrusted_artifact_trailing_slash_and_github_script() -> None:
    text = _wf(
        "      - uses: actions/download-artifact@v4\n        with:\n"
        "          run-id: ${{ github.event.workflow_run.id }}\n"
        "          path: ${{ github.workspace }}/\n"
        "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
        "            const d = await github.rest.actions.downloadArtifact({owner: 'o', repo: 'r',"
        " artifact_id: 1, archive_format: 'zip'});\n"
        "            require('fs').writeFileSync('pr.zip', Buffer.from(d.data));\n"
        "      - run: unzip pr.zip && bash ./build.sh\n",
        on="workflow_run",
    )
    assert _hits(text, UA) == [(8, "error"), (17, "error")]


def test_untrusted_artifact_dedicated_directory() -> None:
    text = _wf(
        '      - run: gh run download "$RUN" --dir "$RUNNER_TEMP/a" && bash ./build.sh\n'
        '      - run: unzip pr.zip -d "$RUNNER_TEMP/pr" && bash ./build.sh\n',
        on="workflow_run",
    )
    assert _hits(text, UA) == []


# --- curl-pipe-shell -----------------------------------------------------------------------

CP = "ci/curl-pipe-shell"


@pytest.mark.parametrize(
    ("run", "severity"),
    [
        ('python3 -c "$(curl -fsSL https://get.example.org/i.py)"', "warning"),
        ("busybox wget -qO- http://get.example.org/i.sh | sh", "error"),
        ("wget https://get.example.org/install.sh && bash install.sh", "warning"),
        ("curl -fsSLO http://get.example.org/install.sh && ./install.sh", "error"),
    ],
)
def test_curl_pipe_shell_more_forms(run: str, severity: str) -> None:
    assert _hits(_wf(f"      - run: {run}\n"), CP) == [(8, severity)]


def test_curl_pipe_shell_pwsh() -> None:
    text = _wf(
        "      - shell: pwsh\n        run: |\n"
        "          irm https://get.example.org/i.ps1 | iex\n"
        "          iex (New-Object Net.WebClient).DownloadString('http://get.example.org/i.ps1')\n"
        "          # irm https://get.example.org/i.ps1 | iex\n"
    )
    assert _hits(text, CP) == [(10, "warning"), (11, "error")]


@pytest.mark.parametrize(
    ("args", "target"),
    [
        (("-fsSLo", "i.sh", "https://x.example/a.sh"), "i.sh"),
        (("-o", "-", "https://x.example/a.sh"), None),
        (("--output=i.sh", "https://x.example/a.sh"), "i.sh"),
        (("-fsSLO", "https://x.example/a.sh"), "a.sh"),
        (("-XPOST", "https://x.example/a.sh"), None),
        (("-H", "Accept: x", "https://x.example/a.sh"), None),
    ],
)
def test_curl_download_target(args: tuple[str, ...], target: str | None) -> None:
    assert ci.download_target(ci.Command("curl", 0, args, False)) == target


# --- secret-echo ---------------------------------------------------------------------------

SE = "ci/secret-echo"


@pytest.mark.parametrize(
    ("run", "count"),
    [
        ("echo \"$T\" | sed 's/./& /g'", 1),
        ("printenv T | base64", 1),
        ('base64 <<< "$T"', 1),
        ('echo "$T" | base64 | docker login -u x --password-stdin', 0),
        ('echo "$T" | base64 > token.b64', 0),
        ("printenv T > token.txt", 0),
    ],
)
def test_secret_echo_more_printers(run: str, count: int) -> None:
    text = _wf(f"      - env:\n          T: ${{{{ secrets.DEPLOY_TOKEN }}}}\n        run: {run}\n")
    assert len(_hits(text, SE)) == count


# --- persist-credentials -------------------------------------------------------------------

PC = "ci/persist-credentials"


@pytest.mark.parametrize(
    ("upload", "hits"),
    [
        (
            "actions/upload-artifact@v3\n        with:\n          path: .\n",
            [(8, "warning"), (9, "warning")],
        ),
        ("actions/upload-artifact@v4\n        with:\n          path: .\n", [(8, "warning")]),
        (
            "actions/upload-artifact@v4\n        with:\n          path: dist/\n"
            "          include-hidden-files: true\n",
            [(8, "warning")],
        ),
    ],
)
def test_persist_credentials_artifact_upload(upload: str, hits: list[tuple[int, str]]) -> None:
    text = _wf(f"      - uses: actions/checkout@v4\n      - uses: {upload}")
    assert _hits(text, PC) == hits


# --- self-hosted-pr ------------------------------------------------------------------------

SH = "ci/self-hosted-pr"


def _runner(runs_on: str, *, on: str = "pull_request", path: str = WF) -> list[tuple[int, str]]:
    text = f"on: {on}\njobs:\n  j:\n{runs_on}    steps:\n      - run: echo\n"
    return _hits(text, SH, path=path)


def test_self_hosted_pr_runner_forms() -> None:
    assert _runner("    runs-on: [linux, gpu-box]\n") == [(1, "warning"), (4, "warning")]
    matrix = (
        "    strategy:\n      matrix:\n        runner: [self-hosted]\n"
        "    runs-on: ${{ matrix.runner }}\n"
    )
    assert _runner(matrix) == [(1, "warning"), (7, "warning")]
    assert _runner("    runs-on: [self-hosted]\n", on="issue_comment") == [
        (1, "warning"),
        (4, "warning"),
    ]


@pytest.mark.parametrize(
    "runs_on",
    [
        "    runs-on: ubuntu-24.04-arm\n",
        "    runs-on: blacksmith-4vcpu-ubuntu-2404\n",
        "    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-14]\n"
        "    runs-on: ${{ matrix.os }}\n",
    ],
)
def test_self_hosted_pr_hosted_runners(runs_on: str) -> None:
    assert _runner(runs_on) == []


def test_self_hosted_pr_forgejo_labels_are_not_judged() -> None:
    assert _runner("    runs-on: docker\n", path=".forgejo/workflows/ci.yml") == []


# --- disabled-check ------------------------------------------------------------------------

DC = "ci/disabled-check"


@pytest.mark.parametrize(
    "run",
    [
        "|\n          pytest || { echo failed; exit 1; }",
        "|\n          set +e\n          pytest\n          rc=$?\n          exit $rc",
        "|\n          set -o pipefail\n          pytest | tee out.txt",
        "HUSKY=0 npm ci",
        "|\n          pytest | tee out.txt\n          exit ${PIPESTATUS[0]}",
    ],
)
def test_disabled_check_kept_failures(run: str) -> None:
    assert _hits(_wf(f"      - run: {run}\n"), DC) == []


def test_disabled_check_hook_skips() -> None:
    text = _wf(
        "      - run: |\n          LEFTHOOK=0 git push origin main\n"
        "          SKIP=flake8 git commit -m wip\n"
    )
    assert _hits(text, DC) == [(9, "warning"), (10, "warning")]


# --- git-hooks-changed ---------------------------------------------------------------------

GH = "ci/git-hooks-changed"


def test_git_hooks_in_gitconfig_and_husky_v4() -> None:
    assert _hits("[core]\n\thooksPath = tools/hooks\n", GH, path=".gitconfig") == [(2, "warning")]
    assert _hits("[user]\n\tname = x\n", GH, path=".gitconfig") == []
    package = (
        '{\n  "name": "x",\n  "husky": {\n    "hooks": {\n      "pre-commit": "x"\n    }\n  }\n}\n'
    )
    assert _hits(package, GH, path="package.json") == [(0, "warning")]


# --- new rules -----------------------------------------------------------------------------


def test_insecure_commands_forms() -> None:
    rule = "ci/insecure-commands"
    text = _wf(
        "      - env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: 'TRUE'\n        run: make\n"
        "      - env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: ${{ true }}\n        run: make\n"
    )
    assert _hits(text, rule) == [(9, "error"), (12, "error")]
    assert _hits(_wf("      - run: echo ACTIONS_ALLOW_UNSECURE_COMMANDS=true\n"), rule) == []


def test_unsound_condition_forms() -> None:
    rule = "ci/unsound-condition"
    text = _wf(
        "      - if: ${{ a }} && ${{ b }}\n        run: make\n"
        "      - if: >\n          ${{ a }}\n        run: make\n"
        "      - if: ${{ a && b }}\n        run: make\n"
    )
    assert _hits(text, rule) == [(8, "warning"), (10, "warning")]
    assert _hits(text, rule, path=".forgejo/workflows/ci.yml") == []


def test_overprovisioned_secrets_forms() -> None:
    rule = "ci/overprovisioned-secrets"
    text = _wf(
        "      - run: echo '${{ secrets }}' | jq .\n"
        "      - run: echo ${{ secrets[format('{0}_TOKEN', inputs.env)] }}\n"
        "      - run: echo \"${{ format('secrets {0}', github.sha) }}\"\n"
        "      - run: echo ${{ secrets.A }}${{ secrets['B'] }}\n"
    )
    assert _hits(text, rule) == [(8, "warning"), (9, "warning")]


def test_cache_poisoning_exemptions() -> None:
    rule = "ci/cache-poisoning"
    release = (
        "on:\n  release:\n    types: [published]\n"
        "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
    )
    assert _hits(release + "      - uses: actions/setup-go@v5\n", rule) == [(8, "warning")]
    assert _hits(release + "      - uses: actions/setup-go@v3\n", rule) == []
    assert (
        _hits(
            release + "      - uses: actions/setup-go@v5\n        with:\n          cache: false\n",
            rule,
        )
        == []
    )
    assert (
        _hits(
            release
            + "      - uses: Swatinem/rust-cache@v2\n        with:\n          lookup-only: true\n",
            rule,
        )
        == []
    )
    publish = (
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/setup-node@v4\n        with:\n          cache: npm\n"
        "      - run: npm publish\n"
    )
    assert _hits(publish, rule) == [(6, "warning")]
    restore_only = (
        "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - uses: actions/cache/restore@v4\n"
    )
    assert _hits(restore_only, rule) == []


def test_spoofable_bot_check_forms() -> None:
    rule = "ci/spoofable-bot-check"
    head = "on: pull_request_target\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
    contains = (
        '      - if: contains(fromJSON(\'["dependabot[bot]", "renovate[bot]"]\'), github.actor)\n'
        "        run: echo bot\n"
    )
    assert _hits(head + contains, rule) == [(6, "warning")]
    fetch = (
        "      - id: meta\n        uses: dependabot/fetch-metadata@v2\n"
        "      - if: github.actor == 'dependabot[bot]'\n        run: echo bot\n"
    )
    assert _hits(head + fetch, rule) == []


def test_hardcoded_credentials_forms() -> None:
    rule = "ci/hardcoded-credentials"
    secret_key = "wJalr" + "XUtnFEMI" + "K7MDENGbPxRfiCYz" + "9q4"
    text = _wf(
        "      - uses: aws-actions/configure-aws-credentials@v4\n        with:\n"
        f"          aws-secret-access-key: {secret_key}\n"
        "      - uses: docker/login-action@v3\n        with:\n          password: changeme\n"
    )
    result = _review(FileChange.from_texts(WF, None, text))
    found = [f for f in result.findings if f.rule == rule]
    assert [(f.line, str(f.severity)) for f in found] == [(10, "error")]
    assert secret_key not in (found[0].evidence or "")


# --- YAML aliases and merge keys ----------------------------------------------------------


def test_aliased_run_is_read_for_script_injection() -> None:
    text = (
        "on: issues\npermissions:\n  contents: read\n"
        'x-greet: &greet echo "${{ github.event.issue.title }}"\n'
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: *greet\n      - run: *greet\n"
    )
    assert _hits(text, SI) == [(4, "error")]


def test_merge_key_step_checks_out_the_head() -> None:
    text = (
        "on: pull_request_target\npermissions:\n  contents: read\n"
        "x-checkout: &checkout\n  uses: actions/checkout@v4\n  with:\n"
        "    ref: ${{ github.event.pull_request.head.sha }}\n"
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - <<: *checkout\n        name: Check out the head\n"
        "      - run: make test\n"
    )
    assert _hits(text, UC) == [(7, "error")]


def test_aliased_permissions_and_runner() -> None:
    text = (
        "on: pull_request\npermissions: &all write-all\n"
        "x-runner: &runner [self-hosted, linux]\n"
        "jobs:\n  j:\n    runs-on: *runner\n    permissions: *all\n    steps:\n      - run: make\n"
    )
    assert _hits(text, "ci/write-all-permissions") == [(2, "error")]
    assert _hits(text, SH) == [(1, "warning"), (3, "warning")]


def test_alias_bomb_makes_the_file_partial() -> None:
    rows = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    rows += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 7)]
    text = "on: push\n" + "\n".join(rows) + "\njobs:\n  j:\n    steps: *a6\n"
    result = _review(FileChange.from_texts(WF, None, text))
    assert any(c.status.value == "partial" for c in result.coverage)


def test_powershell_on_a_windows_runner_writes_env_file() -> None:
    text = (
        "on: issues\npermissions:\n  contents: read\njobs:\n  j:\n    runs-on: windows-latest\n"
        "    steps:\n      - env:\n          T: ${{ github.event.issue.title }}\n"
        '        run: |\n          "TITLE=$env:T" | Out-File -FilePath $env:GITHUB_ENV -Append\n'
    )
    assert _hits(text, SI) == [(11, "error")]
