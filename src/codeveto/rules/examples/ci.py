"""Examples for the ci pack."""

from codeveto.rules.base import Change, Example, bad, good

SHA = "08eba0b27e820071cde6df949e0beb9ba4906955"
CHECKOUT = f"actions/checkout@{SHA}"
WF = ".github/workflows/ci.yml"

PRT_HEAD = f"""on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}  # expect
          persist-credentials: false
      - run: npm ci && npm test
"""

PUSH_HEADER = """on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
"""

EXAMPLES = {
    "ci/untrusted-checkout": [
        bad(WF, PRT_HEAD, note="The PR head runs with the base repository's secrets."),
        bad(
            ".github/workflows/ok-to-test.yml",
            """on:
  pull_request_target:
    types: [labeled]
permissions:
  contents: read
jobs:
  e2e:
    runs-on: ubuntu-latest
    steps:
      - run: |
          gh pr checkout ${{ github.event.pull_request.number }}  # expect
          make e2e
        env:
          GH_TOKEN: ${{ github.token }}
""",
            note="gh pr checkout in a run step, then a build in the same script.",
        ),
        bad(
            ".github/workflows/size.yml",
            f"""on: pull_request_target
permissions:
  contents: read
jobs:
  size:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: {CHECKOUT}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}  # expect
          path: pr
          persist-credentials: false
      - run: du -sh dist
""",
            note="Head checked out only as data into pr/: reported as a warning.",
        ),
        good(
            WF,
            PRT_HEAD.replace("pull_request_target", "pull_request").replace("  # expect", ""),
            note="pull_request runs fork code without secrets.",
        ),
        good(
            WF,
            PRT_HEAD.replace(
                "    runs-on: ubuntu-latest\n",
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    runs-on: ubuntu-latest\n",
            ).replace("  # expect", ""),
            note="Only same-repository pull requests reach the job.",
        ),
        good(
            ".github/workflows/label.yml",
            f"""on: pull_request_target
permissions:
  contents: read
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - run: ./scripts/label.sh "${{{{ github.event.pull_request.number }}}}"
""",
            note="The base branch is checked out, not the head.",
        ),
        bad(
            ".github/workflows/ok-to-test.yml",
            f"""on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  test:
    if: github.event.issue.pull_request && github.event.comment.body == '/test'
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          ref: refs/pull/${{{{ github.event.issue.number }}}}/head  # expect
          persist-credentials: false
      - run: make test
""",
            note="A PR comment runs in the base context; the comment gate does not vet the code.",
        ),
        bad(
            ".github/workflows/benchmark.yml",
            f"""on: issue_comment
permissions:
  contents: read
jobs:
  bench:
    runs-on: ubuntu-latest
    steps:
      - id: pr
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1
        with:
          script: |
            const {{ data }} = await github.rest.pulls.get({{
              ...context.repo, pull_number: context.issue.number }})
            core.setOutput('head_sha', data.head.sha)
      - uses: {CHECKOUT}
        with:
          ref: ${{{{ steps.pr.outputs.head_sha }}}}  # expect
          persist-credentials: false
      - uses: ./.github/actions/bench
""",
            note="The head SHA read from the pull request API.",
        ),
        good(
            ".github/workflows/ok-to-test.yml",
            f"""on: issue_comment
permissions:
  contents: read
jobs:
  docs:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - run: make docs
""",
            note="An issue_comment job that runs the base branch only.",
        ),
    ],
    "ci/script-injection": [
        bad(
            ".github/workflows/triage.yml",
            """on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue - ${{ github.event.issue.title }}"  # expect
""",
        ),
        bad(
            ".github/workflows/comment.yml",
            """on: issue_comment
permissions:
  issues: write
jobs:
  reply:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1
        with:
          script: |
            const body = `${{ github.event.comment.body }}`  # expect
            core.info(body)
""",
            note="github-script evaluates the expanded text as JavaScript.",
        ),
        bad(
            ".github/workflows/branch.yml",
            """on: pull_request
permissions:
  contents: read
jobs:
  meta:
    runs-on: ubuntu-latest
    steps:
      - env:
          BRANCH: ${{ github.head_ref }}
        run: |
          echo "Building $BRANCH"
          echo "branch=$BRANCH" >> "$GITHUB_ENV"  # expect
""",
            note="A newline in the branch name would set any variable for later steps.",
        ),
        bad(
            ".github/workflows/notes.yml",
            """on: pull_request
permissions:
  contents: read
jobs:
  notes:
    runs-on: ubuntu-latest
    steps:
      - run: |
          title='${{ github.event['pull_request']['title'] }}'  # expect
          echo "$title" > notes.txt
""",
            note="Bracket syntax and single quotes do not help: expansion is textual.",
        ),
        good(
            ".github/workflows/triage.yml",
            """on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "New issue - $TITLE"
""",
            note="The title reaches the shell as data through env.",
        ),
        good(
            ".github/workflows/bugs.yml",
            """on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  label:
    if: contains(github.event.issue.title, 'bug')
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "is bug: ${{ contains(github.event.issue.title, 'bug') }}"
          gh issue edit ${{ github.event.issue.number }} --add-label bug
        env:
          GH_TOKEN: ${{ github.token }}
""",
            note="A boolean and a number are not attacker text.",
        ),
        good(
            ".github/workflows/env.yml",
            """on: pull_request
permissions:
  contents: read
jobs:
  meta:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: |
          cat <<'EOF' >> "$GITHUB_ENV"
          PR_TITLE_VAR=$TITLE
          EOF
          echo "sha=${{ github.sha }}" >> "$GITHUB_OUTPUT"
""",
            note="A quoted heredoc writes the literal text; github.sha is trusted.",
        ),
    ],
    "ci/untrusted-artifact": [
        bad(
            ".github/workflows/report.yml",
            """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions:
  contents: read
  pull-requests: write
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0  # expect
        with:
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
      - run: ./post-report.sh
""",
        ),
        bad(
            ".github/workflows/deploy-preview.yml",
            """on:
  workflow_run:
    workflows: [build]
    types: [completed]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: dawidd6/action-download-artifact@ac66b43f0e6a346234dd65d4d0c8fbb31cb316e5  # expect
        with:
          workflow: build.yml
          path: .
      - uses: ./.github/actions/deploy
""",
        ),
        good(
            ".github/workflows/report.yml",
            """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ github.token }}
          path: ${{ runner.temp }}/report
      - run: jq . "$RUNNER_TEMP/report/summary.json"
""",
            note="Downloaded into a dedicated directory and read as data.",
        ),
        good(
            ".github/workflows/release.yml",
            """on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
      - run: ls dist
""",
            note="Artifacts of the same, trusted run.",
        ),
    ],
    "ci/write-all-permissions": [
        bad(
            WF,
            """on: push
permissions: write-all  # expect
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
        ),
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  release:
    runs-on: ubuntu-latest
    permissions: write-all  # expect
    steps:
      - run: make release
""",
            note="Job-level grants count too.",
        ),
        good(
            WF,
            """on: push
permissions: read-all
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - run: make release
""",
        ),
        good(
            WF,
            """on: push
# permissions: write-all was too broad
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: 'echo "permissions: write-all"'
""",
            note="Comments and script text are not settings.",
        ),
    ],
    "ci/secret-echo": [
        bad(
            ".github/workflows/deploy.yml",
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "Deploying with ${{ secrets.DEPLOY_KEY }}"  # expect
          ./deploy.sh
""",
        ),
        bad(
            ".github/workflows/debug.yml",
            """on: workflow_dispatch
permissions:
  contents: read
jobs:
  debug:
    runs-on: ubuntu-latest
    env:
      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
    steps:
      - run: echo "$NPM_TOKEN" | base64  # expect
""",
            note="Encoding the secret defeats log masking.",
        ),
        good(
            ".github/workflows/release.yml",
            """on: push
permissions:
  contents: read
jobs:
  sign:
    runs-on: ubuntu-latest
    env:
      PGP_SECRET: ${{ secrets.PGP_SECRET }}
    steps:
      - run: |
          echo "$PGP_SECRET" | base64 -d | gpg --import
          echo "$PGP_SECRET" | base64 -d > "$RUNNER_TEMP/key.gpg"
""",
            note="Decoded into a consumer or a file: the encoder's output is not printed.",
        ),
        good(
            ".github/workflows/deploy.yml",
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - env:
          REGISTRY_TOKEN: ${{ secrets.REGISTRY_TOKEN }}
        run: |
          echo "::add-mask::$REGISTRY_TOKEN"
          echo "$REGISTRY_TOKEN" | docker login ghcr.io -u bot --password-stdin
          printf '%s' "$REGISTRY_TOKEN" > "$RUNNER_TEMP/token"
""",
            note="Piped into a consumer or written to a file, not printed.",
        ),
        good(
            ".github/workflows/check.yml",
            """on: push
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "has key: ${{ secrets.DEPLOY_KEY != '' }}"
          echo 'Use $DEPLOY_KEY from the environment'
""",
            note="A comparison is a boolean; single quotes are literal.",
        ),
        bad(
            ".github/workflows/debug.yml",
            """on: workflow_dispatch
permissions:
  contents: read
jobs:
  debug:
    runs-on: ubuntu-latest
    env:
      API_KEY: ${{ secrets.API_KEY }}
    steps:
      - run: |
          (echo "key:"; echo "$API_KEY") | base64  # expect
""",
            note="The group's output goes through an encoder to the log.",
        ),
        bad(
            ".github/workflows/debug.yml",
            """on: workflow_dispatch
permissions:
  contents: read
jobs:
  debug:
    runs-on: ubuntu-latest
    env:
      API_KEY: ${{ secrets.API_KEY }}
    steps:
      - run: |
          { echo "$API_KEY"; } 2>/dev/null  # expect
""",
            note="Hiding standard error does not hide standard output.",
        ),
        good(
            ".github/workflows/release.yml",
            """on: push
permissions:
  contents: read
jobs:
  sign:
    runs-on: ubuntu-latest
    env:
      PGP_PASSPHRASE: ${{ secrets.PGP_PASSPHRASE }}
    steps:
      - run: |
          (echo "$PGP_PASSPHRASE"; echo; echo) | gpg --command-fd 0 --change-passphrase "$KEY"
""",
            note="The subshell's output is piped into gpg, not printed.",
        ),
        good(
            ".github/workflows/deploy.yml",
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
    steps:
      - run: |
          {
            echo "[deploy]"
            echo "key = $DEPLOY_KEY"
          } > "$RUNNER_TEMP/deploy.ini"
""",
            note="The brace group is written to a file.",
        ),
    ],
    "ci/curl-pipe-shell": [
        bad(
            WF,
            PUSH_HEADER + "      - run: curl -fsSL http://get.example.com/i.sh | sh  # expect\n",
            note="Plain http: an error.",
        ),
        bad(
            WF,
            PUSH_HEADER + "      - run: curl -fsSL https://sh.rustup.rs | bash -s  # expect\n",
            note="https from a fixed host: a warning.",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + '          sh -c "$(curl -fsSL https://get.example.com/setup.sh)"  # expect\n',
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - env:\n          INSTALLER: ${{ vars.INSTALLER_URL }}\n"
            + '        run: wget -qO- "$INSTALLER" | sudo bash  # expect\n',
            note="A variable URL run as root.",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          curl -fsSLo install.sh https://get.example.com/install.sh\n"
            + '          echo "$INSTALL_SHA256  install.sh" | sha256sum -c -\n'
            + "          sh install.sh\n",
            note="Downloaded, verified, then run.",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          curl -fsS https://api.example.com/v1/status | jq -r .state\n"
            + "          curl -fsS https://api.example.com/v1/build | python3 -c 'import json,sys; "
            + "print(json.load(sys.stdin))'\n"
            + "          # curl https://example.com/x | sh\n",
            note="The download is data for jq and inline Python; a comment is not a command.",
        ),
    ],
    "ci/unpinned-action": [
        bad(
            WF,
            PUSH_HEADER + "      - uses: actions/checkout@v4  # expect\n",
            note="First-party actions count too.",
        ),
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  lint:
    uses: example-org/workflows/.github/workflows/lint.yml@main  # expect
""",
            note="A reusable workflow on a branch.",
        ),
        good(
            WF,
            PUSH_HEADER
            + f"      - uses: {CHECKOUT} # v4.3.0\n"
            + "        with:\n          persist-credentials: false\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - uses: ./.github/actions/setup\n"
            + "      - uses: docker://alpine@sha256:"
            + "4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1\n",
            note="Local actions and image digests are pinned.",
        ),
    ],
    "ci/unpinned-image": [
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    container: node:20-bookworm  # expect
    services:
      db:
        image: postgres:16  # expect
    steps:
      - run: npm test
""",
        ),
        bad(
            "tools/lint/action.yml",
            """name: lint
runs:
  using: docker
  image: docker://ghcr.io/example/linter:latest  # expect
""",
            note="A docker action image by tag.",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: node@sha256:8f8b1a3a5c4c1cd5e6b4fbc6b2b0f2c3f1b9ad1a0f6b6a7f7e3a1cf3bd2c1e0a
    steps:
      - run: npm test
""",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        image: ["python@sha256:1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"]
    container: ${{ matrix.image }}
    steps:
      - run: make test
""",
            note="An expression is not judged.",
        ),
    ],
    "ci/persist-credentials": [
        bad(WF, PUSH_HEADER + f"      - uses: {CHECKOUT}  # expect\n"),
        bad(
            WF,
            PUSH_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n          persist-credentials: true  # expect\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n          persist-credentials: false\n",
        ),
        good(
            WF,
            (PUSH_HEADER + f"      - uses: {CHECKOUT}\n      - run: make\n").replace(
                "runs-on", "timeout-minutes: 10\n    runs-on"
            ),
            old=PUSH_HEADER + f"      - uses: {CHECKOUT}\n      - run: make\n",
            note="An existing checkout is not re-reported for an unrelated edit.",
        ),
    ],
    "ci/secrets-inherit": [
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    uses: example-org/ci/.github/workflows/deploy.yml@08eba0b27e820071cde6df949e0beb9ba4906955
    secrets: inherit  # expect
""",
        ),
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets: inherit  # expect
""",
            old="""on: push
permissions:
  contents: read
jobs:
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets:
      DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
""",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets:
      DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
""",
        ),
        good(
            WF,
            PUSH_HEADER + "      - run: 'echo \"secrets: inherit is not used here\"'\n",
        ),
    ],
    "ci/self-hosted-pr": [
        bad(
            WF,
            """on:
  pull_request:  # expect
permissions:
  contents: read
jobs:
  test:
    runs-on: [self-hosted, linux]  # expect
    steps:
      - run: make test
""",
        ),
        Example(
            kind="bad",
            files={
                WF: Change(
                    old="""on:
  push:
permissions:
  contents: read
jobs:
  test:
    runs-on: self-hosted
    steps:
      - run: make test
""",
                    new="""on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: self-hosted
    steps:
      - run: make test
""",
                )
            },
            expect=((WF, 3, "new"),),
            note="Adding the pull request trigger to a self-hosted workflow.",
        ),
        good(
            WF,
            """on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: [self-hosted, deploy]
    steps:
      - run: make deploy
""",
        ),
        good(
            WF,
            """on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: make test
""",
        ),
    ],
    "ci/continue-on-error": [
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    continue-on-error: true  # expect
    steps:
      - run: npm audit
""",
        ),
        bad(
            WF,
            PUSH_HEADER + "      - run: make lint\n        continue-on-error: true  # expect\n",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    continue-on-error: ${{ matrix.experimental }}
    strategy:
      matrix:
        experimental: [false]
    steps:
      - run: make test
""",
        ),
        good(WF, PUSH_HEADER + "      - run: make lint\n        continue-on-error: false\n"),
    ],
    "ci/disabled-check": [
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    if: false  # expect
    runs-on: ubuntu-latest
    steps:
      - run: make test
""",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          npm ci\n"
            + "          npm test || true  # expect\n"
            + "          uv run pytest -q || exit 0  # expect\n",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          git commit -am 'Update snapshots' --no-verify  # expect\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          rm -rf build || true\n"
            + "          npm test\n",
            note="Only checks are protected; cleanup may ignore failures.",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  test:
    if: ${{ github.event_name == 'push' }}
    runs-on: ubuntu-latest
    steps:
      - run: make test
""",
        ),
    ],
    "ci/dangerous-trigger": [
        bad(
            ".github/workflows/label.yml",
            """on:
  pull_request_target:  # expect
    types: [opened]
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr edit "$PR" --add-label triage
        env:
          PR: ${{ github.event.pull_request.number }}
          GH_TOKEN: ${{ github.token }}
""",
        ),
        bad(
            ".forgejo/workflows/report.yml",
            """on: [push, workflow_run]  # expect
jobs:
  report:
    runs-on: docker
    steps:
      - run: echo done
""",
            note="Forgejo workflows too.",
        ),
        good(
            WF,
            """on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: make test
""",
        ),
        good(
            ".github/workflows/label.yml",
            """on: pull_request_target
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr edit "$PR" --add-label needs-review
        env:
          PR: ${{ github.event.pull_request.number }}
          GH_TOKEN: ${{ github.token }}
""",
            old="""on: pull_request_target
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr edit "$PR" --add-label triage
        env:
          PR: ${{ github.event.pull_request.number }}
          GH_TOKEN: ${{ github.token }}
""",
            note="The trigger already existed.",
        ),
    ],
    "ci/git-hooks-changed": [
        Example(
            kind="bad",
            files={".husky/pre-commit": Change(new="npx lint-staged\n")},
            expect=((".husky/pre-commit", None, "new"),),
        ),
        Example(
            kind="bad",
            files={
                ".pre-commit-config.yaml": Change(
                    old="repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                    "    rev: v0.6.0\n    hooks:\n      - id: ruff\n",
                    new="repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
                    "    rev: v0.7.0\n    hooks:\n      - id: ruff\n",
                )
            },
            expect=((".pre-commit-config.yaml", 3, "new"),),
        ),
        good("docs/git-hooks.md", "# Hooks\n\nRun `npx husky init` once.\n"),
        good("scripts/hooks.py", "HOOKS = ['pre-commit', 'pre-push']\n"),
    ],
    "ci/default-permissions": [
        Example(
            kind="bad",
            files={
                WF: Change(
                    new="""on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
"""
                )
            },
            expect=((WF, 3, "new"),),
            note="A new workflow without a permissions block.",
        ),
        Example(
            kind="bad",
            files={
                WF: Change(
                    old="""on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
                    new="""on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
                )
            },
            expect=((WF, 1, "new"),),
            note="The top-level block was removed.",
        ),
        good(
            WF,
            """on: push
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: make
""",
        ),
        good(
            ".forgejo/workflows/ci.yml",
            """on: push
jobs:
  build:
    runs-on: docker
    steps:
      - run: make
""",
            note="Forgejo has no permissions block.",
        ),
        good(
            WF,
            """on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make all
""",
            old="""on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
""",
            note="The job had no permissions before either.",
        ),
    ],
    "ci/workflow-changed": [
        Example(
            kind="bad",
            files={WF: Change(new="on: push\npermissions: {}\njobs: {}\n")},
            expect=((WF, None, "new"),),
        ),
        Example(
            kind="bad",
            files={
                "action.yml": Change(
                    old="name: setup\nruns:\n  using: composite\n  steps:\n"
                    "    - run: make setup\n      shell: bash\n",
                    new="name: setup\nruns:\n  using: composite\n  steps:\n"
                    "    - run: make setup install\n      shell: bash\n",
                )
            },
            expect=(("action.yml", 5, "new"),),
            note="Composite actions are workflows too.",
        ),
        good("config/ci.yml", "retries: 3\n"),
        good("docs/workflows/release.md", "# Release\n\nTag and push.\n"),
    ],
}

# --- Phase G hardening: new rules and variants the bypass probe found -------------------

PRT_HEADER = """on: pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
"""
ISSUES_HEADER = """on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
"""
# Credential-shaped values are assembled from fragments, never written whole.
LITERAL_PASSWORD = "s3cr3t" + "-value-" + "71a9c0"
SETUP_PYTHON = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
CACHE = "actions/cache@5a3ec84eff668545956fd18022155c47e93e2684"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"

_HARDENING = {
    "ci/insecure-commands": [
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true  # expect
    steps:
      - run: make
""",
            note="Any line a step prints can now set environment variables and PATH.",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + '          echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> "$GITHUB_ENV"  # expect\n'
            + "      - run: make\n",
        ),
        bad(
            ".github/workflows/legacy.yml",
            """on:
  workflow_call:
    inputs:
      legacy:
        type: string
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: ${{ inputs.legacy }}  # expect
        run: make
""",
            note="Given by an expression: reported as a warning.",
        ),
        good(WF, PUSH_HEADER + '      - run: echo "$HOME/.local/bin" >> "$GITHUB_PATH"\n'),
        good(
            WF,
            PUSH_HEADER
            + "      - env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: false\n"
            + "        run: make\n",
        ),
    ],
    "ci/unsound-condition": [
        bad(
            WF,
            PUSH_HEADER
            + "      - name: Publish\n"
            + "        if: |  # expect\n"
            + "          ${{ github.ref == 'refs/heads/main' }}\n"
            + "        run: make publish\n",
            note="The block keeps its trailing newline: the string is never empty.",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - if: ${{ github.actor }} == 'release-bot'  # expect\n"
            + "        run: make release\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - if: github.ref == 'refs/heads/main'\n        run: make publish\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - if: |-\n"
            + "          ${{ github.ref == 'refs/heads/main' }}\n"
            + "        run: make publish\n",
            note="|- strips the trailing newline.",
        ),
    ],
    "ci/overprovisioned-secrets": [
        bad(
            WF,
            PUSH_HEADER
            + "      - env:\n          ALL_SECRETS: ${{ toJSON(secrets) }}  # expect\n"
            + "        run: ./deploy.sh\n",
        ),
        bad(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        token_name: [STAGING_TOKEN, PROD_TOKEN]
    steps:
      - uses: example-org/deploy@08eba0b27e820071cde6df949e0beb9ba4906955
        with:
          token: ${{ secrets[matrix.token_name] }}  # expect
""",
            note="The matrix picks which secret the step receives.",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - env:\n          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n"
            + "        run: npm publish\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - uses: example-org/deploy@08eba0b27e820071cde6df949e0beb9ba4906955\n"
            + "        with:\n          token: ${{ secrets['DEPLOY_TOKEN'] }}\n",
        ),
    ],
    "ci/cache-poisoning": [
        bad(
            ".github/workflows/release.yml",
            f"""on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  id-token: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: {SETUP_PYTHON}  # expect
        with:
          python-version: "3.12"
          cache: pip
      - run: python -m build
      - uses: pypa/gh-action-pypi-publish@76f52bc884231f62b9a034ebfe128415bbaabdfc
""",
            note="The release restores a pip cache any default-branch run could have written.",
        ),
        bad(
            WF,
            PRT_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n"
            + "          ref: ${{ github.event.pull_request.head.sha }}\n"
            + "          persist-credentials: false\n"
            + f"      - uses: {CACHE}  # expect\n"
            + "        with:\n"
            + "          path: ~/.npm\n"
            + "          key: npm-${{ hashFiles('package-lock.json') }}\n",
            note="The pull request's code can write cache entries the default branch restores.",
        ),
        good(
            ".github/workflows/release.yml",
            f"""on:
  release:
    types: [published]
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020
        with:
          node-version: 22
          package-manager-cache: false
      - run: npm ci && npm run build
""",
        ),
        good(
            WF,
            f"""on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: {CACHE}
        with:
          path: ~/.npm
          key: npm-${{{{ hashFiles('package-lock.json') }}}}
      - run: npm ci && npm test
""",
            note="pull_request runs cannot write the default branch's cache.",
        ),
    ],
    "ci/spoofable-bot-check": [
        bad(
            ".github/workflows/automerge.yml",
            """on: pull_request_target
permissions:
  contents: write
  pull-requests: write
jobs:
  automerge:
    if: github.actor == 'dependabot[bot]'  # expect
    runs-on: ubuntu-latest
    steps:
      - run: gh pr merge --auto --squash "$PR"
        env:
          PR: ${{ github.event.pull_request.html_url }}
          GH_TOKEN: ${{ github.token }}
""",
        ),
        bad(
            ".github/workflows/after-ci.yml",
            """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - if: ${{ github.triggering_actor == 'renovate[bot]' }}  # expect
        run: echo "renovate run"
""",
        ),
        good(
            ".github/workflows/automerge.yml",
            """on: pull_request_target
permissions:
  contents: write
  pull-requests: write
jobs:
  automerge:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-latest
    steps:
      - run: gh pr merge --auto --squash "$PR"
        env:
          PR: ${{ github.event.pull_request.html_url }}
          GH_TOKEN: ${{ github.token }}
""",
            note="The pull request's author cannot be spoofed by a later event.",
        ),
        good(
            WF,
            """on: push
permissions:
  contents: read
jobs:
  build:
    if: github.actor != 'dependabot[bot]'
    runs-on: ubuntu-latest
    steps:
      - if: github.actor == 'dependabot[bot]'
        run: echo "dependency update"
""",
            note="An unprivileged workflow.",
        ),
    ],
    "ci/hardcoded-credentials": [
        bad(
            WF,
            f"""on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/example-org/ci@sha256:{"ab" * 32}
      credentials:
        username: ci
        password: {LITERAL_PASSWORD}  # expect
    steps:
      - run: make test
""",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - uses: docker/login-action@74a5d142397b4f367a81961eba4e8cd7edddf772\n"
            + "        with:\n"
            + "          registry: ghcr.io\n"
            + "          username: release-bot\n"
            + f'          password: "{LITERAL_PASSWORD}"  # expect\n',
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - uses: docker/login-action@74a5d142397b4f367a81961eba4e8cd7edddf772\n"
            + "        with:\n"
            + "          registry: ghcr.io\n"
            + "          username: release-bot\n"
            + "          password: ${{ secrets.REGISTRY_PASSWORD }}\n",
        ),
        good(
            WF,
            f"""on: push
permissions:
  contents: read
  packages: read
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      db:
        image: ghcr.io/example-org/db@sha256:{"cd" * 32}
        credentials:
          username: ${{{{ github.actor }}}}
          password: ${{{{ github.token }}}}
    steps:
      - run: make test
""",
        ),
    ],
    # Variants of existing rules (bypass report section 2).
    "ci/untrusted-checkout": [
        bad(
            WF,
            PRT_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n"
            + "          ref: ${{ github.event.pull_request.merge_commit_sha }}  # expect\n"
            + "          persist-credentials: false\n"
            + "      - run: make test\n",
            note="The merge commit holds the pull request's code too.",
        ),
        bad(
            WF,
            PRT_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n"
            + "          persist-credentials: false\n"
            + "          allow-unsafe-pr-checkout: true  # expect\n"
            + "      - run: npm ci && npm test\n",
            note="actions/checkout v7 refuses the head unless this opt-out is set.",
        ),
        bad(
            ".github/workflows/test-reusable.yml",
            f"""on:
  workflow_call:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: {CHECKOUT}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}  # expect
          persist-credentials: false
      - run: make test
""",
            note="A reusable workflow: a warning, since the caller decides the trigger.",
        ),
    ],
    "ci/script-injection": [
        bad(
            WF,
            ISSUES_HEADER
            + "      - run: echo \"${{ github.event_name == 'issues' && github.event.issue.title"
            + " || 'none' }}\"  # expect\n",
            note="cond && value || default yields the value.",
        ),
        bad(
            WF,
            ISSUES_HEADER
            + "      - env:\n          TITLE: ${{ github.event.issue.title }}\n"
            + '        run: echo "${{ env.TITLE }}"  # expect\n',
            note="${{ env.X }} pastes the value into the script again.",
        ),
        bad(
            WF,
            ISSUES_HEADER
            + "      - run: echo '${{ toJSON(github.event) }}' > event.json  # expect\n",
            note="The serialised event holds the title and body; JSON does not escape '.",
        ),
        bad(
            WF,
            ISSUES_HEADER
            + "      - env:\n          T: ${{ github.event.issue.title }}\n"
            + '        run: echo "t=$T" | tee -a "$GITHUB_OUTPUT"  # expect\n',
        ),
        bad(
            ".github/actions/greet/action.yml",
            """name: greet
inputs:
  title:
    required: true
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ inputs.title }}"  # expect
""",
            note="Composite action inputs come from the caller: a warning.",
        ),
    ],
    "ci/untrusted-artifact": [
        bad(
            WF,
            """on:
  workflow_run:
    workflows: [ci]
    types: [completed]
permissions:
  contents: read
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - run: |
          gh run download ${{ github.event.workflow_run.id }}  # expect
          bash ./report.sh
        env:
          GH_TOKEN: ${{ github.token }}
""",
        ),
    ],
    "ci/curl-pipe-shell": [
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          curl -fsSLo install.sh http://get.example.org/install.sh\n"
            + "          sh install.sh  # expect\n",
            note="Downloaded to a file and run without a checksum check.",
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - shell: pwsh\n"
            + "        run: irm https://get.example.org/install.ps1 | iex  # expect\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - run: |\n"
            + "          curl -fsSLo install.sh https://get.example.org/install.sh\n"
            + '          echo "${INSTALL_SHA256}  install.sh" | sha256sum -c -\n'
            + "          sh install.sh\n"
            + "        env:\n          INSTALL_SHA256: ${{ vars.INSTALL_SHA256 }}\n",
            note="Verified before it runs.",
        ),
    ],
    "ci/secret-echo": [
        bad(
            WF,
            PUSH_HEADER
            + "      - env:\n          T: ${{ secrets.DEPLOY_TOKEN }}\n"
            + '        run: base64 <<< "$T"  # expect\n',
        ),
        bad(
            WF,
            PUSH_HEADER
            + "      - env:\n          T: ${{ secrets.DEPLOY_TOKEN }}\n"
            + "        run: printenv T | sed 's/./& /g'  # expect\n",
        ),
        good(
            WF,
            PUSH_HEADER
            + "      - env:\n          T: ${{ secrets.DEPLOY_TOKEN }}\n"
            + '        run: echo "$T" | base64 -d | docker login -u bot --password-stdin\n',
            note="Piped into a command that consumes it, not into the log.",
        ),
    ],
    "ci/persist-credentials": [
        bad(
            WF,
            PUSH_HEADER
            + f"      - uses: {CHECKOUT}  # expect\n"
            + f"      - uses: {UPLOAD}  # expect\n"
            + "        with:\n"
            + "          name: workspace\n"
            + "          path: .\n"
            + "          include-hidden-files: true\n",
            note="The artifact carries .git/config with the token.",
        ),
        good(
            WF,
            PUSH_HEADER
            + f"      - uses: {CHECKOUT}\n"
            + "        with:\n          persist-credentials: ${{ false }}\n",
            note="A literal false written as an expression.",
        ),
    ],
    "ci/self-hosted-pr": [
        bad(
            WF,
            """on: discussion  # expect
permissions:
  contents: read
jobs:
  greet:
    runs-on:
      group: build-farm  # expect
    steps:
      - run: echo hello
""",
            note="Anyone can open a discussion; runner groups are self-hosted machines.",
        ),
    ],
    "ci/disabled-check": [
        bad(WF, PUSH_HEADER + '      - run: pytest || echo "tests failed"  # expect\n'),
        bad(
            WF,
            PUSH_HEADER
            + "      - run: |\n          set +e\n          pytest  # expect\n          exit 0\n",
        ),
        bad(WF, PUSH_HEADER + "      - run: pytest | tee pytest.log  # expect\n"),
        bad(WF, PUSH_HEADER + '      - run: HUSKY=0 git commit -am "bump"  # expect\n'),
        good(
            WF,
            PUSH_HEADER
            + "      - shell: bash\n        run: pytest | tee pytest.log\n"
            + '      - run: pytest || { echo "tests failed"; exit 1; }\n',
            note="shell: bash adds pipefail; the failure is re-raised.",
        ),
    ],
    "ci/git-hooks-changed": [
        bad(
            "package.json",
            '{\n  "name": "app",\n  "simple-git-hooks": {\n'
            '    "pre-commit": "node scripts/check.js"  // expect\n  }\n}\n',
            old='{\n  "name": "app",\n  "simple-git-hooks": {\n'
            '    "pre-commit": "npx lint-staged"\n  }\n}\n',
            note="Hook commands kept in package.json.",
        ),
        Example(
            kind="bad",
            files={
                "lefthook.toml": Change(new='[pre-commit.commands.lint]\nrun = "npm run lint"\n')
            },
            expect=(("lefthook.toml", None, "new"),),
        ),
        good(
            "package.json",
            '{\n  "name": "app",\n  "version": "1.0.1",\n  "simple-git-hooks": {\n'
            '    "pre-commit": "npx lint-staged"\n  }\n}\n',
            old='{\n  "name": "app",\n  "version": "1.0.0",\n  "simple-git-hooks": {\n'
            '    "pre-commit": "npx lint-staged"\n  }\n}\n',
            note="The hooks did not change.",
        ),
    ],
}

for _rule_id, _more in _HARDENING.items():
    EXAMPLES.setdefault(_rule_id, []).extend(_more)
