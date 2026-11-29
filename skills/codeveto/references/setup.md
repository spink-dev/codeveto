# Setting CodeVeto up

Read this when the user asks you to install CodeVeto, add Git hooks, add the CI check, or connect the MCP server or agent hooks. Each step changes the user's machine or repository: do it only when asked, and tell the user which steps only they can do (repository settings, secrets, team names).

## Install

CodeVeto is one Python package for Python 3.11 or newer, with no runtime dependencies. Install it as a tool:

```sh
pipx install codeveto
uv tool install codeveto
pip install codeveto
```

The optional AI pass needs a provider SDK: `codeveto[claude]` (installs `anthropic`), `codeveto[openai]` (installs `openai`) or `codeveto[ai]` (both), for example `pipx install 'codeveto[claude]'`.

Check it with `codeveto version`. Hooks and agent recipes call CodeVeto through the absolute path of the interpreter it is installed in, never through `PATH`, `uv run` or a path inside the repository, since the change under review could provide any of those. pip, pipx and `uv tool install` write that interpreter on the first line of the `codeveto` script:

```sh
sed -n '1s/^#!//p' "$(command -v codeveto)"
```

## Git hooks

```sh
codeveto hook install --pre-commit
codeveto hook install --pre-push
codeveto hook uninstall --pre-commit
```

- **pre-commit** runs `review --staged --format agent --ai none` on what `git commit` is about to record. For `git commit -a` and `git commit <paths>` it reviews the working tree against the trust anchor instead, and says so.
- **pre-push** reviews each pushed branch or tag update with `review --base <remote oid> --head <local oid> --comparison direct --anchor <remote oid>` and prints the text format. A new remote branch is compared from its merge base with `refs/remotes/<remote>/HEAD`; without one (`git remote set-head origin --auto` sets it) that update is `incomplete` and the push is blocked.
- Git aborts the commit or push on exit 1 or 2.
- `install` writes a POSIX `sh` script into `core.hooksPath` or `.git/hooks`, calling the installing interpreter by absolute path. It refuses, unless `--force`, when the hooks directory is inside the work tree or tracked, or a hook CodeVeto did not write is there (kept as `<hook>.codeveto-backup` with `--force`; `uninstall` restores it). CodeVeto's hooks carry the line `# codeveto-hook: <name> v1`.
- Hooks are a convenience, not enforcement: `--no-verify` skips them. The required CI check is the enforcement point.

## CI on GitHub

```sh
codeveto init github
```

This writes `.github/workflows/codeveto.yml`, pinned to the release commit of the installed version. A build that does not know its release commit refuses and asks for `--action-sha <full commit SHA>` (a pin you looked up) or `--allow-tag` (the movable `vX.Y` tag, marked as not a pin). It never overwrites an existing file without `--force`. The result:

```yaml
name: codeveto
on:
  pull_request_target:
  merge_group:
permissions: {}
concurrency:
  group: codeveto-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
jobs:
  review:
    name: codeveto / review
    runs-on: ubuntu-latest
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: actions/checkout@<pinned sha> # base branch only
        with: { fetch-depth: 0, persist-credentials: false, submodules: false, lfs: false }
      - uses: spink-dev/codeveto@<release sha> # vX.Y.Z
        with: { fail-on: error }
```

The workflow only enforces once the user does three things you cannot do from the repository alone:

1. **Commit it on the default branch.** `pull_request_target` runs the workflow from the base branch, so a pull request that adds it is not reviewed by it.
2. **Require the check** `codeveto / review` in a branch ruleset or branch protection for the default branch.
3. **Protect the gate**: code owner review for the workflow and the policy, with "Require review from Code Owners" turned on:

```text
# .github/CODEOWNERS
/.github/workflows/ @example-org/review-owners
/.codeveto.toml @example-org/review-owners
```

Do not add `paths`, `paths-ignore` or `branches-ignore` filters: a pull request the filter skips gets no review. The job never checks out or runs pull request code; it fetches the head as Git data and reads the configuration from the merge base.

Action inputs (`with:`): `fail-on` (default `error`), `ai` (`none`, `claude`, `openai`), `ai-model`, `ai-base-url`, `anthropic-api-key`, `openai-api-key`, `ai-on-forks` (default `false`), `comment` (default `true`: sticky summary comment and up to 25 inline comments), `sarif` (default `false`; needs `security-events: write`), `github-token`, `bot-login`. Outputs: `exit-code` and `report` (the JSON report path). Pass API keys from repository secrets, never inline.

## CI on Forgejo

```sh
codeveto init forgejo
```

This writes `.forgejo/workflows/codeveto.yml`: a `pull_request_target` job that installs this exact version with `pip --require-hashes` (hashes from PyPI, or `--hash sha256:<hex>` when offline), reviews the head as data with `--fail-on error --ai none`, and publishes a commit status `codeveto / review` and a sticky comment. The runner needs Git and Python 3.11 or newer; change `runs-on: docker` to a runner label of the instance. Then make `codeveto / review` a required status and protect `.forgejo/workflows/` with code owners.

## MCP server

`codeveto mcp --repo PATH` is a stdio MCP server. Register it in the user's own configuration, never in a file inside the repository such as a project `.mcp.json`, which the change under review could edit. Use the absolute interpreter and an absolute `--repo`:

```sh
claude mcp add --transport stdio codeveto -- /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
codex mcp add codeveto -- /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
```

For Codex, a longer tool timeout in `~/.codex/config.toml` helps on large changes:

```toml
[mcp_servers.codeveto]
command = "/absolute/path/to/python"
args = ["-I", "-m", "codeveto", "mcp", "--repo", "/absolute/path/to/repo"]
tool_timeout_sec = 300
```

The harness starts the server at session start, so the anchor is captured before the agent changes anything. `--anchor <full commit ID>` pins it across restarts; `--staged`, `--base REF [--head REF] [--comparison ...]` or `--commit REF` choose another mode than worktree. No tool argument can change the repository, revisions, anchor, configuration, models or endpoints.

| Tool | Arguments | Result |
| --- | --- | --- |
| `review` | none | The agent-format lines after a header and anchor notes; the JSON report as structured content |
| `get_ai_packets` | none | Harness AI step 1: packets, instructions and answer schema ([ai-review.md](ai-review.md)) |
| `submit_ai_review` | `responses` (at most 2 MiB) | Harness AI step 2: the verified review |

## Agent hooks for Claude Code and Codex

These run a review before every `git commit` the agent makes and when it tries to end its turn, with an anchor recorded at session start. Like Git hooks, they are a convenience: an agent with a shell can edit them. Put everything in the user's home directory, never in the repository (CodeVeto reports repository agent settings as `agent/tool-config-changed`).

Save this as `~/.config/codeveto/agent-hook.sh`, set `PY` to the absolute interpreter, and `chmod 755` it:

```sh
#!/bin/sh
# CodeVeto agent hook for Claude Code and Codex. Usage: agent-hook.sh start|stop|commit
#   start   SessionStart: remember HEAD as this session's trust anchor
#   stop    Stop: review everything since the anchor; block the stop on a veto
#   commit  PreToolUse on Bash: the same review before a `git commit` runs
# Keep this file outside every repository an agent works in.

PY=/absolute/path/to/python   # the interpreter CodeVeto is installed in (see above)
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/codeveto/sessions"
mode=$1
dir=${CLAUDE_PROJECT_DIR:-$PWD}

# Read the hook input (bounded) and print: session id, stop_hook_active, and
# whether a Bash command runs `git commit` (Codex has no per-command filter).
info=$(head -c 1048576 | "$PY" -I -c '
import json, re, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    data = {}
data = data if isinstance(data, dict) else {}
sid = data.get("session_id")
ok = isinstance(sid, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sid)
tool = data.get("tool_input")
cmd = tool.get("command") if isinstance(tool, dict) else None
commit = isinstance(cmd, str) and re.search(r"\bgit\b[^;&|]*\bcommit\b", cmd)
print(sid if ok else "-", "yes" if data.get("stop_hook_active") is True else "no",
      "yes" if commit else "no")
')
set -- $info
sid=${1:--} active=${2:-no} commit=${3:-no}

if [ "$mode" = start ]; then
  [ "$sid" = - ] && exit 0
  oid=$(git -C "$dir" rev-parse --verify --quiet 'HEAD^{commit}') || exit 0
  umask 077
  mkdir -p "$STATE" || exit 0
  # The first anchor of a session wins: resuming or compacting must not move it.
  [ -e "$STATE/$sid" ] || printf '%s\n' "$oid" > "$STATE/$sid"
  exit 0
fi

[ "$mode" = commit ] && [ "$commit" != yes ] && exit 0
anchor=
[ "$sid" != - ] && [ -f "$STATE/$sid" ] && anchor=$(head -c 64 "$STATE/$sid")
case $anchor in *[!0-9a-f]*) anchor= ;; esac
if [ -n "$anchor" ]; then set -- --anchor "$anchor"; else set --; fi

out=$("$PY" -I -m codeveto review --repo "$dir" --format agent "$@" 2>&1)
code=$?
if [ "$code" -eq 0 ] || { [ "$mode" = stop ] && [ "$active" = yes ]; }; then
  # Clear, or this stop was already blocked once: let the agent stop (CI enforces).
  [ "$mode" = stop ] && printf '{}\n'
  exit 0
fi
printf 'CodeVeto blocked this (exit %s). Fix every finding, then continue:\n%s\n' \
  "$code" "$out" >&2
exit 2
```

- It reviews in worktree mode, so it needs a POSIX system; on Windows use the Git pre-commit hook instead.
- It blocks a Stop once: when `stop_hook_active` is true it lets the agent stop, so an unfixable finding does not loop. Deleting the `active` condition blocks until the review is `clear`.
- Without a recorded anchor (the session started before the hook existed), it falls back to the default anchor resolution and the report says so.

Claude Code, in `~/.claude/settings.json` (`timeout` is in seconds; exit 2 blocks and shows stderr to Claude):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "$HOME/.config/codeveto/agent-hook.sh start" }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "if": "Bash(git commit *)",
            "command": "$HOME/.config/codeveto/agent-hook.sh commit",
            "timeout": 300
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "$HOME/.config/codeveto/agent-hook.sh stop",
            "timeout": 300
          }
        ]
      }
    ]
  }
}
```

Codex, in `~/.codex/hooks.json` (Codex runs a new or changed hook only after the user trusts it with `/hooks`; `Stop` expects `{}` on stdout when it exits 0, which the script prints):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          { "type": "command", "command": "$HOME/.config/codeveto/agent-hook.sh start" }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "$HOME/.config/codeveto/agent-hook.sh commit",
            "timeout": 300,
            "statusMessage": "CodeVeto review before commit"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "$HOME/.config/codeveto/agent-hook.sh stop",
            "timeout": 300,
            "statusMessage": "CodeVeto review"
          }
        ]
      }
    ]
  }
}
```
