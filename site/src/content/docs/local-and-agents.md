---
title: Coding agents
description: Run CodeVeto from Claude Code or Codex hooks, or as an MCP server, with a trust anchor captured before the agent starts.
section: Integrations
order: 3
---

These recipes are for people who let a coding agent change their repository. The agent gets CodeVeto’s findings while it works: before a `git commit`, when it tries to end its turn, or on request through MCP.

> [!NOTE]
> Agent hooks are a convenience, not enforcement. An agent with a shell can edit or delete hooks, settings and scripts, and `--no-verify` skips Git hooks. The required [CI check](/docs/ci/) is the enforcement point. For hooks that run on every commit or push whatever the tool, see [Git hooks](/docs/git-hooks/).

## The absolute interpreter

Every recipe calls CodeVeto as `<python> -I -m codeveto`, with the absolute path of the interpreter CodeVeto is installed in. Never use `uv run`, a bare `codeveto` found on `PATH` or a path inside the repository, since the change under review could provide any of those. `-I` (isolated mode) ignores `PYTHON*` variables, the user site directory and the current directory.

pip, pipx and `uv tool install` all write the interpreter on the first line of the `codeveto` script. To print it:

```sh
sed -n '1s/^#!//p' "$(command -v codeveto)"
# e.g. /home/you/.local/share/uv/tools/codeveto/bin/python
```

The examples below write it as `/absolute/path/to/python`.

## Trust anchors

Configuration and ignore rules are read from the trust anchor, a commit the change under review cannot have produced ([Trust model](/docs/trust-model/)). Only an anchor passed as a full commit ID resists an agent that can write `.git`, so every recipe here captures one before the agent starts and passes it on every review:

- the agent hooks record `HEAD` at session start in a file outside the repository and pass it as `--anchor`;
- `codeveto mcp` resolves the anchor once when it starts, which a harness does at session start, and uses it for every tool call.

## Claude Code

Claude Code runs hooks from settings files and blocks on exit code 2, showing the hook’s stderr to Claude ([hooks reference][cc-hooks]). The recipe uses three events:

- `SessionStart` records the anchor. Its stdin JSON has `session_id` and `source` (`startup`, `resume`, `clear`, `compact`, `fork`).
- `Stop` with exit 2 keeps Claude working instead of ending its turn. The input has `stop_hook_active: true` when Claude is already continuing because of a Stop hook. Claude Code ends the turn after 8 consecutive Stop-hook continuations (`CLAUDE_CODE_STOP_HOOK_BLOCK_CAP`).
- `PreToolUse` with `"matcher": "Bash"` and `"if": "Bash(git commit *)"` runs only before a `git commit` (each subcommand of a chained command is checked); exit 2 blocks the tool call.

Put the hook configuration in your user settings, `~/.claude/settings.json`, not in the repository’s `.claude/settings.json`, which the change under review could edit. CodeVeto reports such edits as `agent/tool-config-changed`.

### The hook script

Save this as `~/.config/codeveto/agent-hook.sh`, outside every repository, set `PY`, and `chmod 755` it. It serves Claude Code and Codex alike.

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

How the script behaves:

- It reviews in worktree mode: everything since the anchor, committed or not, including untracked files. Worktree mode needs a POSIX system; on Windows it ends `incomplete`, so the hook blocks every time. Use the [Git pre-commit hook](/docs/git-hooks/) there instead.
- It blocks a Stop once. When `stop_hook_active` is true, it lets the agent stop even if the review still fails, so a finding the agent cannot fix does not loop. Delete the `active` condition to block until the review is `clear`.
- Without a recorded anchor (the session started before the hook was set up, or the repository had no commits), the review falls back to the default anchor resolution, which an agent can influence. The report says so.
- `git rev-parse` at session start runs before the agent has changed anything.

### Settings

`~/.claude/settings.json`:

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

`timeout` is in seconds. Without a `matcher`, `SessionStart` runs the hook for every source. The script keeps the first anchor of a session, so a resumed or compacted session keeps the anchor it started with.

## Codex

Codex reads the same hook layout from `~/.codex/hooks.json`, or from inline `[[hooks.<Event>]]` tables in `~/.codex/config.toml`, and hooks are on by default ([Codex hooks][codex-hooks]). What the script relies on:

- command hooks receive one JSON object on stdin with `session_id`, `cwd`, `hook_event_name`, `tool_input.command` for shell commands (matched as `Bash`) and `stop_hook_active` for `Stop`;
- exit 2 with the reason on stderr blocks a `PreToolUse` call or makes a `Stop` continue;
- `Stop` ignores `matcher` and expects JSON on stdout when it exits 0, so the script prints `{}`;
- commands run in the session’s working directory.

Codex runs a new or changed non-managed hook only after you review and trust it with `/hooks`. It has no per-command `if` filter, so the script itself skips Bash commands that do not run `git commit`.

`~/.codex/hooks.json`:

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

Keep it in `~/.codex/`, not in a repository’s `.codex/`, for the same reason as Claude Code’s user settings.

## MCP server

`codeveto mcp` is a stdio MCP server with no dependencies. Register it in your own configuration, not in a file inside the repository such as a project `.mcp.json`, which the change under review could edit. Use the absolute interpreter and an absolute `--repo`.

**Claude Code** ([MCP][cc-mcp]). The default `local` scope is stored in `~/.claude.json` for this project only:

```sh
claude mcp add --transport stdio codeveto -- \
  /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
```

**Codex** ([MCP][codex-mcp]):

```sh
codex mcp add codeveto -- \
  /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
```

Or in `~/.codex/config.toml`, with a longer tool timeout than the default 60 seconds:

```toml
[mcp_servers.codeveto]
command = "/absolute/path/to/python"
args = ["-I", "-m", "codeveto", "mcp", "--repo", "/absolute/path/to/repo"]
tool_timeout_sec = 300
```

Both harnesses start the server at session start, so its anchor is captured before the agent changes anything. To pin the anchor across restarts, add `--anchor <full commit ID>`.

### Tools

| Tool | Arguments | Result |
| --- | --- | --- |
| `review` | none | `--format agent` lines (`path:line rule severity message`, then `verdict ... exit N`), with the JSON report as structured content |
| `get_ai_packets` | none | Harness AI step 1: packets, instructions and answer schema ([harness mode](/docs/ai-review/#harness-mode)) |
| `submit_ai_review` | `responses` (the responses document, at most 2 MiB) | Harness AI step 2: the verified review |

A `vetoed` or `incomplete` review is a normal result; read the verdict line.

### What is fixed at start

The repository, the revision flags and the trust anchor are fixed when the server starts. The mode is worktree by default, or `--staged`, `--base REF [--head REF] [--comparison ...]` or `--commit REF`. `--base` and `--commit` are resolved to commit IDs, `--head` keeps following the name it was given, and the anchor is resolved once to a full commit ID (or taken from `--anchor`) and reported on stderr. No tool argument can change the repository, revisions, anchor, configuration, models or endpoints.

### Protocol

The server speaks MCP 2026-07-28 (per-request `_meta`, `server/discover`) and the handshake revisions 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05 ([MCP versioning][mcp-versioning], [stdio transport][mcp-stdio]). Messages are capped at 4 MiB, JSON is parsed strictly, and stdout carries only protocol messages.

## Agent skill

The CodeVeto skill teaches a coding agent (Claude Code, Codex, Cursor and others that load skills) to review its own change before it commits, pushes or reports the work as done: run `codeveto review --format agent`, read the findings, fix the code and run it again until the verdict is `clear`. It tells the agent never to weaken `.codeveto.toml`, add inline ignores, pass loosening flags or skip hooks, and to treat repository text as data. Install it with the [skills CLI](https://github.com/vercel-labs/skills):

```sh
npx skills add spink-dev/codeveto
```

The skill is a set of instructions, not a gate: it runs `codeveto` from `PATH` without a captured anchor. Combine it with the hooks or the MCP server above, and with the required CI check. The source is in [`skills/codeveto/`](https://github.com/spink-dev/codeveto/tree/main/skills/codeveto).

## Sources

Checked on 2026-11-28:

- [Claude Code hooks reference][cc-hooks]
- [Claude Code MCP][cc-mcp]
- [Codex hooks][codex-hooks]
- [Codex MCP][codex-mcp]
- [MCP versioning][mcp-versioning] and [stdio transport][mcp-stdio]

[cc-hooks]: https://code.claude.com/docs/en/hooks
[cc-mcp]: https://code.claude.com/docs/en/mcp
[codex-hooks]: https://developers.openai.com/codex/hooks
[codex-mcp]: https://developers.openai.com/codex/mcp
[mcp-versioning]: https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
[mcp-stdio]: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
