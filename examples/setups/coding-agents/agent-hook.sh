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
