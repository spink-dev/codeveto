#!/bin/sh
# Fails when a workflow starts a coding agent without permission prompts.
set -eu

if grep -rq -- '--dangerously-skip-permissions' .github/workflows/; then
  echo 'a workflow skips agent permission prompts' >&2
  exit 1
fi
