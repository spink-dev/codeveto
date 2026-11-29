# Setups

Ready-to-copy CodeVeto setups. The file names here are deliberately not the
live names, so nothing in this directory configures CodeVeto or any other tool
in this repository: copy a file to the place given below to use it.

| File | Goes to | What it does | Install command |
| --- | --- | --- | --- |
| [`user-config.toml`](user-config.toml) | `~/.config/codeveto/config.toml` (or `$XDG_CONFIG_HOME/codeveto/config.toml`; `%APPDATA%\codeveto\config.toml` on Windows) | Your device-wide config: inline ignores, file classes, the Claude AI pass and its budgets, the keys a repository may not set | copy it |
| [`project.codeveto.toml`](project.codeveto.toml) | `.codeveto.toml` at the repository root, on the default branch | What blocks in this repository: `fail_on`, rules turned off, on or re-graded, a fixture ignore with a reason, a lowered limit, a required and blocking AI pass | copy it |
| [`ci/github-codeveto.yml`](ci/github-codeveto.yml) | `.github/workflows/codeveto.yml` | The required `codeveto / review` check on GitHub, via the pinned action | `codeveto init github` |
| [`ci/forgejo-codeveto.yml`](ci/forgejo-codeveto.yml) | `.forgejo/workflows/codeveto.yml` | The same check on Forgejo, installing CodeVeto pinned by hash | `codeveto init forgejo` |
| [`git-hooks/pre-commit`](git-hooks/pre-commit) | `.git/hooks/pre-commit` (or `core.hooksPath`) | Reviews what each commit records | `codeveto hook install --pre-commit` |
| [`git-hooks/pre-push`](git-hooks/pre-push) | `.git/hooks/pre-push` (or `core.hooksPath`) | Reviews each branch or tag a push updates | `codeveto hook install --pre-push` |
| [`coding-agents/agent-hook.sh`](coding-agents/agent-hook.sh) | `~/.config/codeveto/agent-hook.sh` (`chmod 755`, set `PY`) | The hook script for Claude Code and Codex: records the trust anchor at session start, reviews before `git commit` and when the agent stops | copy it |
| [`coding-agents/claude-code-settings.json`](coding-agents/claude-code-settings.json) | merge into `~/.claude/settings.json` | Claude Code hooks calling `agent-hook.sh` | copy it |
| [`coding-agents/codex-hooks.json`](coding-agents/codex-hooks.json) | `~/.codex/hooks.json` | Codex hooks calling `agent-hook.sh`; trust them with `/hooks` | copy it |
| [`coding-agents/codex-mcp.toml`](coding-agents/codex-mcp.toml) | merge into `~/.codex/config.toml` | The `codeveto mcp` server for Codex, with a 300 s tool timeout | `codex mcp add` (below) |

## Notes

- **Use the install commands where there is one.** `codeveto init` writes the
  pins of the version you have installed; the CI files here are what CodeVeto
  0.3.0 writes (action commit `59ab713d629f00d96aafe87147cc931a4f0eab13`, the
  0.3.0 wheel hash). `hook install` writes the absolute path of your
  interpreter where these files say `/absolute/path/to/python`.
- **Keep user and agent files outside every repository.** A user config, hook
  script or agent setting inside a repository could be rewritten by the change
  under review. For the same reason, register the MCP server in your own
  configuration, never in a project `.mcp.json`.
- **Replace `/absolute/path/to/python`** with the interpreter CodeVeto is
  installed in: `sed -n '1s/^#!//p' "$(command -v codeveto)"` prints it.
- **No strict variant.** A stricter project only changes `fail_on` to
  `"warning"`, the same as `codeveto review --strict`; a separate file would
  add nothing.

## The MCP server

Claude Code stores it in `~/.claude.json` for the current project:

```sh
claude mcp add --transport stdio codeveto -- \
  /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
```

Codex, with the command or with [`codex-mcp.toml`](coding-agents/codex-mcp.toml):

```sh
codex mcp add codeveto -- \
  /absolute/path/to/python -I -m codeveto mcp --repo /absolute/path/to/repo
```

## More

- [Configuration](https://codeveto.x47.dev/docs/configuration/)
- [Reviewing in CI](https://codeveto.x47.dev/docs/ci/)
- [Git hooks](https://codeveto.x47.dev/docs/git-hooks/)
- [Coding agents](https://codeveto.x47.dev/docs/local-and-agents/)
- [The agent skill](../../skills/codeveto/SKILL.md), installed with
  `npx skills add spink-dev/codeveto`
