# Examples

- [`setups/`](setups/README.md): ready-to-copy setups, each with where it goes.
  - `user-config.toml`: your device-wide config, in `~/.config/codeveto/config.toml`.
  - `project.codeveto.toml`: a repository's `.codeveto.toml`.
  - `ci/`: the GitHub and Forgejo workflows that `codeveto init` writes.
  - `git-hooks/`: the pre-commit and pre-push hooks that `codeveto hook install` writes.
  - `coding-agents/`: Claude Code and Codex hooks and the MCP server config.
- [`demo/`](demo/README.md): a runnable pull request with insecure code that CodeVeto vetoes.
