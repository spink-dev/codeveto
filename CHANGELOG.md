# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-11-28

Fixes for the gaps the 0.2.0 precision audit left open.

### Fixed

- `ci/secret-echo` follows `( )` and `{ }` groups and `$( )` and backtick substitutions to the redirection or pipe after them: `(echo "$PASSPHRASE"; echo) | gpg --command-fd 0` is no longer reported, and a secret printed after a substitution (`echo $(date) "$TOKEN"`) now is.
- `groovy/jenkins-shell-interpolation` follows an untrusted value through local variables (`def t = params.TARGET`, up to four assignments) to the shell step that interpolates it.
- `agent/suppression-added` reports the operator forms of diagnostic pragmas in C, C++ and Objective-C: `_Pragma("GCC diagnostic ignored \"-Wformat\"")` and MSVC `__pragma(warning(disable: 4996))`.
- A Kotlin backtick name holding quotes (`` fun `it's fine`() ``) no longer makes the file `partial`.
- `config/duplicate-json-key` is about four times faster on large JSON files (1.0 s instead of 4.4 s on the 29 MiB worst case), with the same findings.
- Rule regexes no longer hold two unbounded repeats that can split one run of characters (`\s*&?\s*`), which backtrack quadratically on long blank runs; 16 patterns in the `agent`, `rust` and `security` packs were rewritten to linear forms with the same matches, and a test rejects new ones.

## [0.2.0] - 2026-11-28

Support for the popular programming languages.

### Added

- Support for C, C++, Objective-C, C#, Scala, Groovy (including Gradle scripts and Jenkins pipelines), Swift, Dart, PHP, Ruby, Perl, Lua, R, Elixir, PowerShell and Terraform/HCL: file detection, string and comment lexers and statement splitting, audited on 1.6 GB of real code from 50 open-source projects (`docs/precision.md`).
- 14 language packs with 62 new rules (225 rules in 29 packs): `java`, `kotlin`, `csharp`, `cpp` (C, C++ and Objective-C), `php`, `ruby`, `swift`, `scala`, `perl`, `elixir`, `groovy` (Jenkins shell and credential interpolation), `powershell`, `terraform` and `k8s` (Kubernetes manifests).
- The `security` pack covers the new languages (injection, eval, deserialization, TLS verification, weak crypto, XSS, CSRF, cookies, CORS, debug mode and path traversal) and adds `security/xml-external-entities`.
- The `tests`, `hygiene` and `agent` packs know the new languages' test frameworks, linters and suppression comments, and the `deps` pack reads Maven, Gradle, NuGet, Composer, Bundler, SwiftPM, CocoaPods, pub, Mix, CPAN, R, LuaRocks and Terraform manifests and lockfiles.

### Fixed

- Helm chart templates no longer make a review `incomplete`: a YAML file under `templates/` that holds Go template actions is reviewed as text, and its coverage reason `yaml template` is benign. Workflows and agent configuration never qualify.
- `security/permissive-cors` reports Spring's `allowedOrigins("*")` with `allowCredentials(true)` at the end of a statement.
- `agent/confusable-identifier` no longer reports one-letter names such as `α` next to `a`.
- `agent/gitattributes-changed` treats certificate stores, BSON and Netpbm files as binary assets.
- `config/invalid-json` reads `appsettings*.json`, `bundleconfig.json` and `.markdownlint.json` as JSON with comments.
- `ci/secret-echo` reports a secret piped through encoders only when the last command's output reaches the log.
- `secrets/url-credentials` reports a URL password inside a documentation comment as a warning, not an error.
- A file such as `dockerfile.pm` keeps its own language instead of being read as a Dockerfile.

## [0.1.0] - 2026-11-28

First release.

### Added

- `codeveto review` for Git changes in four modes: the working tree against the trust anchor (default), `--staged`, `--commit REF` and `--base REF [--head REF]`, with exit codes 0 clear, 1 vetoed, 2 incomplete.
- 163 deterministic rules in 15 packs: secrets, security, agent, ci, deps, tests, python, js, go, rust, shell, docker, sql, config and hygiene; every rule ships bad and good examples, and the set was audited on 20.7 million lines of real code (`docs/precision.md`).
- Output formats: text, JSON (report schema v1), SARIF 2.1.0, Markdown, GitHub annotations and a one-line-per-finding agent format.
- `codeveto rules` and `codeveto explain RULE_ID`.
- `.codeveto.toml` policy: `fail_on`, rule enable/disable and severity, path ignores, AI settings and limits; user config and `--config` for trusted overrides.
- Optional AI review with Claude (`codeveto[claude]`) or any OpenAI-compatible endpoint (`codeveto[openai]`), with token and packet budgets, a deadline and an advisory or blocking policy.
- Harness mode: `codeveto packets` and `codeveto verify` let a coding agent's own model do the AI step, with no API key or network.
- `codeveto mcp`, a stdio MCP server with `review`, `get_ai_packets` and `submit_ai_review` tools, bound to one repository and anchor at launch.
- `codeveto hook install|uninstall --pre-commit|--pre-push`, plus Claude Code and Codex recipes in the agents guide.
- GitHub Action (`spink-dev/codeveto`) for `pull_request_target`, `merge_group` and `push`, with a sticky summary comment, inline review comments, annotations and optional SARIF; `codeveto init github` writes a workflow pinned to the release commit.
- Forgejo support: `codeveto init forgejo` writes a hash-pinned workflow, and `codeveto publish forgejo` posts a commit status and one sticky comment.
- `codeveto publish github|forgejo` to publish a report from CI.

### Security

- Configuration is read only from the trust anchor; a change cannot apply its own `.codeveto.toml`, and weakening it is a blocking, non-waivable finding.
- Repository config can only tighten the policy or add specific path ignores; six non-waivable rules cannot be disabled or downgraded by it, and user config inside the reviewed repository is refused.
- Hardened Git intake: scrubbed environment, no repository config, hooks, attributes, filters or external diff drivers, hash-verified objects read through a private repository, and bounded sizes and time.
- Inline ignores apply only when trusted config enables them and the ignore is unchanged from the anchor; new ignores are reported as `proposed_ignores` and flagged.
- AI packets are redacted before sending and sensitive files are never sent; every AI finding must quote a changed line exactly or it is rejected.
- Every repository- or model-derived string is sanitized before terminal, workflow-command or Markdown output.
- JSON from the repository, the model, the forge or an MCP client is parsed strictly and refused past 512 levels of nesting, the same way on every Python version.
- Anything that could not be checked makes the review `incomplete` (exit 2) instead of clear.
