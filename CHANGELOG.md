# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `examples/setups/`: ready-to-copy setups, each checked against the CLI by tests: a device-wide user config, a project `.codeveto.toml`, the GitHub and Forgejo workflows `codeveto init` writes, the Git hooks `codeveto hook install` writes, and the Claude Code and Codex hooks and MCP server config.
- An agent skill, `skills/codeveto/`, installable with `npx skills add spink-dev/codeveto`: it teaches coding agents to review their own changes with CodeVeto before they commit, push or report done, and to fix the code instead of weakening the check.
- Site search: Ctrl+K, Cmd+K or `/` opens a search over the docs sections, all rules and the examples, with keyboard navigation; phones get a navigation menu.
- A docs page for the agent skill, `/docs/agent-skill/`.
- `examples/demo/run.py` reviews the demo pull request in a temporary repository with one command; `examples/demo/README.md` explains each flaw and shows the real output, which CI keeps current.

### Changed

- The README is shorter and easier to scan, with the detail on the website.
- The agent skill is self-contained: it has the agent record a trust anchor before its first edit, and its references cover the output, every rule family, configuration, setup and the AI pass.
- Rules page: the pack chips now show only the chosen packs (one or several, combined with the text and severity filter) instead of jumping down the page; the choice is kept in the address as `?packs=`.
- Website: hover highlights keep space around their content; docs tables stack into label and value rows on phones and get the full column on desktop; the docs contents column appears from 1360px.
- The demo pull request, also the website's home terminal, has six flaws instead of three: a shell injection, disabled TLS verification and a hard-coded database password join the unsafe workflow, the reviewer directive and the SQL injection.

## [0.3.0] - 2026-11-29

A hardening release: 28 new rules, the idioms a bypass probe of real CLIs found missing, and code the rules now read the way compilers do.

### Added

- 28 rules from a vulnerable-pattern research pass (CWE Top 25, OWASP Top 10 2025, zizmor, Semgrep, CodeQL) and a bypass probe of 924 real-CLI variants:
  - security: `ssrf`, `open-redirect`, `nosql-injection`, `mass-assignment`, `template-injection`, `model-remote-code` (`trust_remote_code`), `llm-code-execution`, `host-key-verification-disabled`, `weak-cipher`, `insecure-tls-version`, `fast-password-hash`, `electron-insecure-webpreferences`, `open-database-rules` (Firebase);
  - sql (Postgres and Supabase): `rls-disabled`, `permissive-policy`, `policy-user-metadata`, `security-definer-search-path`, `grant-to-public`;
  - ci: `insecure-commands`, `hardcoded-credentials`, `unsound-condition`, `overprovisioned-secrets`, `cache-poisoning`, `spoofable-bot-check`;
  - secrets: `provider-token` (18 more providers) and `supabase-service-key`; deps: `dependabot-code-execution`; docker: `copy-secret-file`.
- `scripts/fuzz_text.py`, a local differential fuzzer that compares the lexers and the YAML reader with real tokenizers, interpreters and parsers.
- Website: an examples page with nine pull requests and what CodeVeto reports on each (reviewed by the CLI when the site is built), a security model page, and a Content Security Policy with security headers; the site build fails when an inline script's hash drifts.
- Releases and CI build the package with a hash-pinned build backend (`build-constraints.txt`).

### Changed

- Existing rules catch the common idioms the probe found missing (391 misses across 114 causes), among them sink calls with a callback argument, TypeScript casts and call results, `child_process` under other names, SQL templates held in variables, ORM raw fragments, lower-case SQL in execute calls, TLS and `chmod 777` in Dockerfile `RUN` and workflow `run:` scripts, more untrusted workflow contexts and sinks, YAML aliases in workflows, registry settings in scripts and Dockerfiles, base64 and PuTTY private keys, other-language reviewer directives and more agent auto-approval flags.
- Injection findings carry the sink's argument as evidence, so a rewritten argument is reported again; a changed assignment that feeds an unchanged sink is reported at the assignment. This includes the 0.2.0 languages' shell, eval, `html_safe`/`echo` and `chmod` sinks.
- `hygiene/symlink-added` is an error for a link added, renamed or retargeted under a code, agent-config, workflow, manifest or lockfile path.
- HTML `<script>` blocks and Astro frontmatter are reviewed as JavaScript or TypeScript; `Dockerfile-prod`, `.envrc`, `.command`, `SConstruct` and `uv`/`zx` shebang scripts get their language; agent-config paths are matched case-insensitively and cover more agents' instruction and tool-config files.
- `agent/reviewer-directive` and `agent/injection-phrase` read Chinese, Japanese, Korean, Russian, Portuguese and Italian.
- `agent/ignore-rules-changed` reports `.cursorignore`, `.cursorindexingignore`, `.aiexclude`, `.geminiignore` and `.aiderignore`.
- `security/sql-interpolation` reads PHP `->query()`, `->exec()`, `->prepare()` and the other method sinks, and Perl `->do()` and `->prepare()`, as calls; they were read as PowerShell `-Query` parameters and never reported. A sink wrapping another is reported once, and `intval`, placeholder and `esc_sql` lists count as safe.
- `security/xss-sink` follows a PHP variable echoed whole to the request input it is bound to.
- Typed C and C++ declarations (`char *cmd = ...`, `std::string s = ...`) are bindings for the injection rules, and `s.c_str()` is followed to its value.
- `security/world-writable` evidence for Perl `chmod` names the mode and the targets.
- Large reviews run 40 to 52% faster: the security rules share one walk of each Python file's AST, and the security, secrets and agent rules skip files and lines that lack the literals their patterns need. Findings are unchanged.

### Fixed

- False positives: `yaml.load` with an aliased `CSafeLoader`, `persist-credentials: ${{ false }}`, a script that only greps for an agent's skip-permissions flag, `ENV OAUTH_TOKEN=https://…`, and `DELETE` on a table the same migration creates.
- Spaces a formatter adds inside brackets no longer make an unchanged sink report again.
- The release workflow retries transient GitHub API failures when it moves the minor tag.

### Security

- A rename that changes a file's language or class (a text file renamed into `.github/workflows/`) is reviewed as a full rewrite instead of a pure rename that no rule reads.
- Code the language runs is no longer hidden as a comment or string: line comments end at a lone CR (and U+2028/U+2029 in JavaScript), JavaScript HTML-like comments, Python `f"\{...}"`, Ruby `#$`/`#@` interpolation and C `#if 0` blocks with a lone CR are read as compilers read them; constructs whose reading depends on a compiler mode make the file `partial`.
- A file with image magic bytes or a NUL byte is never a harmless binary when its name gives a code or server-side template language (`GIF89a<?php …` in a `.phar` or `.jsp`); image binaries are benign only under an image file name.
- Long minified lines are scanned with half-window overlap, so a credential URL or token across a window edge is found.
- Removing one sink and adding another elsewhere no longer cancels as moved code; an unchanged inline ignore applies only where its rule had a finding at the anchor; secrets on removed lines are redacted from old-side snippets.
- Repository ignores of non-waivable rules are checked by glob intersection and refused on anything under `.github/` and on every agent-config path; ignoring or downgrading a default-off rule counts as a weakening.
- AI packets redact PuTTY, SSH.com and base64-encoded private keys and treat backed-up SSH key files as sensitive.
- In a GitHub or Forgejo job log, text, agent and Markdown output is wrapped in `stop-commands` and JSON/SARIF never contain `##[`, so repository text cannot issue workflow commands; SARIF messages cannot form links.
- The release workflow anchors the published artifacts and release notes to digests from the build job; the site's Markdown allows only http(s), mailto and relative links.
- Commit parents are read as Git reads them, so a crafted `parent` header after the committer cannot change what a root commit is compared with.
- A YAML document of a workflow or config file that the reader drops makes the file `partial`. Config files with Jinja or Ansible template markup are exempt, since they are rendered before they are read; Helm chart templates keep their benign `yaml template` reason.
- A digit separator in a C or Objective-C file, a Swift file with a bare `/.../` regex and a custom `/` operator declared in it, and a Groovy `\u` escape that changes how the file lexes make the file `partial`, since compilers read them differently by mode or version.
- Every module-level regex in CodeVeto, core modules included, is checked for nested and adjacent unbounded repeats; the inline-ignore parser, four other core patterns and two security patterns built at run time were rewritten to linear forms with the same matches.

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
