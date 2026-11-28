---
title: How rules work
description: What a rule reports and where, from changed lines and severities to file classes, languages and packs, and how to propose a new rule.
section: Reference
order: 4
---

## Rules report on changed lines

A rule is a pure function of one changed file (or of the whole change, for a few change-level rules). It reads Git objects as data and never runs anything. CodeVeto runs every enabled rule that applies to a file's language and class, and keeps only findings on lines the change added or modified. A line inside a modified hunk counts as changed. A finding about removed code (a deleted test, a removed assertion) is anchored on the old side, or at the place the deletion happened. A file-level finding (a file added, deleted, renamed or made executable) may have no line.

The full catalogue, with every rule's rationale, hint and examples, is on [the rules page](/rules/). From the command line:

```sh
codeveto rules                  # every rule: ID, severity, title
codeveto rules --pack python    # one pack
codeveto explain python/print-call
```

## Only what the change introduced

Line rules also run on the old side of each hunk. A new-side finding is dropped when the same rule found the same evidence on the old side of that hunk, or anywhere in the file for moved code. So reformatting, renaming on a line and moving a block do not report debt that was already there. `codeveto explain` shows whether a rule uses this filter (`Introduced-only filter: on`).

## Severities

| Severity | Means | Blocks |
| --- | --- | --- |
| `error` | High confidence and high impact. An error rule must report nothing on CodeVeto's corpus of clean code. | Yes, by default. |
| `warning` | Likely a problem, or a policy change a person should look at. | With `fail_on = "warning"` or `--strict`. |
| `note` | Visibility only. | Only with `fail_on = "note"`. |

A rule's catalogue severity is its maximum. A single hit may carry a lower severity for a weaker case: `ci/curl-pipe-shell` reports piping a literal `https://` download into a shell as a warning, and an `http://` or variable URL as an error. Configuration can lower a rule's severity, and the effective severity is the lower of the two, so a hit never exceeds what you configured.

## Scopes

| Scope | Sees | Example |
| --- | --- | --- |
| `line` | One file, findings on its changed lines | `security/sql-interpolation` |
| `file` | One file as a whole | `hygiene/large-file` |
| `change` | Every file of the change together | `tests/untested-change` |

## File classes

Every changed file gets a language (`python`, `javascript`, `typescript`, `go`, `rust`, `java`, `kotlin`, `shell`, `dockerfile`, `sql`, `c`, `cpp`, `objc`, `csharp`, `scala`, `groovy`, `swift`, `dart`, `php`, `ruby`, `perl`, `lua`, `r`, `elixir`, `powershell`, `hcl`, `yaml`, `json`, `jsonc`, `toml`, `markdown` or `text`; see [Languages](#languages)) and exactly one class, chosen in this order:

| Class | Detected by | Rules it skips |
| --- | --- | --- |
| `agent-config` | Instruction and settings files of coding agents and editors, such as `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/**`, `.cursorrules`, `.cursor/**`, `.claude/**`, `.codex/**`, `.mcp.json`, `.vscode/settings.json`, `.devcontainer/**` and `.envrc`, matched whatever their case | none |
| `workflow` | `.github/workflows/*.y*ml`, `.forgejo/workflows/*.y*ml`, `.gitea/workflows/*.y*ml`, `action.y*ml` | none |
| `lockfile` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock` | none |
| `manifest` | `package.json`, `pyproject.toml`, `requirements*.txt`, `Pipfile`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json` | none |
| `generated`, `vendored`, `minified` | `vendor/`, `third_party/`, `node_modules/`, `dist/`, `*.min.js`, `*_pb2.py`, `*.pb.go`, plus [`[classes]`](/docs/configuration/#classes) in trusted config | hygiene and language bug-pattern rules |
| `test` | `test_*.py`, `*_test.py`, `conftest.py`, `tests/`, `test/`, `*_test.go`, `*.test.*`, `*.spec.*`, `__tests__/`, `src/test/` | style and language bug-pattern rules that opt in |
| `docs` | `*.md`, `*.rst`, `*.txt`, `docs/` | language bug-pattern rules |
| `source` | code languages otherwise | none |
| `config` | YAML, JSON, JSONC and TOML otherwise | none |
| `text` | everything else | none |

The patterns above are examples. Each ecosystem adds its own conventions: `*Test.java`, `*Tests.cs`, `*_spec.rb` and `t/*.t` are tests, `Carthage/Checkouts/`, `.build/`, `.terraform/` and `*.g.dart` are generated or vendored, `pom.xml`, `build.gradle`, `*.csproj` and `mix.exs` are manifests, and `gradle.lockfile`, `Package.resolved` and `mix.lock` are lockfiles.

The `secrets`, `security`, `agent`, `ci` and `deps` packs run on every text file whatever its class. In-file markers such as `@generated` or `DO NOT EDIT`, and `.gitattributes`, never change a class: adding such a marker raises `hygiene/generated-file-edited`, and every rule still runs. `.vue`, `.svelte` and `.html` files take the language of their `<script>` block, and `.astro` files are read as TypeScript.

## Languages

| Language | Detected by | Language pack | Also |
| --- | --- | --- | --- |
| Python | `.py`, `.pyi`, `.pyw`, `SConstruct`, `python` and `uv run --script` shebangs | `python` | `security`, `sql` |
| JavaScript, TypeScript | `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, `node` and `zx` shebangs | `js` | `security`, `sql` |
| Java | `.java` | `java` | `security`, `sql` |
| Kotlin | `.kt`, `.kts` | `kotlin` | `security`, `sql` |
| Scala | `.scala`, `.sc`, `.sbt` | `scala` | `security` |
| Groovy, Gradle, Jenkins | `.groovy`, `.gradle`, `Jenkinsfile` | `groovy` | `security` |
| C# | `.cs`, `.csx` | `csharp` | `security` |
| C, C++, Objective-C | `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.m`, `.mm` | `cpp` | `security` |
| Go | `.go` | `go` | `security`, `sql` |
| Rust | `.rs` | `rust` | `sql` |
| Swift | `.swift` | `swift` | `security` |
| PHP | `.php`, `.phtml` | `php` | `security` |
| Ruby | `.rb`, `.rake`, `.gemspec`, `Gemfile`, `Rakefile`, `Podfile` | `ruby` | `security` |
| Perl | `.pl`, `.pm`, `.t`, `cpanfile` | `perl` | `security` |
| Elixir | `.ex`, `.exs` | `elixir` | `security` |
| PowerShell | `.ps1`, `.psm1`, `.psd1` | `powershell` | `security` |
| Dart, Lua, R | `.dart`; `.lua`, `.rockspec`; `.r`, `.R` | none | `security` |
| Shell | `.sh`, `.bash`, `.zsh`, `.bats`, `.command`, `.envrc`, shell shebangs | `shell` | `security` |
| SQL | `.sql` | `sql` | |
| Dockerfile | `Dockerfile`, `Containerfile`, variants such as `Dockerfile.prod`, `*.dockerfile` | `docker` | `shell` |
| Terraform | `.tf`, `.tfvars`, `.hcl` | `terraform` | |
| Kubernetes | YAML documents with a top-level `apiVersion` and `kind` | `k8s` | `config` |
| YAML, JSON, TOML | `.yml`, `.yaml`, `.json`, `.jsonc`, `.toml` | `config` | `ci` for workflows |

The `secrets`, `agent`, `deps`, `tests` and `hygiene` packs run on every language where their rules apply. A Helm chart template (a YAML file under a `templates` directory that holds `{{ ... }}` actions) is not read as YAML: the `config` YAML rules and `k8s` skip it, every text rule still runs, and its coverage is `partial` without making the review `incomplete`.

## Packs

| Pack | Covers |
| --- | --- |
| `secrets` | Credentials by provider format, private keys, credential files, `.env` files with real values, URL credentials, high-entropy assignments. Values are always redacted; known dummy values are downgraded to notes. |
| `security` | Injection and unsafe calls across languages: SQL, NoSQL, shell, eval, templates, deserialization, XML external entities, SSRF, open redirects, mass assignment, TLS and SSH verification, weak ciphers and TLS versions, archive extraction, XSS sinks, CSRF, cookies, JWT, CORS, debug mode, weak and fast password hashes, insecure randomness, permissions, model and agent code execution, Electron settings, open Firebase rules. |
| `agent` | Instructions aimed at AI reviewers, injection phrases, hidden Unicode, confusable identifiers, agent instruction and tool settings, auto-approval, CodeVeto config and gate changes, `CODEOWNERS`, `.gitattributes`, ignore rules, added suppressions. |
| `ci` | GitHub Actions and Forgejo workflows: untrusted checkout, script injection, cache poisoning, spoofable bot checks, always-true conditions, unpinned actions and images, permissions, persisted and hard-coded credentials, inherited and overexposed secrets, untrusted artifacts, re-enabled workflow commands, `curl \| sh`, secret echo, disabled checks. |
| `deps` | Install scripts, Git and URL dependencies, registry overrides, lockfile source changes, manifest and lockfile mismatch, submodules, unpinned versions, new dependencies, Dependabot code execution. |
| `tests` | Focused and skipped tests, removed or tautological assertions, deleted tests, test-environment branches in source, lowered coverage thresholds, source changed without tests. |
| `python` | Python bug patterns. |
| `js` | JavaScript, TypeScript, JSX and TSX bug patterns. |
| `java` | Java bug patterns. |
| `kotlin` | Kotlin bug patterns, including coroutines. |
| `scala` | Scala bug patterns. |
| `groovy` | Shell and credential interpolation in Jenkins pipelines, and Groovy bug patterns. |
| `csharp` | C# bug patterns: async, locking and exception handling. |
| `cpp` | C, C++ and Objective-C: unsafe C library calls, format strings and header hygiene. |
| `go` | Go bug patterns. |
| `rust` | Rust bug patterns. |
| `swift` | Swift bug patterns and App Transport Security settings. |
| `php` | Code execution, superglobal misuse, removed APIs and debug output in PHP. |
| `ruby` | Debuggers, dynamic dispatch on request data and other Ruby bug patterns. |
| `perl` | Perl bug patterns. |
| `elixir` | Atom exhaustion and debug output in Elixir. |
| `powershell` | `Invoke-Expression`, download-and-run, execution policy bypasses and plain-text secrets. |
| `shell` | Shell script bug patterns. |
| `sql` | Destructive and risky SQL statements, in `.sql` files and in code, and row-level security gaps: disabled RLS, permissive policies, grants to everyone, `SECURITY DEFINER` without a pinned `search_path`. |
| `docker` | Risky Dockerfile and Containerfile instructions, including credential files copied into the image. |
| `terraform` | Public buckets and databases, open admin ports, wildcard IAM, unencrypted storage and unpinned modules. |
| `k8s` | Kubernetes manifests: privileged containers, host namespaces and paths, root users, added capabilities, `cluster-admin` bindings and unpinned images. |
| `config` | JSON, JSONC, TOML and YAML syntax and duplicate keys. |
| `hygiene` | Conflict markers, NUL bytes in source, debug artifacts, large and binary files, symlinks, TODOs, blanket suppressions, weakened lint and type gates, generated and minified edits, the executable bit. |

`codeveto rules` prints every rule and the current count, and [the rule catalogue](/rules/) shows each one with examples. Rule IDs (`<pack>/<name>`) are permanent.

Every rule but one is on by default: `python/print-call` is off until you list it in `[rules] enable`. The rules that protect the review itself are [non-waivable](/docs/trust-model/#non-waivable-rules).

## Turning rules down

- Disable or downgrade a rule in `[rules]`: see [Configuration](/docs/configuration/#rules).
- Ignore rules for specific paths with `[[ignore]]`.
- Waive one finding with an [inline ignore](/docs/configuration/#inline-ignores), when the person running the review allows them.

Each of these, made in a change, is reported to the reviewers of that change.

## Proposing a rule

New rules are welcome when they are precise. Read [the rule writing guide](https://github.com/spink-dev/codeveto/blob/main/docs/RULES-GUIDE.md) first. In short:

- a rule lives in its pack's module and is found automatically;
- it is a pure function: no I/O, no subprocesses, bounded regular expressions on single lines or bounded statements;
- it ships at least two bad and two good examples, which the test suite runs;
- an `error` rule must report nothing on the clean corpus and on every good example of every pack. When in doubt, ship a `warning`.

Open an issue or a pull request on [GitHub](https://github.com/spink-dev/codeveto) with the rule's ID, what it catches, why it is high confidence, and its examples.
