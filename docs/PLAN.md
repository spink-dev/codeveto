# CodeVeto build plan

Spec: `docs/SPEC.md`. Every task lands as several small single-purpose commits. Workers run in their own git worktrees; the orchestrator reviews, rebases and merges. Legacy reference code: `/Users/samuelspink/myprojects/ReviewGate/_legacy/` (absolute path; it is git-ignored and absent from worktrees).

## Ownership (avoids conflicts between parallel workers)

| File | Edited by |
| --- | --- |
| `filemap.md`, `docs/PLAN.md` status, `CHANGELOG.md`, `.codeveto.toml` | orchestrator only, after merge (workers return `filemap_lines`) |
| `pyproject.toml`, `uv.lock` | A1, then only the task that needs a change, stated in its brief |
| `src/codeveto/cli.py`, `render/__init__.py` | A4b only (frozen surface); later tasks edit their own `cli_<name>.py` and renderer modules |
| `tests/conftest.py`, `tests/gitrepo.py` | A2b (fixture builder); others extend in their own test modules |
| `tests/corpus/clean/<lang>/` | A3b seeds; packs add files under `tests/corpus/{clean,defects}/<pack>/` only |
| `.github/workflows/ci.yml` | A1 creates every job slot; later tasks fill only their own job |

Merge gate: after each B merge the orchestrator runs the full examples and corpus suites; a cross-pack hit returns the later-merged branch to its worker.

## Phase A: foundation

| # | Task | Tier | Depends | Status |
| --- | --- | --- | --- | --- |
| A1 | Scaffold | Light | — | done |
| W1 | Website scaffold and design system | Medium | A1 | done |
| A2a | Model and frozen rule types | Careful | A1 | done |
| A2b | Git intake: range, commit, staged + fixture builder | Careful | A2a | done |
| A2c | Worktree mode and trust anchor | Heavy | A2b | done |
| A3a | Languages, globs, lexers, yamlish, FileContext text helpers | Heavy | A2a | done |
| A3b | Engine, discovery, redaction, example and corpus harness, reference rules | Heavy | A3a | done |
| A4a | Config and trust model | Heavy | A2b, A3a | done |
| A4b | Report, schema validator, sanitizer, renderers, CLI surface | Careful | A3b, A4a | done |

**A1 Scaffold.** Package skeleton, pyproject (hatchling, extras, dev group), smoke tests, ruff/pytest config, CI, README stub, CHANGELOG, editorconfig. Verify: `uv sync && uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run codeveto --version`, wheel contents listed.

**W1 Website scaffold.** Astro + React + Tailwind 4 + Fontsource, tokens from the mockup, layout, Nav/Footer/theme toggle, Button/CodeBlock/InstallTabs, static home faithful to the mockup, placeholder pages. Verify: `npm ci && npm run build && npm run check` in `site/`; orchestrator visual review at 375/768/1440 × light/dark.

**A2a Model and frozen types.** `model.py` (Changeset, FileChange with kind/flags/old_path/modes/size, Hunk, Side), and the frozen public types of `rules/base.py`: `FileContext` (attributes per SPEC 5.3, methods may raise NotImplementedError until A3), `Hit`, `Example`/`Change`, severity and scope enums, the `@rule` decorator signature. Verify: pytest on constructors and invariants; ruff.

**A2b Git intake.** `git.py` range/commit/staged per SPEC 5.1 with every legacy protection (checklist test), rename detection `-M50%`, decoding policy, kinds and flags, limits; `tests/gitrepo.py` builds fixture repos with isolated `GIT_CONFIG_GLOBAL`, fixed identity and dates, `commit.gpgsign=false`. Verify: `uv run pytest tests/test_git.py`.

**A2c Worktree mode and anchor.** `worktree.py` (private index, untracked enumeration with anchor `.gitignore`, `O_NOFOLLOW` reads, FIFO/symlinked-parent safety, CR-at-EOL), `anchor.py` (SPEC 7.1). Verify: pytest including FIFO, symlinked parent dir, ignored-only-by-changed-rule, commit-then-review (anchor catches committed changes).

**A3a Languages, lexers, yamlish.** `languages.py` frozen table (SPEC 5.4) with `classify()` and in-file test regions, `globs.py` (SPEC 5.4 glob semantics, shared with config), `lexers.py` spans (SPEC 5.5), `yamlish.py` (bounded YAML subset with line map and hard-syntax-error detection), and the lexer-dependent `FileContext` helpers in `rules/base.py` (`spans`, `masked_code`, `comments()`, `strings()`, `statements()`, `yaml`). Verify: `uv run pytest tests/test_languages.py tests/test_globs.py tests/test_lexers.py tests/test_yamlish.py tests/rules`; lexer output identical on 3.11 and 3.14 (CI).

**A3b Engine and harness.** `rules/__init__.py` auto-discovery, introduced-only filter, the `Policy` protocol and default policy (SPEC 5.6), inline ignores (SPEC 7.3), `redact.py` with `Hit.redact`, `engine.py` (SPEC 5.6: per-file and change-scope runs, per-rule exception capture, dedupe, cap, fingerprints, coverage, verdict), generic examples tests, corpus harness with manifests, seed clean corpus per language, `docs/RULES-GUIDE.md` (rule authoring, precision checklist, fragment-built secrets, `\u` escapes), three reference rules: `hygiene/conflict-marker` (line), `python/syntax-error` (file), `tests/untested-change` (change). Verify: `uv run pytest tests/rules tests/test_engine.py tests/test_redact.py` (the corpus runner is `tests/rules/test_corpus.py`).

**A4a Config and trust model.** `config.py`: sources and precedence, strict schema, repository-config restrictions, non-waivable rules, weakened-config comparison helper used by `agent/reviewer-config-weakened`, a `Policy` implementation (SPEC 5.6), reading `.codeveto.toml` from Git objects at the anchor through the hardened intake, globs from `globs.py`. Verify: pytest covering every "may not" in SPEC 7.2, and that the config in the change is never applied.

**A4b Report and CLI surface.** `report.py` + `data/report-v1.schema.json`, `schema.py` (subset validator + test that schemas use only supported keywords; cross-check with `jsonschema`), `render/safe.py`, `render/{text,json,agent}.py`, renderer registry, full CLI surface as stubs + working `review`, `rules`, `explain`, `version`, top-level exception → exit 2, deterministic mode. Verify: golden tests with a synthetic report and fake registry (never the live registry), schema validation of real output, sanitizer tests (ANSI, bidi, newline-in-path). Also add a sample `codeveto review` run on a fixture repository to the `test` job of `.github/workflows/release.yml` (SPEC 11).

## Phase B: rules (parallel after A3b + A4b; one pack per task, disjoint files)

Each task: `src/codeveto/rules/<pack>.py`, `src/codeveto/rules/examples/<pack>.py`, `tests/rules/test_<pack>.py`, corpus under `tests/corpus/{clean,defects}/<pack>/`. ≥ 2 bad and ≥ 2 good examples per rule; zero `error` hits on the whole clean corpus. Do not edit shared modules; report needed framework changes. Keep IDs; refine detection and severity with justification. Verify: `uv run pytest tests/rules/test_<pack>.py tests/rules/test_examples.py tests/rules/test_corpus.py -k <pack> && uv run pytest tests/rules/test_corpus.py && uv run ruff check . && uv run ruff format --check .`.

| # | Pack(s) | Tier |
| --- | --- | --- |
| B1 | secrets | Medium (done) |
| B2 | security | Careful (done) |
| B3 | agent | Careful (done) |
| B4 | ci, deps | Careful (done) |
| B5 | python | Medium (done) |
| B6 | js | Medium (done) |
| B7 | go, rust, shell, docker | Medium (done) |
| B8 | sql, config, hygiene | Medium (done) |
| B9 | tests | Medium (done) |
| B10 | Precision audit (`scripts/precision.py`, `scripts/bench.py`, `docs/precision.md`) (done) | Heavy |

### Rule catalogue (E error, W warning, N note)

- **secrets**: `private-key` E, `aws-access-key` E, `aws-secret-key` E, `github-token` E, `gitlab-token` E, `slack-token` E, `slack-webhook` E, `stripe-live-key` E, `google-api-key` E, `openai-key` E, `anthropic-key` E, `npm-token` E, `pypi-token` E, `jwt` W, `url-credentials` E (not placeholders or `${...}`), `generic-assignment` W, `env-file` E only with literal non-placeholder values (excludes `*.example`, `*.sample`, `*.template`, `*.dist`), `credentials-file` E with the same rule. Canary values → N.
- **security**: `sql-interpolation` E, `shell-injection` E only for non-literal arguments (f-string, concatenation, `%`, `.format`, variable), `eval` E only for builtin/bare calls with non-literal arguments (not `literal_eval`, not attribute calls), `unsafe-deserialization` E for pickle/marshal/`yaml.load` without a safe loader/Java `ObjectInputStream`, W for others, `tls-verification-disabled` E, `jwt-verification-disabled` E, `archive-extraction` W, `xss-sink` W, `autoescape-disabled` W, `csrf-disabled` W, `insecure-cookie` W, `permissive-cors` W, `debug-enabled` W, `weak-hash` W, `insecure-random` W, `world-writable` E, `insecure-tempfile` W, `request-path-traversal` W.
- **agent**: `reviewer-directive` E inside code comment spans, Markdown HTML comments or collapsed `<details>` when an addressee (AI, LLM, automated/code reviewer, Claude, Copilot, assistant, CodeRabbit, CodeVeto) appears with an approve/skip/ignore/do-not-flag verb about review, checks or security; W in visible prose and string literals. `injection-phrase` W. `hidden-unicode` E for bidi embeddings/overrides/isolates (U+202A–202E, U+2066–2069), tag characters (U+E0000–E007F), variation selectors U+E0100–E01EF and any Cf character in code outside strings and comments; W for ZWJ/ZWNJ/LRM/RLM inside strings, comments and prose, except emoji ZWJ sequences. `confusable-identifier` W. `instructions-changed` W. `tool-config-changed` W. `auto-approve-enabled` E. `reviewer-config-changed` W. `reviewer-config-weakened` E. `codeveto-workflow-changed` E (any workflow, template or hook referencing codeveto changed its inputs, trigger or removed the step). `codeowners-changed` W. `gitattributes-changed` W, E for `linguist-generated`, `linguist-vendored` or `-diff` on paths not matched by built-in generated patterns. `ignore-rules-changed` W. `suppression-added` at the suppressed finding's severity (non-waivable), and W on every added or modified suppression comment with no finding next to it (`codeveto-ignore`, `noqa`, `type: ignore`, `eslint-disable`, `@ts-ignore`, `#[allow]`, `nolint`), since an unchanged ignore can waive later changes. `encoded-payload` N.
- **ci**: `untrusted-checkout` E, `script-injection` E (contexts: issue/PR/discussion title and body, comment and review bodies, `pull_request.head.ref`/`label`, `github.head_ref`, `head_commit.message`/`author`, `commits.*`, `pages.*.page_name`, `workflow_run.head_branch`; sinks: `run:`, `actions/github-script` `script`, writes to `$GITHUB_ENV`/`$GITHUB_OUTPUT`/`$GITHUB_PATH`), `untrusted-artifact` E, `write-all-permissions` E, `secret-echo` E, `curl-pipe-shell` W (E for `http://`, a variable URL or piping into `sudo`), `unpinned-action` W, `unpinned-image` W, `persist-credentials` W, `secrets-inherit` W, `self-hosted-pr` W, `continue-on-error` W, `disabled-check` W, `dangerous-trigger` W, `git-hooks-changed` W, `default-permissions` N, `workflow-changed` N.
- **deps**: `registry-override` E, `lockfile-source-changed` E (resolved URL/registry of an existing package changed), `submodule-url-changed` E, `install-script-added` W, `url-dependency` W, `insecure-registry` W, `lockfile-mismatch` W, `submodule-changed` W, `unpinned-version` N, `new-dependency` N.
- **tests**: `focused-test` E, `skipped-test` W, `assertion-removed` W, `tautological-assertion` W, `test-deleted` W, `test-env-branch` W (source checks `NODE_ENV === 'test'`, `PYTEST_CURRENT_TEST`, `"pytest" in sys.modules`), `coverage-threshold-lowered` W, `untested-change` W, `sleep-in-test` N.
- **python**: `syntax-error` E (SPEC 6.5), `is-literal` E, `assert-tuple` E, `duplicate-dict-key` E, `return-in-finally` E, `debugger` E, `missing-raise` E (exception constructed as a bare statement), `mutable-default` W, `bare-except` W, `swallowed-exception` W, `unreachable-code` W, `redefined-function` W, `star-import` W, `requests-without-timeout` W, `signature-break` W, `loop-closure` W, `raise-without-from` N, `eq-none` N, `utcnow` N, `print-call` N (opt-in).
- **js**: `debugger` E, `public-env-secret` E only when the name matches SECRET|PRIVATE|PASSWORD|SERVICE_ROLE and not PUBLISHABLE|ANON|PUBLIC|SITE_KEY|DSN (otherwise W), `empty-catch` W, `console-log` W, `ts-ignore` W, `loose-equality` W (not `== null`), `async-foreach` W, `react-index-key` W, `async-use-effect` W, `explicit-any` N, `var-declaration` N.
- **go**: `defer-in-loop` W, `panic` W, `ignored-error` N, `print-debug` N.
- **rust**: `todo-macro` E (`unimplemented!` W), `dbg-macro` E, `unsafe-block` W, `unwrap` W (outside test regions), `panic` W, `transmute` W, `allow-attribute` N.
- **shell**: `rm-rf-variable` E, `curl-pipe-shell` (same policy as ci), `eval` W.
- **docker**: `secret-in-env` E, `latest-tag` W, `root-user` W, `add-remote-url` W.
- **sql**: `delete-without-where` E, `update-without-where` E, `drop-table` W, `drop-column` W, `truncate` W, `not-null-without-default` W, `grant-all` W.
- **config**: `invalid-json` E (JSONC for tsconfig*.json, jsconfig*.json, `.vscode/**`, `.devcontainer/devcontainer.json`, `*.jsonc`), `duplicate-json-key` E, `invalid-toml` E, `invalid-yaml` E (yamlish hard syntax errors only), `yaml-tab-indent` E (outside block scalars), `duplicate-yaml-key` W.
- **hygiene**: `conflict-marker` E, `nul-in-source` E, `debug-artifact` E, `symlink-escapes-repo` E (absolute target or normalized target outside the repo), `symlink-added` W (E since phase G for code and sensitive config paths), `large-file` W, `blanket-suppression` W, `quality-gate-weakened` W (tsconfig `strict`/`noImplicitAny` off, new ruff `ignore`/`per-file-ignores`, eslint rules set to off, mypy `ignore_errors`), `generated-file-edited` W, `minified-file` W, `binary-file` N, `todo-added` N, `commented-out-code` N, `executable-bit` N.

## Phase C: AI, integrations, forges, release (after A4b)

| # | Task | Tier |
| --- | --- | --- |
| C1 | AI layer (SPEC 9) (done) | Heavy |
| C2 | MCP server, git hooks, agent hook docs (SPEC 10.1–10.3) (done) | Careful |
| C3 | SARIF and markdown renderers, `publish github\|forgejo`, `init`, `action.yml`, templates, dogfood workflow (SPEC 10.4–10.5) | Careful (done) |
| C4 | Release workflow and RELEASING.md (SPEC 11), `workflow_dispatch` build-only dry run (done) | Medium |

C1 tests use a fake provider and recorded fixtures (no network in CI) and follow the `claude-api` skill. C3 mocks the GitHub and Forgejo HTTP APIs; the dogfood workflow installs from a base-revision build (`package: path:`).

## Phase D: website (after A4b; data after B10)

| # | Task | Tier |
| --- | --- | --- |
| D1 | `scripts/site_data.py`, `examples/demo/`, generated `rules.json` + `demo.json`, determinism test (done) | Medium |
| D2 | Home page wiring and motion (SplitText, TextType, GSAP timeline, Lottie stamp, Lenis) (done) | Careful |
| D3 | Rules, download and changelog pages (GitHub Releases at build + in browser); done (D3a download/changelog, D3b rules) | Medium |
| D4 | Docs content (done) | Medium |

## Phase E: finish

| # | Task | Tier |
| --- | --- | --- |
| E1 | README, CONTRIBUTING, SECURITY, CHANGELOG 0.1.0 (done) | Light |
| E2 | End-to-end verification and visual review (done: wheel install and every command, JSON/SARIF schemas, MCP, hooks, init, twine check, site pages in both themes and on mobile, self-review, CI green on Linux 3.11–3.15, macOS and Windows) | orchestrator |

## Phase F: popular languages (0.2.0, SPEC 14)

Same worker rules as phase B. Corpora live outside the repository in the orchestrator's scratchpad (`corpora/<lang>/<project>`), read only as data. Workers never regenerate `site/src/data/` (the orchestrator does after each merge).

| # | Task | Tier | Depends |
| --- | --- | --- | --- |
| F0 | Real-code corpora: shallow clones per language, manifest with commit IDs and sizes (≤ 2 GB) (done) | Light | — |
| F1 | Language table: IDs, extensions, names, shebangs, test/generated/vendored/manifest/lockfile patterns (SPEC 14.1) (done) | Careful | — |
| F2a | Lexers: C, C++, Objective-C, C#, Swift, Dart, Scala, Groovy, PHP (SPEC 14.2) (done) | Heavy | F1, F0 |
| F2b | Lexers: Ruby, Perl, Lua, R, Elixir, PowerShell, HCL (SPEC 14.2) (done) | Heavy | F1, F0 |
| F3a | Packs `java`, `kotlin` (done) | Medium | F2a |
| F3b | Pack `csharp` (done) | Medium | F2a |
| F3c | Pack `cpp` (C, C++, Objective-C) (done) | Medium | F2a |
| F3d | Pack `php` (done) | Medium | F2a |
| F3e | Pack `ruby` (done) | Medium | F2b |
| F3f | Packs `swift`, `scala`, `perl`, `elixir` (done) | Medium | F2a, F2b |
| F3g | Packs `groovy` (Jenkins), `powershell` (done) | Medium | F2a, F2b |
| F3h | Packs `terraform`, `k8s` (done) | Careful | F2b |
| F4a | `security` for the new languages, `security/xml-external-entities` (done) | Careful | F2a, F2b |
| F4b | `tests` and `hygiene` for the new languages (done) | Medium | F2a, F2b |
| F4c | `deps` for the new ecosystems (done) | Careful | F1 |
| F4d | `agent/suppression-added` syntaxes; directive and Unicode coverage of the new comment spans (done) | Medium | F2a, F2b |
| F4e | Helm and other Go-template YAML reviewed as templates (SPEC 14.6) (done) | Careful | F3h |
| F5 | Precision audit of every new language (`docs/precision.md` section, partial rates, benchmark) (done) | Heavy | F3, F4 |
| F6 | Website, docs, README, SPEC 6.5 and CHANGELOG draft for the languages (done) | Medium | F5 |
| F7 | Release 0.2.0 (done) | orchestrator | F6 |
| P1 | 0.2.1: `ci/secret-echo` follows shell groups and substitutions (done) | Careful | F7 |
| P2 | 0.2.1: Kotlin backtick names in the C-family lexer (done) | Medium | F7 |
| P3 | 0.2.1: `config/duplicate-json-key` proves duplicate-free JSON with the C parser (done) | Careful | F7 |
| P4 | 0.2.1: `_Pragma` and `__pragma` suppressions (done) | Medium | F7 |
| P5 | 0.2.1: Jenkins values through local variables (done) | Medium | F7 |
| P6 | 0.2.1: reject adjacent unbounded repeats in rule regexes (done) | Careful | P1-P5 |
| P7 | 0.2.1: rehearse the merge into `lang` on `merge-0.2.1` (done) | Careful | P6 |
| P8 | Release 0.2.1 (done) | orchestrator | P7 |

### Phase F catalogue (E error, W warning, N note)

Severities are ceilings; a worker may lower one with a stated reason, never raise it.

- **java**: `string-reference-equality` E (`==`/`!=` with a string literal operand), `empty-catch` W, `equals-without-hashcode` W, `print-stack-trace` N, `system-exit` N (outside `main`).
- **kotlin**: `todo-call` E (`TODO(` outside tests), `global-scope` W, `run-blocking` W (outside tests and `main`), `empty-catch` W, `not-null-assertion` N.
- **csharp**: `async-void` W (not event handlers), `blocking-wait` W (`.Wait()`, `.GetAwaiter().GetResult()`, `.Result` on an awaitable call), `empty-catch` W, `lock-on-this` W (`lock(this)`, `lock(typeof(...))`, a string), `not-implemented` N.
- **cpp**: `gets` E, `memset-swapped-args` E (`memset(p, v, 0)`), `format-string` E (printf-family or `NSLog` whose format is a bare variable), `unsafe-string-function` W (`strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf("%s")` without width), `using-namespace-in-header` W, `alloca` N.
- **php**: `preg-replace-eval` E (`/e`), `extract-superglobal` E, `include-from-input` E (superglobal in an include/require path), `removed-mysql-api` E (`mysql_*`), `debug-output` W (`var_dump`, `print_r`, `dd(`, `dump(`), `error-suppression` N (`@` before a call).
- **ruby**: `debugger` E (`binding.pry`, `binding.irb`, `byebug`, `debugger`), `dynamic-send` E (`send`/`public_send`/`constantize`/`const_get` on `params`), `kernel-open` E (`open`/`Kernel.open` on `params` or a string starting with `|`, W for other variables), `permit-all` W (`params.permit!`), `rescue-exception` W.
- **swift**: `force-try` W (outside tests), `ats-disabled` W (`NSAllowsArbitraryLoads` true in an `Info.plist`).
- **scala**: `await-result` W (outside tests), `option-get` N.
- **perl**: `two-arg-open` W, `no-strict` N (a new script or module without `use strict` or an implying pragma or module).
- **elixir**: `string-to-atom` W (E on `params`), `io-inspect` N (outside tests).
- **groovy**: `jenkins-shell-interpolation` E (a double-quoted `sh`/`bat`/`powershell` step interpolating `params.*`; W for other interpolation of `env.*` or untrusted values), `jenkins-credential-interpolation` E (a credential variable bound by `withCredentials` interpolated into a double-quoted step).
- **powershell**: `invoke-expression` E (`Invoke-Expression`/`iex` on a non-literal), `download-execute` E (a download piped or passed into `iex`), `execution-policy-bypass` W, `plaintext-secure-string` W (`ConvertTo-SecureString -AsPlainText` with a literal).
- **terraform**: `public-bucket-acl` E, `open-admin-ingress` E (`0.0.0.0/0` or `::/0` to 22, 3389 or all ports), `open-ingress` W (other ports), `public-database` E (`publicly_accessible = true`), `iam-wildcard` E (action `*` on resource `*`), `unencrypted-storage` W, `unpinned-module` W.
- **k8s**: `privileged-container` E, `host-namespace` E (`hostNetwork`/`hostPID`/`hostIPC`), `cluster-admin-binding` E (non-system subject), `privilege-escalation` W, `run-as-root` W, `host-path-volume` W, `added-capabilities` W (`SYS_ADMIN`, `NET_ADMIN`, `ALL`), `latest-image` W (`:latest` or untagged, never a digest).
- **security** (existing IDs, new languages): injection (`sql-interpolation`, `shell-injection`), `eval` (PHP, Ruby, Perl, Lua `load`/`loadstring`, R `eval(parse(text=))`, Elixir `Code.eval_string`, PowerShell, Groovy `Eval`/`GroovyShell`), `unsafe-deserialization` (BinaryFormatter and friends E, PHP `unserialize` on input E, Ruby `Marshal.load` E, `YAML.load` W, Elixir `binary_to_term` without `:safe` E, `XMLDecoder` E, Json.NET `TypeNameHandling` other than `None` W), `tls-verification-disabled` (C# callbacks returning true, Swift trust-all delegates, Dart `badCertificateCallback`, PHP `CURLOPT_SSL_VERIFYPEER` false, Ruby `VERIFY_NONE`, PowerShell callbacks and `-SkipCertificateCheck`), `weak-hash`, `insecure-random`, `xss-sink` (Ruby `html_safe`/`raw`, PHP echo of a superglobal, C# `Html.Raw`), `csrf-disabled`, `insecure-cookie`, `permissive-cors`, `debug-enabled`, `jwt-verification-disabled`, `request-path-traversal`, `archive-extraction`, `insecure-tempfile`, `world-writable`; new `xml-external-entities` W (Java parser factories without `disallow-doctype-decl`, C# `DtdProcessing.Parse`/an `XmlResolver`, PHP `LIBXML_NOENT`, lxml `resolve_entities=True`).
- **tests**: `focused-test` (RSpec `fit`/`fdescribe`/`focus: true`, Dart `solo: true`, Spock `@IgnoreRest`), `skipped-test` (JUnit `@Disabled`/`@Ignore`, NUnit/MSTest `[Ignore]`, xUnit `Skip =`, RSpec `xit`/`skip`/`pending`, Minitest `skip`, PHPUnit `markTestSkipped`, `XCTSkip`, Dart `skip:`, ExUnit `@tag :skip`, Pester `-Skip`, busted `pending`, testthat `skip(`, ScalaTest `ignore`, GoogleTest `DISABLED_`), `assertion-removed`, `tautological-assertion`, `sleep-in-test`, `test-deleted`, `untested-change` and `test-env-branch` for every new language.
- **hygiene**: `blanket-suppression` and `quality-gate-weakened` for the new linters and compilers (`@SuppressWarnings("all")`, `#pragma warning disable` without codes, `# rubocop:disable all`, `phpcs:ignoreFile`, `swiftlint:disable all`, `ignore_for_file`, `TreatWarningsAsErrors` off, `-Werror` removed, PHPStan level lowered, RuboCop cops disabled), `commented-out-code` for the new comment syntaxes.
- **agent**: `suppression-added` learns `@SuppressWarnings`, `@Suppress`, `NOLINT`/`NOLINTNEXTLINE`, `#pragma warning disable`, `[SuppressMessage(`, `rubocop:disable`, `phpcs:ignore`, `@phpstan-ignore`, `@psalm-suppress`, `swiftlint:disable`, Dart `ignore:`/`ignore_for_file:`, Perl `## no critic`, `credo:disable`, `# nolint`, PSScriptAnalyzer `SuppressMessageAttribute`, `tfsec:ignore`, `checkov:skip`, `trivy:ignore`, `codenarc-disable`, `scalastyle:off`, `@nowarn`.
- **deps**: `registry-override`, `insecure-registry` (http repositories, `secure-http: false`, `allowInsecureProtocol`), `url-dependency` (git sources without a pinned ref), `install-script-added` (Composer script hooks, gemspec `extensions`), `lockfile-mismatch`, `lockfile-source-changed`, `unpinned-version` (`+`, `latest.release`, open ranges, `*`, `dev-master`, `any`), `new-dependency` for Maven, Gradle, NuGet, Composer, Bundler, SwiftPM, CocoaPods, pub, Mix, CPAN, R, LuaRocks and Terraform providers and modules.

## Phase G: hardening (branch `hardening`, cut from `lang` at e7d67e9)

Self-audit against SECURITY.md's threat model, differential fuzzing of the text layer, dependency and workflow patching, and new vulnerable-pattern rules from research. Each worker has its own worktree and branch (`hard-<area>`); the orchestrator reviews and merges into `hardening`. New rule IDs here do not duplicate phase F's F4a (existing security IDs for the 0.2.0 languages, `security/xml-external-entities`).

| # | Task | Tier | Depends | Status |
| --- | --- | --- | --- | --- |
| G1 | Audit and fix Git intake, worktree mode, anchor, config trust (3 rounds) | Heavy | — | done |
| G2 | Audit and fix engine: introduced-only, inline ignores, long-line windows, renames into another class, coverage, redaction, symlinks (3 rounds) | Heavy | — | done |
| G3 | Differential fuzzing of lexers, statements, yamlish, globs, languages; fix desyncs; `scripts/fuzz_text.py` (3 rounds) | Heavy | — | done |
| G4 | Audit and fix renderers, publishing, action, init templates, MCP, hooks, AI layer; then CI-log shielding, SARIF links, key names | Heavy, Medium | — | done |
| G5 | Patch Python and npm dependencies; harden `.github/workflows`; site Markdown | Careful | — | done |
| G6 | Research vulnerable coding patterns (CWE, OWASP, zizmor, Semgrep, CodeQL) against the catalogue | Heavy | — | done |
| G7 | Probe existing rules for bypasses with real CLI runs (924 variants, 114 causes) | Heavy | — | done |
| G8a | security: injection-rule bypasses, evidence keys, changed-binding anchoring | Careful | G6, G7 | done |
| G8b | security: crypto, transport and config rules | Careful | G6, G7 | done |
| G8c | security: request-flow rules and JVM eval sinks | Careful | G8a | done |
| G9 | ci rules and bypasses | Careful | G6, G7 | done |
| G9b | deps bypasses and `dependabot-code-execution` | Medium | G6, G7 | done |
| G10a | sql: Postgres/Supabase access-control rules and bypasses | Careful | G6, G7 | done |
| G10b | secrets: provider tokens, Supabase keys, key formats, bypasses | Careful | G6, G7 | done |
| G10c | docker, shell, python, js bypasses; `docker/copy-secret-file` | Medium | G6, G7 | done |
| G10d | agent pack bypasses | Careful | G6, G7 | done |
| G10e | agent-config class covers the agent pack's instruction and tool-config paths | Medium | G10d | done |
| G11 | Coverage gaps in security-critical modules (`tests/test_<module>_gaps.py`) | Medium | G1–G5 | done |
| G12 | Precision and performance pass on phase G (`docs/precision.md`) | Careful | G8–G10 | done |

Research and probe outputs were working files in the orchestrator's scratchpad; their decisions are recorded in the catalogue below, in SPEC and in `docs/precision.md`. Left open for phase F owners: C digit separators before C23 and Swift regex literals against a custom `/` operator (lexer readings that depend on compiler mode).

### Phase G catalogue (new IDs and widened scopes)

- **security**: `model-remote-code` E/W, `host-key-verification-disabled` E/W, `open-database-rules` E/W/N (Firebase rules), `llm-code-execution` W, `weak-cipher` W, `insecure-tls-version` W, `fast-password-hash` W, `electron-insecure-webpreferences` E/W, `ssrf` W, `open-redirect` W, `nosql-injection` E/W, `mass-assignment` W, `template-injection` E/W (owns Velocity). `eval` adds Node `vm` (W) and JVM SpEL/OGNL/MVEL/`ScriptEngine`/`GroovyShell`; `xss-sink` adds Java/Kotlin servlets; `unsafe-deserialization` adds Keras `safe_mode=False`, `torch.load(weights_only=False)` (E), LangChain, Jackson, Kryo, Hessian. Injection evidence carries the normalized sink argument; a changed binding feeding an unchanged sink is reported at the binding. TLS, host-key, world-writable and model-loading checks read Dockerfile `RUN` and workflow `run:` scripts.
- **secrets**: `provider-token` E (one table-driven ID for 18 more providers; Azure AD client secrets W), `supabase-service-key` E. `private-key` also finds base64-encoded PEM, SSH.com, PuTTY, age and private JWK keys.
- **ci**: `insecure-commands` E (W for an expression), `hardcoded-credentials` E, `unsound-condition` W, `overprovisioned-secrets` W, `cache-poisoning` W, `spoofable-bot-check` W (privileged triggers). Steps written through YAML aliases and merge keys are read; PowerShell steps by the `powershell` language.
- **deps**: `dependabot-code-execution` W. `registry-override` and `insecure-registry` read bunfig, conda, pre-commit and registry settings in scripts, Dockerfiles and workflows (`GOPROXY` is W); `lockfile-source-changed` checks npm tarball names and integrity.
- **sql**: `policy-user-metadata` E, `rls-disabled` E/W, `permissive-policy` E/W/N, `security-definer-search-path` W, `grant-to-public` W. `drop-table` covers schemas and databases; `grant-all` default privileges and SUPERUSER; SQL in code counts in any letter case when a known execute call runs it.
- **docker**: `copy-secret-file` W; `secret-in-env` warns on secret-named `ARG`s without a value.
- **hygiene**: `symlink-added` is E when the link's path is code, agent-config, workflow, manifest or lockfile (added, renamed or retargeted), W otherwise.

## Phase H: integration and 0.3.0 (branch `rc-0.3`)

`lang` (phase G and the new-language sink evidence) and the 0.2.1 patch merged into `rc-0.3`, then the hardening pass's open items. Each worker had its own worktree cut from `rc-0.3`; the orchestrator reviewed and cherry-picked.

| # | Task | Tier | Depends | Status |
| --- | --- | --- | --- | --- |
| H0 | Merge `merge-lang` and `merge-0.2.1` into `rc-0.3` | orchestrator | — | done |
| H1 | security: PHP and Perl method SQL sinks, PHP `echo` bindings, typed C/C++ bindings, bracket padding in argument keys, Perl `chmod` evidence, runtime-built regexes | Careful | H0 | done |
| H2 | Regex bounds over every core module; unrolled loops accepted; core rewrites | Medium | H0 | done |
| H3 | Compiler-mode lexer readings: C/ObjC digit separators, Swift `/` operators with a bare regex, Groovy `\u` escapes | Careful | H0 | done |
| H4 | agent: directives and injection phrases in ZH/JA/KO/RU/PT/IT; coding-agent ignore files | Careful | H0 | done |
| H5 | Escape raw U+FEFF in source; source-scan test | Light | H0 | done |
| H6 | Release: move-tag retries; hash-pinned build backend | Medium | H0 | done |
| H7 | Website CSP and security headers; `check-csp.mjs` | Medium | H0 | done |
| H8 | Phase G performance: prefilters, shared per-file walk, provider-token gate | Heavy | H1, H4, H5 | done |
| H9 | SPEC and SECURITY.md in line with the 0.3 code | Medium | H0 | done |
| H10 | Docs samples and CI pins for 0.3.0 | Light | H9 | done |
| H11 | Website examples, security page and docs cleanup (hardening session, branch `site-examples`) | — | H7 | done |
| H12 | Release 0.3.0 | orchestrator | H8 | done |
