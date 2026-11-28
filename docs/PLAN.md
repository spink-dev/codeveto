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
- **hygiene**: `conflict-marker` E, `nul-in-source` E, `debug-artifact` E, `symlink-escapes-repo` E (absolute target or normalized target outside the repo), `symlink-added` W, `large-file` W, `blanket-suppression` W, `quality-gate-weakened` W (tsconfig `strict`/`noImplicitAny` off, new ruff `ignore`/`per-file-ignores`, eslint rules set to off, mypy `ignore_errors`), `generated-file-edited` W, `minified-file` W, `binary-file` N, `todo-added` N, `commented-out-code` N, `executable-bit` N.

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
