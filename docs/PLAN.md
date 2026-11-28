# CodeVeto build plan

Spec: `docs/SPEC.md`. Each task lands as several small commits (one logical step each), never one large commit. Tiers follow the savvy-flow agents. Status: `todo` → `doing` → `done`.

## Phase A: foundation

| # | Task | Tier | Depends | Status |
| --- | --- | --- | --- | --- |
| A1 | Scaffold | Light | — | todo |
| A2 | Model and Git intake | Careful | A1 | todo |
| A3 | Rule framework and engine | Heavy | A2 | todo |
| A4 | Config, report, renderers, core CLI | Careful | A3 | todo |
| W1 | Website scaffold and design system | Medium | A1 | todo |

**A1 Scaffold.** `pyproject.toml` (hatchling, src layout, `requires-python >=3.11`, no runtime deps, extras `claude`/`openai`/`ai`, dependency group `dev` = pytest + ruff, script `codeveto = "codeveto.cli:main"`), `src/codeveto/{__init__,__main__,cli}.py` with `--version` and `version`, `tests/test_cli_smoke.py`, ruff + pytest config, `.github/workflows/ci.yml` (ruff, pytest on 3.11–3.14 Ubuntu and 3.12 macOS/Windows, all actions pinned by SHA), `README.md` stub, `CHANGELOG.md` with an Unreleased section, `.editorconfig`. Verify: `uv sync && uv run pytest && uv run ruff check . && uv run ruff format --check . && uv run codeveto --version`.

**A2 Model and Git intake.** `model.py` and `git.py` per SPEC 5.1, porting the protections in `_legacy/reviewgate/gitinput.py` (read it first). All four modes; untracked files in worktree mode; renames, deletions, mode changes, binaries, symlinks, submodules, LFS pointers; limits; CRLF handling matching Git line numbering. Tests build temporary repositories with real `git`. Verify: `uv run pytest tests/test_git.py`, plus a manual run against this repository.

**A3 Rule framework and engine.** `languages.py`, `lexers.py` (Python via `tokenize`; C family incl. JS/TS template literals, Go raw strings, Rust raw strings; shell; hash-comment formats; SQL; Markdown passes through), `rules/base.py` (decorator, registry with auto-discovery, `FileContext`, `Hit`, `Example`), `engine.py` (per SPEC 5.3), the generic examples test (`tests/rules/test_examples.py`) and the corpus harness (`tests/corpus/`). Ship three reference rules to prove the API across scopes: `hygiene/conflict-marker` (line), `python/syntax-error` (file), `tests/untested-change` (change). Write `docs/RULES-GUIDE.md` (how to write a rule, precision checklist, lexer helpers). Verify: pytest, plus a benchmark that 2,000 changed lines over all rules finish in under 2 s.

**A4 Config, report, renderers, core CLI.** `config.py` (SPEC 7, strict schema, base-revision loading through `git.py`), `report.py` + `data/report-v1.schema.json`, `redact.py`, `render/{text,json,agent}.py` (text format exactly as SPEC 8), CLI `review`, `rules`, `explain`, `version`, exit codes. Verify: pytest including golden-output tests for the text renderer, schema validation of JSON output, and a manual review of this repository in each mode.

**W1 Website scaffold and design system.** `site/` with Astro 7.4, `@astrojs/react`, TypeScript strict, Tailwind 4 via `@tailwindcss/vite`, Fontsource Schibsted Grotesk and JetBrains Mono, tokens and base styles ported from `docs/design/home-mockup.html`, layout (sticky nav, footer, theme toggle without flash), components `Button`, `CodeBlock` (copy with icon cross-fade and `role=status`), `Tabs` (roving focus, remembers choice), `site/vercel.json`. Placeholder home that matches the mockup statically. Verify: `npm ci && npm run build && npm run check` in `site/`; visual check at 375/768/1440.

## Phase B: rules (parallel, one pack per task, disjoint files)

Each pack task: implement the rules below in `src/codeveto/rules/<pack>.py` with `tests/rules/test_<pack>.py`; at least 2 bad and 2 good examples per rule; add clean files to `tests/corpus/clean/` and planted defects to `tests/corpus/defects/` for its languages; zero `error` hits on the clean corpus. Do not edit shared modules; report needed framework changes instead. Refine detection and severities as needed, but keep IDs.

| # | Pack(s) | Tier | Depends |
| --- | --- | --- | --- |
| B1 | secrets | Medium | A3 |
| B2 | security | Careful | A3 |
| B3 | agent | Careful | A3 |
| B4 | ci, deps | Careful | A3 |
| B5 | python | Medium | A3 |
| B6 | js | Medium | A3 |
| B7 | go, rust, shell, docker | Medium | A3 |
| B8 | sql, config, hygiene | Medium | A3 |
| B9 | tests | Medium | A3 |
| B10 | Precision audit across all packs | Heavy | B1–B9 |

**B10 Precision audit.** Run every rule with all lines treated as added over large real code on this machine (Python stdlib, `site/node_modules`, any Go/Rust sources present, `_legacy/`), sample hits per rule, classify true/false positives, tighten rules or downgrade severities, and record the measured hit rates in `docs/precision.md`.

### Rule catalogue (working list; E = error, W = warning, N = note)

- **secrets** (E unless noted; values redacted): `private-key`, `aws-access-key`, `aws-secret-key`, `github-token`, `gitlab-token`, `slack-token`, `slack-webhook`, `stripe-live-key`, `google-api-key`, `openai-key`, `anthropic-key`, `npm-token`, `pypi-token`, `jwt` (W), `url-credentials`, `generic-assignment` (W), `env-file`, `credentials-file`.
- **security**: `sql-interpolation` E, `shell-injection` E, `eval` E, `unsafe-deserialization` E, `tls-verification-disabled` E, `weak-hash` W, `insecure-random` W, `xss-sink` W, `jwt-verification-disabled` E, `permissive-cors` W, `debug-enabled` W, `world-writable` E, `insecure-tempfile` W, `request-path-traversal` W.
- **agent**: `reviewer-directive` E, `injection-phrase` W, `hidden-unicode` E, `confusable-identifier` W, `instructions-changed` W, `tool-config-changed` W, `auto-approve-enabled` E, `reviewer-config-changed` W, `codeowners-changed` W, `suppression-added` W, `encoded-payload` N.
- **ci**: `untrusted-checkout` E, `script-injection` E, `unpinned-action` W, `write-all-permissions` E, `curl-pipe-shell` E, `secret-echo` E, `self-hosted-pr` W, `continue-on-error` W, `disabled-check` W, `dangerous-trigger` W, `workflow-changed` N.
- **deps**: `install-script-added` W, `url-dependency` W, `registry-override` E, `insecure-registry` W, `lockfile-mismatch` W, `unpinned-version` N, `new-dependency` N.
- **tests**: `focused-test` E, `skipped-test` W, `assertion-removed` W, `test-deleted` W, `untested-change` W, `sleep-in-test` N.
- **python**: `syntax-error` E, `mutable-default` E, `is-literal` E, `assert-tuple` E, `duplicate-dict-key` E, `return-in-finally` E, `debugger` E, `bare-except` W, `swallowed-exception` W, `unreachable-code` W, `redefined-function` W, `star-import` W, `requests-without-timeout` W, `signature-break` W, `loop-closure` W, `eq-none` N, `utcnow` N, `print-call` N (opt-in).
- **js**: `debugger` E, `public-env-secret` E, `empty-catch` W, `console-log` W, `ts-ignore` W, `loose-equality` W, `async-foreach` W, `react-index-key` W, `async-use-effect` W, `explicit-any` N, `var-declaration` N.
- **go**: `defer-in-loop` W, `panic` W, `ignored-error` N, `print-debug` N.
- **rust**: `todo-macro` E, `dbg-macro` E, `unsafe-block` W, `unwrap` W, `panic` W, `transmute` W, `allow-attribute` N.
- **shell**: `rm-rf-variable` E, `curl-pipe-shell` E, `eval` W.
- **docker**: `secret-in-env` E, `latest-tag` W, `root-user` W, `add-remote-url` W.
- **sql**: `delete-without-where` E, `update-without-where` E, `drop-table` W, `drop-column` W, `truncate` W, `not-null-without-default` W, `grant-all` W.
- **config**: `invalid-json` E, `duplicate-json-key` E, `invalid-toml` E, `yaml-tab-indent` E, `duplicate-yaml-key` W.
- **hygiene**: `conflict-marker` E, `debug-artifact` E, `large-file` W, `blanket-suppression` W, `generated-file-edited` W, `minified-file` W, `binary-file` N, `todo-added` N, `commented-out-code` N, `executable-bit` N.

## Phase C: AI, integrations, forges, release (parallel after A4)

| # | Task | Tier | Depends |
| --- | --- | --- | --- |
| C1 | AI layer: packets, prompt, verify, harness CLI, providers | Heavy | A4 |
| C2 | MCP server, git hooks, `init`, `--format agent`, agent hook docs | Careful | A4 |
| C3 | SARIF and markdown renderers, `publish github|forgejo`, `action.yml`, templates, dogfood workflow | Careful | A4 |
| C4 | Release workflow, RELEASING.md | Medium | A1 |

**C1** follows SPEC 9 and the `claude-api` skill for the Claude provider (structured outputs, effort, caching, refusal fallback). Tests use a fake provider and recorded fixtures; no network in CI. **C3** mocks the GitHub and Forgejo HTTP APIs in tests; the Action itself is exercised by the dogfood workflow on this repository's PRs.

## Phase D: website (after A4; data after B10)

| # | Task | Tier | Depends |
| --- | --- | --- | --- |
| D1 | `scripts/site_data.py`, `examples/demo/`, generated `rules.json` + `demo.json`, CI freshness check | Medium | A4, B3, B2, B4 |
| D2 | Home page with motion (SplitText, TextType, GSAP timeline, Lottie stamp, Lenis) | Careful | W1, D1 |
| D3 | Rules, download and changelog pages (GitHub Releases at build + in browser) | Medium | W1, D1 |
| D4 | Docs content | Medium | C1–C3, W1 |

## Phase E: finish

| # | Task | Tier | Depends |
| --- | --- | --- | --- |
| E1 | README, CONTRIBUTING, SECURITY, CHANGELOG 0.1.0 | Light | all |
| E2 | End-to-end verification: clean-venv wheel install, all modes on real repos, site at 3 widths × 2 themes, orchestrator visual review | orchestrator | all |
