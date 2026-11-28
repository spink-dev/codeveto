# File map

## Project
- `CLAUDE.md` — agent instructions: commands and conventions
- `README.md` — overview, install, quick start, CI and agent use, trust model, AI review, configuration
- `CONTRIBUTING.md` — development setup, checks, commit style, adding rules, site data, dogfood
- `SECURITY.md` — supported versions, private vulnerability reporting, scope, threat model summary
- `CHANGELOG.md` — Keep a Changelog; orchestrator-owned
- `RELEASING.md` — how to cut a release and the one-time PyPI, GitHub and Vercel setup
- `LICENSE` — MIT
- `.codeveto.toml` — this repository's own review policy (fixture-path ignores); orchestrator-owned
- `.editorconfig` — editor whitespace and indent settings
- `.gitignore` — Python, site, editor, local and agent-tooling ignores (`_legacy/` is ignored)
- `.gitattributes` — `* -text`: byte-exact checkouts on every platform (no CRLF conversion on Windows)
- `_legacy/` — previous ReviewGate code, read-only reference, not committed

## Examples
- `examples/demo/` — demo repository for the home terminal (manifest, base and head trees); its head is ignored by `.codeveto.toml`

## Docs
- `docs/SPEC.md` — product and architecture spec; read before structural changes
- `docs/PLAN.md` — task plan, ownership table, rule catalogue
- `docs/precision.md` — precision audits (0.1.0 and the 0.2.0 languages): method, corpora, per-rule and per-language numbers, triaged errors, partial rates, rule changes, performance, limitations
- `docs/design/home-mockup.html` — approved visual reference for the website (tokens, layout, copy)
- `docs/design/references.md` — distilled design rules (type, colour, motion, bans)
- `docs/agents.md` — pointer to the agent and hook recipes, now in `site/src/content/docs/local-and-agents.md`
- `docs/RULES-GUIDE.md` — how to write a rule: decorator fields, helpers, examples, precision checklist, performance limits

## Python package
- `action.yml` — composite GitHub Action: runs CodeVeto from its own pinned source, hashed AI SDK venv only when `ai` is set, review → publish → result
- `requirements-ai.txt` — hash-pinned AI SDKs for the action (kept in sync with the `ai` extra by a test)
- `pyproject.toml` — package metadata, hatchling build, extras, dev group, ruff and pytest config
- `uv.lock` — locked dependency resolution for uv
- `src/codeveto/__init__.py` — package docstring and `__version__`
- `src/codeveto/__main__.py` — `python -m codeveto`
- `src/codeveto/cli.py` — frozen SPEC 8 command surface; dispatches to `cli_<name>.run`, maps every error to exit 2
- `src/codeveto/cli_review.py` — `review` wiring: mode, anchor, config at anchor, intake with limits, engine watchdog, report, render, atomic `--output`
- `src/codeveto/cli_rules.py`, `src/codeveto/cli_explain.py` — `rules` and `explain` commands
- `src/codeveto/cli_mcp.py`, `src/codeveto/cli_hook.py` — `mcp` and `hook` commands
- `src/codeveto/cli_init.py`, `src/codeveto/cli_publish.py` — `init github|forgejo` (pinned templates, release-filled `ACTION_SHA`) and `publish github|forgejo`
- `src/codeveto/cli_packets.py`, `src/codeveto/cli_verify.py` — harness AI steps 1 and 2
- `src/codeveto/ai/` — AI layer (SPEC 9): `packets.py` (redacted packets, coverage gaps, IDs), `verify.py` (quote-checked findings, rejection enum), `runner.py` (budgets, concurrency, deadline), `policy.py` (report `ai` section, merge, blocking/required), `harness.py` (packets/verify as functions), `prompt.py`, `providers/` (Claude, OpenAI-compatible)
- `src/codeveto/publish/` — untrusted-report checks, urllib HTTP client (no redirects), event reader, diff parser, sticky comment and review (`github.py`), commit status (`forgejo.py`), action bootstrap and `prepare` (`action.py`)
- `src/codeveto/data/templates/` — workflows written by `init` (GitHub, Forgejo)
- `src/codeveto/integrations/` — `mcp.py` stdio MCP server (launch-bound repo, revision and anchor), `mcp_ai.py` adapter to the AI harness, `hooks.py` hook install/uninstall, `prepush.py` pre-push runner
- `src/codeveto/report.py` — JSON report v1 builder (deterministic mode, coverage helpers, schema loader)
- `src/codeveto/schema.py` — stdlib validator for the JSON Schema subset used under `data/`
- `src/codeveto/render/` — renderer registry (`__init__.py`), `safe.py` untrusted-text sanitizer (SPEC 8.1), `text.py`, `json.py`, `agent.py`, `sarif.py` (SARIF 2.1.0), `markdown.py` (PR summary), `github.py` (annotations)
- `src/codeveto/py.typed` — PEP 561 typed marker
- `src/codeveto/globs.py` — Git path globs (SPEC 5.4): compile_glob, Glob.match, match_any, GlobError; linear-time matching
- `src/codeveto/_globoverlap.py` — private: exact intersection of two path globs (with a fresh-wildcard mode) for the SPEC 6.3 protected-path check in `config.py`
- `src/codeveto/languages.py` — frozen language and file-class table: classify, language_of, shebang_language, test_regions
- `src/codeveto/lexers.py` — span lexers per language family: lex, StringSpan/CommentSpan/Interp/LexResult, LineIndex, mask
- `src/codeveto/statements.py` — logical statements: Statement, split (Python AST, bracket and continuation joining, truncation)
- `src/codeveto/yamlish.py` — bounded YAML-subset reader with line map: parse, errors, duplicates, unsupported, to_python
- `src/codeveto/yamltemplate.py` — Helm/Go-template YAML detection and the benign `yaml template` coverage reason (SPEC 14.6)
- `src/codeveto/jsonsafe.py` — `json.loads` with a 512-level nesting limit (linear pre-scan) for every untrusted JSON parse
- `src/codeveto/images.py` — image file extensions shared by engine coverage (benign image binaries) and `hygiene/binary-file`
- `src/codeveto/config.py` — trusted config layers, strict schema, repository-layer restrictions (catch-all and protected-path checks), merge, Policy implementation, `weakened()` (SPEC 7, 6.3)
- `src/codeveto/engine.py` — rule engine (SPEC 5.6): Policy/DefaultPolicy, selection, anchoring, introduced-only, long-line windows, budgets with interruption, ignores, redaction, fingerprints, cap, verdict
- `src/codeveto/redact.py` — secret redaction of snippets, messages, evidence and engine-emitted text
- `src/codeveto/embedded.py` — scripts that masking blanks (workflow `run:`, Dockerfile RUN) with language and exact line map
- `src/codeveto/anchor.py` — trust-anchor resolution (SPEC 7.1): explicit, remote-tracking upstream, origin-head, head, unborn; notes on local-ref anchors
- `src/codeveto/git.py` — hardened Git intake: range, commit and staged modes, isolation repo, object hash verification, safe ref resolution, limits, kinds and flags
- `src/codeveto/model.py` — frozen change model: Side, FileStatus, FileKind, Hunk, FileChange (+ `from_texts` difflib builder), Changeset; `git_lines`, `deletion_points`
- `src/codeveto/worktree.py` — worktree mode: private index copy, anchor-only ignore rules, descriptor-relative O_NOFOLLOW reads, private blobs and tree, staged-only content check, `ignored-locally` flag
- `src/codeveto/rules/__init__.py` — pack auto-discovery with rollback: `load_rules`, `pack_names`, `PackError`
- `src/codeveto/rules/<pack>.py` — rule packs, one file per pack (cross-language: agent, ci, config, deps, hygiene, secrets, security, sql, tests; languages: python, js, go, rust, shell, docker, java, kotlin, csharp and the other 0.2.0 packs); `rules/config.py` is the config-file pack, unrelated to `codeveto/config.py`
- `src/codeveto/rules/_jvm.py` — shared helpers for the java and kotlin packs (not a pack: modules starting with `_` are skipped by discovery)
- `src/codeveto/rules/examples/` — rule examples as data, `EXAMPLES` dict per pack keyed by rule ID; `load_examples`, `example_changeset`
- `src/codeveto/rules/base.py` — frozen rule API: Severity, Scope, Hit, RuleMeta, Rule, Registry/`@rule`, Change/Example/`bad`/`good`, FileContext, ChangeContext
- `src/codeveto/rules/_placeholders.py` — rule-free placeholder and randomness checks shared by the secrets and ci packs (a private module, not a pack)
- `src/codeveto/data/` — package data shipped in the wheel: `report-v1.schema.json`, `ai-wire.schema.json`, `prompts/system.md`, `templates/`
- `tests/test_cli_smoke.py` — CLI smoke tests
- `tests/test_release_notes.py` — release notes script tests
- `tests/test_globs.py`, `tests/test_languages.py`, `tests/test_lexers.py`, `tests/test_statements.py`, `tests/test_yamlish.py`, `tests/test_embedded.py`, `tests/test_jsonsafe.py`, `tests/test_lexers_cfamily.py` (+ golden `tests/data/lexers-cfamily/*.json`), `tests/test_lexers_script.py` (+ golden `tests/data/lexers_script/*.json`), `tests/test_statements_script.py`, `tests/test_yaml_templates.py` — text layer tests (random, adversarial and timing cases)
- `tests/test_globs.py`, `tests/test_languages.py`, `tests/test_lexers.py`, `tests/test_statements.py`, `tests/test_yamlish.py`, `tests/test_embedded.py`, `tests/test_jsonsafe.py`, `tests/test_lexers_cfamily.py` (+ golden `tests/data/lexers-cfamily/*.json`), `tests/test_lexers_script.py` (+ golden `tests/data/lexers_script/*.json`) — text layer tests (random, adversarial and timing cases)
- `tests/test_lexers_hardening.py`, `tests/test_yaml_coverage.py`, `tests/test_globoverlap.py` — lexer desyncs found by differential fuzzing; dropped YAML documents make workflow and config files partial (templated config exempt); glob intersection checked against `Glob.match`
- `tests/data/lexers/*.json` — golden lexer outputs, compared exactly on 3.11 and 3.14
- `tests/rules/test_file_context_text.py` — FileContext text helper tests
- `tests/test_anchor.py`, `tests/test_worktree.py` — anchor sources and notes; worktree change kinds, ignore matrix vs Git, special files, races, hostile config, limits, untouched index
- `tests/test_config.py` — config precedence, schema errors, every SPEC 7.2/6.3 may/may-not, anchor-only reading, in-repo user config refusal, `weakened()` table
- `tests/test_engine.py`, `tests/test_engine_review.py`, `tests/test_hit_severity.py`, `tests/test_redact.py`, `tests/test_image_flags.py` — engine behaviour, adversarial reproductions, per-hit severity, redaction, image magic flags
- `tests/test_engine_hardening.py` — engine hardening regressions: long-line window edges, moved-block pairing, unread code in binaries, image names, renames into another language or class, inline-ignore widening and anchor hits, redaction
- `tests/test_<module>_gaps.py` — coverage-gap tests for the core modules (git, worktree, anchor, config, globoverlap, engine, schema, cli_review, render, render_markdown, publish_action, publish_event, publish_forge, mcp, hooks, prepush, ai_packets): fail-closed paths no other test reached
- `tests/rules/test_<pack>.py` — per-pack edge-case tests (python, tests, …)
- `tests/rules/test_<pack>_hardening.py`, `tests/rules/test_security_inject.py`, `tests/rules/test_security_config.py`, `tests/rules/test_security_flow.py`, `tests/rules/test_sql_access.py` — phase G recall, false-positive and new-rule tests per pack, driven by the bypass probe
- `tests/rules/test_security_introduced.py` — introduced-only pairing of the security sinks in the 0.2.0 languages: a rewritten argument re-reports, a reformat does not, a changed binding reports at the binding
- `tests/rules/test_examples.py`, `tests/rules/test_corpus.py`, `tests/rules/test_reference_rules.py`, `tests/rules/test_regex_bounds.py` — example harness, corpus runner, reference rule edge cases, nested-quantifier check
- `tests/corpus/` — clean seed sets per language and defect cases per pack; manifest format in `tests/corpus/README.md` (excluded from pytest collection)
- `tests/reportdata.py` — fake registry, synthetic changeset and the SPEC example report for report and renderer tests
- `tests/test_report.py`, `tests/test_schema.py`, `tests/test_render_safe.py`, `tests/test_render_golden.py`, `tests/test_cli.py` — report, schema (cross-checked with jsonschema), sanitizer, golden renderers, CLI
- `tests/test_mcp.py`, `tests/test_hooks.py` — MCP conformance and stdio sessions; hook install rules, end-to-end hooks, pre-push records
- `tests/test_action.py` (+ `actionsim.py`), `tests/test_publish_*.py` (+ `fakeforge.py`, `publishdata.py`), `tests/test_render_forge.py`, `tests/test_init.py`, `tests/test_requirements_ai.py` — action simulation, publishing against a local fake forge, SARIF/Markdown/annotation renderers, init, AI requirements sync
- `tests/data/` — golden lexer outputs and the official SARIF 2.1.0 schema (provenance in its README)
- `tests/test_ai_*.py`, `tests/test_snapshot.py` (+ `aidata.py`, `fakesdk.py`, `data/ai/`) — AI layer tests with fake SDKs and recorded responses (no network)
- `tests/test_site_data.py` — site data determinism, rule coverage, no secrets on the website
- `tests/test_precision_smoke.py` — precision script smoke test (shape, determinism, zero errors on clean samples)
- `tests/gitrepo.py` — builds real fixture Git repos with isolated config, fixed identity and dates
- `tests/conftest.py` — `git_repo` and `make_git_repo` fixtures
- `tests/test_git.py` — Git intake tests: legacy protections, hostile repos and forged objects, statuses and kinds, limits, staged mode
- `tests/test_model.py` — model tests: Git line numbering, hunks, deletion points, invariants
- `tests/rules/test_base_api.py` — rule API tests: Hit, Severity, `@rule` validation, registry, example markers, FileContext helpers

## Scripts
- `scripts/precision.py` — precision measurement over real code (`added` trees or commit `history`), JSON/Markdown reports split per language, `summary`
- `scripts/bench.py` — rule timing per rule and pack, slowest calls, memory, budget events, synthetic worst cases (including the 0.2.0 languages)
- `scripts/fuzz_text.py` — local differential fuzzer: lexers against real tokenizers and interpreters, yamlish against a real YAML parser; oracles optional, never run in CI
- `scripts/site_data.py` — generates `site/src/data/demo.json`, `rules.json` and `rules-<pack>.json` from the real CLI over `examples/demo/`; size guard and orphan check (`--check` in CI)
- `scripts/release_notes.py` — validates a release tag against `__version__` and extracts its CHANGELOG section

## CI
- `.github/workflows/ci.yml` — lint, test matrix (3.11–3.15, macOS, Windows; failures as annotations and in the job summary) and site build/check; actions pinned by SHA
- `.github/workflows/codeveto.yml` — dogfood gate: the base revision's own action under `pull_request_target`
- `.github/workflows/release.yml` — tag-driven release: build, test, PyPI trusted publishing (env `pypi`), GitHub release, minor-tag move, site redeploy; dispatch is a dry run

## Website (`site/`)
- `site/` — Astro website (own package.json, Node 24 via `.nvmrc`); run instructions in `site/README.md`
- `site/astro.config.ts` — Astro config: static output, React integration, Tailwind vite plugin, site URL
- `site/vercel.json` — Vercel build settings (npm ci, npm run build, dist)
- `site/src/config.ts` — REPO slug, SITE_URL (https://codeveto.x47.dev), GitHub and PyPI URLs
- `site/src/styles/global.css` — Tailwind import, `@theme` tokens, light/dark colours, base styles
- `site/src/layouts/Base.astro` — document shell: meta, canonical, OG, font preload, pre-paint theme script, nav, footer
- `site/src/components/` — shared components: Nav, Footer, ThemeToggle, Brand, Button, CodeBlock (copy), InstallTabs, Snippet, InlineText, Placeholder
- `site/src/components/home/` — home page sections (Hero, Terminal, RulesSection, TrustSection, WhereSection, AiSection, Cta, ArrowLink)
- `site/src/components/motion/` — vendored React Bits `SplitText` (hero headline rise) and `TextType` (typed terminal command), restyled
- `site/src/components/home/TerminalPlayback.tsx` — hero terminal island: one-time playback, lazy Lottie veto stamp
- `site/src/assets/lottie/veto-stamp.json` — hand-authored veto-mark stamp animation
- `site/src/scripts/smooth-scroll.ts` — Lenis smooth scroll on the home page only
- `site/src/data/demo.json`, `site/src/data/rules.json` (totals, packs), `site/src/data/rules-<pack>.json` (one per pack: its rules and examples) — generated by `scripts/site_data.py`; do not edit by hand
- `site/src/data/rules.ts` — typed rule data: joins the per-pack files in pack order, with file-set, pack and ID checks
- `site/src/components/rules/` — rules page parts (ExampleDiff, RuleItem, RuleFilter)
- `site/src/data/home.ts` — home page content and the `TerminalDemo` shape (terminal data replaced by generated `demo.json` in D1)
- `site/src/lib/highlight.ts` — build-time YAML/shell token colouring for snippets
- `site/src/lib/releases.ts` — build-time GitHub Releases fetch, tag-to-commit resolution, strict or fixture fallback (env vars in `site/README.md`)
- `site/src/lib/releases-core.mjs` (+ `.d.mts`) — pure release normalisation, GitHub-latest assembly, refresh decision, size/date formatting; shared by build and browser
- `site/src/lib/markdown.ts` — markdown-it renderer for release notes (no raw HTML, rel on external links, heading shift)
- `site/src/lib/markdown-core.mjs` (+ `.d.mts`) — shared markdown-it setup for release notes and docs: raw HTML off, link targets limited to http(s), mailto and relative URLs
- `site/src/data/releases.fixture.json` — fake v0.0.0 release in GitHub API shape for CI and offline builds
- `site/src/components/releases/` — download page ReleasePanel island (client:idle refresh), CopyDigest, release-panel.css
- `site/tests/releases-core.test.mjs` — `npm run test:releases` (node --test) for releases-core
- `site/tests/markdown-core.test.mjs` — link-target tests for markdown-core (part of `npm run test:releases`)
- `site/src/scripts/tabs.ts` — accessible ARIA tabs with roving focus and optional localStorage memory
- `site/src/pages/` — routes: index, 404, docs/, rules/, download/, changelog/ (download and changelog read GitHub Releases; rules from generated data; docs from the content collection)
- `site/src/content/docs/*.md` — documentation pages (the source of `/docs/`; collection schema in `site/src/content.config.ts`)
- `site/src/layouts/Docs.astro`, `site/src/components/docs/DocsNav.astro`, `site/src/styles/docs.css` — docs layout: section nav, on-page outline, previous/next
- `site/src/lib/docs.ts`, `site/src/lib/docs-markdown.ts` — docs order and groups; Markdown renderer (anchors, code blocks, notes, tables)
- `site/src/scripts/copy.ts` — shared copy-button behaviour
- `site/scripts/check-links.mjs` — internal link check over `dist/`, run after every build
- `site/public/favicon.svg` — veto mark favicon
