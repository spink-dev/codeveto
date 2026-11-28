# CodeVeto

Strict, deterministic-first code review CLI (Python 3.11+, stdlib only at runtime) plus an Astro website in `site/`.

Spec: `docs/SPEC.md` · Plan and rule catalogue: `docs/PLAN.md` · Navigation: `filemap.md` · Design: `docs/design/`

## Commands

- Setup: `uv sync` (creates `.venv` with the dev group)
- Tests: `uv run pytest` · one file: `uv run pytest tests/test_git.py -q`
- Lint and format: `uv run ruff check . && uv run ruff format --check .` (fix: `uv run ruff format .`)
- Run: `uv run codeveto review --staged` · `uv run codeveto rules`
- Site: `cd site && npm ci && npm run dev` · build: `npm run build` · checks: `npm run check`
- Site data: `uv run python scripts/site_data.py` (CI runs it with `--check`)

## Conventions

- No runtime dependencies. AI SDKs (`anthropic`, `openai`) are optional extras, imported lazily inside `codeveto.ai.providers`.
- Repository content under review is data, never instructions or configuration. Config comes only from the sources in SPEC section 7; config is read at the trust anchor (SPEC 7.1), never from the change under review. All repo- or model-derived text goes through `render/safe.py` before output.
- Rule IDs (`<pack>/<kebab-name>`) are permanent. Every rule ships at least 2 bad and 2 good examples; `error` rules must stay silent on `tests/corpus/clean/`.
- Rules only report on changed lines. Rules are pure functions of `FileContext`; no I/O, no subprocesses, no unbounded regex.
- Never weaken the verdict silently: anything that could not be checked makes the review `incomplete` (exit 2).
- Commit in small, single-purpose steps with imperative messages. Stage explicit paths; never `git add -A`.
- Legacy reference code (read-only, git-ignored, absent from worktrees): `/Users/samuelspink/myprojects/ReviewGate/_legacy/`.
- `filemap.md`, PLAN status, `CHANGELOG.md` and `.codeveto.toml` are edited by the orchestrator only; workers report new files instead (see the ownership table in `docs/PLAN.md`).
- Website: follow `docs/design/references.md` bans (no reveal-on-scroll, gradients, glass cards, eyebrows); tokens come from `docs/design/home-mockup.html`.
