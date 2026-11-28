# Contributing to CodeVeto

Thanks for helping. This page covers the development setup, the checks every change must
pass, the commit style, and how rules and the website data are added and regenerated.
The design is in [docs/SPEC.md](docs/SPEC.md); read the parts your change touches first.

## Setup

- Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). `uv sync` creates `.venv`
  with the dev dependencies. CodeVeto itself has no runtime dependencies; keep it that
  way. The AI SDKs (`anthropic`, `openai`) are optional extras, imported lazily inside
  `codeveto.ai.providers`.
- Node 24 (see `site/.nvmrc`) for the website in `site/`, built with Astro.

```sh
uv sync
cd site && npm ci
```

## Checks

Run these before you open a pull request; CI runs the same ones.

```sh
uv run pytest                                          # all tests
uv run pytest tests/test_git.py -q                     # one file
uv run ruff check . && uv run ruff format --check .    # lint and format (fix: uv run ruff format .)
uv run codeveto review --staged                        # review your own staged change
```

The website:

```sh
cd site
npm run dev      # local server
npm run build    # production build
npm run check    # astro check (types and diagnostics)
```

## Commits

- Small, single-purpose commits, each of which passes the checks on its own.
- Imperative subject lines that say what the commit does, for example
  `Report an empty catch left by a deleted block body`.
- Stage explicit paths (`git add src/codeveto/rules/js.py tests/rules/test_js.py`), never
  `git add -A` or `git add .`, so nothing unintended lands in a commit.

## Adding or changing a rule

Read [docs/RULES-GUIDE.md](docs/RULES-GUIDE.md) first: it covers the rule API, which
helper to use, scopes, the introduced-only filter, per-hit severity, examples and the
precision checklist. In short:

- Rule IDs are `<pack>/<kebab-name>` and permanent once released. A rule lives in
  `src/codeveto/rules/<pack>.py` and is discovered automatically.
- Rules are pure functions of their `FileContext`: no I/O, no subprocesses, no unbounded
  regular expressions. They report only on changed lines.
- Every rule ships at least two bad and two good examples in
  `src/codeveto/rules/examples/<pack>.py`. Write secrets and hidden Unicode from fragments
  and `\u` escapes, never literally.
- Add realistic look-alikes that must stay quiet to `tests/corpus/clean/<pack>/`, and
  defect cases with their exact expected findings to `tests/corpus/defects/<pack>/<case>/`
  (format in `tests/corpus/README.md`).
- The precision bar: an `error` rule must produce zero findings on the whole clean corpus,
  and should be something a reviewer would block a merge on every time. Anything less
  certain is a `warning`; visibility-only rules are `note`.

```sh
uv run pytest tests/rules/test_<pack>.py tests/rules/test_examples.py tests/rules/test_corpus.py -k <pack>
uv run pytest tests/rules/test_corpus.py
```

## Website data

The rules page and the home page terminal read `site/src/data/rules.json` (totals and
packs), one `site/src/data/rules-<pack>.json` per pack (its rules and examples) and
`site/src/data/demo.json`; the examples page reads `site/src/data/examples.json`. All are
generated from the real CLI, the demo repository in `examples/demo/` and the example pull
requests in `tests/corpus/site-examples/` (see its README); never edit them by hand.
Generation fails when an example is not vetoed or misses a rule its manifest expects.
After changing a rule's metadata or examples, an example case, or the text output,
regenerate and commit them:

```sh
uv run python scripts/site_data.py
```

CI runs `uv run python scripts/site_data.py --check` and fails if the committed files are
out of date, if a `rules-*.json` file belongs to no pack, or if a generated file grows past
three quarters of the size CodeVeto's own review reads.

## The repository reviews itself

Every pull request to this repository is reviewed by CodeVeto, by the workflow in
`.github/workflows/codeveto.yml`. It runs on `pull_request_target` and uses the action as
it is on the base branch (`uses: ./` on the base checkout), so a pull request cannot change
the gate it is judged by. Expect `codeveto / review` to report on your change like on any
other.

The policy is [.codeveto.toml](.codeveto.toml), read from the base revision. It ignores
every rule only in paths that hold deliberate defects: the test corpus, the website demo
head, the rule examples and the generated site data. Changes to that file, to workflows
or to agent configuration are flagged by the `agent/` rules and need a maintainer's
attention, so keep them in their own pull request with the reason.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
