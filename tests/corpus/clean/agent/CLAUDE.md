# Storefront

Python 3.12 service with a React admin UI.

## Commands

- Tests: `uv run pytest`
- Lint: `uv run ruff check .`
- Admin UI: `cd admin && npm run dev`

## Conventions

- Keep handlers thin; business rules live in `storefront/services/`.
- Every database change ships with a migration and a test.
- Do not edit generated files under `storefront/api/schema/`; run `make schema`.
- Code review: CodeVeto runs on every pull request. Fix its findings instead of
  adding ignores, and ask a maintainer when a rule seems wrong.
