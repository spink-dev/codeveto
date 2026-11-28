# CodeVeto website

Static Astro site for CodeVeto, deployed on Vercel. Design reference: `../docs/design/home-mockup.html`; rules: `../docs/design/references.md`.

## Run

Requires Node 24 (`nvm use` reads `.nvmrc`) and npm.

```sh
npm ci            # install exact versions from package-lock.json
npm run dev       # dev server on http://localhost:4321
npm run build     # static output in dist/
npm run preview   # serve dist/ locally
npm run check     # astro check (TypeScript and .astro diagnostics)
npm run test:releases  # node --test for the release normalisation and filtering logic
```

## Release data

The download and changelog pages, the hero release pill and the pinned GitHub Action snippet read GitHub Releases at build time (`src/lib/releases.ts`; pure logic in `src/lib/releases-core.mjs`). Drafts and prereleases are ignored. A 404 on `/releases/latest` means no release yet: the pages show an empty state and the pill is hidden. On `/download/`, a small island re-reads `/releases` from the public API once per page view and keeps the build-time content on any error.

| Variable | Effect |
| --- | --- |
| `GITHUB_TOKEN` | Optional. Sent as `Authorization: Bearer …` to the GitHub API (use a read-only token in the Vercel env to avoid the anonymous rate limit). |
| `VERCEL_ENV=production` | Set by Vercel. Any API error other than the 404 above fails the build, so Vercel keeps the last good deployment. |
| `CODEVETO_RELEASES_STRICT=1` | Same strict behaviour outside Vercel production. |
| `CODEVETO_RELEASES_FIXTURE=1` | Skip the API and use `src/data/releases.fixture.json` (a fake `v0.0.0` release). Meant for CI. |

Without strict mode, an API error logs a warning and the build falls back to the fixture.

```sh
CODEVETO_RELEASES_FIXTURE=1 npm run build   # offline build with the fixture
CODEVETO_RELEASES_STRICT=1 npm run build    # real API, fail on errors
```

## Layout

- `src/styles/global.css`: Tailwind import, design tokens (`@theme`), light and dark colours, base styles.
- `src/layouts/Base.astro`: document shell, meta tags, pre-paint theme script, nav and footer.
- `src/components/`: shared components (`Nav`, `Footer`, `ThemeToggle`, `Button`, `CodeBlock`, `InstallTabs`, `Snippet`).
- `src/components/home/`: sections of the home page.
- `src/data/home.ts`: home page content (hard-coded for now; later generated from the CLI).
- `src/components/releases/`: the download page release panel (React island).
- `src/lib/releases.ts`, `src/lib/releases-core.mjs`, `src/lib/markdown.ts`: release data and release-notes Markdown.
- `tests/`: `node --test` unit tests.
- `src/scripts/tabs.ts`: accessible tabs with roving focus.
- `src/config.ts`: repository slug and site URL.

## Theme

The page follows `prefers-color-scheme` by default. The footer toggle stores an explicit choice in `localStorage` under `codeveto-theme` and sets `data-theme` on `<html>`; an inline script in `<head>` applies it before first paint.

## Deploy

`vercel.json` sets the framework to Astro, installs with `npm ci`, builds with `npm run build` and serves `dist/`. Set the Vercel project root to `site/`.
