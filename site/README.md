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
```

## Layout

- `src/styles/global.css`: Tailwind import, design tokens (`@theme`), light and dark colours, base styles.
- `src/layouts/Base.astro`: document shell, meta tags, pre-paint theme script, nav and footer.
- `src/components/`: shared components (`Nav`, `Footer`, `ThemeToggle`, `Button`, `CodeBlock`, `InstallTabs`, `Snippet`).
- `src/components/home/`: sections of the home page.
- `src/data/home.ts`: home page content (hard-coded for now; later generated from the CLI).
- `src/scripts/tabs.ts`: accessible tabs with roving focus.
- `src/config.ts`: repository slug and site URL.

## Theme

The page follows `prefers-color-scheme` by default. The footer toggle stores an explicit choice in `localStorage` under `codeveto-theme` and sets `data-theme` on `<html>`; an inline script in `<head>` applies it before first paint.

## Deploy

`vercel.json` sets the framework to Astro, installs with `npm ci`, builds with `npm run build` and serves `dist/`. Set the Vercel project root to `site/`.
