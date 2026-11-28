import { defineConfig } from 'astro/config';
import react from '@astrojs/react';
import tailwindcss from '@tailwindcss/vite';
import { SITE_URL } from './src/config';

export default defineConfig({
  site: SITE_URL,
  output: 'static',
  trailingSlash: 'ignore',
  integrations: [react()],
  vite: {
    plugins: [tailwindcss()],
    build: {
      // Never inline bundled scripts: Astro inlines small processed <script>s, and each would
      // need its own CSP hash. The CSP hashes only `is:inline` scripts and Astro's island
      // runtime (scripts/check-csp.mjs keeps vercel.json in step). Other assets keep Vite's
      // default limit (undefined falls back to it).
      assetsInlineLimit: (filePath) => (/\.[cm]?[jt]s$/.test(filePath) ? false : undefined),
    },
  },
});
