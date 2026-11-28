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
      // Never inline scripts: Astro inlines small processed <script>s and Vite turns small
      // `?url` scripts into data: URLs. With every script a file, the CSP's script-src needs
      // a hash only for the inline theme script in Base.astro. Other assets keep Vite's
      // default limit (undefined falls back to it).
      assetsInlineLimit: (filePath) => (/\.[cm]?[jt]s$/.test(filePath) ? false : undefined),
    },
  },
});
