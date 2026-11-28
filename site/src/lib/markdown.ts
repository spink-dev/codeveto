/**
 * Build-time Markdown for release notes (changelog page).
 * Raw HTML is disabled, bare URLs are not linkified and link targets are limited to
 * http(s), mailto and relative URLs (markdown-core.mjs); links to other sites get
 * rel="noopener noreferrer". Headings are shifted so the highest one in a note becomes
 * `baseLevel`, keeping the page outline intact under each release's <h2>.
 */
import { SITE_URL } from '../config';
import { createSafeMarkdown } from './markdown-core.mjs';

const md = createSafeMarkdown();
const siteOrigin = new URL(SITE_URL).origin;

function isExternal(href: string): boolean {
  try {
    const url = new URL(href, SITE_URL);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin !== siteOrigin;
  } catch {
    return false;
  }
}

md.renderer.rules.link_open = (tokens, idx, options, _env, self) => {
  const token = tokens[idx];
  const href = token?.attrGet('href');
  if (token && typeof href === 'string' && isExternal(href)) token.attrSet('rel', 'noopener noreferrer');
  return self.renderToken(tokens, idx, options);
};

/** Render release notes to HTML with headings starting at `baseLevel` (default h3). */
export function renderNotes(source: string, baseLevel = 3): string {
  const tokens = md.parse(source, {});
  const levels = tokens.filter((t) => t.type === 'heading_open').map((t) => Number(t.tag.slice(1)));
  const shift = levels.length ? baseLevel - Math.min(...levels) : 0;
  for (const t of tokens) {
    if (t.type === 'heading_open' || t.type === 'heading_close') {
      t.tag = `h${Math.min(6, Math.max(baseLevel, Number(t.tag.slice(1)) + shift))}`;
    }
  }
  return md.renderer.render(tokens, md.options, {});
}
