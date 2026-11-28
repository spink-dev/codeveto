/**
 * The markdown-it setup shared by the release-notes renderer (markdown.ts) and the docs
 * renderer (docs-markdown.ts). No I/O here, so it can be tested with `node --test`
 * (site/tests/markdown-core.test.mjs). Types: markdown-core.d.mts.
 *
 * Raw HTML is escaped, bare URLs are not linkified, and link and image targets are
 * limited to http:, https:, mailto: and relative URLs. markdown-it's own check still
 * lets `data:image/...` through; this one does not.
 */
import MarkdownIt from 'markdown-it';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);
/** Resolves relative URLs (paths, `#fragment`, `?query`) so they count as https:. */
const BASE = 'https://base.invalid/';

/**
 * Is `url` an http:, https:, mailto: or relative URL? Parsed the way a browser parses an
 * href, so tabs, newlines, leading spaces and mixed case cannot hide another scheme.
 * @param {unknown} url
 */
export function isSafeLink(url) {
  if (typeof url !== 'string') return false;
  try {
    return ALLOWED_PROTOCOLS.has(new URL(url, BASE).protocol);
  } catch {
    return false;
  }
}

/** A markdown-it instance with raw HTML off, no linkify, no typographer and isSafeLink. */
export function createSafeMarkdown() {
  const md = new MarkdownIt({ html: false, linkify: false, typographer: false });
  md.validateLink = isSafeLink;
  return md;
}
