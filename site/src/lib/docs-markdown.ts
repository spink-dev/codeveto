/**
 * Build-time Markdown for the documentation pages (src/content/docs/).
 *
 * markdown-it with raw HTML off and link targets limited to http(s), mailto and relative
 * URLs (markdown-core.mjs). On top of CommonMark and tables:
 * - headings get stable ids (deduplicated) and become anchor links to themselves;
 *   h2 and h3 are returned for the on-page table of contents;
 * - fenced code becomes a figure with a language label and the shared copy button
 *   (src/scripts/copy.ts); the info string `output` marks terminal output, which gets
 *   a label and no copy button;
 * - a blockquote that starts with `[!NOTE]` or `[!WARNING]` becomes a plain note;
 * - tables sit in their own horizontal scroller; they carry explicit ARIA table roles and
 *   each body cell a `data-label` with its column header, so docs.css can stack them on
 *   phones without losing the table semantics;
 * - links to other sites get rel="noopener noreferrer".
 */
import type { MarkdownIt as MarkdownItInstance, Token } from 'markdown-it';
import { SITE_URL } from '../config';
import { highlightShell, highlightYaml, type SnippetLine } from './highlight';
import { createSafeMarkdown } from './markdown-core.mjs';

export interface DocHeading {
  depth: 2 | 3;
  slug: string;
  text: string;
}

export interface RenderedDoc {
  html: string;
  headings: DocHeading[];
}

const siteOrigin = new URL(SITE_URL).origin;

const CALLOUTS: Record<string, string> = { NOTE: 'Note', WARNING: 'Warning' };

const LANG_LABELS: Record<string, string> = {
  sh: 'shell',
  shell: 'shell',
  bash: 'shell',
  toml: 'toml',
  yaml: 'yaml',
  yml: 'yaml',
  json: 'json',
  text: 'text',
  output: 'output',
};

const COPY_ICON =
  '<svg class="icon icon-copy" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"></rect><path d="M5 15V5a2 2 0 0 1 2-2h10"></path></svg>';
const CHECK_ICON =
  '<svg class="icon icon-check" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"></path></svg>';

function escapeHtml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** GitHub-style slug: lower case, punctuation dropped, spaces to hyphens. */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\p{Letter}\p{Number}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function isExternal(href: string): boolean {
  try {
    const url = new URL(href, SITE_URL);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin !== siteOrigin;
  } catch {
    return false;
  }
}

/** Split `text` into plain runs and `s` runs for double-quoted strings. */
function strings(text: string): SnippetLine {
  const out: SnippetLine = [];
  let last = 0;
  for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"/g)) {
    if (m.index > last) out.push({ text: text.slice(last, m.index) });
    out.push({ text: m[0], cls: 's' });
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last) });
  return out;
}

/** TOML: comments, [tables], keys and string values. */
function highlightToml(source: string): SnippetLine[] {
  return source.split('\n').map((line) => {
    if (/^\s*#/.test(line)) return [{ text: line, cls: 'c' as const }];
    if (/^\s*\[/.test(line)) return [{ text: line, cls: 'k' as const }];
    const m = /^(\s*)("[^"]*"|[\w.-]+)(\s*=)(.*)$/.exec(line);
    if (!m) return [{ text: line }];
    const [, indent = '', key = '', eq = '', rest = ''] = m;
    return [{ text: indent }, { text: key, cls: 'k' as const }, { text: eq }, ...strings(rest)];
  });
}

/** JSON: keys are `k`, string values `s`. */
function highlightJson(source: string): SnippetLine[] {
  return source.split('\n').map((line) => {
    const out: SnippetLine = [];
    const re = /"(?:[^"\\]|\\.)*"(\s*:)?/g;
    let last = 0;
    for (let m = re.exec(line); m; m = re.exec(line)) {
      if (m.index > last) out.push({ text: line.slice(last, m.index) });
      if (m[1]) {
        const key = m[0].slice(0, m[0].length - m[1].length);
        out.push({ text: key, cls: 'k' }, { text: m[1] });
      } else {
        out.push({ text: m[0], cls: 's' });
      }
      last = m.index + m[0].length;
    }
    if (last < line.length) out.push({ text: line.slice(last) });
    return out;
  });
}

function highlight(code: string, lang: string): string {
  let lines: SnippetLine[];
  if (lang === 'sh' || lang === 'shell' || lang === 'bash') lines = highlightShell(code);
  else if (lang === 'yaml' || lang === 'yml') lines = highlightYaml(code);
  else if (lang === 'toml') lines = highlightToml(code);
  else if (lang === 'json') lines = highlightJson(code);
  else return escapeHtml(code);
  return lines
    .map((line) =>
      line.map((seg) => (seg.cls ? `<span class="${seg.cls}">${escapeHtml(seg.text)}</span>` : escapeHtml(seg.text))).join(''),
    )
    .join('\n');
}

function codeFigure(code: string, info: string): string {
  const lang = info.trim().split(/\s+/)[0]?.toLowerCase() || 'text';
  // The info string is free text: escape it before it lands in markup or attributes.
  const label = escapeHtml(Object.hasOwn(LANG_LABELS, lang) ? (LANG_LABELS[lang] as string) : lang);
  const text = code.replace(/\n$/, '');
  const body = highlight(text, lang);
  const isOutput = lang === 'output';
  const region = isOutput ? 'Command output' : `${label} code`;
  if (isOutput) {
    return (
      `<figure class="code code-output"><div class="code-bar"><span class="code-lang">${label}</span></div>` +
      `<pre tabindex="0" role="region" aria-label="${region}"><code>${body}</code></pre></figure>\n`
    );
  }
  return (
    `<figure class="code" data-copy-block data-copy-selected="Code selected, press Ctrl+C or Command+C to copy">` +
    `<div class="code-bar"><span class="code-lang">${label}</span>` +
    `<button type="button" class="copy" aria-label="Copy ${label} code" data-copy-button>${COPY_ICON}${CHECK_ICON}</button></div>` +
    `<pre tabindex="0" role="region" aria-label="${region}"><code data-copy-text>${body}</code></pre>` +
    `<span class="vh" role="status" data-copy-status></span></figure>\n`
  );
}

/** Turn `> [!NOTE]` blockquotes into callouts; strips the marker from the first paragraph. */
function markCallouts(tokens: Token[]): void {
  for (let i = 0; i < tokens.length; i++) {
    const open = tokens[i];
    if (open?.type !== 'blockquote_open') continue;
    const inline = tokens[i + 2];
    if (tokens[i + 1]?.type !== 'paragraph_open' || inline?.type !== 'inline') continue;
    const m = /^\[!(NOTE|WARNING)\]\s*/.exec(inline.content);
    if (!m || !inline.children) continue;
    const kind = m[1] as string;
    open.meta = { callout: kind };
    const first = inline.children[0];
    if (first?.type === 'text') {
      first.content = first.content.replace(/^\[!(NOTE|WARNING)\]\s*/, '');
      if (!first.content && inline.children[1]?.type === 'softbreak') inline.children.splice(0, 2);
      else if (!first.content) inline.children.splice(0, 1);
    }
  }
}

const TABLE_ROLES: Record<string, string> = {
  thead_open: 'rowgroup',
  tbody_open: 'rowgroup',
  tr_open: 'row',
  th_open: 'columnheader',
  td_open: 'cell',
};

/** Plain text of an inline token: Markdown and code backticks dropped, whitespace collapsed. */
function plainText(inline: Token | undefined): string {
  const parts = (inline?.children ?? []).map((c) =>
    c.type === 'softbreak' || c.type === 'hardbreak' ? ' ' : c.content,
  );
  return parts.join('').replace(/\s+/g, ' ').trim();
}

/**
 * Give table sections, rows and cells their ARIA roles (a stacked, `display: block` table
 * keeps its semantics) and every body cell a `data-label` with its column's header text.
 * Attribute values are escaped by markdown-it's renderAttrs.
 */
function markTables(tokens: Token[]): void {
  let labels: string[] = [];
  let column = 0;
  let inHead = false;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) continue;
    const role = TABLE_ROLES[token.type];
    if (role) token.attrSet('role', role);
    if (token.type === 'table_open') labels = [];
    else if (token.type === 'thead_open') inHead = true;
    else if (token.type === 'thead_close') inHead = false;
    else if (token.type === 'tr_open') column = 0;
    else if (token.type === 'th_open' && inHead) labels.push(plainText(tokens[i + 1]));
    else if (token.type === 'td_open') {
      const label = labels[column];
      if (label) token.attrSet('data-label', label);
      column++;
    }
  }
}

function createRenderer(): { md: MarkdownItInstance; headings: DocHeading[] } {
  const md = createSafeMarkdown();
  const headings: DocHeading[] = [];
  const used = new Map<string, number>();

  md.core.ruler.push('codeveto-docs', (state) => {
    markCallouts(state.tokens);
    markTables(state.tokens);
    for (let i = 0; i < state.tokens.length; i++) {
      const token = state.tokens[i];
      if (token?.type !== 'heading_open') continue;
      const inline = state.tokens[i + 1];
      const text = inline?.children?.map((c) => c.content).join('') ?? '';
      const base = slugify(text) || 'section';
      const count = used.get(base) ?? 0;
      used.set(base, count + 1);
      const slug = count ? `${base}-${count}` : base;
      token.attrSet('id', slug);
      const depth = Number(token.tag.slice(1));
      if (depth === 2 || depth === 3) headings.push({ depth, slug, text });
    }
  });

  md.renderer.rules.heading_open = (tokens, idx) => {
    const token = tokens[idx];
    const id = String(token?.attrGet('id') ?? '');
    return `<${token?.tag} id="${escapeHtml(id)}"><a class="h-link" href="#${escapeHtml(id)}">`;
  };
  md.renderer.rules.heading_close = (tokens, idx) =>
    `<span class="h-mark" aria-hidden="true">#</span></a></${tokens[idx]?.tag}>\n`;

  md.renderer.rules.fence = (tokens, idx) => {
    const token = tokens[idx];
    return token ? codeFigure(token.content, token.info) : '';
  };
  md.renderer.rules.code_block = (tokens, idx) => {
    const token = tokens[idx];
    return token ? codeFigure(token.content, 'text') : '';
  };

  md.renderer.rules.table_open = () =>
    '<div class="table-wrap" tabindex="0" role="region" aria-label="Table"><table role="table">\n';
  md.renderer.rules.table_close = () => '</table></div>\n';
  // The value wrapper lets a stacked cell lay out as label (td::before) and value.
  md.renderer.rules.td_open = (tokens, idx, options, _env, self) =>
    `${self.renderToken(tokens, idx, options)}<span class="td-v">`;
  md.renderer.rules.td_close = (tokens, idx, options, _env, self) =>
    `</span>${self.renderToken(tokens, idx, options)}`;

  md.renderer.rules.blockquote_open = (tokens, idx) => {
    const kind = tokens[idx]?.meta?.callout as string | undefined;
    if (!kind) return '<blockquote>\n';
    const label = CALLOUTS[kind] ?? 'Note';
    return `<div class="callout callout-${kind.toLowerCase()}" role="note"><p class="callout-label">${label}</p>\n`;
  };
  md.renderer.rules.blockquote_close = (tokens, idx) => {
    // Find the matching opener to know whether this was a callout.
    let depth = 0;
    for (let i = idx - 1; i >= 0; i--) {
      const t = tokens[i];
      if (t?.type === 'blockquote_close') depth++;
      else if (t?.type === 'blockquote_open') {
        if (depth === 0) return t.meta?.callout ? '</div>\n' : '</blockquote>\n';
        depth--;
      }
    }
    return '</blockquote>\n';
  };

  md.renderer.rules.link_open = (tokens, idx, options, _env, self) => {
    const token = tokens[idx];
    const href = token?.attrGet('href');
    if (token && typeof href === 'string' && isExternal(href)) token.attrSet('rel', 'noopener noreferrer');
    return self.renderToken(tokens, idx, options);
  };

  return { md, headings };
}

/** Render one documentation page body. */
export function renderDoc(source: string): RenderedDoc {
  const { md, headings } = createRenderer();
  const html = md.render(source);
  return { html, headings };
}
