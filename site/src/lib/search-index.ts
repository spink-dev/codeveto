/**
 * The site search index, built at build time and served as /search.json (src/pages/search.json.ts).
 * Entry keys are described in search-core.mjs.
 *
 * - Docs: one entry per page (its description as text) and one per h2 and h3, linked with the
 *   slug the rendered page uses (renderDoc in docs-markdown.ts), its text being the section's
 *   prose without fenced code (inline code kept), capped at about 600 characters.
 * - Rules: every rule on /rules/, with the first sentence of its rationale.
 * - Examples: every case on /examples/, with the rule it is about.
 * - Pages: the top-level pages, shown as a "Go to" list for an empty query.
 */
import type { Token } from 'markdown-it';
import { GITHUB_URL } from '../config';
import { rulesData } from '../data/rules';
import { examplesData, primaryRule } from '../data/examples';
import { docHref, getDocs } from './docs';
import { renderDoc } from './docs-markdown';
import { createSafeMarkdown } from './markdown-core.mjs';
import type { SearchEntry, SearchIndex } from './search-core.mjs';

const SECTION_TEXT_MAX = 600;
const RATIONALE_MAX = 160;

/** Collapse whitespace and cut at a space before `max` characters, marking the cut with …. */
function clip(text: string, max: number): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  if (flat.length <= max) return flat;
  const cut = flat.lastIndexOf(' ', max - 1);
  return `${flat.slice(0, cut > max / 2 ? cut : max - 1).replace(/[\s,;:]+$/, '')}…`;
}

function inlineText(token: Token): string {
  return (token.children ?? [])
    .map((c) => (c.type === 'softbreak' || c.type === 'hardbreak' ? ' ' : c.content))
    .join('');
}

/**
 * The plain text of each part of a page: index 0 is the text before the first h2 or h3, index
 * n the text under the n-th h2 or h3 (h4 and deeper stay in their section). Fenced and indented
 * code is skipped; inline code keeps its text; callout markers are dropped.
 */
function sectionTexts(source: string): string[] {
  const tokens = createSafeMarkdown().parse(source, {});
  const parts: string[][] = [[]];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.type === 'heading_open' && (token.tag === 'h2' || token.tag === 'h3')) {
      parts.push([]);
      i++; // the heading's own inline token is the entry title, not section text
      continue;
    }
    if (token.type === 'inline') parts[parts.length - 1]!.push(inlineText(token));
  }
  return parts.map((p) => p.join(' ').replace(/\[!(?:NOTE|WARNING)\]\s*/g, ''));
}

async function docEntries(): Promise<SearchEntry[]> {
  const out: SearchEntry[] = [];
  for (const doc of await getDocs()) {
    const source = doc.body ?? '';
    const url = docHref(doc);
    const { headings } = renderDoc(source);
    const texts = sectionTexts(source);
    if (texts.length !== headings.length + 1) {
      throw new Error(`search index: ${doc.id} has ${headings.length} headings but ${texts.length - 1} sections`);
    }
    out.push({ k: 'd', t: doc.data.title, u: url, g: doc.data.section, x: clip(doc.data.description, SECTION_TEXT_MAX) });
    headings.forEach((h, n) => {
      const x = clip(texts[n + 1] ?? '', SECTION_TEXT_MAX);
      out.push({ k: 'd', t: h.text, u: `${url}#${h.slug}`, p: doc.data.title, ...(x ? { x } : {}) });
    });
  }
  return out;
}

/** The first sentence of a rationale, backticks removed. */
function firstSentence(text: string): string {
  const plain = text.replace(/`/g, '').replace(/\s+/g, ' ').trim();
  const m = /^.*?[.!?](?=\s+[A-Z("'`]|$)/.exec(plain);
  return clip(m ? m[0] : plain, RATIONALE_MAX);
}

function ruleEntries(): SearchEntry[] {
  const packTitles = new Map(rulesData.packs.map((p) => [p.name, p.title]));
  return rulesData.rules.map((r) => ({
    k: 'r',
    t: r.title,
    u: `/rules/#${r.id}`,
    i: r.id,
    g: packTitles.get(r.pack) ?? r.pack,
    s: r.severity,
    x: firstSentence(r.rationale),
  }));
}

function exampleEntries(): SearchEntry[] {
  return examplesData.cases.map((c) => {
    const rule = primaryRule(c);
    return { k: 'e', t: c.title, u: `/examples/#${c.slug}`, ...(rule ? { i: rule } : {}) };
  });
}

const PAGES: SearchEntry[] = [
  { k: 'p', t: 'Home', u: '/' },
  { k: 'p', t: 'Docs', u: '/docs/' },
  { k: 'p', t: 'Rules', u: '/rules/' },
  { k: 'p', t: 'Examples', u: '/examples/' },
  { k: 'p', t: 'Changelog', u: '/changelog/' },
  { k: 'p', t: 'Download', u: '/download/' },
  { k: 'p', t: 'GitHub', u: GITHUB_URL },
];

export async function buildSearchIndex(): Promise<SearchIndex> {
  return { v: 1, e: [...(await docEntries()), ...ruleEntries(), ...exampleEntries(), ...PAGES] };
}
