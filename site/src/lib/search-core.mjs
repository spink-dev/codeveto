/**
 * Site search ranking: pure functions, no DOM (tests: tests/search-core.test.mjs).
 *
 * The index (/search.json, built by src/lib/search-index.ts) is a flat list of entries with
 * short keys:
 *   k  kind: 'd' docs page or heading, 'r' rule, 'e' example, 'p' page
 *   t  title
 *   u  URL
 *   i  ID (a rule ID; for an example, the rule it is about), optional
 *   p  parent (a docs heading's page title), optional
 *   g  group (a docs page's nav section, a rule's pack title), optional
 *   s  severity (rules), optional
 *   x  plain text (a docs section, a page description, a rule's first rationale sentence), optional
 *
 * Matching folds case and diacritics (lower case, NFKD, combining marks removed). Every token of
 * the query must match the entry's title, ID, parent or text. Each token scores its best match:
 * exact title or ID 100, title or ID prefix 60, word start inside title or ID 40, substring of
 * title or ID 25, parent 10, text 4; the entry's score is the sum. Ties go to the shorter title,
 * then to index order. Results are grouped by kind, groups ordered by their best score.
 */

export const KIND_ORDER = ['d', 'r', 'e', 'p'];

export const KIND_LABELS = { d: 'Docs', r: 'Rules', e: 'Examples', p: 'Pages' };

/** Characters after which a match counts as a word start. */
const BOUNDARY = /[\s/\-_.]/;

const ASCII = /^[\x00-\x7f]*$/;

function foldChar(ch) {
  return ch.toLowerCase().normalize('NFKD').replace(/\p{M}/gu, '');
}

/**
 * The folded form of `text` plus, for each UTF-16 unit of it, the start and end index of the
 * source character in `text`, so that a match in the folded form maps back to the original.
 */
function foldMap(text) {
  let s = '';
  const starts = [];
  const ends = [];
  let i = 0;
  for (const ch of text) {
    const code = ch.charCodeAt(0);
    const f = code < 128 ? (code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : ch) : foldChar(ch);
    for (let k = 0; k < f.length; k++) {
      starts.push(i);
      ends.push(i + ch.length);
    }
    s += f;
    i += ch.length;
  }
  return { s, starts, ends };
}

/** Lower case, NFKD, diacritics removed (one character at a time, so offsets map back). */
export function normalise(text) {
  const str = String(text ?? '');
  return ASCII.test(str) ? str.toLowerCase() : foldMap(str).s;
}

/** The distinct folded tokens of a query (split on whitespace). */
export function tokenize(query) {
  return [...new Set(normalise(query).split(/\s+/).filter(Boolean))];
}

/** Entries with their folded fields, ready for `search`. */
export function prepare(entries) {
  return entries.map((e, index) => ({
    e,
    index,
    t: normalise(e.t),
    i: normalise(e.i ?? ''),
    p: normalise(e.p ?? e.g ?? ''),
    x: normalise(e.x ?? ''),
  }));
}

/** The entries of kind 'p' (the "Go to" list for an empty query). */
export function pages(entries) {
  return entries.filter((e) => e.k === 'p');
}

function fieldScore(field, token) {
  if (!field) return 0;
  if (field === token) return 100;
  if (field.startsWith(token)) return 60;
  let at = field.indexOf(token, 1);
  if (at === -1) return 0;
  for (; at !== -1; at = field.indexOf(token, at + 1)) {
    if (BOUNDARY.test(field[at - 1])) return 40;
  }
  return 25;
}

function tokenScore(entry, token) {
  const own = Math.max(fieldScore(entry.t, token), fieldScore(entry.i, token));
  if (own) return own;
  if (entry.p && entry.p.includes(token)) return 10;
  if (entry.x && entry.x.includes(token)) return 4;
  return 0;
}

/** The score of one prepared entry for the given tokens; 0 when any token does not match. */
export function score(entry, tokens) {
  let total = 0;
  for (const token of tokens) {
    const s = tokenScore(entry, token);
    if (!s) return 0;
    total += s;
  }
  return total;
}

function merge(ranges) {
  const sorted = ranges.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
    else out.push([r[0], r[1]]);
  }
  return out;
}

/** The best place for a token: the start, else the first word start, else the first occurrence. */
function bestOccurrence(s, token) {
  const first = s.indexOf(token);
  if (first <= 0) return first;
  for (let at = first; at !== -1; at = s.indexOf(token, at + 1)) {
    if (BOUNDARY.test(s[at - 1])) return at;
  }
  return first;
}

/** [start, end) ranges of `text` to highlight: the best match of each token, merged. */
export function highlight(text, tokens) {
  if (!text) return [];
  const { s, starts, ends } = foldMap(String(text));
  const ranges = [];
  for (const token of tokens) {
    const at = bestOccurrence(s, token);
    if (at !== -1) ranges.push([starts[at], ends[at + token.length - 1]]);
  }
  return merge(ranges);
}

/**
 * About `length` characters of `text` centred on the first match of any token, cut at spaces
 * where possible and marked with … where cut, plus the ranges of every match inside it.
 * Without a match, the start of the text.
 */
export function excerpt(text, tokens, length = 110) {
  if (!text) return { text: '', ranges: [] };
  const str = String(text);
  const { s, starts, ends } = foldMap(str);
  const found = [];
  for (const token of tokens) {
    for (let at = s.indexOf(token); at !== -1; at = s.indexOf(token, at + 1)) {
      found.push([starts[at], ends[at + token.length - 1]]);
    }
  }
  const all = merge(found);
  const first = all[0];
  let start = 0;
  let end = str.length;
  if (str.length > length) {
    if (first) start = Math.round((first[0] + first[1]) / 2 - length / 2);
    start = Math.min(Math.max(start, 0), str.length - length);
    end = start + length;
    if (start > 0 && !/\s/.test(str[start - 1])) {
      const sp = str.indexOf(' ', start);
      if (sp !== -1 && sp + 1 < end && (!first || sp + 1 <= first[0])) start = sp + 1;
    }
    if (end < str.length && !/\s/.test(str[end])) {
      const sp = str.lastIndexOf(' ', end - 1);
      if (sp > start && (!first || sp >= first[1])) end = sp;
    }
    while (end > start && /\s/.test(str[end - 1])) end--;
  }
  const prefix = start > 0 ? '…' : '';
  const suffix = end < str.length ? '…' : '';
  const shift = prefix.length - start;
  const ranges = all.filter((r) => r[0] >= start && r[1] <= end).map((r) => [r[0] + shift, r[1] + shift]);
  return { text: prefix + str.slice(start, end) + suffix, ranges };
}

/**
 * Search prepared entries. Returns groups `{ kind, label, results }` in score order (at most
 * `perGroup` results each, `total` in all); each result carries its index `entry`, its `score`,
 * highlight ranges for its title, ID and parent, and an `excerpt` of its text.
 * An empty or whitespace query returns [].
 */
export function search(prepared, query, { perGroup = 6, total = 20, excerptLength = 110 } = {}) {
  const tokens = tokenize(query);
  if (!tokens.length) return [];
  const hits = [];
  for (const entry of prepared) {
    const s = score(entry, tokens);
    if (s) hits.push({ entry, score: s });
  }
  hits.sort((a, b) => b.score - a.score || a.entry.e.t.length - b.entry.e.t.length || a.entry.index - b.entry.index);

  const byKind = new Map();
  for (const hit of hits) {
    const list = byKind.get(hit.entry.e.k) ?? [];
    list.push(hit);
    byKind.set(hit.entry.e.k, list);
  }
  const groups = [...byKind.entries()]
    .map(([kind, list]) => ({ kind, best: list[0].score, hits: list.slice(0, perGroup) }))
    .sort((a, b) => b.best - a.best || KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind));

  const out = [];
  let left = total;
  for (const group of groups) {
    if (left <= 0) break;
    const taken = group.hits.slice(0, left);
    left -= taken.length;
    out.push({
      kind: group.kind,
      label: KIND_LABELS[group.kind] ?? group.kind,
      results: taken.map(({ entry, score: s }) => ({
        entry: entry.e,
        score: s,
        title: highlight(entry.e.t, tokens),
        id: highlight(entry.e.i ?? '', tokens),
        parent: highlight(entry.e.p ?? '', tokens),
        excerpt: excerpt(entry.e.x ?? '', tokens, excerptLength),
      })),
    });
  }
  return out;
}
