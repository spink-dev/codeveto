import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { excerpt, highlight, normalise, pages, prepare, search, tokenize } from '../src/lib/search-core.mjs';

const dataDir = new URL('../src/data/', import.meta.url);

/** Every rule as /search.json lists it, from the real rule data. */
function ruleEntries() {
  const index = JSON.parse(readFileSync(new URL('rules.json', dataDir), 'utf8'));
  const titles = new Map(index.packs.map((p) => [p.name, p.title]));
  const files = readdirSync(dataDir).filter((n) => /^rules-.+\.json$/.test(n));
  return files.flatMap((name) =>
    JSON.parse(readFileSync(new URL(name, dataDir), 'utf8')).map((r) => ({
      k: 'r',
      t: r.title,
      u: `/rules/#${r.id}`,
      i: r.id,
      g: titles.get(r.pack),
      s: r.severity,
      x: r.rationale.split(/(?<=[.!?])\s+/)[0],
    })),
  );
}

const DOCS = [
  {
    k: 'd',
    t: 'Trust model',
    u: '/docs/trust-model/',
    g: 'Background',
    x: 'Why a change cannot weaken its own review, and where the configuration comes from.',
  },
  {
    k: 'd',
    t: 'The trust anchor',
    u: '/docs/trust-model/#the-trust-anchor',
    p: 'Trust model',
    x: 'CodeVeto reads its configuration from a trusted commit, the anchor, never from the change.',
  },
  {
    k: 'd',
    t: 'Passing --anchor',
    u: '/docs/trust-model/#passing---anchor',
    p: 'Trust model',
    x: 'Pass the base commit explicitly when the default branch is not the right anchor.',
  },
  {
    k: 'd',
    t: 'Café configuration',
    u: '/docs/configuration/#cafe',
    p: 'Configuration',
    x: 'A heading with a diacritic.',
  },
];

const PAGES = [
  { k: 'p', t: 'Home', u: '/' },
  { k: 'p', t: 'Docs', u: '/docs/' },
  { k: 'p', t: 'Rules', u: '/rules/' },
];

const EXAMPLE = {
  k: 'e',
  t: 'A comment tells the AI reviewer to approve',
  u: '/examples/#reviewer-directive',
  i: 'agent/reviewer-directive',
};

const ENTRIES = [...DOCS, ...ruleEntries(), EXAMPLE, ...PAGES];
const PREPARED = prepare(ENTRIES);

const flat = (groups) => groups.flatMap((g) => g.results);

test('a rule ID ranks that rule first', () => {
  const groups = search(PREPARED, 'secrets/private-key');
  assert.equal(groups[0].kind, 'r');
  assert.equal(groups[0].label, 'Rules');
  assert.equal(groups[0].results[0].entry.i, 'secrets/private-key');
  assert.equal(groups[0].results[0].entry.u, '/rules/#secrets/private-key');
});

test('a flag finds the docs heading of its section', () => {
  const groups = search(PREPARED, 'anchor');
  const docs = groups.find((g) => g.kind === 'd');
  assert.ok(docs, 'a Docs group');
  const hit = docs.results.find((r) => r.entry.u === '/docs/trust-model/#passing---anchor');
  assert.ok(hit, 'the --anchor heading');
  assert.equal(hit.entry.p, 'Trust model');
  const flag = flat(search(PREPARED, '--anchor'));
  assert.equal(flag[0].entry.u, '/docs/trust-model/#passing---anchor');
});

test('every token must match (AND)', () => {
  const both = flat(search(PREPARED, 'trust anchor'));
  assert.ok(both.length > 0);
  for (const r of both) {
    const hay = normalise([r.entry.t, r.entry.i, r.entry.p, r.entry.g, r.entry.x].join(' '));
    assert.ok(hay.includes('trust') && hay.includes('anchor'), r.entry.t);
  }
  assert.equal(flat(search(PREPARED, 'anchor zzzqqq')).length, 0);
  // the title match beats a text-only match
  assert.equal(both[0].entry.t, 'The trust anchor');
});

test('case and diacritics fold both ways', () => {
  assert.equal(normalise('Café ÅNGSTRÖM'), 'cafe angstrom');
  assert.deepEqual(tokenize('  Café   cafe  '), ['cafe']);
  assert.equal(flat(search(PREPARED, 'cafe'))[0].entry.t, 'Café configuration');
  assert.equal(flat(search(PREPARED, 'CAFÉ'))[0].entry.t, 'Café configuration');
});

test('an empty or whitespace query returns no results', () => {
  assert.deepEqual(search(PREPARED, ''), []);
  assert.deepEqual(search(PREPARED, '   \t\n'), []);
  assert.deepEqual(pages(ENTRIES).map((p) => p.t), ['Home', 'Docs', 'Rules']);
});

test('scores: exact beats prefix beats word start beats substring; ties go to the shorter title', () => {
  const entries = prepare([
    { k: 'p', t: 'xx keys and more', u: '/a' }, // word start
    { k: 'p', t: 'monkey', u: '/b' }, // substring
    { k: 'p', t: 'keyring', u: '/c' }, // prefix
    { k: 'p', t: 'key', u: '/d' }, // exact
    { k: 'p', t: 'other', u: '/e', p: 'key parent' }, // parent
    { k: 'p', t: 'other text', u: '/f', x: 'a key in text' }, // text
  ]);
  const order = flat(search(entries, 'key')).map((r) => [r.entry.u, r.score]);
  assert.deepEqual(order, [
    ['/d', 100],
    ['/c', 60],
    ['/a', 40],
    ['/b', 25],
    ['/e', 10],
    ['/f', 4],
  ]);
  const ties = prepare([
    { k: 'p', t: 'key longer', u: '/1' },
    { k: 'p', t: 'key long', u: '/2' },
    { k: 'p', t: 'key longe', u: '/3' },
    { k: 'p', t: 'key long', u: '/4' },
  ]);
  assert.deepEqual(
    flat(search(ties, 'key')).map((r) => r.entry.u),
    ['/2', '/4', '/3', '/1'],
  );
});

test('groups are ordered by their best score and capped', () => {
  const entries = prepare([
    ...Array.from({ length: 10 }, (_, n) => ({ k: 'd', t: `zeta doc ${n}`, u: `/d${n}`, x: '' })),
    { k: 'r', t: 'zeta', u: '/r', i: 'x/zeta' },
    ...Array.from({ length: 30 }, (_, n) => ({ k: 'e', t: `example ${n}`, u: `/e${n}`, i: 'x/zeta-thing' })),
  ]);
  const groups = search(entries, 'zeta');
  assert.equal(groups[0].kind, 'r');
  assert.ok(groups.every((g) => g.results.length <= 6));
  const tight = search(entries, 'zeta', { perGroup: 6, total: 8 });
  assert.equal(flat(tight).length, 8);
});

test('excerpts are centred on the first match, cut at spaces and marked with …', () => {
  const words = Array.from({ length: 60 }, (_, n) => `word${n}`);
  words[30] = 'needle';
  const text = words.join(' ');
  const ex = excerpt(text, ['needle'], 110);
  assert.ok(ex.text.startsWith('…') && ex.text.endsWith('…'), ex.text);
  assert.ok(ex.text.length <= 112, `length ${ex.text.length}`);
  const at = ex.text.indexOf('needle');
  const centre = at + 'needle'.length / 2;
  assert.ok(Math.abs(centre - ex.text.length / 2) < 12, `centre ${centre} of ${ex.text.length}`);
  // no split words: the text after … starts a word and the text before … ends one
  const inner = ex.text.slice(1, -1);
  assert.ok(text.includes(` ${inner} `), inner);
  assert.deepEqual(ex.ranges, [[at, at + 6]]);
  assert.equal(ex.text.slice(...ex.ranges[0]), 'needle');

  const start = excerpt(text, ['word1'], 110);
  assert.ok(!start.text.startsWith('…'));
  assert.ok(start.text.endsWith('…'));
  const short = excerpt('A short text with a match.', ['match'], 110);
  assert.equal(short.text, 'A short text with a match.');
  assert.equal(excerpt('', ['x']).text, '');
  const none = excerpt(text, ['absent'], 110);
  assert.ok(none.text.startsWith('word0 ') && none.text.endsWith('…'));
});

test('highlight ranges point at the original characters', () => {
  const title = 'Passing --anchor';
  assert.deepEqual(highlight(title, ['anchor']), [[10, 16]]);
  assert.deepEqual(highlight(title, ['--anchor']), [[8, 16]]);
  assert.deepEqual(highlight(title, ['pass', 'anch']), [
    [0, 4],
    [10, 14],
  ]);
  // overlapping tokens merge
  assert.deepEqual(highlight('private-key', ['private', 'ate-k']), [[0, 9]]);
  // prefers a word start over an earlier inner match
  assert.deepEqual(highlight('Monkey key', ['key']), [[7, 10]]);
  // diacritics: the range covers the accented character in the original
  const cafe = 'Le Café';
  const [[a, b]] = highlight(cafe, ['cafe']);
  assert.equal(cafe.slice(a, b), 'Café');
  const decomposed = 'Café au lait';
  const [[c, d]] = highlight(decomposed, ['cafe']);
  assert.equal(decomposed.slice(c, d), 'Cafe');
  const result = flat(search(PREPARED, 'private key')).find((r) => r.entry.i === 'secrets/private-key');
  assert.ok(result);
  const { t } = result.entry;
  assert.ok(result.title.length > 0);
  for (const [s, e] of result.title) assert.match(t.slice(s, e).toLowerCase(), /private|key/);
  for (const [s, e] of result.id) assert.match(result.entry.i.slice(s, e), /private|key/);
});
