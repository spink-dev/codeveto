#!/usr/bin/env node
/**
 * Internal link check for the built site: every href and src in dist/**\/*.html that
 * points inside the site must resolve to a built file, and every #fragment must name an
 * id on the target page. Links to other sites are not fetched.
 *
 * Usage: node scripts/check-links.mjs [dist-dir]   (run after `astro build`)
 * Exit 0 when every link resolves, 1 otherwise (each broken link is listed).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';

const dist = resolve(process.argv[2] ?? 'dist');
if (!existsSync(dist) || !statSync(dist).isDirectory()) {
  console.error(`check-links: ${dist} does not exist; run npm run build first`);
  process.exit(1);
}

function htmlFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...htmlFiles(path));
    else if (name.endsWith('.html')) out.push(path);
  }
  return out;
}

/** The site path a built file is served at: dist/docs/index.html -> /docs/. */
function urlPath(file) {
  const rel = relative(dist, file).split(sep).join('/');
  return '/' + (rel === 'index.html' ? '' : rel.endsWith('/index.html') ? rel.slice(0, -'index.html'.length) : rel);
}

/** The built file a site path is served from, or null. */
function fileFor(pathname) {
  const clean = decodeURIComponent(pathname);
  const candidates = clean.endsWith('/')
    ? [join(dist, clean, 'index.html')]
    : [join(dist, clean), join(dist, clean, 'index.html'), join(dist, `${clean}.html`)];
  return candidates.find((c) => existsSync(c) && statSync(c).isFile()) ?? null;
}

const idCache = new Map();
function ids(file) {
  if (!idCache.has(file)) {
    const found = new Set();
    for (const m of readFileSync(file, 'utf8').matchAll(/\sid="([^"]*)"/g)) found.add(m[1]);
    idCache.set(file, found);
  }
  return idCache.get(file);
}

const decode = (s) => s.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'");

const broken = [];
let checked = 0;
for (const file of htmlFiles(dist)) {
  const page = urlPath(file);
  const html = readFileSync(file, 'utf8');
  for (const m of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
    const raw = decode(m[1]);
    if (!raw || /^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) continue; // other schemes and sites
    checked++;
    const url = new URL(raw, `https://site.invalid${page}`);
    const target = fileFor(url.pathname);
    if (!target) {
      broken.push(`${page}: ${raw} (no such page or file)`);
      continue;
    }
    const fragment = decodeURIComponent(url.hash.slice(1));
    if (fragment && target.endsWith('.html') && !ids(target).has(fragment)) {
      broken.push(`${page}: ${raw} (no id "${fragment}" on ${url.pathname})`);
    }
  }
}

if (broken.length) {
  console.error(`check-links: ${broken.length} broken internal link(s):`);
  for (const b of broken) console.error(`  ${b}`);
  process.exit(1);
}
console.log(`check-links: ${checked} internal links resolve`);
