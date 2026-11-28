#!/usr/bin/env node
/**
 * CSP check for the built site. The Content-Security-Policy in vercel.json allows inline
 * scripts only by sha256 hash, so a changed inline script would be blocked in production
 * without any build error. This check recomputes the hash of every inline script in
 * dist/**\/*.html and fails when the script-src hashes in vercel.json differ (missing or
 * extra). It also fails on inline event handler attributes (onclick= and the like) and
 * javascript: URLs, which no hash can allow.
 *
 * Usage: node scripts/check-csp.mjs [dist-dir] [vercel.json]   (run after `astro build`)
 * Exit 0 when the policy matches the build, 1 otherwise (each problem is listed).
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';

const dist = resolve(process.argv[2] ?? 'dist');
const vercelPath = resolve(process.argv[3] ?? 'vercel.json');
if (!existsSync(dist) || !statSync(dist).isDirectory()) {
  console.error(`check-csp: ${dist} does not exist; run npm run build first`);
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

/** The CSP vercel.json sends on every route (source "/(.*)"). */
function policy() {
  const config = JSON.parse(readFileSync(vercelPath, 'utf8'));
  for (const rule of config.headers ?? []) {
    if (rule.source !== '/(.*)') continue;
    const header = (rule.headers ?? []).find((h) => h.key.toLowerCase() === 'content-security-policy');
    if (header) return header.value;
  }
  return null;
}

/** The value of one attribute in a start tag's attribute text, or null. */
function attr(attrs, name) {
  const m = attrs.match(new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return m ? (m[1] ?? m[2] ?? m[3]) : attrs.match(new RegExp(`(?:^|\\s)${name}(?:\\s|$)`, 'i')) ? '' : null;
}

// Script types the browser executes (or, for importmap and speculationrules, still checks
// against script-src). Data blocks such as application/ld+json need no hash.
const CHECKED_TYPES = /^(?:|module|importmap|speculationrules|(?:text|application)\/(?:x-)?(?:java|ecma)script)$/i;

const problems = [];
let suggestion = null; // the script-src that would match this build
const found = new Map(); // hash -> pages that carry it

for (const file of htmlFiles(dist)) {
  const page = '/' + relative(dist, file).split(sep).join('/');
  // The HTML parser normalises CRLF to LF before the browser hashes a script.
  const html = readFileSync(file, 'utf8').replace(/\r\n?/g, '\n');

  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    const [, attrs, body] = m;
    if (attr(attrs, 'src') !== null) continue;
    if (!CHECKED_TYPES.test((attr(attrs, 'type') ?? '').trim())) continue;
    const hash = `sha256-${createHash('sha256').update(body, 'utf8').digest('base64')}`;
    if (!found.has(hash)) found.set(hash, { pages: new Set(), sample: body.trim().slice(0, 70) });
    found.get(hash).pages.add(page);
  }

  // Start tags outside script and style bodies (their text may quote markup).
  const markup = html.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '<$1>');
  for (const tag of markup.matchAll(/<[a-z][\w:-]*((?:\s+[^\s=>"'/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"']+))?)*)\s*\/?>/gi)) {
    for (const a of tag[1].matchAll(/\s([^\s=>"'/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+)))?/g)) {
      const name = a[1].toLowerCase();
      const value = (a[2] ?? a[3] ?? a[4] ?? '').trim();
      if (/^on[a-z]+$/.test(name)) problems.push(`${page}: inline event handler ${name}= (move it to a script module)`);
      else if (/^(?:href|src|action|formaction|xlink:href)$/.test(name) && /^javascript:/i.test(value)) {
        problems.push(`${page}: javascript: URL in ${name}= (move it to a script module)`);
      }
    }
  }
}

const csp = policy();
if (csp === null) {
  problems.push(`${relative(process.cwd(), vercelPath)}: no Content-Security-Policy header for source "/(.*)"`);
} else {
  const scriptSrc = csp
    .split(';')
    .map((d) => d.trim().split(/\s+/))
    .find((d) => d[0].toLowerCase() === 'script-src');
  const before = problems.length;
  const allowed = new Set((scriptSrc ?? []).slice(1).filter((s) => /^'sha256-/.test(s)).map((s) => s.slice(1, -1)));
  for (const [hash, { pages, sample }] of found) {
    if (!allowed.has(hash)) {
      problems.push(`script-src lacks '${hash}' (inline script on ${[...pages].sort().join(', ')}: ${JSON.stringify(sample)})`);
    }
  }
  for (const hash of allowed) {
    if (!found.has(hash)) problems.push(`script-src allows '${hash}', which no inline script in the build has`);
  }
  if (problems.length > before && scriptSrc) {
    const keep = scriptSrc.slice(1).filter((s) => !/^'sha256-/.test(s));
    const hashes = [...found.keys()].sort().map((h) => `'${h}'`);
    suggestion = ['script-src', ...keep, ...hashes].join(' ');
  }
}

if (problems.length > 0) {
  console.error(`check-csp: ${problems.length} problem(s)`);
  for (const p of problems) console.error(`  ${p}`);
  if (suggestion) console.error(`script-src matching this build:\n  ${suggestion}`);
  process.exit(1);
}
console.log(`check-csp: ${found.size} inline script hash(es) match vercel.json; no inline handlers`);
