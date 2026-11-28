import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSafeMarkdown, isSafeLink } from '../src/lib/markdown-core.mjs';

const md = createSafeMarkdown();
const render = (source) => md.render(source);

test('isSafeLink allows http, https, mailto and relative URLs', () => {
  for (const url of [
    'https://github.com/spink-dev/codeveto',
    'http://example.com/',
    'mailto:security@example.com',
    '/docs/',
    'docs/ci/',
    '../x',
    '#configuration',
    '?q=1',
    '//example.com/path',
  ]) {
    assert.equal(isSafeLink(url), true, url);
  }
});

test('isSafeLink refuses every other scheme, however it is spelt', () => {
  for (const url of [
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    ' javascript:alert(1)',
    'java\tscript:alert(1)',
    'java\nscript:alert(1)',
    '\u0001javascript:alert(1)',
    'vbscript:msgbox(1)',
    'data:text/html,<script>alert(1)</script>',
    'data:image/png;base64,iVBORw0KGgo=',
    'data:image/svg+xml,<svg onload=alert(1)>',
    'file:///etc/passwd',
    'blob:https://example.com/1',
    'ftp://example.com/',
  ]) {
    assert.equal(isSafeLink(url), false, JSON.stringify(url));
  }
  assert.equal(isSafeLink(undefined), false);
  assert.equal(isSafeLink(42), false);
});

test('raw HTML in the source is escaped, never emitted', () => {
  const html = render('<img src=x onerror=alert(1)>\n\n<script>alert(1)</script>\n\ntext <b onclick="x()">bold</b>');
  assert.doesNotMatch(html, /<img|<script|<b /);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&lt;script&gt;/);
});

test('links with unsafe schemes are not rendered as links', () => {
  for (const source of [
    '[a](javascript:alert(1))',
    '[a](&#106;avascript:alert(1))',
    '[a](data:image/png;base64,iVBORw0KGgo=)',
    '![i](data:image/png;base64,iVBORw0KGgo=)',
    '[a](vbscript:x)',
    '<javascript:alert(1)>',
    '<data:text/html,x>',
    '[a][r]\n\n[r]: javascript:alert(1)',
  ]) {
    const html = render(source);
    assert.doesNotMatch(html, /<a |<img /, `${JSON.stringify(source)} -> ${html}`);
  }
});

test('a tab inside a scheme is percent-encoded, leaving a harmless relative URL', () => {
  const html = render('[a](<java\tscript:alert(1)>)');
  const href = /href="([^"]*)"/.exec(html)?.[1];
  assert.equal(href, 'java%09script:alert(1)');
  assert.equal(new URL(href, 'https://codeveto.x47.dev/changelog/').protocol, 'https:');
});

test('safe links and images still render', () => {
  assert.equal(render('[docs](/docs/)').trim(), '<p><a href="/docs/">docs</a></p>');
  assert.equal(
    render('<https://github.com/spink-dev/codeveto>').trim(),
    '<p><a href="https://github.com/spink-dev/codeveto">https://github.com/spink-dev/codeveto</a></p>',
  );
  assert.match(render('![logo](/logo.svg)'), /<img src="\/logo.svg" alt="logo">/);
});

test('bare URLs are not linkified', () => {
  assert.equal(render('see https://example.com').trim(), '<p>see https://example.com</p>');
});

test('attribute values from the source are escaped', () => {
  const html = render('[a](https://example.com/"onmouseover="x "t\\" onclick=\\"y")');
  assert.doesNotMatch(html, /" onmouseover=|" onclick=/);
  assert.match(html, /href="https:\/\/example.com\/%22onmouseover=%22x"/);
  assert.match(html, /title="t&quot; onclick=&quot;y"/);
  const code = render('```"><img src=x>\ncode\n```');
  assert.doesNotMatch(code, /<img/);
});
