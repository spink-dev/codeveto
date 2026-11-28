import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  formatDate,
  formatSize,
  isCommitSha,
  normaliseRelease,
  orderWithLatest,
  pickLatest,
  releasesKey,
  selectReleases,
  sha256FromDigest,
  versionFromTag,
} from '../src/lib/releases-core.mjs';

const HEX = 'ab'.repeat(32);

function raw(overrides = {}) {
  return {
    tag_name: 'v0.1.0',
    name: 'CodeVeto 0.1.0',
    draft: false,
    prerelease: false,
    published_at: '2026-11-20T10:00:00Z',
    html_url: 'https://github.com/spink-dev/codeveto/releases/tag/v0.1.0',
    body: '### Added\n\n- Everything',
    assets: [
      {
        name: 'codeveto-0.1.0.tar.gz',
        size: 52_000,
        content_type: 'application/gzip',
        digest: `sha256:${HEX.toUpperCase()}`,
        browser_download_url: 'https://github.com/spink-dev/codeveto/releases/download/v0.1.0/codeveto-0.1.0.tar.gz',
      },
      {
        name: 'SHA256SUMS',
        size: 200,
        content_type: 'text/plain',
        browser_download_url: 'https://github.com/spink-dev/codeveto/releases/download/v0.1.0/SHA256SUMS',
      },
    ],
    ...overrides,
  };
}

test('normaliseRelease keeps the typed fields and sorts assets by name', () => {
  const r = normaliseRelease(raw());
  assert.ok(r);
  assert.equal(r.tag, 'v0.1.0');
  assert.equal(r.version, '0.1.0');
  assert.equal(r.name, 'CodeVeto 0.1.0');
  assert.equal(r.published_at, '2026-11-20T10:00:00.000Z');
  assert.equal(r.body, '### Added\n\n- Everything');
  assert.deepEqual(
    r.assets.map((a) => a.name),
    ['codeveto-0.1.0.tar.gz', 'SHA256SUMS'].sort((a, b) => a.localeCompare(b, 'en')),
  );
  const tarball = r.assets.find((a) => a.name.endsWith('.tar.gz'));
  assert.equal(tarball?.digest, HEX);
  assert.equal(tarball?.size, 52_000);
  assert.equal(r.assets.find((a) => a.name === 'SHA256SUMS')?.digest, null);
});

test('drafts, prereleases and malformed releases are dropped', () => {
  assert.equal(normaliseRelease(raw({ draft: true })), null);
  assert.equal(normaliseRelease(raw({ prerelease: true })), null);
  assert.equal(normaliseRelease(raw({ tag_name: '' })), null);
  assert.equal(normaliseRelease(raw({ published_at: null })), null);
  assert.equal(normaliseRelease(raw({ html_url: 'javascript:alert(1)' })), null);
  assert.equal(normaliseRelease(null), null);
  assert.equal(normaliseRelease('v1'), null);
});

test('assets without an https download URL are dropped', () => {
  const r = normaliseRelease(
    raw({ assets: [{ name: 'x.whl', size: 1, browser_download_url: 'http://example.invalid/x.whl' }, { size: 1 }] }),
  );
  assert.deepEqual(r?.assets, []);
});

test('selectReleases filters, de-duplicates and sorts newest first', () => {
  const list = selectReleases([
    raw({ tag_name: 'v0.1.0', published_at: '2026-11-20T10:00:00Z' }),
    raw({ tag_name: 'v0.2.0-rc.1', prerelease: true, published_at: '2026-11-25T10:00:00Z' }),
    raw({ tag_name: 'v0.3.0', draft: true, published_at: null }),
    raw({ tag_name: 'v0.1.1', published_at: '2026-11-22T10:00:00Z' }),
    raw({ tag_name: 'v0.1.0', published_at: '2026-11-21T10:00:00Z' }),
  ]);
  assert.deepEqual(
    list.map((r) => r.tag),
    ['v0.1.1', 'v0.1.0'],
  );
  assert.equal(list[1]?.published_at, '2026-11-20T10:00:00.000Z');
  assert.deepEqual(selectReleases({ message: 'Not Found' }), []);
});

test('pickLatest keeps the preferred tag unless something newer is listed', () => {
  const list = selectReleases([
    raw({ tag_name: 'v0.1.1', published_at: '2026-11-22T10:00:00Z' }),
    raw({ tag_name: 'v0.1.0', published_at: '2026-11-20T10:00:00Z' }),
  ]);
  assert.equal(pickLatest(list, 'v0.1.1')?.tag, 'v0.1.1');
  assert.equal(pickLatest(list, 'v0.1.0')?.tag, 'v0.1.1');
  assert.equal(pickLatest(list, 'v9.9.9')?.tag, 'v0.1.1');
  assert.equal(pickLatest(list)?.tag, 'v0.1.1');
  assert.equal(pickLatest([], 'v0.1.0'), null);
  const ordered = orderWithLatest(list, list[1] ?? null);
  assert.deepEqual(
    ordered.map((r) => r.tag),
    ['v0.1.0', 'v0.1.1'],
  );
});

test('releasesKey changes when a visible field changes and ignores notes', () => {
  const a = selectReleases([raw()]);
  const notes = selectReleases([raw({ body: 'different' })]);
  const asset = selectReleases([raw({ assets: [] })]);
  assert.equal(releasesKey(a), releasesKey(notes));
  assert.notEqual(releasesKey(a), releasesKey(asset));
});

test('digest, version and SHA helpers', () => {
  assert.equal(sha256FromDigest(`sha256:${HEX}`), HEX);
  assert.equal(sha256FromDigest('sha512:abc'), null);
  assert.equal(sha256FromDigest(`sha256:${HEX}0`), null);
  assert.equal(sha256FromDigest(undefined), null);
  assert.equal(versionFromTag('v1.2.3'), '1.2.3');
  assert.equal(versionFromTag('release-1'), 'release-1');
  assert.equal(isCommitSha('0123456789abcdef0123456789abcdef01234567'), true);
  assert.equal(isCommitSha('v0.1'), false);
});

test('formatSize and formatDate', () => {
  assert.equal(formatSize(512), '512 B');
  assert.equal(formatSize(2048), '2.0 KB');
  assert.equal(formatSize(1536 * 1024), '1.5 MB');
  assert.equal(formatDate('2026-11-28T23:30:00Z'), 'November 28, 2026');
  assert.equal(formatDate('nope'), '');
});

test('the committed fixture normalises to one published release', () => {
  const fixture = JSON.parse(readFileSync(new URL('../src/data/releases.fixture.json', import.meta.url), 'utf8'));
  const list = selectReleases(fixture.releases);
  assert.equal(list.length, 1);
  assert.equal(normaliseRelease(fixture.latest)?.tag, 'v0.0.0');
  assert.ok(isCommitSha(fixture.tagCommits['v0.0.0']));
  assert.ok(list[0]?.assets.every((a) => a.digest !== null || a.name === 'SHA256SUMS'));
});
