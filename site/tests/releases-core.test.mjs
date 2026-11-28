import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  assembleReleases,
  formatDate,
  formatSize,
  isCommitSha,
  normaliseRelease,
  orderWithLatest,
  refreshedReleases,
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

function rel(tag, published_at) {
  return raw({ tag_name: tag, published_at, html_url: `https://github.com/spink-dev/codeveto/releases/tag/${tag}` });
}

test('assembleReleases takes latest from /releases/latest, not from list order', () => {
  const list = [rel('v0.1.5', '2026-11-26T10:00:00Z'), rel('v0.2.0', '2026-11-25T10:00:00Z')];
  const { latest, releases } = assembleReleases(rel('v0.2.0', '2026-11-25T10:00:00Z'), list);
  assert.equal(latest?.tag, 'v0.2.0');
  assert.deepEqual(
    releases.map((r) => r.tag),
    ['v0.2.0', 'v0.1.5'],
  );
});

test('assembleReleases handles 404, a latest missing from the list and a bad latest', () => {
  const none = assembleReleases(null, [rel('v0.1.0', '2026-11-20T10:00:00Z')]);
  assert.equal(none.latest, null);
  assert.deepEqual(
    none.releases.map((r) => r.tag),
    ['v0.1.0'],
  );
  const unlisted = assembleReleases(rel('v0.2.0', '2026-11-25T10:00:00Z'), [rel('v0.1.0', '2026-11-20T10:00:00Z')]);
  assert.deepEqual(
    unlisted.releases.map((r) => r.tag),
    ['v0.2.0', 'v0.1.0'],
  );
  assert.throws(() => assembleReleases({ tag_name: 'v1' }, []), /unusable/);
});

test('orderWithLatest puts latest first and keeps the rest in order', () => {
  const list = selectReleases([rel('v0.1.1', '2026-11-22T10:00:00Z'), rel('v0.1.0', '2026-11-20T10:00:00Z')]);
  assert.deepEqual(
    orderWithLatest(list, list[1] ?? null).map((r) => r.tag),
    ['v0.1.0', 'v0.1.1'],
  );
  assert.equal(orderWithLatest(list, null), list);
});

test('refresh: a backport published after the latest does not swap and v0.2.0 stays latest', () => {
  const build = assembleReleases(rel('v0.2.0', '2026-11-25T10:00:00Z'), [
    rel('v0.2.0', '2026-11-25T10:00:00Z'),
    rel('v0.1.5', '2026-11-26T10:00:00Z'),
  ]);
  assert.equal(build.latest?.tag, 'v0.2.0');
  const fresh = refreshedReleases(
    { latestTag: build.latest?.tag ?? null, releases: build.releases },
    rel('v0.2.0', '2026-11-25T10:00:00Z'),
    [rel('v0.1.5', '2026-11-26T10:00:00Z'), rel('v0.2.0', '2026-11-25T10:00:00Z')],
  );
  assert.equal(fresh, null);
  assert.equal(build.releases[0]?.tag, 'v0.2.0');
});

test('refresh: a genuinely newer latest swaps', () => {
  const build = assembleReleases(rel('v0.2.0', '2026-11-25T10:00:00Z'), [rel('v0.2.0', '2026-11-25T10:00:00Z')]);
  const fresh = refreshedReleases(
    { latestTag: 'v0.2.0', releases: build.releases },
    rel('v0.3.0', '2026-11-27T10:00:00Z'),
    [rel('v0.3.0', '2026-11-27T10:00:00Z'), rel('v0.2.0', '2026-11-25T10:00:00Z')],
  );
  assert.ok(fresh);
  assert.equal(fresh.latest.tag, 'v0.3.0');
  assert.deepEqual(
    fresh.releases.map((r) => r.tag),
    ['v0.3.0', 'v0.2.0'],
  );
});

test('refresh: a new tag in the list swaps; a 404 keeps the build; reordering alone does not', () => {
  const build = { latestTag: 'v0.2.0', releases: selectReleases([rel('v0.2.0', '2026-11-25T10:00:00Z')]) };
  const backport = refreshedReleases(build, rel('v0.2.0', '2026-11-25T10:00:00Z'), [
    rel('v0.1.6', '2026-11-27T10:00:00Z'),
    rel('v0.2.0', '2026-11-25T10:00:00Z'),
  ]);
  assert.equal(backport?.latest.tag, 'v0.2.0');
  assert.deepEqual(
    backport?.releases.map((r) => r.tag),
    ['v0.2.0', 'v0.1.6'],
  );
  assert.equal(refreshedReleases(build, null, [rel('v0.2.0', '2026-11-25T10:00:00Z')]), null);
  assert.equal(refreshedReleases(build, null, []), null);
  const two = {
    latestTag: 'v0.2.0',
    releases: selectReleases([rel('v0.2.0', '2026-11-25T10:00:00Z'), rel('v0.1.0', '2026-11-20T10:00:00Z')]),
  };
  assert.equal(
    refreshedReleases(two, rel('v0.2.0', '2026-11-25T10:00:00Z'), [
      rel('v0.1.0', '2026-11-20T10:00:00Z'),
      rel('v0.2.0', '2026-11-25T10:00:00Z'),
    ]),
    null,
  );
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
