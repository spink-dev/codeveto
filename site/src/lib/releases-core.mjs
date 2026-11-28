/**
 * Pure release helpers shared by the build (src/lib/releases.ts) and the browser
 * island (src/components/releases/ReleasePanel.tsx). No I/O here, so the logic can be
 * tested with `node --test` (src/lib/releases-core.test.mjs). Types: releases-core.d.mts.
 */

const SHA256_HEX = /^[0-9a-f]{64}$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/;

/** @param {unknown} value */
function str(value) {
  return typeof value === 'string' ? value : '';
}

/**
 * The hex SHA-256 from the API `digest` field ("sha256:<hex>"), or null.
 * @param {unknown} digest
 */
export function sha256FromDigest(digest) {
  if (typeof digest !== 'string') return null;
  const m = /^sha256:([0-9a-fA-F]{64})$/.exec(digest.trim());
  const hex = m?.[1]?.toLowerCase() ?? null;
  return hex && SHA256_HEX.test(hex) ? hex : null;
}

/** "v0.1.0" -> "0.1.0". @param {string} tag */
export function versionFromTag(tag) {
  return tag.replace(/^v(?=\d)/, '');
}

/** @param {unknown} value */
export function isCommitSha(value) {
  return typeof value === 'string' && COMMIT_SHA.test(value);
}

/**
 * One asset from the GitHub API, or null when it lacks a name or URL.
 * @param {any} raw
 */
export function normaliseAsset(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const name = str(raw.name);
  const url = str(raw.browser_download_url);
  if (!name || !url.startsWith('https://')) return null;
  const size = typeof raw.size === 'number' && Number.isFinite(raw.size) && raw.size >= 0 ? raw.size : 0;
  return {
    name,
    size,
    browser_download_url: url,
    digest: sha256FromDigest(raw.digest),
    content_type: str(raw.content_type) || 'application/octet-stream',
  };
}

/**
 * One release from the GitHub API, or null when it is a draft, a prerelease or malformed.
 * @param {any} raw
 */
export function normaliseRelease(raw) {
  if (!raw || typeof raw !== 'object') return null;
  if (raw.draft === true || raw.prerelease === true) return null;
  const tag = str(raw.tag_name);
  const published = str(raw.published_at);
  const htmlUrl = str(raw.html_url);
  if (!tag || !published || Number.isNaN(Date.parse(published)) || !htmlUrl.startsWith('https://')) return null;
  const assets = Array.isArray(raw.assets) ? raw.assets.map(normaliseAsset).filter((a) => a !== null) : [];
  assets.sort((a, b) => a.name.localeCompare(b.name, 'en'));
  return {
    tag,
    version: versionFromTag(tag),
    name: str(raw.name) || tag,
    published_at: new Date(published).toISOString(),
    html_url: htmlUrl,
    body: str(raw.body),
    assets,
  };
}

/**
 * Published releases, newest first: drafts, prereleases and malformed entries removed,
 * duplicate tags dropped (first wins).
 * @param {unknown} rawList
 */
export function selectReleases(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of rawList) {
    const release = normaliseRelease(raw);
    if (!release || seen.has(release.tag)) continue;
    seen.add(release.tag);
    out.push(release);
  }
  out.sort((a, b) => Date.parse(b.published_at) - Date.parse(a.published_at) || b.tag.localeCompare(a.tag, 'en'));
  return out;
}

/**
 * The release to show as latest. Keeps `preferredTag` (the build's /releases/latest
 * answer) while it is still listed and nothing newer exists; otherwise the newest.
 * @param {ReturnType<typeof selectReleases>} releases
 * @param {string | null} [preferredTag]
 */
export function pickLatest(releases, preferredTag = null) {
  const newest = releases[0] ?? null;
  if (!newest || !preferredTag) return newest;
  const preferred = releases.find((r) => r.tag === preferredTag);
  if (!preferred) return newest;
  return Date.parse(newest.published_at) > Date.parse(preferred.published_at) ? newest : preferred;
}

/**
 * Latest first, then the rest in list order.
 * @param {ReturnType<typeof selectReleases>} releases
 * @param {ReturnType<typeof pickLatest>} latest
 */
export function orderWithLatest(releases, latest) {
  if (!latest) return releases;
  return [latest, ...releases.filter((r) => r.tag !== latest.tag)];
}

/**
 * Stable key for "did anything visible change". Body text is excluded on purpose:
 * the download page does not show notes.
 * @param {ReturnType<typeof selectReleases>} releases
 */
export function releasesKey(releases) {
  return JSON.stringify(
    releases.map((r) => [
      r.tag,
      r.published_at,
      r.html_url,
      r.assets.map((a) => [a.name, a.size, a.digest, a.browser_download_url]),
    ]),
  );
}

/**
 * File size for the assets table: bytes below 1 KB, else KB or MB with one decimal (1024 base).
 * @param {number} bytes
 */
export function formatSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

const DATE_FORMAT = new Intl.DateTimeFormat('en-US', { dateStyle: 'long', timeZone: 'UTC' });

/** Absolute en-US date in UTC, e.g. "November 28, 2026". @param {string} iso */
export function formatDate(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? '' : DATE_FORMAT.format(t);
}
