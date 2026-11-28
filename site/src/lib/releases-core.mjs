/**
 * Pure release helpers shared by the build (src/lib/releases.ts) and the browser
 * island (src/components/releases/ReleasePanel.tsx). No I/O here, so the logic can be
 * tested with `node --test` (site/tests/releases-core.test.mjs). Types: releases-core.d.mts.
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
 * Latest first, then the rest in list order.
 * @param {ReturnType<typeof selectReleases>} releases
 * @param {import('./releases-core.d.mts').Release | null} latest
 */
export function orderWithLatest(releases, latest) {
  if (!latest) return releases;
  return [latest, ...releases.filter((r) => r.tag !== latest.tag)];
}

/**
 * Combine the two GitHub answers into what the pages show. "Latest" is always GitHub's
 * /releases/latest, never the newest entry in the list (a backport published after it
 * must not replace it).
 *
 * @param {unknown} latestRaw Body of /releases/latest, or null when it answered 404.
 * @param {unknown} listRaw Body of /releases?per_page=100.
 * @returns {{ latest: import('./releases-core.d.mts').Release | null, releases: import('./releases-core.d.mts').Release[] }}
 * @throws {Error} When /releases/latest answered with an unusable release.
 */
export function assembleReleases(latestRaw, listRaw) {
  const list = selectReleases(listRaw);
  if (latestRaw === null) return { latest: null, releases: list };
  const fromLatest = normaliseRelease(latestRaw);
  if (!fromLatest) throw new Error('GET /releases/latest returned an unusable release');
  const latest = list.find((r) => r.tag === fromLatest.tag) ?? fromLatest;
  const all = list.some((r) => r.tag === latest.tag) ? list : [latest, ...list];
  return { latest, releases: orderWithLatest(all, latest) };
}

/** @param {import('./releases-core.d.mts').Release[]} releases */
function tagSet(releases) {
  return releases
    .map((r) => r.tag)
    .sort()
    .join('\n');
}

/**
 * What the browser island should show after its refresh, or null to keep the build-time
 * content. Swaps only when the latest tag or the set of tags differs from the build;
 * list order alone never causes a swap. A 404 from /releases/latest (latestRaw null) and
 * an empty list are treated as "no information".
 *
 * @param {{ latestTag: string | null, releases: import('./releases-core.d.mts').Release[] }} build
 * @param {unknown} latestRaw Body of /releases/latest, or null when it answered 404.
 * @param {unknown} listRaw Body of /releases?per_page=100.
 */
export function refreshedReleases(build, latestRaw, listRaw) {
  if (latestRaw === null) return null;
  const fresh = assembleReleases(latestRaw, listRaw);
  if (!fresh.latest) return null;
  if (fresh.latest.tag === build.latestTag && tagSet(fresh.releases) === tagSet(build.releases)) return null;
  return fresh;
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
