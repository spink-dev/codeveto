/** Types for releases-core.mjs. */

export type ReleaseAsset = {
  name: string;
  size: number;
  browser_download_url: string;
  /** Lowercase hex SHA-256 from the API `digest` field, or null when GitHub did not report one. */
  digest: string | null;
  content_type: string;
};

export type Release = {
  tag: string;
  version: string;
  name: string;
  /** ISO 8601, UTC. */
  published_at: string;
  html_url: string;
  /** Release notes, Markdown. */
  body: string;
  assets: ReleaseAsset[];
};

export function sha256FromDigest(digest: unknown): string | null;
export function versionFromTag(tag: string): string;
export function isCommitSha(value: unknown): value is string;
export function normaliseAsset(raw: unknown): ReleaseAsset | null;
export function normaliseRelease(raw: unknown): Release | null;
export function selectReleases(rawList: unknown): Release[];
export function orderWithLatest(releases: Release[], latest: Release | null): Release[];
export function assembleReleases(latestRaw: unknown, listRaw: unknown): { latest: Release | null; releases: Release[] };
export function refreshedReleases(
  build: { latestTag: string | null; releases: Release[] },
  latestRaw: unknown,
  listRaw: unknown,
): { latest: Release; releases: Release[] } | null;
export function formatSize(bytes: number): string;
export function formatDate(iso: string): string;
