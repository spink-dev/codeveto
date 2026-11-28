/**
 * Build-time release data from GitHub Releases (SPEC 12, "Releases (always from GitHub)").
 *
 * Fetches /releases/latest and /releases?per_page=100, drops drafts and prereleases and
 * resolves the latest tag to its commit SHA (for the pinned Action snippet).
 *
 * Policy:
 * - 404 on /releases/latest means "no release yet", a valid state.
 * - Any other error fails the build when VERCEL_ENV=production or CODEVETO_RELEASES_STRICT=1
 *   (Vercel then keeps the last good deployment); otherwise it logs a warning and uses the
 *   committed fixture (src/data/releases.fixture.json).
 * - CODEVETO_RELEASES_FIXTURE=1 always uses the fixture (CI).
 * - GITHUB_TOKEN, when set, is sent as a bearer token (read-only token in the Vercel env).
 *
 * The result is memoised for the whole build.
 */
import { REPO } from '../config';
import fixture from '../data/releases.fixture.json';
import { isCommitSha, normaliseRelease, orderWithLatest, pickLatest, selectReleases } from './releases-core.mjs';
import type { Release } from './releases-core.mjs';

export type { Release, ReleaseAsset } from './releases-core.mjs';

export type ReleaseData = {
  /** The latest published release, or null when none exists yet. */
  latest: Release | null;
  /** Every published release, latest first. */
  releases: Release[];
  /** Commit SHA the latest release tag points at, or null without a release. */
  latestCommit: string | null;
  source: 'github' | 'fixture';
};

const API = 'https://api.github.com';
const TIMEOUT_MS = 15_000;
/** Annotated tags can point at other tags; stop after a few hops. */
const MAX_TAG_HOPS = 5;

type Env = Record<string, string | undefined>;

function env(): Env {
  return (globalThis as { process?: { env?: Env } }).process?.env ?? {};
}

class NotFound extends Error {}

async function getJson(path: string, token: string | undefined): Promise<unknown> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'codeveto-site-build',
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${API}${path}`, { headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (res.status === 404) throw new NotFound(`GET ${path}: 404`);
  if (!res.ok) throw new Error(`GET ${path}: HTTP ${res.status} ${res.statusText}`);
  return res.json();
}

function field(value: unknown, key: string): unknown {
  return value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined;
}

/** Commit SHA for a tag, dereferencing annotated tags. */
async function resolveTagCommit(tag: string, token: string | undefined): Promise<string> {
  let object = field(await getJson(`/repos/${REPO}/git/ref/tags/${encodeURIComponent(tag)}`, token), 'object');
  for (let hop = 0; hop < MAX_TAG_HOPS; hop++) {
    const type = field(object, 'type');
    const sha = field(object, 'sha');
    if (type === 'commit' && isCommitSha(sha)) return sha;
    if (type !== 'tag' || !isCommitSha(sha)) break;
    object = field(await getJson(`/repos/${REPO}/git/tags/${sha}`, token), 'object');
  }
  throw new Error(`tag ${tag} does not resolve to a commit`);
}

async function fromGitHub(): Promise<ReleaseData> {
  const token = env().GITHUB_TOKEN || undefined;
  let latestRaw: unknown = null;
  try {
    latestRaw = await getJson(`/repos/${REPO}/releases/latest`, token);
  } catch (err) {
    if (!(err instanceof NotFound)) throw err;
  }
  const releases = selectReleases(await getJson(`/repos/${REPO}/releases?per_page=100`, token));
  if (latestRaw === null) return { latest: null, releases, latestCommit: null, source: 'github' };

  const fromLatest = normaliseRelease(latestRaw);
  if (!fromLatest) throw new Error('GET /releases/latest returned an unusable release');
  const latest = releases.find((r) => r.tag === fromLatest.tag) ?? fromLatest;
  const all = orderWithLatest(releases.some((r) => r.tag === latest.tag) ? releases : [latest, ...releases], latest);
  const latestCommit = await resolveTagCommit(latest.tag, token);
  return { latest, releases: all, latestCommit, source: 'github' };
}

function fromFixture(): ReleaseData {
  const releases = selectReleases(fixture.releases);
  const preferred = normaliseRelease(fixture.latest)?.tag ?? null;
  const latest = pickLatest(releases, preferred);
  const commits: Record<string, string> = fixture.tagCommits;
  const sha = latest ? commits[latest.tag] : undefined;
  return {
    latest,
    releases: orderWithLatest(releases, latest),
    latestCommit: isCommitSha(sha) ? sha : null,
    source: 'fixture',
  };
}

async function load(): Promise<ReleaseData> {
  const e = env();
  if (e.CODEVETO_RELEASES_FIXTURE === '1') return fromFixture();
  try {
    return await fromGitHub();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (e.VERCEL_ENV === 'production' || e.CODEVETO_RELEASES_STRICT === '1') {
      throw new Error(`GitHub Releases unavailable, failing the build: ${message}`, { cause: err });
    }
    console.warn(`[releases] GitHub Releases unavailable (${message}); using src/data/releases.fixture.json`);
    return fromFixture();
  }
}

let cached: Promise<ReleaseData> | undefined;

/** Release data for this build (fetched once, then reused by every page). */
export function getReleaseData(): Promise<ReleaseData> {
  cached ??= load();
  return cached;
}
