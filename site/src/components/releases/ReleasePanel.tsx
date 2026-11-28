/**
 * Latest release, its files and older releases for the download page.
 *
 * Rendered at build time from GitHub Releases, so the page is complete without JS.
 * Hydrated with client:idle: once per page view it re-reads /releases/latest and
 * /releases from the public GitHub API (in parallel) and swaps in the new data only when
 * the latest tag or the set of tags differs from the build. "Latest" is GitHub's
 * /releases/latest, as at build time. A 404 from /releases/latest and any error keep the
 * build-time content. Before a swap the latest-release block keeps at least
 * its current height, so the content around it does not move up.
 *
 * `children` is the empty state (Astro markup), shown when there is no release.
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import {
  formatDate,
  formatSize,
  refreshedReleases,
  type Release,
} from '../../lib/releases-core.mjs';
import CopyDigest from './CopyDigest';
import './release-panel.css';

type Props = {
  /** Build-time releases, latest first. */
  releases: Release[];
  /** Build-time latest tag (from /releases/latest), or null. */
  latestTag: string | null;
  /** owner/name */
  repo: string;
  children?: ReactNode;
};

type View = { releases: Release[]; latest: Release | null; minHeight?: number };

const FETCH_TIMEOUT_MS = 10_000;
/** One refresh per page view, even if the island were mounted twice. */
let refreshStarted = false;

const API_HEADERS = { Accept: 'application/vnd.github+json' };

/** JSON body, or null on 404. */
async function fetchJson(url: string, allow404: boolean): Promise<unknown> {
  const res = await fetch(url, { headers: API_HEADERS, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (allow404 && res.status === 404) return null;
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/** Both GitHub answers, fetched in parallel: [/releases/latest or null on 404, /releases]. */
function fetchFromGitHub(repo: string): Promise<[unknown, unknown]> {
  const base = `https://api.github.com/repos/${repo}`;
  return Promise.all([fetchJson(`${base}/releases/latest`, true), fetchJson(`${base}/releases?per_page=100`, false)]);
}

function initialView(releases: Release[], latestTag: string | null): View {
  const latest = latestTag ? (releases.find((r) => r.tag === latestTag) ?? null) : null;
  return { releases, latest };
}

function shortDigest(hex: string): string {
  return `${hex.slice(0, 12)}…`;
}

function AssetsTable({ release }: { release: Release }) {
  if (release.assets.length === 0) {
    return <p className="rel-note">This release has no files attached.</p>;
  }
  return (
    <div className="rel-table-wrap" role="region" aria-label={`Files in v${release.version}`} tabIndex={0}>
      <table className="rel-table" role="table">
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" role="columnheader">
              File
            </th>
            <th scope="col" role="columnheader" className="rel-num">
              Size
            </th>
            <th scope="col" role="columnheader">
              SHA-256
            </th>
            <th scope="col" role="columnheader">
              <span className="vh">Download</span>
            </th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          {release.assets.map((a, i) => {
            const digestId = `rel-digest-${i}`;
            return (
              <tr key={a.name} role="row">
                <th scope="row" role="rowheader">
                  <code className="rel-file">{a.name}</code>
                </th>
                <td role="cell" className="rel-num">
                  {formatSize(a.size)}
                </td>
                <td role="cell">
                  {a.digest ? (
                    <span className="rel-digest">
                      <code title={a.digest}>
                        <span aria-hidden="true">{shortDigest(a.digest)}</span>
                        <span className="vh" id={digestId}>
                          {a.digest}
                        </span>
                      </code>
                      <CopyDigest value={a.digest} targetId={digestId} label={`Copy SHA-256 of ${a.name}`} />
                    </span>
                  ) : (
                    <span className="rel-muted">Not reported</span>
                  )}
                </td>
                <td role="cell" className="rel-dl">
                  <a className="rel-link" href={a.browser_download_url} aria-label={`Download ${a.name}`}>
                    Download
                  </a>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default function ReleasePanel({ releases, latestTag, repo, children }: Props) {
  const [view, setView] = useState<View>(() => initialView(releases, latestTag));
  const latestRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (refreshStarted) return;
    refreshStarted = true;
    fetchFromGitHub(repo)
      .then(([latestRaw, listRaw]) => {
        const fresh = refreshedReleases({ latestTag, releases }, latestRaw, listRaw);
        if (!fresh) return;
        setView({ ...fresh, minHeight: latestRef.current?.offsetHeight });
      })
      .catch(() => {
        /* Keep the build-time content. */
      });
  }, [releases, latestTag, repo]);

  const { latest } = view;
  const older = latest ? view.releases.filter((r) => r.tag !== latest.tag) : [];

  return (
    <div className="rel">
      <div ref={latestRef} style={view.minHeight ? { minHeight: view.minHeight } : undefined}>
        <h2 className="rel-title">Latest release</h2>
        {latest ? (
          <>
            <p className="rel-meta">
              <strong>v{latest.version}</strong>
              <span aria-hidden="true">·</span>
              <time dateTime={latest.published_at}>{formatDate(latest.published_at)}</time>
              <span aria-hidden="true">·</span>
              <a className="rel-link" href={latest.html_url} rel="noopener noreferrer">
                Release on GitHub
              </a>
            </p>
            <AssetsTable release={latest} />
          </>
        ) : (
          children
        )}
      </div>
      {older.length > 0 && (
        <details className="rel-older">
          <summary>Older releases ({older.length})</summary>
          <ul>
            {older.map((r) => (
              <li key={r.tag}>
                <a className="rel-link" href={r.html_url} rel="noopener noreferrer">
                  v{r.version}
                </a>
                <time dateTime={r.published_at}>{formatDate(r.published_at)}</time>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
