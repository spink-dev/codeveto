/** Types for search-core.mjs. */

export type SearchKind = 'd' | 'r' | 'e' | 'p';

/** One entry of /search.json (see search-core.mjs for the keys). */
export type SearchEntry = {
  k: SearchKind;
  t: string;
  u: string;
  i?: string;
  p?: string;
  g?: string;
  s?: 'error' | 'warning' | 'note';
  x?: string;
};

export type SearchIndex = { v: 1; e: SearchEntry[] };

export type PreparedEntry = { e: SearchEntry; index: number; t: string; i: string; p: string; x: string };

/** [start, end) in UTF-16 units of the original string. */
export type Range = [number, number];

export type SearchResult = {
  entry: SearchEntry;
  score: number;
  title: Range[];
  id: Range[];
  parent: Range[];
  excerpt: { text: string; ranges: Range[] };
};

export type SearchGroup = { kind: SearchKind; label: string; results: SearchResult[] };

export const KIND_ORDER: SearchKind[];
export const KIND_LABELS: Record<SearchKind, string>;
export function normalise(text: unknown): string;
export function tokenize(query: string): string[];
export function prepare(entries: SearchEntry[]): PreparedEntry[];
export function pages(entries: SearchEntry[]): SearchEntry[];
export function score(entry: PreparedEntry, tokens: string[]): number;
export function highlight(text: string, tokens: string[]): Range[];
export function excerpt(text: string, tokens: string[], length?: number): { text: string; ranges: Range[] };
export function search(
  prepared: PreparedEntry[],
  query: string,
  options?: { perGroup?: number; total?: number; excerptLength?: number },
): SearchGroup[];
