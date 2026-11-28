/** The documentation collection in reading order, grouped for the navigation. */
import { getCollection, type CollectionEntry } from 'astro:content';

export type DocEntry = CollectionEntry<'docs'>;

export const DOC_SECTIONS = ['Start', 'Reference', 'Integrations', 'Background'] as const;

export interface DocLink {
  href: string;
  title: string;
  description: string;
}

export interface DocGroup {
  section: string;
  pages: DocLink[];
}

export function docHref(entry: DocEntry): string {
  return `/docs/${entry.id}/`;
}

function link(entry: DocEntry): DocLink {
  return { href: docHref(entry), title: entry.data.title, description: entry.data.description };
}

/** Every page, in reading order. */
export async function getDocs(): Promise<DocEntry[]> {
  const entries = await getCollection('docs');
  return entries.sort(
    (a, b) =>
      DOC_SECTIONS.indexOf(a.data.section) - DOC_SECTIONS.indexOf(b.data.section) || a.data.order - b.data.order,
  );
}

/** Pages grouped by section, sections in DOC_SECTIONS order. */
export function groupDocs(entries: DocEntry[]): DocGroup[] {
  return DOC_SECTIONS.map((section) => ({
    section,
    pages: entries.filter((e) => e.data.section === section).map(link),
  })).filter((group) => group.pages.length > 0);
}

/** The pages before and after `entry` in reading order. */
export function neighbours(entries: DocEntry[], entry: DocEntry): { prev?: DocLink; next?: DocLink } {
  const i = entries.findIndex((e) => e.id === entry.id);
  const prev = i > 0 ? entries[i - 1] : undefined;
  const next = i >= 0 && i < entries.length - 1 ? entries[i + 1] : undefined;
  return { prev: prev && link(prev), next: next && link(next) };
}
