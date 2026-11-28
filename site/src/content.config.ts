import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { glob } from 'astro/loaders';

/** Documentation pages: one Markdown file per page under src/content/docs/. */
const docs = defineCollection({
  loader: glob({ pattern: '*.md', base: './src/content/docs' }),
  schema: z.object({
    title: z.string(),
    /** One sentence: the page lead, the meta description and the index entry. */
    description: z.string(),
    /** Navigation group; groups appear in the order of DOC_SECTIONS. */
    section: z.enum(['Start', 'Reference', 'Integrations', 'Background']),
    /** Position within the whole docs sequence (previous/next follow it). */
    order: z.number().int(),
  }),
});

export const collections = { docs };
