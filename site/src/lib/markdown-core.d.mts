/** Types for markdown-core.mjs. */
import type { MarkdownIt } from 'markdown-it';

export function isSafeLink(url: unknown): boolean;
export function createSafeMarkdown(): MarkdownIt;
