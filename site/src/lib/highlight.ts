/**
 * Minimal, build-time token colouring for the short snippets on the home page.
 * Classes match the mockup: k = key/keyword, s = string/value, c = comment.
 */

export type TokenClass = 'k' | 's' | 'c';
export type Segment = { text: string; cls?: TokenClass };
export type SnippetLine = Segment[];

/** Split a trailing `  # comment` off a line (only when preceded by whitespace). */
function splitComment(text: string): [string, string] {
  const m = /^(.*?\s)(#.*)$/.exec(text);
  return m ? [m[1] ?? '', m[2] ?? ''] : [text, ''];
}

/** YAML: keys are `k`, values of `uses:` are `s`, comments are `c`. */
export function highlightYaml(source: string): SnippetLine[] {
  return source.split('\n').map((line) => {
    const m = /^(\s*(?:- )?)([\w-]+)(:)(.*)$/.exec(line);
    if (!m) return [{ text: line }];
    const [, indent = '', key = '', colon = '', rest = ''] = m;
    const [value, comment] = splitComment(rest);
    const out: SnippetLine = [{ text: indent }, { text: key, cls: 'k' }, { text: colon }];
    if (key === 'uses' && value.trim()) {
      const lead = /^\s*/.exec(value)?.[0] ?? '';
      const trail = /\s*$/.exec(value)?.[0] ?? '';
      out.push({ text: lead }, { text: value.trim(), cls: 's' }, { text: trail });
    } else {
      out.push({ text: value });
    }
    if (comment) out.push({ text: comment, cls: 'c' });
    return out;
  });
}

/** Shell: full-line `#` comments are `c`; everything else is plain. */
export function highlightShell(source: string): SnippetLine[] {
  return source
    .split('\n')
    .map((line) => (line.trimStart().startsWith('#') ? [{ text: line, cls: 'c' as const }] : [{ text: line }]));
}
