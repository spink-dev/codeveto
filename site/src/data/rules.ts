/**
 * The rule catalogue, generated from the live registry by scripts/site_data.py: rules.json holds
 * the totals and the packs, and rules-<pack>.json each pack's rules (split so that every file
 * stays small enough for CodeVeto to review). Build-time only: pages and the home page read
 * counts and rules from here.
 */
import index from './rules.json';

export type Severity = 'error' | 'warning' | 'note';

export type SeverityCounts = Record<Severity, number>;

/** One diff line of an example: op is ' ' (context), '+' (added) or '-' (removed). */
export type DiffLine = {
  op: ' ' | '+' | '-';
  old: number | null;
  new: number | null;
  /** Redacted, with control and bidi characters shown as visible escapes. */
  text: string;
  /** An expected hit of the rule on this line (bad examples only). */
  hit: boolean;
};

/** A run of unchanged lines left out of a displayed diff (see `withContext` in examples.ts). */
export type DiffGap = { op: 'gap'; count: number };

export type ExampleFile = {
  path: string;
  old_path: string | null;
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  kind: 'text' | 'binary' | 'symlink' | 'submodule' | 'lfs_pointer';
  old_mode: string | null;
  new_mode: string | null;
  /** The rule reports on the file as a whole (no line). */
  file_hit: boolean;
  lines: DiffLine[];
};

export type RuleExample = { kind: 'bad' | 'good'; note: string; files: ExampleFile[] };

export type Rule = {
  id: string;
  pack: string;
  severity: Severity;
  title: string;
  rationale: string;
  hint: string;
  languages: string[] | null;
  classes: string[] | null;
  tags: string[];
  non_waivable: boolean;
  default_enabled: boolean;
  examples: RuleExample[];
};

export type Pack = { name: string; title: string; description: string; total: number; counts: SeverityCounts };

export type RulesData = { total: number; counts: SeverityCounts; packs: Pack[]; rules: Rule[] };

type RulesIndex = Omit<RulesData, 'rules'>;

const indexData = index as unknown as RulesIndex;

/** Each pack's rules by pack name, from the rules-<pack>.json files next to this module. */
const packFiles = new Map(
  Object.entries(import.meta.glob<Rule[]>('./rules-*.json', { eager: true, import: 'default' })).map(
    ([path, rules]) => [path.slice('./rules-'.length, -'.json'.length), rules],
  ),
);

const names = new Set(indexData.packs.map((p) => p.name));
const missingFiles = [...names].filter((name) => !packFiles.has(name));
const extraFiles = [...packFiles.keys()].filter((name) => !names.has(name));
if (missingFiles.length || extraFiles.length) {
  throw new Error(
    'rule data out of sync with rules.json; run `uv run python scripts/site_data.py`: ' +
      [
        ...missingFiles.map((name) => `rules-${name}.json is missing`),
        ...extraFiles.map((name) => `rules-${name}.json is not a pack in rules.json`),
      ].join(', '),
  );
}

export const rulesData: RulesData = {
  ...indexData,
  rules: indexData.packs.flatMap((pack) => {
    const rules = packFiles.get(pack.name) ?? [];
    if (rules.length !== pack.total || rules.some((r) => r.pack !== pack.name)) {
      throw new Error(`rules-${pack.name}.json does not hold the ${pack.total} rules of pack ${pack.name}`);
    }
    return rules;
  }),
};

const known = new Set(rulesData.rules.map((r) => r.id));

/** The number of rules in the named packs; throws on a pack that has no rules. */
export function packTotal(names: string[]): number {
  return names.reduce((sum, name) => {
    const pack = rulesData.packs.find((p) => p.name === name);
    if (!pack) throw new Error(`the rule data has no pack ${name}`);
    return sum + pack.total;
  }, 0);
}

/** `ids`, after checking that every one is a registered rule (the build fails otherwise). */
export function ruleIds(ids: string[]): string[] {
  const missing = ids.filter((id) => !known.has(id));
  if (missing.length) throw new Error(`the rule data has no rule ${missing.join(', ')}`);
  return ids;
}
