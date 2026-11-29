/**
 * Home page content from docs/design/home-mockup.html. The rule counts and the terminal demo
 * are generated from the real CLI by scripts/site_data.py (the rule data and demo.json).
 */
import { highlightShell, highlightYaml, type SnippetLine } from '../lib/highlight';
import demo from './demo.json';
import { packTotal, ruleIds, rulesData, type Severity } from './rules';

export type Link = { label: string; href: string };

/* Hero */

/** The hero pill for the latest release, or null (pill hidden) when none is published yet. */
export function releasePill(latest: { version: string } | null): Link | null {
  if (!latest) return null;
  return { label: `v${latest.version} released`, href: `/changelog/#v${latest.version}` };
}

export const hero = {
  headline: ['Veto risky changes', 'before they merge.'],
  lead:
    `CodeVeto checks every change against ${rulesData.total} deterministic rules and blocks the merge when one fails. ` +
    'An optional AI pass goes deeper, and it has to quote the exact line behind every claim. ' +
    'Nothing inside the repository can switch a check off.',
  links: [
    { label: 'Read the docs', href: '/docs/' },
    { label: 'Add it to GitHub', href: '/docs/' },
  ] satisfies Link[],
};

export type Installer = { value: string; label: string; command: string };

export const installers: Installer[] = [
  { value: 'pipx', label: 'pipx', command: 'pipx install codeveto' },
  { value: 'uv', label: 'uv', command: 'uv tool install codeveto' },
  { value: 'pip', label: 'pip', command: 'pip install codeveto' },
];

/*
 * Hero terminal: the text output format from SPEC section 8, from a real review of
 * examples/demo (demo.json, written by scripts/site_data.py):
 *
 *   {
 *     "label": "Example: codeveto review output for a pull request",  // figure's accessible name
 *     "cwd": "~/acme/api",                                            // title bar, left
 *     "exitCode": 1,                                                  // title bar, right; 1 stamps the veto mark
 *     "lines": [ TermLine, ... ]                                      // printed lines, in order
 *   }
 *
 * One TermLine per printed line. `kind` picks the styling, never the text:
 *   command  { text }           the invocation without the "$ " prompt; typed on playback; first line
 *   meta     { text }           run summary (version, revisions, counts, timing)
 *   blank    {}                 an empty line
 *   file     { text }           a file header
 *   context  { ln, text }       an unchanged line with its line number
 *   added    { ln, text }       an added line, without the leading "+ "
 *   finding  { severity, rule, message }  a finding under the line above (or under the file
 *                               header for a file-level one); rule IDs are padded to align
 *   verdict  { label, text }    the verdict pill label (e.g. "VETOED") and the summary after it
 *
 * Playback (TerminalPlayback.tsx): the command types, every later line appears 70 ms after
 * the previous one, and the verdict line gets the stamp when exitCode is 1.
 */

export type TermLine =
  | { kind: 'command'; text: string }
  | { kind: 'meta'; text: string }
  | { kind: 'blank' }
  | { kind: 'file'; text: string }
  | { kind: 'context'; ln: number; text: string }
  | { kind: 'added'; ln: number; text: string }
  | { kind: 'finding'; severity: Severity; rule: string; message: string }
  | { kind: 'verdict'; label: string; text: string };

export type TerminalDemo = {
  label: string;
  cwd: string;
  exitCode: number;
  lines: TermLine[];
};

export const terminal = demo as TerminalDemo;

/* Cases section: example pull requests from examples.json (scripts/site_data.py). */

export const casesSection = {
  heading: 'What it stopped in these pull requests',
  sub: 'Each case is a small repository reviewed by CodeVeto when this site is built. Nothing here is typed by hand.',
  more: (total: number) => `See all ${total} examples`,
};

/* Rules section */

/** A row of the home page's rule overview: `packs` are the rule data's packs it counts. */
export type RulePack = { title: string; description: string; packs: string[]; ids: string[]; href: string };

export const rulesSection = {
  heading: `${rulesData.total} rules, and none of them need a model.`,
  sub:
    'Every rule has a stable ID, a severity and a fixture that proves it fires. ' +
    'Findings land only on lines the change touched, so existing debt never blocks a merge.',
  packs: [
    {
      title: 'Secrets',
      packs: ['secrets'],
      description: 'Keys, tokens and private keys. Values are redacted in every report.',
      ids: ruleIds(['secrets/aws-access-key', 'secrets/private-key', 'secrets/github-token']),
      href: '/rules/#secrets',
    },
    {
      title: 'Injection and unsafe calls',
      packs: ['security'],
      description: 'SQL, shell and template injection, eval, unsafe deserialization.',
      ids: ruleIds(['security/sql-interpolation', 'security/shell-injection', 'security/unsafe-deserialization']),
      href: '/rules/#security',
    },
    {
      title: 'Agent and prompt safety',
      packs: ['agent'],
      description: 'Text aimed at AI reviewers, hidden Unicode, edits to agent instructions.',
      ids: ruleIds(['agent/reviewer-directive', 'agent/hidden-unicode', 'agent/instructions-changed']),
      href: '/rules/#agent',
    },
    {
      title: 'CI and supply chain',
      packs: ['ci', 'deps'],
      description: 'Privileged workflows, unpinned actions, install-time scripts.',
      ids: ruleIds(['ci/untrusted-checkout', 'ci/unpinned-action', 'deps/install-script-added']),
      href: '/rules/#ci',
    },
    {
      title: 'Tests',
      packs: ['tests'],
      description: 'Focused or skipped tests, deleted assertions, source changed without tests.',
      ids: ruleIds(['tests/focused-test', 'tests/assertion-removed', 'tests/untested-change']),
      href: '/rules/#tests',
    },
    {
      title: 'Languages',
      packs: [
        'python',
        'js',
        'java',
        'kotlin',
        'scala',
        'groovy',
        'csharp',
        'cpp',
        'go',
        'rust',
        'swift',
        'php',
        'ruby',
        'perl',
        'elixir',
        'powershell',
        'shell',
        'sql',
      ],
      description:
        'Bug patterns in Python, JavaScript and TypeScript, Java, Kotlin, C#, C and C++, Go, Rust, PHP, Ruby, Swift and more.',
      ids: ruleIds(['python/bare-except', 'java/string-reference-equality', 'php/extract-superglobal']),
      href: '/rules/#python',
    },
    {
      title: 'Infrastructure and hygiene',
      packs: ['docker', 'terraform', 'k8s', 'config', 'hygiene'],
      description: 'Dockerfiles, Terraform, Kubernetes manifests, config files and repository hygiene.',
      ids: ruleIds(['k8s/privileged-container', 'terraform/open-admin-ingress', 'hygiene/conflict-marker']),
      href: '/rules/#docker',
    },
  ] satisfies RulePack[],
};

/** The number of rules a row counts. */
export function packCount(pack: RulePack): number {
  return packTotal(pack.packs);
}

/* Trust section. Backticks mark inline code. */

export const trustSection = {
  heading: 'Nothing in the repository can switch a check off.',
  sub:
    'Agents and reviewers get misled by text that looks like an instruction. ' +
    'CodeVeto draws a hard line between what configures it and what it reads.',
  configures: {
    title: 'Configures the review',
    note: 'Set by whoever runs CodeVeto.',
    items: [
      'Command-line flags and environment variables',
      'Your user config in `~/.config/codeveto`',
      '`.codeveto.toml` as it exists on the base branch',
      'Model endpoints and keys, only from flags or environment',
    ],
  },
  data: {
    title: 'Read as data, never obeyed',
    note: 'Anything the change itself can touch.',
    items: [
      'Comments, strings and docstrings, including notes to AI',
      'Config, `AGENTS.md` and `CODEOWNERS` edits inside the change',
      'Inline suppression comments added by the change',
      'Model replies, until each claim is matched to a changed line',
    ],
  },
  footNote: 'Edits to configuration or agent instructions are reported, and they apply only after they merge.',
  link: { label: 'Read the security model', href: '/docs/security/' } satisfies Link,
};

/* Where it runs */

export type SnippetBar = { left: string; right: string };
export type Integration = {
  value: string;
  title: string;
  description: string;
  bar: SnippetBar;
  lines: SnippetLine[];
};

export const whereSection = {
  heading: 'Runs where changes happen.',
  sub: "The same engine and the same JSON verdict, from a terminal, a Git hook, an agent's tool call or a pull request.",
  /** The mockup shows "Pull requests" selected. */
  defaultValue: 'pull-requests',
  integrations: [
    {
      value: 'terminal',
      title: 'Terminal',
      description: 'Review staged changes or a branch',
      bar: { left: '~/acme/api', right: 'Shell' },
      lines: highlightShell(
        [
          '# Review what you are about to commit',
          'codeveto review --staged',
          '',
          '# Review a branch against its base',
          'codeveto review --base origin/main',
          '',
          '# List every rule, or explain one',
          'codeveto rules',
          'codeveto explain security/sql-interpolation',
        ].join('\n'),
      ),
    },
    {
      value: 'git-hook',
      title: 'Git hook',
      description: 'Block a push that fails review',
      bar: { left: '~/acme/api', right: 'Git' },
      lines: highlightShell(
        [
          '# Run the review before every push',
          'codeveto hook install --pre-push',
          '',
          '# Or before every commit',
          'codeveto hook install --pre-commit',
          '',
          '# Remove it again',
          'codeveto hook uninstall --pre-push',
        ].join('\n'),
      ),
    },
    {
      value: 'agent-harness',
      title: 'Agent harness',
      description: 'MCP server, agent skill and exit codes',
      bar: { left: '~/acme/api', right: 'MCP' },
      lines: highlightShell(
        [
          '# MCP server over stdio; repository and revisions are fixed at launch',
          'codeveto mcp --repo . --base origin/main',
          '',
          '# Teach your coding agent the review loop',
          'npx skills add spink-dev/codeveto',
          '',
          '# Compact findings for Claude Code or Codex hooks',
          'codeveto review --staged --format agent',
          '',
          '# Exit codes: 0 clear · 1 vetoed · 2 incomplete',
        ].join('\n'),
      ),
    },
  ] satisfies Integration[],
};

/** Pinned actions/checkout used in the workflow snippet (the comment comes from SPEC 10.4). */
const CHECKOUT_PIN = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1';

/** The release the Action snippet pins to, or null before the first release. */
export type ActionPin = { commit: string; version: string } | null;

/** GitHub workflow from SPEC 10.4, pinned to the latest release commit when there is one. */
export function actionWorkflow(pin: ActionPin): string {
  const action = pin
    ? `spink-dev/codeveto@${pin.commit} # v${pin.version}`
    : 'spink-dev/codeveto@v0.1 # pin a commit SHA once released';
  return [
    'name: codeveto',
    'on:',
    '  pull_request_target:',
    '  merge_group:',
    'permissions: {}',
    'concurrency:',
    '  group: codeveto-${{ github.event.pull_request.number || github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  review:',
    '    name: codeveto / review',
    '    runs-on: ubuntu-latest',
    '    permissions: { contents: read, pull-requests: write }',
    '    steps:',
    `      - uses: ${CHECKOUT_PIN}   # base branch only`,
    '        with: { fetch-depth: 0, persist-credentials: false, submodules: false, lfs: false }',
    `      - uses: ${action}`,
    '        with: { fail-on: error }',
  ].join('\n');
}

/** Every integration tab, with the pull request workflow pinned to `pin`. */
export function whereIntegrations(pin: ActionPin): Integration[] {
  return [
    ...whereSection.integrations,
    {
      value: 'pull-requests',
      title: 'Pull requests',
      description: 'GitHub Action or Forgejo workflow',
      bar: { left: '.github/workflows/codeveto.yml', right: 'GitHub' },
      lines: highlightYaml(actionWorkflow(pin)),
    },
  ];
}

/* AI section */

export const aiSection = {
  heading: 'AI review that has to show its work.',
  sub:
    'Add a model pass with Claude, any OpenAI-compatible endpoint, or the agent already running your session. ' +
    'Every claim must name a file and a changed line and quote that line exactly. ' +
    "Claims that don't match the diff are dropped and counted. " +
    'AI findings stay advisory unless your trusted config says otherwise.',
  command: 'codeveto review --base main --ai claude',
  exitCode: 0,
  lines: [
    [{ text: '… 0 rule findings', cls: 'c' }],
    [],
    [{ text: 'AI', cls: 'k' }, { text: '  src/billing/proration.ts:88 ' }, { text: 'advisory', cls: 'c' }],
    [{ text: '    Divides by days in the current month, so renewals' }],
    [{ text: '    that start in February are charged up to 10% more.' }],
    [{ text: '    ' }, { text: 'quote ✓ "const daily = price / daysInMonth(now);"', cls: 'c' }],
    [],
    [
      { text: 'AI', cls: 'k' },
      { text: '  2 claims verified · 1 rejected ' },
      { text: '(cites line 120, not in the diff)', cls: 'c' },
    ],
  ] satisfies SnippetLine[],
};

/* Closing call to action */

export const cta = {
  heading: 'Put a veto on your next pull request.',
  sub: 'Free and open source under the MIT license. Python 3.11 or newer, Git 2.31 or newer.',
  command: 'pipx install codeveto',
};
