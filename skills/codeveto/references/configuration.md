# Configuration and the trust model

Read this when the user asks you to change CodeVeto's configuration, when a review fails with a config error, or when you need to know where configuration and the anchor come from. Never change configuration to get past a finding.

## The trust anchor

Every review has a trust anchor: a commit the change under review cannot have produced. CodeVeto reads the repository's `.codeveto.toml`, and the `.gitignore` rules of worktree mode, from Git objects at that commit, never from the working tree, the index or the change.

| Mode | Compares | Config read from (without `--anchor`) | `anchor_source` |
| --- | --- | --- | --- |
| range (`--base REF`, CI) | the merge base of `REF` and head (or `REF` itself with `--comparison direct`) to head | that merge base (or `REF`) | `base` |
| commit (`--commit REF`) | the first parent to the commit | the parent | `parent` |
| staged (`--staged`) | `HEAD` to the index | the local anchor below | as below |
| worktree (no flag) | the local anchor to the working tree | the local anchor below | as below |

The local anchor is the first of these that applies:

| `anchor_source` | Anchor |
| --- | --- |
| `explicit` | The commit given with `--anchor`: a full 40- or 64-character commit ID. Never a branch, tag or short ID. |
| `upstream` | The merge base of `HEAD` with `@{upstream}`, when that is a remote-tracking branch (`refs/remotes/*`). |
| `origin-head` | The merge base of `HEAD` with the branch `refs/remotes/origin/HEAD` points to. |
| `head` | `HEAD` itself, with a note that repository config is unprotected. An unborn `HEAD` anchors at the empty tree. |

Only `explicit` resists a process that can write to `.git`. In worktree mode the anchor is also the comparison base, so `--anchor <oid recorded at task start>` reviews exactly your work, committed or not. `--format json` reports `target.anchor`, `target.anchor_source` and `target.anchor_notes`.

## What a change cannot do to its own review

- **Change the configuration.** Its `.codeveto.toml` is not applied. Editing it raises `agent/reviewer-config-changed` (warning); making it less strict raises `agent/reviewer-config-weakened` (error, non-waivable).
- **Waive its own findings.** An inline ignore counts only when its comment line is unchanged since the anchor, the rule already fired there at the anchor, and the person running the review allowed inline ignores. An added or edited ignore is listed in `proposed_ignores` and raises `agent/suppression-added`.
- **Hide files.** Worktree ignore rules come from the anchor's `.gitignore`; a change to `.gitignore` or `.git/info/exclude` raises `agent/ignore-rules-changed`, and files ignored only by a changed rule are still reviewed. `@generated` markers and `.gitattributes` never change a file's class.
- **Instruct the reviewer.** Repository text is never used as instructions. Text aimed at AI reviewers raises `agent/reviewer-directive`, hidden Unicode `agent/hidden-unicode`.
- **Run code.** CodeVeto never runs project code, tests, builds, Git hooks, filters or package managers.
- **Edit its own gate.** In CI the workflow comes from the base branch, and a change to a workflow that runs CodeVeto raises `agent/codeveto-workflow-changed`.
- **Fake a clean result.** Anything that could not be checked makes the review `incomplete` (exit 2).

## Configuration layers

Later layers override earlier ones key by key:

1. Built-in defaults.
2. **Repository config**: `.codeveto.toml` at the repository root, read at the trust anchor. `--no-repo-config` skips it.
3. **User config**: `$XDG_CONFIG_HOME/codeveto/config.toml` or `~/.config/codeveto/config.toml`; on Windows `%APPDATA%\codeveto\config.toml`. A missing file is fine.
4. **`--config FILE`**, then the flags `--fail-on`, `--strict`, `--ai`, `--ai-model`, `--ai-base-url`.

`[[ignore]]` entries from every layer add up. Limits and AI budgets take the lower of the repository value and the trusted value, so a repository can only tighten them. A user config or `--config` file inside the reviewed repository is refused. Every file is UTF-8 TOML of at most 64 KiB, with a strict schema: an unknown key, a wrong type, an unknown rule ID, an invalid glob or malformed TOML is a config error (exit 2), never a silent weakening. Environment variables never change which rules run or what blocks.

## Keys

```toml
# .codeveto.toml: every key is optional
fail_on = "error"                         # "error" | "warning" | "note" ("never" only outside the repository)

[rules]
enable = ["python/print-call"]            # turn on rules, including ones off by default
disable = ["hygiene/todo-added"]          # turn rules off (not the non-waivable ones)

[rules.severity]
"tests/untested-change" = "error"         # "error" | "warning" | "note"; never above the rule's own severity

[[ignore]]                                # each entry needs all three keys
paths = ["tests/fixtures/**"]             # globs on the whole Git path
rules = ["secrets/*"]                     # rule IDs, a pack as "pack/*", or "*"
reason = "Fixture credentials are fake"   # at most 500 characters

[limits]                                  # can only be lowered
max_files = 2000
max_file_bytes = 1048576
max_total_bytes = 33554432
max_file_lines = 50000
max_total_lines = 300000
git_seconds = 60

[ai]
required = false                          # a failed AI pass makes the review incomplete
blocking = false                          # verified high-severity AI findings block
max_packets = 40                          # at most 100
```

Only user config, `--config` and flags may also set:

- `allow_inline_ignores = true`, to honour inline ignores;
- `[classes]` with `vendored`, `generated` and `minified` glob lists, which hygiene and language rules skip and the AI pass leaves out;
- `[ai] enabled = true` with `provider = "claude"` or `"openai"`, `model` and `base_url`, and any budget above the built-in value (`effort`, `max_output_tokens`, `max_total_input_tokens`, `max_total_output_tokens`, `deadline_s`, `concurrency`); see [ai-review.md](ai-review.md). A repository may only turn the AI pass off, make it `required` or `blocking`, and lower budgets.

Globs: `*` and `?` stay within one path segment, `**` as a whole segment spans directories (`a/**/b`, `**/x`, `a/**`), `[abc]` and `[!a]` are classes, `\` escapes, a trailing `/` means the directory and everything below it. There is no implicit basename matching: write `**/name` for any depth. Matching is case-sensitive.

## What a repository config may not do

Each of these is a config error that ends the review `incomplete`:

- set `fail_on = "never"`;
- set `allow_inline_ignores` or `[classes]`;
- ignore with a catch-all path, one with no literal character other than `/` and `.`, such as `**`, `*` or `**/*`;
- disable or downgrade a non-waivable rule, or ignore one on a path that does not start with a literal segment, or that could match `.codeveto.toml`, `CODEOWNERS`, anything under `.github/`, a workflow file or an agent configuration file;
- enable a network AI provider, choose the model or set `base_url`;
- raise a limit, budget or `effort` above the built-in value.

## Changing `.codeveto.toml` when the user asks

A config change is reviewed under the anchor's copy. Any edit raises `agent/reviewer-config-changed`; a weakening raises `agent/reviewer-config-weakened`, which blocks and cannot be waived by the repository. Weakening means: a rule disabled or downgraded, an ignore added or widened, `fail_on` raised, the AI pass made optional or turned off, an AI budget lowered or removed, a limit raised or removed, or a file that no longer parses or breaks a rule above. Adding a first `.codeveto.toml` that disables a rule or adds an ignore is a weakening too.

So when the user asks for a weaker config:

1. Make it its own change, separate from code changes.
2. Expect `agent/reviewer-config-weakened` on that change. Do not try to avoid it; tell the user the change needs approval from the people who own the review policy (usually through `CODEOWNERS`).
3. Validate the file before you hand it over: a config error is reported with the file and key path.

A stricter change (a rule enabled, a severity raised, `fail_on` lowered to `"warning"`, a limit lowered) raises only the warning.

## Inline ignores

```text
codeveto-ignore: <exact-rule-id> -- <reason>
```

In a comment on the line above a finding, or at the end of the finding's line. One exact rule ID per comment, no globs. It is honoured only when **all** of these hold:

- user config, `--config` or the command line sets `allow_inline_ignores = true` (a repository cannot);
- the comment line is unchanged since the trust anchor and covers the same lines as it did there;
- the rule had a finding on the covered line at the anchor;
- the rule may be ignored inline: non-waivable rules and every rule in `secrets/*`, `agent/*` and `ci/*` cannot be.

So an ignore you add in your change is never applied: it is listed in `proposed_ignores` and raises `agent/suppression-added`. Never add one to get a clean review.

## Limits and caps

| Limit | Default and ceiling |
| --- | --- |
| `max_files` | 2,000 changed files |
| `max_file_bytes` | 1,048,576 bytes (1 MiB) per file |
| `max_total_bytes` | 33,554,432 bytes (32 MiB) per change |
| `max_file_lines` | 50,000 lines per file |
| `max_total_lines` | 300,000 lines per change |
| `git_seconds` | 60 seconds of Git time |

A file over a limit is `skipped` and the review is `incomplete`. At most 500 findings are reported, blocking findings first. Lines over 4,000 characters are scanned in overlapping windows. Each rule and the whole rule run have time budgets; running over makes the review `incomplete`.

## Environment variables

| Variable | Effect |
| --- | --- |
| `CODEVETO_DETERMINISTIC=1` (or any `SOURCE_DATE_EPOCH`) | Zero durations, for byte-identical output. |
| `NO_COLOR` | No colour in the text format. |
| `CODEVETO_DEBUG=1` | Print the traceback of an internal error. |
| `XDG_CONFIG_HOME`, `APPDATA` | Where the user config lives. |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL` | Credentials and endpoint for `--ai claude`. |
| `CODEVETO_AI_API_KEY`, `CODEVETO_AI_BASE_URL`, `OPENAI_API_KEY` | Credentials and endpoint for `--ai openai`. |
