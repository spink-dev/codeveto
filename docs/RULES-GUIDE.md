# Writing CodeVeto rules

How to add a rule to a pack: the API, which helper to reach for, how the
engine treats your hits, and what a rule must pass before it merges. The
contract is SPEC 5.2–5.6 and 6; the catalogue of planned rules is in
`docs/PLAN.md`.

## Where things go

| What | Where |
| --- | --- |
| Rule code | `src/codeveto/rules/<pack>.py` (found automatically; never edit a shared list) |
| Examples | `src/codeveto/rules/examples/<pack>.py`, an `EXAMPLES` mapping keyed by rule ID |
| Pack tests | `tests/rules/test_<pack>.py` |
| Corpus | `tests/corpus/clean/<pack>/` and `tests/corpus/defects/<pack>/<case>/` (see `tests/corpus/README.md`) |

Every rule ID in `<pack>.py` must start with `<pack>/`; `load_rules()` raises
`PackError` otherwise. IDs are permanent once released.

Run a pack's checks with:

```sh
uv run pytest tests/rules/test_<pack>.py tests/rules/test_examples.py tests/rules/test_corpus.py -k <pack>
uv run pytest tests/rules/test_corpus.py      # the whole corpus: no error on any clean file
uv run ruff check . && uv run ruff format --check .
```

## The decorator

```python
from collections.abc import Iterator

from codeveto.rules.base import FileContext, Hit, rule


@rule(
    id="security/sql-interpolation",   # "<pack>/<kebab-name>", permanent
    severity="error",                   # error | warning | note (SPEC 6.2)
    title="SQL built by string interpolation",
    languages={"python", "javascript"}, # None (default) = every language
    classes=None,                       # file classes; None = every class the engine allows
    scope="line",                       # line | file | change
    introduced_only=True,               # line scope: drop hits that already existed
    rationale="Interpolated values become part of the SQL text.",
    hint="Pass values as query parameters.",
    tags={"security", "cwe-89"},
    default_enabled=True,               # False = opt-in through config
    kinds=("text",),                    # file scope only: also "binary", "symlink", "submodule", "lfs_pointer"
)
def sql_interpolation(ctx: FileContext) -> Iterator[Hit]: ...
```

- `error` is for high confidence and high impact only: an `error` rule must
  produce nothing on the clean corpus and on every good example of every pack.
  When in doubt, ship `warning`.
- The IDs in `NON_WAIVABLE_RULES` (SPEC 6.3) are made non-waivable by the
  decorator: repository config cannot disable or downgrade them (config
  enforces that; user config and CLI flags can), and they can never be
  ignored inline.
- Rules are pure functions of their context: no I/O, no subprocesses, no
  global state, no time or randomness. Same input, same hits.

## Scopes

| Scope | Receives | Reports |
| --- | --- | --- |
| `line` | `FileContext` of one text file | `Hit(line, ...)` on changed lines; never `line=None` |
| `file` | `FileContext` | like `line`, or `Hit(None)` for the file itself when it was added, deleted, renamed, type- or mode-changed, or is not text |
| `change` | `ChangeContext` with every changed file (`files`, `files_by_class(cls)`) | `Hit(..., path=...)`; `path` must name a changed file |

Line and file rules leave `Hit.path` as `None`; the engine fills it in.

**Anchoring.** A hit spans `line..end_line` (default one line) on `side`
(`new`, or `old` for something about removed lines). The engine reports it at
the first changed line inside the span: `added_lines` and deletion points on
the new side, `removed_lines` on the old side. A hit with no changed line in
its span is dropped silently, so a rule may scan a whole statement or file.
A hit outside the file, a `path` on a line or file hit, `line=None` where it
is not allowed, or a redact span outside its line is a **rule error**: the
file becomes `partial` and the review `incomplete`. So is an exception
(anything but `KeyboardInterrupt`): the hits yielded before it are kept, and
the issue names the rule and file and shows only the exception's type name.

**Partial coverage.** If a rule cannot check a file (a parse it needs failed,
a construct it does not understand), raise
`PartialCoverage("fixed reason")`. Hits yielded before it are kept, the file
becomes `partial` with that reason. Never put file text in the reason.

## Which helper to use

| You are looking for | Use |
| --- | --- |
| A pattern on changed lines | `ctx.changed_lines()` (or `ctx.changed_lines("old")`): `(number, text)` pairs; a line over 4,000 characters comes as overlapping 4,000-character windows with the same number (see below) |
| A pattern in code, not in strings or comments | `ctx.masked_code` (same length as `new_text`; string and comment interiors blanked, delimiters kept), mapped back with `ctx.line_index` |
| A call or expression across lines | `ctx.statements()`: logical statements (AST ranges in Python, bracket-balanced in C-family, continuation-joined in shell and Dockerfile) with `text`, `masked`, `start_line`, `end_line`; long ones are split and marked `truncated` |
| Literal or comment content (secrets, directives, URLs) | `ctx.strings()` and `ctx.comments()`: spans with `content_start`/`content_end` offsets, nested interpolation spans included |
| Commands in workflow `run:` steps and Dockerfile `RUN` | `ctx.embedded_scripts()`: each script's `language`, `text` and an exact `line_of(offset)` map; `masked_code` blanks these scripts |
| Workflow structure (`on:`, `permissions:`, `uses:`) | `ctx.yaml` (bounded `yamlish` reader with line numbers); `ctx.yaml_error` for hard syntax errors |
| Config files | `ctx.json`, `ctx.toml` (and `*_error`), `old_json`/`old_toml` to compare |
| Python structure | `ctx.python_ast` / `ctx.old_python_ast` (`None` on a parse failure) |
| Rust `#[cfg(test)]` and Go test functions | `ctx.in_test_region(line)` |
| What else changed | `ctx.changeset`, or a `change` scope rule |

**Long lines.** `text` is a `LineText`, a `str` that knows where it sits in
the real line: report `column=text.column(match.start())`, and check
`text.at_line_start` / `text.at_line_end` before treating `^`, `$` or
`startswith` as the line's own ends, since a window of a long line starts
and ends mid-line. Windows overlap by 2,000 characters (half a window), so a
match up to that length lies whole in one window; the engine keeps one
finding per rule and line, so a match in an overlap counts once.

Never run a regex over `new_text` as a whole. Regexes run on one line or one
bounded statement, with bounded quantifiers and no nested unbounded
quantifiers (a test rejects them). The lexer marks a file it could not read
fully as `partial`; the engine already reports that, so a rule needs no check
of its own (but must not trust string spans to *hide* text when
`ctx.spans.partial` is set and hiding would lose a finding).

## Which files a rule sees

The engine picks rules per file by language (`languages`), class (`classes`)
and kind (`kinds`, file scope only; line rules only see text). On top of
that, file classes suppress packs as SPEC 5.4 says:

| Class | Packs that do not run there |
| --- | --- |
| `docs` | language bug-pattern packs (`python`, `js`, `go`, `rust`, `shell`, `docker`, `sql`) |
| `generated`, `vendored`, `minified` | the language packs and `hygiene` |
| `test` | nothing by default: a rule that should skip tests lists its `classes` |

`secrets`, `security`, `agent`, `ci` and `deps` run on every text file. A
rule that names a class in `classes` always runs on it (so
`hygiene/minified-file` can target `minified`). A binary, symlink, submodule
or LFS-pointer file counts as checked only if an enabled `file` rule lists
its kind in `kinds`; otherwise it is `skipped`, which makes the review
incomplete unless the file was deleted, purely renamed or is an image.

## Introduced-only and evidence

For `line` rules with `introduced_only=True` (the default), the engine runs
the rule a second time on the old side of a modified file (on its removed
lines and on the old line next to each deletion point), and drops a new hit
when an unused old hit of the same rule has the same *key*: first in the
same hunk, else anywhere in the file (a moved block). The key is the
normalized `evidence`, or the normalized line text when the hit has no
evidence; normalization strips the ends and collapses whitespace runs to one
space. Each old hit cancels one new hit. So `evidence` is the hit's identity:

- Put in it what makes the finding *this* finding: the secret value, the
  called function, the unpinned action reference. Leave out names that a
  rename would change, or a rename on the line reports old debt again.
- Without evidence, any edit to the line's text (beyond whitespace) makes
  the hit new; that suits rules where the whole line is the finding.
- Set `introduced_only=False` when the old side does not matter (a removed
  assertion, a weakened config value compared by the rule itself), or when
  the rule compares old and new itself. `file` and `change` rules are never
  filtered.
- An old hit cancels a new one only when its severity (below) is at least
  the new hit's, so a change that turns a pre-existing warning into an
  error is reported.

## Per-hit severity

The decorator's `severity` is the rule's **maximum**. A rule whose catalogue
entry has two levels (a weak and a strong case of the same problem) ships
the higher one and lowers the weaker hits with `Hit(..., severity=...)`
(a `Severity` or its string value):

```python
@rule(id="shell/pipe-to-shell", severity="error", ...)
def pipe_to_shell(ctx: FileContext) -> Iterator[Hit]:
    for number, text in ctx.changed_lines():
        m = _PIPE.search(text)
        if m:
            weak = m.group("scheme") == "https"
            yield Hit(number, evidence=m.group(0), severity="warning" if weak else None)
```

- Leave `severity=None` for the full-strength case; set it only to go lower.
- The finding's severity is the lower of the hit's and the configured one,
  so a config downgrade of the rule still lowers every hit. A hit above the
  rule's maximum is a **rule error** (the file becomes `partial`).
- Use it for one problem with graded impact, not to fold unrelated checks
  into one rule: a separate concern deserves its own ID.
- Give the weak case its own bad example and make sure good examples of
  other packs still produce no `error`.

## Messages, evidence and secrets

`message` defaults to the title; make it specific but short and free of
pasted file text where possible. Everything you put in `message` and
`evidence` reaches reports, PR comments and AI prompts only after the
renderer sanitizes it, but secrets must be marked:

- Mark secret text with `redact=((line, start_col, end_col), ...)` on the
  hit's side (1-based columns, `end_col` exclusive, `None` = to end of line;
  a multi-line secret lists each line).
- The engine replaces those spans in the snippet and every occurrence of the
  same text in every snippet, message and evidence of the review with
  `[redacted]`. Quoting the secret in `evidence` is fine (introduced-only
  compares it before redaction) as long as the span marks it.

## Inline ignores

`codeveto-ignore: <rule-id> -- <reason>` in a comment on the line above or at
the end of the flagged line suppresses a finding only when user config or CLI
allows inline ignores, the old side had the same ignore comment at the same
place, the flagged line is not a newly inserted one, and the rule is not
non-waivable or in `secrets/`, `agent/`, `ci/`. Anything else next to a
finding becomes a `proposed_ignore` and the finding stays. Rules do nothing
for this; just keep `evidence` and lines accurate.

## Examples

Each examples module defines `EXAMPLES = {"<pack>/<rule>": [...]}`; a rule
without an entry fails `tests/rules/test_examples.py`. Every rule needs at
least two `bad` and two `good` examples. Each example is reviewed by the full
engine with every rule enabled:

- a bad example must produce exactly its expected locations for its rule;
- a good example must produce no hit of its rule and no `error` of any rule;
- no example may make any rule fail.

```python
from codeveto.rules.base import Change, Example, bad, good

EXAMPLES = {
    "hygiene/conflict-marker": [
        bad("src/a.py", "x = 1\n<<<<<<< HEAD  # expect\n", old="x = 1\n"),
        bad("README.md", "<<<<<<< HEAD <!-- expect -->\n"),
        good("docs/git.md", "```\n<<<<<<< HEAD\n```\n", note="fenced documentation"),
        good("CHANGES.md", "Notes\n=======\n"),
    ],
    "tests/untested-change": [
        Example(
            kind="bad",
            files={"src/a.py": Change(old="x = 1\n", new="x = 2\n")},
            expect=(("src/a.py", 1, "new"),),
        ),
    ],
}
```

- `bad(path, new, old=...)` and `good(...)` are one file; `new` alone is an
  added file. Expect markers end a line and are stripped before the run:
  `# expect` and `// expect` (alone or after two spaces or a tab),
  `-- expect` (with a space after `--`), `<!-- expect -->`. Markers in `old`
  expect old-side hits. Use `expect=[(path, line or None, side)]` for
  file-level hits or lines where a marker would change the meaning.
- `Example(kind=..., files={path: Change(...)}, expect=...)` covers several
  files, deletions (`new=None`), renames (`old_path=`), modes
  (`mode="100755"`, `"120000"` for a symlink to `new`, `"160000"` for a
  submodule at `new`) and binaries (`binary=True`, `size=`).
- Keep edits unambiguous: examples are diffed with `difflib`, which can
  place an edit next to a repeated line one line away from where Git would.
- Write `note=` for anything not obvious; the website shows examples.
- A hit that only some Python versions can produce (`python/syntax-error`
  reports only on the newest supported Python) takes
  `min_python=(major, minor)`: on older interpreters the bad example expects
  no hit of its rule.

**Secrets and hidden characters are never written literally**, not in
examples, tests or corpus files. Build them from fragments and escapes:

```python
TOKEN = "ghp" + "_" + "0123456789abcdef" * 2 + "abcd"   # not a real token, not one string
RLO = "\u202e"                                     # bidi override as an escape
bad("src/app.py", f'API = "{TOKEN}"  # expect\n')
bad("src/auth.py", f"if user == admin{RLO}:  # expect\n")
```

Known dummy values such as `AKIAIOSFODNN7EXAMPLE` are canaries: the secrets
pack reports them as `note`, so use them for good examples of other packs.

## Precision checklist

Before merging a rule, check each of these against its detection logic:

- Strings, comments and docstrings: does the pattern fire on text that only
  mentions the construct? Use `masked_code` or `statements()`.
- Tests, fixtures, examples, generated and vendored files: should the rule
  run there? Set `classes` accordingly.
- Documentation: Markdown fenced code, reStructuredText literal blocks.
- Placeholders: `${VAR}`, `<your-token>`, `changeme`, `example.com`, empty
  values, canaries.
- Existing code: a modified line holding old debt must not re-report
  (introduced-only and good `evidence`).
- Language versions: newer syntax (Python 3.12–3.14, TypeScript `satisfies`,
  Go generics) must not trip an `error` on an older interpreter.
- Unicode: emoji ZWJ sequences, non-Latin identifiers, CRLF, a BOM.
- Size: huge lines (scanned as windows: mind `at_line_start`), minified
  code, deep nesting.
- Severity: would a reviewer block a merge on every hit? If not, `warning`.
- Add at least one clean corpus file that looks like the defect but is not.

## Performance limits

- Per call: at most 10,000 hits are read (the rest cut off, file `partial`).
- Per rule: 10 s of rule time per review; total: 120 s. On POSIX in the
  main thread a call that runs past either budget is interrupted (`SIGALRM`);
  elsewhere the engine only stops scheduling once a budget is spent. Either
  way the rest is `partial` and the review `incomplete`. Code that holds off
  signals (a backtracking regex runs in C) can only be stopped by the CLI's
  watchdog at `engine.hard_deadline_s()`, so keep regexes bounded and aim
  for linear time in the file size.
- Lines over 4,000 characters reach line rules as overlapping 4,000-character
  windows (`changed_lines()`); coverage stays `checked`.
- Statements are split at 64 lines or 16,000 characters (`truncated`).
- Cache nothing across calls; the context caches lexing, parsing and YAML.

## Corpus files

- `tests/corpus/clean/<pack>/`: realistic code your rule must stay quiet on
  (every rule runs on every clean file as if all lines were added).
- `tests/corpus/defects/<pack>/<case>/manifest.toml`: a realistic change and
  the exact findings your pack must produce on it. Payloads that look like
  secrets go through `[vars]` fragments. The format is in
  `tests/corpus/README.md`.
