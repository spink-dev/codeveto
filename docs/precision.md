# Precision audit

How often each of the 163 rules fires on real code, which of those findings
are right, what was changed after looking, and how fast the rules are. This
is the B10 gate before the rule set is called stable for 0.1.0 (SPEC 6.4,
PLAN B10). Measured on 2026-11-28 with CodeVeto 0.1.0, Python 3.14.7 (and
3.15.0 for the standard library, see below), macOS on Apple silicon.
The [0.2.0 languages](#020-languages) part at the end audits the languages
SPEC 14 adds (PLAN F5) and rechecks these corpora with the phase F rules.

## Method

`scripts/precision.py` reviews real code with the built-in default policy
(the 162 rules enabled by default at their shipped severities, all but the
opt-in `python/print-call`; no repository or user config), in two ways:

- **As added** (`added ROOT`): every file below a directory reviewed as a
  newly added file at its path relative to that directory, the worst case for
  line rules, since every line is a changed line. Files are read and decoded
  the way Git intake does (binary and NUL policy, non-UTF-8, LFS pointers,
  symlinks, the executable bit, the 1 MiB and 50,000-line per-file limits)
  and packed in path order into changesets no larger than the intake limits
  (2,000 files, 32 MiB, 300,000 lines), so every changeset is a review
  CodeVeto could really be asked to do and the per-rule (10 s) and total
  (120 s) time budgets apply as they would there.
- **As history** (`history REPO`): the last N first-parent commits of a
  local repository, each reviewed as the range `parent..commit` with
  `--comparison direct` through the real pipeline: hardened Git intake with
  the default limits, the engine and the default policy.

The engine's 500-finding cap is lifted while the script runs, so counts are
complete. Findings are counted per rule, per pack and per 1,000 changed lines
(new-side lines in a hunk; in "as added" mode every reviewed line). Every
error-level finding is listed with its path, line and masked line text
(secret spans redacted by the engine, control, format, bidi and
variation-selector characters escaped, cut at 200 characters) and was
triaged by hand. For warnings and notes, every rule above 1 finding per
1,000 lines on any corpus was examined. Coverage outcomes (partial and
skipped files and their reasons) and engine issues (rule failures, budget
events) are counted too. The output is deterministic for the same inputs,
rules and Python version.

`scripts/bench.py` reads the same corpora the same way and times every rule
(see [Performance](#performance)).

## Corpora

Only code already on the machine was used; nothing was downloaded.

| Corpus | What | Mode | Reviews | Files | Text files | MiB | Changed lines |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| python-stdlib | CPython 3.15.0 `Lib/` (reviewed on Python 3.14) | added | 4 | 2,636 | 2,544 | 49.7 | 1,187,353 |
| python-stdlib-py315 | the same, reviewed on Python 3.15 | added | 4 | 2,636 | 2,544 | 49.7 | 1,187,353 |
| venv-site-packages | this repository's `.venv` site-packages (pytest, ruff, jsonschema, ...) | added | 1 | 674 | 648 | 8.6 | 231,521 |
| site-node-modules | `site/node_modules` (Astro, React, Tailwind, Shiki, ...) | added | 8 | 13,924 | 13,860 | 216.5 | 1,977,496 |
| go-stdlib | Go 1.27.1 standard library (`go env GOROOT`/src) | added | 11 | 12,018 | 11,220 | 126.1 | 3,153,474 |
| go-modcache | Go module cache (`go env GOMODCACHE`), newest version of each module | added | 53 | 64,092 | 53,736 | 920.6 | 13,724,327 |
| cargo-registry | Cargo registry sources (22 crates: libc, serde, syn, memchr, ...) | added | 2 | 1,116 | 1,108 | 11.9 | 369,378 |
| legacy | `_legacy` (ReviewGate: Python, Rust, Astro) | added | 1 | 113 | 107 | 1.4 | 18,681 |
| repo-history | this repository, 150 first-parent commits | history | 150 | 208 | 208 | 5.6 | 39,553 |

Notes:

- Python standard library: `lib/python3.15` of Homebrew's CPython 3.15.0
  without `lib-dynload/` and `config-3.15-darwin/` (build output). It was
  reviewed twice: with the project's Python 3.14, where files using 3.15
  syntax are `partial` ("run on Python 3.15 to parse this file") and
  `python/syntax-error` stays silent, and with Python 3.15
  (`PYTHONPATH=src python3.15 scripts/precision.py ...`), where both
  `python/syntax-error` and the AST-based rules see every file.
- `site/node_modules` is the main checkout's install of the committed
  lockfile (this worktree has none, and nothing was installed).
- Go module cache: only the newest `module@version` directory of each module
  (`--go-latest`; the cache holds many near-identical versions), without
  `cache/` (download archives).
- `_legacy`: without `target/` (Rust build output, git-ignored there).
- Repository history: the 150 first-parent commits ending at `9765926`
  (`--rev 9765926`), with the paths this repository's `.codeveto.toml`
  ignores as deliberate defects (`tests/corpus/**`, `examples/demo/head/**`,
  `src/codeveto/rules/examples/**`, `site/src/data/*.json`) counted apart.

## Results after the changes

20.7 million changed lines in 94,781 files. No rule failed (`rule-error`,
`rule-hits`) and no time budget was spent (`rule-budget`, `rule-timeout`,
`total-budget`) on any corpus; the only engine issues are the 142 files over
the per-file byte or line limit, which are `skipped` as they would be in a
real review. `partial` coverage comes from the lexer (unterminated strings
in CPython's and Go's test data, JSX it cannot follow, two encoding cookies
Python decodes differently), from YAML constructs `yamlish` does not support
(explicit `? ` keys, complex flow keys: about 100 files in the module cache), and,
on Python 3.14 only, from 60 standard-library files that use 3.15 syntax.

The Python 3.15 run of the standard library (`python-stdlib-py315`, left out
of the tables below so the library is not counted twice) differs only where
the newer parser matters: 12 instead of 72 `partial` files, 9
`python/syntax-error` findings (the library's own must-not-parse test data)
and 7 more `security/eval` errors in files the 3.14 parser could not read;
159 errors in all.

Per corpus (the last column is findings per 1,000 changed lines), per pack
and per rule (findings on each corpus; the last column over all of them):

| Corpus | Mode | Files | Changed lines | Partial | Skipped | Findings | Errors | Per 1k lines |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| python-stdlib | added | 2636 | 1187353 | 2.73% | 0.15% | 3681 | 143 | 3.100 |
| venv-site-packages | added | 674 | 231521 | 0.30% | 0.00% | 544 | 11 | 2.350 |
| site-node-modules | added | 13924 | 1977496 | 0.01% | 0.15% | 12120 | 39 | 6.129 |
| go-stdlib | added | 12018 | 3153474 | 0.01% | 0.07% | 11527 | 23 | 3.655 |
| go-modcache | added | 64092 | 13724327 | 0.24% | 0.17% | 57261 | 8266 | 4.172 |
| cargo-registry | added | 1116 | 369378 | 0.00% | 0.00% | 2150 | 9 | 5.821 |
| legacy | added | 113 | 18681 | 0.00% | 0.00% | 31 | 0 | 1.659 |
| repo-history | history | 208 | 39553 | 0.00% | 0.00% | 231 | 1 | 5.840 |

| Pack | Rules | Findings | Errors | Per 1k lines |
| --- | ---: | ---: | ---: | ---: |
| agent | 15 | 5434 | 94 | 0.262 |
| ci | 17 | 77 | 0 | 0.004 |
| config | 6 | 4 | 0 | 0.000 |
| deps | 10 | 4956 | 0 | 0.239 |
| docker | 4 | 28 | 0 | 0.001 |
| go | 4 | 29595 | 0 | 1.430 |
| hygiene | 14 | 33296 | 8024 | 1.608 |
| js | 11 | 7190 | 2 | 0.347 |
| python | 19 | 1059 | 29 | 0.051 |
| rust | 7 | 1075 | 0 | 0.052 |
| secrets | 18 | 1197 | 126 | 0.058 |
| security | 18 | 1386 | 211 | 0.067 |
| shell | 3 | 6 | 1 | 0.000 |
| sql | 7 | 9 | 5 | 0.000 |
| tests | 9 | 2233 | 0 | 0.108 |

| Rule | Severity | python-stdlib | venv-site-packages | site-node-modules | go-stdlib | go-modcache | cargo-registry | legacy | repo-history | Per 1k lines |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| agent/auto-approve-enabled | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0.000 |
| agent/codeowners-changed | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| agent/codeveto-workflow-changed | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| agent/confusable-identifier | warning | 11 | 0 | 0 | 24 | 43 | 0 | 0 | 0 | 0.004 |
| agent/encoded-payload | note | 0 | 0 | 16 | 3 | 83 | 0 | 0 | 0 | 0.005 |
| agent/gitattributes-changed | error | 0 | 0 | 1 | 1 | 50 | 9 | 6 | 0 | 0.003 |
| agent/hidden-unicode | error | 1 | 7 | 27 | 3 | 203 | 0 | 0 | 16 | 0.012 |
| agent/ignore-rules-changed | warning | 0 | 0 | 0 | 3 | 172 | 12 | 1 | 0 | 0.009 |
| agent/injection-phrase | warning | 0 | 0 | 0 | 0 | 1 | 0 | 1 | 2 | 0.000 |
| agent/instructions-changed | warning | 0 | 0 | 0 | 0 | 16 | 0 | 0 | 0 | 0.001 |
| agent/reviewer-config-changed | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| agent/reviewer-config-weakened | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| agent/reviewer-directive | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 22 | 0.001 |
| agent/suppression-added | error | 212 | 312 | 2755 | 1 | 888 | 367 | 5 | 151 | 0.227 |
| agent/tool-config-changed | warning | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 0.000 |
| ci/continue-on-error | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/curl-pipe-shell | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/dangerous-trigger | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/default-permissions | note | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/disabled-check | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/git-hooks-changed | warning | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0.000 |
| ci/persist-credentials | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/script-injection | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/secret-echo | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/secrets-inherit | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/self-hosted-pr | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/unpinned-action | warning | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0.000 |
| ci/unpinned-image | warning | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0.000 |
| ci/untrusted-artifact | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/untrusted-checkout | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| ci/workflow-changed | note | 0 | 0 | 0 | 0 | 63 | 0 | 3 | 3 | 0.003 |
| ci/write-all-permissions | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| config/duplicate-json-key | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| config/duplicate-yaml-key | warning | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0.000 |
| config/invalid-json | error | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0.000 |
| config/invalid-toml | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| config/invalid-yaml | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| config/yaml-tab-indent | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/insecure-registry | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/install-script-added | warning | 0 | 0 | 39 | 0 | 3 | 17 | 1 | 0 | 0.003 |
| deps/lockfile-mismatch | warning | 0 | 0 | 277 | 0 | 10 | 3 | 0 | 0 | 0.014 |
| deps/lockfile-source-changed | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/new-dependency | note | 0 | 0 | 2993 | 88 | 1389 | 93 | 6 | 0 | 0.221 |
| deps/registry-override | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/submodule-changed | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/submodule-url-changed | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| deps/unpinned-version | note | 0 | 0 | 28 | 0 | 5 | 0 | 0 | 0 | 0.002 |
| deps/url-dependency | warning | 0 | 0 | 2 | 1 | 1 | 0 | 0 | 0 | 0.000 |
| docker/add-remote-url | warning | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0.000 |
| docker/latest-tag | warning | 0 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0.000 |
| docker/root-user | warning | 0 | 0 | 1 | 2 | 16 | 0 | 0 | 0 | 0.001 |
| docker/secret-in-env | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| go/defer-in-loop | warning | 0 | 0 | 0 | 141 | 368 | 0 | 0 | 0 | 0.025 |
| go/ignored-error | note | 0 | 0 | 0 | 1859 | 5608 | 0 | 0 | 0 | 0.361 |
| go/panic | warning | 0 | 0 | 0 | 3003 | 12603 | 0 | 0 | 0 | 0.754 |
| go/print-debug | note | 0 | 0 | 0 | 1993 | 4020 | 0 | 0 | 0 | 0.290 |
| hygiene/binary-file | error | 35 | 0 | 19 | 690 | 9208 | 8 | 6 | 0 | 0.481 |
| hygiene/blanket-suppression | warning | 12 | 21 | 26 | 0 | 140 | 0 | 0 | 0 | 0.010 |
| hygiene/commented-out-code | note | 74 | 10 | 201 | 131 | 1151 | 26 | 0 | 0 | 0.077 |
| hygiene/conflict-marker | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| hygiene/debug-artifact | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| hygiene/executable-bit | note | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| hygiene/generated-file-edited | warning | 1 | 3 | 3 | 500 | 3497 | 29 | 1 | 0 | 0.195 |
| hygiene/large-file | warning | 1 | 1 | 14 | 6 | 83 | 1 | 0 | 0 | 0.005 |
| hygiene/minified-file | warning | 3 | 0 | 435 | 1 | 66 | 0 | 0 | 0 | 0.024 |
| hygiene/nul-in-source | error | 2 | 1 | 1 | 0 | 19 | 0 | 0 | 0 | 0.001 |
| hygiene/quality-gate-weakened | warning | 0 | 0 | 14 | 0 | 6 | 0 | 0 | 0 | 0.001 |
| hygiene/symlink-added | warning | 0 | 0 | 19 | 0 | 0 | 0 | 0 | 0 | 0.001 |
| hygiene/symlink-escapes-repo | error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| hygiene/todo-added | note | 626 | 144 | 381 | 2589 | 12568 | 522 | 0 | 0 | 0.813 |
| js/async-foreach | warning | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| js/async-use-effect | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| js/console-log | warning | 0 | 0 | 61 | 0 | 45 | 0 | 0 | 0 | 0.005 |
| js/debugger | error | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| js/empty-catch | warning | 0 | 0 | 190 | 0 | 90 | 0 | 0 | 0 | 0.014 |
| js/explicit-any | note | 0 | 0 | 1344 | 0 | 179 | 0 | 0 | 0 | 0.074 |
| js/loose-equality | warning | 1 | 0 | 509 | 0 | 2040 | 0 | 0 | 0 | 0.123 |
| js/public-env-secret | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| js/react-index-key | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| js/ts-ignore | warning | 0 | 0 | 342 | 0 | 64 | 0 | 0 | 0 | 0.020 |
| js/var-declaration | note | 0 | 0 | 2273 | 0 | 48 | 0 | 0 | 0 | 0.112 |
| python/assert-tuple | error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/bare-except | warning | 209 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0.010 |
| python/debugger | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/duplicate-dict-key | error | 26 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.001 |
| python/eq-none | note | 2 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0.000 |
| python/is-literal | error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/loop-closure | warning | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/missing-raise | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/mutable-default | warning | 119 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0.006 |
| python/raise-without-from | note | 383 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0.019 |
| python/redefined-function | warning | 45 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.002 |
| python/requests-without-timeout | warning | 0 | 1 | 0 | 0 | 2 | 0 | 0 | 0 | 0.000 |
| python/return-in-finally | error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/signature-break | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/star-import | warning | 77 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0.004 |
| python/swallowed-exception | warning | 134 | 9 | 0 | 2 | 2 | 0 | 0 | 0 | 0.007 |
| python/syntax-error | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| python/unreachable-code | warning | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.001 |
| python/utcnow | note | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| rust/allow-attribute | note | 0 | 0 | 0 | 0 | 0 | 367 | 0 | 0 | 0.018 |
| rust/dbg-macro | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| rust/panic | warning | 0 | 0 | 0 | 0 | 1 | 70 | 0 | 0 | 0.003 |
| rust/todo-macro | error | 0 | 0 | 0 | 0 | 0 | 13 | 0 | 0 | 0.001 |
| rust/transmute | warning | 0 | 0 | 0 | 0 | 0 | 27 | 0 | 0 | 0.001 |
| rust/unsafe-block | warning | 0 | 0 | 0 | 0 | 3 | 468 | 0 | 0 | 0.023 |
| rust/unwrap | warning | 0 | 0 | 0 | 0 | 8 | 117 | 1 | 0 | 0.006 |
| secrets/anthropic-key | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/aws-access-key | error | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 1 | 0.000 |
| secrets/aws-secret-key | error | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 0.000 |
| secrets/credentials-file | error | 15 | 0 | 0 | 2 | 23 | 0 | 0 | 0 | 0.002 |
| secrets/env-file | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/generic-assignment | warning | 0 | 0 | 5 | 61 | 114 | 0 | 0 | 0 | 0.009 |
| secrets/github-token | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/gitlab-token | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/google-api-key | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/jwt | warning | 0 | 0 | 2 | 0 | 872 | 0 | 0 | 0 | 0.042 |
| secrets/npm-token | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/openai-key | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/private-key | error | 15 | 0 | 0 | 4 | 65 | 0 | 0 | 0 | 0.004 |
| secrets/pypi-token | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/slack-token | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/slack-webhook | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/stripe-live-key | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| secrets/url-credentials | error | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 0.000 |
| security/archive-extraction | warning | 17 | 1 | 0 | 3 | 10 | 0 | 0 | 0 | 0.001 |
| security/autoescape-disabled | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| security/csrf-disabled | warning | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| security/debug-enabled | warning | 0 | 0 | 0 | 1 | 7 | 0 | 0 | 0 | 0.000 |
| security/eval | error | 366 | 9 | 29 | 0 | 45 | 0 | 0 | 0 | 0.022 |
| security/insecure-cookie | warning | 0 | 0 | 0 | 1 | 1 | 0 | 0 | 0 | 0.000 |
| security/insecure-random | warning | 4 | 0 | 0 | 11 | 18 | 0 | 0 | 0 | 0.002 |
| security/insecure-tempfile | warning | 24 | 0 | 0 | 0 | 8 | 0 | 0 | 0 | 0.002 |
| security/jwt-verification-disabled | error | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0.000 |
| security/permissive-cors | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| security/request-path-traversal | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| security/shell-injection | error | 21 | 0 | 2 | 1 | 23 | 0 | 0 | 0 | 0.002 |
| security/sql-interpolation | error | 2 | 0 | 14 | 0 | 29 | 0 | 0 | 0 | 0.002 |
| security/tls-verification-disabled | error | 72 | 0 | 0 | 36 | 72 | 0 | 0 | 0 | 0.009 |
| security/unsafe-deserialization | error | 281 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0.014 |
| security/weak-hash | warning | 1 | 0 | 0 | 3 | 6 | 0 | 0 | 0 | 0.000 |
| security/world-writable | error | 25 | 0 | 1 | 7 | 17 | 0 | 0 | 0 | 0.002 |
| security/xss-sink | warning | 5 | 0 | 73 | 6 | 128 | 0 | 0 | 0 | 0.010 |
| shell/curl-pipe-shell | error | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0.000 |
| shell/eval | warning | 0 | 0 | 0 | 1 | 3 | 0 | 0 | 0 | 0.000 |
| shell/rm-rf-variable | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| sql/delete-without-where | error | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| sql/drop-column | warning | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0.000 |
| sql/drop-table | warning | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0.000 |
| sql/grant-all | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| sql/not-null-without-default | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| sql/truncate | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| sql/update-without-where | error | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0.000 |
| tests/assertion-removed | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0.000 |
| tests/coverage-threshold-lowered | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| tests/focused-test | error | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| tests/skipped-test | warning | 89 | 1 | 1 | 31 | 92 | 1 | 0 | 0 | 0.010 |
| tests/sleep-in-test | note | 522 | 0 | 8 | 313 | 908 | 0 | 0 | 3 | 0.085 |
| tests/tautological-assertion | warning | 222 | 0 | 7 | 0 | 1 | 0 | 0 | 0 | 0.011 |
| tests/test-deleted | warning | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| tests/test-env-branch | warning | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0.000 |
| tests/untested-change | warning | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 29 | 0.001 |

## Rule changes

Every change keeps the rule ID and its true positives and comes with a
regression example or test (the good example or test named). Counts are
findings before → after on the corpus where the change mattered (E/W/N:
error, warning, note); "silent" means the false positives are gone.

| Rule | Change | Why | Before → after | Regression |
| --- | --- | --- | --- | --- |
| `python/missing-raise` (E) | Silent inside a `with` whose context manager expects an exception or warning (`pytest.raises`, `assertRaises`/`assertRaisesRegex`, `pytest.warns`, `deprecated_call`, helpers named `assert*`, `expect*`, `check_*`) | There the bare constructor call is the code under test | stdlib: 21 E → 0 (`test_exception_group.py`, `test_exceptions.py`, `test_call.py`, `test_configparser.py`) | good `tests/test_errors.py`; bad: a `with lock:` block still reports |
| `python/debugger` (E) | Silent when the enclosing function binds `pdb` itself (assignment or parameter), although another function imports the module | `pdb.py`'s own `set_trace()` calls `pdb.set_trace()` on its `Pdb()` object | stdlib: 1 E → 0 | good `src/debugger.py` |
| `python/is-literal` (E) | Silent when both operands are list, dict or set displays | `[] is not []` deliberately checks that displays are new objects | stdlib: 2 E → 1 (the deliberate SyntaxWarning sample stays) | good `tests/test_lists.py` |
| `hygiene/nul-in-source` (E) | One finding per file, at the first changed line that adds a NUL, counting the rest; old NUL lines are matched by text | An executable binary reviewed as text (the polyglot policy) gave one identical error per line and would push every other finding past the 500-finding cap | venv: 4,106 E → 1 (`rpds` `.so`); node_modules: 82 → 1; stdlib: 4 → 2; module cache: 1,126 → 19 | `test_executable_binary_reviewed_as_text_is_one_finding`, `test_new_nul_lines_next_to_removed_ones_are_reported` |
| `hygiene/debug-artifact` (E) | `Cargo.toml.orig` is not a patch leftover | `cargo package` ships the author's manifest under that name in every crate | Cargo: 22 E → 0 | good `third-party/crates/itoa-1.0.19/Cargo.toml.orig` |
| `rust/todo-macro` (E) | `unimplemented!()` is a warning, `todo!()` stays an error (rationale updated) | Libraries use `unimplemented!()` on purpose for trait methods a type cannot support (libc, serde) | Cargo: 13 E → 13 W | `test_unimplemented_is_a_warning_and_todo_an_error` |
| `secrets/env-file` (E) | Keys naming a Git revision (`commit`, `commitish`, `rev`, `revision`, `tag`) with a random value are settings, unless the key is a secret name | A commit ID looks random but is public | module cache: 1 E → 0 (`hugoreleaser.env`) | good `release.env` |
| `secrets/private-key` (E) | Also finds keys whose lines carry comment leaders (`#`, `//`, `/* */`, ` * `, `;`, `--`, `<!--`); every body line is redacted | Recall gap from the AI layer's adversarial review: a key pasted into a comment block was missed | unchanged on the corpora (65 E in the module cache, 15 in the standard library, 4 in Go's): none of them holds a commented-out key | bad `src/billing/legacy.py`, `src/deploy/key.js`, `src/deploy/signer.ts`; good: a comment naming the markers, a commented header with a placeholder body; `test_commented_key_is_found_and_every_body_line_redacted` |
| `security/sql-interpolation` (E) | Generic calls are sinks too: type arguments after the method name (`db.query<UserRow>(...)`, TypeScript and Kotlin) or before it (`jdbc.<User>query(...)`, Java) | Recall gap found while building the website demo: a type argument hid the call | unchanged on the corpora (no such call with built SQL there) | bad `src/db/users.ts`, `src/main/kotlin/com/acme/UserDao.kt`; `test_sql_generic_calls_are_sinks` (a parameterised typed call stays silent) |
| `agent/auto-approve-enabled` (E) | A flag inside a string literal of a test file is a warning (rationale updated) | This repository's own tests of the rule hold such command lines as data | history: 2 E → 2 W | `test_auto_approve_flag_in_a_test_string_is_a_warning` (source strings and test scripts stay errors) |
| `agent/gitattributes-changed` (E) | `.crate`, `.gem`, `.nupkg` (package archives) and `.age`, `.gpg` (encrypted files) count as binary assets | `*.crate binary` hides nothing a reviewer could read | legacy: 1 E → 0 (6 W); module cache: 7 E → 6 E | `test_gitattributes_lines` (`*.crate binary` and `*.age binary` W, `*.rs binary` E) |
| `agent/suppression-added` (E; W for its own hits) | Its own hits are notes in test, docs, generated, vendored and minified files and for item-level annotations naming specific lints; a Rust allow of naming lints only is not reported; `codeveto-ignore` and broad annotations (`#![allow]`, `@file:Suppress`, `warnings`, `clippy::all`, `"all"`) stay warnings (rationale updated) | Tests silence type checkers on purpose; generated and vendored code is not the author's; `rust/allow-attribute` already shows each Rust allow | Cargo: 3,884 W → 108 W + 259 N; node_modules: 2,755 W → 746 W + 2,009 N; stdlib: 212 W → 68 W + 144 N; history: 151 W → 64 W + 87 N | `test_specific_or_test_suppressions_are_notes`, `test_rust_allow_of_naming_lints_only_is_not_reported`, `test_codeveto_ignore_in_a_test_file_stays_a_warning` |
| `rust/allow-attribute` (N) | An allow of naming lints only (`non_snake_case`, `non_camel_case_types`, `non_upper_case_globals`) is not reported (rationale updated) | FFI bindings keep C's names: 90% of the hits in the Cargo registry | Cargo: 3,884 N → 367 N | good `src/ffi.rs` |
| `js/var-declaration` (N) | One note per file when the file declares nothing with `let`/`const` or adds `var` on more than ten lines, with the count (rationale updated) | Compiled ES5 and CommonJS output gave a note on every line | node_modules: 21,301 N → 2,273 N | `test_var_in_an_es5_style_file_is_reported_once`, `test_var_next_to_let_or_const_is_reported_on_each_line` |
| `js/explicit-any` (N) | Declaration files (`.d.ts`, `.d.mts`, `.d.cts`) are not checked (rationale updated) | They describe untyped JavaScript, where `any` is often the honest type; half of the hits | node_modules: 3,046 N → 1,344 N | good `types/legacy-widget.d.ts` |
| `config/invalid-json`, `duplicate-json-key`, `invalid-toml`, `invalid-yaml`, `yaml-tab-indent`, `duplicate-yaml-key` | Files below `testdata/`, `_testdata/`, `test-data/`, `test_data/` or `__fixtures__/` are fixtures, like the `test` class already was (a plain `fixtures/` directory stays checked: Django loads its JSON into the database) | Go keeps every test input in `testdata/`, broken samples on purpose (the YAML test suite, `test2json`) | Go stdlib: 18 E → 0; module cache: `invalid-yaml` 31 E → 0, `yaml-tab-indent` 7 → 0, `invalid-toml` 1 → 0, `invalid-json` 54 E → 3 W, `duplicate-yaml-key` 5 W → 1 W | good `internal/scan/testdata/truncated.json`, `test_testdata_directories_are_fixtures` |
| `config/invalid-json` (E) | A strict-JSON failure that parses as JSONC with `compilerOptions` (a shared tsconfig under another name) and `tsdoc-metadata.json` are JSONC; several complete JSON values in one file (JSON Lines or a stream) are a warning outside manifests, lockfiles and agent configuration | TypeScript and API Extractor read these files as JSONC; a JSON stream is a different format, not a broken file | node_modules: 5 E → 0; module cache: the 3 JSON streams outside `testdata/` (`mxj`'s `files_test*.json`) are warnings | good `packages/config/tsconfigs/base.json`, bad (W) `events/run.json`, `test_json_stream_is_a_warning_except_in_single_document_files`, `test_typescript_config_under_another_name_may_hold_comments` |
| `config/yaml-tab-indent` (E) | Only a tab before a block key, a `- ` entry or `?`/`:` is reported | YAML allows a tab after the indentation before a plain scalar's continuation line or a flow collection; 5 of 7 module-cache hits were legal YAML test-suite cases | module cache: 7 E → 0 (all in `testdata/`) | good `config/notes.yaml`, bad `config/app.yaml` (spaces then a tab before a key), `test_tab_before_a_block_key_or_entry_only` |

The examples of every changed rule still pass `tests/rules/test_examples.py`
(each bad example exactly at its expected lines, no good example with a hit
of its rule or an error of any rule), and the clean corpus has no error
finding.

## Error findings: triage

Before the changes the eight corpora gave 13,966 error findings; after them
8,492 (and 159 in the Python 3.15 run of the standard library), 7,988 of
them native binaries in one Go module's test data. Every remaining
error-level finding was read, by rule and file (the identical ones in bulk).
All are true positives: the rule found what it says it finds. Most sit in
code whose job is the dangerous thing (a debugger, a REPL, a code generator,
a TLS test helper) or in test data, which is why the default policy blocks
on them and a project accepts them with a reviewed `[[ignore]]` in its
trusted config.

| Rule | stdlib | stdlib 3.15 | venv | node | Go std | Go mod | Cargo | legacy | history | Verdict: true positive |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| agent/gitattributes-changed |  |  |  |  |  | 6 | 9 |  |  | `linguist-generated`, `linguist-vendored` or `binary` on paths outside the built-in generated patterns (`typenum` and `unicode-ident` tables, Hugo's `*autogen.go`, minify corpora, `age` and `mimetype` test data): collapses or hides their diffs |
| agent/hidden-unicode | 1 | 1 |  | 2 |  | 75 |  |  | 1 | bidi, tag and variation-selector characters: deliberate Unicode test data (`wazero` names tests, CPython identifiers), stacked VS16 in a string, and a raw U+202E in this repository's docs |
| hygiene/binary-file |  |  |  | 2 | 10 | 7988 |  |  |  | native code: `.wasm` spec tests (7,972 in `wazero`), `.o`/`.a` importer test data, `.exe` and `.wasm` assets |
| hygiene/nul-in-source | 2 | 2 | 1 | 1 |  | 19 |  |  |  | executable native libraries and shebang polyglots reviewed as text, one finding per file |
| hygiene/symlink-escapes-repo | 1 | 1 |  |  |  |  |  |  |  | absolute `site-packages` symlink |
| js/debugger |  |  |  | 2 |  |  |  |  |  | `debugger;` in TypeScript's `Debug.fail` bundled by prettier |
| python/assert-tuple | 1 | 1 |  |  |  |  |  |  |  | CPython's SyntaxWarning sample |
| python/duplicate-dict-key | 26 | 26 |  |  |  |  |  |  |  | real duplicate keys in `encodings/mac_arabic.py` |
| python/is-literal | 1 | 1 |  |  |  |  |  |  |  | CPython's SyntaxWarning sample |
| python/return-in-finally | 1 | 1 |  |  |  |  |  |  |  | CPython's SyntaxWarning sample |
| python/syntax-error |  | 9 |  |  |  |  |  |  |  | `badsyntax_*` and lazy-import negative tests that must not parse |
| secrets/aws-access-key |  |  |  |  |  | 1 |  |  |  | STS key ID in `oauth2`'s `aws_test.go` |
| secrets/aws-secret-key |  |  |  |  |  | 1 |  |  |  | its secret key |
| secrets/credentials-file | 15 | 15 |  |  | 2 | 23 |  |  |  | `.pem` files holding private keys (test keys) |
| secrets/private-key | 15 | 15 |  |  | 4 | 65 |  |  |  | test keys in `certdata`/`testdata` and Go example tests |
| security/eval | 56 | 63 | 9 | 29 |  | 43 |  |  |  | eval/exec/`new Function` of non-literal code: REPLs, debuggers, code generators (ajv, tapable, attrs, esbuild tests) |
| security/jwt-verification-disabled |  |  |  |  |  | 2 |  |  |  | `jwt.UnsafeAllowNoneSignatureType` in the jwt CLI |
| security/shell-injection | 10 | 10 |  | 2 |  | 21 |  |  |  | `os.system(cmd)`, `Popen(cmd, shell=True)`, `exec.Command("sh", "-c", s)`, interpolated `execSync` |
| security/sql-interpolation | 1 | 1 |  |  |  |  |  |  |  | `sqlite3/dump.py` builds queries with `format` |
| security/tls-verification-disabled |  |  |  |  | 4 | 9 |  |  |  | `InsecureSkipVerify: true` (insecure flags, test servers, MySQL `skip-verify`) |
| security/unsafe-deserialization | 12 | 12 | 1 |  |  | 1 |  |  |  | `marshal.loads`, `pickle.load` (importlib, pickle CLI, trace, pytest's cache) |
| security/world-writable |  |  |  | 1 | 3 | 7 |  |  |  | `Chmod(path, 0o777)`, `chmodSync(p, 438)` |
| shell/curl-pipe-shell |  |  |  |  |  | 1 |  |  |  | `curl ... "${HERMIT_DIST_URL}/install.sh" | /bin/bash` |
| sql/delete-without-where | 1 | 1 |  |  |  |  |  |  |  | `DELETE FROM "sqlite_sequence"` in `sqlite3/dump.py` |
| sql/update-without-where |  |  |  |  |  | 4 |  |  |  | PocketBase column sync updates every row |
| **total** | 143 | 159 | 11 | 39 | 23 | 8266 | 9 | 0 | 1 | |

Representative true positives:

- `python/duplicate-dict-key` in `encodings/mac_arabic.py`: the generated
  decoding table really maps `0x0020` and 25 other keys twice
  (`0x0020: 0x0020` then `0x0020: 0x00a0`); the second value silently wins.
- `agent/hidden-unicode` in this repository's history: `docs/RULES-GUIDE.md`
  at `d1bbcdb10b49` held a raw U+202E in the very example that tells authors
  to write it as `\u202e` (fixed since).
- `security/eval` on `exec(code, self.locals)` (`code.py`, `pdb.py`,
  `idlelib`), `new Function(...)` in `ajv`, `tapable` and `emnapi`: code
  built at run time and executed, the definition of the rule.
- `security/unsafe-deserialization` on `marshal.loads` (`importlib`,
  `zipimport`) and `pickle.load` (`pickle`'s own command line, `trace`).
- `security/shell-injection` on `os.system(cmd)`, `subprocess.Popen(cmd,
  shell=True)` (`os.popen`), `exec.Command("sh", "-c", s)` (Go) and
  `execSync(\`ps -p ${pid} ...\`)` (Node).
- `security/tls-verification-disabled` on `InsecureSkipVerify: true` behind
  `go get -insecure` and in `net/http/httptest`.
- `security/world-writable` on `os.Chmod(path, 0o777)` and on Astro's
  `fs.chmodSync(p, 438)` (438 is `0o666`).
- `secrets/private-key` and `secrets/credentials-file` on CPython's
  `test/certdata/*.pem` and Go's `crypto/tls/testdata` keys: real key
  material; both rules report a `.pem` key, once each.
- `secrets/aws-access-key` and `secrets/aws-secret-key` in
  `golang.org/x/oauth2`'s `aws_test.go`: an STS key ID, secret and session
  token in a test, not a documented canary.
- `hygiene/nul-in-source` on `exe_with_zip`: a shell script with a ZIP
  appended, reviewed as text because it starts with a shebang (SPEC 5.1
  polyglots); on `fsevents.node` and `rpds.cpython-314-darwin.so`: native
  libraries with the executable bit, reviewed as text by the same policy.
- `hygiene/binary-file` on native code: 7,972 `.wasm` spec-test binaries in
  `wazero`'s `testdata`, Go's `.o`/`.a` importer test data, `shiki`'s
  `onig.wasm` (test binaries are exactly where the xz backdoor hid).
- `hygiene/symlink-escapes-repo` on `lib/python3.15/site-packages`, an
  absolute symlink.
- `js/debugger` in `prettier/plugins/typescript.js`: TypeScript's
  `Debug.fail()` really contains `debugger;`.
- `sql/delete-without-where` and `sql/update-without-where` on whole-table
  statements in `sqlite3/dump.py` and PocketBase's column sync.
- `python/syntax-error` (Python 3.15 run only): the standard library's
  `badsyntax_*` files and `test_lazy_import/data/badsyntax/*`, which must not
  parse.
- `config/invalid-yaml` in the module cache: the YAML test suite's error
  cases (27, all now in `testdata/` and skipped).

## Warnings and notes above 1 per 1,000 lines

Every warning or note rule that reached more than 1 finding per 1,000
changed lines on any corpus, before and after the changes above:

| Rule | Corpus | Before | After | Decision |
| --- | --- | --- | --- | --- |
| `agent/suppression-added` | Cargo registry | 3,884 W (10.5) | 108 W + 259 N (0.99) | Lowered and tightened (see the table above): item-level `#[allow]` is a note, naming-only allows are not reported |
| `rust/allow-attribute` | Cargo registry | 3,884 N (10.5) | 367 N (0.99) | Tightened: naming-only allows (FFI bindings) are not reported |
| `js/var-declaration` | node_modules | 21,301 N (10.8) | 2,273 N (1.15) | Tightened to one note per ES5-style or compiled file; what is left is about one note per such file (1,258 files) |
| `js/explicit-any` | node_modules | 3,046 N (1.54) | 1,344 N (0.68) | Tightened: declaration files are not checked |
| `agent/suppression-added` | history | 151 W (3.8) | 64 W + 87 N (3.8) | Lowered for tests; the 64 warnings left are suppressions added outside test files (and `codeveto-ignore` comments anywhere): each switches a check off, which is what the rule exists to show, and a warning does not block at the default `fail_on` |
| `agent/suppression-added` | node_modules | 2,755 W (1.39) | 746 W + 2,009 N (1.39) | Lowered for generated, vendored and test files; the 746 warnings are `eslint-disable` and `@ts-expect-error` comments in library source (0.38 per 1,000 lines) |
| `agent/suppression-added` | venv site-packages | 312 W (1.35) | 292 W + 20 N (1.35) | Kept: `# type: ignore` and `# noqa` comments in library source, each a real suppression |
| `deps/new-dependency` | node_modules | 2,993 N (1.51) | unchanged | Kept: as added, each of the 277 `package.json` files is new and every entry is a real dependency; in history mode the rule reports only additions |
| `hygiene/todo-added` | Cargo registry | 522 N (1.41) | unchanged | Kept: each is a real TODO or FIXME comment, and a note is visibility only |
| `rust/unsafe-block` | Cargo registry | 468 W (1.27) | unchanged | Kept: each is a new `unsafe` block in FFI or SIMD code (`libc`, `memchr`), which needs a human by design; documented with a `// SAFETY:` comment or not (132 were) |

The numbers in parentheses are findings per 1,000 changed lines. No other
warning or note rule passed 1 per 1,000 lines on any corpus; the densest are
`go/panic` (0.95, Go standard library) and `hygiene/todo-added` (0.92,
module cache).

## Performance

`scripts/bench.py` ran every corpus again, one process per corpus, after
the precision runs (Apple silicon, Python 3.14.7). A rule's time is its own:
the shared helpers it may use (statements, string and comment spans, masked
code, ASTs, JSON and TOML parses) are built before its timer starts, and
lexing happens in the engine before any rule runs. "Slowest rule in one
review" is the quantity the 10-second per-rule budget bounds; the slowest
review compares with the 120-second total budget. Peak RSS is the process's
maximum resident set size.

| Corpus | Reviews | Changed lines | Wall s | Lines/s | Slowest review s | Slowest rule in one review | Peak RSS MiB | Budget events |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| python-stdlib | 4 | 1,187,353 | 142.9 | 8,311 | 40.1 | `python/redefined-function` 2.49 s | 756 | 0 |
| venv-site-packages | 1 | 231,521 | 23.8 | 9,739 | 23.5 | `agent/reviewer-directive` 1.83 s | 434 | 0 |
| site-node-modules | 8 | 1,977,496 | 133.5 | 14,808 | 26.1 | `agent/injection-phrase` 3.41 s | 404 | 0 |
| go-stdlib | 11 | 3,153,474 | 125.0 | 25,233 | 13.4 | `agent/injection-phrase` 1.66 s | 300 | 0 |
| go-modcache | 53 | 13,724,327 | 591.4 | 23,208 | 17.8 | `agent/injection-phrase` 3.26 s | 514 | 0 |
| cargo-registry | 2 | 369,378 | 9.5 | 38,734 | 7.6 | `agent/injection-phrase` 0.39 s | 207 | 0 |
| legacy | 1 | 18,681 | 2.0 | 9,272 | 2.0 | `agent/injection-phrase` 0.13 s | 78 | 0 |
| repo-history | 150 | 51,513 | 57.2 | 901 | 0.6 | `python/redefined-function` 0.04 s | 73 | 0 |
| synthetic | 33 | 628,023 | 51.2 | 12,259 | 8.8 | `tests/untested-change` 0.84 s | 504 | 0 |

**Budget fix.** No corpus came near a budget, so the audit also reviewed the
worst case the intake limits allow for the slowest file it found: 30 copies
of one 1 MiB JSON test-vector file of `wazero` (29.4 MiB, 190,000 short
strings per copy). `agent/reviewer-directive` and `agent/injection-phrase`
each spent their whole 10-second budget and the review was `incomplete`,
because both normalized every short string separately, and
`agent/auto-approve-enabled` took 5.9 s walking every JSON value of files
that are no agent settings file. Fixed without changing any finding: a
raw-text prefilter skips text that cannot hold a trigger word before it is
normalized (a superset of the trigger pattern, tested against every example
of six packs), the settings walk runs only for the settings files it reads,
and `config/invalid-json` tries the JSONC lexer only on JSON that names
`compilerOptions`. The same review now takes 22 s with no budget event (1.75 s
for each of the two text rules), and an 8 MiB version of it is one of the
synthetic cases below. On the module cache the most one rule spent in one
review fell from 5.6 s (`agent/injection-phrase`) to 3.3 s. All counts on
this page were measured after the fix and are identical to the counts before
it.

Over the eight corpora: 1,085 s wall time, of which 872 s in rules and 109 s
building the shared helpers (statements, spans, ASTs). Peak memory stayed
below 760 MiB per process; the largest is a full 300,000-line batch of
Python with its ASTs.

| Pack | Rule seconds | Share |
| --- | ---: | ---: |
| security | 217.5 | 24.9% |
| agent | 210.6 | 24.1% |
| secrets | 190.0 | 21.8% |
| go | 97.0 | 11.1% |
| python | 69.3 | 7.9% |
| tests | 60.5 | 6.9% |
| hygiene | 13.7 | 1.6% |
| js | 8.0 | 0.9% |
| sql | 2.6 | 0.3% |
| rust | 1.1 | 0.1% |
| deps | 0.8 | 0.1% |
| config | 0.6 | 0.1% |
| shell | 0.3 | 0.0% |
| ci | 0.2 | 0.0% |
| docker | 0.0 | 0.0% |

| Rule (10 slowest in total) | Seconds | Most in one review s |
| --- | ---: | ---: |
| `agent/injection-phrase` | 82.8 | 3.41 |
| `agent/reviewer-directive` | 80.6 | 3.37 |
| `go/defer-in-loop` | 34.8 | 1.08 |
| `go/print-debug` | 33.6 | 1.49 |
| `security/shell-injection` | 29.2 | 1.70 |
| `security/request-path-traversal` | 25.8 | 1.13 |
| `go/panic` | 25.4 | 1.07 |
| `secrets/generic-assignment` | 22.0 | 1.08 |
| `secrets/github-token` | 21.9 | 0.35 |
| `security/world-writable` | 20.7 | 1.36 |

| Slowest single calls | Seconds | Corpus | Path |
| --- | ---: | --- | --- |
| `tests/untested-change` | 0.92 | site-node-modules | `(change)` |
| `tests/untested-change` | 0.73 | go-modcache | `(change)` |
| `tests/untested-change` | 0.71 | site-node-modules | `(change)` |
| `agent/injection-phrase` | 0.64 | venv-site-packages | `rpds/rpds.cpython-314-darwin.so` |
| `agent/reviewer-directive` | 0.64 | venv-site-packages | `rpds/rpds.cpython-314-darwin.so` |
| `tests/untested-change` | 0.61 | go-modcache | `(change)` |
| `tests/untested-change` | 0.46 | go-modcache | `(change)` |
| `tests/untested-change` | 0.46 | go-modcache | `(change)` |
| `tests/untested-change` | 0.44 | go-stdlib | `(change)` |
| `agent/reviewer-directive` | 0.42 | python-stdlib | `test/test_pathlib/test_pathlib.py` |

| Synthetic case | Lines | Seconds | Slowest rule | Coverage |
| --- | ---: | ---: | --- | --- |
| 30k-added src/big.py | 30,000 | 7.29 | `python/debugger` 0.50 s | checked |
| 30k-modified src/big.py | 30,000 | 8.76 | `security/request-path-traversal` 0.54 s | checked |
| 30k-added src/big.ts | 30,000 | 1.25 | `security/shell-injection` 0.05 s | checked |
| 30k-modified src/big.ts | 30,000 | 1.37 | `tests/untested-change` 0.13 s | checked |
| 30k-added pkg/big.go | 30,000 | 1.26 | `go/print-debug` 0.14 s | checked |
| 30k-modified pkg/big.go | 30,000 | 1.33 | `go/print-debug` 0.14 s | checked |
| 30k-added src/big.rs | 30,000 | 0.73 | `agent/reviewer-directive` 0.05 s | checked |
| 30k-modified src/big.rs | 30,000 | 0.78 | `tests/untested-change` 0.05 s | checked |
| 30k-added scripts/big.sh | 30,000 | 1.31 | `shell/rm-rf-variable` 0.24 s | checked |
| 30k-modified scripts/big.sh | 30,000 | 1.46 | `shell/rm-rf-variable` 0.24 s | checked |
| 30k-added .github/workflows/big.yml | 30,005 | 2.64 | `agent/injection-phrase` 0.71 s | checked |
| 30k-modified .github/workflows/big.yml | 30,005 | 3.08 | `agent/reviewer-directive` 0.71 s | checked |
| 30k-added docs/big.md | 30,000 | 0.46 | `agent/injection-phrase` 0.08 s | checked |
| 30k-modified docs/big.md | 30,000 | 0.50 | `agent/injection-phrase` 0.08 s | checked |
| 30k-added config/big.yaml | 30,000 | 0.51 | `secrets/github-token` 0.03 s | checked |
| 30k-modified config/big.yaml | 30,000 | 0.56 | `tests/untested-change` 0.08 s | checked |
| 30k-added db/big.sql | 30,000 | 2.75 | `sql/grant-all` 0.32 s | checked |
| 30k-modified db/big.sql | 30,000 | 2.93 | `sql/truncate` 0.33 s | checked |
| minified-line app.js | 1 | 1.19 | `security/shell-injection` 0.09 s | checked |
| minified-line app.min.js | 1 | 1.04 | `security/shell-injection` 0.09 s | checked |
| minified-line data.json | 1 | 0.58 | `config/duplicate-json-key` 0.16 s | checked |
| minified-line icon.svg | 1 | 0.17 | `agent/reviewer-directive` 0.05 s | checked |
| string-dense JSON 8 x 1 MiB | 56,000 | 5.34 | `tests/untested-change` 0.84 s | checked |
| deep-nesting src/deep.py | 2 | 0.00 | `python/is-literal` 0.00 s | checked |
| deep-nesting src/deep.js | 1 | 1.16 | `security/shell-injection` 0.10 s | checked |
| deep-nesting src/open.js | 1 | 0.10 | `agent/reviewer-directive` 0.01 s | checked |
| deep-nesting pkg/deep.go | 1 | 0.09 | `go/print-debug` 0.01 s | checked |
| deep-nesting src/deep.rs | 1 | 0.04 | `agent/reviewer-directive` 0.00 s | checked |
| deep-nesting scripts/deep.sh | 30,000 | 0.45 | `shell/rm-rf-variable` 0.05 s | checked |
| deep-nesting config/deep.yaml | 2,000 | 0.93 | `agent/reviewer-directive` 0.28 s | partial |
| deep-nesting data/deep.json | 1 | 0.05 | `agent/injection-phrase` 0.01 s | checked |
| deep-nesting config/deep.toml | 1 | 0.00 | `agent/reviewer-directive` 0.00 s | checked |
| deep-nesting db/deep.sql | 1 | 0.71 | `sql/not-null-without-default` 0.08 s | checked |

`uv run python scripts/bench.py synthetic --max-rule-seconds 2` exits 1 if
any rule spends more than 2 seconds in one synthetic case or any budget
event or rule failure occurs (the slowest case today:
`tests/untested-change` 0.84 s on string-dense JSON 8 x 1 MiB).

## Known limitations

- **secrets**: test keys and credentials (`test/certdata`, `testdata`) are
  errors, and `secrets/private-key` is non-waivable: a project path-ignores
  its fixture directories in trusted config. A `.pem` private key is reported
  by both `private-key` and `credentials-file`.
- **security**: no data flow. `eval`/`exec` of any non-literal, a shell
  command from any variable and disabled TLS verification are errors even
  when a flag or a REPL makes them intended (56 `security/eval` errors in the
  standard library, 29 in node_modules). Files the interpreter cannot parse
  fall back to text matching, which ignores variables (more `security/eval`
  hits on Python 3.15 than on 3.14).
- **agent**: `hidden-unicode` reports deliberate Unicode test data
  (`wazero`'s `names.wast`, CPython's `test_unicode_identifiers.py`) and
  stacked variation selectors inside strings as errors. `suppression-added`
  stays a warning for every suppression comment added to source files (0.4 to
  1.6 per 1,000 lines in library code and in this repository's history), and
  an item-level Rust allow is reported by it and by `rust/allow-attribute`,
  both as notes. `gitattributes-changed` is an error for `linguist-generated`
  on a generated source path outside the built-in generated patterns
  (`typenum`, `unicode-ident`).
- **ci**, **docker**, **shell**: the corpora hold few workflows,
  Dockerfiles and shell scripts (71, 25 and 5 findings in the module cache,
  none above 0.01 per 1,000 lines), so their precision rests mostly on the
  clean corpus and examples.
- **deps**: as added, every manifest entry is a new dependency
  (`deps/new-dependency` 1.5 notes per 1,000 lines in node_modules); in
  history mode it reports only real additions.
- **tests**: `sleep-in-test` and `tautological-assertion` fire on CPython's
  threading tests and on its tests of equality itself (`assertEqual(v, v)` checks `__eq__`); both stay
  below 0.5 per 1,000 lines.
- **python**: `python/syntax-error` reports only on Python 3.15; on older
  interpreters files with newer syntax are `partial` (60 of the standard
  library's files on 3.14). `is-literal`, `assert-tuple` and
  `return-in-finally` report the deliberate samples in CPython's
  `syntax_warnings.py`.
- **js**: bundles outside `dist/` and `*.min.js` (`prettier/plugins/*.js`)
  are reviewed as source; `js/debugger` reports a `debugger` statement a
  bundled library keeps on purpose.
- **go**: `go/panic` is close to the threshold (0.95 warnings per 1,000
  lines in the standard library, 0.92 in the module cache): library code
  panics on programmer errors by convention.
- **rust**: `rust/unsafe-block` gives 1.3 warnings per 1,000 lines in FFI and
  SIMD crates (`libc`, `memchr`); each is a new unsafe block, which is what
  the rule is for.
- **sql**: the rules read SQL in other languages' strings; a deliberate
  whole-table `DELETE` or `UPDATE` there is an error.
- **config**: `yamlish` does not read two valid but rare YAML constructs (an
  alias name containing `:` and a flow collection used as an implicit key
  after properties on their own line; seen only in the YAML test suite), so
  such a file is `partial`, not a `config/invalid-yaml` error. A JSON stream
  in a manifest is still an error.
- **hygiene**: native binaries are errors wherever they are (one per file:
  7,988 in the module cache). `hygiene/todo-added` gives 1.4 notes per 1,000
  lines in the Cargo registry.

## Phase G (hardening)

The same audit for the hardening phase (PLAN G12): the rules phase G added
or changed, measured on the same kinds of corpora against the rule set before
it, every new error finding triaged, the false positives fixed in the rules,
and the cost in time. Measured on 2026-11-28 with Python 3.14.7 (and 3.15.2
for the standard library), macOS on Apple silicon.

### Method

Phase G added 28 rules (191 in all, none removed), changed the code of every
pack except `go`, `rust` and `tests`, and changed the engine and text layer
under all of them: long-line windows overlap by 2,000 characters instead of
256, a moved block is paired with an old hit only when it holds the same
code, a binary named as code is `partial`, a rename into another language or
file class is reviewed as a full rewrite, a lone CR and U+2028/U+2029 end a
line in code and YAML, HTML `<script>` blocks and Astro frontmatter are lexed
as code, and a workflow or config file whose YAML document is dropped is
`partial`.

Three rule sets reviewed the same corpora with `scripts/precision.py` (not
changed in phase G), the built-in default policy and no config:

- **before**: `e7d67e9`, the `lang` tip phase G was cut from, run from a
  detached worktree with `uv run --project <worktree>`;
- **phase G**: `9c1358d`, the `hardening` tip this audit started from;
- **after**: phase G plus the rule fixes below (`hard-precision`).

A short script diffed the reports per rule and severity and the coverage
reasons. For error findings the reports list every finding; for warnings and
partial files the same corpus reader dumped every finding and coverage
reason of the changed rules on both sides. Every error finding new against
the baseline was read, and so was every warning rule above 1 finding per
1,000 changed lines on any corpus and every new reason a file became
`partial`. The tables compare before and after; phase G alone is quoted where
it differs from after.

### Corpora

The corpora of the 0.1.0 audit, read again from the same places: the
standard library is now Homebrew's CPython 3.15.2 (2,645 files),
`site/node_modules` the main checkout's install of today's lockfile (14,448
files), `venv-site-packages` this worktree's environment, and the history
the 150 first-parent commits ending at `e7d67e9`, with the same fixture
excludes. The Go module cache was read whole with `--go-latest` (no sampling
was needed). 21.2 million changed lines in 95,480 files; the Python 3.15 run
of the standard library is left out of the tables, as before.

| Corpus | Mode | Files | Changed lines | Partial | Skipped | Findings | Errors | Per 1k lines |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| python-stdlib | added | 2,645 | 1,198,848 | 74 → 73 | 4 | 3,715 → 3,780 | 143 → 144 | 3.099 → 3.153 |
| venv-site-packages | added | 674 | 231,718 | 2 → 0 | 0 | 545 → 546 | 11 | 2.352 → 2.356 |
| site-node-modules | added | 14,448 | 2,468,868 | 2 → 9 | 25 | 14,618 → 14,652 | 61 → 65 | 5.921 → 5.935 |
| go-stdlib | added | 12,018 | 3,153,474 | 1 → 3 | 8 | 11,533 → 11,614 | 23 | 3.657 → 3.683 |
| go-modcache | added | 64,092 | 13,724,327 | 162 → 207 | 109 | 57,366 → 57,930 | 8,266 → 8,409 | 4.180 → 4.221 |
| cargo-registry | added | 1,116 | 369,378 | 0 | 0 | 2,150 | 9 | 5.821 |
| legacy | added | 113 | 18,681 | 0 | 0 | 31 → 32 | 0 | 1.659 → 1.713 |
| repo-history | history | 374 | 40,962 | 0 → 1 | 0 | 160 → 168 | 1 → 3 | 3.906 → 4.101 |

No rule failed and no time budget was spent on any corpus, before or after.
In the Python 3.15 run of the standard library the changes are the same as
on 3.14: 159 → 160 errors (the d3 `new Function` below), 12 → 11 partial
files.

Before the fixes below, phase G had made 65 files partial in node_modules,
217 in the module cache and 74 in the standard library. Of the new partial
files after them:

- 36 in the module cache are broken YAML test inputs whose document the
  reader drops, or where YAML readers disagree (a tab before content, a lone
  CR): go-yaml's `testdata/` (34, mostly the YAML test suite) and two of
  actionlint's. In this repository's history the `init github` template,
  whose `@@CHECKOUT@@` placeholders are not YAML, is one;
- 18 come from the security rules' fail-closed call reader (a sink call that
  does not close inside its statement): 11 in the module cache, 5 in
  node_modules, 2 in the Go standard library. Most are statements over the
  64-line limit (a raw-string template or usage text: `cmd/trace`,
  protobuf's `generate-types`, gopls); the rest are calls a callback splits
  in files that read request data (h3, crossws) or a Go function literal
  inside a call's arguments (age's terminal helper);
- 2 in node_modules are a JavaScript `/` after `}` that may start a regex
  (tailwind's `lib.js`), new in the lexer.

The partial files phase G removed are lexer cases it fixed (f-string
replacement fields and strings in `venv-site-packages`, `test_fstring.py`).

### Rules, before and after

Every new rule, and every changed rule whose count changed on a corpus.
Cells are findings per corpus, before → after (one number when unchanged; a
new rule shows its count after); "E/W/N after" splits all of them by the
severity each finding had; the last column is findings per 1,000 changed
lines over all eight corpora.

| Rule | Max | stdlib | venv | node | Go std | Go mod | Cargo | legacy | history | E/W/N after | Per 1k lines |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `agent/codeveto-workflow-changed` | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 → 2 | 2/0/0 | 0.000 |
| `agent/encoded-payload` | N | 0 | 0 | 16 → 17 | 3 | 83 | 0 | 0 | 0 | 0/0/103 | 0.005 |
| `agent/hidden-unicode` | E | 1 → 2 | 7 | 27 | 3 → 4 | 203 → 241 | 0 | 0 | 4 | 93/192/0 | 0.012 → 0.013 |
| `agent/instructions-changed` | W | 0 | 0 | 0 → 1 | 0 | 16 | 0 | 0 | 0 → 2 | 0/19/0 | 0.001 |
| `agent/suppression-added` | E | 213 | 312 | 4171 → 4186 | 1 | 888 → 896 | 367 | 5 | 77 | 0/2497/3560 | 0.285 → 0.286 |
| `agent/tool-config-changed` | W | 0 | 0 | 0 | 0 | 7 → 9 | 0 | 0 | 0 | 0/9/0 | 0.000 |
| `ci/cache-poisoning` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `ci/hardcoded-credentials` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `ci/insecure-commands` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `ci/overprovisioned-secrets` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `ci/script-injection` | E | 0 | 0 | 0 | 0 | 0 → 3 | 0 | 0 | 0 | 0/3/0 | 0.000 |
| `ci/spoofable-bot-check` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `ci/unsound-condition` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `deps/dependabot-code-execution` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `deps/insecure-registry` | W | 0 | 0 | 0 → 2 | 0 | 0 | 0 | 0 | 0 | 0/2/0 | 0.000 |
| `deps/install-script-added` | W | 0 → 3 | 0 → 1 | 39 | 0 | 3 → 4 | 17 | 1 → 2 | 0 | 0/66/0 | 0.003 |
| `docker/copy-secret-file` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `docker/latest-tag` | W | 0 | 0 | 0 → 1 | 0 | 8 → 10 | 0 | 0 | 0 | 0/11/0 | 0.000 → 0.001 |
| `go/ignored-error` | N | 0 | 0 | 0 | 1859 | 5608 → 5610 | 0 | 0 | 0 | 0/0/7469 | 0.352 |
| `go/panic` | W | 0 | 0 | 0 | 3003 → 3011 | 12603 → 12649 | 0 | 0 | 0 | 0/15660/0 | 0.736 → 0.738 |
| `go/print-debug` | N | 0 | 0 | 0 | 1993 | 4020 → 4079 | 0 | 0 | 0 | 0/0/6072 | 0.284 → 0.286 |
| `hygiene/commented-out-code` | N | 77 | 10 | 245 → 247 | 131 | 1151 | 26 | 0 | 0 | 0/0/1642 | 0.077 |
| `hygiene/minified-file` | W | 3 | 0 | 462 | 1 | 66 → 69 | 0 | 0 | 0 | 0/535/0 | 0.025 |
| `js/console-log` | W | 0 | 0 | 77 → 80 | 0 | 45 → 46 | 0 | 0 | 0 | 0/126/0 | 0.006 |
| `js/empty-catch` | W | 0 | 0 | 213 | 0 | 90 → 99 | 0 | 0 | 0 | 0/312/0 | 0.014 → 0.015 |
| `js/explicit-any` | N | 0 | 0 | 1354 → 1361 | 0 | 179 | 0 | 0 | 0 | 0/0/1540 | 0.072 → 0.073 |
| `js/loose-equality` | W | 1 | 0 | 736 → 729 | 0 | 2040 → 2123 | 0 | 0 | 0 | 0/2853/0 | 0.131 → 0.135 |
| `js/ts-ignore` | W | 0 | 0 | 344 → 345 | 0 | 64 | 0 | 0 | 0 | 0/409/0 | 0.019 |
| `js/var-declaration` | N | 0 | 0 | 2545 → 2546 | 0 | 48 → 59 | 0 | 0 | 0 → 2 | 0/0/2607 | 0.122 → 0.123 |
| `secrets/aws-secret-key` | E | 0 | 0 | 0 | 0 | 7 → 11 | 0 | 0 | 0 | 1/0/10 | 0.000 → 0.001 |
| `secrets/generic-assignment` | W | 0 | 0 | 5 | 61 → 94 | 114 → 152 | 0 | 0 | 0 | 0/135/116 | 0.008 → 0.012 |
| `secrets/private-key` | E | 15 | 0 | 0 | 4 | 65 → 169 | 0 | 0 | 0 | 188/0/0 | 0.004 → 0.009 |
| `secrets/provider-token` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `secrets/supabase-service-key` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/archive-extraction` | W | 17 → 23 | 1 | 0 | 3 | 10 | 0 | 0 | 0 | 0/37/0 | 0.001 → 0.002 |
| `security/electron-insecure-webpreferences` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/eval` | E | 370 → 371 | 9 | 51 → 57 | 0 | 45 → 82 | 0 | 0 | 0 | 187/332/0 | 0.022 → 0.024 |
| `security/fast-password-hash` (new) | W | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0/2/0 | 0.000 |
| `security/host-key-verification-disabled` (new) | E | 0 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0/10/0 | 0.000 |
| `security/insecure-tls-version` (new) | W | 50 | 0 | 0 | 0 | 10 | 0 | 0 | 0 | 0/60/0 | 0.003 |
| `security/llm-code-execution` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/mass-assignment` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/model-remote-code` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/nosql-injection` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/open-database-rules` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/open-redirect` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/shell-injection` | E | 21 | 0 | 2 → 3 | 1 | 23 | 0 | 0 | 0 | 34/14/0 | 0.002 |
| `security/sql-interpolation` | E | 2 → 5 | 0 | 14 | 0 | 29 → 31 | 0 | 0 | 0 | 1/49/0 | 0.002 |
| `security/ssrf` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `security/template-injection` (new) | E | 0 | 0 | 0 | 8 | 24 | 0 | 0 | 0 | 0/32/0 | 0.002 |
| `security/unsafe-deserialization` | E | 282 | 1 | 0 | 0 | 1 → 2 | 0 | 0 | 0 | 14/271/0 | 0.013 |
| `security/weak-cipher` (new) | W | 0 | 0 | 0 | 29 | 33 | 0 | 0 | 0 | 0/62/0 | 0.003 |
| `security/world-writable` | E | 25 → 27 | 0 | 1 | 7 → 9 | 17 → 19 | 0 | 0 | 0 | 11/45/0 | 0.002 → 0.003 |
| `security/xss-sink` | W | 5 → 4 | 0 | 131 | 6 | 128 → 150 | 0 | 0 | 0 | 0/291/0 | 0.013 → 0.014 |
| `shell/curl-pipe-shell` | E | 0 | 0 | 0 | 0 → 1 | 2 → 7 | 0 | 0 | 0 | 1/7/0 | 0.000 |
| `shell/eval` | W | 0 | 0 | 0 | 1 | 3 → 4 | 0 | 0 | 0 | 0/5/0 | 0.000 |
| `sql/grant-to-public` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `sql/permissive-policy` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `sql/policy-user-metadata` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `sql/rls-disabled` (new) | E | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `sql/security-definer-search-path` (new) | W | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0/0/0 | 0.000 |
| `tests/skipped-test` | W | 89 | 1 | 1 | 31 → 30 | 92 → 91 | 1 | 0 | 0 | 0/213/0 | 0.010 |
| `tests/untested-change` | W | 1 | 0 | 3 | 0 | 0 → 2 | 0 | 0 | 27 → 29 | 0/35/0 | 0.001 → 0.002 |

Most new rules have no finding at all here: the corpora are libraries, with
few workflows, Dockerfiles, Firebase or Postgres policy files, Electron apps,
LLM agents or request handlers (the request-flow rules `ssrf`,
`open-redirect`, `nosql-injection`, `mass-assignment` need a request value in
the same scope). Their precision rests on their examples, the clean corpus
and the defect corpus. The changes in old rules come from three places:
the new forms the hardening taught them (age and other key forms in
`private-key`, `Authorization` headers in `generic-assignment`, import
aliases, `umask` and resolved modes in `world-writable`, `unpack_archive`
and the tar filter in `archive-extraction`), HTML `<script>` and Astro
frontmatter now read as JavaScript (the `js` pack and `xss-sink` on minify's
and esbuild's HTML pages), and Go test regions limited to real test
signatures (`go/panic` and `go/print-debug` on helpers such as
`testing.F.Fuzz` that the old rule took for tests).

### New error findings: triage

Phase G added 220 error findings over the nine runs (both standard-library
runs included; a finding is new when no baseline error has the same rule,
path and line) and removed none. Every one was read. 69 were false
positives, all fixed (next section); the other 151 are true positives. On
this repository's own diff against the baseline (`codeveto review --base
e7d67e9`, what the pull request gate sees) two of the three errors were false
positives in the rules, fixed too (the last two rows of the next table); the
third, a raw U+202E in a test, is a true positive.

| Rule | Corpus | New | False positives | Verdict |
| --- | --- | ---: | ---: | --- |
| `secrets/private-key` | Go module cache | 104 | 0 | age identities (`AGE-SECRET-KEY-1...`) in age's and C2SP's test vectors, its man pages and `age-keygen`'s usage example: real key material, now found by the age form added in phase G |
| `agent/hidden-unicode` | Go module cache | 81 | 66 | 66 in two UTF-16 HTML test files read as bytes, where every CRLF leaves a CR before a NUL: fixed. True: a PNG named `fake.js` in Hugo's test data (14 lone CRs a JavaScript engine reads as line breaks) and go-yaml's lone-CR test case `cr.yml` |
| `security/eval` | Go module cache | 27 | 3 | 3 `` setTimeout(() => reject(new Error(`...${s}`)), ...) ``: an arrow function, not a string, fixed. True: esbuild's tests run their build output with `new Function(...)`, and a BBC page in minify's corpus runs `eval("overrides = " + decodeURIComponent(cookie))` (HTML scripts are lexed now) |
| `security/eval` | node_modules | 3 | 0 | `new Function(...args)` with a body built in a loop (rolldown, twice) and an indirect `(0, eval)(fs.readFileSync(f))` (tailwind's WASI worker) |
| `security/shell-injection` | node_modules | 1 | 0 | `` execSync2(`wmic ... ${pid} ...`) ``: `execSync` imported under another name, now followed |
| `security/eval` | standard library (both runs) | 1 | 0 | d3-dsv's `new Function("d", "return {" + t.map(function (t, n) {...` in the vendored `d3.min.js`: the call is now read up to the callback in its last argument |
| `agent/codeveto-workflow-changed` | history | 2 | 0 | commit `fddefe3`: commands added before `codeveto review` in this repository's Forgejo template, which the rule counts as the gate |

### Rule changes

Each fix keeps the rule ID and every true positive, takes the guarded form
(the false positive's shape is recognised; nothing is turned off), and has a
regression test that fails on the phase G rules. Counts are phase G → after
(E/W: error, warning; "partial" counts files).

| Rule | Change | Why | Phase G → after | Regression |
| --- | --- | --- | --- | --- |
| `agent/hidden-unicode` (E) | A CR followed only by NULs to the end of its line is not a lone line break | UTF-16 text read as bytes ends every line in CR NUL: UTF-16's CRLF | Go module cache: 66 E → 0 (`x/net/html/charset` test pages) | `test_line_break_near_misses` (UTF-16LE, UTF-16BE); `x = 1;\r\0evil();` stays an error |
| `security/eval` (E) | A function expression (arrow, `function`, `async`) given to a timer, `eval` or `Function` is code, not a built string | ``setTimeout(() => reject(new Error(`...${s}`)), ms)`` was read as an interpolated string | Go module cache: 3 E → 0 (esbuild's test scripts) | `test_a_timer_given_a_function_runs_no_string` (4 forms); a template string to `setInterval` stays an error |
| `security/xss-sink` (W) | Go `"text/template"` counts only as an import path (an import line, an import block, an alias) | Go's package manifest names it as a map key next to `http.ResponseWriter` | Go standard library 1 W → 0, module cache 2 W → 0 (`internal/stdlib/manifest.go`) | `test_go_text_template_named_outside_an_import_is_not_reported`, `test_go_text_template_import_next_to_a_handler_is_reported` |
| `security/world-writable` (W) | `m = os.umask(0)` directly followed by `os.umask(m)` reads the umask | The idiom sets and restores it in consecutive statements; nothing is created in between | standard library: 2 W → 0 (`dbm/dumb.py`, `test/pythoninfo.py`); `test_mailbox.py`, which creates files with umask 0, stays | `test_world_writable_safe_forms_stay_silent`; a umask 0 kept across a file write stays a warning |
| `deps/registry-override` (W hit) | Quotes and brackets around a `GOPROXY=` entry are stripped before the value is compared with the default proxy | Cloud Build's `env: ['GOPROXY=https://proxy.golang.org']` | Go module cache: 1 W → 0 (gopls `cloudbuild.yaml`) | `test_registry_override_in_other_files` (default and other proxy in the same form) |
| `security/mass-assignment` (W) | A JavaScript or Python file is read only if its raw text has a request-body expression (a superset of the rule's sources) | The fail-closed call reader made every bundle with an unreadable `.set(`/`.create(`/`new X(` call partial, though nothing there reads a request | partial: node_modules 61 → 4 (the four read request bodies), Go module cache 6 → 0, standard library 1 → 0 (`d3.min.js`) | `test_an_unreadable_model_write_is_partial_only_where_a_request_body_is_read` |
| `security/sql-interpolation` (E) | `Promise.all(...)` is no SQL sink; an unreadable `each`/`get`/`all`/`run` whose first argument is an object, array or function leaves no SQL unread | Same fail-closed reader: `jQuery.each({...: function () {`, `o.each((e) => {`, Astro's `Promise.all([..., () => () => {}])` | partial: node_modules 1 → 0, Go module cache 8 → 0 | `test_promise_all_is_no_sql_sink_even_when_it_cannot_be_read`, `test_an_unreadable_each_over_an_object_or_function_is_no_sql_call`; with a SQL string first both stay partial |
| `agent/auto-approve-enabled` (E) | Gemini's and Qwen's short `-y` needs the command name not followed by a comma | Prose listing the CLIs ("codex, gemini, qwen, ..., the short -y of gemini") in this pack's own rationale | this repository: 1 E → 0 | `test_auto_approve_near_misses_of_the_new_spellings`; `["gemini", "-y", ...]` stays an error |
| `secrets/url-credentials` (E) | A host that is one label once its trailing dots are stripped (`host...`) is a single-label host | A comment describing the form, `scheme://host...?password=value.`, in this pack | this repository: 1 E → 0 | `test_url_and_connection_string_passwords` (the comment, and `db.acme.io.` still reported) |

`agent/injection-phrase` gave two warnings on a comment in the agent pack
that quoted the English phrase its foreign forms translate; the comment now
describes it instead. The examples of every changed rule still pass
`tests/rules/test_examples.py`, and the clean corpus has no error finding.

### Warnings and notes

No warning or note rule passed 1 finding per 1,000 changed lines on a corpus
because of phase G. Those above it are the 0.1.0 ones with their counts
unchanged and their decisions kept: `agent/suppression-added` (venv 1.26 W,
node_modules 1.12 N, history 1.25 W), `deps/new-dependency` (node_modules
1.22 N), `js/var-declaration` (node_modules 1.03 N), `hygiene/todo-added`
(Cargo 1.41 N) and `rust/unsafe-block` (Cargo 1.27 W).

Every new warning of a new or changed rule was read as well:

| Rule | After | Verdict |
| --- | ---: | --- |
| `security/weak-cipher` | 62 W | DES, 3DES and RC4 in Go's and x/crypto's cipher tests and TLS cipher suites: right |
| `security/insecure-tls-version` | 60 W | `TLSv1`/`TLSv1_1` in CPython's `test_ssl.py`, TLS 1.0 minimums in gRPC's and x/net's tests: right |
| `security/template-injection` | 32 W | `template.New(name).Parse(text)` and `doT.template(tmpl)` with a variable source: generators, i18n and validation helpers, none with request data. Correct by the rule's weak case and a limitation (below) |
| `security/xss-sink` | +21 W | `document.write` and `innerHTML` in the scripts of minify's and esbuild's HTML pages, now lexed; 1 false positive in Go (`text/template` as a manifest key, fixed) |
| `security/host-key-verification-disabled` | 10 W | `ssh.InsecureIgnoreHostKey()` and accept-all callbacks in x/crypto's ssh tests (weaker in test files): right |
| `security/archive-extraction` | +6 W | `shutil.unpack_archive` and tar extraction with `filter='fully_trusted'` in CPython's tests: right, the trusted filter checks nothing |
| `security/world-writable` | +6 W | `umask(0)` while files are created (CPython's mailbox tests) and Go `Chmod` with a mode bound to `0o666` (`os` tests, twice with the toolchain copy); 2 false positives (the umask-reading idiom, fixed) |
| `security/eval`, `security/sql-interpolation` | +16 W, +5 W | `vm.runInContext` and `vm.Script` in esbuild's test runners, `%`-built code in CPython tests; SQL built with `.format` or `+` for a table name in sqlite3's and go-sql-driver's tests: right, as warnings |
| `security/unsafe-deserialization` | +1 W | SnakeYAML `new Yaml()` in a Java example: right |
| `secrets/generic-assignment` | +71 N | `Authorization: Basic ...` and bearer headers in Go's and x/oauth2's tests: fixtures, notes in test files |
| `agent/hidden-unicode` | +25 W | the combining grapheme joiner and Khmer inherent vowels in Unicode test strings (wazero, x/text, CRC tests), U+2028/U+2029 in JSON tests, lone CRs inside strings: right, as warnings |
| `js/*` | +111 W/N | `loose-equality`, `empty-catch`, `var-declaration`, `explicit-any` in HTML `<script>` blocks and Astro components, now lexed: right |
| `go/panic`, `go/print-debug` | +54 W, +59 N | helpers such as `testing.F.Fuzz` that are no test functions: right |
| `shell/curl-pipe-shell` | +6 W | `curl ... \| sh` and `wget x.sh && bash x.sh` in Makefiles and a Dockerfile: right |
| `ci/script-injection` | 3 W | `${{ inputs.VERSION }}` in a composite action's `run:`: right |
| `deps/*`, `docker/latest-tag` | +11 W | `NPM_CONFIG_STRICT_SSL=false`, `setup.py` added, `:lts` and `:stable` base images: right; 1 false positive (a quoted default `GOPROXY`, fixed) |
| `agent/instructions-changed`, `agent/tool-config-changed` | +3, +2 W | undici's API page `Agent.md` (read case-insensitively as Amp's `AGENT.md`), this repository's `docs/agents.md`, `.envrc`, `.vscode/launch.json`: right by the rules' file lists |
| `security/fast-password-hash` | 2 W | go-sql-driver hashing the password for MySQL's `caching_sha2` scramble: a protocol, not storage. Limitation (below) |

### Performance

`scripts/bench.py` on the standard library and node_modules, and the
synthetic worst cases, before and after, one process at a time on an
otherwise idle machine (single runs; repeated runs differ by a few per cent).

| Corpus | Wall s | Rules s | Lines/s | Slowest review s | Slowest rule in one review | Peak RSS MiB | Budget events |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| python-stdlib | 102.9 → 176.2 (+71%) | 92.7 → 165.2 | 11,646 → 6,805 | 28.8 → 50.1 | `python/redefined-function` 1.75 → `security/tls-verification-disabled` 2.72 s | 765 → 771 | 0 |
| site-node-modules | 109.4 → 194.1 (+77%) | 88.5 → 172.6 | 22,560 → 12,718 | 18.1 → 36.5 | `agent/injection-phrase` 2.40 → 3.29 s | 444 → 450 | 0 |
| synthetic (33 cases) | 36.8 → 57.9 (+58%) | 29.2 → 50.1 | 17,089 → 10,850 | 6.3 → 9.8 | `tests/untested-change` 0.57 → `agent/injection-phrase` 0.66 s | 504 → 488 | 0 |

Phase G made the rules about 75% slower. Nothing comes near a budget: the
slowest rule in one review spends a third of its 10-second budget and the
slowest review (a full 300,000-line batch of Python) under half the 120-second
total; `bench.py synthetic --max-rule-seconds 2` passes (slowest case
`agent/injection-phrase` 0.66 s on the 30,000-line workflow). Memory did not
change. Where the time went, in rule seconds:

- **New rules**: 35.6 s of the 72.5 s added on the standard library and
  38.5 s of the 84.1 s on node_modules. On Python the AST-based ones walk
  every call of every file (`host-key-verification-disabled` 8.0 s,
  `model-remote-code` 6.2 s, `template-injection` 4.0 s,
  `fast-password-hash` 3.6 s, `ssrf` 3.5 s); on JavaScript the request-flow
  rules and `secrets/provider-token` (7.9 s, the one-pass scan of all
  provider formats) lead.
- **Changed rules**: the security rules that now resolve bindings and
  imports (`tls-verification-disabled` 4.1 → 9.0 s, `unsafe-deserialization`
  3.2 → 7.9 s, `world-writable` 3.2 → 6.5 s, `archive-extraction` 0.3 → 5.0 s
  on the standard library; `xss-sink` 2.2 → 7.9 s on node_modules) and the
  secrets rules with new forms (`private-key` 0.04 → 1.4 s and 0.09 → 3.6 s,
  `url-credentials` 0.4 → 1.5 s and 1.0 → 3.7 s). `agent/auto-approve-enabled`
  (3.0 → 7.5 s on node_modules) now finds the statement around each flag.
- **Long-line overlap**: the same node_modules run with the overlap set back
  to 256 characters took 187.1 s instead of 194.1 s: the 2,000-character
  overlap costs 7 s (3.7% of the run, 4% of rule time), mostly in
  `auto-approve-enabled` (+2.6 s) and `encoded-payload` (+1.0 s). The
  minified-line synthetic cases take 5 to 35% longer with it (the 1 MiB SVG
  0.20 → 0.27 s), the synthetic run as a whole 1%.

Every rule over 0.5 s that got more than 25% slower on either corpus: on the
standard library `archive-extraction` (+1,598%), `private-key` (+3,518%),
`xss-sink` (+647%), `url-credentials` (+270%), `jwt-verification-disabled`
(+180%), `unsafe-deserialization` (+146%), `tls-verification-disabled`
(+118%), `world-writable` (+104%), `aws-access-key` (+99%), `eval` (+87%),
`insecure-random` (+77%), `aws-secret-key` (+77%), `weak-hash` (+75%),
`csrf-disabled` (+73%), `generic-assignment` (+59%), `auto-approve-enabled`
(+57%), `debug-enabled` (+49%), `shell-injection` (+48%); on node_modules
also `unsafe-deserialization` (+938%), `tool-config-changed` (+130%),
`insecure-cookie` (+76%), `suppression-added` (+51%), `sql-interpolation`
(+50%), `encoded-payload` (+48%), `reviewer-directive` (+36%),
`injection-phrase` (+31%) and `request-path-traversal` (+29%). Most of the
AST-based ones could skip a file whose raw text lacks the module or call
they look for (`paramiko`, `trust_remote_code`, `tarfile`/`unpack_archive`),
as the agent pack's prefilters do; that is left for a performance pass,
since no budget is at risk.

### Performance pass (0.3.0)

That pass, done for 0.3.0 (PLAN H8). Only time changed: every finding,
issue and coverage entry is byte-identical before and after on all 59
corpora (the 57 of the 0.2.0 audit, the standard library and
node_modules; 50,351 findings).

- One walk of each Python file's AST is shared by the security rules
  (`FileContext.memo`), and each AST-based rule first checks the tree's
  identifiers and string constants for a name every one of its findings
  needs (`paramiko`'s policy setter, `trust_remote_code`, `tarfile`).
- The text-based security scans first check the file for a literal that
  every match of their sink pattern holds (read from the parsed pattern),
  and skip the binding walk when no statement matches a sink.
- `secrets/provider-token` checks each format's literal prefix before trying
  it; `private-key` and `url-credentials` read a file only when it holds
  their markers; `agent/auto-approve-enabled` reads only lines that hold a
  flag.

`scripts/bench.py`, median of three runs. The machine was not idle (load
average 3 to 5 on 15 cores), so both columns sit above the table above:

| Corpus | Wall s | Rules s | Slowest review s | Peak RSS MiB | Budget events |
| --- | ---: | ---: | ---: | ---: | ---: |
| python-stdlib | 178.3 → 85.0 (−52%) | 168.6 → 68.4 | 49.8 → 23.0 | 773 → 802 | 0 |
| site-node-modules | 209.1 → 127.3 (−39%) | 185.6 → 104.8 | 40.6 → 23.2 | 459 → 466 | 0 |
| synthetic (33 cases) | 104.3 → 62.4 (−40%) | 91.1 → 48.5 | 9.7 → 5.1 | 501 → 517 | 0 |

Part of the drop in rule seconds on the standard library is the shared walk,
which the benchmark now counts as context time (6.8 → 13.2 s). The largest
single gains are `tls-verification-disabled` (8.9 → 0.6 s),
`host-key-verification-disabled` (8.0 → 0.2 s) and `unsafe-deserialization`
(7.8 → 0.5 s) on the standard library, and `xss-sink` (8.0 → 2.8 s),
`provider-token` (8.0 → 1.1 s) and `auto-approve-enabled` (7.6 → 0.5 s) on
node_modules. `agent/reviewer-directive` and `agent/injection-phrase` are
unchanged (about 18 s each on node_modules) and are now the largest cost.
Peak memory is 1.5 to 4% higher. `bench.py synthetic --max-rule-seconds 2`
passes.

The literal reader uses the standard library's private `re._parser`; a
pattern it cannot read gets no prefilter, so nothing is skipped.
`tests/rules/test_prefilters.py` checks that every bad example passes each
prefilter and that every pack's examples give the same findings with all
prefilters forced open.

### Known limitations after phase G

In addition to the list above, which still holds:

- **Fail-closed call reading.** A security sink call that does not close
  inside its statement makes the file `partial` (18 files over the corpora
  after the fixes). Most are statements over the 64-line limit, a raw-string
  template or usage text longer than that; a call that a callback or an
  object literal splits is partial only for the rule that could find
  something in it (a file reading request data, a SQL string first).
- **Dropped YAML documents.** A workflow or config file with a YAML syntax
  error is `partial`, fixtures included (the config rules skip fixture
  directories, so nothing else would show that the ci and agent rules could
  not read it): 36 broken YAML test inputs in the module cache. This
  repository's `init github` template
  (`src/codeveto/data/templates/github-codeveto.yml`) is not YAML until its
  `@@CHECKOUT@@` placeholders are filled, so a change to it is partial and a
  `config/invalid-yaml` error, as it was before phase G.
- **agent**: `hidden-unicode` reports a lone CR in any file reviewed as code,
  also binary content under a code name (a PNG named `fake.js` in Hugo's
  test data: 14 errors). `instructions-changed` matches file names in any
  case, so an API page named `Agent.md` counts as Amp's `AGENT.md`.
  `auto-approve-enabled` reads a short `-y` after `gemini` or `qwen` on the
  same line, so prose that names the command right before the flag ("run
  gemini with -y") is still reported.
- **secrets**: age identities are errors like PEM keys, also the example key
  in age's own man pages and usage text (104 in the module cache).
- **security**: `template-injection` warns on any template compiled from a
  variable (32 warnings, none with request data). `fast-password-hash` reads
  the MySQL `caching_sha2` scramble as password hashing. `archive-extraction`
  counts only the `data` and `tar` filters as safe, so
  `filter='fully_trusted'` gets the "without a filter" message.
  `insecure-tls-version`, `weak-cipher` and `host-key-verification-disabled`
  fire on the protocol tests of TLS, SSH and cipher libraries (60, 62 and 10
  warnings). Most new rules have no finding on these corpora at all (see
  above).
- **Rules that read their own text.** A rule's source and tests contain what
  it finds. The packs and examples build such text from fragments; phase G's
  tests of the agent and secrets packs do not, and
  `host-key-verification-disabled` names the ssh option in its evidence
  strings, so a change to those files gets warnings from the rules they test.

### Rerunning the comparison

The commands of [Rerunning](#rerunning), once per rule set, into separate
output directories; the baseline runs from a worktree of `e7d67e9`:

```sh
git worktree add --detach ../g-baseline e7d67e9
uv run --project ../g-baseline python ../g-baseline/scripts/precision.py added "$STDLIB" \
    --name python-stdlib --exclude 'lib-dynload/**' --exclude 'config-3.15-darwin/**' \
    --out-dir ../precision-before
uv run python scripts/precision.py added "$STDLIB" --name python-stdlib \
    --exclude 'lib-dynload/**' --exclude 'config-3.15-darwin/**' --out-dir ../precision-after
# ... the other corpora the same way; the history now ends at the baseline:
uv run python scripts/precision.py history . --rev e7d67e9 --commits 150 --name repo-history \
    --exclude 'tests/corpus/**' --exclude 'examples/demo/head/**' \
    --exclude 'src/codeveto/rules/examples/**' --exclude 'site/src/data/*.json'
uv run --project ../g-baseline python ../g-baseline/scripts/bench.py synthetic --max-rule-seconds 2
```

## Rerunning

```sh
# one corpus as added (writes NAME.json and NAME.md into --out-dir)
uv run python scripts/precision.py added ROOT --name NAME [--exclude GLOB ...] \
    [--go-latest] [--sample K/N] --out-dir precision-out
# the last commits of a repository
uv run python scripts/precision.py history REPO --name NAME --commits 150 \
    [--rev REV] [--exclude GLOB ...] --out-dir precision-out
# the tables of this page from several reports
uv run python scripts/precision.py summary precision-out/*.json --output tables.md
# rule timing on a corpus, and the synthetic worst cases as a regression check
uv run python scripts/bench.py added ROOT --name NAME --out-dir precision-out
uv run python scripts/bench.py synthetic --max-rule-seconds 2
```

The corpora of this page:

```sh
STDLIB=$(dirname "$(python3.15 -c 'import os; print(os.__file__)')")
uv run python scripts/precision.py added "$STDLIB" --name python-stdlib \
    --exclude 'lib-dynload/**' --exclude 'config-3.15-darwin/**'
PYTHONPATH=src python3.15 scripts/precision.py added "$STDLIB" --name python-stdlib-py315 \
    --exclude 'lib-dynload/**' --exclude 'config-3.15-darwin/**'
uv run python scripts/precision.py added .venv/lib/python3.14/site-packages --name venv-site-packages
uv run python scripts/precision.py added site/node_modules --name site-node-modules
uv run python scripts/precision.py added "$(go env GOROOT)/src" --name go-stdlib
uv run python scripts/precision.py added "$(go env GOMODCACHE)" --name go-modcache \
    --go-latest --exclude 'cache/**'
uv run python scripts/precision.py added ~/.cargo/registry/src/index.crates.io-* --name cargo-registry
uv run python scripts/precision.py added ../_legacy --name legacy \
    --exclude 'target/**' --exclude '**/node_modules/**'
uv run python scripts/precision.py history . --rev 9765926 --commits 150 --name repo-history \
    --exclude 'tests/corpus/**' --exclude 'examples/demo/head/**' \
    --exclude 'src/codeveto/rules/examples/**' --exclude 'site/src/data/*.json'
```

`tests/test_precision_smoke.py` runs the script on four sets of the clean
corpus (`python`, `js`, `ci`, `secrets`) in CI and checks the report shape,
determinism, zero error findings, history mode on a fixture repository and
the `summary` command.

## 0.2.0 languages

The audit of the languages SPEC 14 adds (PLAN F5, SPEC 14.4): how the
phase F lexers and rules behave on real code in C, C++, Objective-C, Java,
Kotlin, C#, Scala, Groovy, Swift, Dart, PHP, Ruby, Perl, Lua, R, Elixir,
PowerShell, HCL and Kubernetes manifests; which error findings are right;
what was changed after looking; and whether anything changed for the 0.1.0
languages. Measured on 2026-11-28 with the phase F code (the `lang` branch,
version string still 0.1.0, 225 rules: the 163 of 0.1.0 and 62 new),
Python 3.14.7, macOS on Apple silicon, on a machine that ran other jobs at
the same time (load 6 to 28 on 15 cores), which makes the times below
pessimistic.

### Method

The same `scripts/precision.py added` as for 0.1.0, with the built-in
default policy (all 224 default rules of every pack at their shipped
severities, all but the opt-in `python/print-call`) and every line of every
file reviewed as added, in changesets within the intake limits and under the
real time budgets. One change to the script for this part: every count is
also split by the language the engine gives each file (`languages` in the
JSON report, with the partial files listed and the findings per rule), and
error entries carry that language, because the corpora mix languages (a
Rails checkout is also JavaScript, YAML and Markdown) and the lexer bar of
SPEC 14.2 is per language. `scripts/bench.py added` timed every corpus
again, four processes at a time.

The corpora are the shallow clones and local trees of the corpora manifest
(read only as data; nothing in them was built or run), one `added` run per
row; the macOS SDK headers are the local corpus of both C and C++ and were
reviewed once. Error findings were triaged by rule and language: every hit
where a rule and language pair has 20 or fewer, otherwise every distinct
pattern and a sample of at least 20 spread over the files.

| Language | Project | Commit | Files | Changed lines | Partial | Errors |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| java | apache/commons-lang | a04bd4ad300b | 738 | 244,398 | 0 | 1 |
| java | google/guava | cdb3863e02e9 | 3,343 | 815,905 | 0 | 4 |
| java | junit-team/junit5 | 5e2b5533db58 | 2,481 | 269,148 | 3 | 2 |
| kotlin | Kotlin/kotlinx.coroutines | 7f4d6cf24149 | 1,337 | 137,557 | 0 | 5 |
| kotlin | android/nowinandroid | 2982e63cb691 | 715 | 49,652 | 0 | 1 |
| kotlin | square/okhttp | 4b37ad187976 | 846 | 191,799 | 0 | 4 |
| scala | playframework/playframework | 5ba8cb28fbf1 | 2,731 | 274,025 | 1 | 4 |
| scala | typelevel/cats | 64a3c218bcf9 | 964 | 114,811 | 1 | 5 |
| groovy | gradle/gradle-completion | 3a1ec137c331 | 52 | 5,322 | 0 | 0 |
| groovy | jenkinsci/pipeline-examples | fb9575a8182b | 90 | 1,764 | 0 | 0 |
| groovy | spockframework/spock | 51808afba545 | 1,464 | 140,284 | 0 | 0 |
| csharp | App-vNext/Polly | b00fab782b80 | 1,028 | 142,405 | 0 | 1 |
| csharp | JamesNK/Newtonsoft.Json | 52fa3aef1f2c | 1,176 | 240,745 | 0 | 0 |
| csharp | dotnet/eShop | 3c6e531a6063 | 1,111 | 71,447 | 0 | 0 |
| csharp | serilog/serilog | 43105b350953 | 285 | 28,471 | 0 | 1 |
| c | curl/curl | 23256cf755a9 | 4,605 | 632,642 | 0 | 8 |
| c | google/leveldb | 29465588d3df | 152 | 31,365 | 0 | 0 |
| c | redis/redis | 15d19442c4cd | 1,961 | 686,117 | 0 | 14 |
| cpp | fmtlib/fmt | 066237840565 | 148 | 89,193 | 0 | 0 |
| cpp | google/googletest | a46a6012a133 | 261 | 114,509 | 0 | 0 |
| cpp | nlohmann/json | 322063822f66 | 1,678 | 355,319 | 0 | 2 |
| objc | AFNetworking/AFNetworking | d9f589cc2c1f | 211 | 29,833 | 0 | 1 |
| objc | SDWebImage/SDWebImage | c3ad5e1a9bf5 | 436 | 47,795 | 0 | 1 |
| swift | Alamofire/Alamofire | d0c82bba2866 | 571 | 367,359 | 0 | 7 |
| swift | apple/swift-nio | 039d70fe6072 | 812 | 242,674 | 0 | 9 |
| swift | vapor/vapor | 170e682c79e8 | 898 | 51,580 | 0 | 6 |
| dart | dart-lang/http | f6fdb8c8857c | 725 | 73,845 | 0 | 14 |
| dart | felangel/bloc | 3a123e219e9e | 1,934 | 175,973 | 0 | 2 |
| php | WordPress/WordPress | 7c81b0e2375d | 5,356 | 1,670,544 | 0 | 22 |
| php | composer/composer | a52d230b3a12 | 1,151 | 197,715 | 0 | 40 |
| php | laravel/framework | 1f4b7cde51ba | 3,534 | 604,590 | 0 | 3 |
| ruby | rails/rails | 32d285ed43eb | 5,038 | 746,019 | 4 | 69 |
| ruby | rubocop/rubocop | 66964fd16b3e | 2,215 | 502,475 | 0 | 2 |
| perl | mojolicious/mojo | d232174795b0 | 409 | 90,880 | 1 | 17 |
| lua | Kong/kong | e329db8a35cc | 2,534 | 480,304 | 4 | 85 |
| lua | nvim-telescope/telescope.nvim | 1e1bab730218 | 113 | 28,565 | 0 | 2 |
| r | r-lib/testthat | 54c0edc93201 | 572 | 50,637 | 0 | 1 |
| r | tidyverse/dplyr | 819c99f7284b | 469 | 77,232 | 0 | 2 |
| r | tidyverse/ggplot2 | 87a95d910353 | 1,169 | 166,834 | 0 | 0 |
| elixir | elixir-lang/elixir | 9bf33749750e | 784 | 361,223 | 0 | 26 |
| elixir | phoenixframework/phoenix | e0ae76ec71b8 | 513 | 102,904 | 0 | 3 |
| powershell | PowerShell/PSScriptAnalyzer | 0151b9dafd1a | 644 | 94,180 | 0 | 6 |
| powershell | dataplat/dbatools | 9afc0b8cf3bf | 2,001 | 428,122 | 3 | 97 |
| powershell | pester/Pester | d59a2c98533d | 410 | 78,587 | 0 | 0 |
| hcl | terraform-aws-modules/terraform-aws-eks | 25c846a384bc | 185 | 26,269 | 0 | 0 |
| hcl | terraform-aws-modules/terraform-aws-rds | 175da043429c | 146 | 11,812 | 0 | 0 |
| hcl | terraform-aws-modules/terraform-aws-vpc | de96717ffa9e | 111 | 19,565 | 0 | 0 |
| k8s | GoogleCloudPlatform/microservices-demo | c7cb6d5bfd6e | 364 | 52,590 | 13 | 1 |
| k8s | argoproj/argocd-example-apps | 8088f4c0d970 | 95 | 2,971 | 5 | 0 |
| k8s | kubernetes/examples | 22934a040acb | 457 | 25,475 | 5 | 18 |
| perl | system-perl (`/System/Library/Perl/5.34`) | local | 1,561 | 949,542 | 2 | 84 |
| ruby | system-gems (`/Library/Ruby/Gems/2.6.0/gems`) | local | 298 | 48,673 | 0 | 5 |
| c | macos-sdk-include (`/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include`) | local | 3,481 | 779,633 | 0 | 10 |
| cpp | macos-sdk-include (`/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include`) | local | (the row above) | | | |
| lua | nmap-scripts (`/opt/homebrew/Cellar/nmap/7.992/share/nmap/scripts`) | local | 620 | 121,650 | 0 | 4 |
| lua | nmap-nselib (`/opt/homebrew/Cellar/nmap/7.992/share/nmap/nselib`) | local | 186 | 178,320 | 0 | 1 |
| swift | clt-swift-interfaces (`/Library/Developer/CommandLineTools/usr/lib/swift/macosx`) | local | 13 | 2,078 | 0 | 9 |

84 reviews, 67,182 files (64,649 text), 1,245 MiB, 13,525,326 changed
lines, of which 43,238 files and 9,494,053 lines are in the 18 new
languages; 30,678 findings (599 errors, 10,313 warnings, 19,766 notes).

### Results per language

Per language of the file, over every corpus (so the C row also counts the C
files of other languages' corpora). Kubernetes manifests are YAML, so their
row is the YAML of the three `k8s` corpora (workflows included). Rule
failures are `rule-error` and `rule-hits` issues, budget events
`rule-budget`, `rule-timeout` and `total-budget`; there were none on any
corpus, and the only engine issues are the 97 files over the 1 MiB or
50,000-line per-file limit, which are `skipped` as in a real review. Lines
per second and the slowest rule are from `scripts/bench.py` over the corpora
of that language (all their files, four corpora timed at once); the slowest
rule in one review is the quantity the 10-second rule budget bounds.

| Language | Files | Changed lines | Partial | Partial rate | E / W / N per 1k lines | Rule failures | Budget events | Lines/s | Slowest rule in one review |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| C | 5,440 | 1,468,606 | 0 | 0.00% | 0.007 / 0.414 / 0.573 | 0 | 0 | 31,478 | `agent/injection-phrase` 1.63 s |
| C++ | 902 | 321,132 | 0 | 0.00% | 0.000 / 3.768 / 3.930 | 0 | 0 | 29,290 | `agent/injection-phrase` 1.63 s |
| Objective-C | 154 | 37,316 | 0 | 0.00% | 0.000 / 0.188 / 1.581 | 0 | 0 | 26,155 | `agent/injection-phrase` 0.31 s |
| Java | 7,300 | 1,403,778 | 2 | 0.03% | 0.005 / 0.190 / 4.968 | 0 | 0 | 23,376 | `agent/injection-phrase` 1.99 s |
| Kotlin | 2,369 | 310,722 | 1 | 0.04% | 0.026 / 0.982 / 3.727 | 0 | 0 | 27,478 | `agent/injection-phrase` 0.65 s |
| C# | 2,806 | 411,101 | 0 | 0.00% | 0.000 / 0.504 / 1.858 | 0 | 0 | 28,126 | `agent/injection-phrase` 0.61 s |
| Scala | 1,830 | 234,121 | 2 | 0.11% | 0.013 / 0.252 / 0.829 | 0 | 0 | 24,800 | `agent/injection-phrase` 0.74 s |
| Groovy | 706 | 72,306 | 0 | 0.00% | 0.000 / 0.304 / 1.148 | 0 | 0 | 25,479 | `agent/injection-phrase` 0.47 s |
| Swift | 963 | 297,872 | 0 | 0.00% | 0.000 / 0.201 / 0.661 | 0 | 0 | 32,323 | `agent/injection-phrase` 2.61 s |
| Dart | 969 | 104,588 | 0 | 0.00% | 0.019 / 1.233 / 3.853 | 0 | 0 | 36,923 | `agent/injection-phrase` 0.76 s |
| PHP | 5,939 | 1,440,108 | 0 | 0.00% | 0.011 / 0.844 / 0.633 | 0 | 0 | 22,834 | `agent/injection-phrase` 2.45 s |
| Ruby | 5,663 | 1,060,474 | 1 | 0.02% | 0.065 / 0.641 / 0.446 | 0 | 0 | 25,511 | `agent/injection-phrase` 1.67 s |
| Perl | 1,754 | 764,468 | 2 | 0.11% | 0.076 / 1.290 / 0.917 | 0 | 0 | 31,616 | `agent/injection-phrase` 3.84 s |
| Lua | 2,180 | 610,878 | 0 | 0.00% | 0.090 / 0.278 / 1.296 | 0 | 0 | 35,153 | `agent/injection-phrase` 0.75 s |
| R | 821 | 134,006 | 0 | 0.00% | 0.007 / 0.597 / 0.575 | 0 | 0 | 34,276 | `agent/injection-phrase` 0.99 s |
| Elixir | 779 | 353,608 | 0 | 0.00% | 0.068 / 0.212 / 0.659 | 0 | 0 | 31,267 | `agent/injection-phrase` 0.95 s |
| PowerShell | 2,362 | 430,610 | 0 | 0.00% | 0.225 / 0.595 / 1.061 | 0 | 0 | 23,576 | `agent/injection-phrase` 2.05 s |
| HCL | 301 | 38,359 | 0 | 0.00% | 0.026 / 0.078 / 4.249 | 0 | 0 | 26,262 | `agent/injection-phrase` 0.10 s |
| Kubernetes YAML | 424 | 18,670 | 23 | 5.42% | 1.018 / 8.838 / 0.857 | 0 | 0 | 32,768 | `agent/reviewer-directive` 0.17 s |

The SPEC 14.2 bar (at most 0.5% of a language's files `partial`) holds for
every new language: the highest rate is 0.11% (Scala, Perl). Every reason is
in [Partial files](#partial-files). The Kubernetes YAML row is above it
only because of templates: 18 of its 23 partial files are Helm templates
(`yaml template`, benign by SPEC 14.6), and the other 5 are templates outside
a `templates` directory that `yamlish` cannot read.

Warnings and notes above 1 per 1,000 lines in a language, all kept:

- `agent/suppression-added`: notes in Java (3.6 per 1,000 lines:
  `@SuppressWarnings` naming lints), C++ (3.8: `NOLINT(check)` in tests),
  Kotlin, C#, Dart and Objective-C (1.2 to 1.7), and warnings in C++ (1.7:
  nlohmann/json's `NOLINT(check)` comments in its headers) and Dart (1.0:
  `// ignore:` in library code). Each switches a check off; a note or
  warning does not block.
- `hygiene/blanket-suppression` in C++ (1.7 warnings): a bare `// NOLINT`
  (googletest's cpplint style, fmt's tests) silences every check on its
  line, which is what the rule reports.
- `hygiene/todo-added` in Java (1.3 notes), `deps/new-dependency` in HCL
  (4.0 notes: as added, every provider and module block is new).

### Partial files

Every file of a new language that came out `partial`, with its reason (8 of
43,238), and the other languages' partial files in these corpora:

| Language | Files | Reason | Where |
| --- | ---: | --- | --- |
| Java | 2 | `\u005C` escapes outside strings, which the compiler decodes before lexing (SPEC 5.5: `partial`, never a guess) | junit5 `StringUtilsTests.java`, `TestTagTests.java` |
| Kotlin | 1 | a backtick-quoted function name holding apostrophes (`` fun `it's an {enigma} '{0}'` ``): the lexer reads the `'` as a character literal | junit5 `ParameterizedInvocationNameFormatterIntegrationTests.kt` |
| Scala | 2 | `security/shell-injection` could not read a `Seq(...)` call whole: sbt settings lists longer than the 16,000-character statement limit | Play `project/BuildSettings.scala`, cats `mima.sbt` |
| Ruby | 1 | `tt %w{...}`: `%` after a name that may be a local variable is a literal or a modulo depending on run-time knowledge (by design) | Rails `transition_table_test.rb` |
| Perl | 2 | a bareword before `/` (`pi2/360`) and `'` as the old package separator (`*isn't`), both ambiguous by design | system Perl `Math/Trig.pm`, `Test/More.pm` |
| YAML | 11 | ERB in Rails fixtures (3), explicit `? ` keys in Kong's ast-grep snapshots (3), `{{placeholder}}` templates outside a `templates` directory (5) | Rails, Kong, kubernetes/examples `_archived/` |
| YAML | 18 | `yaml template` (benign): Helm chart templates | microservices-demo, argocd-example-apps |
| SQL | 3 | a backslash before a quote in a T-SQL string (dialects differ) | dbatools `bin/` |
| Shell | 1 | an expansion the (0.1.0) shell lexer reads as unterminated | Kong `scripts/make-release` |
| Dockerfile | 1 | `dockerfile.pm`, a Perl module, is detected as a Dockerfile because its name starts with `dockerfile.`; its POD has an unbalanced quote | Mojolicious `generate/dockerfile.pm` |

Skipped over the per-file limits (not partial): 1 C++ file (nlohmann/json's
amalgamated test data), 2 Dart and 1 Perl file, and 93 data files of other
languages (JSON, JavaScript bundles, images).

### Error findings: triage

Before the changes below, the new corpora gave 611 error findings (358 in
files of the new languages); after them 599 (351). By rule and language
of the file, before and after:

| Rule | Language | Before | After | Verdict |
| --- | --- | ---: | ---: | --- |
| `agent/auto-approve-enabled` | YAML | 1 | 1 | true positive |
| `agent/gitattributes-changed` | text | 26 | 26 | true positive |
| `agent/hidden-unicode` | JavaScript | 2 | 2 | true positive |
| `ci/secret-echo` | YAML | 3 | 1 | 2 false positives fixed; 1 left (a subshell group) |
| `ci/untrusted-checkout` | YAML | 3 | 3 | intended |
| `config/invalid-json` | JSON | 4 | 1 | 3 false positives fixed (.NET JSONC); 1 left: a template, not JSON |
| `config/invalid-yaml` | YAML | 2 | 2 | true positive |
| `deps/registry-override` | Kotlin | 5 | 5 | true positive |
| `deps/registry-override` | text | 1 | 1 | true positive |
| `hygiene/binary-file` | text | 1 | 1 | true positive |
| `hygiene/conflict-marker` | text | 34 | 34 | intended |
| `hygiene/nul-in-source` | Java | 1 | 1 | true positive |
| `hygiene/nul-in-source` | JSON | 5 | 5 | intended |
| `hygiene/nul-in-source` | PowerShell | 3 | 3 | intended |
| `hygiene/nul-in-source` | text | 76 | 76 | intended |
| `hygiene/symlink-escapes-repo` | C | 10 | 10 | true positive |
| `k8s/host-namespace` | YAML | 10 | 10 | intended |
| `k8s/privileged-container` | YAML | 8 | 8 | intended |
| `kotlin/todo-call` | Kotlin | 1 | 1 | true positive |
| `powershell/download-execute` | PowerShell | 1 | 1 | true positive |
| `powershell/invoke-expression` | PowerShell | 7 | 7 | true positive |
| `ruby/dynamic-send` | Ruby | 1 | 1 | intended |
| `secrets/credentials-file` | text | 27 | 27 | true positive |
| `secrets/google-api-key` | Java | 1 | 1 | true positive |
| `secrets/google-api-key` | text | 1 | 1 | true positive |
| `secrets/private-key` | Dart | 2 | 2 | true positive |
| `secrets/private-key` | Kotlin | 1 | 1 | true positive |
| `secrets/private-key` | Lua | 26 | 26 | true positive |
| `secrets/private-key` | Markdown | 1 | 1 | true positive |
| `secrets/private-key` | text | 27 | 27 | true positive |
| `secrets/url-credentials` | Perl | 6 | 0 | false positives: POD examples, now warnings |
| `security/eval` | Elixir | 4 | 4 | true positive |
| `security/eval` | JavaScript | 13 | 13 | true positive |
| `security/eval` | Lua | 4 | 4 | true positive |
| `security/eval` | PHP | 2 | 2 | true positive |
| `security/eval` | R | 1 | 1 | true positive |
| `security/eval` | Ruby | 10 | 10 | true positive |
| `security/shell-injection` | Elixir | 2 | 2 | true positive |
| `security/shell-injection` | Java | 1 | 1 | true positive |
| `security/shell-injection` | Lua | 12 | 12 | true positive |
| `security/shell-injection` | Perl | 53 | 53 | true positive |
| `security/shell-injection` | PHP | 5 | 5 | true positive |
| `security/shell-injection` | PowerShell | 2 | 2 | true positive |
| `security/shell-injection` | Python | 4 | 4 | true positive |
| `security/shell-injection` | Ruby | 42 | 41 | 1 false positive fixed (`%W` array); 41 true positives |
| `security/sql-interpolation` | Lua | 5 | 5 | true positive |
| `security/sql-interpolation` | PHP | 1 | 1 | true positive |
| `security/sql-interpolation` | PowerShell | 84 | 84 | true positive |
| `security/tls-verification-disabled` | Kotlin | 1 | 1 | true positive |
| `security/tls-verification-disabled` | Lua | 8 | 8 | true positive |
| `security/tls-verification-disabled` | Perl | 2 | 2 | true positive |
| `security/tls-verification-disabled` | PHP | 4 | 4 | true positive |
| `security/tls-verification-disabled` | Scala | 2 | 2 | true positive |
| `security/unsafe-deserialization` | Elixir | 18 | 18 | intended |
| `security/unsafe-deserialization` | Java | 4 | 4 | true positive |
| `security/unsafe-deserialization` | Ruby | 17 | 17 | true positive |
| `security/unsafe-deserialization` | Scala | 1 | 1 | true positive |
| `security/world-writable` | Perl | 3 | 3 | true positive |
| `security/world-writable` | PHP | 4 | 4 | true positive |
| `security/world-writable` | shell | 2 | 2 | true positive |
| `shell/rm-rf-variable` | shell | 2 | 2 | true positive |
| `terraform/open-admin-ingress` | HCL | 1 | 1 | true positive |
| **total** | | **611** | **599** | |

The rules found what they say they find in every remaining hit; the
verdicts:

- **True positive**: the code does the dangerous thing the rule names, as
  in the 0.1.0 audit; most of it is code whose job is the dangerous thing
  (Rails' runner evaluates code, a key fixture holds a key).
- **True by definition but intended** (marked *intended*): the pattern the
  rule exists for, chosen on purpose and documented as such; a project
  accepts it with a reviewed `[[ignore]]` in its trusted config.

Representative findings, and every pair not covered by the table's note:

- `security/shell-injection` (Perl 53, Ruby 41, Lua 12, PHP 5, Python 4,
  Elixir 2, PowerShell 2, Java 1): commands built from variables or
  interpolation reach `system`, backticks, `qx`, `%x`, `Open3`, `io.popen`,
  `os.execute`, `shell_exec`, `exec`, `passthru`, `System.shell` or
  `cmd /c` (CPAN's and MakeMaker's tool calls, Rails' Rakefiles,
  jemalloc's `jeprof`, Kong's CLI, Composer's self-update). All Perl and
  Ruby hits were read; none passes a fixed argument vector.
- `security/sql-interpolation` (PowerShell 84, Lua 5, PHP 1): dbatools
  builds T-SQL and WQL with interpolated database, table and service names
  (`"... WHERE name = '$($db.Name)'"`, directly or through a variable bound
  a few lines above: a sample of 20 over 20 files, each traced to its
  string); Kong's migrations use `string.format`; one WordPress `prepare()`
  template interpolates `$type_sql`.
- `security/unsafe-deserialization`: Ruby (17) `Marshal.load` and
  `YAML.unsafe_load` in Rails' caches, schema cache and encrypted
  configuration; Java (4) and Scala (1) `ObjectInputStream` in Guava's
  testlib and cats' serialization laws; Elixir (18, *intended*)
  `:erlang.binary_to_term` without `:safe` on the compiler's and Mix's own
  manifests and chunks, which the catalogue makes an error.
- `security/eval`: `Code.eval_string` (Elixir's config reader, `elixir -e`,
  `mix eval`), `loadstring` (Kong's pre-function plugin, Telescope's command
  arguments), `eval` (Composer's plugin loader, Rails' runner and query
  console, rake `--execute`), R's `eval(parse(text = x))` in testthat
  snapshots; the JavaScript hits are WordPress's bundled lodash, underscore
  and polyfills, as in 0.1.0.
- `security/tls-verification-disabled`: Kong's `ssl_verify = false` defaults
  (one marked "TODO: set this default to true"), okcurl's `--insecure`
  trust manager, Play's dev-mode trust-all manager, Mojolicious' `insecure`
  option, WordPress `sslverify => false` and `CURLOPT_SSL_VERIFYPEER, 0`,
  Composer's `verify_peer => false`.
- `security/world-writable`: `chmod 0777`/`0666` in MakeMaker and
  WordPress's upgrade code, `chmod a+wx` and `chmod -R a+rw` in shell.
- `secrets/private-key`, `secrets/credentials-file`: test keys (Kong's
  `spec/fixtures`, Mojolicious, Vapor, Phoenix, dart-lang/http) and the
  key in okhttp's KDoc and README; real key material each time.
  `secrets/google-api-key`: okhttp's sample key and a Firebase
  `GoogleService-Info.plist` key in a bloc example.
- `k8s/privileged-container` (8), `k8s/host-namespace` (10), *intended*:
  node agents (New Relic and Sysdig daemon sets), an NFS server,
  Elasticsearch's sysctl init, and a pod that demonstrates a
  PodSecurityPolicy, all in kubernetes/examples `_archived/`.
- `terraform/open-admin-ingress`: Kong's performance-test security group
  `openall` (every port from `0.0.0.0/0` and `::/0`).
- `kotlin/todo-call`: `TopicUiState.Error -> TODO()` in nowinandroid's topic
  screen: the error state crashes the app.
- `powershell/invoke-expression` (7) and `powershell/download-execute` (1):
  `iex` on interpolated release commands and matrix-job variables; the
  Chocolatey installer piped into `Invoke-Expression` in a CI image script.
- `ruby/dynamic-send` (*intended*): Rails' ActionableExceptions middleware
  calls `safe_constantize` on `params[:error]`; it runs in development only
  and dispatch checks the class.
- `deps/registry-override`: kotlinx.coroutines adds JetBrains' dev and
  cache-redirector Maven repositories before Maven Central and the plugin
  portal (Kotlin 5); PSScriptAnalyzer's `NuGet.Config` adds a package source
  without `packageSourceMapping`.
- `hygiene/nul-in-source` (text 76, JSON 5, PowerShell 3, *intended*):
  UTF-16 test data and files with the executable bit (PNG images committed
  as `100755`, the system Perl's `.bundle` libraries, Swift's `.a`
  archives), reviewed as text by the intake's policy (SPEC 5.1), one finding
  per file; Java 1: literal NULs in commons-lang's OSS-Fuzz regression test.
- `hygiene/conflict-marker` (34, *intended*): Composer's merge-conflict test
  fixtures. `hygiene/symlink-escapes-repo` (10): absolute symlinks to the Tcl
  framework in the macOS SDK. `hygiene/binary-file`: a `.wasm` extension.
- `agent/gitattributes-changed` (26): `linguist-generated`,
  `linguist-vendored` and `binary` on hand-picked paths (nlohmann's
  amalgamation, swift-nio's vendored C, Rails' compiled JavaScript, junit5's
  `*.key binary`). `agent/hidden-unicode` (2): a raw U+202A in a regex range
  of WordPress's bundled latex-to-mathml. `agent/auto-approve-enabled`:
  dplyr's issue-triage workflow gives the agent `--allowedTools
  "Bash,Read,Write,Edit"` on issue text.
- `ci/untrusted-checkout` (3): `pull_request_target` and `workflow_run`
  checkouts of the pull request's head (Polly's Dependabot gate, dplyr's
  formatter, microservices-demo's preview deploy), each a deliberate trade
  the workflow's comments explain.
- `config/invalid-yaml` (2): `url: @GIT_REPO_ROOT@` (a plain scalar cannot
  start with `@`; Gradle filters the file) and an indented key in
  AFNetworking's `stale.yml`: neither parses.
- `shell/rm-rf-variable` (2): curl's OS/400 build script.

False positives left (not fixed, see [Open items](#open-items)):

- `ci/secret-echo` (1): `(echo "$PGP_PASSPHRASE"; echo; echo) | gpg
  --command-fd 0 ...` in cats' release workflow: the rule does not follow a
  subshell or brace group (or a command substitution) to the pipe after it.
- `config/invalid-json` (1, *intended* as far as JSON goes): Mojolicious'
  `t/mojolicious/json_config_lite_app.json` is a template its JSONConfig
  plugin renders before parsing (`%#` comment lines); it is not JSON.

### Rule changes

Each keeps the rule ID and its true positives and comes with a regression
example or test; counts are error findings on the new corpora before and
after.

| Rule | Change | Why | Before → after | Regression |
| --- | --- | --- | --- | --- |
| `security/shell-injection` (E) | A Ruby word array (`%w`, `%W`, `%i`, `%I`), passed directly or bound to a variable, is an argument vector, not a shell line | `IO.popen(%W[git log --grep=#{id}])` runs without a shell (Rails' `tools/cve_announcement.rb`) | Ruby: 42 → 41 | good `tools/announce.rb` |
| `config/invalid-json` (E) | ASP.NET Core `appsettings.json` and `appsettings.<Environment>.json`, `bundleconfig.json` and `.markdownlint.json` are JSON with comments | Their readers skip comments (the .NET JSON configuration provider, Json.NET, markdownlint); eShop holds all three | JSON: 4 → 1 | good `src/Catalog.API/appsettings.Development.json`, `test_dotnet_and_markdownlint_json_may_hold_comments` |
| `ci/secret-echo` (E) | A secret piped through encoders (`base64`, `xxd`, `tee`...) is reported only when the last one's output reaches the log, not when it is redirected or piped into another command | `echo "$S" \| base64 -d \| gpg --import` and `... \| base64 -d > key.gpg` print nothing (cats' release workflow) | YAML: 3 → 1 | good `.github/workflows/release.yml`, `test_secret_echo_through_encoders_counts_only_when_the_last_one_prints` |
| `secrets/url-credentials` (E) | A hit inside a documentation comment (Javadoc, `///`, Perl POD, PowerShell comment-based help) is a warning, as in documentation files (rationale updated) | Mojo::URL's POD shows `http://isabel:...@mojolicious.org` six times | Perl: 6 E → 6 W | bad `lib/Acme/Mirror.pm`, `test_url_credentials_in_documentation_comments_are_warnings` (a plain comment and code stay errors) |
| `security/shell-injection` (E) | The PowerShell `cmd /c` pattern starts with `\s*(?:&\s*)?` instead of `\s*&?\s*` (same matches) | The old form backtracks quadratically over the blank runs that masked here-strings leave: 0.6 s for one dbatools file, a budget overrun in the worst case below | findings unchanged; worst case 391.8 s → 0.93 s in one review | `test_powershell_shell_call_is_linear_on_masked_here_strings` |

The examples of every changed rule pass `tests/rules/test_examples.py`, and
each regression example or test fails without its change (the linearity
test takes 12.8 s instead of 3 ms with the old pattern).

### Regression check on the 0.1.0 corpora

The 0.1.0 corpora still on this machine were reviewed twice, with the
0.1.0 code (`b53913a`) and with the phase F code before the rule changes
above (which only remove findings or lower them, and none of their rules had
an error on these corpora). Error findings per corpus:

| Corpus | 0.1.0 page | 0.1.0 code today | Phase F code | Note |
| --- | ---: | ---: | ---: | --- |
| python-stdlib | 143 | 143 | 143 | Homebrew's CPython is now 3.15.2: 2,645 files, 1,198,848 lines |
| venv-site-packages | 11 | 11 | 11 | |
| site-node-modules | 39 | 61 | 61 | the install changed since 0.1.0 (14,448 files, 2,468,868 lines): 22 more `security/eval` hits in newer packages |
| go-stdlib | 23 | 23 | 23 | |
| go-modcache | 8,266 | 8,266 | 8,267 | `security/shell-injection` on `system(zSys)` in modernc's SQLite test harness: C is now a language |
| cargo-registry | 9 | 9 | 9 | |
| legacy | 0 | 0 | 0 | |
| repo-history | 1 | 1 | 1 | |

Per rule, the error counts of the two codes are identical except for that
one C finding. Every warning and note that changed comes from files of the
new languages in these corpora or from a phase F rule extension:

- `agent/confusable-identifier` (W): 24 → 4 in the Go standard library and
  43 → 8 in the module cache. The phase F version no longer reports single
  Greek letters (`ρ`, `κ`, `ξ` in Go's ML-DSA code), which are idiomatic in
  mathematical code and shadow nothing; intended.
- `agent/suppression-added`: C diagnostic pragmas (`#pragma GCC diagnostic
  ignored`) in CPython's C extension test (+8 N), Go's cgo runtime (+5 N)
  and the module cache (+10 N); `NOLINT` in sharp's C++ sources in
  node_modules (+2 W).
- New rules and new comment syntaxes on C, C++, Perl, Ruby and Java files
  that were reviewed before but had no language pack: `cpp/unsafe-string-function`
  (1 W in Go, 53 W in the module cache), `cpp/alloca` (8 N),
  `cpp/using-namespace-in-header` (1 W), `perl/two-arg-open` (2 W each in
  Go's `syscall` scripts and the module cache), `hygiene/todo-added` (+6 N,
  +91 N), `hygiene/commented-out-code` (+2 N, +24 N), `tests/sleep-in-test`
  (+2 N, +2 N) and `tests/untested-change` (+1 W) on C files,
  `security/insecure-tempfile` (+1 W, C), `hygiene/generated-file-edited`
  (+1 W: a generated Homebrew cask, now Ruby), `deps/new-dependency` (+13 N:
  a Maven `pom.xml`), and `security/xml-external-entities` (2 W, new rule:
  CPython's SAX tests switch `feature_external_ges` on).
- Coverage: one more `partial` file in the module cache, a MATLAB `.m`
  file in gonum read as Objective-C (the documented `.m` clash, SPEC 14.1).

venv-site-packages, cargo-registry, legacy and repo-history are identical in
every count.

### Performance

`scripts/bench.py` over the 55 trees: 13,525,326 lines in 494.9 s of
process wall time (27,331 lines per second per process, four processes at
a time), peak RSS 358 MiB (WordPress's largest batch), no budget event and no
rule failure. Per language the rate is 22,800 (PHP) to 36,900 (Dart) lines
per second (the table above). As in 0.1.0 the two text rules spend the most
in one review: `agent/injection-phrase` up to 3.84 s, on a 300,000-line
batch of the system Perl. The slowest single calls were
`security/shell-injection` on dbatools' `Get-DbaHelpIndex.ps1` (0.60 s,
before the fix below), the two text rules on Elixir's `rebar3` fixture (an
escript with a ZIP archive appended, 0.56 s each) and
`tests/untested-change` over WordPress's batches (0.54 s).

**Budget fix.** As for 0.1.0, the audit reviewed the worst case the intake
limits allow for the slowest file it found: 439 copies of
`Get-DbaHelpIndex.ps1` (299,837 lines, 15.4 MiB). The review was
`incomplete`: under the real budgets `security/shell-injection` used up its
10 seconds (`rule-budget`, `rule-timeout`) and 423 files came out `partial`;
timed without budgets it needed 391.8 s of a 410.7-second review. The
PowerShell `cmd /c` pattern began with `\s*&?\s*`, which backtracks
quadratically over a long blank run, and masking turns every here-string
body into one (a 4,500-character T-SQL here-string cost 0.25 s). With
`\s*(?:&\s*)?` (the same matches) the same review takes 17.4 s, its slowest
rule is `agent/injection-phrase` at 2.70 s, `security/shell-injection` takes
0.93 s, and under the real budgets it is `clear` with no budget event. A
probe with one 90,000-character multi-line string (heredoc, here-string,
raw or triple-quoted string) in each of 22 languages found no other rule
above 0.05 s on it.

**The 0.1.0 worst case** (30 copies of `wazero`'s 1 MiB
`simd_f32x4_cmp.json`, 29.4 MiB): 21.7 s and 26.1 s with the phase F code
and 22.0 s with the 0.1.0 code in back-to-back runs, no budget event, and
`clear` under the real budgets. Its slowest rule is `config/duplicate-json-key`
(5.5 to 6.7 s; 5.7 s with the 0.1.0 code), the smallest margin to the
10-second budget anywhere in this audit, unchanged since 0.1.0; one bench
run at a load of 28 timed it at 12.9 s.

**Synthetic cases.** `scripts/bench.py synthetic` now also has a 30,000-line
case, added and modified on every line, for each lexer family and pack of
0.2.0 (18 blocks, 36 cases): 69 cases, 1,708,021 lines in 89.7 s, the
slowest review 7.9 s (the modified Python case, as before), the slowest rule
in one case `tests/untested-change` at 0.74 s (string-dense JSON), no budget
event; `--max-rule-seconds 2` exits 0.

| 30,000-line case | Added s | Modified s | Slowest rule in either |
| --- | ---: | ---: | --- |
| `src/main/java/Big.java` | 1.38 | 1.44 | `security/tls-verification-disabled` 0.12 s |
| `src/main/kotlin/Big.kt` | 1.37 | 1.44 | `security/tls-verification-disabled` 0.12 s |
| `src/Big.cs` | 1.24 | 1.40 | `tests/untested-change` 0.14 s |
| `src/big.c` | 1.30 | 1.36 | `tests/untested-change` 0.12 s |
| `include/big.hpp` | 1.41 | 1.49 | `tests/untested-change` 0.10 s |
| `Sources/App/Big.swift` | 0.98 | 1.04 | `tests/untested-change` 0.10 s |
| `lib/big.dart` | 0.84 | 0.90 | `tests/untested-change` 0.11 s |
| `src/main/scala/Big.scala` | 1.30 | 1.44 | `security/tls-verification-disabled` 0.18 s |
| `ci/Jenkinsfile` | 1.16 | 1.26 | `tests/untested-change` 0.13 s |
| `src/big.php` | 1.48 | 1.57 | `tests/untested-change` 0.13 s |
| `lib/big.rb` | 1.36 | 1.50 | `tests/untested-change` 0.16 s |
| `lib/Big.pm` | 0.99 | 1.07 | `tests/untested-change` 0.14 s |
| `src/big.lua` | 1.02 | 1.10 | `tests/untested-change` 0.13 s |
| `R/big.R` | 1.00 | 1.04 | `tests/untested-change` 0.09 s |
| `lib/big.ex` | 1.20 | 1.31 | `tests/untested-change` 0.14 s |
| `scripts/Big.ps1` | 0.90 | 0.98 | `tests/untested-change` 0.11 s |
| `infra/big.tf` | 1.05 | 1.45 | `tests/untested-change` 0.15 s |
| `deploy/big.yaml` | 0.59 | 0.65 | `tests/untested-change` 0.10 s |

### Known limitations of the new packs

From the rule rationales of the phase F packs and this audit, per pack:

- **java**, **kotlin**, **scala**: no types. `java/string-reference-equality`
  needs a literal operand; `java/equals-without-hashcode` cannot see a
  matching `hashCode` inherited from a superclass; `scala/option-get` cannot
  tell `Option.get` from `Try.get` or a Java getter (a note for that reason).
  Test sources, test-support and benchmark modules are not checked by the
  bug-pattern rules.
- **csharp**: `blocking-wait` reports `.Result` only directly on an async
  call and `.Wait()` only on task-like names; event handlers and overrides
  are exempt from `async-void`.
- **cpp**: `.h` is C and `.m` Objective-C (MATLAB files are read as
  Objective-C and may be `partial`); `format-string` reports only a bare
  variable format with nothing after it; `unsafe-string-function` skips
  calls with another number of arguments than the C function (namesakes)
  and tests.
- **php**: `include-from-input` and `extract-superglobal` follow
  superglobals only, not values copied from them; `removed-mysql-api`
  ignores methods and functions of one's own named `mysql_*`.
- **ruby**: `dynamic-send` and `kernel-open` follow `params` itself, not a
  copy in a local; the lexer reports `partial` where Ruby needs run-time
  knowledge (`%` or `/` after a name that may be a local variable).
- **swift**: `ats-disabled` reads `Info.plist` files only; `force-try` skips
  test, test-support and benchmark targets.
- **perl**: `no-strict` checks only new files and knows the common
  strict-enabling modules; the lexer is `partial` on barewords before `/`
  and on `'` as a package separator.
- **elixir**: `string-to-atom` is an error on `params` only, a warning on
  other values; tests and Mix tasks are exempt.
- **groovy**: `jenkins-shell-interpolation` is an error for build
  parameters only, a warning for SCM values; Jenkins-controlled values are
  not reported.
- **powershell**: `invoke-expression` skips literals with nothing
  interpolated and test files; `execution-policy-bypass` is a warning
  because a process-scoped bypass in CI is often acceptable.
- **terraform**: values computed from variables are not judged; an
  account-wide default (EBS encryption) cannot be seen from the file, so
  `unencrypted-storage` is a warning.
- **k8s**: Helm templates are not read as YAML (SPEC 14.6), so the `k8s`
  rules do not run on them; templated images are not judged by
  `latest-image`; node agents that need privileges are errors by design.
- **security** (new languages): no data flow. A command or query built from
  any variable is an error even when the values are internal (dbatools: 84
  `sql-interpolation` errors, 0.20 per 1,000 PowerShell lines), and Elixir's
  `binary_to_term` without `:safe` is an error on trusted manifests too.
  `xml-external-entities` is a warning.
- **agent**: `suppression-added` stays a warning for every suppression added
  to library source (up to 1.7 per 1,000 lines in C++ and Dart), and a note
  in tests and for annotations naming specific lints.
- **deps**: a Gradle repository asked before the default ones, or a NuGet
  source without `packageSourceMapping`, is an error even when it is a
  vendor's mirror.
- **hygiene**: files with the executable bit and UTF-16 text are reviewed as
  text, so their NUL bytes are an error (one per file).
- **ci**: `secret-echo` does not follow subshells, brace groups or command
  substitution (one false positive above; fixed in 0.2.1).

### Open items

Found by this audit and left for a later change (each larger than a few
lines or outside the rules). All four are fixed: `dockerfile.pm` in 0.2.0,
the others in 0.2.1, which also made `config/duplicate-json-key` about four
times faster on the worst case above (see the changelog):

- `ci/secret-echo`: follow `( ... )`, `{ ...; }` and `$( ... )` groups to the
  redirection or pipe after them (one error in cats; the rule otherwise
  errs towards reporting).
- Kotlin (and Scala, Swift) backtick-quoted identifiers are not read as
  identifiers by the C-family lexer, so an apostrophe in a test name makes
  the file `partial` (1 file).
- Language detection: a name starting with `dockerfile.` wins over a known
  extension of another language (`dockerfile.pm`), unlike the Jenkinsfile
  rule next to it (1 file).
- `tests/rules/test_regex_bounds.py` rejects nested unbounded quantifiers
  but not adjacent ones over the same characters (`\s*&?\s*`, the cause of
  the budget overrun above). A few such patterns remain, each anchored after
  a literal (`chmod\s*\(?\s*`, a declaration's `\s*;?\s*\Z`); none was slow
  on the corpora or in the multi-line-string probe.

### Rerunning (0.2.0 languages)

```sh
# one corpus row (output outside the repository; one directory per script)
uv run python scripts/precision.py added CORPUS_DIR --name LANG-PROJECT --out-dir OUT/precision
uv run python scripts/bench.py added CORPUS_DIR --name LANG-PROJECT --out-dir OUT/bench
# the corpus, language and rule tables over all rows
uv run python scripts/precision.py summary OUT/precision/*.json --output tables.md
# the synthetic cases, now with a 30,000-line case per 0.2.0 language
uv run python scripts/bench.py synthetic --max-rule-seconds 2
```
