---
title: Precision and performance
description: How often CodeVeto's rules fire on real code, how many of those findings are right, and how fast the rules run.
section: Background
order: 2
---

## How it is measured

Before the 0.1.0 rule set was called stable, every rule ran over 20.7 million lines of real code that was already on the build machine: the Python standard library, this repository's Python dependencies, the website's `node_modules`, the Go standard library and module cache, Cargo crates, older review code, and the last 150 commits of this repository. Most of it was reviewed as if every file were newly added, the worst case for rules that only look at changed lines. The commit history was reviewed commit by commit through the real Git pipeline.

Every error-level finding was checked by hand. False positives were fixed in the rule and pinned with a regression example; rules that were noisy but right were tightened or lowered to a warning, with the reason in the rule's rationale. The full write-up, with per-rule numbers and every triaged error, is in [`docs/precision.md`](https://github.com/spink-dev/codeveto/blob/main/docs/precision.md) in the repository.

## Results

| Corpus | Changed lines | Errors before | Errors after |
| --- | ---: | ---: | ---: |
| Python standard library | 1.19 M | 168 | 143 |
| Python dependencies | 0.23 M | 4,116 | 11 |
| Website `node_modules` | 1.98 M | 125 | 39 |
| Go standard library | 3.15 M | 41 | 23 |
| Go module cache | 13.7 M | 9,468 | 8,266 |
| Cargo crates | 0.37 M | 44 | 9 |
| Older review code | 0.02 M | 1 | 0 |
| Repository history (150 commits) | 0.04 M | 3 | 1 |

Every remaining error was triaged as a true positive. Most of the Go module cache's errors are compiled `.wasm` files committed as test data, which CodeVeto reports as native binaries by design. No rule failed and no time budget was spent on any corpus.

## Run time

On Apple silicon with Python 3.14, CodeVeto reviewed between about 8,000 and 39,000 changed lines per second depending on the language mix. The slowest single rule in any one review took 3.4 seconds against its 10-second budget; the slowest whole review (2,000 files of the Python standard library, all lines changed) took 40 seconds against the 120-second budget. A typical pull request reviews in well under a second.

The audit also reviewed the worst input the intake limits allow, about 30 MiB of string-dense JSON. Two agent rules ran out of time on it, so the rules gained a cheap prefilter. The same review now finishes in 22 seconds with no budget event, and an 8 MiB version of it is part of the benchmark suite.

## 0.2.0 languages

The languages added in 0.2.0 were audited the same way, on shallow clones of 50 well-known open-source projects (among them Guava, okhttp, curl, Redis, Swift NIO, WordPress, Rails, Elixir and dbatools) and local trees such as the macOS SDK headers and the system Perl: 9.5 million changed lines in the new languages. Every error was triaged by hand, and a lexer may leave at most 0.5% of a language's files `partial`. The write-up in [`docs/precision.md`](https://github.com/spink-dev/codeveto/blob/main/docs/precision.md#020-languages) lists every corpus with its commit and every triaged error.

| Language | Changed lines | Errors after triage | Partial rate |
| --- | ---: | ---: | ---: |
| C | 1.47 M | 10 | 0.00% |
| C++ | 0.32 M | 0 | 0.00% |
| Objective-C | 0.04 M | 0 | 0.00% |
| Java | 1.40 M | 7 | 0.03% |
| Kotlin | 0.31 M | 8 | 0.04% |
| C# | 0.41 M | 0 | 0.00% |
| Scala | 0.23 M | 3 | 0.11% |
| Groovy | 0.07 M | 0 | 0.00% |
| Swift | 0.30 M | 0 | 0.00% |
| Dart | 0.10 M | 2 | 0.00% |
| PHP | 1.44 M | 16 | 0.00% |
| Ruby | 1.06 M | 69 | 0.02% |
| Perl | 0.76 M | 58 | 0.11% |
| Lua | 0.61 M | 55 | 0.00% |
| R | 0.13 M | 1 | 0.00% |
| Elixir | 0.35 M | 24 | 0.00% |
| PowerShell | 0.43 M | 97 | 0.00% |
| HCL | 0.04 M | 1 | 0.00% |
| Kubernetes YAML | 0.02 M | 19 | 5.42% |

Every remaining error in these languages is a true positive or the pattern a rule exists for, such as shell commands built from variables, interpolated SQL, `eval` and committed test keys. The Kubernetes rate is above the bar only because of Go templates: 18 of its 23 partial files are Helm chart templates, which are not YAML and are reported `partial` on purpose. The trees reviewed at 22,800 to 36,900 changed lines per second per process with no budget event, and the slowest rule in any one review took 3.8 seconds against its 10-second budget.

## 0.3.0 hardening

The hardening release added 28 rules and changed the code of most packs, so it was audited again on the same kinds of corpora: 21.2 million changed lines in 95,480 files, compared with the rule set before it. It added 220 error findings and removed none. Every one was read: 69 were false positives, all fixed in the rules, and the other 151 are true positives. No warning or note rule passed 1 finding per 1,000 changed lines because of the new rules.

The new rules made reviews about 75% slower. A performance pass then won most of it back, with every finding, issue and coverage entry byte-identical before and after on 59 corpora. Reviewing the Python standard library as new code takes 52% less time than before the pass, and the website's `node_modules` 39% less. The details are in [`docs/precision.md`](https://github.com/spink-dev/codeveto/blob/main/docs/precision.md#phase-g-hardening).

## Guarantees that the tests enforce

- **Error rules stay quiet on clean code.** Every rule runs over CodeVeto's corpus of realistic clean code in every supported language, and no finding may have error severity.
- **Every rule ships examples.** At least two bad examples must produce exactly the expected findings, and at least two good examples must produce none.
- **Bounded run time.** Rules use bounded regular expressions on single lines or bounded statements, long lines are scanned in overlapping windows, and each rule and the whole run have a time budget. A review that runs over is `incomplete`, never silently clear.
- **Bounded input.** A review reads at most 2,000 files, 1 MiB per file and 32 MiB in total. See [limits](/docs/configuration/#limits).

## Rerunning it

```shell
uv run python scripts/precision.py added /path/to/code --name mycode --out-dir precision
uv run python scripts/precision.py history /path/to/repo --commits 150 --name myrepo --out-dir precision
uv run python scripts/bench.py synthetic
```

The scripts and their options are described at the end of `docs/precision.md`.
