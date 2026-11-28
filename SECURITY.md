# Security policy

CodeVeto is a review gate, so a flaw that lets a change slip past it is a security issue
even when nothing is executed. Please report such flaws privately.

The [security model](https://codeveto.x47.dev/docs/security/) on the website describes
what CodeVeto protects, the actors it defends against, each layer of defence and where it
is enforced, and what it does not protect against.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | yes |
| older | no |

Only the latest minor version is supported. Fixes are released as a new patch version of
it. The GitHub Action follows the movable `v0.3` tag; workflows pinned to a commit SHA need
to move the pin to the fixed release.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on
[github.com/spink-dev/codeveto](https://github.com/spink-dev/codeveto), open the
**Security** tab and choose **Report a vulnerability**
([direct link](https://github.com/spink-dev/codeveto/security/advisories/new)). Do not
open a public issue, pull request or discussion for it.

Please include the CodeVeto version, how you ran it (CLI mode and flags, the GitHub
Action, Forgejo, MCP or a hook), a minimal repository or diff that shows the problem, and
what you expected. We will acknowledge the report, keep you informed while we work on a
fix, and credit you in the advisory unless you prefer otherwise.

## Scope

In scope is anything that lets the change under review, or text derived from it, do one
of the following:

- **Execute code**: run anything on the reviewing machine or CI runner through Git config,
  hooks, filters, attributes, symlinks, crafted paths or file contents, the action's
  install steps, or the hook and MCP integrations.
- **Read or change configuration**: have its own `.codeveto.toml` or other files applied,
  move the trust anchor, or weaken the policy without `agent/reviewer-config-weakened`
  firing.
- **Hide findings**: suppress, drop or mis-anchor findings, for example through inline
  ignores, ignore globs, encoding tricks, size limits or rule time-outs, without the
  review becoming `incomplete`.
- **Leak secrets to an AI provider**: get secret values or sensitive files into AI packets,
  or send them to an endpoint the trusted configuration did not choose.
- **Make CodeVeto report a false "clear"**: any path to exit 0 when something was not
  checked, including forged Git objects, stale or foreign AI responses, report tampering
  between review and publishing, and output injection into terminals, workflow commands
  or pull request comments.

Out of scope: rules that miss a pattern or report a false positive (open a normal issue),
bypassing local Git or agent hooks with `--no-verify` or by editing them (documented; CI
is the enforcement point), and attacks that need write access to the base branch, the
trusted user config or the CI configuration.

## Threat model

CodeVeto assumes the change under review is hostile, while the person or CI job running it
and the trust anchor commit are trusted.

- **Git intake** ([SPEC 5.1](docs/SPEC.md#51-git-intake-gitpy-worktreepy)): Git runs with a
  scrubbed environment and fixed `-c` options, never the repository's config, hooks,
  attributes or filters; objects are read through a private repository and hash-verified;
  paths, sizes and time are bounded, and anything over a limit makes the review
  `incomplete`. Project code is never executed.
- **Configuration and trust** ([SPEC 7](docs/SPEC.md#7-configuration-and-trust-model)):
  configuration comes only from built-in defaults, the repository's `.codeveto.toml` at
  the trust anchor, user config outside the repository, and the command line. Repository
  config may tighten the policy, add specific path ignores, and disable or downgrade
  waivable rules (each a reported weakening); non-waivable rules cannot be turned off by it. Repository text is never used as instructions.
- **AI layer** ([SPEC 9](docs/SPEC.md#9-ai-layer)): packets are redacted before they are
  sent and sensitive paths are never included; the system prompt is fixed in the package;
  every AI finding must belong to the current run and quote a changed line exactly, and AI
  text is stripped of links and control characters before output.
- **Output**: every repo- or model-derived string passes one sanitiser before it reaches a
  terminal, GitHub workflow commands or a Markdown comment
  ([SPEC 8.1](docs/SPEC.md#81-rendering-untrusted-text-rendersafepy)).

The [security model](https://codeveto.x47.dev/docs/security/) has the full threat model,
including publishing to forges, CodeVeto's own releases, and what it does not protect
against.
