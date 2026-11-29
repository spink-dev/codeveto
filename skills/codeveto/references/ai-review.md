# The AI pass

The deterministic rules run first, with no model and no network. The AI pass is optional and runs after them: it sends the changed lines, with context and with secrets redacted, to a model, and keeps only findings that quote a changed line exactly. Verified findings join the report with the rule ID `ai/<category>` and `"source": "ai"`.

It is **off by default**, and `--format agent` keeps it off unless you pass `--ai`. Run it only when the user asks: a provider pass sends code to a third party and costs tokens. A repository's `.codeveto.toml` cannot turn on a network provider, choose the model or set an endpoint; only the user config, `--config` and flags can.

There are two ways to run it:

- **Provider mode**: CodeVeto calls Claude or an OpenAI-compatible endpoint itself.
- **Harness mode**: you, the agent already running, are the model. CodeVeto writes the packets, you answer them, and CodeVeto verifies your answers. Nothing touches the network.

## Provider mode

### Claude

```sh
pipx install 'codeveto[claude]'
export ANTHROPIC_API_KEY=...
codeveto review --anchor <anchor> --format agent --ai claude
```

The default model is `claude-opus-5-5` at effort `high`; `--ai-model` and `[ai] effort` in user config change them. The base URL is `--ai-base-url`, then `[ai] base_url`, then `ANTHROPIC_BASE_URL`, then `https://api.anthropic.com`.

### OpenAI-compatible

```sh
pipx install 'codeveto[openai]'
export CODEVETO_AI_API_KEY=...
codeveto review --anchor <anchor> --format agent --ai openai --ai-model <model-id> --ai-base-url https://llm.example.internal/v1
```

`--ai-model` is required. The base URL is `--ai-base-url`, then `[ai] base_url`, then `CODEVETO_AI_BASE_URL`, then `https://api.openai.com/v1` (`OPENAI_BASE_URL` is never read). `OPENAI_API_KEY` is sent only to `api.openai.com`; any other host needs `CODEVETO_AI_API_KEY`, which may be empty for a loopback host. `--ai-response-format json_schema|json_object|prompt` picks how structured output is requested; a rejected format fails the pass and is never downgraded silently.

For both providers the base URL must be `https://`, or `http://` only for `localhost` or a loopback IP, without a user name or password. Never set credentials or endpoints yourself; they are the user's.

## What the AI findings do to the verdict

| Trusted setting | AI findings | A failed or partial pass |
| --- | --- | --- |
| default | Advisory: `high` and `medium` are warnings, `low` notes. Nothing the AI says blocks. | An issue in the report; the verdict is unchanged. |
| `[ai] required = true` | Advisory. | A failed pass makes the review `incomplete`; a partial pass is an issue. |
| `[ai] blocking = true` | `high` findings are blocking errors; `medium` warnings, `low` notes. | A failed or partial pass makes the review `incomplete`, unless a rule finding vetoes. |

A pass that cannot start at all (SDK missing, no credentials, unknown model, rejected request, unusable harness answer) makes the review `incomplete` under every setting. `--ai-optional` turns that case into an issue so the review finishes without AI; pass it only when the user agrees, and it never overrides `required` or `blocking`.

Treat AI findings like rule findings: fix real ones in the code, and report the ones you judge wrong with your reasoning. Categories: `correctness`, `security`, `reliability`, `concurrency`, `performance`, `compatibility`, `testing`, `maintainability`. `codeveto explain <rule-id>` does not know `ai/<category>` IDs; the message carries the explanation.

## What is sent and what never is

A packet is one file's changed lines with up to 20 lines of context around each, at most 24 KiB of JSON, sent in order of risk (source, workflows, agent configuration, config and manifests first; then tests; then docs; then generated and vendored files). Every line first goes through the secrets detectors; a match becomes `[REDACTED:secrets/<rule>]`. The system prompt is fixed in the package and tells the model that repository text is untrusted evidence.

Never sent, and listed in the report's `ai.coverage`: `.env` files, keys and certificates (`*.pem`, `*.key`, SSH keys, anything under `.ssh/`), `.npmrc`, `.pypirc`, `.netrc`, credential files, lockfiles, paths the trusted config marks generated, vendored or minified, binaries, symlinks, submodules, files over a limit, and files past `max_packets`.

## Harness mode: you are the AI reviewer

Use it when the user wants an AI review and you are that AI. Run the same revision flags for both steps.

**Step 1.** Write the packets:

```sh
codeveto packets --anchor <anchor> --output /tmp/codeveto-packets.json
```

Keep both files outside the repository: an untracked file inside it becomes part of the change, which then no longer matches the packets (`stale_run`). The packets document is one JSON object:

| Key | Holds |
| --- | --- |
| `protocol` | `codeveto-ai/1` |
| `run_id` | The ID of this run; copy it into your answer. |
| `instructions` | The reviewer instructions. Read and follow them. |
| `wire_schema` | The JSON Schema of one packet's answer. |
| `packets[]` | Each with `packet_id`, `path`, `old_path`, `status`, `language`, `file_class` and `lines[]` of `{"side", "n", "changed", "text"}`. |

**Step 2.** Review each packet and write the responses document, here `/tmp/codeveto-responses.json`, with exactly one entry per packet:

```json
{
  "run_id": "0d8867017e658f6f768e4ddf9625e91b93626f2cdfb2f0f600afb713ee079b7d",
  "responses": [
    {
      "packet_id": "d6c2f46cf561f2b3faec8402dbdb9c1d339c06ccd71289efc52b56b0413d7003",
      "findings": [
        {
          "packet_id": "d6c2f46cf561f2b3faec8402dbdb9c1d339c06ccd71289efc52b56b0413d7003",
          "path": "app/div.py",
          "side": "new",
          "line": 2,
          "quote": "return a / b",
          "category": "correctness",
          "severity": "medium",
          "title": "Division by zero is not handled",
          "explanation": "b may be 0, which raises ZeroDivisionError.",
          "suggestion": "Check b before dividing."
        }
      ]
    }
  ]
}
```

Rules your answer must meet, or the finding is rejected:

- Every finding repeats its packet's `packet_id` and has all ten fields shown above, and no others.
- `path` is the packet's `path` for a `new` line; for an `old` line, its `old_path` when set, else `path`.
- `side` and `line` are the `side` and `n` of a line whose `changed` is true. Problems only in context lines are not reported.
- `quote` is that line's full `text`, copied exactly; only leading and trailing spaces and tabs may be left out. Lines with fewer than 3 letters or digits (`}`, `);`) cannot be cited.
- `severity` is `high` (breaks behaviour, loses data or opens a vulnerability), `medium` (a likely defect under realistic conditions) or `low` (minor but real).
- At most 8 findings per packet, one per line and category. `title` at most 120 characters, `explanation` and `suggestion` at most 600, plain text with no URLs, Markdown links, images or HTML.
- An empty `findings` list means nothing to report. Do not claim to have run code or tests.

**Step 3.** Verify:

```sh
codeveto verify --anchor <anchor> --responses /tmp/codeveto-responses.json
```

It reviews the change again from scratch, regenerates the packets, checks your answers and prints the JSON report with the rule findings and your verified findings (here `ai/correctness` as a warning). Its exit code is the verdict's. Read `ai.verified`, `ai.rejected` and `ai.rejections[]`; rejection reasons are `unknown_packet`, `stale_run` (the change moved since step 1: start again), `path_mismatch`, `line_not_changed`, `quote_mismatch`, `trivial_anchor`, `schema`, `bounds`, `url_in_text` and `duplicate`. Fix your answer and verify again, then fix the real findings in the code.

With the MCP server, the same two steps are the tools `get_ai_packets` (no arguments) and `submit_ai_review` (`responses`: the responses document, at most 2 MiB).
