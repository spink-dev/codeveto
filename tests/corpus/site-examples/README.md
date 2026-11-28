# Website examples

Pull requests for the website's examples page (`site/src/data/examples.json`).
`scripts/site_data.py` commits each case's `base/` on the base branch and
`head/` on top of it, in a temporary repository with the identity and dates of
its `manifest.toml`, runs the real CLI with the manifest's `command` and turns
the diff, the terminal output and the findings into the website data.
Generation fails when a rule in `expect` is missing or the review is not
vetoed.

The head trees hold deliberate defects, which is why the cases live under
`tests/corpus/` (ignored by CodeVeto's own review). `tests/rules/test_corpus.py`
reads only `clean/` and `defects/`, so nothing here runs as a corpus case.
As in `defects/`, `{{name}}` in a stored file is replaced by `[vars].name`
(a list is joined), so secret-shaped values are assembled from fragments and
never stored whole.

```toml
slug = "aws-key"                    # the directory name
title = "An AWS key is committed in settings"
group = "code"                      # agents, ci or code
summary = "..."                     # 2-3 plain sentences
featured = true                     # exactly four cases, shown on the home page
order = 7                           # page order, unique
cwd = "~/acme/media-uploads"        # the terminal's title bar
command = "codeveto review --base main"
expect = ["secrets/aws-access-key"] # rules that must be among the findings

[vars]                              # optional template values
key = ["AKIA", "..."]

[identity]
name = "Acme Developer"
email = "dev@acme.example"

[base]
branch = "main"
message = "..."
date = "2026-10-01T09:00:00+00:00"

[head]
branch = "feature/x"
message = "..."
date = "2026-10-02T09:00:00+00:00"
```
