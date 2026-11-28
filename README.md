# CodeVeto

CodeVeto is a strict code review tool for Git changes. It runs deterministic checks first,
so the same diff always produces the same verdict. An optional AI review can add findings,
but only ones CodeVeto can verify against the actual change.

## Install

```sh
pipx install codeveto
# or
uv tool install codeveto
# or
pip install codeveto
```

AI review extras: `codeveto[claude]`, `codeveto[openai]` or `codeveto[ai]`.

## Status

Under construction. Nothing here is stable yet.
