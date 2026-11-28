# Package data

Files in this directory ship inside the `codeveto` wheel.

- `report-v1.schema.json`: JSON Schema (draft 2020-12) of the JSON report v1
  (`codeveto review --format json`, SPEC 8). Only additive changes within v1.
  It uses only the keywords `codeveto.schema` supports (tested).
- `templates/github-codeveto.yml`, `templates/forgejo-codeveto.yml`: the
  workflows `codeveto init github|forgejo` writes (SPEC 10.4, 10.5);
  `@@NAME@@` placeholders are filled by `cli_init.py`.
