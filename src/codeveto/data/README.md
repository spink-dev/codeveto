# Package data

Files in this directory ship inside the `codeveto` wheel.

- `report-v1.schema.json`: JSON Schema (draft 2020-12) of the JSON report v1
  (`codeveto review --format json`, SPEC 8). Only additive changes within v1.
  It uses only the keywords `codeveto.schema` supports (tested).
- `templates/github-codeveto.yml`, `templates/forgejo-codeveto.yml`: the
  workflows `codeveto init github|forgejo` writes (SPEC 10.4, 10.5);
  `@@NAME@@` placeholders are filled by `cli_init.py`.
- `ai-wire.schema.json`: the provider-portable schema of one AI response to one
  packet (SPEC 9.2): closed objects, every property required, enums, no length
  keywords (bounds are checked in `codeveto.ai.verify`). Its SHA-256 is part of
  every `packet_id`.
- `prompts/system.md`: the fixed, byte-stable AI system prompt (SPEC 9.2). Its
  SHA-256 is part of every `packet_id`; repository text never goes into it.
