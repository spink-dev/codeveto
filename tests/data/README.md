# Test data

- `lexers/*.json` — golden lexer outputs, compared exactly on every supported Python.
- `sarif-schema-2.1.0.json` — the official OASIS SARIF 2.1.0 JSON Schema (errata 01), used to
  validate the SARIF renderer's output. Source:
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
  (sha256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`). Do not edit it;
  replace it only with a newer official copy.
