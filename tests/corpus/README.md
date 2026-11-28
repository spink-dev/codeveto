# Rule corpus

Data for the precision and recall tests in `tests/rules/test_corpus.py`
(SPEC 6.4). Nothing here is ever imported or executed: pytest and ruff skip
this directory, and `.codeveto.toml` ignores it for CodeVeto's own review.

Run it with `uv run pytest tests/rules/test_corpus.py` (add `-k <pack>` for
one pack's cases). `uv run pytest tests/corpus` collects nothing on purpose:
the `conftest.py` here keeps pytest from importing the seed files.

## `clean/<set>/`

Realistic, idiomatic code with no defects, one set per language from SPEC 5.4
(`python`, `javascript`, `typescript`, `go`, `rust`, `java`, `kotlin`,
`shell`, `dockerfile`, `sql`, `yaml`, `json`, `jsonc`, `toml`, `markdown`,
`text`) plus any set a pack adds (`clean/<pack>/`).

- Each file is reviewed as an **added** file at its path below
  `clean/<set>/`, so `clean/yaml/.github/workflows/ci.yml` is reviewed as the
  workflow `.github/workflows/ci.yml` and `clean/python/tests/test_service.py`
  as a test file. All files of a set form one changeset.
- Every rule runs (rules that are off by default included). No rule whose
  severity is `error` may report anything, and no rule may fail or run out
  of time. Warnings and notes are allowed.
- Files must be UTF-8. Keep them realistic: the point is to catch rules that
  fire on ordinary code. Python 3.12–3.14 syntax, prompt templates and emoji
  ZWJ sequences belong here (SPEC 6.4).
- Never put a real secret here; build any credential-shaped value in a defect
  case from template fragments instead.

## `defects/<pack>/<case>/`

One directory per case with a `manifest.toml` and the stored files it names.
Stored files are plain names inside the case directory (no `/`, no `..`);
give them a `.txt` suffix so editors, linters and Git tooling leave them
alone, whatever language they hold.

```toml
description = "What the case shows"         # required
min_python = [3, 15]                         # optional: older Pythons expect no [[hits]]

[[files]]                                    # one or more
path = "src/app/models.py"                   # logical review path (required)
old = "models.old.py.txt"                    # stored old side; omit for an added file
new = "models.new.py.txt"                    # stored new side; omit for a deleted file
old_path = "src/app/model.py"                # optional: the file was renamed from here
mode = "100755"                              # optional new-side Git mode

[vars]                                       # optional template values
token = ["ghp_", "0123456789", "abcdef"]     # a list is joined; a string is used as is

[[hits]]                                     # every expected finding
rule = "hygiene/conflict-marker"             # rule ID (required)
path = "src/app/models.py"                   # optional when the case has one file
line = 4                                     # omit for a file-level finding
side = "new"                                 # "new" (default) or "old"
```

- `{{name}}` in a stored file is replaced by `[vars].name` before review, so
  secret-shaped payloads are assembled from fragments at test time and never
  appear whole in the repository. An unknown name fails the case.
- Unknown keys anywhere in the manifest fail the case.
- The findings of every rule of `<pack>`, and of every rule a `[[hits]]`
  entry names, must equal the `[[hits]]` list exactly: a missing finding is a
  recall failure, an extra one a precision failure. Findings of other packs
  are not compared.
