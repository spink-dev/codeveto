"""Corpus runner (SPEC 6.4); the format is described in ``tests/corpus/README.md``.

- ``clean/<name>/``: every file is reviewed as added at its path below
  ``clean/<name>/``, all of a set in one changeset, with every rule enabled.
  No finding may have effective severity ``error`` (a rule may report lower
  per-hit severities, such as documentation canaries), and no rule may fail.
- ``defects/<pack>/<case>/manifest.toml``: the case's files are reviewed as
  the manifest describes; the findings of the case's pack, and of every rule
  the manifest names, must equal the manifest's ``[[hits]]`` exactly.

Test IDs carry the set or pack name, so ``-k <pack>`` selects a pack's cases.
"""

from __future__ import annotations

import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange, FileStatus
from codeveto.rules import load_rules
from codeveto.rules.base import RULE_ID, Severity

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
REGISTRY = load_rules()
POLICY = DefaultPolicy(all_rules=True)

_PLACEHOLDER = re.compile(r"\{\{([a-z_][a-z0-9_]{0,63})\}\}")
_TOP_KEYS = frozenset({"description", "files", "hits", "vars", "min_python"})
_FILE_KEYS = frozenset({"path", "old", "new", "old_path", "mode"})
_HIT_KEYS = frozenset({"rule", "path", "line", "side"})
_FAILURES = ("rule-error", "rule-hits", "rule-budget", "total-budget")


def _changeset(files: list[FileChange]) -> Changeset:
    return Changeset("range", None, None, None, None, "base", files=tuple(files))


def _review(changeset: Changeset) -> EngineResult:
    result = review(changeset, registry=REGISTRY, policy=POLICY)
    failures = [i for i in result.issues if i.kind in _FAILURES]
    assert not failures, f"rules failed: {failures}"
    return result


# --- Clean sets ------------------------------------------------------------------------


def _clean_sets() -> list[str]:
    root = CORPUS / "clean"
    return sorted(p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else []


def _clean_changeset(name: str) -> Changeset:
    root = CORPUS / "clean" / name
    files = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        files.append(FileChange.from_texts(rel, None, path.read_text("utf-8")))
    return _changeset(files)


@pytest.mark.parametrize("name", _clean_sets(), ids=lambda n: f"clean/{n}")
def test_clean_corpus_has_no_error_findings(name: str) -> None:
    result = _review(_clean_changeset(name))
    errors = [
        (f.rule, f.path, f.line)
        for f in result.findings
        if f.severity is Severity.ERROR  # the finding's effective severity
    ]
    assert not errors, f"error findings on clean/{name}: {errors}"


def test_clean_corpus_covers_every_language() -> None:
    expected = {
        "python", "javascript", "typescript", "go", "rust", "java", "kotlin", "shell",
        "dockerfile", "sql", "yaml", "json", "jsonc", "toml", "markdown", "text",
    }  # fmt: skip
    assert expected <= set(_clean_sets())


# --- Defect cases ----------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    pack: str
    name: str
    changeset: Changeset
    hits: frozenset[tuple[str, str, int | None, str]]
    rules: frozenset[str]


def _defect_dirs() -> list[Path]:
    root = CORPUS / "defects"
    return sorted(p.parent for p in root.glob("*/*/manifest.toml")) if root.is_dir() else []


def _render(text: str, values: dict[str, str], where: str) -> str:
    def value(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise ValueError(f"{where}: unknown template variable {name!r}")
        return values[name]

    return _PLACEHOLDER.sub(value, text)


def _stored(case_dir: Path, name: object, values: dict[str, str]) -> str:
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in (".", ".."):
        raise ValueError(f"{case_dir}: stored file names are plain names in the case directory")
    return _render((case_dir / name).read_text("utf-8"), values, f"{case_dir.name}/{name}")


def _vars(case_dir: Path, raw: object) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"{case_dir}: [vars] must be a table")
    values: dict[str, str] = {}
    for key, value in raw.items():
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            values[key] = "".join(value)
        elif isinstance(value, str):
            values[key] = value
        else:
            raise ValueError(f"{case_dir}: var {key!r} must be a string or a list of strings")
    return values


def load_case(case_dir: Path) -> Case:
    """Read and validate one ``manifest.toml``."""
    manifest = tomllib.loads((case_dir / "manifest.toml").read_text("utf-8"))
    unknown = set(manifest) - _TOP_KEYS
    if unknown or not isinstance(manifest.get("description"), str):
        raise ValueError(f"{case_dir}: needs a description and only {sorted(_TOP_KEYS)}")
    values = _vars(case_dir, manifest.get("vars"))
    files: list[FileChange] = []
    for entry in manifest.get("files", []):
        if set(entry) - _FILE_KEYS or "path" not in entry:
            raise ValueError(f"{case_dir}: [[files]] takes {sorted(_FILE_KEYS)} and needs path")
        old = _stored(case_dir, entry["old"], values) if "old" in entry else None
        new = _stored(case_dir, entry["new"], values) if "new" in entry else None
        if old is None and new is None:
            raise ValueError(f"{case_dir}: {entry['path']} needs old, new or both")
        old_path = entry.get("old_path")
        mode = entry.get("mode")
        status = FileStatus.RENAMED if old_path else None
        files.append(
            FileChange.from_texts(
                entry["path"],
                old,
                new,
                old_path=old_path,
                status=status,
                new_mode=mode if new is not None else None,
                similarity=(100 if old == new else 90) if old_path else None,
                flags=("mode-change",) if mode and old is not None and mode != "100644" else (),
            )
        )
    if not files:
        raise ValueError(f"{case_dir}: needs at least one [[files]] entry")
    paths = [f.path for f in files]
    hits: set[tuple[str, str, int | None, str]] = set()
    for entry in manifest.get("hits", []):
        if set(entry) - _HIT_KEYS or not RULE_ID.fullmatch(str(entry.get("rule", ""))):
            raise ValueError(f"{case_dir}: [[hits]] takes {sorted(_HIT_KEYS)} and needs a rule")
        path = entry.get("path", paths[0] if len(paths) == 1 else None)
        if path not in paths:
            raise ValueError(f"{case_dir}: hit path must name a case file")
        hits.add((entry["rule"], path, entry.get("line"), entry.get("side", "new")))
    pack = case_dir.parent.name
    rules = frozenset({r.id for r in REGISTRY.by_pack(pack)} | {h[0] for h in hits})
    min_python = manifest.get("min_python")
    if min_python is not None:
        if not (
            isinstance(min_python, list)
            and len(min_python) == 2
            and all(isinstance(v, int) for v in min_python)
        ):
            raise ValueError(f"{case_dir}: min_python must be [major, minor]")
        if sys.version_info[:2] < tuple(min_python):
            hits = set()  # only that Python or a newer one reports these hits
    return Case(pack, case_dir.name, _changeset(files), frozenset(hits), rules)


@pytest.mark.parametrize(
    "case_dir", _defect_dirs(), ids=lambda p: f"defects/{p.parent.name}/{p.name}"
)
def test_defect_case(case_dir: Path) -> None:
    case = load_case(case_dir)
    unknown = sorted(r for r in case.rules if r not in REGISTRY)
    assert not unknown, f"manifest names unknown rules: {unknown}"
    result = _review(case.changeset)
    got = {(f.rule, f.path, f.line, f.side.value) for f in result.findings if f.rule in case.rules}
    missing = sorted(case.hits - got, key=str)
    extra = sorted(got - case.hits, key=str)
    assert not missing and not extra, f"missing {missing}, unexpected {extra}"


def test_manifest_rejects_unknown_keys(tmp_path: Path) -> None:
    case = tmp_path / "pack" / "case"
    case.mkdir(parents=True)
    (case / "a.txt").write_text("x\n")
    (case / "manifest.toml").write_text(
        'description = "d"\nsurprise = 1\n[[files]]\npath = "a.txt"\nnew = "a.txt"\n'
    )
    with pytest.raises(ValueError, match="description"):
        load_case(case)


def test_manifest_renders_fragment_templates(tmp_path: Path) -> None:
    case = tmp_path / "hygiene" / "case"
    case.mkdir(parents=True)
    (case / "a.txt").write_text("key = {{token}}\n")
    (case / "manifest.toml").write_text(
        'description = "d"\n[vars]\ntoken = ["ab", "cd"]\n'
        '[[files]]\npath = "src/a.py"\nnew = "a.txt"\n'
    )
    loaded = load_case(case)
    assert loaded.changeset.files[0].new_text == "key = abcd\n"
    (case / "a.txt").write_text("key = {{other}}\n")
    with pytest.raises(ValueError, match="unknown template variable"):
        load_case(case)


def test_manifest_rejects_paths_outside_the_case(tmp_path: Path) -> None:
    case = tmp_path / "hygiene" / "case"
    case.mkdir(parents=True)
    (case / "manifest.toml").write_text(
        'description = "d"\n[[files]]\npath = "a.py"\nnew = "../secret.txt"\n'
    )
    with pytest.raises(ValueError, match="plain names"):
        load_case(case)
