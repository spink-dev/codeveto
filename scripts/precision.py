"""Measure how often each rule fires on real code (SPEC 6.4, PLAN B10).

Usage:
    uv run python scripts/precision.py added ROOT --name NAME [options]
    uv run python scripts/precision.py history REPO --name NAME [--commits 150] [options]
    uv run python scripts/precision.py summary REPORT.json [REPORT.json ...] [--output FILE]

``added`` reviews every file below ``ROOT`` as newly added at its path
relative to ``ROOT``: the worst case for line rules, since every line is a
changed line. Files are read and decoded as Git intake does (binary, NUL,
non-UTF-8, LFS pointer, symlink, executable bit, the per-file byte and line
limits) and packed in path order into changesets no larger than the default
intake limits (2,000 files, 32 MiB, 300,000 lines), so each changeset is a
review CodeVeto could really be asked to do, and the per-rule and total time
budgets apply as they would there.

``history`` reviews the last ``--commits`` first-parent commits of a local
Git repository, each as the range ``parent..commit`` (``--comparison
direct``; a root commit against the empty tree), through the real pipeline:
hardened Git intake with the default limits, the engine, and the built-in
policy from ``codeveto.config`` (no repository or user config).

Both modes use the built-in default policy: default-enabled rules at their
shipped severities. Findings are counted per rule and per 1,000 changed
lines (new-side lines in a hunk; in ``added`` mode every reviewed line).
Paths matching an ``--exclude`` glob are not reviewed in ``added`` mode; in
``history`` mode their findings and changed lines are counted apart, so
fixture directories full of deliberate defects can be set aside. The
engine's 500-finding cap is lifted while the script runs, so the counts are
complete.

Each run writes ``NAME.json`` (the full report) and ``NAME.md`` (a summary)
into ``--out-dir``. Every error-level finding is listed with its path, line
and masked line text: secret spans the rule marked are already replaced by
``[redacted]`` by the engine, control, format and bidi characters are shown
as escapes, and the text is cut at 200 characters. ``summary`` merges
several JSON reports into one Markdown table (stdout or ``--output``).

Every count is also split by language (``languages`` in the JSON report:
files, changed lines, coverage and its reasons, findings by severity and by
rule, engine issues, with every partial file listed), the language being the one
the engine gives the file with the default policy; error entries carry it
too. Corpora mix languages, and the lexer quality bar is per language (SPEC
14.2).

The output is deterministic for the same inputs, rules and Python version:
no timestamps or durations (``scripts/bench.py`` measures time).
Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from codeveto import __version__, engine, languages
from codeveto import git as gitmod
from codeveto.config import load_config
from codeveto.engine import EngineResult, Policy
from codeveto.globs import compile_glob, match_any
from codeveto.model import Changeset, FileChange, FileKind, FileStatus
from codeveto.render import safe
from codeveto.rules import load_rules
from codeveto.rules.base import Registry, Severity

__all__ = [
    "REPORT_VERSION",
    "Accumulator",
    "added_batches",
    "default_policy",
    "history_changesets",
    "iter_tree",
    "main",
]

REPORT_VERSION = 1
LIMITS = gitmod.DEFAULT_LIMITS
TEXT_CAP = 200
DEFAULT_EXCLUDES = ("**/.git/**", ".git/**", "**/__pycache__/**", "__pycache__/**", "**/*.pyc")
_DIGITS = re.compile(r"\d+")
_VERSION_PART = re.compile(r"\d+|[^\d]+")
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")


# --- Policy ----------------------------------------------------------------------------


def default_policy(registry: Registry) -> Policy:
    """The built-in policy, from ``codeveto.config`` with no repository or user layer."""
    return load_config(registry, no_repo_config=True, user_config=False).policy()


# --- "added" mode: a tree read as Git intake would ------------------------------------


def _version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Order Go module versions: numeric parts as numbers, a release above a pre-release."""
    core, _, pre = version.lstrip("v").partition("-")
    parts: list[tuple[int, int | str]] = [
        (0, int(p)) if p.isdigit() else (1, p) for p in _VERSION_PART.findall(core)
    ]
    parts.append((1, "~") if not pre else (0, pre))  # "~" sorts after any pre-release text
    return tuple(parts)


def _latest_modules(names: list[str]) -> set[str]:
    """Of ``module@version`` directory names, the newest version of each module."""
    best: dict[str, str] = {}
    for name in names:
        module, _, version = name.partition("@")
        current = best.get(module)
        if current is None or _version_key(version) > _version_key(current.partition("@")[2]):
            best[module] = name
    return set(best.values())


def _sampled(rel: str, sample: tuple[int, int] | None) -> bool:
    if sample is None:
        return True
    keep, of = sample
    digest = hashlib.sha256(rel.encode("utf-8", "surrogateescape")).digest()
    return int.from_bytes(digest[:8], "big") % of < keep


def iter_tree(
    root: Path,
    excludes: Sequence[str] = (),
    *,
    go_latest: bool = False,
    sample: tuple[int, int] | None = None,
) -> Iterator[tuple[str, Path]]:
    """``(relative POSIX path, absolute path)`` of every file below ``root``, sorted.

    Symlinks are listed, never followed. ``go_latest`` keeps only the newest
    ``module@version`` directory of each module (a Go module cache holds many
    near-identical versions). ``sample`` ``(k, n)`` keeps a file when a hash
    of its path falls in ``k`` of ``n`` buckets.
    """
    globs = [compile_glob(p) for p in (*DEFAULT_EXCLUDES, *excludes)]
    stack = [root]
    found: list[tuple[str, Path]] = []
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError:
            continue
        dirs = [e for e in entries if e.is_dir(follow_symlinks=False)]
        if go_latest:
            versioned = [e.name for e in dirs if "@" in e.name]
            keep = _latest_modules(versioned)
            dirs = [e for e in dirs if "@" not in e.name or e.name in keep]
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                continue
            path = Path(entry.path)
            rel = path.relative_to(root).as_posix()
            if match_any(globs, rel) or not _sampled(rel, sample):
                continue
            found.append((rel, path))
        stack.extend(Path(e.path) for e in reversed(dirs))
    found.sort(key=lambda item: item[0])
    yield from found


def _skipped(rel: str, reason: str, message: str, mode: str, size: int) -> FileChange:
    return FileChange(
        path=rel,
        old_path=None,
        status=FileStatus.ADDED,
        kind=FileKind.TEXT,
        old_mode=None,
        new_mode=mode,
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=size,
        flags=frozenset({gitmod.SKIPPED_PREFIX + reason}),
        issues=(message,),
    )


def load_change(rel: str, path: Path) -> tuple[FileChange, int, int] | None:
    """``(change, bytes, lines)`` for one file as intake builds it; ``None`` for special files."""
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode):
        target = os.readlink(path)
        change = FileChange.from_texts(
            rel, None, None, status=FileStatus.ADDED, kind=FileKind.SYMLINK, symlink_target=target
        )
        return change, 0, 0
    if not stat.S_ISREG(info.st_mode):
        return None
    mode = "100755" if info.st_mode & stat.S_IXUSR else "100644"
    if info.st_size > LIMITS.max_file_bytes:
        message = f"file exceeds the {LIMITS.max_file_bytes}-byte limit"
        return _skipped(rel, "max-file-bytes", message, mode, info.st_size), info.st_size, 0
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    side = gitmod._classify(raw, mode, rel)  # the intake's own decoding policy
    if side.text is None:
        change = FileChange.from_texts(
            rel,
            None,
            None,
            status=FileStatus.ADDED,
            kind=side.kind,
            new_mode=mode,
            new_size=len(raw),
            flags=side.flags,
        )
        return change, len(raw), 0
    if side.lines > LIMITS.max_file_lines:
        message = f"file exceeds the {LIMITS.max_file_lines}-line limit"
        return _skipped(rel, "max-file-lines", message, mode, len(raw)), len(raw), side.lines
    change = FileChange.from_texts(
        rel, None, side.text, kind=side.kind, new_mode=mode, new_size=len(raw), flags=side.flags
    )
    return change, len(raw), side.lines


def added_batches(
    root: Path,
    excludes: Sequence[str] = (),
    *,
    go_latest: bool = False,
    sample: tuple[int, int] | None = None,
) -> Iterator[Changeset]:
    """Changesets of every file below ``root`` as added, each within the intake limits."""
    batch: list[FileChange] = []
    used_bytes = used_lines = 0
    for rel, path in iter_tree(root, excludes, go_latest=go_latest, sample=sample):
        loaded = load_change(rel, path)
        if loaded is None:
            continue
        change, size, lines = loaded
        if change.new_text is None:
            size = lines = 0  # skipped or not text: nothing counts against the totals
        if batch and (
            len(batch) >= LIMITS.max_files
            or used_bytes + size > LIMITS.max_total_bytes
            or used_lines + lines > LIMITS.max_total_lines
        ):
            yield _changeset(batch)
            batch, used_bytes, used_lines = [], 0, 0
        batch.append(change)
        used_bytes += size
        used_lines += lines
    if batch:
        yield _changeset(batch)


def _changeset(files: list[FileChange]) -> Changeset:
    return Changeset("range", None, None, None, None, "base", files=tuple(files))


# --- "history" mode: commits through the real intake -----------------------------------


@dataclass(frozen=True, slots=True)
class Commit:
    oid: str
    parent: str | None


def first_parent_commits(repo: str, count: int, rev: str = "HEAD") -> list[Commit]:
    """The last ``count`` commits on the first-parent chain of ``rev``, newest first."""
    commits: list[Commit] = []
    with gitmod._session(repo, LIMITS) as git:
        oid: str | None = git.resolve(rev)
        while oid is not None and len(commits) < count:
            parents = git.commit(oid)[1]
            parent = parents[0] if parents else None
            commits.append(Commit(oid, parent))
            oid = parent
    return commits


def history_changesets(repo: str, commits: Sequence[Commit]) -> Iterator[tuple[Commit, Changeset]]:
    """Each commit read as ``parent..commit`` (direct), or a root commit as itself."""
    for commit in commits:
        if commit.parent is None:
            changeset = gitmod.read_commit(repo, commit.oid, limits=LIMITS)
        else:
            changeset = gitmod.read_range(
                repo, commit.parent, commit.oid, comparison="direct", limits=LIMITS
            )
        yield commit, changeset


# --- Counting --------------------------------------------------------------------------


def _reason_key(reason: str) -> str:
    """Coverage reasons with numbers folded, so counts group by kind of reason."""
    return _DIGITS.sub("N", reason)


def masked_text(snippet: str | None) -> str:
    """A finding's line for the report: redacted by the engine, escaped, capped.

    On top of what the sanitizer escapes (controls, format and bidi
    characters), variation selectors are escaped too, so hidden-Unicode hits
    stay visible in the summary.
    """
    text = _SELECTORS.sub(lambda m: safe.escape_char(m.group()), snippet or "")
    return safe.text(text, TEXT_CAP)


def _per_kloc(count: int, lines: int) -> float:
    return round(1000.0 * count / lines, 3) if lines else 0.0


_EXECUTABLE = "100755"
_LANGUAGE_COUNTS = ("files", "text_files", "changed_lines", "checked", "partial", "skipped")
_SEVERITIES = ("error", "warning", "note")


def language_of(change: FileChange) -> str:
    """The language the engine gives ``change`` under the default policy."""
    text = change.new_text if change.new_text is not None else change.old_text
    mode = change.new_mode if change.new_mode is not None else change.old_mode
    return languages.classify(change.path, text=text, executable=mode == _EXECUTABLE).language


@dataclass
class Accumulator:
    """Counts over every review of one corpus."""

    registry: Registry
    policy: Policy
    excludes: tuple[str, ...] = ()
    reviews: int = 0
    files: int = 0
    text_files: int = 0
    bytes: int = 0
    changed_lines: int = 0
    removed_lines: int = 0
    excluded_files: int = 0
    excluded_lines: int = 0
    excluded_findings: int = 0
    verdicts: Counter[str] = field(default_factory=Counter)
    status: Counter[str] = field(default_factory=Counter)
    benign: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    issues: Counter[str] = field(default_factory=Counter)
    issue_rules: Counter[str] = field(default_factory=Counter)
    findings: Counter[tuple[str, str]] = field(default_factory=Counter)  # (rule, severity)
    rule_files: defaultdict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    errors: list[dict[str, Any]] = field(default_factory=list)
    reviews_detail: list[dict[str, Any]] = field(default_factory=list)
    lang: defaultdict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    lang_reasons: defaultdict[str, Counter[str]] = field(
        default_factory=lambda: defaultdict(Counter)
    )
    lang_issues: defaultdict[str, Counter[str]] = field(
        default_factory=lambda: defaultdict(Counter)
    )
    lang_rules: defaultdict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    lang_partial: defaultdict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def _excluded(self, path: str) -> bool:
        return bool(self.excludes) and match_any(self.excludes, path)

    def add(self, changeset: Changeset, result: EngineResult, label: str | None = None) -> None:
        self.reviews += 1
        self.verdicts[result.verdict.value] += 1
        coverage = {c.path: c for c in result.coverage}
        language: dict[str, str] = {}
        for change in changeset.files:
            if self._excluded(change.path):
                self.excluded_files += 1
                self.excluded_lines += len(change.added_lines)
                continue
            lang = language.setdefault(change.path, language_of(change))
            stats = self.lang[lang]
            self.files += 1
            stats["files"] += 1
            size = change.new_size if change.new_size is not None else change.old_size
            self.bytes += size or 0
            if change.kind is FileKind.TEXT and (change.new_text or change.old_text) is not None:
                self.text_files += 1
                stats["text_files"] += 1
            self.changed_lines += len(change.added_lines)
            stats["changed_lines"] += len(change.added_lines)
            self.removed_lines += len(change.removed_lines)
            cov = coverage.get(change.path)
            if cov is None:
                continue
            self.status[cov.status.value] += 1
            stats[cov.status.value] += 1
            if cov.benign:
                self.benign += 1
            for reason in cov.reasons:
                self.reasons[f"{cov.status.value}: {_reason_key(reason)}"] += 1
                self.lang_reasons[lang][f"{cov.status.value}: {_reason_key(reason)}"] += 1
            if cov.status.value == "partial":
                entry = {"path": change.path, "reasons": list(cov.reasons)}
                if label is not None:
                    entry["commit"] = label
                self.lang_partial[lang].append(entry)
        for issue in result.issues:
            if issue.path is not None and self._excluded(issue.path):
                continue
            self.issues[issue.kind] += 1
            if issue.path is not None and issue.path in language:
                self.lang_issues[language[issue.path]][issue.kind] += 1
            if issue.rule is not None:
                self.issue_rules[f"{issue.kind} {issue.rule}"] += 1
        errors = 0
        kept = 0
        for finding in result.findings:
            if self._excluded(finding.path):
                self.excluded_findings += 1
                continue
            kept += 1
            self.findings[(finding.rule, finding.severity.value)] += 1
            self.rule_files[finding.rule].add(finding.path)
            lang = language.get(finding.path, "")
            self.lang[lang][finding.severity.value] += 1
            self.lang_rules[lang][f"{finding.rule} {finding.severity.value}"] += 1
            if finding.severity is Severity.ERROR:
                errors += 1
                entry = {
                    "rule": finding.rule,
                    "language": lang,
                    "path": finding.path,
                    "line": finding.line,
                    "side": finding.side.value,
                    "text": masked_text(finding.snippet),
                }
                if label is not None:
                    entry["commit"] = label
                self.errors.append(entry)
        if label is not None:
            self.reviews_detail.append(
                {
                    "commit": label,
                    "files": len(changeset.files),
                    "changed_lines": sum(len(c.added_lines) for c in changeset.files),
                    "verdict": result.verdict.value,
                    "findings": kept,
                    "errors": errors,
                }
            )

    def report(self, corpus: dict[str, Any]) -> dict[str, Any]:
        lines = self.changed_lines
        rules: list[dict[str, Any]] = []
        packs: dict[str, dict[str, Any]] = {}
        for rule in self.registry.all():
            if not self.policy.enabled(rule.meta):
                continue
            by_severity = {
                level: self.findings[(rule.id, level)]
                for level in ("error", "warning", "note")
                if self.findings[(rule.id, level)]
            }
            total = sum(by_severity.values())
            rules.append(
                {
                    "rule": rule.id,
                    "pack": rule.meta.pack,
                    "severity": self.policy.severity(rule.meta).value,
                    "scope": rule.meta.scope.value,
                    "findings": total,
                    "by_severity": by_severity,
                    "files": len(self.rule_files.get(rule.id, ())),
                    "per_kloc": _per_kloc(total, lines),
                }
            )
            pack = packs.setdefault(
                rule.meta.pack,
                {"pack": rule.meta.pack, "rules": 0, "findings": 0, "errors": 0},
            )
            pack["rules"] += 1
            pack["findings"] += total
            pack["errors"] += by_severity.get("error", 0)
        for pack in packs.values():
            pack["per_kloc"] = _per_kloc(pack["findings"], lines)
        files = self.files
        partial = self.status.get("partial", 0)
        skipped = self.status.get("skipped", 0)
        self.errors.sort(key=lambda e: (e["rule"], e["path"], e.get("commit", ""), e["line"] or 0))
        return {
            "report_version": REPORT_VERSION,
            "codeveto_version": __version__,
            "python": platform.python_version(),
            "corpus": corpus,
            "size": {
                "reviews": self.reviews,
                "files": files,
                "text_files": self.text_files,
                "bytes": self.bytes,
                "changed_lines": lines,
                "removed_lines": self.removed_lines,
            },
            "excluded": {
                "patterns": list(self.excludes),
                "files": self.excluded_files,
                "changed_lines": self.excluded_lines,
                "findings": self.excluded_findings,
            },
            "verdicts": dict(sorted(self.verdicts.items())),
            "coverage": {
                "checked": self.status.get("checked", 0),
                "partial": partial,
                "skipped": skipped,
                "benign": self.benign,
                "partial_rate": round(partial / files, 5) if files else 0.0,
                "skipped_rate": round(skipped / files, 5) if files else 0.0,
                "reasons": dict(sorted(self.reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
            },
            "issues": dict(sorted(self.issues.items())),
            "issue_rules": dict(sorted(self.issue_rules.items())),
            "totals": {
                "findings": sum(self.findings.values()),
                "errors": sum(n for (_, s), n in self.findings.items() if s == "error"),
                "warnings": sum(n for (_, s), n in self.findings.items() if s == "warning"),
                "notes": sum(n for (_, s), n in self.findings.items() if s == "note"),
            },
            "packs": [packs[k] for k in sorted(packs)],
            "rules": rules,
            "errors": self.errors,
            "reviews": self.reviews_detail,
            "languages": {lang: self._language_report(lang) for lang in sorted(self.lang)},
        }

    def _language_report(self, lang: str) -> dict[str, Any]:
        stats = self.lang[lang]
        files, lines = stats["files"], stats["changed_lines"]
        found = {level: stats[level] for level in _SEVERITIES}
        partial = sorted(self.lang_partial[lang], key=lambda e: (e["path"], e.get("commit", "")))
        reasons = self.lang_reasons[lang]
        return {
            **{key: stats[key] for key in _LANGUAGE_COUNTS},
            "partial_rate": round(stats["partial"] / files, 5) if files else 0.0,
            "reasons": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
            "findings": found,
            "per_kloc": {level: _per_kloc(n, lines) for level, n in found.items()},
            "issues": dict(sorted(self.lang_issues[lang].items())),
            "rules": dict(sorted(self.lang_rules[lang].items(), key=lambda kv: (-kv[1], kv[0]))),
            "partial_files": partial,
        }


def review_all(
    changesets: Iterable[tuple[str | None, Changeset]],
    registry: Registry,
    policy: Policy,
    excludes: Sequence[str] = (),
) -> Accumulator:
    """Review each changeset with the engine's finding cap lifted, and count."""
    acc = Accumulator(registry, policy, tuple(excludes))
    cap = engine.MAX_FINDINGS
    engine.MAX_FINDINGS = 10**9
    try:
        for label, changeset in changesets:
            result = engine.review(changeset, registry=registry, policy=policy)
            acc.add(changeset, result, label)
    finally:
        engine.MAX_FINDINGS = cap
    return acc


# --- Markdown --------------------------------------------------------------------------


def _code(value: object) -> str:
    return safe.md_code(value, table=True)


def _language_rows(table: dict[str, dict[str, Any]]) -> list[str]:
    """Per-language rows: files, changed lines, partial files and rate, findings per 1k lines."""
    out = [
        "| Language | Files | Changed lines | Partial | Partial rate | Errors "
        "| E / W / N per 1k lines | Engine issues |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for lang, row in sorted(table.items()):
        lines, found = row["changed_lines"], row["findings"]
        rates = " / ".join(f"{_per_kloc(found.get(s, 0), lines):.3f}" for s in _SEVERITIES)
        rate = row["partial"] / row["files"] if row["files"] else 0.0
        out.append(
            f"| {lang or '(none)'} | {row['files']} | {lines} | {row['partial']} | {rate:.2%} "
            f"| {found.get('error', 0)} | {rates} | {sum(row['issues'].values())} |"
        )
    return out


def markdown(report: dict[str, Any], *, error_limit: int = 200) -> str:
    """The summary of one report."""
    corpus, size, cov = report["corpus"], report["size"], report["coverage"]
    out = [
        f"# Precision: {corpus['name']}",
        "",
        f"Mode `{corpus['mode']}`, CodeVeto {report['codeveto_version']}, "
        f"Python {report['python']}.",
        "",
        "| Reviews | Files | Text files | Bytes | Changed lines | Findings | Errors |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {size['reviews']} | {size['files']} | {size['text_files']} | {size['bytes']} "
        f"| {size['changed_lines']} | {report['totals']['findings']} "
        f"| {report['totals']['errors']} |",
        "",
        f"Coverage: {cov['checked']} checked, {cov['partial']} partial "
        f"({cov['partial_rate']:.2%}), {cov['skipped']} skipped ({cov['skipped_rate']:.2%}, "
        f"{cov['benign']} of them benign).",
        "",
    ]
    excluded = report["excluded"]
    if excluded["patterns"]:
        out += [
            f"Excluded ({', '.join(_code(p) for p in excluded['patterns'])}): "
            f"{excluded['files']} files, {excluded['changed_lines']} changed lines, "
            f"{excluded['findings']} findings.",
            "",
        ]
    if cov["reasons"]:
        out += ["| Coverage reason | Files |", "| --- | ---: |"]
        out += [f"| {_code(r)} | {n} |" for r, n in list(cov["reasons"].items())[:20]]
        out.append("")
    if report["issues"]:
        out += ["| Issue | Count |", "| --- | ---: |"]
        out += [f"| {_code(k)} | {n} |" for k, n in report["issue_rules"].items()]
        out += [f"| {_code(k)} | {n} |" for k, n in report["issues"].items()]
        out.append("")
    out += ["## Languages", "", *_language_rows(report["languages"]), ""]
    out += [
        "## Packs",
        "",
        "| Pack | Rules | Findings | Errors | Per 1k lines |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    out += [
        f"| {p['pack']} | {p['rules']} | {p['findings']} | {p['errors']} | {p['per_kloc']:.3f} |"
        for p in report["packs"]
    ]
    fired = [r for r in report["rules"] if r["findings"]]
    out += [
        "",
        "## Rules with findings",
        "",
        "| Rule | Severity | Findings | E / W / N | Files | Per 1k lines |",
        "| --- | --- | ---: | --- | ---: | ---: |",
    ]
    for r in sorted(fired, key=lambda r: (-r["per_kloc"], r["rule"])):
        sev = r["by_severity"]
        split = f"{sev.get('error', 0)} / {sev.get('warning', 0)} / {sev.get('note', 0)}"
        out.append(
            f"| {r['rule']} | {r['severity']} | {r['findings']} | {split} | {r['files']} "
            f"| {r['per_kloc']:.3f} |"
        )
    silent = [r["rule"] for r in report["rules"] if not r["findings"]]
    out += ["", f"{len(silent)} enabled rules had no finding.", ""]
    if report["errors"]:
        shown = report["errors"][:error_limit]
        out += [
            "## Error findings",
            "",
            "| Rule | Path | Line | Text |",
            "| --- | --- | ---: | --- |",
        ]
        for e in shown:
            where = e["path"] if "commit" not in e else f"{e['commit']} {e['path']}"
            out.append(f"| {e['rule']} | {_code(where)} | {e['line'] or ''} | {_code(e['text'])} |")
        if len(report["errors"]) > len(shown):
            out.append(f"\n{len(report['errors']) - len(shown)} more in the JSON report.")
        out.append("")
    return "\n".join(out)


def _merged_languages(reports: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for r in reports:
        for lang, row in r["languages"].items():
            into = merged.setdefault(
                lang,
                {"findings": Counter(), "issues": Counter(), **dict.fromkeys(_LANGUAGE_COUNTS, 0)},
            )
            for key in _LANGUAGE_COUNTS:
                into[key] += row[key]
            into["findings"].update(row["findings"])
            into["issues"].update(row["issues"])
    return merged


def summary(reports: Sequence[dict[str, Any]]) -> str:
    """One table of corpora, one of languages and one of every rule across them."""
    names = [r["corpus"]["name"] for r in reports]
    out = [
        "| Corpus | Mode | Files | Changed lines | Partial | Skipped | Findings | Errors "
        "| Per 1k lines |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    total_lines = 0
    for r in reports:
        size, cov, totals = r["size"], r["coverage"], r["totals"]
        total_lines += size["changed_lines"]
        out.append(
            f"| {r['corpus']['name']} | {r['corpus']['mode']} | {size['files']} "
            f"| {size['changed_lines']} | {cov['partial_rate']:.2%} | {cov['skipped_rate']:.2%} "
            f"| {totals['findings']} | {totals['errors']} "
            f"| {_per_kloc(totals['findings'], size['changed_lines']):.3f} |"
        )
    out += ["", *_language_rows(_merged_languages(reports))]
    packs: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    rules: dict[str, dict[str, Any]] = {}
    for r in reports:
        for p in r["packs"]:
            packs[p["pack"]][0] = p["rules"]
            packs[p["pack"]][1] += p["findings"]
            packs[p["pack"]][2] += p["errors"]
        for rule in r["rules"]:
            row = rules.setdefault(
                rule["rule"], {"severity": rule["severity"], "counts": {}, "total": 0}
            )
            row["counts"][r["corpus"]["name"]] = rule["findings"]
            row["total"] += rule["findings"]
    out += [
        "",
        "| Pack | Rules | Findings | Errors | Per 1k lines |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    out += [
        f"| {name} | {n} | {f} | {e} | {_per_kloc(f, total_lines):.3f} |"
        for name, (n, f, e) in sorted(packs.items())
    ]
    header = "| Rule | Severity | " + " | ".join(names) + " | Per 1k lines |"
    out += ["", header, "| --- | --- | " + " | ".join("---:" for _ in names) + " | ---: |"]
    for rule_id in sorted(rules):
        row = rules[rule_id]
        cells = " | ".join(str(row["counts"].get(n, 0)) for n in names)
        out.append(
            f"| {rule_id} | {row['severity']} | {cells} "
            f"| {_per_kloc(row['total'], total_lines):.3f} |"
        )
    out.append("")
    return "\n".join(out)


# --- CLI -------------------------------------------------------------------------------


def _sample(value: str) -> tuple[int, int]:
    keep, _, of = value.partition("/")
    if not (keep.isdigit() and of.isdigit()) or not 0 < int(keep) <= int(of):
        raise argparse.ArgumentTypeError("--sample takes K/N with 0 < K <= N")
    return int(keep), int(of)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="precision.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    added = sub.add_parser("added", help="review every file of a tree as added")
    added.add_argument("root", type=Path)
    added.add_argument("--go-latest", action="store_true", help="newest module@version only")
    added.add_argument("--sample", type=_sample, metavar="K/N", help="keep K of N files by hash")
    history = sub.add_parser("history", help="review the last commits of a Git repository")
    history.add_argument("repo")
    history.add_argument("--commits", type=int, default=150)
    history.add_argument("--rev", default="HEAD")
    for command in (added, history):
        command.add_argument("--name", required=True, help="corpus name (output file stem)")
        command.add_argument("--exclude", action="append", default=[], metavar="GLOB")
        command.add_argument("--out-dir", type=Path, default=Path("precision-out"))
        command.add_argument("--label", help="corpus description for the report")
    summ = sub.add_parser("summary", help="merge JSON reports into one Markdown table")
    summ.add_argument("reports", nargs="+", type=Path)
    summ.add_argument("--output", type=Path)
    return parser


def _write(out_dir: Path, name: str, report: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    (out_dir / f"{name}.json").write_text(data, encoding="utf-8")
    (out_dir / f"{name}.md").write_text(markdown(report), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "summary":
        reports = [json.loads(p.read_text("utf-8")) for p in args.reports]
        text = summary(reports)
        if args.output is not None:
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0
    registry = load_rules()
    policy = default_policy(registry)
    for pattern in args.exclude:
        compile_glob(pattern)  # reject a bad pattern before the run
    if args.command == "added":
        root = args.root.resolve()
        if not root.is_dir():
            print(f"precision.py: {root} is not a directory", file=sys.stderr)
            return 2
        corpus = {
            "name": args.name,
            "mode": "added",
            "root": str(args.root),
            "label": args.label,
            "go_latest": args.go_latest,
            "sample": f"{args.sample[0]}/{args.sample[1]}" if args.sample else None,
        }
        batches = added_batches(root, args.exclude, go_latest=args.go_latest, sample=args.sample)
        acc = review_all(((None, cs) for cs in batches), registry, policy)
    else:
        commits = first_parent_commits(args.repo, args.commits, args.rev)
        corpus = {
            "name": args.name,
            "mode": "history",
            "root": args.repo,
            "label": args.label,
            "commits": len(commits),
            "first": commits[-1].oid if commits else None,
            "last": commits[0].oid if commits else None,
        }
        changesets = ((c.oid[:12], cs) for c, cs in history_changesets(args.repo, commits))
        acc = review_all(changesets, registry, policy, args.exclude)
    report = acc.report(corpus)
    _write(args.out_dir, args.name, report)
    totals = report["totals"]
    print(
        f"{args.name}: {report['size']['files']} files, {report['size']['changed_lines']} "
        f"changed lines, {totals['findings']} findings ({totals['errors']} errors)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
