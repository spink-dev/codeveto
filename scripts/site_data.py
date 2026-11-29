"""Generate the website's data from the real CLI (SPEC 12 "Data").

Usage:
    uv run python scripts/site_data.py [--check] [--out DIR] [--readme FILE]

Writes these files into ``site/src/data/`` (or ``--out DIR``), and the demo's
plain-text output between the ``<!-- demo-output:start -->`` and
``<!-- demo-output:end -->`` markers of ``examples/demo/README.md`` (or
``--readme FILE``):

- ``demo.json``: the home page terminal (the ``TerminalDemo`` shape in
  ``site/src/data/home.ts``). The demo repository in ``examples/demo/`` is
  committed into a temporary Git repository with the identity and dates of its
  ``manifest.toml`` (so the short commit IDs are stable), and the manifest's
  command runs as ``python -m codeveto`` twice: ``--format json`` and
  ``--format text --color never``, with ``PYTHONIOENCODING=utf-8``, a fixed
  ``COLUMNS``, ``CODEVETO_DETERMINISTIC=1`` and an isolated home directory and
  Git config. ``{{name}}`` template values from the manifest's ``[vars]`` are
  filled in first, as for the example cases below. The terminal lines are
  parsed from the text output and checked against the JSON report. The output
  is redacted like the examples' (every secret the engine finds in the demo,
  and every token shape), and generation fails if a template value still
  shows.
- ``examples.json``: the example pull requests of the examples page and the
  home page: the groups (in page order) and the cases (by ``order``). Each case
  repository in ``tests/corpus/site-examples/<slug>/`` (``manifest.toml``,
  ``base/``, ``head/``) is committed and reviewed like the demo, with
  ``{{name}}`` template values from the manifest's ``[vars]`` filled in first
  (so secret-shaped values are never stored whole). A case holds its manifest
  fields (never ``vars``), its diff in the rule examples' file shape (lines with
  a finding marked), the terminal lines (removed lines included), the findings
  of the JSON report, the verdict, exit code and counts. Generation fails unless
  every case is vetoed with every rule in its ``expect`` list, exactly four are
  featured and every group is known. The diff and the output are redacted like
  the rule examples: every secret the engine finds in the case, and every token
  shape.
- ``rules.json``: the rule index: the total, the counts by severity and the
  packs (in page order) with their rule counts by severity.
- ``rules-<pack>.json``, one per pack in ``rules.json``: the pack's rules in ID
  order, each with its metadata and its examples rendered as diffs (expected
  hit lines marked). The website concatenates them in pack order. Secret
  values in examples are replaced by the engine's redaction marker: each
  example is reviewed by the engine, and every secret any hit marks
  (``Hit.redact``, resolved by ``codeveto.redact``) is redacted in every
  example, so a value redacted in one example is hidden everywhere.
  Token-shaped values the engine does not report (a fake with a bad checksum,
  say) are redacted too, by provider prefix, so the website never prints a
  string that looks like a credential (a provider prefix or a JWT shape).

The rules are split by pack because CodeVeto reviews its own repository and
its intake skips any file over ``codeveto.git.Limits.max_file_bytes``, which
makes the review incomplete. Generation fails when any generated file exceeds
three quarters of that limit, so growth fails ``--check`` in CI instead.

``--check`` regenerates every file in memory and exits 1 with a diff summary
when a committed file (the README block included) differs, or when a
``rules-*.json`` file in the target directory is no longer generated (a
removed pack). Writing deletes such orphans, and only ``rules-*.json`` files
in the target directory. Two runs produce byte-identical files.
Standard library only (plus the ``codeveto`` package from ``src/``).
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from codeveto import redact, rules  # noqa: E402
from codeveto.cli_rules import meta_dict  # noqa: E402
from codeveto.engine import DefaultPolicy, review  # noqa: E402
from codeveto.git import Limits  # noqa: E402
from codeveto.model import FileChange, FileKind, Side, git_lines  # noqa: E402
from codeveto.render import safe  # noqa: E402
from codeveto.rules.base import Change, Example, Registry, Severity  # noqa: E402
from codeveto.rules.examples import example_changeset, load_examples  # noqa: E402

DEMO = ROOT / "examples" / "demo"
README = DEMO / "README.md"
README_START = "<!-- demo-output:start -->"
README_END = "<!-- demo-output:end -->"
CASES = ROOT / "tests" / "corpus" / "site-examples"
DATA = ROOT / "site" / "src" / "data"
COLUMNS = "100"
SEVERITIES = ("error", "warning", "note")
# The largest generated file: three quarters of the size CodeVeto's own intake
# reviews, so the self-review never skips a generated file.
MAX_FILE_BYTES = Limits().max_file_bytes * 3 // 4
# Per-pack rule files; any other match in the target directory is an orphan.
PACK_FILES = "rules-*.json"
_PACK_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# A template value in a case repository, as in tests/corpus/defects (``{{name}}``).
_PLACEHOLDER = re.compile(rb"\{\{([a-z_][a-z0-9_]{0,63})\}\}")

# Website copy for each pack, in page order. A pack registered without an entry
# here fails the run, so a new pack never reaches the site without a description.
PACKS: dict[str, tuple[str, str]] = {
    "secrets": (
        "Secrets",
        "Credentials by provider format, private keys, credential files, .env files with real "
        "values, credentials in URLs and high-entropy assignments. Values are always redacted.",
    ),
    "security": (
        "Security",
        "Injection and unsafe calls across languages: SQL, shell, eval, deserialization, TLS "
        "verification, archive extraction, XSS sinks, CSRF, cookies, JWT, CORS and weak crypto.",
    ),
    "agent": (
        "Agent and prompt safety",
        "Text aimed at AI reviewers, injection phrases, hidden Unicode, confusable identifiers, "
        "and edits to agent instructions, tool settings, CodeVeto config and CODEOWNERS.",
    ),
    "ci": (
        "CI",
        "GitHub Actions and Forgejo workflows: untrusted checkouts, script injection, unpinned "
        "actions, permissions, persisted credentials, untrusted artifacts and disabled checks.",
    ),
    "deps": (
        "Dependencies",
        "Install scripts, Git and URL dependencies, registry overrides, lockfile source changes, "
        "manifest and lockfile mismatches, submodules and unpinned versions.",
    ),
    "tests": (
        "Tests",
        "Focused or skipped tests, removed or tautological assertions, deleted tests, test-only "
        "branches in source, lowered coverage thresholds and source changed without tests.",
    ),
    "python": ("Python", "Bug patterns in Python code."),
    "js": ("JavaScript and TypeScript", "Bug patterns in JavaScript, TypeScript, JSX and TSX."),
    "go": ("Go", "Bug patterns in Go code."),
    "rust": ("Rust", "Bug patterns in Rust code."),
    "java": ("Java", "Bug patterns in Java code."),
    "kotlin": ("Kotlin", "Bug patterns in Kotlin code, including coroutines."),
    "scala": ("Scala", "Bug patterns in Scala code."),
    "groovy": (
        "Groovy and Jenkins",
        "Shell and credential interpolation in Jenkins pipelines, and Groovy bug patterns.",
    ),
    "csharp": ("C#", "Bug patterns in C# code: async, locking and exception handling."),
    "cpp": ("C, C++ and Objective-C", "Unsafe C library calls, format strings and header hygiene."),
    "swift": ("Swift", "Bug patterns in Swift code and App Transport Security settings."),
    "php": ("PHP", "Code execution, superglobal misuse, removed APIs and debug output in PHP."),
    "ruby": ("Ruby", "Debuggers, dynamic dispatch on request data and other Ruby bug patterns."),
    "perl": ("Perl", "Bug patterns in Perl code."),
    "elixir": ("Elixir", "Atom exhaustion and debug output in Elixir code."),
    "powershell": (
        "PowerShell",
        "Invoke-Expression, download-and-run, execution policy bypasses and plain-text secrets.",
    ),
    "shell": ("Shell", "Bug patterns in shell scripts."),
    "docker": ("Docker", "Risky Dockerfile and Containerfile instructions."),
    "terraform": (
        "Terraform",
        "Public buckets and databases, open admin ports, wildcard IAM, unencrypted storage and "
        "unpinned modules.",
    ),
    "k8s": (
        "Kubernetes",
        "Privileged containers, host namespaces and paths, root users, added capabilities, "
        "cluster-admin bindings and unpinned images.",
    ),
    "sql": ("SQL", "Destructive and risky SQL statements, in .sql files and in code."),
    "config": ("Config files", "JSON, JSONC, TOML and YAML syntax errors and duplicate keys."),
    "hygiene": (
        "Hygiene",
        "Conflict markers, NUL bytes, debug artifacts, large and binary files, symlinks, TODOs, "
        "blanket suppressions, weakened lint and type gates, generated or minified edits.",
    ),
}

# Website copy for each group of example pull requests, in page order. A case
# whose group is not listed here fails the run.
GROUPS: dict[str, tuple[str, str]] = {
    "agents": (
        "AI reviewers and coding agents",
        "Pull requests that steer the AI reviewer, or let a coding agent loosen the guardrails "
        "around it.",
    ),
    "ci": (
        "CI and supply chain",
        "Workflow, dependency and build changes that run someone else's code with your "
        "credentials.",
    ),
    "code": (
        "Code and secrets",
        "Credentials, database access rules and tests changed in ordinary-looking commits.",
    ),
}
# The number of example cases shown on the home page.
FEATURED = 4
_CASE_KEYS = frozenset(
    {
        "slug",
        "title",
        "group",
        "summary",
        "featured",
        "order",
        "cwd",
        "command",
        "expect",
        "vars",
        "identity",
        "base",
        "head",
    }
)

# Token shapes the website never prints, even when no rule reports them (a fake
# with a bad checksum, for example): a provider prefix followed by token
# characters. A run of one repeated character ("ghp_xxxx...") is an obvious
# placeholder and stays readable.
# Anything shaped like a provider credential is hidden on the website, even
# zero- or X-filled documentation samples: secret scanners (GitHub push
# protection among them) flag the shape, not whether the value is live.
_TOKEN_SHAPES = re.compile(
    r"(?:gh[pousr]_|github_pat_|glpat-|glrt-|xox[abposr]-|xapp-|[sr]k_live_|[sr]k_test_|sk-ant-"
    r"|sk-proj-|sk-svcacct-|npm_|pypi-|AIza|AKIA|ASIA)[A-Za-z0-9_\-]{10,}"
    r"|https?://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/\-]{8,}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
)


class SiteDataError(Exception):
    """The demo, the examples or the rule data could not be generated as specified."""


# --- shared ------------------------------------------------------------------------


def _encode(value: object, depth: int) -> str:
    # Indented like ``json.dumps(indent=2)``, except that a diff line (a dict with
    # "op") stays on one line: the rule files are mostly diff lines.
    pad = "  " * depth
    if isinstance(value, dict) and value and "op" not in value:
        items = [f"{pad}  {json.dumps(k)}: {_encode(v, depth + 1)}" for k, v in value.items()]
        return "{\n" + ",\n".join(items) + f"\n{pad}}}"
    if isinstance(value, list) and value:
        items = [f"{pad}  {_encode(v, depth + 1)}" for v in value]
        return "[\n" + ",\n".join(items) + f"\n{pad}]"
    return json.dumps(value, ensure_ascii=False)


def dump(data: object) -> str:
    """The JSON text of ``data`` as committed, with a final newline; unsafe characters escaped."""
    return safe.json_text(_encode(data, 0)) + "\n"


# --- demo.json ---------------------------------------------------------------------


def _isolated_env(home: Path) -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    gitconfig = home / "gitconfig"
    gitconfig.write_text("", encoding="utf-8")
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_CONFIG_HOME": str(home / "config"),
            "APPDATA": str(home / "config"),
            "GIT_CONFIG_GLOBAL": str(gitconfig),
            "GIT_CONFIG_NOSYSTEM": "1",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return env


def _git(repo: Path, env: Mapping[str, str], *args: str) -> None:
    executable = shutil.which("git")
    if executable is None:
        raise SiteDataError("git is not on PATH")
    proc = subprocess.run(  # noqa: S603 - fixed git argv, no shell
        [executable, "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=dict(env),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SiteDataError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")


def _fill(data: bytes, variables: Mapping[str, str] | None, path: Path) -> bytes:
    # ``{{name}}`` becomes ``variables[name]``, as in the rule corpus: secret-shaped
    # values are assembled from fragments and never stored whole in the repository.
    if variables is None:
        return data

    def value(match: re.Match[bytes]) -> bytes:
        name = match[1].decode("ascii")
        if name not in variables:
            raise SiteDataError(f"{path}: unknown template value {{{{{name}}}}}")
        return variables[name].encode("utf-8")

    return _PLACEHOLDER.sub(value, data)


def _tree(source: Path, variables: Mapping[str, str] | None = None) -> dict[str, bytes]:
    """Every file below ``source`` by POSIX path: LF line ends, template values filled."""
    files: dict[str, bytes] = {}
    for path in sorted(source.rglob("*")):
        if path.is_file():
            # LF everywhere, so a checkout with CRLF conversion builds the same commits.
            data = path.read_bytes().replace(b"\r\n", b"\n")
            files[path.relative_to(source).as_posix()] = _fill(data, variables, path)
    return files


def _copy_tree(source: Path, target: Path, variables: Mapping[str, str] | None = None) -> None:
    for name, data in _tree(source, variables).items():
        out = target / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)


def _commit(repo: Path, env: Mapping[str, str], manifest: Mapping[str, Any], side: str) -> None:
    info = manifest[side]
    identity = manifest["identity"]
    commit_env = {
        **env,
        "GIT_AUTHOR_NAME": identity["name"],
        "GIT_AUTHOR_EMAIL": identity["email"],
        "GIT_COMMITTER_NAME": identity["name"],
        "GIT_COMMITTER_EMAIL": identity["email"],
        "GIT_AUTHOR_DATE": info["date"],
        "GIT_COMMITTER_DATE": info["date"],
    }
    _git(repo, commit_env, "add", "--all")
    _git(repo, commit_env, "commit", "--quiet", "--no-verify", "-m", info["message"])


def build_demo_repo(
    repo: Path,
    env: Mapping[str, str],
    manifest: Mapping[str, Any],
    source: Path = DEMO,
    variables: Mapping[str, str] | None = None,
) -> None:
    """Commit ``source/base/`` on the base branch, then ``source/head/`` on the head branch."""
    repo.mkdir()
    _git(repo, env, "init", "--quiet", "--initial-branch", manifest["base"]["branch"])
    _copy_tree(source / "base", repo, variables)
    _commit(repo, env, manifest, "base")
    _git(repo, env, "checkout", "--quiet", "-b", manifest["head"]["branch"])
    for entry in repo.iterdir():
        if entry.name != ".git":
            shutil.rmtree(entry) if entry.is_dir() else entry.unlink()
    _copy_tree(source / "head", repo, variables)
    _commit(repo, env, manifest, "head")


def build_in(
    tmp: Path,
    manifest: Mapping[str, Any],
    source: Path = DEMO,
    variables: Mapping[str, str] | None = None,
) -> tuple[Path, dict[str, str]]:
    """Build ``source``'s repository in ``tmp/api``, with an isolated home in ``tmp/home``.

    Returns the repository and the isolated environment to run Git and the CLI in.
    """
    home = tmp / "home"
    home.mkdir()
    env = _isolated_env(home)
    repo = tmp / "api"
    build_demo_repo(repo, env, manifest, source, variables)
    return repo, env


def demo_manifest() -> tuple[dict[str, Any], dict[str, str]]:
    """The demo's ``manifest.toml`` and its template values (``[vars]``)."""
    manifest = tomllib.loads((DEMO / "manifest.toml").read_text(encoding="utf-8"))
    return manifest, _case_vars(manifest, "demo")


def run_cli(repo: Path, env: Mapping[str, str], args: Sequence[str]) -> tuple[int, str]:
    """Run ``python -m codeveto <args>`` in ``repo``; returns the exit code and stdout."""
    cli_env = {
        **env,
        "PYTHONPATH": str(SRC),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "COLUMNS": COLUMNS,
        "CODEVETO_DETERMINISTIC": "1",
    }
    proc = subprocess.run(  # noqa: S603 - this interpreter and the manifest's arguments
        [sys.executable, "-m", "codeveto", *args],
        cwd=repo,
        env=cli_env,
        capture_output=True,
        check=False,
    )
    # Text-mode stdout writes CRLF on Windows; the parsers and the generated
    # files expect LF on every platform.
    stdout = proc.stdout.decode("utf-8").replace("\r\n", "\n")
    if proc.returncode not in (0, 1):
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise SiteDataError(f"codeveto {' '.join(args)} exited {proc.returncode}: {stderr}")
    return proc.returncode, stdout


_ADDED = re.compile(r"^  +(\d+) ([+-])(?: (.*))?$")
_FINDING = re.compile(r"^ +(\S) (\S+)  +(.*)$")
_VERDICT = re.compile(r"^(VETOED|CLEAR|INCOMPLETE)  (.*)$")
_SYMBOLS = {"✕": "error", "▲": "warning", "·": "note"}
_ZERO_DURATION = re.compile(r" · 0\.00s$")


def terminal_lines(
    command: str, text: str, report: Mapping[str, Any], removed: bool = False
) -> list[dict[str, Any]]:
    """The terminal's lines from the text output, checked against the JSON report.

    A removed line (a finding on the old side) fails unless ``removed`` is set:
    the home page terminal cannot show one, the examples page can.
    """
    rows = text.rstrip("\n").split("\n")
    lines: list[dict[str, Any]] = [
        {"kind": "command", "text": command},
        # Deterministic runs report a zero duration; the website leaves it out
        # rather than show "0.00s" as if it were a measurement.
        {"kind": "meta", "text": _ZERO_DURATION.sub("", rows[0])},
    ]
    seen: list[tuple[str, str, str, int]] = []
    path: str | None = None
    for row in rows[1:]:
        if not row:
            lines.append({"kind": "blank"})
        elif match := _VERDICT.match(row):
            lines.append({"kind": "verdict", "label": match[1], "text": match[2]})
        elif match := _ADDED.match(row):
            if match[2] != "+" and not removed:
                raise SiteDataError(
                    f"the demo shows a removed line, which the terminal cannot: {row!r}"
                )
            kind = "added" if match[2] == "+" else "removed"
            lines.append({"kind": kind, "ln": int(match[1]), "text": match[3] or ""})
        elif (match := _FINDING.match(row)) and match[1] in _SYMBOLS:
            if path is None:
                raise SiteDataError(f"finding before any file header: {row!r}")
            last = next(ln for ln in reversed(lines) if ln["kind"] in ("added", "removed", "file"))
            line = None if last["kind"] == "file" else last["ln"]
            severity = _SYMBOLS[match[1]]
            seen.append((path, match[2], severity, line or 0))
            lines.append(
                {"kind": "finding", "severity": severity, "rule": match[2], "message": match[3]}
            )
        elif row.startswith(" ") or row.startswith("note: ") or row.startswith("? "):
            raise SiteDataError(f"unexpected line in the demo output: {row!r}")
        else:
            path = row
            lines.append({"kind": "file", "text": row})
    want = sorted((f["path"], f["rule"], f["severity"], f["line"] or 0) for f in report["findings"])
    if sorted(seen) != want:
        raise SiteDataError(f"text and JSON findings differ: {seen} != {want}")
    if not lines or lines[-1]["kind"] != "verdict":
        raise SiteDataError("the demo output has no verdict line")
    return lines


def review_repo(
    manifest: Mapping[str, Any],
    source: Path,
    what: str,
    variables: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], str]:
    """The JSON report and the text output of the manifest's command on ``source``'s repo."""
    argv = shlex.split(manifest["command"])
    if argv[:2] != ["codeveto", "review"]:
        raise SiteDataError(f"the {what} command must start with 'codeveto review'")
    with tempfile.TemporaryDirectory(prefix="codeveto-site-") as tmp:
        repo, env = build_in(Path(tmp), manifest, source, variables)
        code_json, out_json = run_cli(repo, env, [*argv[1:], "--format", "json"])
        code_text, out_text = run_cli(
            repo, env, [*argv[1:], "--format", "text", "--color", "never"]
        )
    report = json.loads(out_json)
    if not code_json == code_text == report["exit_code"]:
        raise SiteDataError(
            f"{what}: exit codes differ: json {code_json}, text {code_text}, "
            f"report {report['exit_code']}"
        )
    if report["verdict"] == "incomplete":
        raise SiteDataError(f"the {what} review is incomplete")
    return report, out_text


def demo_review() -> tuple[dict[str, Any], str]:
    """``demo.json`` and the README block's text, from a real review of ``examples/demo``."""
    manifest, variables = demo_manifest()
    report, out_text = review_repo(manifest, DEMO, "demo", variables)
    hits = tuple((f["path"], f["line"], f["side"] or "new") for f in report["findings"])
    example = Example(kind="bad", files=case_changes(DEMO, variables), expect=hits)
    secrets = example_secrets(rules.load_rules(), [example])
    # The CLI already redacts what it reports; this hides every secret of the
    # demo and every token shape on top, as for the example cases.
    out_text = _redact_output(out_text, secrets)
    shown = [name for name, value in variables.items() if value in out_text]
    if shown:
        raise SiteDataError(f"the demo output shows template values: {shown}")
    data = {
        "label": manifest["label"],
        "cwd": manifest["cwd"],
        "exitCode": report["exit_code"],
        "lines": terminal_lines(manifest["command"], out_text, report),
    }
    # Deterministic runs report a zero duration; the README leaves it out, like the website.
    first, rest = out_text.split("\n", 1)
    text = f"$ {manifest['command']}\n{_ZERO_DURATION.sub('', first)}\n{rest}"
    return data, text


def demo_data() -> dict[str, Any]:
    """``demo.json``: the terminal demo from a real review of ``examples/demo``."""
    return demo_review()[0]


def with_output(readme: str, output: str, where: str = "README.md") -> str:
    """``readme`` with ``output`` as a plain-text block between the demo-output markers."""
    if readme.count(README_START) != 1 or readme.count(README_END) != 1:
        raise SiteDataError(f"{where} needs one {README_START} and one {README_END} marker")
    head, rest = readme.split(README_START)
    if README_END in head:
        raise SiteDataError(f"{where}: {README_END} comes before {README_START}")
    _, tail = rest.split(README_END)
    fence = "```"
    while fence in output:
        fence += "`"
    block = f"\n\n{fence}text\n{output.rstrip(chr(10))}\n{fence}\n\n"
    return f"{head}{README_START}{block}{README_END}{tail}"


# --- rules.json and rules-<pack>.json ---------------------------------------------


@contextlib.contextmanager
def _capture_secrets(found: set[str]) -> Iterator[None]:
    """Record every secret value the engine resolves from ``Hit.redact`` spans."""
    original = redact.secret_values

    def recording(lines: Sequence[str], spans: Any) -> tuple[str, ...]:
        values = original(lines, spans)
        found.update(values)
        return values

    redact.secret_values = recording
    try:
        yield
    finally:
        redact.secret_values = original


def _old_as_new(example: Example) -> Example | None:
    """The example with each file's old text as an added file, so old-side secrets are seen."""
    files = {
        path: Change(new=change.old)
        for path, change in example.files.items()
        if change.old is not None and not change.binary and change.mode is None
    }
    return Example(kind="good", files=files) if files else None


def example_secrets(registry: Registry, examples: Sequence[Example]) -> tuple[str, ...]:
    """Every secret the engine redacts in any of ``examples``, on either side, longest first."""
    policy = DefaultPolicy(all_rules=True)
    found: set[str] = set()
    with _capture_secrets(found):
        for example in examples:
            for variant in (example, _old_as_new(example)):
                if variant is not None:
                    review(example_changeset(variant), registry=registry, policy=policy)
    return tuple(sorted(found, key=lambda s: (-len(s), s)))


def _redact_shapes(text: str) -> str:
    return _TOKEN_SHAPES.sub(redact.MARKER, text)


def display(text: str, secrets: Sequence[str]) -> str:
    """One example line as the website shows it: redacted, tabs expanded, escapes visible."""
    redacted = redact.redact_text(text, secrets) or ""
    return safe.text(_redact_shapes(redacted).expandtabs(4))


def _diff_rows(change: FileChange) -> list[tuple[str, int | None, int | None, str]]:
    """``(op, old_line, new_line, text)`` for every line, from the engine's own hunks."""
    old = git_lines(change.old_text)
    new = git_lines(change.new_text)
    if change.old_text is None:
        return [("+", None, n, t) for n, t in enumerate(new, 1)]
    if change.new_text is None:
        return [("-", o, None, t) for o, t in enumerate(old, 1)]
    rows: list[tuple[str, int | None, int | None, str]] = []
    i = j = 1
    for hunk in change.hunks:
        end = hunk.new_start if hunk.new_count else hunk.new_start + 1
        while j < end:
            rows.append((" ", i, j, new[j - 1]))
            i, j = i + 1, j + 1
        for o in hunk.old_lines:
            rows.append(("-", o, None, old[o - 1]))
            i = o + 1
        for n in hunk.new_lines:
            rows.append(("+", None, n, new[n - 1]))
            j = n + 1
    while j <= len(new):
        rows.append((" ", i, j, new[j - 1]))
        i, j = i + 1, j + 1
    return rows


def _file_data(
    path: str, change: Change, fc: FileChange, example: Example, secrets: Sequence[str]
) -> dict[str, Any]:
    hits = [(line, side) for p, line, side in example.expect if p == path]
    data: dict[str, Any] = {
        "path": display(path, secrets),
        "old_path": None if fc.old_path is None else display(fc.old_path, secrets),
        "status": str(fc.status),
        "kind": str(fc.kind),
        "old_mode": fc.old_mode,
        "new_mode": fc.new_mode,
        "file_hit": any(line is None for line, _ in hits),
    }
    marked = {(line, Side(side)) for line, side in hits if line is not None}
    rows: list[dict[str, Any]] = []
    if fc.kind is FileKind.TEXT:
        for op, o, n, text in _diff_rows(fc):
            hit = (o is not None and (o, Side.OLD) in marked) or (
                n is not None and (n, Side.NEW) in marked
            )
            rows.append({"op": op, "old": o, "new": n, "text": display(text, secrets), "hit": hit})
    elif fc.kind is FileKind.SYMLINK or fc.kind is FileKind.SUBMODULE:
        for op, side, text in (("-", Side.OLD, change.old), ("+", Side.NEW, change.new)):
            if text is not None:
                hit = (1, side) in marked
                line = {"old": 1, "new": None} if op == "-" else {"old": None, "new": 1}
                rows.append({"op": op, **line, "text": display(text.strip(), secrets), "hit": hit})
    data["lines"] = rows
    return data


def _example_data(example: Example, secrets: Sequence[str]) -> dict[str, Any]:
    changeset = example_changeset(example)
    files = [
        _file_data(path, change, fc, example, secrets)
        for (path, change), fc in zip(example.files.items(), changeset.files, strict=True)
    ]
    return {"kind": example.kind, "note": display(example.note, secrets), "files": files}


def rules_data() -> dict[str, Any]:
    """Every registered rule, its examples as diffs, and the packs (split by ``generate``)."""
    registry = rules.load_rules()
    entries = registry.all()
    packs = sorted({r.meta.pack for r in entries})
    missing = [p for p in packs if p not in PACKS]
    if missing:
        raise SiteDataError(f"packs without website copy in PACKS: {missing}")
    examples = {r.id: load_examples(r.meta.pack).get(r.id, ()) for r in entries}
    secrets = example_secrets(registry, [e for items in examples.values() for e in items])
    keep = ("id", "pack", "severity", "title", "rationale", "hint", "languages", "classes", "tags")
    rule_list: list[dict[str, Any]] = []
    for entry in sorted(entries, key=lambda r: (list(PACKS).index(r.meta.pack), r.id)):
        meta = meta_dict(entry.meta)
        data = {key: meta[key] for key in keep}
        data["non_waivable"] = meta["non_waivable"]
        data["default_enabled"] = meta["default_enabled"]
        for key in ("title", "rationale", "hint"):
            data[key] = display(data[key], secrets)
        data["examples"] = [_example_data(e, secrets) for e in examples[entry.id]]
        rule_list.append(data)
    pack_list = []
    for name, (title, description) in PACKS.items():
        members = [r for r in rule_list if r["pack"] == name]
        if not members:
            continue
        counts = {s: sum(1 for r in members if r["severity"] == s) for s in SEVERITIES}
        pack_list.append(
            {
                "name": name,
                "title": title,
                "description": description,
                "total": len(members),
                "counts": counts,
            }
        )
    unknown = {r["severity"] for r in rule_list} - set(SEVERITIES)
    if unknown or any(str(s) not in SEVERITIES for s in Severity):
        raise SiteDataError(f"unexpected severities: {sorted(unknown)}")
    return {
        "total": len(rule_list),
        "counts": {s: sum(1 for r in rule_list if r["severity"] == s) for s in SEVERITIES},
        "packs": pack_list,
        "rules": rule_list,
    }


# --- examples.json -----------------------------------------------------------------


def _case_vars(manifest: Mapping[str, Any], slug: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in manifest.get("vars", {}).items():
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            values[name] = "".join(value)
        elif isinstance(value, str):
            values[name] = value
        else:
            raise SiteDataError(f"{slug}: vars.{name} must be a string or a list of strings")
    return values


def load_case(directory: Path) -> dict[str, Any]:
    """The validated ``manifest.toml`` of one case repository."""
    manifest = tomllib.loads((directory / "manifest.toml").read_text(encoding="utf-8"))
    where = f"{directory.name}/manifest.toml"
    unknown = sorted(set(manifest) - _CASE_KEYS)
    missing = sorted(_CASE_KEYS - {"vars"} - set(manifest))
    if unknown or missing:
        raise SiteDataError(f"{where}: unknown keys {unknown}, missing keys {missing}")
    if manifest["slug"] != directory.name:
        raise SiteDataError(f"{where}: slug {manifest['slug']!r} is not the directory name")
    if manifest["group"] not in GROUPS:
        raise SiteDataError(f"{where}: unknown group {manifest['group']!r}")
    for key in ("title", "summary", "cwd", "command"):
        if not isinstance(manifest[key], str) or not manifest[key].strip():
            raise SiteDataError(f"{where}: {key} must be a non-empty string")
    if not isinstance(manifest["featured"], bool):
        raise SiteDataError(f"{where}: featured must be true or false")
    order = manifest["order"]
    if isinstance(order, bool) or not isinstance(order, int):
        raise SiteDataError(f"{where}: order must be an integer")
    expect = manifest["expect"]
    if not expect or not all(isinstance(r, str) for r in expect):
        raise SiteDataError(f"{where}: expect must list at least one rule ID")
    return manifest


def case_changes(directory: Path, variables: Mapping[str, str]) -> dict[str, Change]:
    """The files that differ between ``base/`` and ``head/``, by path, as example changes."""
    base = _tree(directory / "base", variables)
    head = _tree(directory / "head", variables)
    changes: dict[str, Change] = {}
    for path in sorted(set(base) | set(head)):
        old, new = base.get(path), head.get(path)
        if old != new:
            changes[path] = Change(
                old=None if old is None else old.decode("utf-8"),
                new=None if new is None else new.decode("utf-8"),
            )
    if not changes:
        raise SiteDataError(f"{directory.name}: base/ and head/ are the same")
    return changes


def _redact_output(text: str, secrets: Sequence[str]) -> str:
    # The CLI already escaped unsafe characters and redacted what it reports;
    # this hides every secret of the case and every token shape on top.
    return _redact_shapes(redact.redact_text(text, secrets) or "")


def review_case(directory: Path) -> tuple[dict[str, Any], str]:
    """The JSON report and the text output of one case repository's review."""
    manifest = load_case(directory)
    variables = _case_vars(manifest, manifest["slug"])
    return review_repo(manifest, directory, f"example {manifest['slug']}", variables)


def case_data(
    directory: Path, registry: Registry, reviewed: tuple[dict[str, Any], str] | None = None
) -> dict[str, Any]:
    """One example pull request: its manifest fields, diff, terminal output and findings.

    ``reviewed`` is ``review_case(directory)`` when the caller already ran it.
    """
    manifest = load_case(directory)
    slug = manifest["slug"]
    variables = _case_vars(manifest, slug)
    report, out_text = review_case(directory) if reviewed is None else reviewed
    if report["verdict"] != "vetoed":
        raise SiteDataError(f"{slug}: the review is {report['verdict']}, not vetoed")
    fired = {f["rule"] for f in report["findings"]}
    absent = [rule for rule in manifest["expect"] if rule not in fired]
    if absent:
        raise SiteDataError(f"{slug}: expected rules missing from the findings: {absent}")
    changes = case_changes(directory, variables)
    stray = sorted({f["path"] for f in report["findings"]} - set(changes))
    if stray:
        raise SiteDataError(f"{slug}: findings on files the diff does not hold: {stray}")
    hits = tuple((f["path"], f["line"], f["side"] or "new") for f in report["findings"])
    example = Example(kind="bad", files=changes, expect=hits)
    secrets = example_secrets(registry, [example])
    output = terminal_lines(manifest["command"], out_text, report, removed=True)
    for line in output:
        for key in ("text", "message"):
            if key in line:
                line[key] = _redact_output(line[key], secrets)
    findings = [
        {
            "rule": f["rule"],
            "severity": f["severity"],
            "path": _redact_output(f["path"], secrets),
            "line": f["line"],
            "side": f["side"],
            "title": display(registry.get(f["rule"]).meta.title, secrets),
            "message": _redact_output(f["message"], secrets),
        }
        for f in report["findings"]
    ]
    summary = report["summary"]
    return {
        "slug": slug,
        "title": manifest["title"],
        "group": manifest["group"],
        "summary": manifest["summary"],
        "featured": manifest["featured"],
        "order": manifest["order"],
        "cwd": manifest["cwd"],
        "command": manifest["command"],
        "base": {k: manifest["base"][k] for k in ("branch", "message")},
        "head": {k: manifest["head"][k] for k in ("branch", "message")},
        "expect": list(manifest["expect"]),
        "files": _example_data(example, secrets)["files"],
        "output": output,
        "findings": findings,
        "verdict": report["verdict"],
        "exit_code": report["exit_code"],
        "counts": {
            "error": summary["errors"],
            "warning": summary["warnings"],
            "note": summary["notes"],
        },
        "blocking": summary["blocking"],
    }


def examples_data(root: Path = CASES) -> dict[str, Any]:
    """``examples.json``: every case repository in ``root``, reviewed by the real CLI."""
    registry = rules.load_rules()
    directories = sorted(p for p in root.iterdir() if p.is_dir())
    stray = [p.name for p in directories if not (p / "manifest.toml").is_file()]
    if stray:
        raise SiteDataError(f"example case directories without a manifest.toml: {stray}")
    # The CLI runs are independent subprocesses, so they run side by side; the
    # in-process part (secret capture patches a module) stays sequential.
    with ThreadPoolExecutor(max_workers=max(1, min(8, os.cpu_count() or 1))) as pool:
        reviews = list(pool.map(review_case, directories))
    cases = sorted(
        (case_data(d, registry, r) for d, r in zip(directories, reviews, strict=True)),
        key=lambda c: c["order"],
    )
    if not cases:
        raise SiteDataError(f"no example cases in {root}")
    orders = [c["order"] for c in cases]
    if len(set(orders)) != len(orders):
        raise SiteDataError(f"example cases share an order: {orders}")
    featured = [c["slug"] for c in cases if c["featured"]]
    if len(featured) != FEATURED:
        raise SiteDataError(f"{len(featured)} featured example cases, not {FEATURED}: {featured}")
    groups = [
        {"name": name, "title": title, "description": description}
        for name, (title, description) in GROUPS.items()
        if any(c["group"] == name for c in cases)
    ]
    return {"groups": groups, "cases": cases}


# --- main --------------------------------------------------------------------------


def pack_file(pack: str) -> str:
    """The name of the file that holds the rules of ``pack`` (a plain name in the target)."""
    if not _PACK_NAME.fullmatch(pack):
        raise SiteDataError(f"pack name {pack!r} cannot name a file")
    return f"rules-{pack}.json"


def split_rules(data: Mapping[str, Any]) -> dict[str, Any]:
    """``rules_data()`` as files: ``rules.json`` (the index) and one ``rules-<pack>.json`` each."""
    index = {key: data[key] for key in ("total", "counts", "packs")}
    files: dict[str, Any] = {"rules.json": index}
    for pack in index["packs"]:
        files[pack_file(pack["name"])] = [r for r in data["rules"] if r["pack"] == pack["name"]]
    if sum(len(v) for k, v in files.items() if k != "rules.json") != len(data["rules"]):
        raise SiteDataError("rules without a pack in the pack list")
    return files


def check_sizes(outputs: Mapping[str, str]) -> None:
    """Fail on any generated file larger than ``MAX_FILE_BYTES``."""
    for name, content in outputs.items():
        size = len(content.encode("utf-8"))
        if size > MAX_FILE_BYTES:
            raise SiteDataError(
                f"{name} is {size} bytes, over the {MAX_FILE_BYTES}-byte limit "
                "(3/4 of codeveto.git.Limits.max_file_bytes); split it further"
            )


def generate_all() -> tuple[dict[str, str], str]:
    """File name to content for every data file, and the README block's text."""
    demo, text = demo_review()
    outputs = {"demo.json": dump(demo), "examples.json": dump(examples_data())}
    outputs.update({name: dump(data) for name, data in split_rules(rules_data()).items()})
    check_sizes(outputs)
    return outputs, text


def generate() -> dict[str, str]:
    """File name to content for every generated data file."""
    return generate_all()[0]


def orphans(outputs: Mapping[str, str], target: Path) -> list[str]:
    """``rules-*.json`` files in ``target`` that ``outputs`` no longer holds, sorted."""
    if not target.is_dir():
        return []
    return sorted(p.name for p in target.glob(PACK_FILES) if p.is_file() and p.name not in outputs)


def check(outputs: Mapping[str, str], target: Path) -> list[str]:
    """A diff summary per committed file that differs from ``outputs`` (empty when all match).

    A ``rules-*.json`` file in ``target`` that is no longer generated is a problem too.
    """
    problems = [
        f"{name}: no longer generated (writing deletes it)" for name in orphans(outputs, target)
    ]
    for name, content in outputs.items():
        path = target / name
        current = path.read_text(encoding="utf-8") if path.is_file() else ""
        if current == content:
            continue
        diff = list(
            difflib.unified_diff(
                current.splitlines(),
                content.splitlines(),
                f"committed/{name}",
                f"generated/{name}",
                lineterm="",
            )
        )
        changed = sum(1 for d in diff if d[:1] in "+-" and not d.startswith(("+++", "---")))
        shown = "\n".join(diff[:40]) + ("\n..." if len(diff) > 40 else "")
        problems.append(f"{name}: {changed} changed lines\n{shown}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    # The diff summary holds the demo's symbols (·, ✕); write UTF-8 even where
    # the locale is not (Windows pipes use the ANSI code page).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "--check", action="store_true", help="fail when the committed files are stale"
    )
    parser.add_argument(
        "--out", type=Path, default=DATA, help="output directory (default: site/src/data)"
    )
    parser.add_argument(
        "--readme",
        type=Path,
        default=README,
        help="file with the demo-output markers (default: examples/demo/README.md)",
    )
    args = parser.parse_args(argv)
    try:
        outputs, text = generate_all()
        current = args.readme.read_text(encoding="utf-8") if args.readme.is_file() else ""
        readme = with_output(current, text, args.readme.name)
    except SiteDataError as exc:
        print(f"site_data: {exc}", file=sys.stderr)
        return 1
    if args.check:
        problems = check(outputs, args.out)
        if current != readme:
            problems.append(f"{args.readme.name}: the demo-output block is stale")
        for problem in problems:
            print(problem, file=sys.stderr)
        if problems:
            print("site_data: stale; run `uv run python scripts/site_data.py`", file=sys.stderr)
            return 1
        print("site_data: up to date")
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    stale = orphans(outputs, args.out)
    for name in stale:
        (args.out / name).unlink()
    for name, content in outputs.items():
        (args.out / name).write_bytes(content.encode("utf-8"))
    print(f"site_data: wrote {', '.join(sorted(outputs))} to {args.out}")
    if current != readme:
        args.readme.write_bytes(readme.encode("utf-8"))
        print(f"site_data: wrote the demo output to {args.readme}")
    if stale:
        print(f"site_data: deleted {', '.join(stale)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
