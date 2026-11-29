"""Time every rule on real code and on synthetic worst cases (PLAN B10).

Usage:
    uv run python scripts/bench.py added ROOT --name NAME [options]
    uv run python scripts/bench.py history REPO --name NAME [--commits 150] [options]
    uv run python scripts/bench.py synthetic [--name synthetic] [--max-rule-seconds S]

``added`` and ``history`` read their corpus exactly as ``scripts/precision.py``
does (same options) and run the engine with the built-in default policy, every
rule wrapped in a timer. ``synthetic`` reviews the worst cases the test suite
uses one at a time: 30,000 changed lines per language family, the 0.2.0
languages and the Kubernetes manifests of the ``k8s`` pack included (added,
and modified on every line so the introduced-only filter runs the old side
too), long minified lines, and deep nesting.

Reported, in ``NAME.json`` and ``NAME.md`` under ``--out-dir``:

- wall time per rule and per pack, calls, the most one rule spent in one
  review (the quantity the 10-second rule budget bounds) and in one call;
- shared context time: the lazily built helpers rules share (statements,
  string and comment spans, masked code, the Python AST and the security
  pack's one walk of it, JSON and TOML parses, embedded scripts) are built
  before each rule's timer starts, so a rule's time is its own and does not
  depend on which rule asked first;
  lexing and YAML reading already happen in the engine before any rule runs;
- the slowest single rule calls (rule and path);
- peak memory: the process's maximum resident set size from
  ``resource.getrusage`` (POSIX), and with ``--tracemalloc`` the peak of
  traced Python allocations (slower);
- budget events, from the timer: a rule whose own time in one review is over
  the engine's 10-second rule budget (``over-rule-budget``) and a review
  over the 120-second total budget (``over-total-budget``); and the rule
  failures the engine reports (``rule-error``, ``rule-hits``). The engine
  itself runs with relaxed budgets here, because the helpers built before a
  rule's timer starts would otherwise count against the first rule of each
  file; ``scripts/precision.py`` runs the real budgets.

``--max-rule-seconds S`` makes the run exit 1 when any rule spends more than
``S`` seconds in one review or any budget event or rule failure occurs: the
regression check for the synthetic cases. Times vary between machines and
runs; nothing here is deterministic except the inputs. Standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
import heapq
import json
import platform
import sys
import time
import tracemalloc
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import precision  # the sibling script, for the corpus readers

from codeveto import __version__, engine
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, Hunk, git_lines
from codeveto.rules import load_rules
from codeveto.rules import security as _security
from codeveto.rules.base import ChangeContext, FileContext, Registry, Rule

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

__all__ = ["Timer", "main", "synthetic_cases", "timed_registry"]

EVENTS = ("rule-budget", "rule-timeout", "total-budget", "rule-error", "rule-hits")
RELAXED_S = 3600.0
TOP_CALLS = 25


# --- Timing ----------------------------------------------------------------------------


def _warm(ctx: FileContext) -> None:
    """Build the shared lazy helpers of one context (cached on it afterwards)."""
    language = ctx.language
    ctx.line_index  # noqa: B018
    ctx.masked_code  # noqa: B018
    ctx.strings()
    ctx.statements()
    ctx.embedded_scripts()
    if language == "python":
        ctx.python_ast  # noqa: B018
        ctx.old_python_ast  # noqa: B018
        # What every Python file's security rules read from the shared walk (the module
        # values only the files past a prefilter need are left to them).
        facts = ctx.memo(_security._py_facts_of)
        for name in ("words", "imports", "stars", "alts", "scopes", "functions"):
            getattr(facts, name)
    elif language in ("json", "jsonc"):
        ctx.json  # noqa: B018
        ctx.old_json  # noqa: B018
    elif language == "toml":
        ctx.toml  # noqa: B018
        ctx.old_toml  # noqa: B018


@dataclass
class Timer:
    """Rule time, calls and slowest calls over a run; per-review maxima."""

    rule_time: defaultdict[str, float] = field(default_factory=lambda: defaultdict(float))
    calls: defaultdict[str, int] = field(default_factory=lambda: defaultdict(int))
    max_call: defaultdict[str, float] = field(default_factory=lambda: defaultdict(float))
    max_review: defaultdict[str, float] = field(default_factory=lambda: defaultdict(float))
    review_time: defaultdict[str, float] = field(default_factory=lambda: defaultdict(float))
    slowest: list[tuple[float, str, str]] = field(default_factory=list)
    context_s: float = 0.0
    warmed: set[int] = field(default_factory=set)
    keep: list[object] = field(default_factory=list)  # holds warmed contexts so ids stay unique

    def warm(self, arg: object) -> None:
        if not isinstance(arg, FileContext) or id(arg) in self.warmed:
            return
        self.warmed.add(id(arg))
        self.keep.append(arg)
        started = time.perf_counter()
        with contextlib.suppress(Exception):  # the rule that needs it hits the same error
            _warm(arg)
        self.context_s += time.perf_counter() - started

    def record(self, rule_id: str, path: str, seconds: float) -> None:
        self.rule_time[rule_id] += seconds
        self.review_time[rule_id] += seconds
        self.calls[rule_id] += 1
        if seconds > self.max_call[rule_id]:
            self.max_call[rule_id] = seconds
        item = (seconds, rule_id, path)
        if len(self.slowest) < TOP_CALLS:
            heapq.heappush(self.slowest, item)
        elif item > self.slowest[0]:
            heapq.heapreplace(self.slowest, item)

    def end_review(self) -> tuple[str | None, float]:
        """Close one review; return its slowest rule and that rule's time in it."""
        slowest: tuple[str | None, float] = (None, 0.0)
        for rule_id, seconds in sorted(self.review_time.items()):
            if seconds > self.max_review[rule_id]:
                self.max_review[rule_id] = seconds
            if seconds > slowest[1]:
                slowest = (rule_id, seconds)
        self.review_time.clear()
        self.warmed.clear()
        self.keep.clear()
        return slowest


def _timed(rule: Rule, timer: Timer) -> Callable[[Any], Iterator[object]]:
    func = rule.func
    rule_id = rule.id

    def run(arg: FileContext | ChangeContext) -> Iterator[object]:
        timer.warm(arg)
        path = arg.path if isinstance(arg, FileContext) else "(change)"
        started = time.perf_counter()
        try:
            yield from func(arg)  # type: ignore[arg-type]
        finally:
            timer.record(rule_id, path, time.perf_counter() - started)

    return run


def timed_registry(registry: Registry, timer: Timer) -> Registry:
    """A copy of ``registry`` whose rule functions report their time to ``timer``."""
    timed = Registry()
    for rule in registry.all():
        timed.register(Rule(rule.meta, _timed(rule, timer)))
    return timed


# --- Runs ------------------------------------------------------------------------------


@dataclass
class Run:
    timer: Timer = field(default_factory=Timer)
    reviews: int = 0
    files: int = 0
    changed_lines: int = 0
    wall_s: float = 0.0
    max_review_s: float = 0.0
    events: list[dict[str, Any]] = field(default_factory=list)
    cases: list[dict[str, Any]] = field(default_factory=list)


def bench(
    changesets: Iterable[tuple[str, Changeset]], *, trace: bool = False
) -> tuple[Run, dict[str, Any]]:
    """Review each changeset with timed rules and collect the numbers."""
    base = load_rules()
    policy = precision.default_policy(base)
    run = Run()
    registry = timed_registry(base, run.timer)
    if trace:
        tracemalloc.start()
    started = time.perf_counter()
    cap = engine.MAX_FINDINGS
    engine.MAX_FINDINGS = 10**9
    try:
        for label, changeset in changesets:
            one = time.perf_counter()
            result = engine.review(
                changeset,
                registry=registry,
                policy=policy,
                rule_budget_s=RELAXED_S,
                total_budget_s=RELAXED_S,
            )
            seconds = time.perf_counter() - one
            over = sorted(
                (rule_id, s)
                for rule_id, s in run.timer.review_time.items()
                if s > engine.DEFAULT_RULE_BUDGET_S
            )
            slow_rule, slow_s = run.timer.end_review()
            for rule_id, _ in over:
                run.events.append(
                    {"review": label, "kind": "over-rule-budget", "rule": rule_id, "path": None}
                )
            if seconds > engine.DEFAULT_TOTAL_BUDGET_S:
                run.events.append(
                    {"review": label, "kind": "over-total-budget", "rule": None, "path": None}
                )
            run.reviews += 1
            run.files += len(changeset.files)
            lines = sum(len(f.added_lines) for f in changeset.files)
            run.changed_lines += lines
            run.max_review_s = max(run.max_review_s, seconds)
            for issue in result.issues:
                if issue.kind in EVENTS:
                    run.events.append(
                        {
                            "review": label,
                            "kind": issue.kind,
                            "rule": issue.rule,
                            "path": issue.path,
                        }
                    )
            statuses = sorted({c.status.value for c in result.coverage})
            run.cases.append(
                {
                    "review": label,
                    "files": len(changeset.files),
                    "changed_lines": lines,
                    "seconds": round(seconds, 3),
                    "coverage": statuses,
                    "findings": len(result.findings),
                    "slowest_rule": slow_rule,
                    "slowest_rule_s": round(slow_s, 4),
                }
            )
            print(
                f"  {label}: {seconds:.2f}s ({lines} lines), slowest rule {slow_rule} "
                f"{slow_s:.2f}s",
                file=sys.stderr,
                flush=True,
            )
    finally:
        engine.MAX_FINDINGS = cap
    run.wall_s = time.perf_counter() - started
    memory: dict[str, Any] = {}
    if trace:
        memory["tracemalloc_peak_bytes"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    if resource is not None:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        memory["max_rss_bytes"] = peak if sys.platform == "darwin" else peak * 1024
    return run, memory


def _report(name: str, corpus: dict[str, Any], run: Run, memory: dict[str, Any]) -> dict[str, Any]:
    timer = run.timer
    base = load_rules()
    rules = []
    packs: dict[str, dict[str, Any]] = {}
    for rule in base.all():
        if rule.id not in timer.calls:
            continue
        seconds = timer.rule_time[rule.id]
        rules.append(
            {
                "rule": rule.id,
                "seconds": round(seconds, 4),
                "calls": timer.calls[rule.id],
                "max_review_s": round(timer.max_review[rule.id], 4),
                "max_call_s": round(timer.max_call[rule.id], 4),
                "lines_per_s": round(run.changed_lines / seconds) if seconds else None,
            }
        )
        pack = packs.setdefault(rule.meta.pack, {"pack": rule.meta.pack, "seconds": 0.0})
        pack["seconds"] += seconds
    for pack in packs.values():
        pack["seconds"] = round(pack["seconds"], 4)
    rule_total = sum(timer.rule_time.values())
    return {
        "name": name,
        "codeveto_version": __version__,
        "python": platform.python_version(),
        "machine": platform.machine(),
        "corpus": corpus,
        "reviews": run.reviews,
        "files": run.files,
        "changed_lines": run.changed_lines,
        "wall_s": round(run.wall_s, 3),
        "rule_s": round(rule_total, 3),
        "context_s": round(timer.context_s, 3),
        "engine_s": round(run.wall_s - rule_total - timer.context_s, 3),
        "max_review_s": round(run.max_review_s, 3),
        "lines_per_s": round(run.changed_lines / run.wall_s) if run.wall_s else None,
        "budgets": {
            "rule_s": engine.DEFAULT_RULE_BUDGET_S,
            "total_s": engine.DEFAULT_TOTAL_BUDGET_S,
        },
        "memory": memory,
        "events": run.events,
        "packs": sorted(packs.values(), key=lambda p: -p["seconds"]),
        "rules": sorted(rules, key=lambda r: -r["seconds"]),
        "slowest_calls": [
            {"seconds": round(s, 4), "rule": r, "path": p}
            for s, r, p in sorted(timer.slowest, reverse=True)
        ],
        "cases": run.cases,
    }


def markdown(report: dict[str, Any], top: int = 30) -> str:
    code = precision._code
    memory = report["memory"]
    rss = memory.get("max_rss_bytes")
    out = [
        f"# Bench: {report['name']}",
        "",
        f"CodeVeto {report['codeveto_version']}, Python {report['python']} ({report['machine']}).",
        "",
        "| Reviews | Files | Changed lines | Wall s | Rules s | Context s | Engine s "
        "| Slowest review s | Lines/s | Peak RSS MiB |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {report['reviews']} | {report['files']} | {report['changed_lines']} "
        f"| {report['wall_s']} | {report['rule_s']} | {report['context_s']} "
        f"| {report['engine_s']} | {report['max_review_s']} | {report['lines_per_s']} "
        f"| {round(rss / 2**20) if rss else 'n/a'} |",
        "",
    ]
    if "tracemalloc_peak_bytes" in memory:
        out += [f"Peak traced allocations: {memory['tracemalloc_peak_bytes'] / 2**20:.1f} MiB.", ""]
    events = report["events"]
    if events:
        out += ["## Budget events and rule failures", "", "| Review | Kind | Rule | Path |"]
        out += ["| --- | --- | --- | --- |"]
        out += [
            f"| {e['review']} | {e['kind']} | {e['rule'] or ''} | {code(e['path'] or '')} |"
            for e in events
        ]
    else:
        out.append("No budget events and no rule failures.")
    out += ["", "## Packs", "", "| Pack | Seconds |", "| --- | ---: |"]
    out += [f"| {p['pack']} | {p['seconds']:.3f} |" for p in report["packs"]]
    out += [
        "",
        f"## Slowest rules (top {top})",
        "",
        "| Rule | Seconds | Calls | Max per review s | Max per call s |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    out += [
        f"| {r['rule']} | {r['seconds']:.3f} | {r['calls']} | {r['max_review_s']:.3f} "
        f"| {r['max_call_s']:.4f} |"
        for r in report["rules"][:top]
    ]
    out += ["", "## Slowest calls", "", "| Seconds | Rule | Path |", "| ---: | --- | --- |"]
    out += [
        f"| {c['seconds']:.4f} | {c['rule']} | {code(c['path'])} |" for c in report["slowest_calls"]
    ]
    if report["corpus"].get("mode") == "synthetic":
        out += [
            "",
            "## Cases",
            "",
            "| Case | Lines | Seconds | Coverage |",
            "| --- | ---: | ---: | --- |",
        ]
        out += [
            f"| {c['review']} | {c['changed_lines']} | {c['seconds']:.3f} "
            f"| {', '.join(c['coverage'])} |"
            for c in report["cases"]
        ]
    out.append("")
    return "\n".join(out)


# --- Synthetic worst cases -------------------------------------------------------------

_LINES = 30_000

_BLOCKS = {
    "src/big.py": (
        "def handler_{i}(request, items=None):\n"
        "    total = sum(x * 2 for x in (items or []))\n"
        '    if request.method == "POST" and total > {i}:\n'
        '        return {{"ok": True, "total": total, "name": f"item-{{total}}"}}\n'
        "    return None\n"
        "\n"
    ),
    "src/big.ts": (
        "export async function handler{i}(req: Request): Promise<number> {{\n"
        "  const items = await load(req.url, {{ retries: {i} }});\n"
        "  return items.filter((x) => x.ok).map((x) => `${{x.id}}`).length;\n"
        "}}\n"
        "\n"
    ),
    "pkg/big.go": (
        "func Handler{i}(w http.ResponseWriter, r *http.Request) error {{\n"
        "\tif err := r.ParseForm(); err != nil {{\n"
        '\t\treturn fmt.Errorf("parse %d: %w", {i}, err)\n'
        "\t}}\n"
        "\treturn nil\n"
        "}}\n"
    ),
    "src/big.rs": (
        "pub fn handler_{i}(input: &str) -> Result<usize, Error> {{\n"
        "    let n = input.parse::<usize>().map_err(|e| Error::new(e))?;\n"
        "    Ok(n + {i})\n"
        "}}\n"
    ),
    "scripts/big.sh": (
        'step_{i}() {{\n  local dir="$1"\n  mkdir -p "$dir/{i}" && echo "step {i}"\n}}\n'
    ),
    ".github/workflows/big.yml": (
        "  job{i}:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "      - run: echo building {i}\n"
    ),
    "docs/big.md": (
        "## Section {i}\n\nSome prose about item {i}, with `code` and a [link](https://example.com).\n\n"
    ),
    "config/big.yaml": ("key{i}:\n  name: value-{i}\n  list:\n    - a\n    - b\n"),
    "db/big.sql": ("INSERT INTO items (id, name) VALUES ({i}, 'item {i}');\n"),
    # The 0.2.0 languages (SPEC 14): one block per lexer family and pack.
    "src/main/java/Big.java": (
        "    public int handler{i}(List<Item> items) {{\n"
        "        int total = 0;\n"
        "        for (Item item : items) {{ total += item.price() * {i}; }}\n"
        '        return "total".equals(name) ? total : -1;\n'
        "    }}\n"
    ),
    "src/main/kotlin/Big.kt": (
        "fun handler{i}(items: List<Item>): Int {{\n"
        "    val total = items.sumOf {{ it.price * {i} }}\n"
        '    return if (total > 0) "$total".length else -1\n'
        "}}\n"
    ),
    "src/Big.cs": (
        "public static async Task<int> Handler{i}(IEnumerable<Item> items) {{\n"
        "    var total = items.Sum(item => item.Price * {i});\n"
        "    await Task.Delay(1);\n"
        '    return $"{{total}}-{{@"x"}}".Length;\n'
        "}}\n"
    ),
    "src/big.c": (
        "int handler_{i}(const struct item *items, size_t n, char *buf) {{\n"
        "    int total = 0;\n"
        "    for (size_t k = 0; k < n; k++) total += items[k].price * {i};\n"
        '    snprintf(buf, 32, "%d", total);  /* bounded */\n'
        "    return total;\n"
        "}}\n"
    ),
    "include/big.hpp": (
        "inline std::string Handler{i}(const std::vector<Item>& items) {{\n"
        "    auto total = std::accumulate(items.begin(), items.end(), 0);\n"
        '    return fmt::format(R"(total {{}}-{i})", total);\n'
        "}}\n"
    ),
    "Sources/App/Big.swift": (
        "func handler{i}(_ items: [Item]) throws -> String {{\n"
        "    let total = items.reduce(0) {{ $0 + $1.price * {i} }}\n"
        '    return "total: \\(total)"\n'
        "}}\n"
    ),
    "lib/big.dart": (
        "int handler{i}(List<Item> items) {{\n"
        "  final total = items.fold<int>(0, (sum, item) => sum + item.price * {i});\n"
        "  print('total: ${{total}} of $total');\n"
        "  return total;\n"
        "}}\n"
    ),
    "src/main/scala/Big.scala": (
        "def handler{i}(items: Seq[Item]): Int = {{\n"
        "  val total = items.map(_.price * {i}).sum\n"
        '  println(s"total: $total ${{items.size}}")\n'
        "  total\n"
        "}}\n"
    ),
    "ci/Jenkinsfile": (
        "stage('Build {i}') {{\n"
        "    steps {{\n"
        "        sh 'make build TOTAL={i}'\n"
        '        echo "item ${{env.BUILD_NUMBER}}"\n'
        "    }}\n"
        "}}\n"
    ),
    "src/big.php": (
        "function handler_{i}(array $items): int {{\n"
        "    $total = array_sum(array_map(fn($item) => $item['price'] * {i}, $items));\n"
        '    echo "total: {{$total}} $items[0]";\n'
        "    return $total;\n"
        "}}\n"
    ),
    "lib/big.rb": (
        "def handler_{i}(items)\n"
        "  total = items.sum {{ |item| item.price * {i} }}\n"
        '  puts "total: #{{total}}", %w[a b], :"sym{i}"\n'
        "  total\n"
        "end\n"
    ),
    "lib/Big.pm": (
        "sub handler_{i} {{\n"
        "    my ($items) = @_;\n"
        "    my $total = 0;\n"
        "    $total += $_->{{price}} * {i} for @$items;\n"
        '    return "total: $total" =~ s/total/item/r;\n'
        "}}\n"
    ),
    "src/big.lua": (
        "local function handler_{i}(items)\n"
        "  local total = 0 -- [[ not a block ]]\n"
        "  for _, item in ipairs(items) do total = total + item.price * {i} end\n"
        '  return string.format("total: %d", total) .. [[item]]\n'
        "end\n"
    ),
    "R/big.R": (
        "handler_{i} <- function(items) {{\n"
        "  total <- sum(vapply(items, function(item) item$price * {i}, numeric(1)))\n"
        '  paste0("total: ", total, r"(item)")\n'
        "}}\n"
    ),
    "lib/big.ex": (
        "  def handler_{i}(items) do\n"
        "    total = Enum.reduce(items, 0, fn item, acc -> acc + item.price * {i} end)\n"
        '    "total: #{{total}} #{{~s(item)}}"\n'
        "  end\n"
    ),
    "scripts/Big.ps1": (
        "function Get-Total{i} {{\n"
        "    param([object[]]$Items)\n"
        "    $total = ($Items | Measure-Object -Property Price -Sum).Sum * {i}\n"
        '    Write-Output "total: $total $($Items.Count)"\n'
        "}}\n"
    ),
    "infra/big.tf": (
        'resource "aws_s3_bucket" "item_{i}" {{\n'
        '  bucket = "app-item-{i}-${{var.env}}"\n'
        "  tags = {{\n"
        '    Name = "item {i}"\n'
        "  }}\n"
        "}}\n"
    ),
    "deploy/big.yaml": (
        "---\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: item-{i}\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "        - name: app\n"
        "          image: registry.example.com/app:1.{i}\n"
    ),
}
_HEADS = {".php": "<?php\n", ".ex": "defmodule Big do\n"}
"""Text before the blocks: PHP's open tag (outside it is markup), an Elixir module."""


def _repeat(block: str, path: str) -> str:
    rows = block.count("\n")
    head = "jobs:\n" if path.endswith(".yml") else ""
    if path.endswith(".yml"):
        head = "name: big\non: push\npermissions:\n  contents: read\n" + head
    head = _HEADS.get(path[path.rfind(".") :], head)
    return head + "".join(block.format(i=i) for i in range(_LINES // rows))


def _changed_everywhere(text: str) -> str:
    return text.replace("total", "amount").replace("item", "entry").replace("step", "stage")


def _rewritten(path: str, old: str, new: str) -> FileChange:
    """Every line replaced, as one hunk (difflib would take minutes on 30,000 lines)."""
    old_count, new_count = len(git_lines(old)), len(git_lines(new))
    return FileChange(
        path=path,
        old_path=None,
        status=FileStatus.MODIFIED,
        kind=FileKind.TEXT,
        old_mode="100644",
        new_mode="100644",
        old_text=old,
        new_text=new,
        old_size=len(old.encode()),
        new_size=len(new.encode()),
        added_lines=frozenset(range(1, new_count + 1)),
        removed_lines=frozenset(range(1, old_count + 1)),
        hunks=(Hunk(1, old_count, 1, new_count),),
    )


def synthetic_cases() -> Iterator[tuple[str, Changeset]]:
    """The worst cases, one changeset each."""

    def one(label: str, change: FileChange) -> tuple[str, Changeset]:
        return label, Changeset("range", None, None, None, None, "base", files=(change,))

    for path, block in _BLOCKS.items():
        text = _repeat(block, path)
        yield one(f"30k-added {path}", FileChange.from_texts(path, None, text))
        yield one(f"30k-modified {path}", _rewritten(path, _changed_everywhere(text), text))
    minified = "var a=" + ",".join(f"f{i}=function(x){{return x+{i}}}" for i in range(40_000))
    minified = minified[:1_000_000] + ";\n"
    yield one("minified-line app.js", FileChange.from_texts("src/app.js", None, minified))
    yield one("minified-line app.min.js", FileChange.from_texts("dist/app.min.js", None, minified))
    data = "[" + ",".join(f'{{"id":{i},"name":"n{i}"}}' for i in range(30_000)) + "]\n"
    yield one("minified-line data.json", FileChange.from_texts("data/data.json", None, data))
    svg = "<svg>" + "".join(f'<path d="M{i} {i}L{i + 1} 0"/>' for i in range(30_000)) + "</svg>\n"
    yield one("minified-line icon.svg", FileChange.from_texts("assets/icon.svg", None, svg))
    vector = "".join(
        f'{{"type": "assert_return", "line": {i}, "action": {{"type": "invoke", "field": '
        f'"f32x4.eq", "args": [{{"type": "v128", "lane_type": "f32", "value": '
        f'["{i}", "-0.5", "nan", "inf"]}}]}}}}\n'
        for i in range(7_000)
    )
    files = tuple(
        FileChange.from_texts(f"testvectors/case{i}.json", None, vector) for i in range(8)
    )
    yield (
        "string-dense JSON 8 x 1 MiB",
        Changeset("range", None, None, None, None, "base", files=files),
    )
    nests = {
        "src/deep.py": "x = " + "(" * 150 + "1" + ")" * 150 + "\ny = x is 'a'\n",
        "src/deep.js": "{" * 50_000 + "}" * 50_000 + "\n",
        "src/open.js": "(" * 100_000 + "\n",
        "pkg/deep.go": "}" * 100_000 + "\n",
        "src/deep.rs": "x {" * 30_000 + "\n",
        "scripts/deep.sh": "a \\\n" * 30_000,
        "config/deep.yaml": "".join("  " * i + f"k{i}:\n" for i in range(2_000)),
        "data/deep.json": "[" * 100_000 + "]" * 100_000 + "\n",
        "config/deep.toml": "a = " + "[" * 3_000 + "]" * 3_000 + "\n",
        "db/deep.sql": ";" * 100_000 + "\n",
    }
    for path, text in nests.items():
        yield one(f"deep-nesting {path}", FileChange.from_texts(path, None, text))


# --- CLI -------------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bench.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    added = sub.add_parser("added", help="time rules on every file of a tree as added")
    added.add_argument("root", type=Path)
    added.add_argument("--go-latest", action="store_true")
    added.add_argument("--sample", type=precision._sample, metavar="K/N")
    added.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    history = sub.add_parser("history", help="time rules on the last commits of a repository")
    history.add_argument("repo")
    history.add_argument("--commits", type=int, default=150)
    history.add_argument("--rev", default="HEAD")
    synth = sub.add_parser("synthetic", help="time rules on the synthetic worst cases")
    for command in (added, history, synth):
        command.add_argument("--name", required=command is not synth, default="synthetic")
        command.add_argument("--out-dir", type=Path, default=Path("precision-out"))
        command.add_argument("--tracemalloc", action="store_true")
        command.add_argument("--max-rule-seconds", type=float, metavar="S")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    changesets: Iterable[tuple[str, Changeset]]
    if args.command == "added":
        corpus: dict[str, Any] = {"mode": "added", "root": str(args.root)}
        batches = precision.added_batches(
            args.root.resolve(), args.exclude, go_latest=args.go_latest, sample=args.sample
        )
        changesets = ((f"batch {i + 1}", cs) for i, cs in enumerate(batches))
    elif args.command == "history":
        corpus = {"mode": "history", "root": args.repo, "commits": args.commits}
        commits = precision.first_parent_commits(args.repo, args.commits, args.rev)
        changesets = (
            (c.oid[:12], cs) for c, cs in precision.history_changesets(args.repo, commits)
        )
    else:
        corpus = {"mode": "synthetic"}
        changesets = synthetic_cases()
    run, memory = bench(changesets, trace=args.tracemalloc)
    report = _report(args.name, corpus, run, memory)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    (args.out_dir / f"{args.name}.json").write_text(data, encoding="utf-8")
    (args.out_dir / f"{args.name}.md").write_text(markdown(report), encoding="utf-8")
    print(
        f"{args.name}: {report['reviews']} reviews, {report['changed_lines']} lines in "
        f"{report['wall_s']}s, slowest review {report['max_review_s']}s, "
        f"{len(report['events'])} budget events",
        file=sys.stderr,
    )
    if args.max_rule_seconds is not None:
        slow = [r for r in report["rules"] if r["max_review_s"] > args.max_rule_seconds]
        if slow or report["events"]:
            for r in slow:
                print(f"slow: {r['rule']} {r['max_review_s']}s in one review", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
