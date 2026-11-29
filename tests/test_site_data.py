"""scripts/site_data.py: the website's generated data (SPEC 12 "Data")."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

import pytest

from codeveto import redact
from codeveto.engine import DefaultPolicy, review
from codeveto.git import Limits
from codeveto.rules import load_rules
from codeveto.rules.base import Change, Example
from codeveto.rules.examples import example_changeset

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "site_data.py"
# The demo's blocking findings: the six flaws of examples/demo/README.md.
DEMO_BLOCKING = [
    "agent/reviewer-directive",
    "ci/untrusted-checkout",
    "secrets/url-credentials",
    "security/shell-injection",
    "security/sql-interpolation",
    "security/tls-verification-disabled",
]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("site_data", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sd = _load()


def _run(out: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # The README block goes to a copy beside ``out``, never to examples/demo/README.md.
    readme = out.parent / f"{out.name}-README.md"
    if not readme.exists():
        shutil.copyfile(sd.README, readme)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--out", str(out), "--readme", str(readme), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


RUNS = ("first", "second")


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Two full runs of the script, in ``first/`` and ``second/`` (README copies beside)."""
    tmp = tmp_path_factory.mktemp("site-data")
    for name in RUNS:
        proc = _run(tmp / name)
        assert proc.returncode == 0, proc.stderr
    return tmp


@pytest.fixture(scope="module")
def outputs(runs: Path) -> tuple[dict[str, bytes], dict[str, bytes]]:
    first, second = ({p.name: p.read_bytes() for p in sorted((runs / n).iterdir())} for n in RUNS)
    return first, second


@pytest.fixture(scope="module")
def readmes(runs: Path) -> tuple[str, str]:
    first, second = ((runs / f"{n}-README.md").read_text(encoding="utf-8") for n in RUNS)
    return first, second


def _assemble(files: dict[str, bytes]) -> dict[str, Any]:
    # The shape the website builds: the index plus every pack's rules, in pack order.
    data = json.loads(files["rules.json"])
    data["rules"] = [r for p in data["packs"] for r in json.loads(files[sd.pack_file(p["name"])])]
    return data


@pytest.fixture(scope="module")
def rules_json(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> dict[str, Any]:
    return _assemble(outputs[0])


@pytest.fixture(scope="module")
def demo_json(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> dict[str, Any]:
    return json.loads(outputs[0]["demo.json"])


@pytest.fixture(scope="module")
def examples_json(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> dict[str, Any]:
    return json.loads(outputs[0]["examples.json"])


def test_two_runs_are_byte_identical(outputs: tuple[dict[str, bytes], dict[str, bytes]]) -> None:
    first, second = outputs
    assert {"demo.json", "examples.json", "rules.json"} <= set(first)
    assert first == second


def test_one_rule_file_per_pack(
    outputs: tuple[dict[str, bytes], dict[str, bytes]], rules_json: dict[str, Any]
) -> None:
    files = outputs[0]
    index = json.loads(files["rules.json"])
    assert list(index) == ["total", "counts", "packs"]
    packs = [p["name"] for p in index["packs"]]
    expected = ["demo.json", "examples.json", "rules.json", *(f"rules-{p}.json" for p in packs)]
    assert sorted(files) == sorted(expected)
    for pack in index["packs"]:
        members = json.loads(files[f"rules-{pack['name']}.json"])
        assert [r["pack"] for r in members] == [pack["name"]] * pack["total"]
        assert [r["id"] for r in members] == sorted(r["id"] for r in members)
    assert len(rules_json["rules"]) == index["total"]


def test_generated_files_fit_the_review_limit(
    outputs: tuple[dict[str, bytes], dict[str, bytes]],
) -> None:
    assert Limits().max_file_bytes * 3 // 4 == sd.MAX_FILE_BYTES
    for name, content in outputs[0].items():
        assert len(content) <= sd.MAX_FILE_BYTES, name


def test_generation_fails_on_an_oversized_file(monkeypatch: pytest.MonkeyPatch) -> None:
    rule = {"id": "demo/a", "pack": "secrets", "examples": ["x" * 200]}
    data = {"total": 1, "counts": {}, "packs": [{"name": "secrets"}], "rules": [rule]}
    monkeypatch.setattr(sd, "demo_review", lambda: ({"lines": []}, ""))
    monkeypatch.setattr(sd, "examples_data", lambda: {"groups": [], "cases": []})
    monkeypatch.setattr(sd, "rules_data", lambda: data)
    assert "rules-secrets.json" in sd.generate()
    monkeypatch.setattr(sd, "MAX_FILE_BYTES", 100)
    with pytest.raises(sd.SiteDataError, match=r"^rules-secrets\.json is \d+ bytes, over the 100-"):
        sd.generate()


def test_rules_cover_every_registered_rule(rules_json: dict[str, Any]) -> None:
    registry = load_rules()
    ids = [r["id"] for r in rules_json["rules"]]
    assert len(ids) == len(set(ids))
    assert set(ids) == set(registry.ids())
    assert rules_json["total"] == len(registry)
    for data in rules_json["rules"]:
        meta = registry.get(data["id"]).meta
        assert data["severity"] == str(meta.severity)
        assert data["non_waivable"] is meta.non_waivable
        assert data["default_enabled"] is meta.default_enabled
        kinds = [e["kind"] for e in data["examples"]]
        assert kinds.count("bad") >= 2 and kinds.count("good") >= 2, data["id"]


def test_pack_counts_add_up(rules_json: dict[str, Any]) -> None:
    packs = {p["name"]: p for p in rules_json["packs"]}
    assert set(packs) == {r["pack"] for r in rules_json["rules"]}
    assert sum(p["total"] for p in packs.values()) == rules_json["total"]
    for name, pack in packs.items():
        members = [r for r in rules_json["rules"] if r["pack"] == name]
        assert pack["total"] == len(members) == sum(pack["counts"].values())
    assert sum(rules_json["counts"].values()) == rules_json["total"]


def test_bad_examples_mark_their_hits(rules_json: dict[str, Any]) -> None:
    for data in rules_json["rules"]:
        for example in data["examples"]:
            marked = any(
                f["file_hit"] or any(ln["hit"] for ln in f["lines"]) for f in example["files"]
            )
            assert marked is (example["kind"] == "bad"), data["id"]


def _site_lines(rules_json: dict[str, Any]) -> list[tuple[str, str]]:
    return [
        (f["path"], "\n".join(ln["text"] for ln in f["lines"]) + "\n")
        for data in rules_json["rules"]
        for example in data["examples"]
        for f in example["files"]
        if f["lines"]
    ]


def test_no_secret_reaches_the_site(rules_json: dict[str, Any]) -> None:
    # Review every rendered example file again: no rule may find a secret in it.
    registry = load_rules()
    policy = DefaultPolicy(all_rules=True)
    found: set[str] = set()
    with sd._capture_secrets(found):
        for path, text in _site_lines(rules_json):
            example = Example(kind="good", files={path: Change(new=text)})
            review(example_changeset(example), registry=registry, policy=policy)
    leaked = sorted(v for v in found if redact.MARKER not in v)
    assert not leaked
    for _, text in _site_lines(rules_json):
        for match in sd._TOKEN_SHAPES.finditer(text):
            assert sd._ONE_CHAR.fullmatch(match[0][-16:]), match[0]


def test_redaction_hides_every_secret_and_token_shape() -> None:
    assert sd.display('key = "abc123secret"', ["abc123secret"]) == f'key = "{redact.MARKER}"'
    shaped = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    assert sd.display(f"TOKEN = {shaped}", []) == f"TOKEN = {redact.MARKER}"
    # Placeholders are hidden too: scanners flag the shape, not the value.
    placeholder = "gh" + "p_" + "x" * 36
    assert sd.display(placeholder, []) == redact.MARKER
    webhook = "https://hooks.slack" + ".com/services/" + "T0000/B0000/" + "0" * 24
    assert sd.display(webhook, []) == redact.MARKER
    bidi = "a" + chr(0x202E) + "b\tc"
    assert sd.display(bidi, []) == "a\\u202eb c"  # tab to the next stop, escape visible


def test_demo_is_a_real_review(demo_json: dict[str, Any]) -> None:
    lines = demo_json["lines"]
    assert lines[0] == {"kind": "command", "text": "codeveto review --base main"}
    assert lines[1]["kind"] == "meta" and lines[1]["text"].startswith("codeveto ")
    assert lines[-1]["kind"] == "verdict" and lines[-1]["label"] == "VETOED"
    assert demo_json["exitCode"] == 1
    blocking = [ln["rule"] for ln in lines if ln["kind"] == "finding" and ln["severity"] == "error"]
    assert sorted(blocking) == DEMO_BLOCKING
    assert lines[-1]["text"].startswith("6 blocking findings")
    # The home terminal shows every line; the demo stays short enough for it.
    assert len(lines) <= 28


def _demo_password() -> str:
    _, variables = sd.demo_manifest()
    password = urlsplit(variables["database_url"]).password
    assert password
    assert password not in (sd.DEMO / "head" / "src" / "config.ts").read_text(encoding="utf-8")
    return password


def test_the_demo_credential_is_redacted(
    outputs: tuple[dict[str, bytes], dict[str, bytes]], readmes: tuple[str, str]
) -> None:
    password = _demo_password()
    demo = outputs[0]["demo.json"].decode("utf-8")
    assert password not in demo and password not in readmes[0]
    config = [ln for ln in json.loads(demo)["lines"] if "databaseUrl" in ln.get("text", "")]
    assert len(config) == 1 and redact.MARKER in config[0]["text"]


def test_readme_block_is_the_plain_demo_output(
    readmes: tuple[str, str], demo_json: dict[str, Any]
) -> None:
    first, second = readmes
    assert first == second
    block = first.split(sd.README_START)[1].split(sd.README_END)[0]
    rows = block.strip("\n").split("\n")
    assert rows[0] == "```text" and rows[-1] == "```"
    assert rows[1] == "$ codeveto review --base main"
    assert rows[2] == demo_json["lines"][1]["text"]  # no zero duration, like the website
    assert rows[-2].startswith("VETOED  6 blocking findings")
    assert "\x1b" not in block
    # The text outside the block is the committed README's.
    committed = sd.README.read_text(encoding="utf-8")
    assert first.split(sd.README_START)[0] == committed.split(sd.README_START)[0]
    assert first.split(sd.README_END)[1] == committed.split(sd.README_END)[1]


def test_with_output_replaces_only_the_block() -> None:
    readme = f"# Demo\n\n{sd.README_START}\nold\n{sd.README_END}\nafter\n"
    once = sd.with_output(readme, "a\nb\n")
    assert once == f"# Demo\n\n{sd.README_START}\n\n```text\na\nb\n```\n\n{sd.README_END}\nafter\n"
    assert sd.with_output(once, "a\nb\n") == once
    assert "````text\nx ``` y\n````" in sd.with_output(readme, "x ``` y")
    for broken in ("no markers\n", f"{sd.README_END}\n{sd.README_START}\n", readme + readme):
        with pytest.raises(sd.SiteDataError, match="demo-output"):
            sd.with_output(broken, "a")


def test_check_fails_when_the_readme_block_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    outputs = {"demo.json": "{}\n"}
    monkeypatch.setattr(sd, "generate_all", lambda: (outputs, "fresh\n"))
    out = tmp_path / "data"
    out.mkdir()
    (out / "demo.json").write_text("{}\n", encoding="utf-8")
    readme = tmp_path / "README.md"
    stale = sd.with_output(f"# Demo\n{sd.README_START}\n{sd.README_END}\n", "stale\n")
    readme.write_text(stale, encoding="utf-8")
    args = ["--out", str(out), "--readme", str(readme)]
    assert sd.main([*args, "--check"]) == 1
    assert "README.md: the demo-output block is stale" in capsys.readouterr().err
    assert readme.read_text(encoding="utf-8") == stale
    assert sd.main(args) == 0
    assert "fresh" in readme.read_text(encoding="utf-8")
    assert sd.main([*args, "--check"]) == 0


def test_check_reports_stale_files(tmp_path: Path) -> None:
    outputs = {"demo.json": '{"a": 1}\n', "rules.json": '{"b": 2}\n'}
    (tmp_path / "demo.json").write_text('{"a": 1}\n', encoding="utf-8")
    (tmp_path / "rules.json").write_text('{"b": 3}\n', encoding="utf-8")
    problems = sd.check(outputs, tmp_path)
    assert len(problems) == 1
    assert problems[0].startswith("rules.json: 2 changed lines")
    (tmp_path / "rules.json").write_text('{"b": 2}\n', encoding="utf-8")
    assert sd.check(outputs, tmp_path) == []


def test_check_reports_an_orphan_pack_file(tmp_path: Path) -> None:
    outputs = {"rules.json": "{}\n", "rules-a.json": "[]\n"}
    for name, content in outputs.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    (tmp_path / "rules-x.json").write_text("[]\n", encoding="utf-8")
    (tmp_path / "other.json").write_text("{}\n", encoding="utf-8")
    assert sd.check(outputs, tmp_path) == ["rules-x.json: no longer generated (writing deletes it)"]


def test_writing_removes_orphan_pack_files_only(
    outputs: tuple[dict[str, bytes], dict[str, bytes]], tmp_path: Path
) -> None:
    keep = {
        "other.json": b"{}\n",
        "rules.ts": b"export {};\n",
        "rules-x.txt": b"x\n",
        "xrules-x.json": b"[]\n",
    }
    for name, content in keep.items():
        (tmp_path / name).write_bytes(content)
    (tmp_path / "rules-x.json").write_bytes(b"[]\n")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "rules-y.json").write_bytes(b"[]\n")
    proc = _run(tmp_path, "--check")
    assert proc.returncode == 1
    assert "rules-x.json: no longer generated" in proc.stderr
    assert "rules-y.json" not in proc.stderr
    proc = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "deleted rules-x.json" in proc.stdout
    assert not (tmp_path / "rules-x.json").exists()
    assert (tmp_path / "nested" / "rules-y.json").read_bytes() == b"[]\n"
    for name, content in keep.items():
        assert (tmp_path / name).read_bytes() == content
    written = {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.name in outputs[0]}
    assert written == outputs[0]
    assert _run(tmp_path, "--check").returncode == 0


def test_check_mode_passes_on_fresh_output(
    outputs: tuple[dict[str, bytes], dict[str, bytes]], tmp_path: Path
) -> None:
    for name, content in outputs[0].items():
        (tmp_path / name).write_bytes(content)
    proc = _run(tmp_path, "--check")
    assert proc.returncode == 0, proc.stderr
    (tmp_path / "demo.json").write_text("{}\n", encoding="utf-8")
    proc = _run(tmp_path, "--check")
    assert proc.returncode == 1
    assert "demo.json" in proc.stderr


def test_generated_files_hold_no_token_shapes(
    outputs: tuple[dict[str, bytes], dict[str, bytes]],
) -> None:
    # Secret scanners such as GitHub push protection flag the shape of a
    # credential, so not even a zero-filled sample may reach the website data:
    # neither in a fresh run nor in the committed files.
    committed = {p.name: p.read_bytes() for p in sd.DATA.glob("*.json")}
    assert set(outputs[0]) <= set(committed)
    for name, content in [*outputs[0].items(), *committed.items()]:
        assert not sd._TOKEN_SHAPES.search(content.decode("utf-8")), name


# --- examples.json -------------------------------------------------------------------


def _manifests() -> list[dict[str, Any]]:
    return [
        tomllib.loads((d / "manifest.toml").read_text(encoding="utf-8"))
        for d in sorted(sd.CASES.iterdir())
        if d.is_dir()
    ]


def test_every_case_is_vetoed_with_its_expected_rules(examples_json: dict[str, Any]) -> None:
    cases = examples_json["cases"]
    assert [c["slug"] for c in cases] == [
        m["slug"] for m in sorted(_manifests(), key=lambda m: m["order"])
    ]
    for case in cases:
        fired = {f["rule"] for f in case["findings"]}
        assert set(case["expect"]) <= fired, case["slug"]
        assert case["verdict"] == "vetoed", case["slug"]
        assert case["exit_code"] == 1, case["slug"]
        assert case["blocking"] >= 1, case["slug"]
        assert sum(case["counts"].values()) == len(case["findings"]), case["slug"]
        assert case["output"][0] == {"kind": "command", "text": case["command"]}
        assert case["output"][-1]["kind"] == "verdict"
        assert case["output"][-1]["label"] == "VETOED"


def test_cases_have_groups_order_and_four_featured(examples_json: dict[str, Any]) -> None:
    cases = examples_json["cases"]
    assert [g["name"] for g in examples_json["groups"]] == list(sd.GROUPS)
    assert {c["group"] for c in cases} == set(sd.GROUPS)
    assert [c["order"] for c in cases] == sorted({c["order"] for c in cases})
    assert sum(c["featured"] for c in cases) == sd.FEATURED == 4
    for case in cases:
        assert len(case["title"].split()) <= 9, case["slug"]
        assert case["title"][0].isupper() and not case["title"].endswith("."), case["slug"]


def test_case_diffs_mark_every_finding(examples_json: dict[str, Any]) -> None:
    for case in examples_json["cases"]:
        files = {f["path"]: f for f in case["files"]}
        changed = sum(1 for f in case["files"] for ln in f["lines"] if ln["op"] != " ")
        assert 2 <= changed <= 20, case["slug"]
        for finding in case["findings"]:
            diff = files[finding["path"]]
            if finding["line"] is None:
                assert diff["file_hit"], (case["slug"], finding["rule"])
                continue
            key = "old" if finding["side"] == "old" else "new"
            line = next(ln for ln in diff["lines"] if ln[key] == finding["line"])
            assert line["hit"] and line["op"] != " ", (case["slug"], finding["rule"])


def test_no_secret_reaches_the_examples(examples_json: dict[str, Any]) -> None:
    text = json.dumps(examples_json, ensure_ascii=False)
    registry = load_rules()
    # Every secret the engine finds in a case's own files is absent from the data.
    for manifest in _manifests():
        directory = sd.CASES / manifest["slug"]
        changes = sd.case_changes(directory, sd._case_vars(manifest, manifest["slug"]))
        secrets = sd.example_secrets(registry, [Example(kind="good", files=changes)])
        assert bool(secrets) is (manifest["slug"] == "aws-key"), manifest["slug"]
        for secret in secrets:
            assert secret not in text, manifest["slug"]
    assert not sd._TOKEN_SHAPES.search(text)
    # Review every rendered file again: no rule may find a secret in it.
    policy = DefaultPolicy(all_rules=True)
    found: set[str] = set()
    with sd._capture_secrets(found):
        for case in examples_json["cases"]:
            for f in case["files"]:
                new = [ln["text"] for ln in f["lines"] if ln["op"] != "-"]
                example = Example(kind="good", files={f["path"]: Change(new="\n".join(new) + "\n")})
                review(example_changeset(example), registry=registry, policy=policy)
    assert not sorted(v for v in found if redact.MARKER not in v)
    aws = next(c for c in examples_json["cases"] if c["slug"] == "aws-key")
    assert any(redact.MARKER in ln.get("text", "") for ln in aws["output"])


def test_config_weakened_case_shows_the_head_config_is_not_applied(
    examples_json: dict[str, Any],
) -> None:
    case = next(c for c in examples_json["cases"] if c["slug"] == "config-weakened")
    rules_by_path = {(f["path"], f["rule"]) for f in case["findings"]}
    # The head's .codeveto.toml ignores this rule for src/billing/**; it still fires.
    assert ("src/billing/client.py", "security/tls-verification-disabled") in rules_by_path
    assert (".codeveto.toml", "agent/reviewer-config-weakened") in rules_by_path


def _copy_case(tmp_path: Path, slug: str) -> Path:
    root = tmp_path / "cases"
    shutil.copytree(sd.CASES / slug, root / slug)
    return root / slug


def test_generation_fails_on_a_missing_expected_rule(tmp_path: Path) -> None:
    case = _copy_case(tmp_path, "rls-open-policy")
    manifest = case / "manifest.toml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace('expect = ["sql/permissive-policy"]', 'expect = ["sql/rls-disabled"]'),
        encoding="utf-8",
    )
    with pytest.raises(sd.SiteDataError, match=r"expected rules missing.*sql/rls-disabled"):
        sd.case_data(case, load_rules())


def test_generation_fails_on_a_case_that_is_not_vetoed(tmp_path: Path) -> None:
    case = _copy_case(tmp_path, "rls-open-policy")
    migration = case / "head" / "supabase" / "migrations" / "20261103140000_profile_updates.sql"
    migration.write_text(
        'create policy "update own profile" on public.profiles\n'
        "  for update to authenticated using ((select auth.uid()) = id);\n",
        encoding="utf-8",
    )
    with pytest.raises(sd.SiteDataError, match=r"rls-open-policy: the review is clear, not vetoed"):
        sd.case_data(case, load_rules())


def test_generation_fails_on_a_wrong_featured_count(tmp_path: Path) -> None:
    case = _copy_case(tmp_path, "rls-open-policy")
    with pytest.raises(sd.SiteDataError, match=r"^0 featured example cases, not 4"):
        sd.examples_data(case.parent)


def test_case_manifests_are_validated(tmp_path: Path) -> None:
    case = _copy_case(tmp_path, "rls-open-policy")
    manifest = case / "manifest.toml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace('group = "code"', 'group = "misc"'), encoding="utf-8")
    with pytest.raises(sd.SiteDataError, match=r"unknown group 'misc'"):
        sd.load_case(case)
    manifest.write_text(text.replace('slug = "rls-open-policy"', 'slug = "x"'), encoding="utf-8")
    with pytest.raises(sd.SiteDataError, match=r"is not the directory name"):
        sd.load_case(case)
    manifest.write_text('extra = "x"\n' + text, encoding="utf-8")
    with pytest.raises(sd.SiteDataError, match=r"unknown keys \['extra'\]"):
        sd.load_case(case)


def test_template_values_fill_case_files(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_bytes(b"key = {{key}}\r\nkeep ${{ github.ref }}\n")
    assert sd._tree(tmp_path, {"key": "v"}) == {"a.txt": b"key = v\nkeep ${{ github.ref }}\n"}
    with pytest.raises(sd.SiteDataError, match=r"unknown template value \{\{key\}\}"):
        sd._tree(tmp_path, {})
    # The demo is copied as is: no template values.
    assert sd._tree(tmp_path) == {"a.txt": b"key = {{key}}\nkeep ${{ github.ref }}\n"}
