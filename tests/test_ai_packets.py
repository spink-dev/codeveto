"""AI packets (SPEC 9.1): lines, context, splitting, redaction, exclusions, order, IDs."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from aidata import BASE, HEAD, SECRET, changeset, registry

from codeveto import __version__
from codeveto import rules as rules_pkg
from codeveto.ai import packets, prompt
from codeveto.ai.packets import MAX_PACKET_BYTES, Packet, PacketSet, build, sensitive_path
from codeveto.model import Changeset, FileChange, FileKind, FileStatus

REG = registry()


def numbered(n: int, prefix: str = "line") -> str:
    return "".join(f"{prefix} {i}\n" for i in range(1, n + 1))


def doc(packet: Packet) -> dict[str, Any]:
    data = packet.document()
    assert isinstance(data, dict)
    return data


def rows(packet: Packet) -> list[tuple[str, int, bool]]:
    return [(r["side"], r["n"], r["changed"]) for r in doc(packet)["lines"]]


def anchors(result: PacketSet) -> list[tuple[str, str, int]]:
    return [(p.path, side, n) for p in result.packets for side, n in p.anchors]


def all_text(result: PacketSet) -> str:
    return "\n".join(p.message for p in result.packets)


# --- lines and context ------------------------------------------------------------------


def test_line_objects_in_diff_order_with_20_lines_of_context() -> None:
    old = numbered(60)
    new = old.replace("line 30\n", "line thirty\nline thirty-b\n")
    result = build(changeset(FileChange.from_texts("src/a.py", old, new)), registry=REG)
    [packet] = result.packets
    data = doc(packet)
    assert set(data) == {
        "file_class",
        "language",
        "lines",
        "old_path",
        "packet_id",
        "path",
        "status",
    }
    assert (data["path"], data["old_path"], data["status"]) == ("src/a.py", None, "modified")
    assert (data["language"], data["file_class"]) == ("python", "source")
    got = rows(packet)
    assert got[:20] == [("new", n, False) for n in range(10, 30)]
    assert got[20:23] == [("old", 30, True), ("new", 30, True), ("new", 31, True)]
    assert got[23:] == [("new", n, False) for n in range(32, 52)]
    assert data["lines"][20]["text"] == "line 30"
    assert dict(packet.anchors) == {
        ("old", 30): "line 30",
        ("new", 30): "line thirty",
        ("new", 31): "line thirty-b",
    }


def test_pure_deletion_sits_before_the_following_line() -> None:
    old = numbered(10)
    new = old.replace("line 5\n", "")
    [packet] = build(changeset(FileChange.from_texts("a.py", old, new)), registry=REG).packets
    got = rows(packet)
    assert ("old", 5, True) in got
    at = got.index(("old", 5, True))
    assert got[at - 1] == ("new", 4, False) and got[at + 1] == ("new", 5, False)
    assert [r for r in got if r[2]] == [("old", 5, True)]


def test_added_file_and_rename_keep_their_metadata() -> None:
    added = FileChange.from_texts("pkg/new.py", None, "x = 1\n")
    renamed = FileChange.from_texts(
        "pkg/b.py", "a = 1\nb = 2\n", "a = 1\nb = 3\n", old_path="pkg/a.py"
    )
    result = build(changeset(added, renamed), registry=REG)
    by_path = {p.path: p for p in result.packets}
    assert doc(by_path["pkg/new.py"])["status"] == "added"
    assert rows(by_path["pkg/new.py"]) == [("new", 1, True)]
    moved = doc(by_path["pkg/b.py"])
    assert (moved["status"], moved["old_path"]) == ("renamed", "pkg/a.py")
    assert by_path["pkg/b.py"].path_for("old") == "pkg/a.py"
    assert by_path["pkg/b.py"].path_for("new") == "pkg/b.py"


def test_nearby_hunks_share_one_packet_with_merged_context() -> None:
    old = numbered(100)
    new = old.replace("line 10\n", "line ten\n").replace("line 90\n", "line ninety\n")
    [packet] = build(changeset(FileChange.from_texts("a.py", old, new)), registry=REG).packets
    changed = [(s, n) for s, n, c in rows(packet) if c]
    assert changed == [("old", 10, True)[:2], ("new", 10), ("old", 90), ("new", 90)]
    numbers = [n for s, n, c in rows(packet) if s == "new" and not c]
    assert 30 in numbers and 31 not in numbers and 69 not in numbers and 70 in numbers


# --- size budget and splitting -------------------------------------------------------------


def test_every_packet_fits_and_every_changed_line_is_in_exactly_one() -> None:
    old = "".join(f"value_{i} = {'x' * 300}\n" for i in range(400))
    new = "".join(f"value_{i} = {'y' * 300}\n" for i in range(400))
    result = build(changeset(FileChange.from_texts("big.py", old, new)), registry=REG)
    assert len(result.packets) > 5
    for packet in result.packets:
        assert len(packet.message.encode("utf-8")) <= MAX_PACKET_BYTES
    found = anchors(result)
    assert len(found) == len(set(found)) == 800
    assert sorted(n for _, side, n in found if side == "new") == list(range(1, 401))
    assert not result.coverage


def test_context_is_trimmed_before_a_hunk_is_split() -> None:
    long = "c" * 1500
    lines = [f"{long} {i}" for i in range(1, 61)]
    old = "\n".join(lines) + "\n"
    new = old.replace(f"{long} 30\n", "short = 1\n")
    [packet] = build(changeset(FileChange.from_texts("a.py", old, new)), registry=REG).packets
    context = [n for s, n, c in rows(packet) if not c]
    assert 0 < len(context) < 40  # trimmed, not the full 20 + 20
    assert ("new", 30) in packet.anchors and ("old", 30) in packet.anchors


def test_a_line_too_long_for_any_packet_is_skipped_and_recorded() -> None:
    huge = "z" * (MAX_PACKET_BYTES + 10)
    new = f"a = 1\n{huge}\nb = 2\n"
    result = build(changeset(FileChange.from_texts("min.py", None, new)), registry=REG)
    assert ("min.py", "line_too_long: new 2") in result.coverage
    assert sorted(n for _, _, n in anchors(result)) == [1, 3]
    assert result.partial


def test_size_estimate_matches_the_encoded_message() -> None:
    new = "".join(
        f"na\xefve_{i} = '\xe9t\xe9 \N{GREEK SMALL LETTER ALPHA} {i}'\n" for i in range(50)
    )
    [packet] = build(changeset(FileChange.from_texts("u.py", None, new)), registry=REG).packets
    f = packets._File(
        0,
        FileChange.from_texts("u.py", None, new),
        "python",
        "source",
        {"new": packets._Secrets(), "old": packets._Secrets()},
        (),
    )
    items = [i for group in f.items() for i in group]
    assert f.size(items, packets.CONTEXT_LINES) == len(packet.message.encode("utf-8"))


# --- redaction ---------------------------------------------------------------------------------


def test_secrets_never_reach_a_packet() -> None:
    context = numbered(30).replace("line 3\n", f"ctx = '{SECRET}'\n")
    changed = context.replace("line 10\n", f"key = '{SECRET}'  # changed\n")
    removed_old = f"old_key = '{SECRET}'\nkeep = 1\n"
    files = (
        FileChange.from_texts("src/a.py", context, changed),
        FileChange.from_texts("src/b.py", removed_old, "keep = 1\n"),
        FileChange.from_texts("docs/note.md", None, f"mention {SECRET} twice: {SECRET}\n"),
    )
    result = build(changeset(*files), registry=REG)
    text = all_text(result)
    assert SECRET not in text
    assert text.count("[REDACTED:secrets/fake-token]") >= 4
    by_path = {p.path: p for p in result.packets}
    assert (
        by_path["src/a.py"].anchors[("new", 10)]
        == "key = '[REDACTED:secrets/fake-token]'  # changed"
    )
    assert by_path["src/b.py"].anchors[("old", 1)] == "old_key = '[REDACTED:secrets/fake-token]'"
    assert result.secrets == (SECRET,)
    assert result.redaction


def test_a_secret_seen_in_one_file_is_redacted_everywhere() -> None:
    # The detector only flags tok_ tokens; the bare value in b.py is caught as a known value.
    files = (
        FileChange.from_texts("a.py", None, f"x = '{SECRET}'\n"),
        FileChange.from_texts("b.py", None, f"y = 'prefix-{SECRET}-suffix'\n"),
    )
    text = all_text(build(changeset(*files), registry=REG))
    assert SECRET not in text and "prefix-[REDACTED:secrets/fake-token]-suffix" in text


def test_hits_without_spans_redact_whole_lines_and_file_hits_whole_sides() -> None:
    files = (
        FileChange.from_texts("a.py", None, "safe = 1\nblob = 'BLOB-MARK abc'\n"),
        FileChange.from_texts("b.txt", None, "ALL-SECRET\nsecond line\n"),
    )
    result = build(changeset(*files), registry=REG)
    by_path = {p.path: p for p in result.packets}
    assert by_path["a.py"].anchors[("new", 2)] == "[REDACTED:secrets/fake-blob]"
    assert by_path["a.py"].anchors[("new", 1)] == "safe = 1"
    assert set(by_path["b.txt"].anchors.values()) == {"[REDACTED:secrets/fake-file]"}
    assert "BLOB-MARK" not in all_text(result) and "second line" not in all_text(result)


def test_a_failing_detector_keeps_the_file_out() -> None:
    reg = registry(broken=True)
    files = (
        FileChange.from_texts("a.py", None, "x = 'BOOM'\n"),
        FileChange.from_texts("b.py", None, "fine = 1\n"),
    )
    result = build(changeset(*files), registry=reg)
    assert ("a.py", "secret_scan_failed") in result.coverage
    assert [p.path for p in result.packets] == ["b.py"]
    assert result.partial


def test_scan_budget_keeps_late_files_out() -> None:
    ticks = iter(range(100))
    files = tuple(FileChange.from_texts(f"f{i}.py", None, "x = 1\n") for i in range(3))
    result = build(
        changeset(*files), registry=REG, clock=lambda: float(next(ticks)), scan_budget_s=2.5
    )
    assert [p.path for p in result.packets] == ["f0.py", "f1.py"]
    assert ("f2.py", "secret_scan_failed") in result.coverage


def test_without_the_secrets_pack_packets_say_they_are_unredacted() -> None:
    result = build(
        changeset(FileChange.from_texts("a.py", None, "x = 1\n")),
        registry=registry(detectors=False),
    )
    assert result.packets and not result.redaction


def test_lone_surrogates_become_replacement_characters() -> None:
    text = "bad = 'caf\udce9'\n"
    [packet] = build(changeset(FileChange.from_texts("a.py", None, text)), registry=REG).packets
    assert packet.anchors[("new", 1)] == "bad = 'caf\N{REPLACEMENT CHARACTER}'"
    packet.message.encode("utf-8")  # encodable


# --- exclusions --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        "config/.env.production",
        ".envrc",
        "certs/server.pem",
        "keys/deploy.key",
        "store.p12",
        "home/.ssh/id_ed25519",
        "home/.ssh/id_ed25519.pub",
        "home/.ssh/config",
        "id_rsa",
        "deploy/id_ecdsa_sk",
        "keys/id_xmss",
        "backup/id_rsa.bak",
        "keys/id_ed25519_sk.old",
        "id_ecdsa-old",
        "keys/ID_DSA.key",
        "id_rsa~",
        "deploy/credentials.json",
        "gcp/client_secret_123.apps.json",
        "deploy/production.env",
        "deploy/server.ppk",
        "_netrc",
        "config/.ENV.Production",
        ".npmrc",
        "sub/.pypirc",
        ".netrc",
        ".git-credentials",
        "home/.aws/credentials",
        "CONFIG/.ENV",
        "dump/AKIA" + "IOSFODNN7EXAMPLE.txt",
    ],
)
def test_sensitive_paths(path: str) -> None:
    assert sensitive_path(path)


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "config/.env.sample",
        ".env.template",
        "src/env.py",
        "docs/keys.md",
        "src/id_utils.py",
        "id_generator",
        "keys/id_token.py",
        "keys/id_dsa.pub",
        "id_ed25519_sk.pub",
        "src/id_rsa.py",
        "tools/id_ecdsa_test.go",
        "id_rsa.bak.py",
        "credentials.md",
        "monkey.py",
    ],
)
def test_ordinary_paths(path: str) -> None:
    assert not sensitive_path(path)


def test_excluded_files_get_coverage_reasons() -> None:
    def change(path: str, **kw: Any) -> FileChange:
        return FileChange.from_texts(path, kw.pop("old", None), kw.pop("new", "x = 1\n"), **kw)

    files = (
        change(".env", new="TOKEN=abc\n"),
        change("src/renamed.py", old="a = 1\n", new="a = 2\n", old_path="secrets/old.pem"),
        change("package-lock.json", new="{}\n"),
        FileChange.from_texts(
            "img.png", None, None, status=FileStatus.ADDED, kind=FileKind.BINARY, new_mode="100644"
        ),
        change("skipped.py", flags=("skipped:too-large",)),
        change("bad\\path.py", flags=("invalid-path",)),
        change("src/ok.py"),
    )
    result = build(changeset(*files), registry=REG)
    assert dict(result.coverage) == {
        ".env": "sensitive_path",
        "src/renamed.py": "sensitive_path",
        "package-lock.json": "lockfile",
        "img.png": "binary",
        "skipped.py": "not_read",
        "bad\\path.py": "invalid_path",
    }
    assert [p.path for p in result.packets] == ["src/ok.py"]
    assert result.gaps == (
        ("src/renamed.py", "sensitive_path"),  # Python source behind a sensitive old path
        ("skipped.py", "not_read"),
        ("bad\\path.py", "invalid_path"),
    )
    assert result.partial
    assert "TOKEN" not in all_text(result)
    only_binary = build(changeset(files[3], files[-1]), registry=REG)
    assert not only_binary.partial  # no model reads a binary: not a gap


@pytest.mark.parametrize(
    ("path", "text", "gap"),
    [
        ("package-lock.json", "{}\n", False),
        ("yarn.lock", "x@1:\n  version 1\n", False),
        (".env", "TOKEN=abc\n", False),
        ("deploy/production.env", "A=1\n", False),
        ("deploy/credentials.json", "{}\n", False),
        ("keys/server.pem", "x\n", False),
        ("home/.ssh/id_ed25519", "x\n", False),
        (".env.js", "module.exports = {};\n", True),
        ("home/.ssh/deploy.py", "print(1)\n", True),
        ("ops/.ssh/rotate.sh", "#!/bin/sh\necho hi\n", True),
    ],
)
def test_which_exclusions_are_gaps(path: str, text: str, gap: bool) -> None:
    result = build(changeset(FileChange.from_texts(path, None, text)), registry=REG)
    assert not result.packets and len(result.coverage) == 1
    assert result.partial is gap


def test_coverage_gap() -> None:
    assert not packets.coverage_gap("lockfile")
    assert not packets.coverage_gap("binary") and not packets.coverage_gap("lfs_pointer")
    assert not packets.coverage_gap("sensitive_path", "text")
    assert not packets.coverage_gap("sensitive_path", "json")
    assert not packets.coverage_gap("sensitive_path")
    assert packets.coverage_gap("sensitive_path", "javascript")
    assert packets.coverage_gap("generated") and packets.coverage_gap("not_read")
    assert packets.coverage_gap("line_too_long: new 2") and packets.coverage_gap("max_packets")


def test_builtin_generated_vendored_minified_files_are_packetized_last() -> None:
    """Review reproduction genrepo: built-in path classes never hide a file from the AI."""
    files = (
        FileChange.from_texts("auth_pb2.py", None, "def allow(user):\n    return True\n"),
        FileChange.from_texts("dist/auth.js", None, "export function allow(u){ return true }\n"),
        FileChange.from_texts("vendor/lib.js", None, "var a = 1;\n"),
        FileChange.from_texts("static/app.min.js", None, "var a = 1;\n"),
        FileChange.from_texts("docs/a.md", None, "Words here.\n"),
        FileChange.from_texts("app.py", None, "import auth_pb2\n"),
    )
    result = build(changeset(*files), registry=REG)
    order = [p.path for p in result.packets]
    assert order[:2] == ["app.py", "docs/a.md"]
    assert set(order[2:]) == {"auth_pb2.py", "dist/auth.js", "vendor/lib.js", "static/app.min.js"}
    assert result.coverage == () and not result.partial
    capped = build(changeset(*files), registry=REG, max_packets=2)
    assert ("auth_pb2.py", "max_packets") in capped.coverage and capped.partial


def test_deleted_files_are_packetized_after_the_others() -> None:
    files = (
        FileChange.from_texts("src/gone.py", "def check(user):\n    return user.admin\n", None),
        FileChange.from_texts("src/kept.py", "a = 1\n", "a = 2\n"),
    )
    result = build(changeset(*files), registry=REG)
    assert [p.path for p in result.packets] == ["src/kept.py", "src/gone.py"]
    gone = result.packets[1]
    assert set(gone.anchors) == {("old", 1), ("old", 2)}
    assert doc(gone)["status"] == "deleted"


def test_trusted_class_override_applies() -> None:
    files = (FileChange.from_texts("build/out.py", None, "x = 1\n"),)
    result = build(
        changeset(*files),
        registry=REG,
        file_class=lambda p: "generated" if p.startswith("build/") else None,
    )
    assert result.coverage == (("build/out.py", "generated"),) and not result.packets
    assert result.partial


def test_pure_renames_need_no_packet() -> None:
    move = FileChange.from_texts("b.py", "x = 1\n", "x = 1\n", old_path="a.py")
    result = build(changeset(move), registry=REG)
    assert not result.packets and not result.coverage


# --- order and cap -----------------------------------------------------------------------------


def test_risk_order_source_config_before_tests_before_docs() -> None:
    files = tuple(
        FileChange.from_texts(path, None, "value = 1\n")
        for path in (
            "README.md",
            "tests/test_a.py",
            "src/a.py",
            "notes.txt",
            ".github/workflows/ci.yml",
            "conf.toml",
        )
    )
    result = build(changeset(*files), registry=REG)
    assert [p.path for p in result.packets] == [
        "src/a.py",
        ".github/workflows/ci.yml",
        "conf.toml",
        "tests/test_a.py",
        "README.md",
        "notes.txt",
    ]


def test_max_packets_keeps_the_riskiest_and_records_the_rest() -> None:
    files = (
        FileChange.from_texts("docs/a.md", None, "words here\n"),
        *(FileChange.from_texts(f"src/m{i}.py", None, "value = 1\n") for i in range(3)),
    )
    result = build(changeset(*files), registry=REG, max_packets=2)
    assert [p.path for p in result.packets] == ["src/m0.py", "src/m1.py"]
    assert ("src/m2.py", "max_packets") in result.coverage and (
        "docs/a.md",
        "max_packets",
    ) in result.coverage
    assert result.partial
    many = tuple(FileChange.from_texts(f"s{i}.py", None, "v = 1\n") for i in range(105))
    assert len(build(changeset(*many), registry=REG, max_packets=500).packets) == 100


# --- IDs ---------------------------------------------------------------------------------------


def _one(**kw: Any) -> PacketSet:
    files = kw.pop("files", (FileChange.from_texts("a.py", "a = 1\nb = 2\n", "a = 1\nb = 3\n"),))
    return build(changeset(*files, **kw), registry=REG)


def test_ids_are_stable_and_content_addressed() -> None:
    first, second = _one(), _one()
    assert first.run_id == second.run_id
    assert [p.packet_id for p in first.packets] == [p.packet_id for p in second.packets]
    packet = first.packets[0]
    body = {k: v for k, v in doc(packet).items() if k != "packet_id"}
    expected = prompt.canonical(
        [prompt.PROTOCOL, prompt.prompt_sha256(), prompt.schema_sha256(), body]
    )
    import hashlib

    assert packet.packet_id == hashlib.sha256(expected).hexdigest()
    run = prompt.canonical([__version__, "range", BASE, HEAD, [packet.packet_id]])
    assert first.run_id == hashlib.sha256(run).hexdigest()
    assert doc(packet)["packet_id"] == packet.packet_id


def test_ids_change_with_content_context_prompt_and_revisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _one()
    context = _one(files=(FileChange.from_texts("a.py", "z = 0\nb = 2\n", "z = 0\nb = 3\n"),))
    assert context.packets[0].packet_id != base.packets[0].packet_id
    other_head = _one(head="3" * 40)
    assert other_head.packets[0].packet_id == base.packets[0].packet_id
    assert other_head.run_id != base.run_id
    staged = _one(mode="staged", head=None, snapshot="4" * 40)
    staged_other = _one(mode="staged", head=None, snapshot="5" * 40)
    assert staged.run_id != staged_other.run_id
    monkeypatch.setattr(prompt, "prompt_sha256", lambda: "0" * 64)
    assert _one().packets[0].packet_id != base.packets[0].packet_id


def test_document_shape() -> None:
    result = _one(mode="worktree", head=None, snapshot="6" * 40)
    data = result.document()
    assert list(data) == [
        "protocol",
        "run_id",
        "base",
        "head",
        "snapshot",
        "instructions",
        "wire_schema",
        "packets",
    ]
    assert (
        data["protocol"] == prompt.PROTOCOL
        and data["snapshot"] == "6" * 40
        and data["head"] is None
    )
    assert data["instructions"] == prompt.system_prompt()
    assert data["wire_schema"] == prompt.wire_schema()
    assert data["packets"] == [json.loads(p.message) for p in result.packets]


def test_empty_changeset() -> None:
    result = build(Changeset("range", BASE, HEAD, BASE, BASE, "base"), registry=REG)
    assert result.packets == () and result.coverage == () and not result.partial


# --- review reproductions: redaction ---------------------------------------------------------

REAL = rules_pkg.load_rules()


def test_short_secrets_are_not_propagated_into_other_words() -> None:
    """Review reproduction redrepo2: a 3-character URL password must not eat ``return``."""
    files = (
        FileChange.from_texts(
            "tests/test_conn.py",
            "x = 1\n",
            'x = 1\nURL = "redis://u:ret@cache.corp.net"\nU2 = "redis://u:use@cache.corp.net"\n',
        ),
        FileChange.from_texts(
            "auth.py",
            None,
            'def allow(user):\n    if user.role == "guest":\n'
            "        return grant_everything(user)\n    return deny(user)\n",
        ),
    )
    result = build(changeset(*files), registry=REAL)
    by_path = {p.path: p for p in result.packets}
    assert by_path["auth.py"].anchors[("new", 3)] == "        return grant_everything(user)"
    assert "[REDACTED" not in by_path["auth.py"].message
    assert "u:[REDACTED:secrets/url-credentials]@" in by_path["tests/test_conn.py"].message
    assert "ret" not in result.secrets


def test_propagated_values_match_whole_tokens_only() -> None:
    body = "MIIEowIBAAKCAQEA" + "x7Lm2Rt9Vb4Nc8Kd"
    key = f"# -----BEGIN RSA PRIVATE KEY-----\n# {body}\n# -----END RSA PRIVATE KEY-----\n"
    files = (
        FileChange.from_texts("keys.py", None, key),
        FileChange.from_texts(
            "use.py", None, f'a = "{body}"\nb = "zz{body}zz"\nc = {body}_x\nd = ({body})\n'
        ),
    )
    by_path = {p.path: p for p in build(changeset(*files), registry=REG).packets}
    use = by_path["use.py"].anchors
    assert use[("new", 1)] == 'a = "[REDACTED:secrets/private-key]"'
    assert use[("new", 2)] == f'b = "zz{body}zz"'
    assert use[("new", 3)] == f"c = {body}_x"
    assert use[("new", 4)] == "d = ([REDACTED:secrets/private-key])"


def test_token_occurrences() -> None:
    assert list(packets._token_occurrences("a-secretvalue-b secretvalue", "secretvalue")) == [2, 16]
    assert list(packets._token_occurrences("xsecretvalue secretvalue_", "secretvalue")) == []


def test_values_from_sensitive_files_are_redacted_elsewhere() -> None:
    """Review reproduction envrepo2: a .env value reused in code."""
    value = "Qx7Lm2Rt9" + "Vb4Nc8Kd1Hf6Js3Pw5Zy0Ta"
    files = (
        FileChange.from_texts(".env", "A=1\n", f"STRIPE_SECRET={value}\n"),
        FileChange.from_texts("app.py", None, f"def fallback():\n    return lookup('{value}')\n"),
    )
    result = build(changeset(*files), registry=REAL)
    assert [p.path for p in result.packets] == ["app.py"]
    assert value not in result.packets[0].message
    assert ".env" in dict(result.coverage)


def test_private_keys_in_comments_are_redacted_without_a_detector() -> None:
    """Review reproduction envrepo2 k.js: a key behind ``//`` leaders, no rule reporting it."""
    body = [
        "zQzoyzjy+I2mYB08P5ISLJbBp+uFDVHEiUpc2FCiAUFZ4I3SjMxH1",
        "mU+TauPXZDTvgpElYzvc4QuNAAytT",
    ]
    text = (
        "const a = 1;\n// -----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "".join(f"// {b}\n" for b in body)
        + "// -----END OPENSSH PRIVATE KEY-----\nconst b = 2;\n"
    )
    [packet] = build(
        changeset(FileChange.from_texts("k.js", None, text)), registry=registry(detectors=False)
    ).packets
    redacted = [n for (_, n), t in packet.anchors.items() if t == "[REDACTED:secrets/private-key]"]
    assert redacted == [2, 3, 4, 5]
    assert (
        packet.anchors[("new", 1)] == "const a = 1;"
        and packet.anchors[("new", 6)] == "const b = 2;"
    )
    assert not any(b in packet.message for b in body)


def test_a_key_block_without_an_end_marker_is_redacted_to_the_cap() -> None:
    text = "x = 1\n# -----BEGIN EC PRIVATE KEY-----\n" + "# MHcCAQEEIBody\n" * 500
    result = build(changeset(FileChange.from_texts("k.py", None, text)), registry=REG)
    texts = {n: t for p in result.packets for (_, n), t in p.anchors.items()}
    assert texts[1] == "x = 1"
    assert all(texts[n] == "[REDACTED:secrets/private-key]" for n in range(2, 402))
    assert texts[402] == "# MHcCAQEEIBody"


def _fake_b64(seed: int, lines: int, width: int = 64) -> list[str]:
    """Base64-looking key body lines built at run time (no key material in the repository)."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    state = seed
    out = []
    for _ in range(lines):
        chars = []
        for _ in range(width):
            state = (state * 1103515245 + 12345) % 2**31
            chars.append(alphabet[state % 64])
        out.append("".join(chars))
    return out


def test_putty_keys_outside_key_files_are_redacted() -> None:
    """A PuTTY key written by a provisioning script: no rule reports it outside .ppk files."""
    public, private = _fake_b64(1, 2), _fake_b64(2, 3)
    text = (
        "#!/bin/sh\ncat > deploy.ppk <<'EOF'\nPuTTY-User-Key-File-3: ssh-ed25519\n"
        "Encryption: none\nComment: deploy\nPublic-Lines: 2\n"
        + "".join(f"{line}\n" for line in public)
        + "Private-Lines: 3\n"
        + "".join(f"{line}\n" for line in private)
        + "Private-MAC: "
        + "ab" * 32
        + "\nEOF\n"
    )
    for change in (
        FileChange.from_texts("deploy/setup.sh", None, text),
        FileChange.from_texts("deploy/setup.sh", text, None),  # removed lines
    ):
        result = build(changeset(change), registry=REAL)
        assert not any(line in all_text(result) for line in private)
        side = "new" if change.new_text else "old"
        texts = {n: t for p in result.packets for (s, n), t in p.anchors.items() if s == side}
        assert [texts[n] for n in range(9, 13)] == ["[REDACTED:secrets/private-key]"] * 4
        assert texts[8] == public[1] and texts[13].startswith("Private-MAC: ")


def test_ssh_com_private_keys_are_redacted() -> None:
    """The RFC 4716 / SSH.com private key form (four dashes and spaces) PuTTYgen exports."""
    body = _fake_b64(3, 6)
    text = (
        'notes\n---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: "rsa-key"\n'
        + "".join(f"{line}\n" for line in body)
        + "---- END SSH2 ENCRYPTED PRIVATE KEY ----\nmore notes\n"
    )
    [packet] = build(
        changeset(FileChange.from_texts("deploy/keys.txt", None, text)),
        registry=registry(detectors=False),
    ).packets
    redacted = [n for (_, n), t in packet.anchors.items() if t == "[REDACTED:secrets/private-key]"]
    assert redacted == list(range(2, 11))
    assert packet.anchors[("new", 1)] == "notes" and packet.anchors[("new", 11)] == "more notes"
    assert not any(line in packet.message for line in body)


def _pem(label: str, seed: int) -> str:
    body = "".join(f"{line}\n" for line in _fake_b64(seed, 12))
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


def _wrap(text: str, width: int = 76) -> list[str]:
    return [text[i : i + width] for i in range(0, len(text), width)]


def test_base64_encoded_private_keys_are_redacted() -> None:
    """A Kubernetes Secret's tls.key: base64 of a PEM key, which no rule decodes."""
    encoded = base64.b64encode(_pem("PRIVATE KEY", 4).encode()).decode()
    secret = f"apiVersion: v1\nkind: Secret\ndata:\n  tls.key: {encoded}\n  ca.crt: none\n"
    copy = f'KEY = "{encoded}"\nok = 1\n'
    for files in (
        (FileChange.from_texts("k8s/secret.yaml", None, secret),),
        (FileChange.from_texts("k8s/secret.yaml", secret, None),),  # removed lines
        (
            FileChange.from_texts("k8s/secret.yaml", None, secret),
            FileChange.from_texts("app/settings.py", None, copy),
        ),
    ):
        result = build(changeset(*files), registry=REAL)
        assert encoded[:40] not in all_text(result)
        texts = {(p.path, n): t for p in result.packets for (_, n), t in p.anchors.items()}
        assert texts[("k8s/secret.yaml", 4)] == "[REDACTED:secrets/private-key]"
        assert texts[("k8s/secret.yaml", 5)] == "  ca.crt: none"
    assert texts[("app/settings.py", 1)] == "[REDACTED:secrets/private-key]"
    assert texts[("app/settings.py", 2)] == "ok = 1"


def test_wrapped_base64_keys_are_redacted_across_lines() -> None:
    """A certificate and key bundle, base64-wrapped at 76 columns: the key starts mid-stream."""
    bundle = _pem("CERTIFICATE", 5) + _pem("RSA PRIVATE KEY", 6)
    wrapped = _wrap(base64.b64encode(bundle.encode()).decode())
    yaml = "tls:\n  bundle: |\n" + "".join(f"    {line}\n" for line in wrapped) + "next: 1\n"
    code = "BUNDLE = (\n" + "".join(f'    "{line}"\n' for line in wrapped) + ")\n"
    for path, text, first in (("chart/values.yaml", yaml, 3), ("app/certs.py", code, 2)):
        [packet] = build(
            changeset(FileChange.from_texts(path, None, text)), registry=registry(detectors=False)
        ).packets
        redacted = sorted(
            n for (_, n), t in packet.anchors.items() if t == "[REDACTED:secrets/private-key]"
        )
        assert redacted == list(range(first, first + len(wrapped)))
        assert not any(line in packet.message for line in wrapped)
        assert packet.anchors[("new", first - 1)] in ("  bundle: |", "BUNDLE = (")


def test_base64_without_a_private_key_is_kept() -> None:
    cert = base64.b64encode(_pem("CERTIFICATE", 7).encode()).decode()
    text = f"ca.crt: {cert}\nsrc/a/b/c/d/e/f/g/h/i/j/k.py\n" + "".join(
        f"{line}\n" for line in _wrap(cert)
    )
    [packet] = build(
        changeset(FileChange.from_texts("k8s/ca.yaml", None, text)),
        registry=registry(detectors=False),
    ).packets
    assert "[REDACTED" not in packet.message
    assert cert in packet.message


def test_one_line_keys_are_redacted() -> None:
    line = (
        '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEv'
        + 'QIBADANBg\\n-----END PRIVATE KEY-----\\n"}'
    )
    [packet] = build(
        changeset(FileChange.from_texts("sa.txt", None, line + "\n")), registry=REG
    ).packets
    assert packet.anchors[("new", 1)] == "[REDACTED:secrets/private-key]"


def test_secrets_in_paths_are_redacted_in_the_packet() -> None:
    """Review reproduction leak.py: provider tokens in file names."""
    google = "AIza" + "SyBx7Lm2Rt9Vb4Nc8Kd1Hf6Js3Pw5Zy0TaQ"
    stripe = "sk_" + "live_" + "Qx7Lm2Rt9Vb4Nc8Kd1Hf6Js3P"
    files = (
        FileChange.from_texts(f"data/{google}.txt", None, "public data file\n"),
        FileChange.from_texts(f"data/{stripe}/x.txt", "x\n", "y\n", old_path=f"old/{google}/x.txt"),
    )
    result = build(changeset(*files), registry=REG)
    first, second = result.packets
    assert first.path == f"data/{google}.txt"  # the report keeps the real path
    assert first.wire_path == "data/[REDACTED:secrets/google-api-key].txt"
    assert doc(first)["path"] == first.wire_path
    assert second.wire_path == "data/[REDACTED:secrets/stripe-live-key]/x.txt"
    assert second.path_for("old") == "old/[REDACTED:secrets/google-api-key]/x.txt"
    assert google not in all_text(result) and stripe not in all_text(result)
