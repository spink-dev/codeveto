"""AI packets (SPEC 9.1): lines, context, splitting, redaction, exclusions, order, IDs."""

from __future__ import annotations

import json
from typing import Any

import pytest
from aidata import BASE, HEAD, SECRET, changeset, registry

from codeveto import __version__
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
        "id_rsa",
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
        "home/.ssh/id_ed25519.pub",
        "src/id_utils.py",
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
        change("vendor/lib.js", new="var a;\n"),
        change("static/app.min.js", new="var a;\n"),
        change("gen/api_pb2.py", new="x = 1\n"),
        FileChange.from_texts(
            "img.png", None, None, status=FileStatus.ADDED, kind=FileKind.BINARY, new_mode="100644"
        ),
        change("gone.py", old="x = 1\n", new=None),
        change("skipped.py", flags=("skipped:too-large",)),
        change("bad\\path.py", flags=("invalid-path",)),
        change("src/ok.py"),
    )
    result = build(changeset(*files), registry=REG)
    assert dict(result.coverage) == {
        ".env": "sensitive_path",
        "src/renamed.py": "sensitive_path",
        "package-lock.json": "lockfile",
        "vendor/lib.js": "vendored",
        "static/app.min.js": "minified",
        "gen/api_pb2.py": "generated",
        "img.png": "binary",
        "gone.py": "deleted",
        "skipped.py": "not_read",
        "bad\\path.py": "invalid_path",
    }
    assert [p.path for p in result.packets] == ["src/ok.py"]
    assert not result.partial  # deliberate exclusions only
    assert "TOKEN" not in all_text(result)


def test_trusted_class_override_applies() -> None:
    files = (FileChange.from_texts("build/out.py", None, "x = 1\n"),)
    result = build(
        changeset(*files),
        registry=REG,
        file_class=lambda p: "generated" if p.startswith("build/") else None,
    )
    assert result.coverage == (("build/out.py", "generated"),) and not result.packets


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
