"""Verification of AI responses (SPEC 9.3): strict parsing and every rejection reason."""

from __future__ import annotations

import json
from typing import Any

import pytest
from aidata import SECRET, answer, changeset, finding, registry

from codeveto.ai import prompt
from codeveto.ai.packets import Packet, build
from codeveto.ai.verify import REASONS, ResponseError, Verifier, normalize_quote, parse, trivial
from codeveto.model import FileChange

OLD = (
    "def total(items):\n"
    "    count = 0\n"
    "    for i in range(len(items) - 1):\n"
    "        count += items[i]\n"
    "    return count\n"
)
NEW = (
    "def total(items):\n"
    "    count = 0\n"
    "    for i in range(len(items) - 2):\n"
    "        count += items[i]\n"
    "\tlog('caf\xe9')\n"
    "    }\n"
    f"    key = '{SECRET}'\n"
    "    return count\n"
)


@pytest.fixture
def packet() -> Packet:
    change = FileChange.from_texts("src/new.py", OLD, NEW, old_path="src/old.py")
    [p] = build(changeset(change), registry=registry()).packets
    return p


def check(
    packet: Packet, *items: Any, verifier: Verifier | None = None
) -> tuple[list[Any], list[Any]]:
    return (verifier or Verifier(secrets=(SECRET,))).check(packet, list(items))


def reasons(packet: Packet, *items: Any) -> list[str]:
    verified, rejections = check(packet, *items)
    assert not verified
    return [r.reason for r in rejections]


def test_the_reason_enum_is_fixed() -> None:
    assert REASONS == (
        "unknown_packet",
        "stale_run",
        "path_mismatch",
        "line_not_changed",
        "quote_mismatch",
        "trivial_anchor",
        "schema",
        "bounds",
        "url_in_text",
        "duplicate",
    )


def test_a_valid_finding_is_verified_with_canonical_paths(packet: Packet) -> None:
    verified, rejections = check(
        packet, finding(packet, "new", 3), finding(packet, "old", 3, category="testing")
    )
    assert rejections == []
    new, old = verified
    assert (new.path, new.old_path, new.side, new.line) == ("src/new.py", "src/old.py", "new", 3)
    assert new.text == "    for i in range(len(items) - 2):"
    assert (old.path, old.side, old.line, old.category) == ("src/new.py", "old", 3, "testing")


# --- each rejection reason ------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"extra": 1},
        {"line": "3"},
        {"line": True},
        {"line": 3.0},
        {"line": 0},
        {"line": -2},
        {"side": "both"},
        {"category": "style"},
        {"severity": "critical"},
        {"title": None},
    ],
)
def test_schema(packet: Packet, change: dict[str, Any]) -> None:
    assert reasons(packet, finding(packet, "new", 3, **change)) == ["schema"]


def test_schema_missing_field_and_non_object(packet: Packet) -> None:
    item = finding(packet, "new", 3)
    del item["quote"]
    assert reasons(packet, item, "not an object", [1]) == ["schema"] * 3


@pytest.mark.parametrize(
    "change",
    [
        {"title": "x" * 121},
        {"title": "   "},
        {"explanation": ""},
        {"explanation": "e" * 601},
        {"suggestion": "s" * 601},
    ],
)
def test_bounds(packet: Packet, change: dict[str, Any]) -> None:
    assert reasons(packet, finding(packet, "new", 3, **change)) == ["bounds"]


def test_bounds_at_the_limits_pass(packet: Packet) -> None:
    item = finding(packet, "new", 3, title="t" * 120, explanation="e" * 600, suggestion="s" * 600)
    assert check(packet, item)[1] == []


def test_more_than_eight_findings_are_cut(packet: Packet) -> None:
    items = [finding(packet, "new", 3, category=c) for c in prompt.CATEGORIES]
    items.append(finding(packet, "old", 3))
    verified, rejections = check(packet, *items)
    assert len(verified) == 8
    assert [(r.reason, r.detail) for r in rejections] == [
        ("bounds", "1 finding(s) beyond the 8-finding limit")
    ]


def test_unknown_packet(packet: Packet) -> None:
    assert reasons(packet, finding(packet, "new", 3, packet_id="f" * 64)) == ["unknown_packet"]
    verified, rejections, error = Verifier().response(
        packet, json.dumps({"packet_id": "f" * 64, "findings": []})
    )
    assert (verified, error) == ([], "unknown_packet")
    assert rejections[0].reason == "unknown_packet"


def test_path_mismatch(packet: Packet) -> None:
    assert (
        reasons(
            packet,
            finding(packet, "new", 3, path="src/old.py"),
            finding(packet, "old", 3, path="src/new.py"),
            finding(packet, "new", 3, path="other.py"),
        )
        == ["path_mismatch"] * 3
    )


def test_line_not_changed(packet: Packet) -> None:
    context = finding(packet, "new", 3, line=1, quote="def total(items):")
    wrong_side = finding(
        packet, "new", 3, side="old", path="src/old.py", line=5, quote="    return count"
    )
    outside = finding(packet, "new", 3, line=999)
    assert reasons(packet, context, wrong_side, outside) == ["line_not_changed"] * 3


def test_trivial_anchor(packet: Packet) -> None:
    assert reasons(packet, finding(packet, "new", 6)) == ["trivial_anchor"]


def test_quote_mismatch(packet: Packet) -> None:
    assert (
        reasons(
            packet,
            finding(packet, "new", 3, quote="for i in range(len(items) - 1):"),
            finding(packet, "new", 3, quote="for i in range(len(items)  - 2):"),
            finding(packet, "new", 3, quote="for i in range"),
            finding(packet, "new", 7, quote=f"key = '{SECRET}'"),
        )
        == ["quote_mismatch"] * 4
    )


@pytest.mark.parametrize(
    "text",
    [
        "See https://example.invalid/advisory for details.",
        "Docs at www.example.org explain it.",
        "Read [the advisory](https://example.invalid).",
        "Read [the advisory](/docs/a).",
        "Look at ![diagram](x.png).",
        "Write to mailto:someone@example.invalid now.",
        'Click <a href="x">here</a>.',
        "Run ftp://host/file to fetch it.",
    ],
)
def test_url_in_text(packet: Packet, text: str) -> None:
    for field in ("title", "explanation", "suggestion"):
        value = text[:120] if field == "title" else text
        assert reasons(packet, finding(packet, "new", 3, **{field: value})) == ["url_in_text"]


@pytest.mark.parametrize(
    "text",
    [
        "see _https://evil.example/x_",
        "foo_https://evil.example/x",
        "see _www.evil.example now",
        "x _javascript:alert(1)",
        "x javascript: alert(1)",
        "load data:text/html,hi",
        "[a][1] then [1]: //evil.example",
        "see //evil.example/x",
        "<https://evil.example>",
        "https\N{FULLWIDTH COLON}//evil.example",
        "ht\N{SOFT HYPHEN}tps://evil.example",
        "s3://bucket/key is world readable",
    ],
)
def test_links_after_any_boundary_are_rejected(packet: Packet, text: str) -> None:
    """Review reproduction verify_attacks.py: GFM autolinks after ``_`` and friends."""
    assert reasons(packet, finding(packet, "new", 3, explanation=text)) == ["url_in_text"]


@pytest.mark.parametrize("field", ["title", "explanation", "suggestion"])
@pytest.mark.parametrize(
    "value", ["\N{ZERO WIDTH SPACE}", "\x01", " \t\n ", "\N{RIGHT-TO-LEFT OVERRIDE}\x7f"]
)
def test_bounds_are_checked_after_cleaning(packet: Packet, field: str, value: str) -> None:
    assert reasons(packet, finding(packet, "new", 3, **{field: value})) == ["bounds"]


def test_bounds_count_the_cleaned_text(packet: Packet) -> None:
    padded = "x" + "\N{ZERO WIDTH SPACE}" * 200 + "y"  # 202 raw characters, "x y" when cleaned
    [v], rejections = check(packet, finding(packet, "new", 3, title=padded))
    assert rejections == [] and v.title == "x y"


def test_urls_hidden_by_format_characters_are_found(packet: Packet) -> None:
    hidden = "See ht\N{ZERO WIDTH SPACE}tps:\N{SOFT HYPHEN}//example.invalid now."
    assert reasons(packet, finding(packet, "new", 3, explanation=hidden)) == ["url_in_text"]


@pytest.mark.parametrize(
    "text",
    [
        "matrix[i][j] is read out of bounds when j == width.",
        "callbacks[i](event) is called after the handler was removed.",
        "If x < a the loop never ends.",
        "The data: field is never validated.",
    ],
)
def test_code_prose_is_not_mistaken_for_links(packet: Packet, text: str) -> None:
    assert check(packet, finding(packet, "new", 3, explanation=text))[1] == []


def test_duplicate_within_and_across_packets(packet: Packet) -> None:
    verifier = Verifier()
    first = finding(packet, "new", 3)
    verified, rejections = check(packet, first, dict(first), verifier=verifier)
    assert len(verified) == 1 and [r.reason for r in rejections] == ["duplicate"]
    again, rejected = check(packet, dict(first), verifier=verifier)
    assert again == [] and rejected[0].reason == "duplicate"
    other_category = finding(packet, "new", 3, category="reliability")
    assert check(packet, other_category, verifier=verifier)[1] == []


# --- quote matching edge cases ---------------------------------------------------------------


def test_quotes_strip_only_ascii_spaces_and_tabs(packet: Packet) -> None:
    ok = [
        finding(packet, "new", 3, quote="for i in range(len(items) - 2):"),
        finding(
            packet, "new", 3, quote="\t for i in range(len(items) - 2):\t ", category="testing"
        ),
        finding(packet, "new", 5, quote="log('caf\xe9')"),
    ]
    assert check(packet, *ok)[1] == []
    nbsp = finding(packet, "new", 3, quote="\xa0for i in range(len(items) - 2):")
    newline = finding(packet, "new", 3, quote="for i in range(len(items) - 2):\n")
    assert reasons(packet, nbsp, newline) == ["quote_mismatch"] * 2


def test_quotes_are_nfc_normalised_and_cf_free(packet: Packet) -> None:
    decomposed = finding(packet, "new", 5, quote="log('cafe\N{COMBINING ACUTE ACCENT}')")
    zero_width = finding(
        packet,
        "new",
        3,
        quote="for i in\N{ZERO WIDTH SPACE} range(len(items) - 2):",
        category="testing",
    )
    bidi = finding(
        packet,
        "new",
        3,
        quote="\N{RIGHT-TO-LEFT OVERRIDE}for i in range(len(items) - 2):",
        category="security",
    )
    assert check(packet, decomposed, zero_width, bidi)[1] == []


def test_quotes_match_the_redacted_text(packet: Packet) -> None:
    redacted = packet.anchors[("new", 7)]
    assert SECRET not in redacted and "[REDACTED:secrets/fake-token]" in redacted
    assert check(packet, finding(packet, "new", 7, quote=redacted.strip()))[1] == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("}", True),
        ("    );", True),
        ("a + b", True),
        ("\xe9\xf1", True),
        ("x\N{ZERO WIDTH SPACE}y\N{ZERO WIDTH SPACE}", True),
        ("abc", False),
        ("  i += 1", True),
        ("  i += 12", False),
        ("\xe9\xf1\xfc", False),
    ],
)
def test_trivial(text: str, expected: bool) -> None:
    assert trivial(text) is expected


def test_normalize_quote() -> None:
    assert normalize_quote(" \tcafe\N{COMBINING ACUTE ACCENT}\N{ZERO WIDTH SPACE} \t") == "caf\xe9"
    assert normalize_quote("\xa0x") == "\xa0x"


# --- prose -----------------------------------------------------------------------------------


def test_prose_is_cleaned_and_redacted(packet: Packet) -> None:
    item = finding(
        packet,
        "new",
        3,
        title="Bound\x1b[31m is wrong",
        explanation=f"Leaks {SECRET}\N{LINE SEPARATOR}and"
        "\N{RIGHT-TO-LEFT OVERRIDE}loops.\n\nTwice.",
        suggestion="Use  - 1.\t",
    )
    [v], rejections = check(packet, item)
    assert rejections == []
    assert v.title == "Bound [31m is wrong"
    assert v.explanation == "Leaks [redacted] and loops. Twice."
    assert v.suggestion == "Use - 1."


# --- strict parsing --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ('{"packet_id": "a", "packet_id": "b", "findings": []}', "schema"),
        ('{"packet_id": "a", "findings": [NaN]}', "schema"),
        ('{"packet_id": "a", "findings": [Infinity]}', "schema"),
        ('{"packet_id": "a", "findings": [-Infinity]}', "schema"),
        ("not json", "schema"),
        ('{"packet_id": "a", "findings": []} trailing', "schema"),
        (b"\xff\xfe{}", "schema"),
        ("[" * 100_000 + "]" * 100_000, "schema"),
        ("[" * 513 + "]" * 513, "schema"),
        ('{"n": ' + "1" * 5000 + "}", "schema"),
        ('{"packet_id": "' + "a" * (300 * 1024) + '", "findings": []}', "bounds"),
    ],
)
def test_parse_is_strict(raw: str | bytes, reason: str) -> None:
    with pytest.raises(ResponseError) as caught:
        parse(raw)
    assert caught.value.reason == reason


def test_parse_accepts_a_bom_and_plain_json() -> None:
    assert parse('\N{ZERO WIDTH NO-BREAK SPACE}{"a": [1, 2.5, null]}') == {"a": [1, 2.5, None]}


def test_response_level_failures(packet: Packet) -> None:
    verifier = Verifier()
    for raw in (
        "[]",
        '{"packet_id": "x"}',
        '{"packet_id": 1, "findings": []}',
        '{"findings": [], "packet_id": "x", "x": 1}',
    ):
        verified, rejections, error = verifier.response(packet, raw)
        assert (verified, error, rejections[0].reason) == ([], "schema", "schema")
    good = verifier.response(packet, answer(packet, finding(packet, "new", 3)))
    assert len(good[0]) == 1 and good[2] is None


def test_findings_name_the_redacted_path_and_report_the_real_one() -> None:
    google = "AIza" + "SyBx7Lm2Rt9Vb4Nc8Kd1Hf6Js3Pw5Zy0TaQ"
    real = f"data/{google}/calc.py"
    [p] = build(
        changeset(FileChange.from_texts(real, None, "total = compute(items)\n")),
        registry=registry(),
    ).packets
    assert p.path == real and google not in p.path_for("new")
    [v], rejections = check(p, finding(p, "new", 1))
    assert rejections == [] and v.path == real
    assert reasons(p, finding(p, "new", 1, path=real)) == ["path_mismatch"]
