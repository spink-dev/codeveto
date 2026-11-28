"""The untrusted-text sanitizer (SPEC 8.1): terminal, JSON, workflow commands, Markdown."""

from __future__ import annotations

import json
import re
import unicodedata

import pytest

from codeveto.render import safe

ESC = "\x1b"
CSI = "\x9b"
RLO = "\u202e"
LRI = "\u2066"
ZWSP = "\u200b"
LS, PS = "\u2028", "\u2029"
TAG_A = "\U000e0041"
SURROGATE = "\udcff"
HOSTILE = [ESC, CSI, "\x07", "\x7f", RLO, LRI, ZWSP, LS, PS, TAG_A, SURROGATE, "\n", "\r", "\0"]


def _raw_unsafe(text: str) -> list[str]:
    return [ch for ch in text if unicodedata.category(ch) in safe.UNSAFE_CATEGORIES]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (f"{ESC}[31mred{ESC}[0m", "\\x1b[31mred\\x1b[0m"),
        (f"{CSI}2J", "\\x9b2J"),
        (f"admin{RLO}gpj.exe", "admin\\u202egpj.exe"),
        (f"a{LRI}b", "a\\u2066b"),
        ("src/evil\nfile.py", "src/evil\\nfile.py"),
        ("a\r\nb\tc", "a\\r\\nb\\tc"),
        (f"x{LS}y{PS}z", "x\\u2028y\\u2029z"),
        (f"tag{TAG_A}", "tag\\U000e0041"),
        (f"zero{ZWSP}width", "zero\\u200bwidth"),
        (f"bytes{SURROGATE}", "bytes\\udcff"),
        ("nul\0", "nul\\x00"),
    ],
)
def test_text_escapes_controls_format_and_separators(value: str, expected: str) -> None:
    out = safe.text(value)
    assert out == expected
    assert not _raw_unsafe(out)
    out.encode("utf-8")  # always encodable


@pytest.mark.parametrize("value", ["plain ascii", "café über", "日本語", "emoji 🎉", "a  b", ""])
def test_text_keeps_printable_text(value: str) -> None:
    assert safe.text(value) == value


def test_text_handles_none_and_non_strings() -> None:
    assert safe.text(None) == ""
    assert safe.text(42) == "42"


def test_text_caps_after_escaping() -> None:
    assert safe.text("abcdefgh", 5) == "abcd…"
    assert safe.text("abcdefgh", 5, "...") == "ab..."
    assert safe.text("abc", 5) == "abc"
    assert len(safe.text(ESC * 50, 10)) == 10


def test_truncate_edges() -> None:
    assert safe.truncate("abc", 0) == ""
    assert safe.truncate("abcdef", 2, "...") == ".."
    assert safe.truncate("abcdef", 6) == "abcdef"


def test_every_hostile_character_is_escaped_in_one_string() -> None:
    value = "".join(HOSTILE) + "visible"
    out = safe.text(value)
    assert not _raw_unsafe(out)
    assert out.endswith("visible")


# --- JSON -----------------------------------------------------------------------------


def test_json_text_escapes_unsafe_characters_and_keeps_the_data() -> None:
    data = {"path": f"a{RLO}b{LS}c", "snippet": f"{CSI}x{ESC}y\x7f{TAG_A}{SURROGATE}", "ok": "日本"}
    serialized = json.dumps(data, indent=2, ensure_ascii=False)
    out = safe.json_text(serialized)
    body = out.replace("\n", "")
    assert not _raw_unsafe(body)
    assert "日本" in out  # printable text stays readable
    assert json.loads(out) == data
    assert "\\ud83f\\udc41" not in out  # tag char as a correct surrogate pair
    assert "\\udb40\\udc41" in out


# --- GitHub workflow commands ----------------------------------------------------------


def test_workflow_data_escapes_percent_and_line_breaks() -> None:
    assert safe.workflow_data("100%") == "100%25"
    assert safe.workflow_data("a\r\nb") == "a%0D%0Ab"
    injected = safe.workflow_data("x\n::error::pwned")
    assert "\n" not in injected and injected == "x%0A::error::pwned"
    assert safe.workflow_data(f"{ESC}[1m") == "\\x1b[1m"
    assert safe.workflow_data(None) == ""


def test_workflow_property_also_escapes_colon_and_comma() -> None:
    assert safe.workflow_property("a:b,c%d\n") == "a%3Ab%2Cc%25d%0A"
    assert safe.workflow_property("src/x.py,line=1::") == "src/x.py%2Cline=1%3A%3A"


# --- Markdown -------------------------------------------------------------------------


def test_md_code_uses_a_fence_longer_than_any_backtick_run() -> None:
    out = safe.md_code("a ``` b")
    assert out == "````a ``` b````"
    assert safe.md_code("plain") == "`plain`"
    assert safe.md_code("`edge`") == "`` `edge` ``"
    assert safe.md_code("") == "` `"


def test_md_code_breaks_mentions_references_and_line_breaks() -> None:
    out = safe.md_code("@octocat fixes #12\n[x](https://evil.example)")
    assert "@\u200coctocat" in out and "#\u200c12" in out
    assert "\n" not in out and "\\n" in out
    assert re.fullmatch(r"`[^`]*`", out)  # one code span, so no link is rendered


def test_md_code_in_tables_escapes_pipes_and_caps() -> None:
    assert safe.md_code("a|b", table=True) == "`a\\|b`"
    assert len(safe.md_code("x" * 5000)) <= safe.MD_FIELD_CAP + 2


def test_md_pre_cannot_be_closed_by_its_content() -> None:
    content = "line one\n```\n<script>alert(1)</script>\n````\n@team"
    out = safe.md_pre(content, info="python")
    lines = out.split("\n")
    fence = lines[-1]
    assert lines[0] == fence + "python"
    assert set(fence) == {"`"} and len(fence) == 5
    assert all(line != fence for line in lines[1:-1])
    assert "@\u200cteam" in out


def test_md_pre_escapes_controls_and_caps() -> None:
    out = safe.md_pre(f"{ESC}[2J{RLO}", limit=50)
    assert ESC not in out and RLO not in out
    assert len(safe.md_pre("y" * 10_000)) < safe.MD_SNIPPET_CAP + 20


def test_html_code_is_inert_html_and_markdown() -> None:
    out = safe.html_code('<img src=x onerror="a">[x](https://e.example) @u `t` *b*')
    assert out.startswith("<code>") and out.endswith("</code>")
    inner = out[len("<code>") : -len("</code>")]
    assert not set(inner) & set('<>"`*[]()')
    assert "&lt;img" in inner and "@\u200cu" in inner


def test_cap_comment_stays_below_cap_and_never_cuts_a_part() -> None:
    parts = [safe.md_pre("z" * 900) for _ in range(200)]
    out = safe.cap_comment(parts, cap=10_000)
    assert len(out) <= 10_000
    assert out.endswith("more item(s) omitted")
    kept = out.split("\n")
    assert kept.count("````") == 0  # fences stay balanced: every kept block is whole
    assert out.count("```") % 2 == 0
    assert safe.cap_comment(["a", "b"]) == "a\nb"


def test_cap_comment_default_is_below_github_limit() -> None:
    assert safe.MD_COMMENT_CAP < 65_000
    out = safe.cap_comment(["x" * 1000] * 100)
    assert len(out) <= safe.MD_COMMENT_CAP
