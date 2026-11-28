"""Redaction tests (SPEC 5.3, 5.6)."""

from __future__ import annotations

import pytest

from codeveto.redact import MARKER, SpanError, redact_line, redact_text, secret_values

SECRET = "ghp" + "_" + "A1b2C3d4" * 4
OTHER = "xoxb" + "-" + "9" * 12


def test_marker_does_not_reveal_length() -> None:
    short = redact_text("a=XY", ["XY"])
    long = redact_text("a=" + "Z" * 40, ["Z" * 40])
    assert short == long == f"a={MARKER}"


def test_secret_values_resolve_spans() -> None:
    lines = (f'token = "{SECRET}"', "next line", f"tail {OTHER}")
    spans = ((1, 10, 10 + len(SECRET)), (3, 6, None))
    assert secret_values(lines, spans) == (SECRET, OTHER)


def test_secret_values_skip_empty_and_repeat_spans() -> None:
    lines = ("abc",)
    assert secret_values(lines, ((1, 4, None), (1, 1, 3), (1, 1, 3))) == ("ab",)


@pytest.mark.parametrize(
    "span",
    [(2, 1, None), (1, 5, None), (1, 1, 6)],
    ids=["line-past-end", "start-past-end", "end-past-end"],
)
def test_secret_values_reject_spans_outside_the_text(span: tuple[int, int, int | None]) -> None:
    with pytest.raises(SpanError):
        secret_values(("abc",), (span,))


def test_redact_line_by_columns_and_known_secrets() -> None:
    line = f"a={SECRET} b={OTHER} c={SECRET}"
    start = 3
    spans = ((7, 1, 2), (1, start, start + len(SECRET)))  # the first span is on another line
    assert redact_line(line, 1, spans, [OTHER]) == f"a={MARKER} b={MARKER} c={SECRET}"
    assert redact_line(line, 1, spans, [OTHER, SECRET]) == f"a={MARKER} b={MARKER} c={MARKER}"


def test_redact_line_to_end_of_line() -> None:
    assert (
        redact_line("-----BEGIN KEY-----MIIB", 1, ((1, 20, None),))
        == f"-----BEGIN KEY-----{MARKER}"
    )


def test_overlapping_secrets_merge_into_one_marker() -> None:
    assert redact_text("xxabcdefyy", ["abcd", "cdef"]) == f"xx{MARKER}yy"
    assert redact_text("aaaa", ["aa"]) == MARKER


def test_one_pass_never_redacts_inside_its_own_markers() -> None:
    # "act" occurs inside the marker text; occurrences come from the original text only.
    assert redact_text(f"{SECRET} act", [SECRET, "act"]) == f"{MARKER} {MARKER}"
    assert redact_line(f"{SECRET} act", 1, ((1, 1, 1 + len(SECRET)),), ["act"]) == (
        f"{MARKER} {MARKER}"
    )


def test_redact_text_keeps_none_and_empty() -> None:
    assert redact_text(None, [SECRET]) is None
    assert redact_text("", [SECRET]) == ""
    assert redact_text("plain", []) == "plain"
