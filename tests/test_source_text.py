"""Source hygiene: no raw U+FEFF characters in the project's own text.

A raw U+FEFF (byte order mark / zero-width no-break space) is invisible in an
editor and draws a ``hidden-unicode`` finding on any edit to its line. Code
that needs the character spells it as the escape ``\\ufeff``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ("src", "tests", "scripts")
RAW_FEFF = chr(0xFEFF).encode()


def _files(top: str) -> list[Path]:
    return sorted(
        p for p in (ROOT / top).rglob("*") if p.is_file() and "__pycache__" not in p.parts
    )


@pytest.mark.parametrize("top", SCANNED)
def test_no_raw_feff(top: str) -> None:
    offenders = [str(p.relative_to(ROOT)) for p in _files(top) if RAW_FEFF in p.read_bytes()]
    assert offenders == [], f"raw U+FEFF found; use the escape \\ufeff: {offenders}"
