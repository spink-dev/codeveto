import subprocess
import sys

import pytest

from codeveto import __version__
from codeveto.cli import main

EXPECTED = f"codeveto {__version__}"


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == EXPECTED


def test_version_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == EXPECTED


def test_python_dash_m() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "codeveto", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == EXPECTED


def test_missing_subcommand_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "usage: codeveto" in capsys.readouterr().out
