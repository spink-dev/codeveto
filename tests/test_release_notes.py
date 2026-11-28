import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "release_notes.py"

CHANGELOG_HEAD = """# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Something not released yet.

"""


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_notes", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rn = _load()


PINNED_ACTION = (
    "name: codeveto\n"
    "inputs:\n"
    "  fail-on:\n"
    "    description: Severity that blocks.\n"
    "    default: error\n"
    "runs:\n"
    "  using: composite\n"
    "  steps:\n"
    "    - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n"
    "    - uses: ./local\n"
    "    - run: echo hi\n"
)


def make_repo(
    root: Path,
    *,
    version: str = "1.2.3",
    sections: str = "",
    action: str | None = PINNED_ACTION,
) -> Path:
    pkg = root / "src" / "codeveto"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(f'"""Doc."""\n\n__version__ = "{version}"\n')
    (root / "CHANGELOG.md").write_text(CHANGELOG_HEAD + sections)
    if action is not None:
        (root / "action.yml").write_text(action)
    return root


VALID_SECTION = """## [1.2.3] - 2026-11-28

### Added

- First feature.

### Fixed

- A bug.

## [1.2.2] - 2026-10-01

- Older entry.

[1.2.3]: https://example.invalid/compare/v1.2.2...v1.2.3
"""


def test_valid_writes_section_only(tmp_path: Path) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    out = tmp_path / "notes.md"
    assert rn.main(["--tag", "v1.2.3", "--root", str(root), "--output", str(out)]) == 0
    notes = out.read_text()
    assert notes.startswith("### Added\n\n- First feature.")
    assert "- A bug.\n" in notes
    assert "Older entry" not in notes
    assert "Unreleased" not in notes
    assert "example.invalid" not in notes


def test_valid_stdout_and_check_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    assert rn.main(["--tag", "v1.2.3", "--root", str(root)]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("### Added")
    assert "action.yml pins 2 action(s)" in captured.err

    assert rn.main(["--tag", "v1.2.3", "--root", str(root), "--check-only"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "ok: v1.2.3 is releasable" in captured.err


def test_valid_with_pinned_actions(tmp_path: Path) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    notes, messages = rn.run("v1.2.3", root)
    assert "First feature" in notes
    assert messages == ["action.yml pins 2 action(s) by full commit SHA"]


@pytest.mark.parametrize(
    "uses",
    [
        "actions/setup-python@v7",
        "actions/setup-python@6d4fd22",
        "actions/setup-python",
        "'actions/setup-python@main'",
        "docker://alpine:3",
    ],
)
def test_unpinned_action_is_rejected(tmp_path: Path, uses: str) -> None:
    action = PINNED_ACTION.replace(
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", uses
    )
    root = make_repo(tmp_path, sections=VALID_SECTION, action=action)
    with pytest.raises(rn.ReleaseError, match=r"action\.yml:9: .* not pinned"):
        rn.run("v1.2.3", root)


def test_missing_action_is_rejected(tmp_path: Path) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION, action=None)
    with pytest.raises(rn.ReleaseError, match=r"action\.yml not found"):
        rn.run("v1.2.3", root)


def test_this_repository_action_is_pinned() -> None:
    uses = rn.check_action_pins(SCRIPT.parent.parent / "action.yml")
    assert uses and all("@" in u for u in uses)


def test_mismatched_tag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    assert rn.main(["--tag", "v1.2.4", "--root", str(root), "--check-only"]) == 1
    assert "does not match __version__ '1.2.3'" in capsys.readouterr().err


def test_missing_section(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = make_repo(tmp_path, sections="")
    assert rn.main(["--tag", "v1.2.3", "--root", str(root), "--check-only"]) == 1
    assert "no '## [1.2.3] - YYYY-MM-DD' section" in capsys.readouterr().err


def test_undated_section_rejected(tmp_path: Path) -> None:
    root = make_repo(tmp_path, sections="## [1.2.3]\n\n- Entry.\n")
    with pytest.raises(rn.ReleaseError, match="YYYY-MM-DD"):
        rn.run("v1.2.3", root)


@pytest.mark.parametrize(
    "sections",
    [
        "## [1.2.3] - 2026-11-28\n\n## [1.2.2] - 2026-10-01\n\n- Older.\n",
        "## [1.2.3] - 2026-11-28\n\n### Added\n\n",
        "## [1.2.3] - 2026-11-28\n",
    ],
)
def test_empty_section(tmp_path: Path, sections: str) -> None:
    root = make_repo(tmp_path, sections=sections)
    with pytest.raises(rn.ReleaseError, match=r"section \[1.2.3\] is empty"):
        rn.run("v1.2.3", root)


@pytest.mark.parametrize(
    "tag", ["1.2.3", "v1.2", "v1.2.3-rc1", "v01.2.3x", "V1.2.3", "v1.2.3\n", " v1.2.3"]
)
def test_malformed_tag(tmp_path: Path, tag: str) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    with pytest.raises(rn.ReleaseError, match="does not match"):
        rn.run(tag, root)


def test_runs_as_script(tmp_path: Path) -> None:
    root = make_repo(tmp_path, sections=VALID_SECTION)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--tag", "v1.2.3", "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("### Added")
