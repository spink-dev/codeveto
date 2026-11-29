"""examples/demo/run.py: the demo pull request, reviewed locally."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from urllib.parse import urlsplit

import pytest

RUN = Path(__file__).resolve().parent.parent / "examples" / "demo" / "run.py"
# The six flaws of examples/demo/README.md block; the new workflow is a note and
# its privileged trigger a warning.
BLOCKING = {
    "agent/reviewer-directive",
    "ci/untrusted-checkout",
    "secrets/url-credentials",
    "security/shell-injection",
    "security/sql-interpolation",
    "security/tls-verification-disabled",
}
OTHERS = {"ci/workflow-changed", "ci/dangerous-trigger"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_run", RUN)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run = _load()


@pytest.fixture
def tmp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # run.py makes its directory with tempfile; keep it inside tmp_path.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path


def test_keep_leaves_a_repository_whose_review_vetoes_the_six_flaws(
    tmp_root: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run.main(["--keep"]) == 1
    out, err = capfd.readouterr()
    assert "\x1b[" not in out  # no color when stdout is not a terminal
    assert out.rstrip().endswith("VETOED  6 blocking findings · 1 warning · exit 1")
    password = urlsplit(run.site_data.demo_manifest()[1]["database_url"]).password
    assert password and password not in out
    kept = [ln for ln in err.splitlines() if ln.startswith("Kept the demo repository: ")]
    assert len(kept) == 1
    repo = Path(kept[0].split(": ", 1)[1])
    assert repo.parent.parent == tmp_root and (repo / ".git").is_dir()
    # The isolated home the build used, so no user setting changes the review.
    env = {
        **run.site_data._isolated_env(repo.parent / "home"),
        "PYTHONPATH": str(run.site_data.SRC),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "codeveto", "review", "--base", "main", "--format", "json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 1, proc.stderr
    findings = json.loads(proc.stdout)["findings"]
    assert {f["rule"] for f in findings if f["severity"] == "error"} == BLOCKING
    assert {f["rule"] for f in findings} == BLOCKING | OTHERS
    assert password not in proc.stdout


def test_without_keep_the_repository_is_removed(
    tmp_root: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    assert run.main([]) == 1
    out, err = capfd.readouterr()
    assert "VETOED" in out
    assert "Kept" not in err
    # Only run.py's own directory counts: on Windows, capfd's capture files are
    # visible tmp* files in the same temporary directory.
    assert list(tmp_root.glob("codeveto-demo-*")) == []
