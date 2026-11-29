"""Review the demo pull request locally: what the website's home terminal shows.

Usage (from a checkout of the CodeVeto repository):
    uv run python examples/demo/run.py [--keep]
    python examples/demo/run.py [--keep]          # with codeveto installed

Commits ``base/`` and ``head/`` into a temporary Git repository with
``scripts/site_data.py``'s builder (the identity, dates and template values of
``manifest.toml``, so the commit IDs match the README), runs the manifest's
command (``codeveto review --base main``) there with this interpreter, and exits
with the review's exit code. Color is on when stdout is a terminal (and
``NO_COLOR`` is unset). The repository is deleted afterwards unless ``--keep``
is given; then its path is printed to stderr.

Git and the review run with an isolated home directory and Git config, so your
own Git and CodeVeto settings do not change the result. Standard library only.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import site_data


def review(tmp: Path) -> tuple[int, Path]:
    """Build the demo repository in ``tmp`` and review it; returns the exit code and the repo."""
    manifest, variables = site_data.demo_manifest()
    repo, env = site_data.build_in(tmp, manifest, site_data.DEMO, variables)
    argv = shlex.split(manifest["command"])[1:]
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    # The checkout's package first, so the review is the code the builder came with.
    env["PYTHONPATH"] = str(site_data.SRC)
    # UTF-8 when the output is redirected (Windows would use its ANSI code page and
    # turn "·" into "-"); a Windows console ignores this and is always right.
    env["PYTHONIOENCODING"] = "utf-8"
    sys.stdout.flush()
    proc = subprocess.run(
        [sys.executable, "-m", "codeveto", *argv, "--color", "always" if color else "never"],
        cwd=repo,
        env=env,
        check=False,
    )
    return proc.returncode, repo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument(
        "--keep", action="store_true", help="keep the repository and print its path"
    )
    args = parser.parse_args(argv)
    try:
        if args.keep:
            tmp = Path(tempfile.mkdtemp(prefix="codeveto-demo-"))
            try:
                code, _ = review(tmp)
            finally:
                print(f"\nKept the demo repository: {tmp / 'api'}", file=sys.stderr)
            print("Try there: codeveto explain security/shell-injection", file=sys.stderr)
            print("       or: codeveto review --base main --format json", file=sys.stderr)
            return code
        with tempfile.TemporaryDirectory(prefix="codeveto-demo-") as tmp:
            code, _ = review(Path(tmp))
        return code
    except site_data.SiteDataError as exc:
        print(f"run.py: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
