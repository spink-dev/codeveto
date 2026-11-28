"""build-constraints.txt (hashed pins for the build backend) matches pyproject.

The release and CI build with ``uv build --build-constraints build-constraints.txt
--require-hashes``, so the backend is never resolved unpinned. Every pin carries
hashes, and every ``build-system.requires`` entry is pinned at a version it allows.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSTRAINTS = ROOT / "build-constraints.txt"
COMMAND = "uv pip compile --generate-hashes"
BUILD_COMMAND = "uv build --build-constraints build-constraints.txt --require-hashes"
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.+!-]*)(?:\s*;[^\\]*)?\s*\\$")
_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*>=\s*([0-9][0-9.]*)$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:4])


def _pins() -> dict[str, tuple[str, int]]:
    """``name -> (version, number of hashes)``."""
    pins: dict[str, tuple[str, int]] = {}
    current: str | None = None
    for line in CONSTRAINTS.read_text(encoding="utf-8").splitlines():
        match = _PIN.match(line)
        if match:
            current = _norm(match.group(1))
            assert current not in pins, f"{current} pinned twice"
            pins[current] = (match.group(2), 0)
        elif line.strip().startswith("--hash=sha256:"):
            assert current is not None
            assert re.fullmatch(r"\s+--hash=sha256:[0-9a-f]{64}( \\)?", line), line
            version, count = pins[current]
            pins[current] = (version, count + 1)
        elif line.strip() and not line.lstrip().startswith("#"):
            raise AssertionError(f"unexpected line in build-constraints.txt: {line!r}")
    return pins


def test_the_generating_command_is_documented() -> None:
    lines = CONSTRAINTS.read_text(encoding="utf-8").splitlines()
    comments = [line for line in lines if line.startswith("#")]
    assert any(COMMAND in line for line in comments)


def test_every_pin_has_hashes() -> None:
    pins = _pins()
    assert "hatchling" in pins
    for name, (_, hashes) in pins.items():
        assert hashes >= 1, f"{name} has no --hash"


def test_the_pinned_backend_satisfies_build_system_requires() -> None:
    pins = _pins()
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    requires = data["build-system"]["requires"]
    assert requires
    for requirement in requires:
        match = _SPEC.match(requirement)
        assert match, f"unsupported requirement form {requirement!r}; extend this test"
        name, minimum = _norm(match.group(1)), match.group(2)
        assert name in pins, f"{name} is in build-system.requires but not pinned"
        assert _version(pins[name][0]) >= _version(minimum), (name, pins[name][0], minimum)


def test_release_and_ci_build_with_the_constraints() -> None:
    for workflow in ("release.yml", "ci.yml"):
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        builds = re.findall(r"^\s*(?:- )?run: (uv build\b.*)$", text, re.MULTILINE)
        assert builds, f"{workflow} does not build the package"
        for command in builds:
            assert command.strip() == BUILD_COMMAND, (workflow, command)
