"""Read workflow and action files, check them statically, and run a composite action's steps.

:func:`load` parses a workflow or action with the package's bounded YAML
reader. :func:`run_composite` emulates the runner for the expressions the
CodeVeto action uses (``steps.<id>.outputs.<k>``, ``inputs.<k>``,
``github.action_path``, ``github.token``, ``runner.temp``, ``a || b``, and
``if:`` terms joined by ``&&`` of ``always()``, ``x == 'v'`` and ``x != 'v'``)
and runs every ``run:`` step with bash; ``uses:`` steps get canned outputs.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from codeveto import yamlish

__all__ = ["Result", "load", "run_composite", "uses_lines", "walk_runs"]

_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40} # v\d+(\.\d+)*(,.*)?$")


def load(path: Path) -> dict[str, Any]:
    result = yamlish.parse(path.read_text(encoding="utf-8"))
    assert result.ok, (path, result.errors, result.unsupported)
    assert not result.duplicates, result.duplicates
    data = yamlish.to_python(result.documents[0].root)
    assert isinstance(data, dict)
    return data


def walk_runs(data: Mapping[str, Any]) -> Iterator[str]:
    """Every ``run:`` script of a workflow or a composite action."""
    steps: list[Any] = []
    if "runs" in data:
        steps += data["runs"].get("steps", [])
    for job in (data.get("jobs") or {}).values():
        steps += job.get("steps", [])
    for step in steps:
        if "run" in step:
            yield step["run"]


def uses_lines(path: Path) -> list[str]:
    """Every ``uses:`` value with its trailing comment, as written."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip().removeprefix("- ")
        if stripped.startswith("uses:"):
            out.append(stripped[len("uses:") :].strip())
    return out


def pinned(value: str) -> bool:
    """``owner/repo@<40-hex> # vX.Y.Z`` (local ``./`` actions count as pinned)."""
    return value.startswith("./") or _PINNED.fullmatch(value) is not None


@dataclass
class Result:
    exit_codes: dict[str, int] = field(default_factory=dict)
    outputs: dict[str, dict[str, str]] = field(default_factory=dict)
    stdout: dict[str, str] = field(default_factory=dict)
    stderr: dict[str, str] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    @property
    def final(self) -> int:
        return list(self.exit_codes.values())[-1]


def _value(name: str, ctx: Mapping[str, Any]) -> str:
    name = name.strip()
    if name.startswith("'") and name.endswith("'"):
        return name[1:-1]
    parts = name.split(".")
    if parts[0] == "steps":
        return ctx["steps"].get(parts[1], {}).get(parts[3], "")
    if parts[0] == "inputs":
        return ctx["inputs"].get(parts[1], "")
    if name in ctx["vars"]:
        return ctx["vars"][name]
    raise AssertionError(f"unsupported expression {name!r}")


def _expression(text: str, ctx: Mapping[str, Any]) -> str:
    for option in text.split("||"):
        value = _value(option, ctx)
        if value:
            return value
    return ""


def _substitute(text: str, ctx: Mapping[str, Any]) -> str:
    return _EXPR.sub(lambda m: _expression(m.group(1), ctx), text)


def _condition(text: str, ctx: Mapping[str, Any], failed: bool) -> bool:
    text = _EXPR.sub(lambda m: m.group(1), text)
    terms = [t.strip() for t in text.split("&&")]
    if "always()" not in terms and failed:
        return False
    for term in terms:
        if term == "always()":
            continue
        match = re.fullmatch(r"(.+?)\s*(==|!=)\s*(.+)", term)
        assert match, term
        left, right = _value(match.group(1), ctx), _value(match.group(3), ctx)
        if (left == right) != (match.group(2) == "=="):
            return False
    return True


def run_composite(
    action: Mapping[str, Any],
    *,
    inputs: Mapping[str, str],
    variables: Mapping[str, str],
    env: Mapping[str, str],
    uses_outputs: Mapping[str, Mapping[str, str]],
    tmp: Path,
) -> Result:
    """Run the composite ``action`` (see the module docstring); returns codes and outputs."""
    defaults = {
        key: str(spec.get("default", "")) for key, spec in (action.get("inputs") or {}).items()
    }
    ctx: dict[str, Any] = {"steps": {}, "inputs": {}, "vars": dict(variables)}
    ctx["inputs"] = {k: _substitute(v, ctx) for k, v in defaults.items()}
    ctx["inputs"].update(inputs)
    result = Result()
    failed = False
    for index, step in enumerate(action["runs"]["steps"]):
        sid = step.get("id") or f"step{index}"
        condition = step.get("if")
        if condition is not None and not _condition(condition, ctx, failed):
            result.skipped.append(sid)
            continue
        if condition is None and failed:
            result.skipped.append(sid)
            continue
        if "uses" in step:
            ctx["steps"][sid] = dict(uses_outputs.get(sid, {}))
            continue
        output_file = tmp / f"output-{sid}"
        output_file.write_text("", encoding="utf-8")
        step_env = {
            **env,
            **{k: _substitute(str(v), ctx) for k, v in (step.get("env") or {}).items()},
            "GITHUB_OUTPUT": str(output_file),
        }
        cwd = _substitute(step.get("working-directory", str(tmp)), ctx)
        assert step.get("shell") == "bash"
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", step["run"]],
            cwd=cwd,
            env=step_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
        outputs: dict[str, str] = {}
        for line in output_file.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            outputs[key] = value
        ctx["steps"][sid] = outputs
        result.outputs[sid] = outputs
        result.exit_codes[sid] = done.returncode
        result.stdout[sid] = done.stdout
        result.stderr[sid] = done.stderr
        if done.returncode != 0:
            failed = True
    return result


def base_env(home: Path) -> dict[str, str]:
    """A minimal process environment for emulated steps."""
    system = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
    return {
        **system,
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "LC_ALL": "C",
    }
