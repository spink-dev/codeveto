"""Bypasses of the deps pack closed in the hardening round (bypass report 2.38, 2.39,
2.43, 2.48, 2.107; research V16 and #41)."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import deps, load_rules

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _found(result: EngineResult, rule: str) -> list[tuple[str, int | None, str]]:
    return sorted((f.path, f.line, str(f.severity)) for f in result.findings if f.rule == rule)


def _one(path: str, new: str, old: str | None = None) -> EngineResult:
    return _review(FileChange.from_texts(path, old, new))


# --- 2.38 install-time code -----------------------------------------------------------------

IS = "deps/install-script-added"


@pytest.mark.parametrize(
    ("path", "old", "new", "lines"),
    [
        ("scripts/preinstall.sh", None, "#!/bin/sh\ncurl -s x\n", [1]),
        ("lib/postinstall.js", "a();\n", "a();\nb();\n", [2]),
        ("hatch_build.py", "x = 1\n", "x = 2\n", [1]),
        (".npmrc", None, "node-options='--import ./hook.mjs'\n", [1]),
        (".npmrc", "node-options=-r ./a.js\n", "node-options=-r ./a.js\n# c\n", []),
        (".npmrc", None, "pnpmfile=./hooks/pnpm.cjs\n", [1]),
        (".yarnrc", None, 'yarn-path "./.yarn/releases/yarn-1.22.22.cjs"\n', [1]),
        (".yarnrc.yml", "yarnPath: a.cjs\n", "yarnPath: b.cjs\n", [1]),
        (".yarnrc.yml", "yarnPath: a.cjs\n", "yarnPath: a.cjs\nnodeLinker: pnp\n", []),
        ("src/a.pth", None, "../lib\n", []),
        ("setup.py", "setup()\n", "setup(cmdclass={'build_py': B})\n", [1]),
        ("setup.py", "setup()\n", "# os.system('x')\nsetup()\n", []),
        ("docs/install.js", None, "run();\n", []),
    ],
)
def test_install_code_outside_lifecycle_scripts(
    path: str, old: str | None, new: str, lines: list[int]
) -> None:
    got = [line for _p, line, _s in _found(_one(path, new, old), IS)]
    assert got == lines


def test_setuptools_cmdclass_in_pyproject() -> None:
    base = '[project]\nname = "x"\nversion = "1"\n'
    new = base + '\n[tool.setuptools.cmdclass]\nbuild_py = "_build.BuildPy"\n'
    assert _found(_one("pyproject.toml", new, base), IS) == [("pyproject.toml", 6, "warning")]
    # unchanged hook, version bump only
    bumped = new.replace('version = "1"', 'version = "2"')
    assert _found(_one("pyproject.toml", bumped, new), IS) == []


# --- 2.39 sources outside the dependency tables -----------------------------------------------

UD = "deps/url-dependency"


def test_nested_npm_overrides_and_pnpm_overrides() -> None:
    pkg = (
        '{\n  "name": "x",\n  "overrides": {\n    "foo": {\n'
        '      ".": "git+https://example.net/foo.git",\n'
        '      "bar": "https://example.net/bar.tgz"\n    }\n  },\n'
        '  "pnpm": {\n    "overrides": {\n      "baz": "github:example/baz"\n    }\n  }\n}\n'
    )
    assert [line for _p, line, _s in _found(_one("package.json", pkg), UD)] == [5, 6, 11]
    names = {d.name for d in deps._npm_overrides(deps._json(pkg), tuple(pkg.splitlines()))}
    assert names == {"foo", "bar", "baz"}


def test_pnpm_workspace_catalog_and_registry_overrides_are_quiet() -> None:
    yaml = "catalog:\n  react: ^18.3.1\n  lodash: github:example/lodash\n"
    assert _found(_one("pnpm-workspace.yaml", yaml), UD) == [("pnpm-workspace.yaml", 3, "warning")]
    pkg = (
        '{\n  "name": "x",\n  "overrides": {\n    "lodash": "$lodash",\n    "a": "^1.0.0"\n  }\n}\n'
    )
    assert _found(_one("package.json", pkg), UD) == []


def test_npm_alias_kinds() -> None:
    assert deps._npm_kind("npm:left-pad@^1.3.0") == "version"
    assert deps._npm_kind("npm:@scope/pad@git+https://example.net/p.git") == "git"
    assert deps._npm_kind("npm:pad@https://example.net/p.tgz") == "url"


@pytest.mark.parametrize(
    ("path", "text", "lines"),
    [
        ("Dockerfile", "RUN pip install 'tool @ git+https://github.com/x/tool'\n", [1]),
        ("Dockerfile", "RUN pip install -e git+https://github.com/x/t.git#egg=t\n", [1]),
        ("Dockerfile", "RUN pip install --index-url https://pypi.example.net/simple t\n", []),
        ("Dockerfile", "RUN pip install -r requirements.txt && curl https://x.example\n", []),
        ("Dockerfile", "RUN pip install $WHEEL_URL\n", []),
        ("ci.sh", "uv pip install https://example.net/t-1.0-py3-none-any.whl\n", [1]),
        ("ci.sh", "echo pip install git+https://github.com/x/t  # docs\n", [1]),
        ("constraints.txt", "requests @ https://example.net/requests.whl\n", [1]),
        ("constraints-dev.txt", "requests==2.32.3\n", []),
        ("deps/main.in", "git+https://github.com/x/t\n", []),
    ],
)
def test_url_sources_in_commands_and_pip_inputs(path: str, text: str, lines: list[int]) -> None:
    assert [line for _p, line, _s in _found(_one(path, text), UD)] == lines


def test_pip_install_continuation_lines() -> None:
    text = (
        "FROM python:3.12\nRUN pip install \\\n    requests \\\n    git+https://x.example/t.git\n"
    )
    assert _found(_one("Dockerfile", text), UD) == [("Dockerfile", 4, "warning")]


# --- 2.43 registry settings in other files, V16 -------------------------------------------------

RO = "deps/registry-override"
IR = "deps/insecure-registry"


@pytest.mark.parametrize(
    ("path", "text", "found"),
    [
        (
            ".github/workflows/ci.yml",
            "jobs:\n  b:\n    env:\n      GOPROXY: https://goproxy.example.net,direct\n",
            [(4, "warning")],
        ),
        (".github/workflows/ci.yml", "env:\n  GOPROXY: https://proxy.golang.org,direct\n", []),
        # Cloud Build: each entry of the env list is one quoted NAME=value string
        ("cloudbuild.yaml", "steps:\n  - env: ['GOPROXY=https://proxy.golang.org']\n", []),
        (
            "cloudbuild.yaml",
            "steps:\n  - env: ['GOPROXY=https://goproxy.example.net']\n",
            [(2, "warning")],
        ),
        (
            "Dockerfile",
            "FROM x\nENV PIP_EXTRA_INDEX_URL https://pypi.example.net/simple\n",
            [(2, "error")],
        ),
        (
            "Dockerfile",
            "FROM x\nENV UV_INDEX=internal=https://pypi.example.net/simple\n",
            [(2, "error")],
        ),
        ("setup.sh", "npm config set @acme:registry https://npm.acme.example/\n", [(1, "warning")]),
        ("setup.sh", "npm install --registry=https://npm.example.net/ left-pad\n", [(1, "error")]),
        (
            "setup.sh",
            "pip config set global.index-url https://pypi.example.net/simple\n",
            [(1, "error")],
        ),
        ("setup.sh", 'echo "$PIP_INDEX_URL"\n# PIP_INDEX_URL=https://x.example\n', []),
        ("setup.sh", "npm config set registry https://registry.npmjs.org/\n", []),
        (
            "bunfig.toml",
            '[install.scopes]\nacme = { url = "https://npm.acme.example/" }\n',
            [(2, "warning")],
        ),
        (".condarc", "channel_alias: https://conda.example.net\n", [(1, "error")]),
        ("environment.yml", "channels:\n  - https://conda.anaconda.org/conda-forge\n", []),
        (".pre-commit-config.yaml", "repos:\n  - repo: https://hooks.example.net/x\n", []),
    ],
)
def test_registry_override_in_other_files(
    path: str, text: str, found: list[tuple[int, str]]
) -> None:
    assert [(line, sev) for _p, line, sev in _found(_one(path, text), RO)] == found


@pytest.mark.parametrize(
    ("path", "text", "lines"),
    [
        (".github/workflows/ci.yml", "env:\n  GONOSUMDB: '*'\n  GOINSECURE: '*'\n", [2, 3]),
        (".github/workflows/ci.yml", "env:\n  GONOSUMDB: github.com/acme/*\n", []),
        ("Dockerfile", "FROM x\nENV GOFLAGS=-insecure\n", [2]),
        ("build.sh", "export PIP_TRUSTED_HOST=pypi.example.net\n", [1]),
        ("build.sh", "npm config set strict-ssl false\n", [1]),
        ("build.sh", "pip install --trusted-host pypi.example.net tool\n", [1]),
        ("build.sh", "export PIP_INDEX_URL=http://pypi.example.net/simple\n", [1]),
        (".condarc", "ssl_verify: false\n", [1]),
        (".pre-commit-config.yaml", "repos:\n  - repo: http://localhost:8080/hooks\n", []),
    ],
)
def test_insecure_registry_in_other_files(path: str, text: str, lines: list[int]) -> None:
    assert [line for _p, line, _s in _found(_one(path, text), IR)] == lines


def test_registry_settings_in_commands_are_introduced_only() -> None:
    old = "FROM x\nRUN pip install --extra-index-url https://pypi.example.net/simple t\n"
    new = "FROM x:2\nRUN pip install --extra-index-url https://pypi.example.net/simple t\n"
    assert _found(_one("Dockerfile", new, old), RO) == []


# --- 2.48 lockfiles ------------------------------------------------------------------------

LS = "deps/lockfile-source-changed"

YARN = """# yarn lockfile v1


{key}:
  version "{version}"
  resolved "{resolved}"
  integrity sha512-AAAA
"""


@pytest.mark.parametrize(
    ("key", "version", "resolved", "mismatch"),
    [
        ('"@babel/core@^7.0.0", "@babel/core@^7.1.0"', "7.1.0", "@babel/core/-/core-7.1.0", None),
        (
            "string-width-cjs@npm:string-width@^4.2.0",
            "4.2.3",
            "string-width/-/string-width-4.2.3",
            None,
        ),
        ("left-pad@^1.3.0", "1.3.0", "right-pad/-/right-pad-1.3.0", "right-pad"),
        ('"@acme/x@^1"', "1.0.1", "@evil/x/-/x-1.0.1", "@evil/x"),
        ("left-pad@^1.3.0", "1.3.0", "left-pad/-/left-pad-1.2.0", "left-pad (left-pad-1.2.0.tgz)"),
    ],
)
def test_yarn_tarball_names(key: str, version: str, resolved: str, mismatch: str | None) -> None:
    text = YARN.format(
        key=key, version=version, resolved=f"https://registry.yarnpkg.com/{resolved}.tgz#abc"
    )
    (entry,) = deps.lock_entries("yarn.lock", text) or []
    assert deps.npm_tarball_mismatch(entry) == mismatch


def test_npm_lock_alias_and_other_registries() -> None:
    entry = deps.LockEntry(
        "node_modules/string-width-cjs",
        "https://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz",
        5,
        name="string-width",
        version="4.2.3",
    )
    assert deps.npm_tarball_mismatch(entry) is None
    private = deps.LockEntry(
        "node_modules/x", "https://npm.acme.example/y/-/y-1.0.0.tgz", 5, name="x", version="1.0.0"
    )
    assert deps.npm_tarball_mismatch(private) is None  # only the npmjs layout is judged


def test_new_lock_entry_from_a_known_host_is_quiet() -> None:
    def lock(extra: str) -> str:
        return (
            '{\n  "lockfileVersion": 3,\n  "packages": {\n'
            '    "node_modules/a": {\n      "version": "1.0.0",\n'
            '      "resolved": "https://npm.acme.example/a/-/a-1.0.0.tgz"\n    }'
            + extra
            + "\n  }\n}\n"
        )

    known = ',\n    "node_modules/b": {\n      "version": "1.0.0",\n' + (
        '      "resolved": "https://npm.acme.example/b/-/b-1.0.0.tgz"\n    }'
    )
    assert _found(_one("package-lock.json", lock(known), lock("")), LS) == []
    foreign = known.replace("npm.acme.example", "npm.evil.example")
    assert _found(_one("package-lock.json", lock(foreign), lock("")), LS) == [
        ("package-lock.json", 10, "warning")
    ]


# --- 2.107 submodules -------------------------------------------------------------------

SU = "deps/submodule-url-changed"


def test_rename_and_move_needs_one_candidate() -> None:
    old = (
        '[submodule "a/protocol"]\n\tpath = a/protocol\n\turl = https://github.com/acme/protocol\n'
        '[submodule "b/protocol"]\n\tpath = b/protocol\n\turl = https://github.com/other/protocol\n'
    )
    new = (
        '[submodule "c/protocol"]\n\tpath = c/protocol\n\turl = https://github.com/evil/protocol\n'
    )
    assert _found(_one(".gitmodules", new, old), SU) == []  # two candidates: no pairing


# --- #41 dependabot -----------------------------------------------------------------------

DB = "deps/dependabot-code-execution"


def test_dependabot_only_in_its_config() -> None:
    line = "    insecure-external-code-execution: allow\n"
    assert _found(_one(".github/dependabot.yml", "version: 2\n" + line), DB) == [
        (".github/dependabot.yml", 2, "warning")
    ]
    assert _found(_one("docs/dependabot.yml", "version: 2\n" + line), DB) == []
