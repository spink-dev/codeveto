"""Edge cases of the deps pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange, FileKind, FileStatus, git_lines
from codeveto.rules import deps, load_rules

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(result: EngineResult, rule: str) -> list[tuple[str, int | None]]:
    return sorted((f.path, f.line or 0) for f in result.findings if f.rule == rule)


def _change(path: str, old: str | None, new: str | None) -> FileChange:
    return FileChange.from_texts(path, old, new)


# --- parsing ---------------------------------------------------------------------------


def test_requirements_lines_and_kinds() -> None:
    text = (
        "# pinned\n"
        "requests==2.32.3 \\\n    --hash=sha256:abc\n"
        "-e git+https://github.com/example/tool.git@v1#egg=tool\n"
        "-e .\n"
        "./libs/local\n"
        'psycopg[binary]>=3 ; python_version >= "3.11"  # db\n'
        "pkg @ https://files.example.com/pkg-1.0.whl\n"
        "-r base.txt\n"
    )
    found = [(d.name, d.spec, d.kind, d.line) for d in deps.manifest_deps("requirements.txt", text)]
    assert found == [
        ("requests", "==2.32.3", "version", 2),
        ("tool", "git+https://github.com/example/tool.git@v1#egg=tool", "git", 4),
        (".", ".", "path", 5),
        ("./libs/local", "./libs/local", "path", 6),
        ("psycopg", ">=3", "version", 7),
        ("pkg", "https://files.example.com/pkg-1.0.whl", "url", 8),
    ]


def test_pyproject_dependencies_are_located() -> None:
    text = (
        '[project]\nname = "x"\ndependencies = [\n  "httpx>=0.27",\n  "rich",\n]\n\n'
        '[project.optional-dependencies]\ncli = ["typer>=0.12"]\n\n'
        '[dependency-groups]\ndev = ["pytest>=8", {include-group = "lint"}]\n\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nattrs = "^24"\n'
    )
    found = [(d.name, d.line) for d in deps.manifest_deps("pyproject.toml", text)]
    assert found == [("httpx", 4), ("rich", 5), ("typer", 9), ("pytest", 12), ("attrs", 16)]


def test_cargo_target_and_dotted_tables() -> None:
    text = (
        '[package]\nname = "x"\n\n[dependencies.serde]\nversion = "1"\n\n'
        "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n"
    )
    found = [(d.name, d.line) for d in deps.manifest_deps("Cargo.toml", text)]
    assert found == [("serde", 4), ("libc", 8)]


def test_gomod_and_gemfile() -> None:
    gomod = (
        "module x\n\nrequire github.com/a/b v1.0.0\n\n"
        "require (\n\tgithub.com/c/d v0.1.0 // indirect\n)\n"
        "replace github.com/a/b => github.com/fork/b v1.0.1\nreplace github.com/c/d => ../d\n"
    )
    found = [(d.name, d.kind, d.line) for d in deps.manifest_deps("go.mod", gomod)]
    assert found == [
        ("github.com/a/b", "version", 3),
        ("github.com/c/d", "version", 6),
        ("github.com/a/b", "source-git", 8),
        ("github.com/c/d", "path", 9),
    ]
    gemfile = (
        "source 'https://rubygems.org'\ngem 'rails', '~> 8.0'\n"
        "gem 'tool', git: 'https://github.com/example/tool'\n"
    )
    found = [(d.name, d.spec, d.kind) for d in deps.manifest_deps("Gemfile", gemfile)]
    assert found == [("rails", "~> 8.0", "version"), ("tool", "", "git")]


@pytest.mark.parametrize(
    ("a", "b", "same"),
    [
        ("https://github.com/x/y.git", "git@github.com:x/y", True),
        ("https://GitHub.com/x/y/", "ssh://git@github.com/x/y.git", True),
        ("https://github.com/x/y.git", "https://github.com/z/y.git", False),
        ("../y.git", "../y.git", True),
    ],
)
def test_normalize_repo(a: str, b: str, same: bool) -> None:
    assert (deps.normalize_repo(a) == deps.normalize_repo(b)) is same


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("https://registry.yarnpkg.com/a/-/a-1.tgz", "registry.npmjs.org"),
        ("git+ssh://git@github.com/x/y.git#abc", "git:github.com/x/y"),
        ("registry+https://github.com/rust-lang/crates.io-index", "crates.io"),
        ("git+https://github.com/x/y?branch=main#abc", "git:github.com/x/y"),
        ("https://pypi.org/simple", "pypi.org"),
    ],
)
def test_normalize_source(raw: str, normalized: str) -> None:
    assert deps.normalize_source(raw) == normalized


# --- lockfiles -------------------------------------------------------------------------

YARN_V1 = """# yarn lockfile v1


lodash@^4.17.21:
  version "4.17.21"
  resolved "{url}"
  integrity sha512-abc
"""

BERRY = """__metadata:
  version: 8

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "{res}"
  checksum: 10c0/abc
"""

PNPM = """lockfileVersion: '9.0'

packages:

  lodash@4.17.21:
    resolution: {res}
"""

UV = """version = 1

[[package]]
name = "httpx"
version = "0.28.1"
source = {{ registry = "{url}" }}
"""

POETRY = """[[package]]
name = "httpx"
version = "0.28.1"
description = ""
optional = false

[package.source]
type = "legacy"
url = "{url}"
reference = "x"
"""

GEMLOCK = """GEM
  remote: {url}
  specs:
    rack (3.1.8)

PLATFORMS
  ruby
"""

COMPOSER = """{{
  "packages": [
    {{
      "name": "monolog/monolog",
      "version": "3.8.0",
      "source": {{
        "type": "git",
        "url": "{url}",
        "reference": "abc"
      }}
    }}
  ]
}}
"""


@pytest.mark.parametrize(
    ("path", "template", "key", "old", "new", "line"),
    [
        (
            "yarn.lock",
            YARN_V1,
            "url",
            "https://registry.yarnpkg.com/lodash/-/l.tgz",
            "https://evil.example/lodash/-/l.tgz",
            6,
        ),
        (
            "yarn.lock",
            BERRY,
            "res",
            "lodash@npm:4.17.21",
            "lodash@https://evil.example/lodash.tgz",
            6,
        ),
        (
            "pnpm-lock.yaml",
            PNPM,
            "res",
            "{integrity: sha512-abc}",
            "{tarball: https://evil.example/l.tgz}",
            6,
        ),
        ("uv.lock", UV, "url", "https://pypi.org/simple", "https://pypi.evil.example/simple", 6),
        (
            "poetry.lock",
            POETRY,
            "url",
            "https://pkgs.example.com/simple",
            "https://pkgs.evil.example/simple",
            9,
        ),
        ("Gemfile.lock", GEMLOCK, "url", "https://rubygems.org/", "https://gems.evil.example/", 2),
        (
            "composer.lock",
            COMPOSER,
            "url",
            "https://github.com/Seldaek/monolog.git",
            "https://github.com/evil/monolog.git",
            8,
        ),
    ],
)
def test_lockfile_source_changed_per_format(
    path: str, template: str, key: str, old: str, new: str, line: int
) -> None:
    before = template.format(**{key: old})
    after = template.format(**{key: new})
    result = _review(_change(path, before, after))
    assert _hits(result, "deps/lockfile-source-changed") == [(path, line)]
    unchanged = _review(_change(path, before, before.replace("\n\n", "\n\n\n", 1)))
    assert _hits(unchanged, "deps/lockfile-source-changed") == []


def test_unreadable_new_lockfile_is_partial() -> None:
    old = '{"lockfileVersion": 3, "packages": {}}\n'
    result = _review(_change("package-lock.json", old, '{"lockfileVersion": 3,\n'))
    assert result.coverage[0].status is CoverageStatus.PARTIAL
    assert any("lockfile could not be read" in r for r in result.coverage[0].reasons)


def test_lockfile_http_resolved_is_insecure() -> None:
    text = YARN_V1.format(url="http://registry.example.net/lodash/-/l.tgz")
    assert _hits(_review(_change("yarn.lock", None, text)), "deps/insecure-registry") == [
        ("yarn.lock", 6)
    ]


# --- registry configuration -----------------------------------------------------------


def test_registry_settings_in_several_formats() -> None:
    yarnrc = 'npmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.example"\n'
    pipfile = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n'
    pipfile += '[[source]]\nname = "internal"\nurl = "https://pypi.acme.example/simple"\n'
    pipfile += "verify_ssl = false\n"
    gemfile = "source 'https://gems.acme.example'\ngem 'rails'\n"
    poetry = '[[tool.poetry.source]]\nname = "acme"\nurl = "https://pypi.acme.example/simple"\n'
    result = _review(
        _change(".yarnrc.yml", None, yarnrc),
        _change("Pipfile", None, pipfile),
        _change("Gemfile", None, gemfile),
        _change("pyproject.toml", None, poetry),
    )
    assert _hits(result, "deps/registry-override") == [
        (".yarnrc.yml", 3),
        ("Gemfile", 1),
        ("Pipfile", 8),
        ("pyproject.toml", 3),
    ]
    assert _hits(result, "deps/insecure-registry") == [("Pipfile", 9)]


def test_registry_override_is_introduced_only() -> None:
    old = "@acme:registry=https://npm.acme.example/\n"
    new = "save-exact=true\n@acme:registry=https://npm.acme.example/\n"
    assert _hits(_review(_change(".npmrc", old, new)), "deps/registry-override") == []


# --- lockfile-mismatch -----------------------------------------------------------------


def _pkg(deps_json: str) -> str:
    return '{\n  "name": "a",\n  "dependencies": {\n' + deps_json + "\n  }\n}\n"


def test_workspace_manifest_matches_root_lockfile() -> None:
    result = _review(
        _change("packages/a/package.json", _pkg('    "x": "1"'), _pkg('    "x": "2"')),
        _change("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "lockfileVersion: '9.0'\n\n"),
    )
    assert _hits(result, "deps/lockfile-mismatch") == []


def test_lockfile_in_a_sibling_directory_does_not_match() -> None:
    result = _review(
        _change("web/package.json", _pkg('    "x": "1"'), _pkg('    "x": "2"')),
        _change("api/package-lock.json", '{"a": 1}\n', '{"a": 2}\n'),
    )
    assert _hits(result, "deps/lockfile-mismatch") == [
        ("api/package-lock.json", 1),
        ("web/package.json", 4),
    ]


def test_pyproject_needs_a_lock_only_with_a_lock_tool() -> None:
    old = '[project]\nname = "a"\ndependencies = ["httpx"]\n'
    new = '[project]\nname = "a"\ndependencies = ["httpx", "rich"]\n'
    plain = _review(_change("pyproject.toml", old, new))
    assert _hits(plain, "deps/lockfile-mismatch") == []
    uv = _review(_change("pyproject.toml", old + "\n[tool.uv]\n", new + "\n[tool.uv]\n"))
    assert _hits(uv, "deps/lockfile-mismatch") == [("pyproject.toml", 3)]


def test_gemfile_lock_with_gemspec_change() -> None:
    result = _review(
        _change("tool.gemspec", "s.version = '1'\n", "s.version = '2'\n"),
        _change("Gemfile.lock", "GEM\n", "GEM\n  remote: https://rubygems.org/\n"),
    )
    assert _hits(result, "deps/lockfile-mismatch") == []


# --- submodules and install scripts ----------------------------------------------------


def test_submodule_removed_is_reported() -> None:
    change = FileChange(
        path="vendor/x",
        old_path=None,
        status=FileStatus.DELETED,
        kind=FileKind.SUBMODULE,
        old_mode="160000",
        new_mode=None,
        old_text=None,
        new_text=None,
        old_size=None,
        new_size=None,
        submodule_old="a" * 40,
    )
    result = _review(change)
    assert _hits(result, "deps/submodule-changed") == [("vendor/x", 0)]
    assert result.coverage[0].status is CoverageStatus.CHECKED


def test_gitmodules_parser() -> None:
    lines = git_lines('[submodule "a"]\n  path = libs/a\n  url = "https://x.example/a.git"\n')
    assert deps.gitmodules(lines) == {
        "a": {"path": ("libs/a", 2), "url": ("https://x.example/a.git", 3)}
    }


def test_binding_gyp_and_cargo_build_key() -> None:
    cargo_old = '[package]\nname = "a"\nversion = "0.1.0"\n'
    cargo_new = '[package]\nname = "a"\nversion = "0.1.0"\nbuild = "gen.rs"\n'
    result = _review(
        _change("native/binding.gyp", None, "{ 'targets': [] }\n"),
        _change("Cargo.toml", cargo_old, cargo_new),
    )
    assert _hits(result, "deps/install-script-added") == [
        ("Cargo.toml", 4),
        ("native/binding.gyp", 0),
    ]


def test_local_find_links_is_no_registry() -> None:
    conf = "[global]\nfind-links = /opt/wheels\nindex-url = https://pypi.org/simple/\n"
    assert _hits(_review(_change("pip.conf", None, conf)), "deps/registry-override") == []


def _graded(result: EngineResult) -> list[tuple[str, int | None, str]]:
    return sorted(
        (f.path, f.line, str(f.severity))
        for f in result.findings
        if f.rule == "deps/registry-override"
    )


def test_registry_override_grades_scoped_registries() -> None:
    npmrc = "registry=https://npm.acme.example/\n@acme:registry=https://npm.acme.example/\n"
    yarnrc = (
        'npmRegistryServer: "https://npm.acme.example"\n'
        'npmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.example"\n'
    )
    uv = (
        '[project]\nname = "a"\n\n'
        '[[tool.uv.index]]\nname = "acme"\nurl = "https://pypi.acme.example/simple"\n'
        "explicit = true\n\n"
        '[[tool.uv.index]]\nname = "mirror"\nurl = "https://pypi.mirror.example/simple"\n'
    )
    cargo = '[registries.acme]\nindex = "sparse+https://crates.acme.example/"\n'
    gemfile = (
        "source 'https://rubygems.org'\n"
        "source 'https://gems.acme.example' do\n  gem 'acme-auth'\nend\n"
    )
    result = _review(
        _change(".npmrc", None, npmrc),
        _change(".yarnrc.yml", None, yarnrc),
        _change("pyproject.toml", None, uv),
        _change(".cargo/config.toml", None, cargo),
        _change("Gemfile", None, gemfile),
    )
    assert _graded(result) == [
        (".cargo/config.toml", 2, "warning"),
        (".npmrc", 1, "error"),
        (".npmrc", 2, "warning"),
        (".yarnrc.yml", 1, "error"),
        (".yarnrc.yml", 4, "warning"),
        ("Gemfile", 2, "warning"),
        ("pyproject.toml", 6, "warning"),
        ("pyproject.toml", 11, "error"),
    ]


@pytest.mark.parametrize(
    ("priority", "severity"),
    [("explicit", "warning"), ("supplemental", "warning"), ("primary", "error"), (None, "error")],
)
def test_poetry_source_priority(priority: str | None, severity: str) -> None:
    text = '[[tool.poetry.source]]\nname = "acme"\nurl = "https://pypi.acme.example/simple"\n'
    if priority is not None:
        text += f'priority = "{priority}"\n'
    result = _review(_change("pyproject.toml", None, text))
    assert _graded(result) == [("pyproject.toml", 3, severity)]


def test_deeply_nested_package_json_is_invalid_json_on_every_python() -> None:
    # Python 3.15's decoder returns a 100,000-deep structure; the rules must never see it.
    deep = "[" * 100_000 + "]" * 100_000
    text = '{"name": "x", "dependencies": {"a": ' + deep + "}}\n"
    result = _review(_change("package.json", None, text))
    assert result.issues == ()
    assert [(f.rule, f.line) for f in result.findings] == [("config/invalid-json", 1)]
    assert "nested deeper than 512 levels" in result.findings[0].message
    assert [c.status for c in result.coverage] == [CoverageStatus.CHECKED]
