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


# --- 0.2.0 ecosystems: readers ---------------------------------------------------------


def _deps(path: str, text: str) -> list[tuple[str, str, str, int | None]]:
    return [(d.name, d.spec, d.kind, d.line) for d in deps.manifest_deps(path, text) or []]


def _severities(result: EngineResult, rule: str) -> list[tuple[str, int | None, str]]:
    return sorted((f.path, f.line, str(f.severity)) for f in result.findings if f.rule == rule)


@pytest.mark.parametrize(
    ("path", "manifest", "lock"),
    [
        ("pom.xml", "pom.xml", None),
        ("app/build.gradle.kts", "build.gradle", None),
        ("settings.gradle", "build.gradle", None),
        ("src/App/App.csproj", "csproj", None),
        ("Directory.Packages.props", "Directory.Packages.props", None),
        ("ios/Podfile", "Podfile", None),
        ("infra/main.tf", "terraform", None),
        ("kong-3.0-1.rockspec", "rockspec", None),
        ("gradle.lockfile", None, "gradle"),
        ("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", None, "swift"),
        (".terraform.lock.hcl", None, "terraform"),
        (".tf", None, None),
    ],
)
def test_manifest_and_lockfile_kinds(path: str, manifest: str | None, lock: str | None) -> None:
    assert deps.manifest_kind(path) == manifest
    assert deps.lockfile_ecosystem(path) == lock


def test_xml_reader_never_expands_entities() -> None:
    text = (
        '\ufeff<?xml version="1.0"?>\n<!DOCTYPE project [\n  <!ENTITY v "LATEST">\n]>\n'
        "<project>\n  <!-- <dependency><artifactId>hidden</artifactId></dependency> -->\n"
        "  <name><![CDATA[a < b]]> &amp; &#65;&v;</name>\n</project>\n"
    )
    doc = deps.xml_read(text)
    assert doc.problem == "XML entity declarations are not expanded"
    assert doc.root is not None and doc.root.name == "project"
    name = doc.root.child("name")
    assert name is not None and name.text == "a < b & A&v;" and name.line == 7
    assert [n.name for n in doc.root.children] == ["name"]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("<project><dependencies>\n", "XML element not closed"),
        ("<project>\n<!-- open\n</project>\n", "XML comment not closed"),
        ('<project>\n<dependency a="1"\n', "XML tag not closed"),
        ("<project>\n  <a>b</a>\n</project>\n", None),
    ],
)
def test_xml_reader_reports_what_it_could_not_read(text: str, problem: str | None) -> None:
    assert deps.xml_read(text).problem == problem


def test_xml_entity_declaration_makes_pom_partial() -> None:
    pom = (
        '<?xml version="1.0"?>\n<!DOCTYPE project [<!ENTITY v "1.0">]>\n<project>\n'
        "  <dependencies>\n    <dependency>\n      <groupId>g</groupId>\n"
        "      <artifactId>a</artifactId>\n      <version>&v;</version>\n"
        "    </dependency>\n  </dependencies>\n</project>\n"
    )
    result = _review(_change("pom.xml", None, pom))
    assert _hits(result, "deps/new-dependency") == [("pom.xml", 6)]
    assert result.coverage[0].status is CoverageStatus.PARTIAL
    assert any("entity declarations" in r for r in result.coverage[0].reasons)


POM_DEPS = """<project>
  <groupId>com.example</groupId>
  <version>2.1.0</version>
  <properties>
    <guava.version>33.4.0-jre</guava.version>
    <snap>1.0-SNAPSHOT</snap>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>org.junit</groupId><artifactId>junit-bom</artifactId>
        <version>5.11.4</version><type>pom</type><scope>import</scope></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>${guava.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>shop-core</artifactId>
      <version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>tools</artifactId>
      <version>${snap}</version>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>legacy</artifactId>
      <version>RELEASE</version>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>ranged</artifactId>
      <version>[1.0,2.0)</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <artifactId>maven-surefire-plugin</artifactId>
        <version>3.5.2</version>
      </plugin>
    </plugins>
  </build>
</project>
"""


def test_maven_dependencies_and_properties() -> None:
    assert _deps("pom.xml", POM_DEPS) == [
        ("org.junit:junit-bom", "5.11.4", "version", 10),
        ("com.google.guava:guava", "33.4.0-jre", "version", 16),
        ("com.example:shop-core", "2.1.0", "path", 21),
        ("com.example:tools", "1.0-SNAPSHOT", "version", 26),
        ("org.example:legacy", "RELEASE", "version", 31),
        ("org.example:ranged", "[1.0,2.0)", "version", 36),
        ("org.apache.maven.plugins:maven-surefire-plugin", "3.5.2", "version", 44),
    ]
    result = _review(_change("pom.xml", None, POM_DEPS))
    assert _hits(result, "deps/unpinned-version") == [("pom.xml", 28), ("pom.xml", 33)]


def test_maven_repositories_and_settings_mirrors() -> None:
    pom = (
        "<project>\n  <profiles>\n    <profile>\n      <repositories>\n        <repository>\n"
        "          <url>http://repo.example.net/maven2</url>\n        </repository>\n"
        "      </repositories>\n    </profile>\n  </profiles>\n  <pluginRepositories>\n"
        "    <pluginRepository><url>https://repo.maven.apache.org/maven2</url></pluginRepository>\n"
        "  </pluginRepositories>\n  <distributionManagement>\n    <repository>\n"
        "      <url>https://nexus.example.com/releases</url>\n    </repository>\n"
        "  </distributionManagement>\n</project>\n"
    )
    settings = (
        "<settings>\n  <mirrors>\n    <mirror>\n      <mirrorOf>*</mirrorOf>\n"
        "      <url>https://nexus.example.com/all</url>\n    </mirror>\n    <mirror>\n"
        "      <mirrorOf>jboss</mirrorOf>\n      <url>https://nexus.example.com/jboss</url>\n"
        "    </mirror>\n  </mirrors>\n</settings>\n"
    )
    result = _review(_change("pom.xml", None, pom), _change(".mvn/settings.xml", None, settings))
    assert _graded(result) == [
        (".mvn/settings.xml", 5, "error"),
        (".mvn/settings.xml", 9, "warning"),
        ("pom.xml", 6, "error"),
    ]
    assert _hits(result, "deps/insecure-registry") == [("pom.xml", 6)]


def test_settings_xml_of_another_tool_is_ignored() -> None:
    text = "<resources>\n  <url>https://example.com/x</url>\n</resources>\n"
    assert _hits(_review(_change("res/settings.xml", None, text)), "deps/registry-override") == []


GRADLE_GROOVY = """buildscript {
    dependencies {
        classpath 'com.android.tools.build:gradle:8.7.3'
    }
}

plugins {
    id 'org.springframework.boot' version '3.4.1'
    id 'java'
}

dependencies {
    // implementation 'commented:out:1.0'
    /* implementation 'block:comment:1.0' */
    implementation platform('org.springframework.boot:spring-boot-dependencies:3.4.1')
    implementation group: 'org.apache.commons', name: 'commons-lang3', version: '3.17.0'
    implementation "io.netty:netty-all:$nettyVersion"
    implementation project(':core')
    implementation libs.okhttp
    testImplementation 'org.mockito:mockito-core:5.+'
    runtimeOnly 'com.h2database:h2:latest.integration'
}

def label = 'not:a:dependency'
"""


def test_gradle_groovy_dependencies() -> None:
    assert _deps("build.gradle", GRADLE_GROOVY) == [
        ("com.android.tools.build:gradle", "8.7.3", "version", 3),
        ("org.springframework.boot", "3.4.1", "version", 8),
        ("org.springframework.boot:spring-boot-dependencies", "3.4.1", "version", 15),
        ("org.apache.commons:commons-lang3", "3.17.0", "version", 16),
        ("io.netty:netty-all", "$nettyVersion", "version", 17),
        ("org.mockito:mockito-core", "5.+", "version", 20),
        ("com.h2database:h2", "latest.integration", "version", 21),
    ]
    result = _review(_change("build.gradle", None, GRADLE_GROOVY))
    assert _hits(result, "deps/unpinned-version") == [("build.gradle", 20), ("build.gradle", 21)]


def test_gradle_repositories_are_graded() -> None:
    text = """pluginManagement {
    repositories {
        maven { url = uri("https://plugins.example.com/m2") }
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google {
            content { includeGroupByRegex("androidx.*") }
        }
        mavenCentral()
        maven("https://jitpack.io")
        maven {
            url = uri("https://maven.example.com/internal")
            content { includeGroup("com.example") }
        }
        exclusiveContent {
            forRepository { maven { url = uri("https://repo.example.org/fonts") } }
            filter { includeGroup("org.fonts") }
        }
        mavenLocal()
        maven { url = uri("${rootDir}/local-repo") }
    }
}
"""
    result = _review(_change("settings.gradle.kts", None, text))
    assert _graded(result) == [
        ("settings.gradle.kts", 3, "error"),
        ("settings.gradle.kts", 13, "warning"),
        ("settings.gradle.kts", 15, "warning"),
        ("settings.gradle.kts", 19, "warning"),
        ("settings.gradle.kts", 22, "note"),
    ]


def test_gradle_kotlin_one_line_repositories() -> None:
    text = 'repositories { mavenCentral(); maven("https://jitpack.io") }\n'
    text += 'repositories { maven("https://repo.example.net/m2"); mavenCentral() }\n'
    assert _graded(_review(_change("build.gradle.kts", None, text))) == [
        ("build.gradle.kts", 1, "warning"),
        ("build.gradle.kts", 2, "error"),
    ]


def test_nuget_manifests() -> None:
    csproj = (
        '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n'
        "    <RestoreSources>https://api.nuget.org/v3/index.json;https://feed.example.com/v3/index.json"
        "</RestoreSources>\n  </PropertyGroup>\n  <ItemGroup>\n"
        '    <PackageReference Include="Serilog" Version="[4.0,)" />\n'
        '    <PackageReference Include="Polly">\n      <Version>8.5.0</Version>\n'
        "    </PackageReference>\n"
        '    <PackageReference Include="Dapper" Version="$(DapperVersion)" />\n'
        '    <PackageReference Update="Newtonsoft.Json" Version="13.0.3" />\n'
        "  </ItemGroup>\n</Project>\n"
    )
    assert _deps("App.csproj", csproj) == [
        ("Serilog", "[4.0,)", "version", 6),
        ("Polly", "8.5.0", "version", 7),
        ("Dapper", "$(DapperVersion)", "version", 10),
    ]
    config = (
        '<?xml version="1.0" encoding="utf-8"?>\n<packages>\n'
        '  <package id="jQuery" version="3.7.1" targetFramework="net48" />\n</packages>\n'
    )
    assert _deps("packages.config", config) == [("jQuery", "3.7.1", "version", 3)]
    result = _review(_change("App.csproj", None, csproj))
    assert _hits(result, "deps/unpinned-version") == [("App.csproj", 6)]
    assert _graded(result) == [("App.csproj", 3, "error")]


def test_nuget_config_package_source_mapping() -> None:
    text = """<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="contoso" value="https://contoso.example/nuget/v3/index.json" />
    <add key="fallback" value="https://fallback.example/nuget/v3/index.json" />
    <add key="local" value="./packages" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
    <packageSource key="contoso"><package pattern="Contoso.*" /></packageSource>
    <packageSource key="fallback"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
"""
    assert _graded(_review(_change("NuGet.Config", None, text))) == [
        ("NuGet.Config", 5, "warning"),
        ("NuGet.Config", 6, "error"),
    ]


PACKAGE_SWIFT = """// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Shop",
    dependencies: [
        // .package(url: /* package url */, from: "1.0.0"),
        .package(
            url: "https://github.com/apple/swift-nio.git",
            "2.70.0"..<"3.0.0"
        ),
        .package(url: "https://github.com/example/kit", .branch("develop")),
        .package(url: "https://github.com/example/pinned.git", .revision("4f4b4f4c")),
        .package(path: "../ShopCore"),
        .package(id: "example.registry-kit", from: "1.0.0"),
    ]
)
"""


def test_swiftpm_packages() -> None:
    assert _deps("Package.swift", PACKAGE_SWIFT) == [
        ("swift-nio", "2.70.0..<3.0.0", "version", 9),
        ("kit", "https://github.com/example/kit branch develop", "git", 12),
        ("pinned", "https://github.com/example/pinned.git revision 4f4b4f4c", "git-pinned", 13),
        ("example.registry-kit", "from 1.0.0", "version", 15),
    ]
    assert _hits(_review(_change("Package.swift", None, PACKAGE_SWIFT)), "deps/url-dependency") == [
        ("Package.swift", 12)
    ]


def test_podfile_pods_and_sources() -> None:
    text = (
        "source 'https://github.com/CocoaPods/Specs.git'\n"
        "source 'https://specs.example.com/private.git'\n"
        "target 'App' do\n"
        "  pod 'Alamofire', '~> 5.10'\n"
        "  pod 'Remote', :podspec => 'https://example.com/Remote.podspec'\n"
        "  pod 'Local', :path => '../Local'\n"
        "  pod 'Pinned', git: 'https://github.com/example/Pinned.git', commit: 'abc1234'\n"
        "  pod 'Scoped', '~> 1.0', :source => 'https://specs.example.com/private.git'\n"
        "end\n"
    )
    assert _deps("Podfile", text) == [
        ("Alamofire", "~> 5.10", "version", 4),
        ("Remote", "https://example.com/Remote.podspec", "url", 5),
        ("Local", "", "path", 6),
        ("Pinned", "https://github.com/example/Pinned.git", "git-pinned", 7),
        ("Scoped", "~> 1.0", "version", 8),
    ]
    result = _review(_change("Podfile", None, text))
    assert _hits(result, "deps/url-dependency") == [("Podfile", 5)]
    assert _graded(result) == [("Podfile", 2, "error"), ("Podfile", 8, "warning")]


PUBSPEC = """name: shop
environment:
  sdk: ^3.5.0
dependencies:
  flutter:
    sdk: flutter
  open: '>=1.0.0'
  bounded: '>=1.0.0 <2.0.0'
  nothing:
  kit:
    git:
      url: https://github.com/example/kit.git
      ref: 4f4b4f4c9a6dc5a1b1d7c0e5e2a8f7d6c3b2a190
  branchy:
    git:
      url: https://github.com/example/branchy.git
      ref: main
  private:
    hosted:
      name: private
      url: http://pub.example.net
    version: ^1.0.0
dependency_overrides:
  local:
    path: ../local
"""


def test_pubspec_dependencies() -> None:
    assert [(n, k) for n, _s, k, _l in _deps("pubspec.yaml", PUBSPEC)] == [
        ("flutter", "path"),
        ("open", "version"),
        ("bounded", "version"),
        ("nothing", "version"),
        ("kit", "git-pinned"),
        ("branchy", "git"),
        ("private", "version"),
        ("local", "path"),
    ]
    result = _review(_change("pubspec.yaml", None, PUBSPEC))
    assert _hits(result, "deps/unpinned-version") == [("pubspec.yaml", 7), ("pubspec.yaml", 9)]
    assert _hits(result, "deps/url-dependency") == [("pubspec.yaml", 16)]
    assert _graded(result) == [("pubspec.yaml", 21, "warning")]
    assert _hits(result, "deps/insecure-registry") == [("pubspec.yaml", 21)]
    assert ("pubspec.yaml", 24) not in _hits(result, "deps/new-dependency")


MIX = """defmodule Shop.MixProject do
  use Mix.Project

  def project, do: [app: :shop, deps: deps(), aliases: [{:ok, "not a dep"}]]

  defp deps do
    [
      {:phoenix, "~> 1.7"},
      {:open, ">= 0.0.0"},
      {:bare, only: :test},
      {:forced, "~> 2.0", override: true},
      {:local, path: "../local"},
      {:sibling, in_umbrella: true},
      {:pinned,
       git: "https://github.com/example/pinned.git",
       ref: "4f4b4f4c9a6dc5a1b1d7c0e5e2a8f7d6c3b2a190"},
      {:moving, github: "example/moving", branch: "main"}
    ]
  end
end
"""


def test_mix_dependencies() -> None:
    assert [(n, k, line) for n, _s, k, line in _deps("mix.exs", MIX)] == [
        ("phoenix", "version", 8),
        ("open", "version", 9),
        ("bare", "version", 10),
        ("forced", "version", 11),
        ("local", "path", 12),
        ("sibling", "path", 13),
        ("pinned", "git-pinned", 14),
        ("moving", "git", 17),
    ]
    result = _review(_change("mix.exs", None, MIX))
    assert _hits(result, "deps/unpinned-version") == [("mix.exs", 9), ("mix.exs", 10)]
    assert _hits(result, "deps/url-dependency") == [("mix.exs", 17)]
    forced = [f for f in result.findings if f.rule == "deps/new-dependency" and f.line == 11]
    assert forced and "overrides" in (forced[0].message or "")


def test_mix_override_added_to_an_existing_dependency() -> None:
    old = MIX
    new = MIX.replace('{:phoenix, "~> 1.7"}', '{:phoenix, "~> 1.7", override: true}')
    assert _hits(_review(_change("mix.exs", old, new)), "deps/new-dependency") == [("mix.exs", 8)]


def test_cpanfile() -> None:
    text = (
        "requires 'perl', '5.010';\nrequires 'Moose', '2.2015';\n"
        "requires 'Plack' => '== 1.0050', url => 'https://cpan.example.com/Plack-1.0050.tar.gz';\n"
        "requires 'Kit', git => 'https://github.com/example/p5-kit.git';\n"
        "requires 'Pinned', git => 'https://github.com/example/p5-pinned.git', ref => 'v1.2';\n"
        "requires 'Mirrored', mirror => 'http://cpan.example.net/';\n"
        "on 'test' => sub {\n    requires 'Test::More', '0.98';\n};\n"
    )
    assert _deps("cpanfile", text) == [
        ("Moose", "2.2015", "version", 2),
        ("Plack", "https://cpan.example.com/Plack-1.0050.tar.gz", "url", 3),
        ("Kit", "https://github.com/example/p5-kit.git", "git", 4),
        ("Pinned", "https://github.com/example/p5-pinned.git", "git-pinned", 5),
        ("Mirrored", "", "version", 6),
        ("Test::More", "0.98", "version", 8),
    ]
    result = _review(_change("cpanfile", None, text))
    assert _hits(result, "deps/url-dependency") == [("cpanfile", 3), ("cpanfile", 4)]
    assert _graded(result) == [("cpanfile", 6, "warning")]
    assert _hits(result, "deps/insecure-registry") == [("cpanfile", 6)]


DESCRIPTION = """Package: shop
Version: 0.1.0
Depends:
    R (>= 4.1.0)
Imports:
    dplyr (>= 1.1.0),
    methods, rlang,
    utils
Remotes:
    tidyverse/dplyr,
    r-lib/rlang@v1.1.4,
    github::r-lib/cli@main,
    url::https://example.com/pkg.tar.gz,
    local::../shopcore
"""


def test_r_description() -> None:
    assert _deps("DESCRIPTION", DESCRIPTION) == [
        ("dplyr", ">= 1.1.0", "version", 6),
        ("rlang", "", "version", 7),
        ("dplyr", "tidyverse/dplyr", "source-git", 10),
        ("cli", "github::r-lib/cli@main", "source-git", 12),
        ("pkg.tar.gz", "url::https://example.com/pkg.tar.gz", "source-url", 13),
    ]
    assert _deps("docs/DESCRIPTION", "A description of the data set.\nFields: none\n") == []
    result = _review(_change("DESCRIPTION", None, DESCRIPTION))
    assert _hits(result, "deps/url-dependency") == [
        ("DESCRIPTION", 10),
        ("DESCRIPTION", 12),
        ("DESCRIPTION", 13),
    ]
    assert _hits(result, "deps/new-dependency") == [("DESCRIPTION", 6), ("DESCRIPTION", 7)]


ROCKSPEC = """package = "kit"
version = "scm-1"
source = {
   url = "git+https://github.com/example/kit.git",
}
description = {
   detailed = [[
      A kit { with braces } in a long string.
   ]],
}
dependencies = {
   "lua >= 5.1",
   "penlight >= 1.5", -- a comment "fake >= 1"
   "luafilesystem",
}
"""


def test_rockspec() -> None:
    assert _deps("kit-scm-1.rockspec", ROCKSPEC) == [
        ("kit", "git+https://github.com/example/kit.git", "source-git", 4),
        ("penlight", ">= 1.5", "version", 13),
        ("luafilesystem", "", "version", 14),
    ]
    tagged = ROCKSPEC.replace('kit.git",', 'kit.git",\n   tag = "v1.0.0",')
    assert [k for _n, _s, k, _l in _deps("kit-1.0.0-1.rockspec", tagged)] == ["version", "version"]
    plain = ROCKSPEC.replace("git+https://github.com/example/kit.git", "http://example.net/kit.tgz")
    result = _review(_change("kit-1.0-1.rockspec", None, plain))
    assert _hits(result, "deps/insecure-registry") == [("kit-1.0-1.rockspec", 4)]
    assert _hits(result, "deps/url-dependency") == []


TERRAFORM = """terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.82"
    }
    random = {
      source = "hashicorp/random"
    }
    null = "~> 3.2"
  }
}

module "local" {
  source = "./modules/network"
}

module "registry" {
  source = "terraform-aws-modules/vpc/aws"
}

module "pinned" {
  source = "github.com/example/terraform-kit?ref=v1.4.0"
}

module "branch" {
  source = "git::ssh://git@github.com/example/kit.git//modules/x?ref=main"
}

module "archive" {
  source = "https://example.com/modules/kit.zip"
}

locals {
  policy = <<EOT
module "fake" {
  source = "git::https://example.com/fake.git"
}
EOT
}
"""


def test_terraform_providers_and_modules() -> None:
    assert _deps("main.tf", TERRAFORM) == [
        ("hashicorp/aws", "~> 5.82", "version", 3),
        ("hashicorp/random", "", "version", 7),
        ("hashicorp/null", "~> 3.2", "version", 10),
        ("./modules/network", "./modules/network", "path", 15),
        ("terraform-aws-modules/vpc/aws", "", "version", 19),
        (
            "github.com/example/terraform-kit",
            "github.com/example/terraform-kit?ref=v1.4.0",
            "git-pinned",
            23,
        ),
        (
            "git::ssh://git@github.com/example/kit.git//modules/x",
            "git::ssh://git@github.com/example/kit.git//modules/x?ref=main",
            "git",
            27,
        ),
        ("https://example.com/modules/kit.zip", "https://example.com/modules/kit.zip", "url", 31),
    ]
    result = _review(_change("main.tf", None, TERRAFORM))
    assert _hits(result, "deps/unpinned-version") == [("main.tf", 7), ("main.tf", 19)]
    assert _hits(result, "deps/url-dependency") == [("main.tf", 27), ("main.tf", 31)]


def test_terraform_module_edit_inside_block_is_not_new() -> None:
    old = (
        'module "vpc" {\n  source = "git::https://example.com/vpc.git"\n  cidr = "10.0.0.0/16"\n}\n'
    )
    new = old.replace("10.0.0.0/16", "10.1.0.0/16")
    result = _review(_change("main.tf", old, new))
    assert _hits(result, "deps/url-dependency") == []
    assert _hits(result, "deps/new-dependency") == []


def test_gemfile_git_blocks() -> None:
    text = (
        "source 'https://rubygems.org'\n"
        "git 'https://github.com/rails/rails.git', branch: 'main' do\n"
        "  gem 'activesupport'\n  gem 'actionpack'\nend\n"
        "path 'engines' do\n  gem 'billing'\nend\n"
        "gem 'rack', '~> 3.1'\n"
    )
    assert [(n, k) for n, _s, k, _l in _deps("Gemfile", text)] == [
        ("activesupport", "git"),
        ("actionpack", "git"),
        ("billing", "path"),
        ("rack", "version"),
    ]


def test_composer_repositories() -> None:
    text = """{
  "repositories": [
    {"type": "vcs", "url": "https://github.com/example/fork"},
    {"type": "composer", "url": "https://repo.example.com", "only": ["example/*"]},
    {"type": "path", "url": "../packages/*"},
    {"packagist.org": false},
    {
      "type": "package",
      "package": {
        "name": "example/assets",
        "version": "1.0.0",
        "dist": {"url": "http://cdn.example.net/assets-1.0.0.zip", "type": "zip"}
      }
    }
  ],
  "config": {"disable-tls": true}
}
"""
    result = _review(_change("composer.json", None, text))
    assert _graded(result) == [
        ("composer.json", 3, "warning"),
        ("composer.json", 4, "warning"),
        ("composer.json", 12, "warning"),
    ]
    assert _hits(result, "deps/insecure-registry") == [("composer.json", 12), ("composer.json", 16)]


def test_gemspec_extensions() -> None:
    old = 'Gem::Specification.new do |s|\n  s.name = "x"\nend\n'
    empty = old.replace("end\n", "  s.extensions = []\nend\n")
    commented = old.replace("end\n", "  # s.extensions = ['ext/extconf.rb']\nend\n")
    for text in (empty, commented):
        assert _hits(_review(_change("x.gemspec", old, text)), "deps/install-script-added") == []
    added = old.replace("end\n", "  s.extensions.push('ext/extconf.rb')\nend\n")
    assert _hits(_review(_change("x.gemspec", old, added)), "deps/install-script-added") == [
        ("x.gemspec", 3)
    ]


# --- 0.2.0 ecosystems: lockfiles ------------------------------------------------------------

PODFILE_LOCK = """PODS:
  - Alamofire (5.10.2)
  - Kit (1.0.0)

DEPENDENCIES:
  - Alamofire (~> 5.10)
  - Kit (from `https://github.com/example/Kit.git`, tag `1.0.0`)

SPEC REPOS:
  {repo}:
    - Alamofire

EXTERNAL SOURCES:
  Kit:
    :git: {kit}
    :tag: 1.0.0

COCOAPODS: 1.16.2
"""


@pytest.mark.parametrize(
    ("before", "after", "lines"),
    [
        (
            {"repo": "trunk", "kit": "https://github.com/example/Kit.git"},
            {
                "repo": "https://github.com/CocoaPods/Specs.git",
                "kit": "https://github.com/example/Kit",
            },
            [],
        ),
        (
            {"repo": "trunk", "kit": "https://github.com/example/Kit.git"},
            {
                "repo": "https://specs.example.net/specs.git",
                "kit": "https://github.com/evil/Kit.git",
            },
            [10, 15],
        ),
    ],
)
def test_podfile_lock_sources(
    before: dict[str, str], after: dict[str, str], lines: list[int]
) -> None:
    result = _review(
        _change("Podfile.lock", PODFILE_LOCK.format(**before), PODFILE_LOCK.format(**after))
    )
    assert _hits(result, "deps/lockfile-source-changed") == [("Podfile.lock", n) for n in lines]


def test_mix_lock_git_and_hex_repository() -> None:
    old = (
        '%{\n  "kit": {:git, "https://github.com/example/kit.git", "4f4b4f4c", [tag: "v1"]},\n'
        '  "jason": {:hex, :jason, "1.4.4", "abc", [:mix], [], "hexpm", "def"},\n}\n'
    )
    new = old.replace("example/kit", "evil/kit").replace('"hexpm"', '"acme"')
    assert _hits(_review(_change("mix.lock", old, new)), "deps/lockfile-source-changed") == [
        ("mix.lock", 2),
        ("mix.lock", 3),
    ]


def test_package_resolved_v1() -> None:
    template = (
        '{\n  "object": {\n    "pins": [\n      {\n        "package": "Kit",\n'
        '        "repositoryURL": "{url}",\n'
        '        "state": {"revision": "4f4b", "version": "1.0.0"}\n'
        '      }\n    ]\n  },\n  "version": 1\n}\n'
    )
    old = template.replace("{url}", "https://github.com/example/Kit.git")
    new = template.replace("{url}", "https://github.com/evil/Kit.git")
    result = _review(_change("Package.resolved", old, new))
    assert _hits(result, "deps/lockfile-source-changed") == [("Package.resolved", 6)]


def test_composer_dist_owner_change() -> None:
    template = (
        '{\n  "packages": [\n    {\n      "name": "monolog/monolog",\n'
        '      "source": {"type": "git", "url": "https://github.com/Seldaek/monolog.git"},\n'
        '      "dist": {\n        "type": "zip",\n'
        '        "url": "https://api.github.com/repos/{owner}/monolog/zipball/5cf826f2"\n'
        "      }\n    }\n  ]\n}\n"
    )
    old = template.replace("{owner}", "Seldaek")
    new = template.replace("{owner}", "evil")
    result = _review(_change("composer.lock", old, new))
    assert _hits(result, "deps/lockfile-source-changed") == [("composer.lock", 8)]


def test_terraform_lock_provider_address_change() -> None:
    template = 'provider "{addr}" {\n  version = "5.82.2"\n  hashes = [\n    "h1:abc=",\n  ]\n}\n'
    old = template.replace("{addr}", "registry.terraform.io/hashicorp/aws")
    new = template.replace("{addr}", "registry.example.net/hashicorp/aws")
    result = _review(_change(".terraform.lock.hcl", old, new))
    assert _hits(result, "deps/lockfile-source-changed") == [(".terraform.lock.hcl", 1)]


# --- 0.2.0 ecosystems: lockfile-mismatch -----------------------------------------------------


def _gradle_build(dep: str) -> str:
    return f'dependencies {{\n    implementation("{dep}")\n}}\n'


def test_opt_in_lockfiles_need_evidence() -> None:
    app = _change(
        "app/pubspec.yaml", "dependencies:\n  a: ^1.0.0\n", "dependencies:\n  a: ^1.1.0\n"
    )
    assert _hits(_review(app), "deps/lockfile-mismatch") == []
    lib = (
        _change("lib/pubspec.yaml", "dependencies:\n  b: ^1.0.0\n", "dependencies:\n  b: ^2.0.0\n"),
        _change("lib/pubspec.lock", "packages: {}\n", "packages: {}\n\n"),
    )
    assert _hits(_review(app, *lib), "deps/lockfile-mismatch") == [("app/pubspec.yaml", 2)]


def test_gradle_build_shares_its_lockfiles() -> None:
    build = _change("app/build.gradle.kts", _gradle_build("a:b:1.0"), _gradle_build("a:b:1.1"))
    assert _hits(_review(build), "deps/lockfile-mismatch") == []
    lock = _change(
        "lib/gradle.lockfile", "a:b:1.0=compileClasspath\n", "a:b:1.1=compileClasspath\n"
    )
    assert _hits(_review(build, lock), "deps/lockfile-mismatch") == []


def test_gradle_lockfile_relates_to_any_build_script_or_catalogue() -> None:
    lock = _change(
        "app/gradle.lockfile", "a:b:1.0=compileClasspath\n", "a:b:1.1=compileClasspath\n"
    )
    catalogue = _change(
        "gradle/libs.versions.toml", '[versions]\nb = "1.0"\n', '[versions]\nb = "1.1"\n'
    )
    assert _hits(_review(lock, catalogue), "deps/lockfile-mismatch") == []
    assert _hits(_review(lock), "deps/lockfile-mismatch") == [("app/gradle.lockfile", 1)]


def test_nuget_lock_relates_to_central_package_versions() -> None:
    props = (
        '<Project>\n  <ItemGroup>\n    <PackageVersion Include="Polly" Version="V" />\n'
        "  </ItemGroup>\n</Project>\n"
    )
    result = _review(
        _change(
            "Directory.Packages.props", props.replace("V", "8.5.0"), props.replace("V", "8.5.1")
        ),
        _change("src/App/packages.lock.json", '{"version": 1}\n', '{"version": 1, "x": 1}\n'),
    )
    assert _hits(result, "deps/lockfile-mismatch") == []


def test_xcode_package_resolved_relates_to_project_file() -> None:
    resolved = "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
    result = _review(
        _change("App.xcodeproj/project.pbxproj", "// !$*UTF8*$!\n{}\n", "// !$*UTF8*$!\n{ }\n"),
        _change(resolved, '{"pins": [], "version": 2}\n', '{"pins": [], "version": 3}\n'),
    )
    assert _hits(result, "deps/lockfile-mismatch") == []


def test_maven_and_terraform_modules_need_no_lockfile() -> None:
    old_pom = POM_DEPS
    new_pom = POM_DEPS.replace("33.4.0-jre", "33.4.1-jre")
    module = 'module "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "V"\n}\n'
    result = _review(
        _change("pom.xml", old_pom, new_pom),
        _change("main.tf", module.replace("V", "5.16.0"), module.replace("V", "5.17.0")),
        _change(".terraform.lock.hcl", "# lock\n", "# lock\n\n"),
    )
    assert _hits(result, "deps/lockfile-mismatch") == []


def test_maven_dependency_inserted_between_others_is_the_only_new_one() -> None:
    def dep(artifact: str) -> str:
        return (
            "    <dependency>\n      <groupId>org.example</groupId>\n"
            f"      <artifactId>{artifact}</artifactId>\n      <version>1.0</version>\n"
            "    </dependency>\n"
        )

    def pom(*artifacts: str) -> str:
        body = "".join(dep(a) for a in artifacts)
        return f"<project>\n  <dependencies>\n{body}  </dependencies>\n</project>\n"

    result = _review(_change("pom.xml", pom("one", "three"), pom("one", "two", "three")))
    found = [(f.line, f.message) for f in result.findings if f.rule == "deps/new-dependency"]
    assert len(found) == 1 and "org.example:two" in (found[0][1] or "")


def test_maven_group_changed_in_place_is_new() -> None:
    old = POM_DEPS
    new = POM_DEPS.replace(
        "<groupId>com.google.guava</groupId>", "<groupId>com.goog1e.guava</groupId>"
    )
    assert _hits(_review(_change("pom.xml", old, new)), "deps/new-dependency") == [("pom.xml", 16)]
