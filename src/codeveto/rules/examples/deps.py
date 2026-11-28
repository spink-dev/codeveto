"""Examples for the deps pack."""

from codeveto.rules.base import Change, Example, bad, good


def _lock(resolved: str, version: str = "4.17.21") -> str:
    return f"""{{
  "name": "shop",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "shop",
      "version": "1.0.0",
      "dependencies": {{
        "lodash": "^4.17.21"
      }}
    }},
    "node_modules/lodash": {{
      "version": "{version}",
      "resolved": "{resolved}",
      "integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17Lh=="
    }}
  }}
}}
"""


def _package(deps: str, scripts: str = '    "test": "vitest run"\n') -> str:
    return (
        '{\n  "name": "shop",\n  "version": "1.0.0",\n  "scripts": {\n'
        + scripts
        + '  },\n  "dependencies": {\n'
        + deps
        + "  }\n}\n"
    )


SUB_A = "a" * 40
SUB_B = "b" * 40

GITMODULES = """[submodule "vendor/protocol"]
\tpath = vendor/protocol
\turl = {url}
"""

CARGO_LOCK = """version = 4

[[package]]
name = "serde"
version = "1.0.219"
source = "{source}"
checksum = "5f0e2c6ed6606019b4e29e69dbaba95b11854410e5347d525002456dbbb786b6"
"""

_EXAMPLES_0_1 = {
    "deps/registry-override": [
        bad(".npmrc", "registry=https://npm.packages.example.net/  # expect\n"),
        bad(
            "requirements.txt",
            "--extra-index-url https://pkgs.example.net/simple  # expect\nrequests==2.32.3\n",
            old="requests==2.32.3\n",
            note="An extra index enables dependency confusion.",
        ),
        bad(
            "pyproject.toml",
            '[project]\nname = "shop"\nversion = "1.0"\n\n[[tool.uv.index]]\nname = "internal"\n'
            'url = "https://pypi.internal.example.com/simple"  # expect\n',
        ),
        bad(
            ".cargo/config.toml",
            '[source.crates-io]\nreplace-with = "mirror"  # expect\n\n'
            '[source.mirror]\nregistry = "sparse+https://crates.example.org/index/"  # expect\n',
            note="replace-with is an error; the replacement source it names is a warning.",
        ),
        bad(
            ".npmrc",
            "@acme:registry=https://npm.pkg.github.com/  # expect\n",
            note="A scoped registry serves only @acme packages: a warning.",
        ),
        bad(
            "pyproject.toml",
            '[project]\nname = "shop"\nversion = "1.0"\n\n[[tool.uv.index]]\nname = "torch"\n'
            'url = "https://download.pytorch.org/whl/cpu"  # expect\nexplicit = true\n',
            note="An explicit uv index is used only by packages that name it: a warning.",
        ),
        good(
            ".npmrc",
            "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"
            "save-exact=true\n",
            note="The public default, and an auth line for it.",
        ),
        good(
            "pip.conf",
            "[global]\nindex-url = ${PIP_INDEX_URL}\ntimeout = 60\n",
            note="A value from the environment is not judged.",
        ),
    ],
    "deps/lockfile-source-changed": [
        bad(
            "package-lock.json",
            _lock("https://registry.npm-mirror.example.net/lodash/-/lodash-4.17.21.tgz").replace(
                '.tgz",', '.tgz",  // expect', 1
            ),
            old=_lock("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"),
            note="Same version, now from another host.",
        ),
        bad(
            "go.sum",
            "golang.org/x/text v0.21.0 h1:ZmZaGJn4l2sHqXpUfUvGkhuhOGLwHlTxM0kkB/ZRUpE=  // expect\n"
            "golang.org/x/text v0.21.0/go.mod h1:4IBbMaMmOPCJ8SecivzSH54+73PCFmPWxNTLm+vZkEQ=\n",
            old="golang.org/x/text v0.21.0 h1:4IBbMaMmOPCJ8SecivzSH54+73PCFmPWxNTLm+vZkEQ=\n"
            "golang.org/x/text v0.21.0/go.mod h1:4IBbMaMmOPCJ8SecivzSH54+73PCFmPWxNTLm+vZkEQ=\n",
            note="go.sum records checksums: a changed hash for the same version.",
        ),
        bad(
            "Cargo.lock",
            CARGO_LOCK.format(
                source="git+https://github.com/example-fork/serde?branch=main#0123abc"
            ).replace('main#0123abc"', 'main#0123abc"  # expect'),
            old=CARGO_LOCK.format(source="registry+https://github.com/rust-lang/crates.io-index"),
        ),
        good(
            "package-lock.json",
            _lock("https://registry.npmjs.org/lodash/-/lodash-4.17.22.tgz", "4.17.22"),
            old=_lock("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"),
            note="A version bump from the same registry.",
        ),
        good(
            "Cargo.lock",
            CARGO_LOCK.format(source="sparse+https://index.crates.io/"),
            old=CARGO_LOCK.format(source="registry+https://github.com/rust-lang/crates.io-index"),
            note="The crates.io Git and sparse indexes are the same registry.",
        ),
    ],
    "deps/submodule-url-changed": [
        bad(
            ".gitmodules",
            GITMODULES.format(url="https://github.com/someone-else/protocol.git").replace(
                ".git\n", ".git  # expect\n"
            ),
            old=GITMODULES.format(url="https://github.com/example/protocol.git"),
        ),
        bad(
            ".gitmodules",
            GITMODULES.format(url="git@git.example.net:example/protocol.git").replace(
                ".git\n", ".git  # expect\n"
            ),
            old=GITMODULES.format(url="git@github.com:example/protocol.git"),
            note="Same path, another host.",
        ),
        good(
            ".gitmodules",
            GITMODULES.format(url="git@github.com:example/protocol.git"),
            old=GITMODULES.format(url="https://github.com/example/protocol"),
            note="HTTPS to SSH for the same repository.",
        ),
        good(
            ".gitmodules",
            GITMODULES.format(url="https://github.com/example/protocol.git")
            + '[submodule "vendor/schemas"]\n\tpath = vendor/schemas\n'
            "\turl = https://github.com/example/schemas.git\n",
            old=GITMODULES.format(url="https://github.com/example/protocol.git"),
            note="A new submodule is deps/submodule-changed.",
        ),
    ],
    "deps/install-script-added": [
        bad(
            "package.json",
            _package(
                '    "lodash": "^4.17.21"\n',
                '    "test": "vitest run",\n'
                '    "postinstall": "node scripts/setup.js"  // expect\n',
            ),
            old=_package('    "lodash": "^4.17.21"\n'),
        ),
        Example(
            kind="bad",
            files={
                "build.rs": Change(
                    new='fn main() {\n    println!("cargo:rerun-if-changed=x");\n}\n'
                )
            },
            expect=(("build.rs", None, "new"),),
            note="Cargo runs build.rs on every build.",
        ),
        bad(
            "composer.json",
            '{\n  "require": {\n    "monolog/monolog": "^3.0"\n  },\n  "scripts": {\n'
            '    "post-install-cmd": "php bin/setup.php"  // expect\n  }\n}\n',
        ),
        good(
            "package.json",
            _package('    "lodash": "^4.17.21"\n', '    "test": "vitest run --coverage"\n'),
            old=_package('    "lodash": "^4.17.21"\n'),
            note="Only non-install scripts changed.",
        ),
        good(
            "package.json",
            _package(
                '    "lodash": "^4.17.22"\n',
                '    "test": "vitest run",\n    "prepare": "husky"\n',
            ),
            old=_package(
                '    "lodash": "^4.17.21"\n',
                '    "test": "vitest run",\n    "prepare": "husky"\n',
            ),
            note="The hook existed unchanged.",
        ),
    ],
    "deps/url-dependency": [
        bad(
            "package.json",
            _package('    "left-pad": "github:example/left-pad#main"  // expect\n'),
        ),
        bad(
            "requirements.txt",
            "requests==2.32.3\n"
            "git+https://github.com/example/toolkit.git@v1.2#egg=toolkit  # expect\n",
            old="requests==2.32.3\n",
        ),
        bad(
            "Cargo.toml",
            '[package]\nname = "shop"\nversion = "0.1.0"\n\n[dependencies]\n'
            'serde = "1"\ntoolkit = { git = "https://github.com/example/toolkit" }  # expect\n',
        ),
        good("package.json", _package('    "lodash": "^4.17.21",\n    "ui": "workspace:*"\n')),
        good(
            "pyproject.toml",
            '[project]\nname = "shop"\nversion = "1.0"\ndependencies = [\n'
            '  "httpx>=0.27",\n  "shop-core",\n]\n\n[tool.uv.sources]\n'
            "shop-core = { workspace = true }\n",
            note="Workspace and local sources are not URL dependencies.",
        ),
    ],
    "deps/insecure-registry": [
        bad(".npmrc", "strict-ssl=false  # expect\n"),
        bad(
            "pip.conf",
            "[global]\nindex-url = https://pypi.org/simple\ntrusted-host = pypi.org  # expect\n",
        ),
        bad(
            "requirements.txt",
            "--index-url http://pypi.internal.example.com/simple  # expect\nrequests==2.32.3\n",
        ),
        good(".npmrc", "strict-ssl=true\nregistry=https://registry.npmjs.org/\n"),
        good(
            ".yarnrc.yml",
            'npmRegistryServer: "http://localhost:4873"\nenableStrictSsl: true\n',
            note="A local registry (Verdaccio) for tests.",
        ),
    ],
    "deps/lockfile-mismatch": [
        Example(
            kind="bad",
            files={
                "package.json": Change(
                    old=_package('    "lodash": "^4.17.21"\n'),
                    new=_package('    "lodash": "^4.17.21",\n    "zod": "^3.24.0"\n'),
                )
            },
            expect=(("package.json", 8, "new"),),
            note="A new dependency without the lockfile.",
        ),
        Example(
            kind="bad",
            files={
                "Cargo.lock": Change(
                    old=CARGO_LOCK.format(source="sparse+https://index.crates.io/"),
                    new=CARGO_LOCK.format(source="sparse+https://index.crates.io/").replace(
                        "1.0.219", "1.0.220"
                    ),
                )
            },
            expect=(("Cargo.lock", 5, "new"),),
            note="A lockfile change with no manifest change.",
        ),
        Example(
            kind="good",
            files={
                "package.json": Change(
                    old=_package('    "lodash": "^4.17.21"\n'),
                    new=_package('    "lodash": "^4.17.22"\n'),
                ),
                "package-lock.json": Change(
                    old=_lock("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"),
                    new=_lock("https://registry.npmjs.org/lodash/-/lodash-4.17.22.tgz", "4.17.22"),
                ),
            },
        ),
        Example(
            kind="good",
            files={
                "web/package.json": Change(
                    old=_package('    "lodash": "^4.17.21"\n'),
                    new=_package('    "lodash": "^4.17.21"\n', '    "test": "vitest"\n'),
                ),
                "requirements.txt": Change(old="requests==2.32.3\n", new="requests==2.32.4\n"),
            },
            note="A script edit is no dependency change; requirements files are their own lock.",
        ),
    ],
    "deps/submodule-changed": [
        Example(
            kind="bad",
            files={"vendor/protocol": Change(old=SUB_A, new=SUB_B, mode="160000")},
            expect=(("vendor/protocol", None, "new"),),
        ),
        Example(
            kind="bad",
            files={
                "vendor/schemas": Change(new=SUB_A, mode="160000"),
                ".gitmodules": Change(
                    new='[submodule "vendor/schemas"]\n\tpath = vendor/schemas\n'
                    "\turl = https://github.com/example/schemas.git\n"
                ),
            },
            expect=(("vendor/schemas", None, "new"),),
            note="A submodule added.",
        ),
        good(
            ".gitmodules",
            GITMODULES.format(url="https://github.com/example/protocol.git").replace(
                "\turl", "\tbranch = main\n\turl"
            ),
            old=GITMODULES.format(url="https://github.com/example/protocol.git"),
        ),
        good("vendor/protocol/README.md", "# Protocol\n\nVendored copy.\n"),
    ],
    "deps/unpinned-version": [
        bad(
            "package.json",
            _package('    "lodash": "*",  // expect\n    "react": "latest"  // expect\n'),
        ),
        bad(
            "requirements.txt",
            "requests  # expect\nflask>=3.0  # expect\nhttpx==0.28.1\n",
        ),
        good("package.json", _package('    "lodash": "^4.17.21",\n    "react": "19.1.0"\n')),
        good("requirements.txt", "requests>=2.31,<3\nhttpx==0.28.1\n-r base.txt\n"),
    ],
    "deps/new-dependency": [
        bad(
            "package.json",
            _package('    "lodash": "^4.17.21",\n    "zod": "^3.24.0"  // expect\n'),
            old=_package('    "lodash": "^4.17.21"\n'),
        ),
        bad(
            "go.mod",
            "module example.com/shop\n\ngo 1.24\n\nrequire (\n"
            "\tgithub.com/google/uuid v1.6.0\n\tgolang.org/x/text v0.21.0  // expect\n)\n",
            old="module example.com/shop\n\ngo 1.24\n\nrequire (\n"
            "\tgithub.com/google/uuid v1.6.0\n)\n",
        ),
        good(
            "package.json",
            _package('    "lodash": "^4.17.22"\n'),
            old=_package('    "lodash": "^4.17.21"\n'),
            note="A version bump is not a new dependency.",
        ),
        good(
            "requirements.txt",
            "httpx==0.28.1\nrequests==2.32.3\n",
            old="requests==2.32.3\nhttpx==0.28.1\n",
            note="Reordering is not adding.",
        ),
    ],
}


# --- 0.2.0 ecosystems ----------------------------------------------------------------------


def _pom(slf4j: str = "2.0.16", extra: str = "", tail: str = "") -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>shop</artifactId>
  <version>1.4.0</version>
  <properties>
    <slf4j.version>{slf4j}</slf4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>${{slf4j.version}}</version>
    </dependency>
{extra}  </dependencies>
{tail}</project>
"""


JACKSON = """    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.18.2</version>
    </dependency>
"""


def _gradle(deps: str, repos: str = "    mavenCentral()\n") -> str:
    return (
        'plugins {\n    kotlin("jvm") version "2.1.0"\n}\n\nrepositories {\n'
        + repos
        + "}\n\ndependencies {\n"
        + deps
        + "}\n"
    )


OKHTTP = '    implementation("com.squareup.okhttp3:okhttp:4.12.0")\n'


def _nuget_config(sources: str) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <packageSources>\n'
        + sources
        + "  </packageSources>\n</configuration>\n"
    )


NUGET_ORG = '    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />\n'


def _csproj(references: str) -> str:
    return (
        '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n'
        "    <TargetFramework>net8.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n"
        + references
        + "  </ItemGroup>\n</Project>\n"
    )


def _swift(deps: str) -> str:
    return (
        "// swift-tools-version:5.9\nimport PackageDescription\n\nlet package = Package(\n"
        '    name: "Shop",\n    dependencies: [\n'
        '        .package(url: "https://github.com/apple/swift-log.git", from: "1.6.0"),\n'
        + deps
        + '    ],\n    targets: [\n        .target(name: "Shop"),\n    ]\n)\n'
    )


def _podfile(pods: str) -> str:
    return (
        "platform :ios, '15.0'\n\ntarget 'Shop' do\n  use_frameworks!\n"
        "  pod 'Alamofire', '~> 5.10'\n" + pods + "end\n"
    )


def _pubspec(deps: str, overrides: str = "") -> str:
    return (
        "name: shop\nenvironment:\n  sdk: ^3.5.0\n\ndependencies:\n  http: ^1.2.2\n"
        + deps
        + "\ndev_dependencies:\n  test: ^1.25.8\n"
        + overrides
    )


def _mix(deps: str) -> str:
    return (
        "defmodule Shop.MixProject do\n  use Mix.Project\n\n  def project do\n"
        '    [app: :shop, version: "0.1.0", deps: deps()]\n  end\n\n'
        "  defp deps do\n    [\n"
        '      {:jason, "~> 1.4"},\n' + deps + "    ]\n  end\nend\n"
    )


def _gemspec(extra: str = "", version: str = "1.2.0") -> str:
    return (
        'Gem::Specification.new do |spec|\n  spec.name = "fastjson"\n'
        f'  spec.version = "{version}"\n'
        '  spec.summary = "Fast JSON parsing"\n'
        '  spec.files = Dir["lib/**/*.rb", "ext/**/*.{c,h,rb}"]\n' + extra + "end\n"
    )


def _resolved(location: str, version: str = "1.6.2") -> str:
    return f"""{{
  "pins" : [
    {{
      "identity" : "swift-log",
      "kind" : "remoteSourceControl",
      "location" : "{location}",
      "state" : {{
        "revision" : "96a2f8a0fa41e9e09af4585e2724c4e825410b91",
        "version" : "{version}"
      }}
    }}
  ],
  "version" : 2
}}
"""


def _pubspec_lock(url: str, version: str = "1.2.2") -> str:
    return f"""packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: b9c29a161230ee03d3ccf545097fccd9b87a5264228c5d348202e0f0c28f9010
      url: "{url}"
    source: hosted
    version: "{version}"
sdks:
  dart: ">=3.5.0 <4.0.0"
"""


def _tf_lock(zh: str, h1: str = "") -> str:
    return f"""provider "registry.terraform.io/hashicorp/aws" {{
  version     = "5.82.2"
  constraints = "~> 5.0"
  hashes = [
    "h1:ce6Dw2y4PpuqAPtnQ0dO270dRTmwEARqnfffrE1VYJ8=",
{h1}    "zh:{zh}",
  ]
}}
"""


ZH_A = "0f2f2bd0eff00d3bd1e8be2e1cf9fd8ba9d5a1e6b2c3e4f5a6b7c8d9e0f1a2b3"
ZH_B = "9f2f2bd0eff00d3bd1e8be2e1cf9fd8ba9d5a1e6b2c3e4f5a6b7c8d9e0f1a2b3"


def _mix_lock(version: str) -> str:
    return (
        '%{\n  "jason": {:hex, :jason, "' + version + '", "b7d5f1c3", [:mix], '
        '[{:decimal, "~> 1.0 or ~> 2.0", [hex: :decimal, repo: "hexpm", optional: true]}], '
        '"hexpm", "c5eb0cab91f094599f94d55bc63409236a8ec69a21a67814529e8d5f6cc90b3b"},\n}\n'
    )


def _tf_module(source: str, version: str = "") -> str:
    return (
        f'module "vpc" {{\n  source = "{source}"  # expect\n'
        + (f'  version = "{version}"\n' if version else "")
        + '  name   = "shop"\n  cidr   = "10.0.0.0/16"\n}\n'
    )


_EXAMPLES_0_2 = {
    "deps/registry-override": [
        bad(
            "pom.xml",
            _pom(
                tail="  <repositories>\n    <repository>\n      <id>mirror</id>\n"
                "      <url>https://maven.example-mirror.net/releases</url>  <!-- expect -->\n"
                "    </repository>\n  </repositories>\n"
            ),
            note="Maven asks a pom's repositories before Maven Central.",
        ),
        bad(
            "settings.gradle.kts",
            "dependencyResolutionManagement {\n    repositories {\n"
            '        maven { url = uri("https://repo.example-mirror.net/maven2") }  // expect\n'
            "        mavenCentral()\n    }\n}\n",
            note="Gradle asks repositories in order: this one comes before Central.",
        ),
        bad(
            "nuget.config",
            _nuget_config(
                NUGET_ORG + '    <add key="contoso" '
                'value="https://pkgs.contoso.example/nuget/v3/index.json" />  <!-- expect -->\n'
            ),
            note="Without packageSourceMapping every source serves every package.",
        ),
        bad(
            "composer.json",
            '{\n  "require": {\n    "monolog/monolog": "^3.8"\n  },\n  "repositories": [\n'
            '    {\n      "type": "composer",\n'
            '      "url": "https://packages.example-mirror.net"  // expect\n    }\n  ]\n}\n',
        ),
        bad(
            "build.gradle.kts",
            _gradle(OKHTTP, "    mavenLocal()  // expect\n    mavenCentral()\n"),
            note="mavenLocal() is a note: builds resolve from whatever the local cache holds.",
        ),
        good(
            "build.gradle.kts",
            _gradle(OKHTTP, "    google()\n    mavenCentral()\n")
            + '\npublishing {\n    repositories {\n        maven { url = uri("'
            'https://nexus.example.com/releases") }\n    }\n}\n',
            note="Publishing repositories are where artifacts go, not where installs come from.",
        ),
        good(
            "nuget.config",
            _nuget_config("    <clear />\n" + NUGET_ORG),
            note="Clearing inherited sources and naming nuget.org only.",
        ),
    ],
    "deps/insecure-registry": [
        bad(
            "build.gradle",
            "repositories {\n    mavenCentral()\n    maven {\n"
            "        url 'http://repo.example.net/maven2'  // expect\n"
            "        allowInsecureProtocol = true  // expect\n    }\n}\n",
        ),
        bad(
            "composer.json",
            '{\n  "require": {\n    "monolog/monolog": "^3.8"\n  },\n  "config": {\n'
            '    "secure-http": false  // expect\n  }\n}\n',
        ),
        bad(
            "nuget.config",
            _nuget_config(
                '    <add key="legacy" value="http://nuget.example.net/v3/index.json" '
                'allowInsecureConnections="true" />  <!-- expect -->\n'
            ),
        ),
        good(
            "Podfile",
            "source 'https://cdn.cocoapods.org/'\n\n" + _podfile(""),
            note="The CocoaPods trunk over https.",
        ),
        good(
            "pubspec.yaml",
            _pubspec("  shop_core:\n    hosted: https://pub.example.com\n    version: ^2.1.0\n"),
            note="A hosted package from an https server (a warning of registry-override).",
        ),
    ],
    "deps/url-dependency": [
        bad(
            "Package.swift",
            _swift(
                '        .package(url: "https://github.com/example/swift-toolkit.git", '
                'branch: "main"),  // expect\n'
            ),
        ),
        bad(
            "Podfile",
            _podfile(
                "  pod 'Toolkit', :git => 'https://github.com/example/Toolkit.git', "
                ":branch => 'main'  # expect\n"
            ),
        ),
        bad(
            "pubspec.yaml",
            _pubspec(
                "  toolkit:\n    git:\n      url: https://github.com/example/toolkit.git  # expect\n"
            ),
        ),
        bad("mix.exs", _mix('      {:toolkit, github: "example/toolkit"},  # expect\n')),
        bad(
            "infra/main.tf",
            _tf_module("git::https://github.com/example/terraform-aws-vpc.git"),
            note="A Terraform Git module without ?ref= follows the default branch.",
        ),
        good(
            "Package.swift",
            _swift(
                '        .package(url: "https://github.com/apple/swift-nio.git",\n'
                '                 exact: "2.79.0"),\n'
                '        .package(url: "https://github.com/example/swift-toolkit.git",\n'
                '                 revision: "4f4b4f4c9a6dc5a1b1d7c0e5e2a8f7d6c3b2a190"),\n'
            ),
            note="SwiftPM resolves versions from Git tags; exact versions and revisions are pins.",
        ),
        good(
            "Podfile",
            _podfile(
                "  pod 'Toolkit', :git => 'https://github.com/example/Toolkit.git', "
                ":tag => '2.3.1'\n"
            ),
        ),
        good(
            "mix.exs",
            _mix(
                '      {:toolkit, git: "https://github.com/example/toolkit.git", tag: "v0.4.2"},\n'
            ),
        ),
        good(
            "infra/main.tf",
            _tf_module("git::https://github.com/example/terraform-aws-vpc.git?ref=v5.17.0").replace(
                "  # expect", ""
            ),
        ),
    ],
    "deps/install-script-added": [
        bad(
            "fastjson.gemspec",
            _gemspec('  spec.extensions = ["ext/fastjson/extconf.rb"]  # expect\n'),
            note="RubyGems compiles native extensions on gem install.",
        ),
        bad(
            "fastjson.gemspec",
            _gemspec(
                '  spec.extensions = ["ext/fastjson/extconf.rb"]\n'
                '  spec.extensions << "ext/fastjson_simd/extconf.rb"  # expect\n'
            ),
            old=_gemspec('  spec.extensions = ["ext/fastjson/extconf.rb"]\n'),
        ),
        good("fastjson.gemspec", _gemspec('  spec.add_dependency "bigdecimal", "~> 3.1"\n')),
        good(
            "fastjson.gemspec",
            _gemspec('  spec.extensions = ["ext/fastjson/extconf.rb"]\n', version="1.2.1"),
            old=_gemspec('  spec.extensions = ["ext/fastjson/extconf.rb"]\n'),
            note="A version bump; the extension was already there.",
        ),
    ],
    "deps/lockfile-source-changed": [
        bad(
            "Package.resolved",
            _resolved("https://github.com/example-fork/swift-log.git").replace(
                'swift-log.git",', 'swift-log.git",  // expect'
            ),
            old=_resolved("https://github.com/apple/swift-log.git"),
        ),
        bad(
            "pubspec.lock",
            _pubspec_lock("https://pub.example-mirror.net").replace(
                'mirror.net"\n', 'mirror.net"  # expect\n'
            ),
            old=_pubspec_lock("https://pub.dev"),
        ),
        bad(
            ".terraform.lock.hcl",
            _tf_lock(ZH_B).replace(f'"zh:{ZH_B}",', f'"zh:{ZH_B}",  # expect'),
            old=_tf_lock(ZH_A),
            note="The registry's checksum of the same provider version changed.",
        ),
        good(
            "pubspec.lock",
            _pubspec_lock("https://pub.dev", "1.2.3"),
            old=_pubspec_lock("https://pub.dartlang.org"),
            note="pub.dartlang.org is the old name of pub.dev.",
        ),
        good(
            ".terraform.lock.hcl",
            _tf_lock(ZH_A, '    "h1:Mr1Od4GhPJUkD1vT9NV1xVtB+K4ymmMUp+V0X4Rw1jw=",\n'),
            old=_tf_lock(ZH_A),
            note="terraform init on another platform adds its h1: checksum.",
        ),
    ],
    "deps/lockfile-mismatch": [
        Example(
            kind="bad",
            files={
                "ios/Podfile": Change(
                    old=_podfile(""), new=_podfile("  pod 'Kingfisher', '~> 8.1'\n")
                )
            },
            expect=(("ios/Podfile", 6, "new"),),
            note="CocoaPods projects commit Podfile.lock.",
        ),
        Example(
            kind="bad",
            files={"mix.lock": Change(old=_mix_lock("1.4.3"), new=_mix_lock("1.4.4"))},
            expect=(("mix.lock", 2, "new"),),
            note="A lockfile-only update, with no mix.exs change.",
        ),
        Example(
            kind="good",
            files={
                "build.gradle.kts": Change(
                    old=_gradle(OKHTTP),
                    new=_gradle(OKHTTP + '    implementation("io.ktor:ktor-client-core:3.0.3")\n'),
                )
            },
            note="Gradle dependency locking is opt-in; nothing in the change shows a lockfile.",
        ),
        Example(
            kind="good",
            files={
                "pubspec.yaml": Change(old=_pubspec(""), new=_pubspec("  intl: ^0.20.1\n")),
                "pubspec.lock": Change(
                    old=_pubspec_lock("https://pub.dev"),
                    new=_pubspec_lock("https://pub.dev")
                    + '  intl:\n    dependency: "direct main"\n    description:\n'
                    '      name: intl\n      url: "https://pub.dev"\n'
                    '    source: hosted\n    version: "0.20.1"\n',
                ),
            },
        ),
    ],
    "deps/unpinned-version": [
        bad(
            "pom.xml",
            _pom("[2.0,)"),
            expect=(("pom.xml", 14, "new"),),
            note="A Maven range with no upper bound, through a property.",
        ),
        bad(
            "pom.xml",
            _pom("LATEST").replace(
                "LATEST</slf4j.version>", "LATEST</slf4j.version>  <!-- expect -->"
            ),
            old=_pom(),
            note="Only the property changed: the finding is on its line.",
        ),
        bad(
            "build.gradle.kts",
            _gradle(
                '    implementation("com.squareup.okhttp3:okhttp:4.+")  // expect\n'
                '    implementation("com.google.guava:guava:latest.release")  // expect\n'
            ),
        ),
        bad(
            "src/Shop/Shop.csproj",
            _csproj('    <PackageReference Include="Serilog" Version="4.*" />  <!-- expect -->\n'),
        ),
        bad("pubspec.yaml", _pubspec("  path: any  # expect\n")),
        bad(
            "versions.tf",
            "terraform {\n  required_providers {\n    aws = {  # expect\n"
            '      source = "hashicorp/aws"\n    }\n  }\n}\n',
            note="A provider without a version constraint.",
        ),
        good("pom.xml", _pom()),
        good(
            "src/Shop/Shop.csproj",
            _csproj('    <PackageReference Include="Serilog" Version="4.2.0" />\n'),
        ),
        good(
            "versions.tf",
            "terraform {\n  required_providers {\n    aws = {\n"
            '      source  = "hashicorp/aws"\n      version = "~> 5.82"\n    }\n  }\n}\n',
        ),
    ],
    "deps/new-dependency": [
        bad(
            "pom.xml",
            _pom(extra=JACKSON.replace("</groupId>\n", "</groupId>  <!-- expect -->\n", 1)),
            old=_pom(),
        ),
        bad(
            "build.gradle.kts",
            _gradle(OKHTTP + '    implementation("io.ktor:ktor-client-core:3.0.3")  // expect\n'),
            old=_gradle(OKHTTP),
        ),
        bad(
            "pubspec.yaml",
            _pubspec("", "\ndependency_overrides:\n  http: 1.1.0  # expect\n"),
            old=_pubspec(""),
            note="An override forces one version on every package that depends on it.",
        ),
        good("pom.xml", _pom("2.0.17"), old=_pom(), note="A version bump through a property."),
        good(
            "Package.swift",
            _swift('        .package(path: "../ShopCore"),\n'),
            old=_swift(""),
            note="A local package is the project's own code.",
        ),
        good(
            "mix.exs", _mix('      {:plug, "~> 1.17"},\n'), old=_mix('      {:plug, "~> 1.16"},\n')
        ),
    ],
}

_PRE_COMMIT = """repos:
  - repo: {url}
    rev: 24.10.0
    hooks:
      - id: black
"""

_NPMJS = "https://registry.npmjs.org"
_SHA = "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17Lh=="
_YARN_V1 = """# yarn lockfile v1


lodash@^4.17.21:
  version "{version}"
  resolved "{resolved}"
  integrity {integrity}
"""

_DEPENDABOT = """version: 2
updates:
  - package-ecosystem: pip
    directory: /
    schedule:
      interval: weekly
{extra}"""

_EXAMPLES_HARDENING: dict[str, list[Example]] = {
    "deps/dependabot-code-execution": [
        bad(
            ".github/dependabot.yml",
            _DEPENDABOT.format(extra="    insecure-external-code-execution: allow  # expect\n"),
        ),
        bad(
            ".github/dependabot.yaml",
            _DEPENDABOT.format(extra='    insecure-external-code-execution: "allow"  # expect\n'),
        ),
        good(
            ".github/dependabot.yml",
            _DEPENDABOT.format(extra="    insecure-external-code-execution: deny\n"),
        ),
        good(".github/dependabot.yml", _DEPENDABOT.format(extra="")),
    ],
    "deps/submodule-url-changed": [
        bad(
            ".gitmodules",
            '[submodule "third_party/proto"]\n\tpath = third_party/proto\n'
            "\turl = https://github.com/example-fork/protocol.git  # expect\n",
            old=GITMODULES.format(url="https://github.com/acme/protocol.git"),
            note="Renamed and moved in one change, and now from another owner.",
        ),
        bad(
            ".gitmodules",
            '[submodule "libs/protocol"]\n\tpath = libs/protocol\n'
            "\turl = git@git.example.net:acme/protocol.git  # expect\n",
            old=GITMODULES.format(url="https://github.com/acme/protocol.git"),
        ),
        good(
            ".gitmodules",
            '[submodule "third_party/proto"]\n\tpath = third_party/proto\n'
            "\turl = git@github.com:acme/protocol.git\n",
            old=GITMODULES.format(url="https://github.com/acme/protocol.git"),
            note="Renamed and moved; the same repository over SSH.",
        ),
        good(
            ".gitmodules",
            '[submodule "vendor/schema"]\n\tpath = vendor/schema\n'
            "\turl = https://github.com/acme/schema.git\n",
            old=GITMODULES.format(url="https://github.com/acme/protocol.git"),
            note="One submodule removed and another added (deps/submodule-changed).",
        ),
    ],
    "deps/lockfile-source-changed": [
        bad(
            "package-lock.json",
            _lock(f"{_NPMJS}/evil-lodash/-/evil-lodash-4.17.21.tgz").replace(
                '.tgz",', '.tgz",  // expect'
            ),
            old=_lock(f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz"),
            note="Same registry host, another package's tarball under lodash's name.",
        ),
        bad(
            "yarn.lock",
            _YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.20.tgz",
                integrity=_SHA,
            ).replace('.tgz"\n', '.tgz"  # expect\n'),
            old=_YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz",
                integrity=_SHA,
            ),
            note="The tarball of another version than the entry records.",
        ),
        bad(
            "yarn.lock",
            _YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz",
                integrity=_SHA.replace("v2kDEe57", "AAAAAAAA") + "  # expect",
            ),
            old=_YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz",
                integrity=_SHA,
            ),
            note="A new hash for the same version and tarball.",
        ),
        good(
            "package-lock.json",
            _lock(f"{_NPMJS}/lodash/-/lodash-4.17.22.tgz", "4.17.22").replace(
                "v2kDEe57", "BBBBBBBB"
            ),
            old=_lock(f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz"),
            note="A version bump brings a new tarball and hash.",
        ),
        good(
            "yarn.lock",
            _YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz",
                integrity=_SHA,
            ),
            old=_YARN_V1.format(
                version="4.17.21",
                resolved=f"{_NPMJS}/lodash/-/lodash-4.17.21.tgz",
                integrity="sha1-4j8/nML6kXMtUjiBxVaaSu5QGsY=",
            ),
            note="An old sha1 hash upgraded to sha512 is no change of content.",
        ),
    ],
    "deps/registry-override": [
        bad("bunfig.toml", '[install]\nregistry = "https://npm.example-mirror.net/"  # expect\n'),
        bad(
            ".github/workflows/ci.yml",
            "on: push\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    env:\n"
            "      PIP_INDEX_URL: https://pypi.example-mirror.net/simple  # expect\n"
            "    steps:\n      - run: pip install -r requirements.txt\n",
        ),
        bad(
            "Dockerfile",
            "FROM python:3.12-slim\n"
            "RUN pip install --extra-index-url https://pypi.example.net/simple tool  # expect\n",
            note="An extra index lets a same-named package from it win (dependency confusion).",
        ),
        bad(
            "scripts/setup.sh",
            "#!/bin/sh\nnpm config set registry https://npm.example.net/  # expect\n",
        ),
        bad(
            "environment.yml",
            "name: shop\nchannels:\n  - https://conda.example.net/main  # expect\n"
            "dependencies:\n  - numpy\n",
        ),
        good("bunfig.toml", '[install]\nregistry = "https://registry.npmjs.org/"\n'),
        good(
            "Dockerfile",
            "FROM python:3.12-slim\nRUN pip install --index-url https://pypi.org/simple requests\n",
        ),
        good(
            "scripts/setup.sh",
            '#!/bin/sh\nexport PIP_INDEX_URL="$CI_PACKAGE_INDEX"\n'
            "pip install -r requirements.txt\n",
            note="A value from the environment is not judged.",
        ),
        good(
            "environment.yml", "name: shop\nchannels:\n  - conda-forge\ndependencies:\n  - numpy\n"
        ),
    ],
    "deps/insecure-registry": [
        bad(
            ".pre-commit-config.yaml",
            _PRE_COMMIT.format(url="http://github.com/psf/black  # expect"),
            note="pre-commit clones the hook repository and runs its code.",
        ),
        bad(".pre-commit-config.yaml", _PRE_COMMIT.format(url="git://example.org/hooks  # expect")),
        bad(
            ".github/workflows/ci.yml",
            "on: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    env:\n"
            "      GOSUMDB: 'off'  # expect\n    steps:\n      - run: go build ./...\n",
        ),
        good(".pre-commit-config.yaml", _PRE_COMMIT.format(url="https://github.com/psf/black")),
        good(
            ".pre-commit-config.yaml",
            "repos:\n  - repo: local\n    hooks:\n      - id: lint\n        name: lint\n"
            "        entry: make lint\n        language: system\n",
        ),
    ],
    "deps/url-dependency": [
        bad(
            "package.json",
            '{\n  "name": "shop",\n  "overrides": {\n'
            '    "lodash": "github:example-fork/lodash"  // expect\n  }\n}\n',
            note="An override replaces lodash everywhere in the tree.",
        ),
        bad(
            "package.json",
            '{\n  "name": "shop",\n  "dependencies": {\n'
            '    "left-pad": "npm:left-pad@git+https://example.net/lp.git"  // expect\n  }\n}\n',
            note="An npm alias to a Git source.",
        ),
        bad(
            "Cargo.toml",
            '[package]\nname = "shop"\nversion = "0.1.0"\n\n[patch.crates-io]\n'
            'serde = { git = "https://github.com/example-fork/serde" }  # expect\n',
        ),
        bad("requirements/base.in", "git+https://github.com/example/requests.git  # expect\n"),
        bad(
            "Dockerfile",
            "FROM python:3.12-slim\nRUN pip install --no-cache-dir \\\n"
            "    git+https://github.com/example/tool.git  # expect\n",
            note="The requirement is on a continuation line.",
        ),
        good(
            "package.json",
            '{\n  "name": "shop",\n  "overrides": {\n    "lodash": "4.17.21"\n  }\n}\n',
        ),
        good("requirements/base.in", "requests>=2.32\n"),
        good(
            "scripts/setup.sh",
            "#!/bin/sh\npip install -r requirements.txt -c constraints.txt\n",
        ),
    ],
    "deps/install-script-added": [
        bad(".npmrc", "node-options=--require ./scripts/hook.js  # expect\n"),
        bad(".npmrc", "save-exact=true\nscript-shell=./scripts/shell.sh  # expect\n"),
        bad(
            ".pnpmfile.cjs",
            "module.exports = { hooks: { readPackage(p) { return p; } } };  // expect\n",
            note="pnpm runs .pnpmfile.cjs on every install.",
        ),
        bad(
            "scripts/postinstall.js",
            "const { execSync } = require('child_process');\n"
            "execSync('node scripts/fetch-binary.js');  // expect\n",
            old="const { execSync } = require('child_process');\n",
            note="The file an existing postinstall hook runs, changed without package.json.",
        ),
        bad(".yarnrc.yml", "plugins:\n  - path: .yarn/plugins/plugin-x.cjs  # expect\n"),
        bad(
            "pyproject.toml",
            '[project]\nname = "shop"\nversion = "1.0"\n\n'
            '[tool.hatch.build.hooks.custom]  # expect\npath = "hatch_build.py"\n',
        ),
        bad(
            "setup.py",
            "from setuptools import setup\nimport os\n"
            "os.system('make vendor')  # expect\nsetup(name='shop')\n",
            old="from setuptools import setup\nimport os\nsetup(name='shop')\n",
        ),
        bad("src/shop_init.pth", "import shop._bootstrap  # expect\n"),
        good(".npmrc", "node-options=--max-old-space-size=4096\n"),
        good(
            "setup.py",
            "from setuptools import setup\nsetup(name='shop', version='1.1')\n",
            old="from setuptools import setup\nsetup(name='shop', version='1.0')\n",
        ),
        good(
            ".yarnrc.yml",
            "nodeLinker: node-modules\nplugins:\n  - path: .yarn/plugins/plugin-x.cjs\n",
            old="nodeLinker: pnp\nplugins:\n  - path: .yarn/plugins/plugin-x.cjs\n",
            note="Only another setting changed.",
        ),
        good("src/shop.pth", "../vendor\n", note="A .pth path line adds a directory only."),
    ],
}

EXAMPLES = {
    rule: [
        *_EXAMPLES_0_1.get(rule, []),
        *_EXAMPLES_0_2.get(rule, []),
        *_EXAMPLES_HARDENING.get(rule, []),
    ]
    for rule in {**_EXAMPLES_0_1, **_EXAMPLES_0_2, **_EXAMPLES_HARDENING}
}
