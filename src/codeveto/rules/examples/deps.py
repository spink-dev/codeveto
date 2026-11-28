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

EXAMPLES = {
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
