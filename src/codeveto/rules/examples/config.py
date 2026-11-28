"""Examples for the config pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "config/invalid-json": [
        bad(
            "config/regions.json",
            '{\n  "eu": "eu-west-1",\n  "us": "us-east-1"\n  "ap": "ap-south-1"\n}\n',
            old='{\n  "eu": "eu-west-1",\n  "us": "us-east-1"\n}\n',
            expect=[("config/regions.json", 4, "new")],
            note="A missing comma after the previous entry; reported at the added line.",
        ),
        bad(
            "package.json",
            '{\n  "name": "shop",\n  // build with vite\n  "private": true\n}\n',
            expect=[("package.json", 3, "new")],
            note="package.json is strict JSON: npm rejects comments.",
        ),
        bad(
            "tsconfig.json",
            '{\n  "compilerOptions": {\n    "strict": true,\n  // expect\n}\n',
            old='{\n  "compilerOptions": {\n    "strict": true,\n  }\n}\n',
            note="JSONC allows comments and trailing commas, not a missing brace.",
        ),
        good(
            "tsconfig.json",
            '{\n  // Strict mode for the app.\n  "compilerOptions": {\n'
            '    "strict": true, /* keep */\n    "target": "es2022",\n  },\n}\n',
            note="tsconfig files are JSON with comments and trailing commas.",
        ),
        good(
            ".vscode/settings.json",
            '{\n  "editor.formatOnSave": true, // team default\n}\n',
        ),
        good(
            "config/broken.json",
            '{\n  "a": 1,\n  "b": 2,\n  "c":\n}\n',
            old='{\n  "a": 1,\n  "c":\n}\n',
            note="The file was already invalid before the change.",
        ),
        good(
            "tests/fixtures/truncated.json",
            '{"items": [1, 2,\n',
            note="Parser tests keep broken samples on purpose.",
        ),
        good(
            "internal/scan/testdata/truncated.json",
            '{"items": [1, 2,\n',
            note="Go keeps test inputs in testdata directories.",
        ),
        good(
            "packages/config/tsconfigs/base.json",
            '{\n  // Shared by every package.\n  "compilerOptions": {\n    "strict": true,\n  },\n}\n',
            note="A TypeScript config under another name: TypeScript reads it as JSONC.",
        ),
        good(
            "src/Catalog.API/appsettings.Development.json",
            '{\n  // Local database\n  "ConnectionStrings": {\n'
            '    "CatalogDb": "Host=localhost;Database=catalog",\n  },\n}\n',
            note="ASP.NET Core reads appsettings*.json (and bundleconfig.json) as JSON with comments.",
        ),
        bad(
            "events/run.json",
            '{"action": "start"}\n{"action": "pass"}  // expect\n',
            note="JSON Lines in a .json file: reported as a warning, not an error.",
        ),
    ],
    "config/duplicate-json-key": [
        bad(
            "package.json",
            '{\n  "name": "shop",\n  "scripts": {\n    "build": "vite build",\n'
            '    "test": "vitest",\n    "build": "tsc && vite build"\n  }\n}\n',
            old='{\n  "name": "shop",\n  "scripts": {\n    "build": "vite build",\n'
            '    "test": "vitest"\n  }\n}\n',
            expect=[("package.json", 6, "new")],
            note="The second build script silently replaces the first.",
        ),
        bad(
            ".vscode/settings.json",
            '{\n  "editor.tabSize": 2,\n  "files.eol": "\\n",\n'
            '  "editor.tabSize": 4  // expect\n}\n',
        ),
        good(
            "config/menu.json",
            '{\n  "main": {"id": 1},\n  "footer": {"id": 2}\n}\n',
            note="The same key in different objects is fine.",
        ),
        good(
            "package.json",
            '{\n  "//": "scripts run in CI",\n  "name": "shop",\n'
            '  "//": "keep the engines field in sync"\n}\n',
            note="npm documents repeated \"//\" keys as comments.",
        ),
    ],
    "config/invalid-toml": [
        bad(
            "pyproject.toml",
            '[project]\nname = "shop"\nversion = "1.2.0\n',
            old='[project]\nname = "shop"\nversion = "1.1.0"\n',
            expect=[("pyproject.toml", 3, "new")],
            note="An unterminated string.",
        ),
        bad(
            "config/app.toml",
            '[server]\nport = 8080\n\n[server]  # expect\nhost = "0.0.0.0"\n',
            old="[server]\nport = 8080\n",
            note="TOML forbids defining a table twice.",
        ),
        good(
            "config/app.toml",
            '[server]\nport = 8080\nhost = "0.0.0.0"\n\n[server.tls]\nenabled = true\n',
        ),
        good(
            "Cargo.toml",
            '[package]\nname = "shop"\nedition = "2021"\n\n[dependencies]\n'
            'serde = { version = "1", features = ["derive"] }\n',
        ),
    ],
    "config/invalid-yaml": [
        bad(
            "config/app.yaml",
            "server:\n  port: 8080\n  host: \"0.0.0.0  # expect\n",
            old="server:\n  port: 8080\n",
            note="An unterminated double-quoted scalar.",
        ),
        bad(
            "deploy/values.yaml",
            "replicas: 2\nimage: shop:1.4 tag: stable  # expect\n",
            old="replicas: 2\nimage: shop:1.4\n",
            note="A mapping key where a value is required.",
        ),
        good(
            "config/app.yaml",
            "server:\n  port: 8080\n  banner: |\n    Welcome: \"quoted\n    text\n",
            note="Block scalar bodies are text.",
        ),
        good(
            "charts/shop/templates/deployment.yaml",
            "spec:\n  replicas: {{ .Values.replicas }}\n  template:\n"
            "    {{- include \"labels\" . | nindent 4 }}\n",
            note="Helm templates are not YAML until rendered.",
        ),
    ],
    "config/yaml-tab-indent": [
        bad(
            "config/app.yaml",
            "server:\n  port: 8080\n\thost: localhost  # expect\n",
            old="server:\n  port: 8080\n",
        ),
        bad(
            ".gitlab-ci.yml",
            "test:\n\tscript: make test  # expect\n",
        ),
        good(
            "config/app.yaml",
            "motd: |\n  Columns:\n  \tname\tvalue\n",
            note="Tabs inside a block scalar body are content.",
        ),
        good(
            "config/app.yaml",
            "server:\n  port: 8080\n  host: localhost\t# tab before a comment\n",
            note="A tab after the content is not indentation.",
        ),
        good(
            "config/notes.yaml",
            "summary: first line\n \tsecond line of the same value\n",
            note="A tab after the indentation may lead a plain scalar's continuation line.",
        ),
        bad(
            "config/app.yaml",
            "server:\n  port: 8080\n  \thost: localhost  # expect\n",
            note="Spaces then a tab before a key are still tab indentation.",
        ),
    ],
    "config/duplicate-yaml-key": [
        bad(
            "config/app.yaml",
            "server:\n  port: 8080\n  host: localhost\n  port: 9090  # expect\n",
            old="server:\n  port: 8080\n  host: localhost\n",
            note="Most loaders keep the last port and drop the first.",
        ),
        bad(
            "docker-compose.yml",
            "services:\n  web:\n    image: shop\n  web:  # expect\n    image: shop-next\n",
        ),
        good(
            "config/app.yaml",
            "primary:\n  port: 8080\nreplica:\n  port: 8081\n",
            note="The same key in different mappings is fine.",
        ),
        good(
            "config/list.yaml",
            "- name: a\n  port: 1\n- name: b\n  port: 2\n",
        ),
    ],
}
