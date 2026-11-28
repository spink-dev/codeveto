"""Edge cases of the js pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, review
from codeveto.rules import load_rules
from codeveto.rules.base import good
from codeveto.rules.examples import example_changeset
from codeveto.rules.js import public_name_severity

REGISTRY = load_rules()


def _hits(path: str, text: str, rule: str, old: str | None = None) -> list[int | None]:
    changeset = example_changeset(good(path, text, old=old))
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule-")]
    return [f.line for f in result.findings if f.rule == rule]


@pytest.mark.parametrize(
    ("name", "severity"),
    [
        ("NEXT_PUBLIC_STRIPE_SECRET_KEY", "error"),
        ("VITE_SUPABASE_SERVICE_ROLE_KEY", "error"),
        ("REACT_APP_DB_PASSWORD", "error"),
        ("EXPO_PUBLIC_PRIVATE_KEY", "error"),
        ("NUXT_PUBLIC_API_SECRET", "error"),
        ("GATSBY_JWT_SECRET_V2", "error"),
        ("PUBLIC_ADMIN_PASSWD", "error"),
        ("NEXT_PUBLIC_API_KEY", "warning"),
        ("VITE_STRIPE_KEY", "warning"),
        ("REACT_APP_GITHUB_TOKEN", "warning"),
        ("EXPO_PUBLIC_APIKEY", "warning"),
        ("NEXT_PUBLIC_SUPABASE_ANON_KEY", None),
        ("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", None),
        ("VITE_RECAPTCHA_SITE_KEY", None),
        ("VITE_RECAPTCHA_SECRET_SITE_KEY", None),
        ("NEXT_PUBLIC_SENTRY_DSN", None),
        ("NEXT_PUBLIC_PASSWORD_RESET_URL", None),
        ("VITE_PRIVATE_BETA_ENABLED", None),
        ("NEXT_PUBLIC_API_URL", None),
        ("STRIPE_SECRET_KEY", None),
        ("MY_VITE_SECRET_KEY", None),
    ],
)
def test_public_name_severity(name: str, severity: str | None) -> None:
    assert public_name_severity(name) == severity


def test_public_env_secret_reports_both_tiers() -> None:
    changeset = example_changeset(
        good(
            "src/config.ts",
            "export const a = process.env.NEXT_PUBLIC_API_KEY;\n"
            "export const b = process.env.NEXT_PUBLIC_API_SECRET;\n"
            "export const c = process.env.NEXT_PUBLIC_API_URL;\n",
        )
    )
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    got = [(f.line, str(f.severity)) for f in result.findings if f.rule == "js/public-env-secret"]
    assert got == [(1, "warning"), (2, "error")]


def test_public_env_secret_forms_in_code() -> None:
    text = (
        "const { NEXT_PUBLIC_DB_PASSWORD } = process.env;\n"
        "import { PUBLIC_ADMIN_SECRET } from '$env/static/public';\n"
        "const a = process.env['VITE_API_SECRET'];\n"
        "const b = `${import.meta.env.VITE_JWT_SECRET}`;\n"
        "const c = 'VITE_JWT_SECRET';\n"
        "throw new Error('do not set NEXT_PUBLIC_DB_PASSWORD');\n"
    )
    assert _hits("src/env.ts", text, "js/public-env-secret") == [1, 2, 3, 4]


def test_public_env_secret_in_env_files_only() -> None:
    text = "# VITE_API_SECRET=x\nVITE_API_SECRET=\n  export NEXT_PUBLIC_DB_PASSWORD=\n"
    assert _hits("apps/web/.env.production", text, "js/public-env-secret") == [2, 3]
    assert _hits("notes.txt", text, "js/public-env-secret") == []
    assert (
        _hits("tests/fixtures/app.ts", "process.env.VITE_API_SECRET;\n", "js/public-env-secret")
        == []
    )


def test_debugger_shapes() -> None:
    text = (
        "function f(x) {\n"
        "  switch (x) {\n"
        "    case 1: debugger;\n"
        "  }\n"
        "  if (x) { debugger }\n"
        "  else debugger;\n"
        "  const view = <b>debugger</b>;\n"
        "  return x.debugger;\n"
        "}\n"
    )
    assert _hits("src/f.jsx", text, "js/debugger") == [3, 5, 6]


def test_debugger_in_svelte_script_only() -> None:
    text = "<script>\n  export let n = 0;\n  debugger;\n</script>\n<p>debugger;</p>\n"
    assert _hits("src/lib/N.svelte", text, "js/debugger") == [3]


def test_debugger_skips_test_files() -> None:
    assert _hits("src/__tests__/a.js", "debugger;\n", "js/debugger") == []


def test_modified_line_keeps_old_debt() -> None:
    old = "if (a == b) run(1);\n"
    new = "if (a == b) run(2);\n"
    assert _hits("src/a.js", new, "js/loose-equality", old=old) == []


def test_console_log_exemptions() -> None:
    call = "console.log('x');\n"
    assert _hits("src/app.js", call, "js/console-log") == [1]
    assert _hits("bin/shop.js", call, "js/console-log") == []
    assert _hits("tools/scripts/build.mjs", call, "js/console-log") == []
    assert _hits("src/app.spec.ts", call, "js/console-log") == []
    assert (
        _hits("src/run.js", "#!/usr/bin/env -S node --no-warnings\n" + call, "js/console-log") == []
    )
    assert _hits("src/app.js", "console.info('x'); console.warn('y');\n", "js/console-log") == []


def test_empty_catch_reports_at_catch_when_brace_line_changes() -> None:
    old = "try {\n  run();\n} catch (e) {\n  log(e);\n}\n"
    new = "try {\n  run();\n} catch (e) {\n}\n"
    assert _hits("src/a.js", new, "js/empty-catch", old=old) == [3]


def test_react_index_key_needs_the_map_index() -> None:
    text = (
        "const a = xs.map((x, i) => <A key={i} />);\n"
        "const b = xs.map(({ id, name }, idx) => <B key={String(idx)} />);\n"
        "const c = xs.map((x) => <C key={i} />);\n"
        "const d = xs.map(function (x, n) { return <D key={n.toString()} />; });\n"
        "const e = xs.map((x, i) => <E key={x.id + i} />);\n"
    )
    assert _hits("src/a.tsx", text, "js/react-index-key") == [1, 2, 4]


def test_ts_ignore_forms() -> None:
    text = (
        "/* @ts-ignore */\n"
        "/** @ts-ignore */\n"
        "// @ts-expect-error: payload is untyped\n"
        "// @ts-expect-error\n"
        "// see @ts-ignore docs\n"
        "const s = '// @ts-ignore';\n"
    )
    assert _hits("src/a.ts", text, "js/ts-ignore") == [1, 2, 4]


def test_loose_equality_masks_strings_and_regexes() -> None:
    text = (
        "const a = `${x == 1}`;\n"
        "const b = 'x == 1';\n"
        "const c = /x == 1/;\n"
        "const d = null != y;\n"
        "const e = x !== y && x === y;\n"
    )
    assert _hits("src/a.js", text, "js/loose-equality") == [1]


def test_explicit_any_positions() -> None:
    text = (
        "type Raw = any;\n"
        "let m: Map<any, string>;\n"
        "function f<T extends any>(x: T | any) {}\n"
        "const n = list.any;\n"
        "const k = any(xs, 1);\n"
        "const o = { any: 1 };\n"
    )
    assert _hits("src/a.ts", text, "js/explicit-any") == [1, 2, 3]
    assert _hits("src/a.js", "let x = /** @type {any} */ (y);\n", "js/explicit-any") == []


def test_var_declaration_skips_declaration_files() -> None:
    assert _hits("src/globals.d.ts", "var __DEV__: boolean;\n", "js/var-declaration") == []
    text = "declare module 'x' {\n  var y: number;\n}\nvar z = 1;\n"
    assert _hits("src/a.ts", text, "js/var-declaration") == [4]


def test_long_line_is_scanned_in_windows() -> None:
    text = "const s = [" + "1, " * 3000 + "a == b];\n"
    assert _hits("src/a.js", text, "js/loose-equality") == [1]


def test_var_in_an_es5_style_file_is_reported_once() -> None:
    # Precision audit: compiled ES5 in node_modules gave one note per var (11 per 1,000 lines).
    es5 = "".join(f"var a{i} = require('m{i}');\n" for i in range(40)) + "module.exports = a0;\n"
    assert _hits("lib/index.js", es5, "js/var-declaration") == [1]
    changeset = example_changeset(good("lib/index.js", es5))
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    [found] = [f for f in result.findings if f.rule == "js/var-declaration"]
    assert (
        found.message == "var declarations in a file without let or const (39 more changed lines)"
    )


def test_var_next_to_let_or_const_is_reported_on_each_line() -> None:
    text = "const a = 1;\nvar b = 2;\nfunction f() {\n  var c = 3;\n  return c;\n}\n"
    assert _hits("src/a.js", text, "js/var-declaration") == [2, 4]
    many = "const a = 1;\n" + "".join(f"var v{i} = {i};\n" for i in range(11))
    changeset = example_changeset(good("lib/compiled.js", many))
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    found = [(f.line, f.message) for f in result.findings if f.rule == "js/var-declaration"]
    assert found == [(2, "var declarations (10 more changed lines)")]
