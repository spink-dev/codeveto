"""Edge cases of the js pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, review
from codeveto.rules import load_rules
from codeveto.rules.base import good
from codeveto.rules.examples import example_changeset
from codeveto.rules.js import secret_public_name

REGISTRY = load_rules()


def _hits(path: str, text: str, rule: str, old: str | None = None) -> list[int | None]:
    changeset = example_changeset(good(path, text, old=old))
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule-")]
    return [f.line for f in result.findings if f.rule == rule]


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("NEXT_PUBLIC_STRIPE_SECRET_KEY", True),
        ("VITE_SUPABASE_SERVICE_ROLE_KEY", True),
        ("REACT_APP_DB_PASSWORD", True),
        ("EXPO_PUBLIC_PRIVATE_KEY", True),
        ("NUXT_PUBLIC_API_SECRET", True),
        ("GATSBY_JWT_SECRET_V2", True),
        ("PUBLIC_ADMIN_PASSWORD", True),
        ("NEXT_PUBLIC_SUPABASE_ANON_KEY", False),
        ("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", False),
        ("VITE_RECAPTCHA_SITE_KEY", False),
        ("NEXT_PUBLIC_SENTRY_DSN", False),
        ("NEXT_PUBLIC_PASSWORD_RESET_URL", False),
        ("VITE_PRIVATE_BETA_ENABLED", False),
        ("NEXT_PUBLIC_API_KEY", False),
        ("STRIPE_SECRET_KEY", False),
        ("MY_VITE_SECRET_KEY", False),
    ],
)
def test_secret_public_name(name: str, secret: bool) -> None:
    assert secret_public_name(name) is secret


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
