"""Edge cases of the security pack beyond its examples."""

from __future__ import annotations

import re

import pytest
from test_regex_bounds import nested_unbounded

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules import security as pack

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _found(path: str, new: str, old: str | None = None) -> list[tuple[str, int | None]]:
    result = _review(FileChange.from_texts(path, old, new))
    assert not [i for i in result.issues if i.kind.startswith("rule-")], result.issues
    return [
        (f.rule.removeprefix("security/"), f.line)
        for f in result.findings
        if f.rule.startswith("security/")
    ]


def _severities(path: str, new: str) -> list[tuple[str, int | None, str]]:
    result = _review(FileChange.from_texts(path, None, new))
    return [
        (f.rule.removeprefix("security/"), f.line, str(f.severity))
        for f in result.findings
        if f.rule.startswith("security/")
    ]


# --- Pack-wide ------------------------------------------------------------------------------------


def _all_patterns() -> list[tuple[str, re.Pattern[str]]]:
    found: list[tuple[str, re.Pattern[str]]] = []

    def visit(name: str, value: object, depth: int) -> None:
        if depth > 4:
            return
        if isinstance(value, re.Pattern):
            found.append((name, value))
        elif isinstance(value, dict):
            for k, v in value.items():
                visit(f"{name}[{k}]", v, depth + 1)
        elif isinstance(value, (tuple, list)):
            for i, v in enumerate(value):
                visit(f"{name}[{i}]", v, depth + 1)
        elif isinstance(value, pack._Pat):
            visit(f"{name}.regex", value.regex, depth + 1)
            visit(f"{name}.requires", value.requires, depth + 1)
            visit(f"{name}.unless", value.unless, depth + 1)

    for name, value in vars(pack).items():
        visit(name, value, 0)
    return found


def test_every_pack_regex_is_bounded() -> None:
    patterns = _all_patterns()
    assert len(patterns) > 100
    nested = [n for n, p in patterns if nested_unbounded(p.pattern, p.flags & ~re.UNICODE)]
    assert not nested


def test_strings_and_comments_never_match_code_patterns() -> None:
    text = (
        "import os\n\n"
        "# os.system(f'rm {path}') and requests.get(url, verify=False)\n"
        'HELP = "call eval(x) or pickle.loads(blob) or os.chmod(p, 0o777)"\n'
    )
    assert _found("app/notes.py", text) == []


@pytest.mark.parametrize(
    ("path", "severity"),
    [
        ("tests/test_cache.py", "warning"),
        ("tests/conftest.py", "warning"),
        ("docs/examples/cache.py", "warning"),
        ("vendor/lib/cache.py", "error"),
        ("dist/cache_pb2.py", "error"),
        ("app/cache.py", "error"),
    ],
)
def test_every_class_is_checked_and_tests_and_docs_are_capped(path: str, severity: str) -> None:
    text = "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n"
    assert _severities(path, text) == [("unsafe-deserialization", 5, severity)]


def test_go_test_region_is_capped_at_warning() -> None:
    text = (
        "package client\n\n"
        "var prod = &tls.Config{InsecureSkipVerify: true}\n\n"
        "func TestDial(t *testing.T) {\n"
        "\tcfg := &tls.Config{InsecureSkipVerify: true}\n"
        "\t_ = cfg\n"
        "}\n"
    )
    assert _severities("internal/client/client.go", text) == [
        ("tls-verification-disabled", 3, "error"),
        ("tls-verification-disabled", 6, "warning"),
    ]


def test_notes_and_warnings_stay_as_they_are_in_tests() -> None:
    text = "import tempfile\n\n\ndef scratch():\n    return tempfile.mktemp()\n"
    assert _severities("tests/test_export.py", text) == [("insecure-tempfile", 5, "warning")]


def test_unchanged_finding_on_an_edited_line_is_not_reported_again() -> None:
    old = "import requests\n\n\ndef get(url):\n    return requests.get(url, verify=False)\n"
    new = old.replace("(url, verify", "(url, timeout=5, verify")
    assert _found("app/client.py", new, old) == []


def test_multi_line_call_reports_its_changed_line() -> None:
    old = 'def f(cur, x):\n    cur.execute(\n        "SELECT * FROM t WHERE id = %s", (x,)\n    )\n'
    new = 'def f(cur, x):\n    cur.execute(\n        f"SELECT * FROM t WHERE id = {x}"\n    )\n'
    assert _found("app/db.py", new, old) == [("sql-interpolation", 3)]


def test_deleting_a_safety_argument_is_reported_at_the_deletion_point() -> None:
    old = (
        "import tarfile\n\n\ndef unpack(path, dest):\n"
        "    with tarfile.open(path) as tar:\n"
        "        tar.extractall(\n            dest,\n            filter='data',\n        )\n"
    )
    new = old.replace("            filter='data',\n", "")
    assert _found("app/unpack.py", new, old) == [("archive-extraction", 7)]


# --- sql-interpolation ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("app/db.py", 'def f(cur, n):\n    cur.execute("SELECT * FROM t LIMIT %d" % n)\n'),
        ("app/db.py", 'def f(cur):\n    cur.execute(f"SELECT * FROM {TABLE} WHERE id = 1")\n'),
        ("app/db.py", 'def f(cur, n):\n    cur.execute(f"SELECT * FROM t LIMIT {int(n)}")\n'),
        ("src/db.js", "db.query(`SELECT * FROM t WHERE id = ?`, [id]);\n"),
        ("src/db.js", "const rows = knex('users').where('id', id).select('name');\n"),
        ("src/db.js", "cache.get(`user:${id}`);\n"),
        (
            "src/main/java/A.java",
            "class A {\n  void f(Connection c, String id) throws Exception {\n"
            '    c.prepareStatement("SELECT * FROM t WHERE id = ?").setString(1, id);\n  }\n}\n',
        ),
    ],
)
def test_sql_constant_and_parameterised_queries_are_silent(path: str, text: str) -> None:
    assert [r for r in _found(path, text) if r[0] == "sql-interpolation"] == []


@pytest.mark.parametrize(
    ("path", "call", "line"),
    [
        ("src/a.ts", "db.query<UserRow>(`SELECT * FROM t WHERE org = ${org}`)", 2),
        ("src/a.tsx", "db.query<UserRow>(`SELECT * FROM t WHERE org = ${org}`)", 2),
        ("src/a.ts", "db.query<Array<Row<string>>>(`SELECT * FROM t WHERE org = ${org}`)", 2),
        ("src/a.ts", "knex.raw<Row[]>(`SELECT * FROM t WHERE id = ${id}`)", 2),
        ("src/A.java", 'jdbc.<User>query("SELECT * FROM t WHERE n = \'" + n + "\'", m)', 2),
        ("src/A.kt", "jdbc.query<User>(\"SELECT * FROM t WHERE n = '$n'\", m)", 2),
    ],
)
def test_sql_generic_calls_are_sinks(path: str, call: str, line: int) -> None:
    # Found while building the website demo: a type argument hid the sink.
    text = f"function f() {{\n  return {call};\n}}\n"
    assert _found(path, text) == [("sql-interpolation", line)]
    parameterised = "db.query<UserRow>('SELECT * FROM t WHERE org = $1', [org])"
    assert _found("src/a.ts", f"function f() {{\n  return {parameterised};\n}}\n") == []


def test_sql_binding_in_another_block_does_not_leak() -> None:
    text = (
        "function a(db, id) {\n  const q = `SELECT * FROM t WHERE id = ${id}`;\n  return q;\n}\n"
        "function b(db, q) {\n  return db.query(q, []);\n}\n"
    )
    assert _found("src/db.js", text) == []


def test_sql_plus_equals_with_a_value_is_reported() -> None:
    text = (
        "def search(cur, name):\n"
        '    sql = "SELECT * FROM users WHERE 1 = 1"\n'
        '    sql += " AND name = \'" + name + "\'"\n'
        "    cur.execute(sql)\n"
    )
    assert _found("app/db.py", text) == [("sql-interpolation", 4)]


def test_sql_without_a_python_ast_falls_back_to_the_statement_text() -> None:
    text = 'def f(cur, x):\n    cur.execute(f"SELECT * FROM t WHERE id = {x}")\n    return (\n'
    assert ("sql-interpolation", 2) in _found("app/db.py", text)


def test_sql_table_name_is_not_an_error() -> None:
    text = (
        "package db\n\nfunc f(db *sql.DB, tbl string, id int) {\n"
        '\tdb.QueryRow("SELECT value FROM "+tbl+" WHERE id = ?", id)\n}\n'
    )
    assert [s for s in _severities("db.go", text) if s[2] == "error"] == []


def test_sql_table_name_is_a_warning() -> None:
    text = 'def f(cur, table):\n    cur.execute(f"SELECT * FROM {table} WHERE id = 1")\n'
    assert _severities("app/db.py", text) == [("sql-interpolation", 2, "warning")]


# --- shell-injection ------------------------------------------------------------------------------


def test_shell_exec_not_from_child_process_is_silent() -> None:
    text = (
        'import { spawn } from "node:child_process";\n\n'
        "export function exec(command, args) {\n  return spawn(command, args);\n}\n\n"
        "exec(`git ${sub}`, []);\n"
    )
    assert _found("src/run.js", text) == []


def test_shell_multi_line_import_from_child_process() -> None:
    text = (
        "import {\n  exec,\n  spawn,\n} from 'node:child_process';\n\n"
        "export const run = (file) => exec(`cat ${file}`);\n"
    )
    assert _found("src/run.js", text) == [("shell-injection", 6)]


def test_shell_spawn_with_shell_option() -> None:
    text = "const cp = require('child_process');\ncp.spawn(cmd, { shell: true });\n"
    assert _found("src/run.js", text) == [("shell-injection", 2)]


def test_shell_java_process_builder_with_sh_c() -> None:
    text = (
        "class A {\n  void f(String cmd) throws Exception {\n"
        '    new ProcessBuilder("sh", "-c", cmd).start();\n'
        '    new ProcessBuilder("git", "log", cmd).start();\n  }\n}\n'
    )
    assert _found("src/main/java/A.java", text) == [("shell-injection", 3)]


def test_shell_python_quoted_join_is_silent() -> None:
    text = (
        "import shlex\nimport subprocess\n\n\ndef f(args):\n"
        "    line = shlex.join(args)\n"
        "    subprocess.run(line, shell=True)\n"
    )
    assert _found("app/run.py", text) == []


# --- eval -----------------------------------------------------------------------------------------


def test_eval_defined_by_the_module_is_not_the_builtin() -> None:
    text = (
        "def eval(expr, env):\n    return env[expr]\n\n\ndef f(x, env):\n    return eval(x, env)\n"
    )
    assert _found("app/lisp.py", text) == []


def test_eval_of_a_literal_variable_is_silent() -> None:
    text = 'def f():\n    code = "1 + 1"\n    return eval(code)\n'
    assert _found("app/calc.py", text) == []


# --- unsafe-deserialization -----------------------------------------------------------------------


def test_object_input_stream_subclasses_are_silent() -> None:
    java = (
        "class A {\n  Object f(InputStream in) throws Exception {\n"
        "    ObjectInputStream o = new ObjectInputStream(in) {\n"
        "      protected Class<?> resolveClass(ObjectStreamClass d) { return check(d); }\n"
        "    };\n    return o.readObject();\n  }\n}\n"
    )
    kotlin = (
        "class SafeStream(input: InputStream) : ObjectInputStream(input) {\n"
        "    override fun resolveClass(desc: ObjectStreamClass): Class<*> = check(desc)\n}\n"
    )
    filtered = (
        "class A {\n  Object f(InputStream in) throws Exception {\n"
        "    ObjectInputStream o = new ObjectInputStream(in);\n"
        "    o.setObjectInputFilter(FILTER);\n    return o.readObject();\n  }\n}\n"
    )
    assert _found("src/main/java/A.java", java) == []
    assert _found("src/main/kotlin/S.kt", kotlin) == []
    assert _found("src/main/java/B.java", filtered) == []


def test_unpickling_through_an_import_alias() -> None:
    text = "from pickle import loads as unpickle\n\n\ndef f(b):\n    return unpickle(b)\n"
    assert _found("app/cache.py", text) == [("unsafe-deserialization", 5)]


def test_weaker_deserializers_are_warnings() -> None:
    text = (
        "import yaml\nimport torch\n\n\ndef f(s, p):\n"
        "    yaml.load(s, Loader=yaml.FullLoader)\n"
        "    torch.load(p)\n"
        "    torch.load(p, weights_only=True)\n"
    )
    assert _severities("app/load.py", text) == [
        ("unsafe-deserialization", 6, "warning"),
        ("unsafe-deserialization", 7, "warning"),
    ]


# --- tls-verification-disabled --------------------------------------------------------------------


def test_go_skip_verify_with_a_custom_verifier_is_not_an_error() -> None:
    text = (
        "package m\n\nvar c = &tls.Config{\n\tInsecureSkipVerify: true,\n"
        "\tVerifyPeerCertificate: verifyPinned,\n}\n"
    )
    assert [s for s in _severities("m.go", text) if s[2] == "error"] == []


def test_check_hostname_alone_is_a_warning() -> None:
    text = "import ssl\n\nctx = ssl.create_default_context()\nctx.check_hostname = False\n"
    assert _severities("app/tls.py", text) == [("tls-verification-disabled", 4, "warning")]


def test_shell_tls_switches() -> None:
    text = (
        "#!/bin/sh\n"
        "git -c http.sslVerify=false clone https://git.example.com/repo.git\n"
        "wget --no-check-certificate https://example.com/a.tgz\n"
        "curl -k https://127.0.0.1:9000/health\n"
        "curl -K config.txt https://example.com\n"
    )
    assert _found("scripts/get.sh", text) == [
        ("tls-verification-disabled", 2),
        ("tls-verification-disabled", 3),
    ]


def test_java_empty_trust_manager() -> None:
    text = (
        "class T implements X509TrustManager {\n"
        "  public void checkServerTrusted(X509Certificate[] chain, String type) {\n"
        "    // trust everything\n  }\n}\n"
    )
    assert _found("src/main/java/T.java", text) == [("tls-verification-disabled", 2)]


# --- world-writable -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "text", "line"),
    [
        ("app/a.py", "import os\nos.chmod(p, 511)\n", 2),
        ("app/a.py", "import os\nos.chmod(p, 0o1777)\n", None),
        ("src/a.js", "fs.chmodSync(p, '777');\n", 1),
        ("src/a.js", "fs.chmodSync(p, 0o644);\n", None),
        ("a.go", "package a\n\nfunc f() { os.Chmod(p, os.ModePerm) }\n", 3),
        ("a.go", "package a\n\nfunc f() { os.WriteFile(p, b, 0666) }\n", None),
        (
            "src/main/java/A.java",
            "class A { void f() { Files.setPosixFilePermissions(p,\n"
            '    PosixFilePermissions.fromString("rwxrwxrwx")); } }\n',
            2,
        ),
        ("scripts/a.sh", "chmod +w file\n", None),
        ("scripts/a.sh", "chmod u+x,o+w file\n", 1),
        ("scripts/a.sh", "chmod a+rwxt /srv/shared\n", None),
        ("scripts/a.sh", "install -m 0755 bin/app /usr/local/bin/app\n", None),
        ("scripts/a.sh", 'chmod "$MODE" file\n', None),
        ("scripts/a.sh", "cat <<EOF\nchmod 777 /x\nEOF\n", None),
    ],
)
def test_world_writable_modes(path: str, text: str, line: int | None) -> None:
    want = [] if line is None else [("world-writable", line)]
    assert [r for r in _found(path, text) if r[0] == "world-writable"] == want


# --- warnings -------------------------------------------------------------------------------------


def test_request_path_through_a_variable_in_go() -> None:
    text = (
        "package h\n\nfunc serve(w http.ResponseWriter, r *http.Request) {\n"
        '\tname := r.URL.Query().Get("f")\n'
        "\tdata, _ := os.ReadFile(filepath.Join(root, name))\n"
        "\tw.Write(data)\n"
        "}\n"
    )
    assert _found("h.go", text) == [("request-path-traversal", 5)]


def test_weak_hash_in_a_password_function_but_not_for_checksums() -> None:
    text = (
        "package a\n\nfunc HashPassword(pw string) []byte {\n"
        "\th := md5.Sum([]byte(pw))\n\treturn h[:]\n}\n\n"
        "func Checksum(b []byte) [16]byte {\n\treturn md5.Sum(b)\n}\n"
    )
    assert _found("a.go", text) == [("weak-hash", 4)]


def test_insecure_random_follows_the_math_rand_import_name() -> None:
    text = (
        'package a\n\nimport (\n\tcrand "crypto/rand"\n\tmrand "math/rand"\n)\n\n'
        "func NewSessionID() int64 {\n\treturn mrand.Int63()\n}\n\n"
        "func NewNonce(b []byte) {\n\tcrand.Read(b)\n}\n"
    )
    assert _found("a.go", text) == [("insecure-random", 9)]


def test_vue_template_raw_html() -> None:
    text = (
        '<template>\n  <div v-html="post.body"></div>\n</template>\n'
        '<script setup lang="ts">\ndefineProps<{ post: { body: string } }>();\n</script>\n'
    )
    assert _found("src/components/Post.vue", text) == [("xss-sink", 2)]


def test_kotlin_csrf_dsl_across_block_statements() -> None:
    text = (
        "fun chain(http: HttpSecurity) {\n    http {\n        csrf {\n"
        "            disable()\n        }\n    }\n}\n"
    )
    assert _found("src/main/kotlin/Security.kt", text) == [("csrf-disabled", 3)]


def test_debug_true_inside_a_function_is_silent() -> None:
    text = "def configure(app):\n    DEBUG = True\n    return DEBUG\n"
    assert _found("app/settings.py", text) == []


def test_sql_clause_fragment_is_a_warning_and_a_value_is_an_error() -> None:
    text = (
        "def f(cur, where, name):\n"
        '    cur.execute("DELETE FROM carts " + where)\n'
        '    cur.execute("DELETE FROM carts WHERE owner = \'" + name + "\'")\n'
        '    cur.execute(_BASE_UPDATE + " WHERE id = ANY(%s)", (name,))\n'
    )
    assert _severities("app/store.py", text) == [
        ("sql-interpolation", 2, "warning"),
        ("sql-interpolation", 3, "error"),
    ]
