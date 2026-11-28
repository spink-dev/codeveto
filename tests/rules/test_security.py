"""Edge cases of the security pack beyond its examples."""

from __future__ import annotations

import re
import time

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


# --- Languages added in 0.2.0 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (
            "scripts/Run.ps1",
            "function Run($Code) {\n    Invoke-Expression $Code\n    iex $Code\n}\n",
        ),
        (
            "scripts/Install.ps1",
            "iwr https://example.com/install.ps1 -UseBasicParsing | iex\n",
        ),
        (
            "Jenkinsfile",
            "pipeline {\n  agent any\n  stages {\n    stage('x') {\n      steps {\n"
            '        sh "deploy ${params.TARGET} ${env.BRANCH_NAME}"\n'
            '        bat "deploy.cmd ${params.TARGET}"\n'
            "      }\n    }\n  }\n}\n",
        ),
        (
            "Jenkinsfile",
            "withCredentials([usernamePassword(credentialsId: 'c', usernameVariable: 'U', "
            "passwordVariable: 'P')]) {\n"
            '  sh "curl -u ${U}:${P} https://example.com"\n'
            "}\n",
        ),
        ("src/Legacy.php", "<?php\n$out = preg_replace('/(.*)/e', $code, $input);\n"),
        (
            "app/controllers/legacy_controller.rb",
            "class LegacyController < ApplicationController\n"
            "  def show\n"
            "    params[:model].constantize.find(params[:id])\n"
            "    record.send(params[:method])\n"
            "    open(params[:url])\n"
            "    URI.open(params[:url])\n"
            "  end\n"
            "end\n",
        ),
    ],
)
def test_language_packs_own_these_cases(path: str, text: str) -> None:
    """Owned by powershell/, groovy/, php/ and ruby/: the security pack stays silent."""
    assert _found(path, text) == []


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (
            "src/Notes.php",
            '<?php\n// $db->query("SELECT * FROM t WHERE id = $id"); exec($cmd);\n'
            "$help = 'call eval($x) or unserialize($_GET[\"x\"]) or chmod($p, 0777)';\n",
        ),
        (
            "lib/notes.rb",
            '# system("rm #{dir}") and Marshal.load(blob)\n'
            "HELP = 'eval(code) and `ls #{dir}` and VERIFY_NONE'\n",
        ),
        (
            "lib/Notes.pm",
            '# system("rm $dir"); eval $code;\n'
            "my $help = 'eval \"$code\" and `ls $dir`';\n"
            '=pod\n\nsystem("rm $dir")\n\n=cut\n',
        ),
        ("src/notes.lua", '-- os.execute("rm " .. dir)\nlocal help = "loadstring(code)"\n'),
        ("R/notes.R", '# system(paste("rm", dir))\nhelp <- "eval(parse(text = code))"\n'),
        ("lib/notes.ex", '# Code.eval_string(code)\n@help "System.shell(\\"rm #{dir}\\")"\n'),
        (
            "scripts/Notes.ps1",
            '<# cmd /c "del $Path" #>\n$help = \'Invoke-Sqlcmd -Query "SELECT $x"\'\n',
        ),
        (
            "src/Notes.cs",
            '// new BinaryFormatter(); RequireSignedTokens = false\nvar help = "Html.Raw(x)";\n',
        ),
        ("src/notes.c", '/* system(cmd); chmod(p, 0777); */\nconst char *help = "rand()";\n'),
        ("Sources/Notes.swift", '// DisabledTrustEvaluator()\nlet help = "Insecure.MD5"\n'),
        ("lib/notes.dart", "// badCertificateCallback = (c, h, p) => true;\nconst help = 'x';\n"),
    ],
)
def test_new_languages_strings_and_comments_never_match(path: str, text: str) -> None:
    assert _found(path, text) == []


def test_perl_interpolation_only_in_interpolating_strings() -> None:
    text = (
        "sub f {\n"
        "    my ($dbh, $id) = @_;\n"
        "    $dbh->do('DELETE FROM t WHERE id = $id');\n"
        '    $dbh->do("DELETE FROM t WHERE id = \\$id");\n'
        "    $dbh->do(qq{DELETE FROM t WHERE id = $id});\n"
        "}\n"
    )
    assert _found("lib/A.pm", text) == [("sql-interpolation", 5)]


def test_scala_sql_interpolators_bind_and_s_strings_do_not() -> None:
    text = (
        "object Q {\n"
        '  def a(n: String) = sql"SELECT * FROM t WHERE n = $n".as[Int]\n'
        "  def b(n: String) = SQL(s\"SELECT * FROM t WHERE n = '$n'\")\n"
        "  def c(n: String) = SQL(f\"SELECT * FROM t WHERE n = '$n%s'\")\n"
        "}\n"
    )
    assert _found("app/Q.scala", text) == [("sql-interpolation", 3), ("sql-interpolation", 4)]


def test_groovy_sql_binds_gstrings_but_not_jdbc() -> None:
    text = (
        "def f(sql, Statement st, n) {\n"
        '    sql.rows("SELECT * FROM t WHERE n = ${n}")\n'
        '    sql.execute("DELETE FROM t WHERE n = ${n}")\n'
        "    st.executeQuery(\"SELECT * FROM t WHERE n = '${n}'\")\n"
        "}\n"
    )
    assert _found("src/main/groovy/Q.groovy", text) == [("sql-interpolation", 4)]


def test_sql_in_new_languages_through_a_variable() -> None:
    text = (
        "function Get-X($Name) {\n"
        "    $q = \"SELECT * FROM t WHERE name = '$Name'\"\n"
        "    $server.Query($q)\n"
        "}\n"
    )
    assert _found("scripts/Get-X.ps1", text) == [("sql-interpolation", 3)]


def test_ruby_bindings_do_not_leak_between_methods() -> None:
    text = (
        "class A\n"
        "  def a(x)\n"
        '    sql = "SELECT * FROM t WHERE id = #{x}"\n'
        "  end\n\n"
        "  def b(sql)\n"
        "    connection.execute(sql)\n"
        "  end\n"
        "end\n"
    )
    assert _found("app/models/a.rb", text) == []


def test_ruby_where_fragments_value_is_error_name_is_warning() -> None:
    text = (
        "class A < ApplicationRecord\n"
        "  def self.f(col, v)\n"
        '    where("#{col} = ?", v)\n'
        "    where(\"name = '#{v}'\")\n"
        "    where(\"kind = '#{Kinds::DEFAULT}'\")\n"
        "  end\n"
        "end\n"
    )
    assert _severities("app/models/a.rb", text) == [
        ("sql-interpolation", 3, "warning"),
        ("sql-interpolation", 4, "error"),
    ]


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        (
            "lib/A.pm",
            'sub f { my ($c) = @_; return eval "sub { $c }"; }\n',
            [("eval", 1, "warning")],
        ),
        (
            "lib/a.rb",
            'def f(m)\n  eval(m)\n  klass.class_eval("def #{m}; end")\nend\n',
            [("eval", 2, "error"), ("eval", 3, "warning")],
        ),
        (
            "scripts/A.ps1",
            "function F($Code) { [ScriptBlock]::Create($Code) }\n",
            [("eval", 1, "warning")],
        ),
        (
            "src/a.lua",
            "local function f(code, env)\n"
            "  local a = loadstring(code)\n"
            '  local b = load(code, "chunk", "t", env)\n'
            "end\n",
            [("eval", 2, "error"), ("eval", 3, "warning")],
        ),
        (
            "src/A.php",
            "<?php\neval(var_export($config, true) . ';');\neval('return ' . $expr . ';');\n",
            [("eval", 3, "error")],
        ),
    ],
)
def test_eval_severities_in_new_languages(
    path: str, text: str, expected: list[tuple[str, int, str]]
) -> None:
    assert _severities(path, text) == expected


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        (
            "public/a.php",
            "<?php\n$a = unserialize($_POST['a']);\n$b = unserialize($row['data']);\n"
            "$c = unserialize('a:0:{}');\n"
            "$d = unserialize($row['data'], ['allowed_classes' => false]);\n",
            [("unsafe-deserialization", 2, "error"), ("unsafe-deserialization", 3, "warning")],
        ),
        (
            "lib/a.ex",
            "defmodule A do\n"
            "  def a(b), do: :erlang.binary_to_term(b)\n"
            "  def c(b, opts), do: :erlang.binary_to_term(b, opts)\n"
            "  def d(b), do: :erlang.binary_to_term(b, [:safe])\n"
            "  def e(b), do: :erlang.binary_to_term(b, [:used])\n"
            "end\n",
            [("unsafe-deserialization", 2, "error"), ("unsafe-deserialization", 5, "error")],
        ),
        (
            "src/A.cs",
            "class A {\n  object S = new JsonSerializerSettings { TypeNameHandling = "
            "TypeNameHandling.Objects };\n}\n",
            [("unsafe-deserialization", 2, "warning")],
        ),
        (
            "lib/a.rb",
            "def a(s)\n  YAML.load(s)\n  YAML.safe_load(s)\n  YAML.unsafe_load(s)\nend\n",
            [("unsafe-deserialization", 2, "warning"), ("unsafe-deserialization", 4, "error")],
        ),
    ],
)
def test_deserialization_in_new_languages(
    path: str, text: str, expected: list[tuple[str, int, str]]
) -> None:
    assert _severities(path, text) == expected


@pytest.mark.parametrize(
    ("path", "text", "expected"),
    [
        (
            "src/fetch.c",
            "void f(CURL *c, SSL_CTX *ctx) {\n"
            "    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0L);\n"
            "    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n"
            "    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);\n"
            "}\n",
            [
                ("tls-verification-disabled", 2, "warning"),
                ("tls-verification-disabled", 3, "warning"),
            ],
        ),
        (
            "Sources/Net/Delegate.swift",
            "func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge,\n"
            "                completionHandler: @escaping (URLSession.AuthChallengeDisposition, "
            "URLCredential?) -> Void) {\n"
            "    completionHandler(.useCredential, URLCredential(trust: "
            "challenge.protectionSpace.serverTrust!))\n"
            "}\n",
            [("tls-verification-disabled", 3, "error")],
        ),
        (
            "Sources/Net/Pinning.swift",
            "func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge,\n"
            "                completionHandler: @escaping (URLSession.AuthChallengeDisposition, "
            "URLCredential?) -> Void) {\n"
            "    let trust = challenge.protectionSpace.serverTrust!\n"
            "    guard SecTrustEvaluateWithError(trust, nil) else { return }\n"
            "    completionHandler(.useCredential, URLCredential(trust: trust))\n"
            "}\n",
            [],
        ),
        (
            "scripts/A.ps1",
            "Invoke-WebRequest $u -SkipCertificateCheck:$false\n"
            "Invoke-WebRequest $u -SkipCertificateCheck\n",
            [("tls-verification-disabled", 2, "error")],
        ),
    ],
)
def test_tls_in_new_languages(path: str, text: str, expected: list[tuple[str, int, str]]) -> None:
    assert _severities(path, text) == expected


def test_shell_unknown_variables_that_may_be_argument_arrays_are_silent() -> None:
    text = "def run(argv)\n  IO.popen(argv) { |io| io.read }\n  Open3.capture2(argv)\nend\n"
    assert _found("lib/run.rb", text) == []


def test_shell_c_macros_and_declarations_are_silent() -> None:
    text = (
        "#define lua_popen(L, c, m) ((void)L, fflush(NULL), popen(c, m))\n"
        "extern int system(const char *command);\n"
    )
    assert _found("src/luaconf.h", text) == []


def test_shell_ruby_argument_vectors_and_quoting() -> None:
    text = (
        "def run(dir, opts)\n"
        '  system("ls", dir)\n'
        '  system({"LANG" => "C"}, "ls #{dir}")\n'
        '  system("ls #{dir.shellescape}", exception: true)\n'
        '  system("ls #{dir}", exception: true)\n'
        "end\n"
    )
    assert _found("lib/run.rb", text) == [("shell-injection", 3), ("shell-injection", 5)]


def test_new_language_test_files_are_capped_at_warning() -> None:
    text = 'class OrderTests {\n  void T() { Process.Start("cmd.exe", "/c del " + path); }\n}\n'
    assert _severities("tests/Shop.Tests/OrderTests.cs", text) == [
        ("shell-injection", 2, "warning")
    ]


def test_new_language_unchanged_debt_is_not_reported_again() -> None:
    old = '<?php\nfunction f($db, $id) {\n    $db->query("SELECT * FROM t WHERE id = $id");\n}\n'
    new = old.replace("function f($db, $id)", "function find($db, $id)").replace(
        "$db->query(", "$db->query( "
    )
    assert _found("src/A.php", new, old) == []


def test_xxe_parser_factories_in_a_file_that_disables_dtds_elsewhere() -> None:
    text = (
        "class Xml {\n"
        "  static DocumentBuilderFactory secure() throws Exception {\n"
        "    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
        '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        "    return f;\n"
        "  }\n"
        "  static SAXParserFactory sax() { return SAXParserFactory.newInstance(); }\n"
        "}\n"
    )
    assert _found("src/main/java/Xml.java", text) == []


def test_xxe_warning_everywhere_and_capped_in_tests() -> None:
    text = "PARSER = etree.XMLParser(resolve_entities=True)\n"
    assert _severities("app/xml.py", text) == [("xml-external-entities", 1, "warning")]
    assert _severities("tests/test_xml.py", text) == [("xml-external-entities", 1, "warning")]


def test_world_writable_in_new_languages() -> None:
    assert _found("lib/a.rb", 'FileUtils.chmod("go+w", path)\nFileUtils.chmod("+w", path)\n') == [
        ("world-writable", 1)
    ]
    assert _found("src/a.c", "chmod(p, 01777);\nfchmodat(fd, p, 0666, 0);\n") == [
        ("world-writable", 2)
    ]
    assert _found("lib/A.pm", "chmod(0777, $f);\nchmod 0755, $f;\n") == [("world-writable", 1)]


def test_insecure_random_in_new_languages_needs_a_secret_name() -> None:
    text = "<?php\nfunction shuffle_deck($d) { return array_rand($d); }\n"
    assert _found("src/Deck.php", text) == []
    text = "<?php\nfunction reset_token() { return random_int(0, PHP_INT_MAX) + rand(); }\n"
    assert _found("src/Token.php", text) == []


def test_ruby_html_safe_predicate_is_not_a_sink() -> None:
    text = "def f(t)\n  t.html_safe? ? t : h(t)\n  t.html_safe\nend\n"
    assert _found("app/helpers/a_helper.rb", text) == [("xss-sink", 3)]


@pytest.mark.parametrize(
    ("path", "text", "line"),
    [
        (
            "src/main/java/a/Cors.java",
            'class C { void m(CorsRegistry r) {\n  r.addMapping("/**").allowedOrigins("*")'
            ".allowCredentials(true);\n} }\n",
            2,
        ),
        (
            "src/main/java/a/Cors.java",
            'class C { void m(CorsRegistry r) {\n  r.addMapping("/**")\n   .allowedOrigins("*")\n'
            "   .allowCredentials(true)\n   .maxAge(3600);\n} }\n",
            3,
        ),
        (
            "src/main/java/a/Cors.java",
            "class C { CorsConfiguration c() {\n  CorsConfiguration c = new CorsConfiguration();\n"
            '  c.setAllowedOrigins(List.of("*"));\n'
            "  c.setAllowCredentials(true);\n  return c;\n} }\n",
            3,
        ),
        (
            "src/main/kotlin/a/Cors.kt",
            "fun c() = CorsConfiguration().apply {\n"
            '    allowedOrigins = listOf("*")\n    allowCredentials = true\n}\n',
            2,
        ),
        (
            "app/a/Cors.scala",
            "object Cors {\n  def c(r: CorsRegistry) =\n"
            '    r.addMapping("/**").allowedOrigins("*").allowCredentials(true)\n}\n',
            3,
        ),
        (
            "src/main/groovy/a/Cors.groovy",
            "def c() {\n    def config = new CorsConfiguration()\n"
            '    config.addAllowedOrigin("*")\n    config.allowCredentials = true\n    config\n}\n',
            3,
        ),
        (
            "src/main/java/a/Api.java",
            '@CrossOrigin(origins = "*", allowCredentials = "true")\nclass Api {}\n',
            1,
        ),
    ],
)
def test_spring_any_origin_with_credentials(path: str, text: str, line: int) -> None:
    assert _found(path, text) == [("permissive-cors", line)]


@pytest.mark.parametrize(
    "text",
    [
        'class C { void m(CorsRegistry r) {\n  r.addMapping("/**").allowedOrigins("*")'
        ".allowCredentials(false);\n} }\n",
        "class C { CorsConfiguration c() {\n  CorsConfiguration c = new CorsConfiguration();\n"
        '  c.addAllowedOrigin("*");\n  // c.setAllowCredentials(true);\n  return c;\n} }\n',
        "class C { CorsConfiguration c() {\n  CorsConfiguration c = new CorsConfiguration();\n"
        '  c.addAllowedOrigin("https://shop.example.com");\n  c.setAllowCredentials(true);\n'
        "  return c;\n} }\n",
    ],
)
def test_spring_origin_without_credentials_or_concrete_is_silent(text: str) -> None:
    assert _found("src/main/java/a/Cors.java", text) == []


def test_powershell_shell_call_is_linear_on_masked_here_strings() -> None:
    """A here-string's blanked body is one long blank run; ``\\s*&?\\s*`` was quadratic on it."""
    blank = "    " * 5 + "\n"
    started = time.perf_counter()
    for text in (blank * 1_000, "(" + blank * 1_000 + "x", "$q = @'\n" + blank * 1_000):
        assert pack._PS_SHELL_CALL.search(text) is None
    assert time.perf_counter() - started < 1.0
    query = '$sql = @"\n' + "SELECT name FROM sys.indexes\n" * 500 + '"@\n'
    script = query + 'cmd /c "relog $arguments"\n'
    assert _found("scripts/Report.ps1", script) == [("shell-injection", 503)]
