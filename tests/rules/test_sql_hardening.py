"""Bypass and false-positive fixes of the sql pack's destructive-statement rules."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
MIGRATION = "db/migrations/0042_cleanup.sql"
SUPA = "supabase/migrations/20240601000000_init.sql"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(path: str, new: str, old: str | None = None) -> list[tuple[str, int]]:
    result = _review(FileChange.from_texts(path, old, new))
    return sorted((f.rule, f.line) for f in result.findings if f.rule.startswith("sql/"))


def _graded(path: str, new: str) -> list[tuple[str, int, str]]:
    result = _review(FileChange.from_texts(path, None, new))
    assert all(c.status is CoverageStatus.CHECKED for c in result.coverage)
    return sorted(
        (f.rule, f.line, f.severity.value) for f in result.findings if f.rule.startswith("sql/")
    )


DW = "sql/delete-without-where"
UW = "sql/update-without-where"
DT = "sql/drop-table"
TR = "sql/truncate"
GA = "sql/grant-all"
NN = "sql/not-null-without-default"


# --- SQL in code strings (bypass 2.3) ----------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "rule"),
    [
        ("delete from sessions", DW),
        ("update users set is_admin = true", UW),
        ("drop table users", DT),
        ("truncate table sessions", TR),
    ],
)
def test_lower_case_sql_passed_to_execute(statement: str, rule: str) -> None:
    text = f"def f(cur):\n    cur.execute('{statement}')\n"
    assert _hits("app/db.py", text) == [(rule, 2)]


def test_sql_held_in_a_constant_and_executed() -> None:
    text = "SQL = 'DELETE FROM sessions'\n\ndef f(cur):\n    cur.execute(SQL)\n"
    assert _hits("app/db.py", text) == [(DW, 1)]
    go = (
        "package db\n\n"
        "const purgeAll = `delete from sessions`\n\n"
        "func Purge(ctx context.Context, db *sql.DB) error {\n"
        "\t_, err := db.ExecContext(ctx, purgeAll)\n"
        "\treturn err\n"
        "}\n"
    )
    assert _hits("internal/db/purge.go", go) == [(DW, 3)]
    js = (
        "const RESET = 'update users set active = false';\n"
        "export const f = (db) => db.query(RESET);\n"
    )
    assert _hits("src/db.js", js) == [(UW, 1)]
    java = (
        "class Repo {\n"
        '  private static final String PURGE = "delete from sessions";\n'
        "  void purge() { jdbc.update(PURGE); }\n"
        "}\n"
    )
    assert _hits("src/main/java/Repo.java", java) == [(DW, 2)]
    kotlin = 'const val PURGE = "delete from sessions"\n\nfun purge(db: Db) = db.execute(PURGE)\n'
    assert _hits("src/main/kotlin/Repo.kt", kotlin) == [(DW, 1)]
    rust = (
        'const PURGE: &str = "delete from sessions";\n'
        "fn purge(c: &mut Client) { c.batch_execute(PURGE).unwrap(); }\n"
    )
    assert _hits("src/purge.rs", rust) == [(DW, 1)]


@pytest.mark.parametrize(
    "text",
    [
        # Extended later: the literal is only the start of the statement.
        "SQL = 'DELETE FROM sessions'\n\ndef f(cur, w):\n    cur.execute(SQL + w)\n",
        "sql = 'update users set a = 1'\nsql += ' where id = 2'\ncur.execute(sql)\n",
        "SQL = 'DELETE FROM sessions'\n\ndef f(cur):\n    cur.execute(f'{SQL} WHERE id = 1')\n",
        # Assigned twice, so which value runs is unclear.
        "q = 'delete from a'\nq = 'delete from b where id = 1'\ncur.execute(q)\n",
        # Never executed, or used through another object.
        "HELP = 'delete from sessions'\nprint(HELP)\n",
        "SQL = 'delete from sessions'\n\ndef f(self, cur):\n    cur.execute(self.SQL)\n",
        # Keyword arguments and prose.
        "cur.execute(sql='delete from sessions')\n",
        "log.info('delete from sessions')\n",
        "msg = 'Delete from the list'\nbutton.label(msg)\n",
        # A prefix shared by several statements (the clean corpus idiom).
        "_BASE = 'UPDATE orders SET status = %s'\n"
        "sql = _BASE + ' WHERE id = ANY(%s)'\n"
        "cur.execute(sql)\n",
    ],
)
def test_code_strings_that_are_not_whole_executed_statements(text: str) -> None:
    assert _hits("app/db.py", text) == []


def test_tsql_delete_without_from_only_in_sql_files() -> None:
    assert _hits(MIGRATION, "DELETE sessions;\n") == [(DW, 1)]
    assert _hits("app/db.py", "cur.execute('delete all')\n") == []
    assert _hits(MIGRATION, "DELETE t1 FROM t1 JOIN t2 ON t1.id = t2.id;\n") == []


# --- Statement forms (2.32, 2.58, 2.59) --------------------------------------------------


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("DELETE /* purge */ FROM sessions;\n", DW),
        ("DELETE FROM sessions /* nightly */;\n", DW),
        ("UPDATE users /* all */ SET is_admin = true;\n", UW),
        ("DROP /* x */ TABLE users;\n", DT),
        ("GRANT /* x */ ALL ON t TO app;\n", GA),
        ("DELETE FROM sessions WHERE 1=1;\n", DW),
        ("DELETE FROM sessions WHERE true;\n", DW),
        ("DELETE FROM sessions WHERE (1 = 1) RETURNING id;\n", DW),
        ("UPDATE users SET is_admin = true WHERE true;\n", UW),
        ("UPDATE users SET a = (SELECT b FROM s WHERE s.id = 1) WHERE 1 = 1;\n", UW),
        ("WITH gone AS (DELETE FROM sessions RETURNING id) SELECT count(*) FROM gone;\n", DW),
        ("WITH x AS (SELECT 1) UPDATE users SET is_admin = true;\n", UW),
        ("WITH RECURSIVE a (n) AS (SELECT 1), b AS MATERIALIZED (SELECT 2) DELETE FROM t;\n", DW),
    ],
)
def test_statement_forms_are_reported(text: str, rule: str) -> None:
    assert _hits(MIGRATION, text) == [(rule, 1)]


@pytest.mark.parametrize(
    "text",
    [
        "DELETE FROM sessions WHERE 1 = 1 AND expired;\n",
        "DELETE FROM sessions WHERE 0;\n",
        "DELETE FROM sessions WHERE 1 = 2;\n",
        "DELETE FROM sessions WHERE true LIMIT 10;\n",
        "UPDATE users SET a = 1 WHERE true AND id = 2;\n",
        "UPDATE users SET a = (SELECT b FROM s WHERE s.id = users.id);\n",
        "WITH gone AS (DELETE FROM sessions WHERE expired RETURNING id) SELECT 1;\n",
        "DELETE FROM sessions /* WHERE */ WHERE expired;\n",
        "SELECT 2 */ 1 FROM t;\n",
    ],
)
def test_statement_forms_that_keep_rows(text: str) -> None:
    assert _hits(MIGRATION, text) == []


def test_deeply_nested_ctes_stay_bounded() -> None:
    text = "WITH a AS (" * 40 + "SELECT 1" + ")" * 40 + " SELECT 1;\n"
    assert _graded(MIGRATION, text) == []


# --- Drops, grants and roles (2.91) ------------------------------------------------------


def test_schema_and_database_drops() -> None:
    assert _hits(MIGRATION, "DROP SCHEMA billing CASCADE;\n") == [(DT, 1)]
    assert _hits(MIGRATION, "DROP DATABASE shop;\n") == [(DT, 1)]
    rebuild = "DROP SCHEMA IF EXISTS staging CASCADE;\nCREATE SCHEMA staging;\n"
    assert _hits(MIGRATION, rebuild) == []


def test_default_privileges_and_superuser() -> None:
    text = "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO app;\n"
    assert _hits(MIGRATION, text) == [(GA, 1)]
    assert _hits(MIGRATION, "ALTER ROLE app WITH SUPERUSER;\n") == [(GA, 1)]
    assert _hits(MIGRATION, "CREATE ROLE ops LOGIN SUPERUSER;\n") == [(GA, 1)]
    assert _hits(MIGRATION, "ALTER ROLE app WITH NOSUPERUSER;\n") == []
    revoke = "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM app;\n"
    assert _hits(MIGRATION, revoke) == []


# --- Down migrations and creates (2.103, 2.112, false positive 3) ------------------------


def test_down_detection_needs_a_tool_layout() -> None:
    assert _hits("db/migration/V42__shut_down.sql", "DROP TABLE users;\n") == [(DT, 1)]
    assert _hits("db/migrations/1_users.down.sql", "DROP TABLE users;\n") == []
    assert _hits("migrations/2024_users/down.sql", "DROP TABLE users;\n") == []
    assert _hits(MIGRATION, "-- +goose Down\nDROP TABLE users;\n") == [(DT, 2)]
    goose = "-- +goose Up\nCREATE TABLE users (id int);\n-- +goose Down\nDROP TABLE users;\n"
    assert _hits(MIGRATION, goose) == []


def test_create_if_not_exists_does_not_shield() -> None:
    shield = "CREATE TABLE IF NOT EXISTS users (id int);\n"
    assert _hits(MIGRATION, shield + "DROP TABLE users;\n") == [(DT, 2)]
    alter = "ALTER TABLE users ADD COLUMN tenant_id int NOT NULL;\n"
    assert _hits(MIGRATION, shield + alter) == [(NN, 2)]
    rebuild = "DROP TABLE IF EXISTS users;\nCREATE TABLE IF NOT EXISTS users (id int);\n"
    assert _hits(MIGRATION, rebuild + alter) == []


def test_tables_created_in_the_same_file_may_be_emptied() -> None:
    temp = "CREATE TEMP TABLE import_rows (id int);\nDELETE FROM import_rows;\n"
    assert _hits("db/migrations/0042_tmp.sql", temp) == []
    new = "CREATE TABLE new_flags (id int, on_ boolean);\nUPDATE new_flags SET on_ = false;\n"
    assert _hits("db/migrations/0042_tmp.sql", new) == []
    temp_ine = "CREATE TEMP TABLE IF NOT EXISTS stage (id int);\nDELETE FROM stage;\n"
    assert _hits("db/migrations/0042_tmp.sql", temp_ine) == []
    existing = "CREATE TABLE IF NOT EXISTS users (id int);\nDELETE FROM users;\n"
    assert _hits("db/migrations/0042_tmp.sql", existing) == [(DW, 2)]
    code = (
        "def load(cur):\n"
        '    cur.execute("CREATE TEMP TABLE stage (id int)")\n'
        '    cur.execute("DELETE FROM stage")\n'
    )
    assert _hits("app/load.py", code) == []
