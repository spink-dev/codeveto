"""Edge cases of the sql pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import CoverageStatus, DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    return review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))


def _hits(path: str, new: str, old: str | None = None, prefix: str = "sql/") -> list[tuple]:
    result = _review(FileChange.from_texts(path, old, new))
    return sorted((f.rule, f.line) for f in result.findings if f.rule.startswith(prefix))


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM t WHERE id = 1;",
        "DELETE FROM t\n-- only old rows\nWHERE created < now();",
        "DELETE FROM t /* all? no */ WHERE id IN (SELECT id FROM s);",
        "DELETE FROM t USING s WHERE t.id = s.id;",
        "DELETE t1 FROM t1 JOIN t2 ON t1.id = t2.id;",
        "DELETE FROM t LIMIT 10;",
        "WITH old AS (SELECT 1) DELETE FROM t WHERE id IN (SELECT 1 FROM old);",
        "delete from t where x = 1;",
        "SELECT 'DELETE FROM t';",
        "-- DELETE FROM t;",
    ],
)
def test_delete_with_a_condition_or_not_a_delete_is_silent(statement: str) -> None:
    assert _hits("db/q.sql", statement + "\n") == []


def test_delete_lower_case_in_a_sql_file_is_reported() -> None:
    assert _hits("db/q.sql", "delete from t;\n") == [("sql/delete-without-where", 1)]


def test_delete_in_a_mixed_case_code_string_is_prose_outside_execute_calls() -> None:
    assert _hits("app/a.py", 'log.info("Delete from cart")\n') == []
    assert _hits("app/a.py", 'show(["delete from cart"])\n') == []
    assert _hits("app/a.py", 'cur.execute("delete from cart")\n') == [
        ("sql/delete-without-where", 1)
    ]


def test_interpolated_and_formatted_strings_are_skipped() -> None:
    text = (
        'cur.execute(f"DELETE FROM {table}")\n'
        'cur.execute("DELETE FROM t %s" % where)\n'
        'cur.execute("DELETE FROM t {}".format(where))\n'
        'cur.execute(\n    "UPDATE t SET a = 1 "\n    "WHERE id = 2"\n)\n'
    )
    assert _hits("app/a.py", text) == []


def test_javascript_and_java_strings() -> None:
    assert _hits("web/db.js", "await db.query('DELETE FROM carts');\n") == [
        ("sql/delete-without-where", 1)
    ]
    assert _hits("web/db.js", "await db.query(`DELETE FROM carts WHERE id = ${id}`);\n") == []
    java = 'class A { void f() { jdbc.update("UPDATE users SET active = 0"); } }\n'
    assert _hits("src/main/java/A.java", java) == [("sql/update-without-where", 1)]


def test_existing_statement_is_not_reported_again() -> None:
    old = "DELETE FROM t;\nSELECT 1;\n"
    new = "DELETE FROM t;\nSELECT 2;\n"
    assert _hits("db/q.sql", new, old) == []


def test_removed_where_is_reported() -> None:
    old = "DELETE FROM t\nWHERE id = 1;\n"
    new = "DELETE FROM t\n;\n"
    assert _hits("db/q.sql", new, old) == [("sql/delete-without-where", 2)]


def test_update_forms() -> None:
    assert _hits("db/q.sql", "UPDATE t SET a = 1 LIMIT 5;\n") == []
    assert _hits("db/q.sql", "UPDATE a, b SET a.x = b.x;\n") == []
    assert _hits("db/q.sql", "UPDATE a JOIN b ON a.id = b.id SET a.x = b.x;\n") == []
    assert _hits("db/q.sql", "UPDATE OR REPLACE t SET a = 1;\n") == [
        ("sql/update-without-where", 1)
    ]
    assert _hits("db/q.sql", "UPDATE STATISTICS t;\n") == []


def test_dbmate_and_sql_migrate_down_sections() -> None:
    text = "-- migrate:up\nCREATE TABLE a (id int);\n-- migrate:down\nDROP TABLE a;\n"
    assert _hits("db/migrations/1_a.sql", text) == []
    text = "-- +migrate Down\nALTER TABLE a DROP COLUMN b;\n-- +migrate Up\nDROP TABLE c;\n"
    assert _hits("db/migrations/2_a.sql", text) == [("sql/drop-table", 4)]


def test_not_null_variants() -> None:
    assert _hits("db/m.sql", "ALTER TABLE t ADD c bigserial NOT NULL;\n") == []
    assert _hits("db/m.sql", "ALTER TABLE t ADD c int AUTO_INCREMENT NOT NULL;\n") == []
    assert _hits("db/m.sql", "ALTER TABLE t ADD CONSTRAINT c CHECK (x IS NOT NULL);\n") == []
    assert _hits("db/m.sql", "ALTER TABLE t ALTER COLUMN c SET NOT NULL;\n") == []
    assert _hits("db/m.sql", "ALTER TABLE t ADD c numeric(10,2) NOT NULL;\n") == [
        ("sql/not-null-without-default", 1)
    ]


def test_tests_and_docs_are_skipped() -> None:
    assert _hits("tests/test_db.py", 'cur.execute("TRUNCATE users")\n') == []
    assert _hits("docs/howto.md", "```sql\nDELETE FROM t;\n```\n") == []


def test_long_statements_split_into_chunks_are_joined_again() -> None:
    comments = "".join(f"-- {i}\n" for i in range(80))
    body = "\n".join(("DELETE FROM t", comments, "WHERE id = 1;", "UPDATE u SET a = 1", comments))
    result = _review(FileChange.from_texts("db/q.sql", None, body + ";\n"))
    found = sorted((f.rule, f.line) for f in result.findings if f.rule.startswith("sql/"))
    assert found == [("sql/update-without-where", 84)]
    assert result.coverage[0].status is CoverageStatus.CHECKED
