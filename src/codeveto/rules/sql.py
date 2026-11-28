"""SQL pack (SPEC 6.1): destructive and risky statements, Postgres access control.

The rules read ``.sql`` files statement by statement (``ctx.statements()``,
comments and string contents masked) and SQL held in string literals of code
files. A code string counts as SQL only when it clearly is one and holds no
interpolation:

- it starts with the statement keyword in upper case and is a whole argument
  of a call or an element of a list (``execute("DELETE FROM t")``,
  ``[..., "TRUNCATE t"]``);
- or it starts with the keyword in any case and is a whole argument of a
  known SQL execution call (``cur.execute('delete from t')``,
  ``db.Exec(ctx, q)``);
- or it is the whole value of a name assigned once (``SQL = 'DELETE FROM t'``)
  whose every other use is a whole argument of a known execution call.

So a string that is concatenated, formatted or assembled later
(``"UPDATE t SET a = 1" + where``) is never judged on its first half.
Migrations use the same rules; ``drop-table`` and ``drop-column`` skip down
migrations (``*.down.sql``, ``down.sql``, and goose, sql-migrate and dbmate
down sections in a file that also has an up section), which revert what the
up migration created.

The access-control rules (``policy-user-metadata``, ``rls-disabled``,
``permissive-policy``, ``security-definer-search-path``, ``grant-to-public``)
read ``.sql`` files only. Some of them weigh a finding by Supabase context:
a path with a ``supabase/`` directory, or a file that calls ``auth.uid()``,
``auth.jwt()`` or ``auth.role()`` or grants to ``anon`` or ``authenticated``.

Every rule skips test files: deleting or truncating every row is how tests
reset their tables.
"""

from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from codeveto import lexers
from codeveto.rules.base import FileContext, Hit, rule

_CODE_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
_LANGUAGES = _CODE_LANGUAGES | {"sql"}
_CLASSES = frozenset({"source"})

_TOKEN = re.compile(
    r"[A-Za-z_][A-Za-z0-9_$]{0,127}|[0-9][0-9.]{0,31}|\"[^\"\n]{0,256}\"|`[^`\n]{0,256}`"
    r"|[(),;.=*]"
)
_CODE_START = re.compile(
    r"[ \t\r\n]{0,64}(?:DELETE|UPDATE|DROP|TRUNCATE|GRANT|ALTER|CREATE|WITH)[ \t\r\n]"
)
_CODE_START_ANY = re.compile(
    r"[ \t\r\n]{0,64}(?:DELETE|UPDATE|DROP|TRUNCATE|GRANT|ALTER|CREATE|WITH)[ \t\r\n]",
    re.IGNORECASE,
)
_DOWN_FILE = re.compile(r"(?:^|\.)down\.sql\Z", re.IGNORECASE)
_SECTION = re.compile(
    r"[ \t]{0,16}--[ \t]{0,8}(?:\+goose[ \t]{1,8}(up|down)|\+migrate[ \t]{1,8}(up|down)"
    r"|migrate:(up|down))\b",
    re.IGNORECASE,
)
_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,127}")
# The left-hand side of ``NAME = <literal>`` in the code languages (Python,
# JS/TS ``const``, Go ``const``/``var``/``:=``, Rust ``const NAME: &str``,
# Java ``static final String NAME``, Kotlin ``const val``).
_ASSIGN_PREFIX = re.compile(
    r"[ \t]{0,64}(?:(?:export|const|let|var|val|pub|static|final|private|public|protected"
    r"|internal|mut|readonly)[ \t]{1,8}){0,6}(?:String[ \t]{1,8})?"
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]{0,63})"
    r"(?:[ \t]{0,8}:[ \t]{0,8}[A-Za-z_&'][A-Za-z0-9_&' <>\[\].]{0,40}|[ \t]{1,8}string)?"
    r"[ \t]{0,8}"
)

# Calls that run the SQL text they are given: DB-API and SQLAlchemy, Go
# database/sql and sqlx, Node drivers (pg, mysql, better-sqlite3, knex,
# postgres.js, Prisma), JDBC, Spring and Android, Rust postgres and sqlx.
_SINKS = frozenset(
    {
        "execute",
        "executemany",
        "executescript",
        "exec_driver_sql",
        "execute_sql",
        "Exec",
        "ExecContext",
        "MustExec",
        "MustExecContext",
        "Query",
        "QueryContext",
        "QueryRow",
        "QueryRowContext",
        "Prepare",
        "PrepareContext",
        "query",
        "exec",
        "run",
        "prepare",
        "unsafe",
        "raw",
        "$executeRawUnsafe",
        "$queryRawUnsafe",
        "executeUpdate",
        "executeQuery",
        "executeLargeUpdate",
        "prepareStatement",
        "update",
        "batchUpdate",
        "execSQL",
        "rawQuery",
        "batch_execute",
        "simple_query",
        "query_as",
        "execute_unprepared",
    }
)

_EVIDENCE_TOKENS = 16
_SCAN_LIMIT = 256
"""Characters looked at around a code string for its call context."""
_MAX_CTE_DEPTH = 8

# Words that end a table reference instead of naming its alias.
_CLAUSE_WORDS = frozenset(
    {
        "WHERE",
        "SET",
        "USING",
        "RETURNING",
        "LIMIT",
        "ORDER",
        "JOIN",
        "INNER",
        "LEFT",
        "RIGHT",
        "FULL",
        "CROSS",
        "NATURAL",
        "STRAIGHT_JOIN",
        "FROM",
        "ON",
        "OUTPUT",
        "WITH",
        "OPTION",
        "PARTITION",
    }
)
_DELETE_MODIFIERS = frozenset({"LOW_PRIORITY", "QUICK", "IGNORE"})
_UPDATE_MODIFIERS = frozenset({"LOW_PRIORITY", "IGNORE", "ONLY"})
_NOT_A_COLUMN = frozenset(
    {
        "CONSTRAINT",
        "INDEX",
        "KEY",
        "PRIMARY",
        "FOREIGN",
        "CHECK",
        "PARTITION",
        "DEFAULT",
        "NOT",
        "UNIQUE",
        "FULLTEXT",
        "SPATIAL",
        "PERIOD",
        "SYSTEM",
        "IDENTITY",
        "EXPRESSION",
        "TRIGGER",
        "ROW",
        "ATTRIBUTE",
        "CONSTRAINTS",
        "EXCLUDE",
    }
)
_GENERATED_VALUE = frozenset(
    {"DEFAULT", "GENERATED", "AUTO_INCREMENT", "AUTOINCREMENT", "IDENTITY", "AS"}
)
_SERIAL_TYPES = frozenset({"SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL4", "SERIAL8", "SERIAL2"})
_WRITE_PRIVILEGES = frozenset({"INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"})
_OPEN_ROLES = frozenset({"public", "anon"})
_ROUTINES = frozenset({"FUNCTION", "PROCEDURE", "ROUTINE"})


@dataclass(frozen=True, slots=True)
class _Tok:
    up: str
    raw: str
    start: int
    end: int

    @property
    def is_name(self) -> bool:
        first = self.raw[0]
        return first in '"`' or first.isalpha() or first == "_"

    @property
    def is_number(self) -> bool:
        return self.raw[0].isdigit()

    @property
    def name(self) -> str:
        """The identifier, unquoted and in lower case."""
        return self.raw.strip('"`').lower()


@dataclass(frozen=True, slots=True)
class _Finding:
    kind: str
    start: int
    end: int
    evidence: str
    message: str
    severity: str | None = None


def _tokens(masked: str, base: int) -> list[_Tok]:
    out = []
    for m in _TOKEN.finditer(masked):
        raw = m.group()
        s, e = m.start(), m.end()
        if raw == "*" and ((s > 0 and masked[s - 1] == "/") or masked.startswith("/", e)):
            continue  # a block comment's delimiter (its contents are masked)
        out.append(_Tok(raw.upper(), raw, base + s, base + e))
    return out


class _Stmt(list[_Tok]):
    """A statement's tokens; ``stop`` is where it ends (after its ``;``, if any)."""

    stop: int = 0


def _split(tokens: list[_Tok]) -> Iterator[_Stmt]:
    """Statements of a token list, split at ``;``."""
    current = _Stmt()
    for tok in tokens:
        if tok.up == ";":
            if current:
                current.stop = tok.end
                yield current
            current = _Stmt()
        else:
            current.append(tok)
    if current:
        current.stop = current[-1].end
        yield current


def _stop(st: Sequence[_Tok]) -> int:
    return st.stop if isinstance(st, _Stmt) else st[-1].end


def _evidence(tokens: Sequence[_Tok]) -> str:
    return " ".join(t.up if not t.is_name or t.up in _KEYWORDS else t.raw for t in tokens)[:300]


_KEYWORDS = frozenset(
    {
        "DELETE",
        "UPDATE",
        "DROP",
        "TABLE",
        "TRUNCATE",
        "GRANT",
        "ALL",
        "ALTER",
        "ADD",
        "COLUMN",
        "NOT",
        "NULL",
        "FROM",
        "SET",
        "ON",
        "TO",
        "IF",
        "EXISTS",
        "PRIVILEGES",
        "SCHEMA",
        "DATABASE",
        "CASCADE",
        "WHERE",
        "TRUE",
    }
)


def _ups(st: Sequence[_Tok]) -> set[str]:
    return {t.up for t in st}


def _close(st: Sequence[_Tok], i: int) -> int | None:
    """Index of the ``)`` matching the ``(`` at ``i``."""
    depth = 0
    for j in range(i, len(st)):
        if st[j].up == "(":
            depth += 1
        elif st[j].up == ")":
            depth -= 1
            if depth == 0:
                return j
    return None


def _top_level(st: Sequence[_Tok], i: int = 0) -> Iterator[int]:
    """Indexes from ``i`` of tokens outside parentheses."""
    depth = 0
    for j in range(i, len(st)):
        up = st[j].up
        if up == "(":
            depth += 1
        elif up == ")":
            depth = max(depth - 1, 0)
        elif depth == 0:
            yield j


def _upto(st: Sequence[_Tok], i: int, stops: frozenset[str]) -> int:
    """Index of the first top-level token from ``i`` in ``stops``, else the end."""
    return next((j for j in _top_level(st, i) if st[j].up in stops), len(st))


def _always_true(tokens: Sequence[_Tok]) -> bool:
    """``true``, ``1`` or ``1 = 1`` (in any parentheses): a condition that keeps every row."""
    core = [t for t in tokens if t.up not in ("(", ")")]
    if len(core) == 1:
        tok = core[0]
        return tok.up == "TRUE" or (tok.is_number and tok.raw.strip("0.") != "")
    if len(core) == 3 and core[1].up == "=":
        a, b = core[0], core[2]
        return a.is_number and b.is_number and a.raw == b.raw
    return False


def _qualified(st: Sequence[_Tok], i: int) -> tuple[str | None, str, int] | None:
    """``(schema, name, index after)`` of a (dotted) name at ``i``, lower case."""
    if i >= len(st) or not st[i].is_name:
        return None
    parts = [st[i].name]
    i += 1
    while len(parts) < 4 and i + 1 < len(st) and st[i].up == "." and st[i + 1].is_name:
        parts.append(st[i + 1].name)
        i += 2
    return (parts[-2] if len(parts) > 1 else None), parts[-1], i


def _key(schema: str | None, name: str) -> tuple[str, str]:
    return schema or "public", name


def _qualified_list(st: Sequence[_Tok], i: int) -> list[tuple[str, str]]:
    """Comma-separated (dotted) names from ``i``; a routine's ``(args)`` is skipped."""
    keys: list[tuple[str, str]] = []
    while True:
        q = _qualified(st, i)
        if q is None:
            return keys
        schema, name, i = q
        keys.append(_key(schema, name))
        if i < len(st) and st[i].up == "(":
            close = _close(st, i)
            if close is None:
                return keys
            i = close + 1
        if i < len(st) and st[i].up == ",":
            i += 1
        else:
            return keys


def _table_ref(tokens: Sequence[_Tok], i: int) -> int | None:
    """Index after a (dotted) table name and optional alias at ``i``, or ``None``."""
    if i >= len(tokens) or not tokens[i].is_name or tokens[i].up in _CLAUSE_WORDS:
        return None
    i += 1
    for _ in range(4):
        if i + 1 < len(tokens) and tokens[i].up == "." and tokens[i + 1].is_name:
            i += 2
        else:
            break
    if i < len(tokens) and tokens[i].up == "*":
        i += 1
    if i < len(tokens) and tokens[i].up == "AS":
        return i + 2 if i + 1 < len(tokens) and tokens[i + 1].is_name else None
    if i < len(tokens) and tokens[i].is_name and tokens[i].up not in _CLAUSE_WORDS:
        i += 1
    return i


def _delete_all(st: Sequence[_Tok], code: bool) -> str | None:
    """The table of ``DELETE FROM t [alias] [WHERE true] [RETURNING ...]``.

    No real WHERE, LIMIT, USING or JOIN. In ``.sql`` files the T-SQL form
    ``DELETE t`` (no ``FROM``) counts too.
    """
    i = 1
    while i < len(st) and st[i].up in _DELETE_MODIFIERS:
        i += 1
    if i < len(st) and st[i].up == "FROM":
        i += 1
        if i < len(st) and st[i].up == "ONLY":
            i += 1
    elif code:
        return None
    after = _table_ref(st, i)
    if after is None:
        return None
    if after < len(st) and st[after].up == "WHERE":
        end = _upto(st, after + 1, frozenset({"RETURNING"}))
        if not _always_true(st[after + 1 : end]):
            return None
        after = end
    if after != len(st) and st[after].up != "RETURNING":
        return None
    return st[i].name


def _update_all(st: Sequence[_Tok], code: bool) -> str | None:
    """The table of ``UPDATE t [alias] SET ...`` with no real WHERE, LIMIT or JOIN."""
    i = 1
    while i < len(st):
        if st[i].up in _UPDATE_MODIFIERS:
            i += 1
        elif st[i].up == "OR" and i + 1 < len(st):
            i += 2  # SQLite UPDATE OR REPLACE
        else:
            break
    after = _table_ref(st, i)
    if after is None or after >= len(st) or st[after].up != "SET":
        return None
    rest = st[after + 1 :]
    if any(t.up in ("LIMIT", "JOIN") for t in rest):
        return None
    if any(t.up == "WHERE" for t in rest):
        wheres = [j for j in _top_level(rest) if rest[j].up == "WHERE"]
        if len(wheres) != 1:
            return None
        end = _upto(rest, wheres[0] + 1, frozenset({"RETURNING"}))
        if not _always_true(rest[wheres[0] + 1 : end]):
            return None
    if code and not any(t.up == "=" for t in rest):
        return None
    return _names_after(st, i)[0]


def _names_after(st: Sequence[_Tok], i: int) -> list[str]:
    """Comma-separated (dotted) names from ``i``: the last part of each, lower case."""
    names: list[str] = []
    while i < len(st) and st[i].is_name:
        name = st[i].raw
        i += 1
        while i + 1 < len(st) and st[i].up == "." and st[i + 1].is_name:
            name = st[i + 1].raw
            i += 2
        names.append(name.strip('"`').lower())
        if i < len(st) and st[i].up == ",":
            i += 1
        else:
            break
    return names


@dataclass(frozen=True, slots=True)
class _Create:
    what: str  # TABLE, SCHEMA or DATABASE
    schema: str | None
    name: str
    temporary: bool
    if_not_exists: bool
    after: int  # index after the name

    @property
    def key(self) -> str:
        return self.name if self.what == "TABLE" else f"{self.what.lower()}:{self.name}"


def _create(st: Sequence[_Tok]) -> _Create | None:
    """``CREATE [TEMP|UNLOGGED] TABLE|SCHEMA|DATABASE [IF NOT EXISTS] name``."""
    if not st or st[0].up != "CREATE":
        return None
    i = 1
    temporary = False
    while i < len(st) and st[i].up in ("OR", "REPLACE", "TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL"):
        temporary = temporary or st[i].up in ("TEMP", "TEMPORARY")
        i += 1
    if i >= len(st) or st[i].up not in ("TABLE", "SCHEMA", "DATABASE"):
        return None
    what = st[i].up
    i += 1
    if_not_exists = [t.up for t in st[i : i + 3]] == ["IF", "NOT", "EXISTS"]
    if if_not_exists:
        i += 3
    q = _qualified(st, i)
    if q is None:
        return None
    schema, name, after = q
    return _Create(what, schema, name, temporary, if_not_exists, after)


def _drop(st: Sequence[_Tok]) -> tuple[str, list[str]] | None:
    """``(what, keys)`` of ``DROP TABLE|SCHEMA|DATABASE [IF EXISTS] names``."""
    if len(st) < 2 or st[0].up != "DROP" or st[1].up not in ("TABLE", "SCHEMA", "DATABASE"):
        return None
    what = st[1].up
    i = 2
    if [t.up for t in st[i : i + 2]] == ["IF", "EXISTS"]:
        i += 2
    names = _names_after(st, i)
    if what != "TABLE":
        names = [f"{what.lower()}:{n}" for n in names]
    return what, names


def _clauses(st: Sequence[_Tok], i: int) -> Iterator[list[_Tok]]:
    """Top-level comma-separated clauses of an ``ALTER TABLE`` from token ``i``."""
    depth = 0
    current: list[_Tok] = []
    for tok in st[i:]:
        if tok.up == "(":
            depth += 1
        elif tok.up == ")":
            depth = max(depth - 1, 0)
        elif tok.up == "," and depth == 0:
            if current:
                yield current
            current = []
            continue
        current.append(tok)
    if current:
        yield current


def _alter_target(st: Sequence[_Tok]) -> tuple[str | None, str, int] | None:
    """``(schema, table, index of the first clause)`` of an ``ALTER TABLE`` statement."""
    if len(st) < 3 or st[0].up != "ALTER" or st[1].up != "TABLE":
        return None
    i = 2
    if [t.up for t in st[i : i + 2]] == ["IF", "EXISTS"]:
        i += 2
    if i < len(st) and st[i].up == "ONLY":
        i += 1
    q = _qualified(st, i)
    if q is None:
        return None
    schema, name, i = q
    if i < len(st) and st[i].up == "*":
        i += 1
    return schema, name, i


def _cte_parts(st: Sequence[_Tok]) -> list[Sequence[_Tok]]:
    """The bodies of a ``WITH`` statement's CTEs and its main statement."""
    parts: list[Sequence[_Tok]] = []
    i = 1
    if i < len(st) and st[i].up == "RECURSIVE":
        i += 1
    while True:
        if i >= len(st) or not st[i].is_name:
            return parts
        i += 1
        if i < len(st) and st[i].up == "(":
            close = _close(st, i)
            if close is None:
                return parts
            i = close + 1
        if i >= len(st) or st[i].up != "AS":
            return parts
        i += 1
        if i < len(st) and st[i].up == "NOT":
            i += 1
        if i < len(st) and st[i].up == "MATERIALIZED":
            i += 1
        if i >= len(st) or st[i].up != "(":
            return parts
        close = _close(st, i)
        if close is None:
            return parts
        if close > i + 1:
            parts.append(st[i + 1 : close])
        i = close + 1
        if i < len(st) and st[i].up == ",":
            i += 1
            continue
        break
    if i < len(st):
        parts.append(st[i:])
    return parts


def _analyse(
    st: Sequence[_Tok], *, code: bool, down: bool, created: frozenset[str], depth: int = 0
) -> Iterator[_Finding]:
    if not st:
        return
    head = st[0].up
    whole = (st[0].start, _stop(st))
    evidence = _evidence(st[:_EVIDENCE_TOKENS])
    if head == "WITH":
        if depth < _MAX_CTE_DEPTH:
            for part in _cte_parts(st):
                yield from _analyse(part, code=code, down=down, created=created, depth=depth + 1)
    elif head == "DELETE":
        table = _delete_all(st, code)
        if table is not None and table not in created:
            yield _Finding("delete", *whole, evidence, "DELETE without WHERE")
    elif head == "UPDATE":
        table = _update_all(st, code)
        if table is not None and table not in created:
            yield _Finding("update", *whole, evidence, "UPDATE without WHERE")
    elif head == "TRUNCATE" and len(st) > 1:
        yield _Finding("truncate", *whole, evidence, "TRUNCATE")
    elif head == "GRANT" and len(st) > 1 and st[1].up == "ALL" and {"ON", "TO"} <= _ups(st):
        yield _Finding("grant", *whole, evidence, "GRANT ALL")
    elif head == "DROP":
        dropped = _drop(st)
        if dropped and dropped[1] and not down and not all(n in created for n in dropped[1]):
            yield _Finding("drop-table", *whole, evidence, f"DROP {dropped[0]}")
    elif head in ("ALTER", "CREATE") and len(st) > 2 and st[1].up in ("ROLE", "USER"):
        if "SUPERUSER" in _ups(st):
            yield _Finding("grant", *whole, evidence, "Role made SUPERUSER")
    elif head == "ALTER" and len(st) > 2 and st[1].up == "DEFAULT" and st[2].up == "PRIVILEGES":
        g = next((j for j, t in enumerate(st) if t.up in ("GRANT", "REVOKE")), None)
        if g is not None and st[g].up == "GRANT" and g + 1 < len(st) and st[g + 1].up == "ALL":
            yield _Finding("grant", *whole, evidence, "Default privileges GRANT ALL")
    elif head == "ALTER":
        target = _alter_target(st)
        if target is None:
            return
        _, table, first = target
        for clause in _clauses(st, first):
            yield from _alter_clause(clause, table, down=down, created=created)


def _alter_clause(
    clause: list[_Tok], table: str, *, down: bool, created: frozenset[str]
) -> Iterator[_Finding]:
    head = clause[0].up
    span = (clause[0].start, clause[-1].end)
    evidence = f"ALTER TABLE {table} " + _evidence(clause[:_EVIDENCE_TOKENS])
    if head == "DROP" and len(clause) > 1 and not down:
        nxt = clause[1]
        if nxt.up == "COLUMN" or (nxt.is_name and nxt.up not in _NOT_A_COLUMN):
            yield _Finding("drop-column", *span, evidence, "Column dropped")
    elif head == "ADD" and len(clause) > 1 and table not in created:
        if clause[1].up in _NOT_A_COLUMN:
            return
        ups = [t.up for t in clause]
        not_null = any(a == "NOT" and b == "NULL" for a, b in itertools.pairwise(ups))
        if not not_null or any(u in _GENERATED_VALUE or u in _SERIAL_TYPES for u in ups):
            return
        yield _Finding("not-null", *span, evidence, "NOT NULL column added without a default")


# --- Collecting statements ---------------------------------------------------------------


def _down_lines(ctx: FileContext) -> tuple[bool, list[tuple[int, int]]]:
    """Is the whole file a down migration, and the line ranges of down sections.

    Down sections count only in a file that also marks an up section: a lone
    ``-- +goose Down`` comment does not make the rest of a file a rollback.
    """
    name = ctx.path.rsplit("/", 1)[-1]
    if _DOWN_FILE.search(name):
        return True, []
    ranges: list[tuple[int, int]] = []
    start: int | None = None
    saw_up = False
    for number, line in enumerate(ctx.lines, start=1):
        m = _SECTION.match(line)
        if m is None:
            continue
        direction = (m.group(1) or m.group(2) or m.group(3)).lower()
        if direction == "down" and start is None:
            start = number
        elif direction == "up":
            saw_up = True
            if start is not None:
                ranges.append((start, number - 1))
                start = None
    if start is not None:
        ranges.append((start, len(ctx.lines)))
    return False, ranges if saw_up else []


def _sql_file_statements(ctx: FileContext) -> Iterator[_Stmt]:
    """Each statement of a ``.sql`` file.

    ``statements()`` splits a long statement into chunks marked ``truncated``;
    their tokens are joined again before splitting at ``;``, so a WHERE in a
    later chunk still belongs to its DELETE.
    """
    pending: list[_Tok] = []
    for statement in ctx.statements():
        tokens = _tokens(statement.masked, statement.start)
        if statement.truncated:
            pending.extend(tokens)
            continue
        if pending:
            yield from _split(pending)
            pending = []
        yield from _split(tokens)
    if pending:
        yield from _split(pending)


def _sql_items(ctx: FileContext) -> list[tuple[_Stmt, bool]]:
    """The statements of a ``.sql`` file, each with "is in a down migration"."""
    whole_down, sections = _down_lines(ctx)
    index = ctx.line_index
    items = []
    for st in _sql_file_statements(ctx):
        line = index.line_of(st[0].start)
        items.append((st, whole_down or any(a <= line <= b for a, b in sections)))
    return items


def _call_argument(masked: str, start: int, end: int) -> bool:
    """Is the literal at ``start..end`` a whole call argument or list element?"""
    i = start - 1
    floor = max(start - _SCAN_LIMIT, 0)
    while i >= floor and masked[i] in " \t\r\n":
        i -= 1
    if i < floor or masked[i] not in "([,":
        return False
    j = end
    ceiling = min(end + _SCAN_LIMIT, len(masked))
    while j < ceiling and masked[j] in " \t\r\n":
        j += 1
    return j < ceiling and masked[j] in ")],"


def _sink_argument(masked: str, start: int, end: int) -> bool:
    """Is ``start..end`` a whole argument of a known SQL execution call?"""
    floor = max(start - _SCAN_LIMIT, 0)
    i = start - 1
    while i >= floor and masked[i] in " \t\r\n":
        i -= 1
    if i < floor or masked[i] not in "(,":
        return False
    j = end
    ceiling = min(end + _SCAN_LIMIT, len(masked))
    while j < ceiling and masked[j] in " \t\r\n":
        j += 1
    if j >= ceiling or masked[j] not in "),":
        return False
    # The call's opening parenthesis.
    depth = 0
    while i >= floor:
        c = masked[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth == 0:
                break
            depth -= 1
        elif c == ";" and depth == 0:
            return False
        i -= 1
    if i < floor or masked[i] != "(":
        return False
    k = i
    while k > floor and (masked[k - 1].isalnum() or masked[k - 1] in "_$"):
        k -= 1
    return masked[k:i] in _SINKS


def _assigned_name(masked: str, start: int, end: int) -> tuple[str, int] | None:
    """``(name, offset)`` when the literal at ``start..end`` is all of ``NAME = <literal>``."""
    floor = max(start - _SCAN_LIMIT, 0)
    i = start - 1
    while i >= floor and masked[i] in " \t":
        i -= 1
    if i <= floor or masked[i] != "=" or masked[i - 1] in "=!<>+-*/%|&^~.?":
        return None
    eq = i if masked[i - 1] != ":" else i - 1  # Go ":="
    line_start = masked.rfind("\n", floor, eq) + 1
    if line_start == 0 and floor > 0:
        return None
    m = _ASSIGN_PREFIX.fullmatch(masked, line_start, eq)
    if m is None:
        return None
    j = end
    while j < len(masked) and masked[j] in " \t":
        j += 1
    if j < len(masked) and masked[j] not in "\r\n;#" and not masked.startswith("//", j):
        return None
    return m.group("name"), m.start("name")


def _executed_constants(masked: str, candidates: dict[str, list[int]]) -> set[str]:
    """Names whose every use, besides their one assignment, is a sink argument."""
    seen: dict[str, int] = {}
    bad: set[str] = set()
    offset = 0
    for line in masked.split("\n"):
        for m in _IDENT.finditer(line):
            name = m.group()
            if name not in candidates or name in bad:
                continue
            at = offset + m.start()
            if at in candidates[name]:
                continue
            if _sink_argument(masked, at, at + len(name)):
                seen[name] = seen.get(name, 0) + 1
            else:
                bad.add(name)
        offset += len(line) + 1
    return {
        n for n, offsets in candidates.items() if len(offsets) == 1 and n not in bad and seen.get(n)
    }


def _code_statements(ctx: FileContext) -> Iterator[list[_Tok]]:
    """Statements of the clear SQL string literals of a code file."""
    text = ctx.new_text or ""
    masked = ctx.masked_code
    chosen: list[tuple[int, int, bool]] = []
    candidates: dict[str, list[int]] = {}
    held: dict[str, list[tuple[int, int, bool]]] = {}
    for span in ctx.strings():
        if span.interpolations or span.kind not in ("plain", "raw", "template"):
            continue
        content = text[span.content_start : span.content_end]
        if not _CODE_START_ANY.match(content):
            continue
        literal = (span.content_start, span.content_end, span.kind == "raw")
        if (_CODE_START.match(content) and _call_argument(masked, span.start, span.end)) or (
            _sink_argument(masked, span.start, span.end)
        ):
            chosen.append(literal)
            continue
        assigned = _assigned_name(masked, span.start, span.end)
        if assigned is not None:
            name, at = assigned
            candidates.setdefault(name, []).append(at)
            held.setdefault(name, []).append(literal)
    if candidates:
        for name in _executed_constants(masked, candidates):
            chosen.extend(held[name])
    for start, end, raw in sorted(chosen):
        yield from _literal_statements(text[start:end], start, raw=raw)


def _literal_statements(content: str, base: int, *, raw: bool) -> Iterator[list[_Tok]]:
    if not raw:
        # Same-length stand-ins for escaped line breaks, so a "--" comment
        # inside the literal ends where the SQL line does.
        content = content.replace("\\n", " \n").replace("\\r", "  ").replace("\\t", "  ")
    result = lexers.lex(content, "sql")
    if result.partial:
        return
    yield from _split(_tokens(lexers.mask(content, result), base))


def _created(items: Sequence[tuple[Sequence[_Tok], bool]]) -> frozenset[str]:
    """Tables (and ``schema:``/``database:`` keys) the up direction creates.

    A down section's CREATE restores, not rebuilds. ``CREATE TABLE IF NOT
    EXISTS`` of a table that already exists does nothing, so it counts only
    for temporary tables and after a DROP of the same name.
    """
    dropped: set[str] = set()
    created: set[str] = set()
    for st, down in items:
        if down:
            continue
        drop = _drop(st)
        if drop is not None:
            dropped.update(drop[1])
            continue
        c = _create(st)
        if c is not None and (c.temporary or not c.if_not_exists or c.key in dropped):
            created.add(c.key)
    return frozenset(created)


def _findings(ctx: FileContext, kinds: frozenset[str]) -> Iterator[_Finding]:
    if ctx.new_text is None or (not ctx.added_lines and not ctx.deletion_points):
        return
    if ctx.language == "sql":
        items: list[tuple[Sequence[_Tok], bool]] = list(_sql_items(ctx))
        code = False
    else:
        items = [(st, False) for st in _code_statements(ctx)]
        code = True
    created = _created(items)
    for st, down in items:
        for finding in _analyse(st, code=code, down=down, created=created):
            if finding.kind in kinds:
                yield finding


def _report(ctx: FileContext, findings: Iterator[_Finding]) -> Iterator[Hit]:
    index = ctx.line_index
    for finding in findings:
        line, column = index.position(finding.start)
        end_line = index.line_of(max(finding.end - 1, finding.start))
        yield Hit(
            line,
            end_line=end_line if end_line > line else None,
            column=column,
            message=finding.message,
            evidence=finding.evidence,
            severity=finding.severity,
        )


def _hits(ctx: FileContext, kind: str) -> Iterator[Hit]:
    return _report(ctx, _findings(ctx, frozenset({kind})))


_COMMON = {
    "languages": _LANGUAGES,
    "classes": _CLASSES,
    "scope": "line",
}


@rule(
    id="sql/delete-without-where",
    severity="error",
    title="DELETE without WHERE",
    rationale=(
        "A DELETE with no WHERE clause removes every row of the table; it is almost always "
        "a missing or lost condition."
    ),
    hint="Add the WHERE clause; if emptying the table is intended, use TRUNCATE in a migration.",
    tags={"sql", "data-loss"},
    **_COMMON,  # type: ignore[arg-type]
)
def delete_without_where(ctx: FileContext) -> Iterator[Hit]:
    """``DELETE FROM t`` with nothing after the table but an alias or ``RETURNING``.

    Any real ``WHERE`` (also after comments or on another line of the
    statement), ``LIMIT``, ``USING``, ``JOIN`` or other clause keeps it
    silent, as do multi-table forms. ``WHERE true``, ``WHERE 1`` and
    ``WHERE 1 = 1`` keep every row, so they count as no WHERE. A DELETE in a
    CTE (``WITH gone AS (DELETE FROM t RETURNING id) ...``) or after one is
    checked, and so is the T-SQL ``DELETE t`` in ``.sql`` files. A table the
    same file creates (a temporary or staging table) is exempt.
    """
    return _hits(ctx, "delete")


@rule(
    id="sql/update-without-where",
    severity="error",
    title="UPDATE without WHERE",
    rationale=(
        "An UPDATE with no WHERE clause rewrites every row of the table; it is almost "
        "always a missing or lost condition."
    ),
    hint="Add the WHERE clause that selects the rows to change.",
    tags={"sql", "data-loss"},
    **_COMMON,  # type: ignore[arg-type]
)
def update_without_where(ctx: FileContext) -> Iterator[Hit]:
    """``UPDATE t SET ...`` with no real ``WHERE``, ``LIMIT`` or ``JOIN`` in the statement.

    ``UPDATE ... FROM`` without a WHERE (a cross join) is reported; MySQL
    multi-table updates (``UPDATE a, b SET``) and ``ON CONFLICT DO UPDATE``
    are not. ``WHERE true`` and ``WHERE 1 = 1`` count as no WHERE; updates
    after a ``WITH`` clause are checked; a table the same file creates is
    exempt.
    """
    return _hits(ctx, "update")


@rule(
    id="sql/drop-table",
    severity="warning",
    title="Table dropped",
    rationale="Dropping a table deletes its data for good; a rollback cannot bring it back.",
    hint="Confirm the data is no longer needed or archived, and that no code still reads it.",
    tags={"sql", "data-loss", "migration"},
    **_COMMON,  # type: ignore[arg-type]
)
def drop_table(ctx: FileContext) -> Iterator[Hit]:
    """``DROP TABLE``, ``DROP SCHEMA`` and ``DROP DATABASE``.

    Down migrations are exempt, and so are objects the same file creates:
    ``DROP TABLE IF EXISTS t; CREATE TABLE t (...)`` rebuilds a table and is
    silent, but a ``CREATE TABLE IF NOT EXISTS t`` alone does not shield a
    drop of ``t`` (it does nothing when ``t`` exists). ``DROP TEMPORARY
    TABLE`` is not a ``DROP TABLE``.
    """
    return _hits(ctx, "drop-table")


@rule(
    id="sql/drop-column",
    severity="warning",
    title="Column dropped",
    rationale=(
        "Dropping a column deletes its data and breaks every deployed version of the code "
        "that still reads or writes it."
    ),
    hint="Stop using the column in a release first, then drop it in a later migration.",
    tags={"sql", "data-loss", "migration"},
    **_COMMON,  # type: ignore[arg-type]
)
def drop_column(ctx: FileContext) -> Iterator[Hit]:
    """``ALTER TABLE ... DROP [COLUMN] c`` (not constraints, indexes, defaults).

    Down migrations are skipped.
    """
    return _hits(ctx, "drop-column")


@rule(
    id="sql/truncate",
    severity="warning",
    title="TRUNCATE",
    rationale="TRUNCATE removes every row at once and, in most databases, cannot be undone.",
    hint="Confirm emptying the table is intended in this environment.",
    tags={"sql", "data-loss"},
    **_COMMON,  # type: ignore[arg-type]
)
def truncate(ctx: FileContext) -> Iterator[Hit]:
    """A ``TRUNCATE`` statement."""
    return _hits(ctx, "truncate")


@rule(
    id="sql/not-null-without-default",
    severity="warning",
    title="NOT NULL column added without a default",
    rationale=(
        "Adding a NOT NULL column without a default fails on a table that already has rows "
        "(or rewrites the whole table), so the migration breaks in production."
    ),
    hint="Add the column nullable or with a DEFAULT, backfill, then set NOT NULL.",
    tags={"sql", "migration"},
    **_COMMON,  # type: ignore[arg-type]
)
def not_null_without_default(ctx: FileContext) -> Iterator[Hit]:
    """``ALTER TABLE t ADD [COLUMN] c type NOT NULL`` with no default.

    ``DEFAULT``, generated and identity columns, ``AUTO_INCREMENT`` and
    serial types are fine, and so is a table the same file creates (it is
    empty; ``CREATE TABLE IF NOT EXISTS`` does not count, as for
    ``drop-table``).
    """
    return _hits(ctx, "not-null")


@rule(
    id="sql/grant-all",
    severity="warning",
    title="GRANT ALL",
    rationale=(
        "GRANT ALL hands out every privilege, including ones the grantee never needs, such "
        "as DROP, ALTER and TRUNCATE."
    ),
    hint="Grant only the privileges the role needs (for example SELECT, INSERT, UPDATE).",
    tags={"sql", "security", "least-privilege"},
    **_COMMON,  # type: ignore[arg-type]
)
def grant_all(ctx: FileContext) -> Iterator[Hit]:
    """``GRANT ALL [PRIVILEGES] ON ...``, the same in ``ALTER DEFAULT PRIVILEGES``,
    and a role created or altered with ``SUPERUSER``."""
    return _hits(ctx, "grant")


# --- Postgres access control (.sql files) ------------------------------------------------

_SQL_ONLY = {
    "languages": frozenset({"sql"}),
    "classes": _CLASSES,
    "scope": "line",
}


def _sql_model(ctx: FileContext) -> list[tuple[_Stmt, bool]] | None:
    if ctx.new_text is None or (not ctx.added_lines and not ctx.deletion_points):
        return None
    return _sql_items(ctx)


def _supabase(ctx: FileContext, items: Sequence[tuple[_Stmt, bool]]) -> bool:
    """Supabase context: a ``supabase/`` directory, or Supabase auth roles and helpers."""
    if "/supabase/" in "/" + ctx.path.lower():
        return True
    for st, _ in items:
        for k in range(len(st) - 1):
            up = st[k].up
            if up == "TO" and st[k + 1].name in ("anon", "authenticated"):
                return True
            if (
                up == "AUTH"
                and k + 3 < len(st)
                and st[k + 1].up == "."
                and st[k + 2].up in ("UID", "JWT", "ROLE")
                and st[k + 3].up == "("
            ):
                return True
    return False


@dataclass(frozen=True, slots=True)
class _Policy:
    alter: bool
    name: str
    table: tuple[str, str]
    restrictive: bool
    command: str | None
    roles: tuple[str, ...] | None
    using: tuple[int, int] | None
    check: tuple[int, int] | None
    expressions: int | None  # index of the first USING or WITH CHECK


def _policy(st: Sequence[_Tok]) -> _Policy | None:
    """``CREATE|ALTER POLICY name ON table [AS ...] [FOR ...] [TO ...] [USING (...)]``.

    Also ``WITH CHECK (...)``; ``None`` when the statement is not a policy.
    """
    if len(st) < 5 or st[0].up not in ("CREATE", "ALTER") or st[1].up != "POLICY":
        return None
    if not st[2].is_name or st[3].up != "ON":
        return None
    q = _qualified(st, 4)
    if q is None:
        return None
    schema, table, i = q
    restrictive = False
    command: str | None = None
    roles: list[str] | None = None
    using = check = None
    first: int | None = None
    while i < len(st):
        up = st[i].up
        if up == "AS" and i + 1 < len(st):
            restrictive = st[i + 1].up == "RESTRICTIVE"
            i += 2
        elif up == "FOR" and i + 1 < len(st):
            command = st[i + 1].up
            i += 2
        elif up == "TO":
            roles = []
            i += 1
            while i < len(st) and st[i].is_name:
                roles.append(st[i].name)
                i += 1
                if i < len(st) and st[i].up == ",":
                    i += 1
                else:
                    break
        elif up == "USING" or (up == "WITH" and i + 1 < len(st) and st[i + 1].up == "CHECK"):
            first = i if first is None else first
            j = i + 1 if up == "USING" else i + 2
            close = _close(st, j) if j < len(st) and st[j].up == "(" else None
            if close is None:
                return None
            if up == "USING":
                using = (j, close)
            else:
                check = (j, close)
            i = close + 1
        else:
            break
    return _Policy(
        st[0].up == "ALTER",
        st[2].name,
        _key(schema, table),
        restrictive,
        command,
        tuple(roles) if roles is not None else None,
        using,
        check,
        first,
    )


@rule(
    id="sql/policy-user-metadata",
    severity="error",
    title="RLS policy trusts user-editable metadata",
    rationale=(
        "Any signed-in user can change their own user_metadata (auth.updateUser({ data })), "
        "so a row-level security policy that reads it can be satisfied by anyone."
    ),
    hint=(
        "Read roles and flags from app_metadata (raw_app_meta_data), which only the server "
        "can write, or from a table the user cannot change."
    ),
    tags={"sql", "security", "supabase", "cwe-807", "cwe-639"},
    **_SQL_ONLY,  # type: ignore[arg-type]
)
def policy_user_metadata(ctx: FileContext) -> Iterator[Hit]:
    """``CREATE|ALTER POLICY`` whose ``USING``/``WITH CHECK`` reads ``user_metadata``.

    Matches the ``'user_metadata'`` JSON key (``auth.jwt() -> 'user_metadata'``,
    ``#>> '{user_metadata,role}'``) and the ``raw_user_meta_data`` column of
    ``auth.users``. ``app_metadata`` and ``raw_app_meta_data`` are fine.
    """
    items = _sql_model(ctx)
    if not items:
        return
    text = ctx.new_text or ""
    strings = ctx.strings()
    starts = [s.start for s in strings]
    findings = []
    for st, _ in items:
        p = _policy(st)
        if p is None or p.expressions is None:
            continue
        lo, hi = st[p.expressions].start, _stop(st)
        reads = any(t.name in ("raw_user_meta_data", "user_metadata") for t in st[p.expressions :])
        if not reads:
            for k in range(bisect.bisect_left(starts, lo), len(strings)):
                s = strings[k]
                if s.start >= hi:
                    break
                if "user_metadata" in text[s.content_start : s.content_end].lower():
                    reads = True
                    break
        if reads:
            findings.append(
                _Finding(
                    "policy-user-metadata",
                    st[0].start,
                    _stop(st),
                    f"policy {p.name} on {'.'.join(p.table)} reads user_metadata",
                    "RLS policy reads user_metadata, which every user can change",
                )
            )
    yield from _report(ctx, iter(findings))


@rule(
    id="sql/rls-disabled",
    severity="error",
    title="Row-level security disabled or missing",
    rationale=(
        "A table without row-level security is readable and writable by every role that "
        "has table privileges; in Supabase that includes anon and authenticated through the "
        "public API."
    ),
    hint=(
        "Keep RLS enabled (ALTER TABLE t ENABLE ROW LEVEL SECURITY) and add policies, or "
        "move the table out of the exposed schema."
    ),
    tags={"sql", "security", "supabase", "cwe-284", "cwe-862"},
    **_SQL_ONLY,  # type: ignore[arg-type]
)
def rls_disabled(ctx: FileContext) -> Iterator[Hit]:
    """``ALTER TABLE ... DISABLE ROW LEVEL SECURITY`` and ``NO FORCE ROW LEVEL SECURITY``.

    Disabling is an error in Supabase context for a table in ``public`` (or
    unqualified), a warning otherwise; ``NO FORCE`` is a warning. In
    Supabase context, a ``CREATE TABLE`` in ``public`` (not temporary, not a
    partition) is a warning unless the same file enables RLS on it or
    revokes its privileges from ``anon``. Down migrations are exempt.
    """
    items = _sql_model(ctx)
    if not items:
        return
    supabase = _supabase(ctx, items)
    protected: set[tuple[str, str]] = set()
    for st, down in items:
        if down or not st:
            continue
        target = _alter_target(st)
        if target is not None:
            for clause in _clauses(st, target[2]):
                if [t.up for t in clause[:4]] == ["ENABLE", "ROW", "LEVEL", "SECURITY"]:
                    protected.add(_key(target[0], target[1]))
        elif st[0].up == "REVOKE":
            on = next((j for j in _top_level(st) if st[j].up == "ON"), None)
            frm = next((j for j in _top_level(st) if st[j].up == "FROM"), None)
            if on is None or frm is None or frm < on:
                continue
            if "anon" in {t.name for t in st[frm + 1 :]}:
                i = on + 1 + (1 if on + 1 < len(st) and st[on + 1].up == "TABLE" else 0)
                protected.update(_qualified_list(st, i))
    findings = []
    for st, down in items:
        if down or not st:
            continue
        whole = (st[0].start, _stop(st))
        target = _alter_target(st)
        if target is not None:
            schema, table, first = target
            exposed = supabase and schema in (None, "public")
            for clause in _clauses(st, first):
                ups = [t.up for t in clause[:5]]
                span = (clause[0].start, clause[-1].end)
                name = f"{schema + '.' if schema else ''}{table}"
                if ups[:4] == ["DISABLE", "ROW", "LEVEL", "SECURITY"]:
                    findings.append(
                        _Finding(
                            "rls",
                            *span,
                            f"ALTER TABLE {name} DISABLE ROW LEVEL SECURITY",
                            "Row-level security disabled",
                            None if exposed else "warning",
                        )
                    )
                elif ups == ["NO", "FORCE", "ROW", "LEVEL", "SECURITY"]:
                    findings.append(
                        _Finding(
                            "rls",
                            *span,
                            f"ALTER TABLE {name} NO FORCE ROW LEVEL SECURITY",
                            "Row-level security no longer applies to the table owner",
                            "warning",
                        )
                    )
            continue
        c = _create(st)
        if (
            not supabase
            or c is None
            or c.what != "TABLE"
            or c.temporary
            or c.schema not in (None, "public")
            or _key(c.schema, c.name) in protected
            or [t.up for t in st[c.after : c.after + 2]] == ["PARTITION", "OF"]
        ):
            continue
        findings.append(
            _Finding(
                "rls",
                *whole,
                f"CREATE TABLE {c.schema + '.' if c.schema else ''}{c.name} without RLS",
                "Table in the public schema created without row-level security",
                "warning",
            )
        )
    yield from _report(ctx, iter(findings))


@rule(
    id="sql/permissive-policy",
    severity="error",
    title="RLS policy allows every row",
    rationale=(
        "A policy whose USING or WITH CHECK is just true lets its roles read or change every "
        "row, which turns row-level security off for that command."
    ),
    hint=(
        "Compare the row with the caller, for example (select auth.uid()) = user_id, or "
        "restrict the policy to the roles that may see everything."
    ),
    tags={"sql", "security", "supabase", "cwe-284", "cwe-863"},
    **_SQL_ONLY,  # type: ignore[arg-type]
)
def permissive_policy(ctx: FileContext) -> Iterator[Hit]:
    """``CREATE|ALTER POLICY ... USING (true)`` or ``WITH CHECK (1 = 1)``.

    An error for ``ALL``, ``INSERT``, ``UPDATE`` or ``DELETE`` (no ``FOR``
    means ``ALL``) granted to ``PUBLIC`` (also when ``TO`` is missing) or
    ``anon``; a warning for other roles (``authenticated`` is anyone who
    signs up) and for an ``ALTER POLICY`` whose command is not in the file;
    a note for ``FOR SELECT``. ``AS RESTRICTIVE`` policies and policies only
    for ``service_role`` are exempt.
    """
    items = _sql_model(ctx)
    if not items:
        return
    created: dict[tuple[str, tuple[str, str]], _Policy] = {}
    for st, _ in items:
        p = _policy(st)
        if p is not None and not p.alter:
            created[(p.name, p.table)] = p
    findings = []
    for st, _ in items:
        p = _policy(st)
        if p is None or p.restrictive:
            continue
        if not any(r and _always_true(st[r[0] + 1 : r[1]]) for r in (p.using, p.check)):
            continue
        base = created.get((p.name, p.table)) if p.alter else None
        if base is not None and base.restrictive:
            continue
        roles = p.roles
        command = p.command
        if p.alter:
            roles = roles if roles is not None else (base.roles if base else None)
            command = (base.command or "ALL") if base else None
        elif roles is None:
            roles = ("public",)
        command = command if command is not None or p.alter else "ALL"
        if roles is not None and set(roles) <= {"service_role"}:
            continue
        if command == "SELECT":
            severity: str | None = "note"
        elif command in ("ALL", "INSERT", "UPDATE", "DELETE") and roles is not None:
            severity = None if _OPEN_ROLES & set(roles) else "warning"
        else:
            severity = "warning"
        who = ", ".join(roles) if roles is not None else "its roles"
        findings.append(
            _Finding(
                "permissive",
                st[0].start,
                _stop(st),
                f"policy {p.name} on {'.'.join(p.table)} for {command or 'its command'} "
                f"to {who} allows every row",
                f"RLS policy lets {who} {(command or 'use').lower()} every row",
                severity,
            )
        )
    yield from _report(ctx, iter(findings))


@dataclass(frozen=True, slots=True)
class _Routine:
    alter: bool
    key: tuple[str, str]
    definer: bool
    search_path: bool
    trigger: bool
    replace: bool


def _routine(st: Sequence[_Tok]) -> _Routine | None:
    """``CREATE [OR REPLACE] FUNCTION|PROCEDURE`` or ``ALTER FUNCTION|PROCEDURE|ROUTINE``."""
    if len(st) < 3:
        return None
    if st[0].up == "CREATE":
        i = 1
        if [t.up for t in st[1:3]] == ["OR", "REPLACE"]:
            i = 3
        if i >= len(st) or st[i].up not in ("FUNCTION", "PROCEDURE"):
            return None
    elif st[0].up == "ALTER" and st[1].up in _ROUTINES:
        i = 1
    else:
        return None
    q = _qualified(st, i + 1)
    if q is None:
        return None
    pairs = list(itertools.pairwise(t.up for t in st))
    return _Routine(
        st[0].up == "ALTER",
        _key(q[0], q[1]),
        ("SECURITY", "DEFINER") in pairs,
        ("SET", "SEARCH_PATH") in pairs,
        ("RETURNS", "TRIGGER") in pairs or ("RETURNS", "EVENT_TRIGGER") in pairs,
        st[0].up == "CREATE" and i == 3,
    )


@rule(
    id="sql/security-definer-search-path",
    severity="warning",
    title="SECURITY DEFINER routine without a pinned search_path",
    rationale=(
        "A SECURITY DEFINER function runs with its owner's rights; without a fixed "
        "search_path a caller who can create objects in a schema on the path can make it run "
        "their own functions or tables instead."
    ),
    hint="Add SET search_path = '' (and qualify every name) or pg_catalog, pg_temp.",
    tags={"sql", "security", "supabase", "cwe-427", "cwe-269"},
    **_SQL_ONLY,  # type: ignore[arg-type]
)
def security_definer_search_path(ctx: FileContext) -> Iterator[Hit]:
    """``CREATE FUNCTION|PROCEDURE ... SECURITY DEFINER`` without ``SET search_path``.

    The same for ``ALTER FUNCTION ... SECURITY DEFINER``. An ``ALTER
    FUNCTION`` of the same name that sets ``search_path`` anywhere in the
    file silences it; any ``search_path`` value counts.
    """
    items = _sql_model(ctx)
    if not items:
        return
    routines = [(st, r) for st, _ in items if (r := _routine(st)) is not None]
    pinned = {r.key for _, r in routines if r.alter and r.search_path}
    findings = []
    for st, r in routines:
        if not r.definer or r.search_path or r.key in pinned:
            continue
        verb = "ALTER" if r.alter else "CREATE"
        findings.append(
            _Finding(
                "definer",
                st[0].start,
                _stop(st),
                f"{verb} FUNCTION {'.'.join(r.key)} SECURITY DEFINER without search_path",
                "SECURITY DEFINER routine without SET search_path",
            )
        )
    yield from _report(ctx, iter(findings))


def _grant(st: Sequence[_Tok]) -> tuple[set[str], int, set[str]] | None:
    """``(privileges, index of ON, grantees)`` of the ``GRANT ... ON ... TO ...`` in ``st``."""
    g = next((j for j in _top_level(st) if st[j].up in ("GRANT", "REVOKE")), None)
    if g is None or st[g].up != "GRANT":
        return None
    on = next((j for j in _top_level(st, g + 1) if st[j].up == "ON"), None)
    to = next((j for j in _top_level(st, g + 1) if st[j].up == "TO"), None)
    if on is None or to is None or to < on:
        return None
    privileges = {st[j].up for j in _top_level(st, g + 1) if j < on and st[j].is_name}
    grantees = {st[j].name for j in _top_level(st, to + 1) if st[j].is_name}
    return privileges, on, grantees


@rule(
    id="sql/grant-to-public",
    severity="warning",
    title="Write or definer access granted to everyone",
    rationale=(
        "PUBLIC is every role and anon is every visitor of a Supabase API: write privileges "
        "or EXECUTE on a SECURITY DEFINER function handed to them let anyone change data or "
        "run code with the owner's rights."
    ),
    hint=(
        "Grant writes to the roles that need them, and REVOKE EXECUTE ON FUNCTION ... FROM "
        "PUBLIC (and anon) for SECURITY DEFINER functions."
    ),
    tags={"sql", "security", "supabase", "least-privilege", "cwe-284", "cwe-732"},
    **_SQL_ONLY,  # type: ignore[arg-type]
)
def grant_to_public(ctx: FileContext) -> Iterator[Hit]:
    """Write privileges or definer EXECUTE for ``PUBLIC`` or ``anon``.

    - ``GRANT INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER ON ... TO
      PUBLIC|anon``, also in ``ALTER DEFAULT PRIVILEGES`` (``GRANT ALL`` is
      ``sql/grant-all``; ``SELECT`` is the normal Supabase read grant);
    - ``GRANT EXECUTE ON FUNCTION f TO PUBLIC|anon`` for a ``SECURITY
      DEFINER`` function the same file creates;
    - a ``SECURITY DEFINER`` function in ``public`` (not a trigger function)
      with no ``REVOKE ... ON FUNCTION f`` in the file: Postgres grants
      EXECUTE to PUBLIC by default. ``CREATE OR REPLACE`` is exempt, since
      replacing a function keeps the privileges an earlier migration set.
    """
    items = _sql_model(ctx)
    if not items:
        return
    definers: set[tuple[str, str]] = set()
    revoked: set[tuple[str, str]] = set()
    revoked_all = False
    for st, _ in items:
        r = _routine(st)
        if r is not None and r.definer and not r.alter:
            definers.add(r.key)
        is_revoke = st[0].up == "REVOKE" or (
            len(st) > 3
            and st[0].up == "ALTER"
            and st[1].up == "DEFAULT"
            and any(t.up == "REVOKE" for t in st)
        )
        if not is_revoke:
            continue
        on = next((j for j in _top_level(st) if st[j].up == "ON"), None)
        if on is None or on + 1 >= len(st):
            continue
        if st[on + 1].up in ("FUNCTIONS", "ROUTINES", "PROCEDURES") or (
            st[on + 1].up == "ALL"
            and on + 2 < len(st)
            and st[on + 2].up in ("FUNCTIONS", "ROUTINES")
        ):
            revoked_all = True
        elif st[on + 1].up in _ROUTINES:
            revoked.update(_qualified_list(st, on + 2))
    findings = []
    for st, _ in items:
        whole = (st[0].start, _stop(st))
        evidence = _evidence(st[:_EVIDENCE_TOKENS])
        grant = _grant(st) if st[0].up in ("GRANT", "ALTER") else None
        if grant is not None:
            privileges, on, grantees = grant
            open_to = sorted(grantees & _OPEN_ROLES)
            if not open_to or "ALL" in privileges:
                continue
            if privileges & _WRITE_PRIVILEGES:
                findings.append(
                    _Finding(
                        "public", *whole, evidence, f"Write privileges granted to {open_to[0]}"
                    )
                )
            elif (
                "EXECUTE" in privileges
                and on + 1 < len(st)
                and st[on + 1].up in _ROUTINES
                and definers & set(_qualified_list(st, on + 2))
            ):
                findings.append(
                    _Finding(
                        "public",
                        *whole,
                        evidence,
                        f"SECURITY DEFINER function executable by {open_to[0]}",
                    )
                )
            continue
        r = _routine(st)
        if (
            r is None
            or r.alter
            or r.replace
            or not r.definer
            or r.trigger
            or r.key[0] != "public"
            or r.key in revoked
            or revoked_all
        ):
            continue
        findings.append(
            _Finding(
                "public",
                *whole,
                f"CREATE FUNCTION {'.'.join(r.key)} SECURITY DEFINER without REVOKE EXECUTE",
                "SECURITY DEFINER function executable by PUBLIC (no REVOKE EXECUTE)",
            )
        )
    yield from _report(ctx, iter(findings))
