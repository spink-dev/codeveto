"""SQL pack (SPEC 6.1): destructive and risky statements.

The rules read ``.sql`` files statement by statement (``ctx.statements()``,
comments and string contents masked) and SQL held in string literals of code
files. A code string counts as SQL only when it clearly is one: it starts
with the statement keyword in upper case, holds no interpolation, and is a
whole argument of a call or an element of a list (``execute("DELETE FROM t")``,
``[..., "TRUNCATE t"]``), so a string that is concatenated, formatted or
assembled later (``"UPDATE t SET a = 1" + where``) is never judged on its
first half. Migrations use the same rules; ``drop-table`` and ``drop-column``
skip down migrations (``*.down.sql``, ``down.sql``, goose, sql-migrate and
dbmate down sections), which revert what the up migration created.

Every rule skips test files: deleting or truncating every row is how tests
reset their tables.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass

from codeveto import lexers
from codeveto.rules.base import FileContext, Hit, rule

_CODE_LANGUAGES = frozenset({"python", "javascript", "typescript", "go", "rust", "java", "kotlin"})
_LANGUAGES = _CODE_LANGUAGES | {"sql"}
_CLASSES = frozenset({"source"})

_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,127}|\"[^\"\n]{0,256}\"|`[^`\n]{0,256}`|[(),;.=*]")
_CODE_START = re.compile(r"[ \t\r\n]{0,64}(DELETE|UPDATE|DROP|TRUNCATE|GRANT|ALTER)[ \t\r\n]")
_DOWN_FILE = re.compile(r"(?:^|[._-])down\.sql\Z", re.IGNORECASE)
_SECTION = re.compile(
    r"[ \t]{0,16}--[ \t]{0,8}(?:\+goose[ \t]{1,8}(up|down)|\+migrate[ \t]{1,8}(up|down)"
    r"|migrate:(up|down))\b",
    re.IGNORECASE,
)

_EVIDENCE_TOKENS = 16
_SCAN_LIMIT = 256
"""Characters looked at around a code string for its call context."""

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


@dataclass(frozen=True, slots=True)
class _Finding:
    kind: str
    start: int
    end: int
    evidence: str
    message: str


def _tokens(masked: str, base: int) -> list[_Tok]:
    return [
        _Tok(m.group().upper(), m.group(), base + m.start(), base + m.end())
        for m in _TOKEN.finditer(masked)
    ]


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


def _evidence(tokens: list[_Tok]) -> str:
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
    }
)


def _ups(st: list[_Tok]) -> set[str]:
    return {t.up for t in st}


def _table_ref(tokens: list[_Tok], i: int) -> int | None:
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


def _delete_all(st: list[_Tok]) -> bool:
    """``DELETE FROM t [alias] [RETURNING ...]``: no WHERE, LIMIT, USING or JOIN."""
    i = 1
    while i < len(st) and st[i].up in _DELETE_MODIFIERS:
        i += 1
    if i >= len(st) or st[i].up != "FROM":
        return False
    i += 1
    if i < len(st) and st[i].up == "ONLY":
        i += 1
    after = _table_ref(st, i)
    if after is None:
        return False
    return after == len(st) or st[after].up == "RETURNING"


def _update_all(st: list[_Tok], code: bool) -> bool:
    """``UPDATE t [alias] SET ...`` with no WHERE, LIMIT or JOIN anywhere."""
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
        return False
    rest = st[after + 1 :]
    if any(t.up in ("WHERE", "LIMIT", "JOIN") for t in rest):
        return False
    return not code or any(t.up == "=" for t in rest)


def _names_after(st: list[_Tok], i: int) -> list[str]:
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


def _created_table(st: list[_Tok]) -> str | None:
    """The table a ``CREATE [TEMP] TABLE [IF NOT EXISTS] name`` statement creates."""
    if not st or st[0].up != "CREATE":
        return None
    i = 1
    while i < len(st) and st[i].up in ("OR", "REPLACE", "TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL"):
        i += 1
    if i >= len(st) or st[i].up != "TABLE":
        return None
    i += 1
    if [t.up for t in st[i : i + 3]] == ["IF", "NOT", "EXISTS"]:
        i += 3
    names = _names_after(st, i)
    return names[0] if names else None


def _dropped_tables(st: list[_Tok]) -> list[str] | None:
    if len(st) < 2 or st[0].up != "DROP" or st[1].up != "TABLE":
        return None
    i = 2
    if [t.up for t in st[i : i + 2]] == ["IF", "EXISTS"]:
        i += 2
    return _names_after(st, i)


def _clauses(st: list[_Tok], i: int) -> Iterator[list[_Tok]]:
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


def _alter_target(st: list[_Tok]) -> tuple[str, int] | None:
    """``(table, index of the first clause)`` of an ``ALTER TABLE`` statement."""
    if len(st) < 3 or st[0].up != "ALTER" or st[1].up != "TABLE":
        return None
    i = 2
    if [t.up for t in st[i : i + 2]] == ["IF", "EXISTS"]:
        i += 2
    if i < len(st) and st[i].up == "ONLY":
        i += 1
    if i >= len(st) or not st[i].is_name:
        return None
    names = _names_after(st, i)
    i += 1
    while i + 1 < len(st) and st[i].up == "." and st[i + 1].is_name:
        i += 2
    if i < len(st) and st[i].up == "*":
        i += 1
    return (names[0] if names else ""), i


def _analyse(
    st: list[_Tok], *, code: bool, down: bool, created: frozenset[str]
) -> Iterator[_Finding]:
    head = st[0].up
    whole = (st[0].start, st.stop if isinstance(st, _Stmt) else st[-1].end)
    if head == "DELETE" and _delete_all(st):
        yield _Finding("delete", *whole, _evidence(st[:_EVIDENCE_TOKENS]), "DELETE without WHERE")
    elif head == "UPDATE" and _update_all(st, code):
        yield _Finding("update", *whole, _evidence(st[:_EVIDENCE_TOKENS]), "UPDATE without WHERE")
    elif head == "TRUNCATE" and len(st) > 1:
        yield _Finding("truncate", *whole, _evidence(st[:_EVIDENCE_TOKENS]), "TRUNCATE")
    elif head == "GRANT" and len(st) > 1 and st[1].up == "ALL" and {"ON", "TO"} <= _ups(st):
        yield _Finding("grant", *whole, _evidence(st[:_EVIDENCE_TOKENS]), "GRANT ALL")
    elif head == "DROP":
        names = _dropped_tables(st)
        if names and not down and not all(n in created for n in names):
            yield _Finding("drop-table", *whole, _evidence(st[:_EVIDENCE_TOKENS]), "DROP TABLE")
    elif head == "ALTER":
        target = _alter_target(st)
        if target is None:
            return
        table, first = target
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
    """Is the whole file a down migration, and the line ranges of down sections."""
    name = ctx.path.rsplit("/", 1)[-1]
    if _DOWN_FILE.search(name):
        return True, []
    ranges: list[tuple[int, int]] = []
    start: int | None = None
    for number, line in enumerate(ctx.lines, start=1):
        m = _SECTION.match(line)
        if m is None:
            continue
        direction = (m.group(1) or m.group(2) or m.group(3)).lower()
        if direction == "down" and start is None:
            start = number
        elif direction == "up" and start is not None:
            ranges.append((start, number - 1))
            start = None
    if start is not None:
        ranges.append((start, len(ctx.lines)))
    return False, ranges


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


def _code_statements(ctx: FileContext) -> Iterator[list[_Tok]]:
    """Statements of the clear SQL string literals of a code file."""
    text = ctx.new_text or ""
    masked = ctx.masked_code
    for span in ctx.strings():
        if span.interpolations or span.kind not in ("plain", "raw", "template"):
            continue
        content = text[span.content_start : span.content_end]
        if span.kind != "raw":
            # Same-length stand-ins for escaped line breaks, so a "--" comment
            # inside the literal ends where the SQL line does.
            content = content.replace("\\n", " \n").replace("\\r", "  ").replace("\\t", "  ")
        if not _CODE_START.match(content) or not _call_argument(masked, span.start, span.end):
            continue
        result = lexers.lex(content, "sql")
        if result.partial:
            continue
        yield from _split(_tokens(lexers.mask(content, result), span.content_start))


def _findings(ctx: FileContext, kinds: frozenset[str]) -> Iterator[_Finding]:
    if ctx.new_text is None or (not ctx.added_lines and not ctx.deletion_points):
        return
    if ctx.language == "sql":
        whole_down, sections = _down_lines(ctx)
        index = ctx.line_index
        items = []
        for st in _sql_file_statements(ctx):
            line = index.line_of(st[0].start)
            items.append((st, whole_down or any(a <= line <= b for a, b in sections)))
        # Tables the up direction creates; a down section's CREATE restores, not rebuilds.
        created = frozenset(
            n for st, down in items if not down and (n := _created_table(st)) is not None
        )
        for st, down in items:
            for finding in _analyse(st, code=False, down=down, created=created):
                if finding.kind in kinds:
                    yield finding
        return
    statements = list(_code_statements(ctx))
    created = frozenset(n for st in statements if (n := _created_table(st)) is not None)
    for st in statements:
        for finding in _analyse(st, code=True, down=False, created=created):
            if finding.kind in kinds:
                yield finding


def _hits(ctx: FileContext, kind: str) -> Iterator[Hit]:
    index = ctx.line_index
    for finding in _findings(ctx, frozenset({kind})):
        line, column = index.position(finding.start)
        end_line = index.line_of(max(finding.end - 1, finding.start))
        yield Hit(
            line,
            end_line=end_line if end_line > line else None,
            column=column,
            message=finding.message,
            evidence=finding.evidence,
        )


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

    Any ``WHERE`` (also after comments or on another line of the statement),
    ``LIMIT``, ``USING``, ``JOIN`` or other clause keeps it silent, as do
    multi-table and CTE forms.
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
    """``UPDATE t SET ...`` with no ``WHERE``, ``LIMIT`` or ``JOIN`` in the statement.

    ``UPDATE ... FROM`` without a WHERE (a cross join) is reported; MySQL
    multi-table updates (``UPDATE a, b SET``) and ``ON CONFLICT DO UPDATE``
    are not.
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
    """``DROP TABLE``, except in down migrations and for tables the same file creates.

    ``DROP TABLE IF EXISTS t; CREATE TABLE t (...)`` rebuilds a table and is
    silent; ``DROP TEMPORARY TABLE`` is not a ``DROP TABLE``.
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
    empty).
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
    """``GRANT ALL [PRIVILEGES] ON ...``."""
    return _hits(ctx, "grant")
