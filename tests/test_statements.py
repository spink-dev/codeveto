from __future__ import annotations

import ast
import time

import pytest

from codeveto.lexers import lex, mask
from codeveto.statements import MAX_CHARS, MAX_LINES, Statement, split


def stmts(language: str, text: str, path: str | None = None) -> list[Statement]:
    result = lex(text, language, path=path)
    tree = None
    if language == "python":
        try:
            tree = ast.parse(text.removeprefix("\ufeff"))
        except SyntaxError:
            tree = None
    return list(split(text, language, result, mask(text, result), python_ast=tree, path=path))


def texts(language: str, text: str, path: str | None = None) -> list[tuple[int, int, str]]:
    return [(s.start_line, s.end_line, s.text) for s in stmts(language, text, path)]


# --- Python ----------------------------------------------------------------------------


def test_python_simple_and_compound_statements() -> None:
    text = (
        "import os  # c\n"  # 1
        "@decorator(\n"  # 2
        "    arg)\n"  # 3
        "def f(a,\n"  # 4
        "      b):\n"  # 5
        '    """Doc."""\n'  # 6
        "    x = [\n"  # 7
        "        1,\n"  # 8
        "    ]\n"  # 9
        "    if a: return 1\n"  # 10
        "    elif b:\n"  # 11
        "        pass\n"  # 12
        "    else:\n"  # 13
        "        y = 2; z = 3\n"  # 14
        "    for i in x:\n"  # 15
        "        continue\n"  # 16
        "    else:\n"  # 17
        "        pass\n"  # 18
        "try:\n"  # 19
        "    pass\n"  # 20
        "except (A,\n"  # 21
        "        B) as e:\n"  # 22
        "    raise\n"  # 23
        "finally:\n"  # 24
        "    done()\n"  # 25
        "match cmd:\n"  # 26
        "    case [x, y]:\n"  # 27
        "        go(x)\n"  # 28
        "    case _:\n"  # 29
        "        pass\n"  # 30
        "class C(Base):\n"  # 31
        "    pass\n"  # 32
    )
    assert texts("python", text) == [
        (1, 1, "import os"),
        (2, 5, "@decorator(\n    arg)\ndef f(a,\n      b):"),
        (6, 6, '"""Doc."""'),
        (7, 9, "x = [\n        1,\n    ]"),
        (10, 10, "if a:"),
        (10, 10, "return 1"),
        (11, 11, "elif b:"),
        (12, 12, "pass"),
        (13, 13, "else:"),
        (14, 14, "y = 2"),
        (14, 14, "z = 3"),
        (15, 15, "for i in x:"),
        (16, 16, "continue"),
        (17, 17, "else:"),
        (18, 18, "pass"),
        (19, 19, "try:"),
        (20, 20, "pass"),
        (21, 22, "except (A,\n        B) as e:"),
        (23, 23, "raise"),
        (24, 24, "finally:"),
        (25, 25, "done()"),
        (26, 26, "match cmd:"),
        (27, 27, "case [x, y]:"),
        (28, 28, "go(x)"),
        (29, 29, "case _:"),
        (30, 30, "pass"),
        (31, 31, "class C(Base):"),
        (32, 32, "pass"),
    ]


def test_python_non_ascii_columns() -> None:
    text = "é = 'ü'; ß = 1\n"
    assert texts("python", text) == [(1, 1, "é = 'ü'"), (1, 1, "ß = 1")]


def test_python_without_ast_joins_brackets_and_continuations() -> None:
    text = "def f()\n    x = call(a,\n             b)\ny = 1 + \\\n    2\ns = '''a\nb'''\n"
    assert texts("python", text) == [
        (1, 1, "def f()"),
        (2, 3, "x = call(a,\n             b)"),
        (4, 5, "y = 1 + \\\n    2"),
        (6, 7, "s = '''a\nb'''"),
    ]


def test_python_lone_cr_falls_back_to_the_lexer() -> None:
    text = "a = 1\rb = 2\n"
    assert texts("python", text) == [(1, 1, "a = 1\rb = 2")]


def test_python_deep_nesting_does_not_recurse() -> None:
    depth = 60
    lines = [" " * (4 * i) + f"if x{i}:" for i in range(depth)]
    lines.append(" " * (4 * depth) + "pass")
    found = stmts("python", "\n".join(lines) + "\n")
    assert len(found) == depth + 1


# --- C family --------------------------------------------------------------------------


def test_javascript_statements() -> None:
    text = (
        "describe('suite', () => {\n"  # 1
        "  it('works', async () => {\n"  # 2
        "    await db.query(`SELECT *\n"  # 3
        "      FROM t WHERE id = ${id}`, [\n"  # 4
        "      id]);\n"  # 5
        "  });\n"  # 6
        "});\n"  # 7
        "const cfg = {\n"  # 8
        "  debug: true,\n"  # 9
        "};\n"  # 10
        "fetch(url, {\n"  # 11
        "  method: 'POST',\n"  # 12
        "})\n"  # 13
        "promise\n"  # 14
        "  .then(x)\n"  # 15
        "  .catch(y)\n"  # 16
        "let total = a +\n"  # 17
        "  b\n"  # 18
        "i++\n"  # 19
        "const re = /ab/\n"  # 20
        "if (x) {\n"  # 21
        "} else {\n"  # 22
        "}\n"  # 23
        "return {\n"  # 24
        "  a: 1 }\n"  # 25
    )
    assert texts("javascript", text) == [
        (1, 1, "describe('suite', () => {"),
        (2, 2, "it('works', async () => {"),
        (3, 5, "await db.query(`SELECT *\n      FROM t WHERE id = ${id}`, [\n      id]);"),
        (6, 6, "});"),
        (7, 7, "});"),
        (8, 10, "const cfg = {\n  debug: true,\n};"),
        (11, 13, "fetch(url, {\n  method: 'POST',\n})"),
        (14, 16, "promise\n  .then(x)\n  .catch(y)"),
        (17, 18, "let total = a +\n  b"),
        (19, 19, "i++"),
        (20, 20, "const re = /ab/"),
        (21, 21, "if (x) {"),
        (22, 22, "} else {"),
        (23, 23, "}"),
        (24, 25, "return {\n  a: 1 }"),
    ]


def test_go_statements() -> None:
    text = (
        "func TestX(t *testing.T) {\n"
        '\tm := map[string]int{"a": 1}\n'
        "\tif err := run(\n"
        "\t\tctx,\n"
        "\t); err != nil {\n"
        '\t\tt.Fatal("x {")\n'
        "\t}\n"
        "}\n"
    )
    assert texts("go", text) == [
        (1, 1, "func TestX(t *testing.T) {"),
        (2, 2, 'm := map[string]int{"a": 1}'),
        (3, 5, "if err := run(\n\t\tctx,\n\t); err != nil {"),
        (6, 6, 't.Fatal("x {")'),
        (7, 7, "}"),
        (8, 8, "}"),
    ]


def test_rust_and_java_ignore_line_breaks() -> None:
    rust = '#[derive(Debug)]\nstruct S {\n    a: u8,\n}\nlet x = foo()\n    .bar();\nlet s = "}";\n'
    assert texts("rust", rust) == [
        (1, 2, "#[derive(Debug)]\nstruct S {"),
        (3, 3, "a: u8,"),
        (4, 4, "}"),
        (5, 6, "let x = foo()\n    .bar();"),
        (7, 7, 'let s = "}";'),
    ]
    java = '@Override\npublic void f() {\n    String s = "a"\n        + b;\n}\n'
    assert texts("java", java) == [
        (1, 2, "@Override\npublic void f() {"),
        (3, 4, 'String s = "a"\n        + b;'),
        (5, 5, "}"),
    ]


def test_comments_are_not_statements() -> None:
    text = "// only a comment\n/* block\n   comment */\nx = 1 // trailing\n"
    assert texts("javascript", text) == [(4, 4, "x = 1")]


def test_vue_statements_cover_only_scripts() -> None:
    text = "<template>\n  <p>{{ a }}</p>\n</template>\n<script>\nconst a = 1\n</script>\n"
    assert texts("javascript", text, "A.vue") == [(5, 5, "const a = 1")]


# --- Line-oriented families ----------------------------------------------------------------


def test_shell_statements() -> None:
    text = (
        "curl -fsSL https://x \\\n"
        "  | sudo sh\n"
        "a && \\\n"
        "  b\n"
        "c |\n"
        "  d\n"
        "e &&\n"
        "  f\n"
        "g &\n"
        "h\n"
        'echo "multi\n'
        'line"\n'
        "cat <<A <<'B'\n"
        "one\n"
        "A\n"
        "two\n"
        "B\n"
        "echo \\\\\n"
        "next  # comment\n"
    )
    assert texts("shell", text) == [
        (1, 2, "curl -fsSL https://x \\\n  | sudo sh"),
        (3, 4, "a && \\\n  b"),
        (5, 6, "c |\n  d"),
        (7, 8, "e &&\n  f"),
        (9, 9, "g &"),
        (10, 10, "h"),
        (11, 12, 'echo "multi\nline"'),
        (13, 17, "cat <<A <<'B'\none\nA\ntwo\nB"),
        (18, 18, "echo \\\\"),
        (19, 19, "next"),
    ]


def test_dockerfile_statements() -> None:
    text = (
        "# syntax=docker/dockerfile:1\n"
        "FROM python:3.14 AS base\n"
        "RUN apt-get update \\\n"
        "    # explain\n"
        "\n"
        "    && apt-get install -y curl\n"
        "RUN <<EOF\n"
        "set -e\n"
        "EOF\n"
        'CMD ["python", "-m", "app"]\n'
    )
    assert texts("dockerfile", text) == [
        (2, 2, "FROM python:3.14 AS base"),
        (3, 6, "RUN apt-get update \\\n    # explain\n\n    && apt-get install -y curl"),
        (7, 9, "RUN <<EOF\nset -e\nEOF"),
        (10, 10, 'CMD ["python", "-m", "app"]'),
    ]


def test_dockerfile_backtick_escape() -> None:
    text = "# escape=`\nRUN a `\n  b\nRUN c\n"
    assert texts("dockerfile", text) == [(2, 3, "RUN a `\n  b"), (4, 4, "RUN c")]


def test_yaml_statements_join_block_scalars() -> None:
    text = (
        "jobs:\n"
        "  a:\n"
        "    steps:\n"
        "      - run: |\n"
        "          echo one\n"
        "\n"
        "          echo two\n"
        "      - name: 'multi\n"
        "          line'\n"
        "      # comment\n"
        "      - uses: x # c\n"
    )
    assert texts("yaml", text) == [
        (1, 1, "jobs:"),
        (2, 2, "a:"),
        (3, 3, "steps:"),
        (4, 7, "- run: |\n          echo one\n\n          echo two"),
        (8, 9, "- name: 'multi\n          line'"),
        (11, 11, "- uses: x"),
    ]


def test_toml_statements_join_brackets() -> None:
    text = '[tool.ruff]\nignore = [\n  "E1",  # c\n  "E2",\n]\nmsg = """a\nb"""\n'
    assert texts("toml", text) == [
        (1, 1, "[tool.ruff]"),
        (2, 5, 'ignore = [\n  "E1",  # c\n  "E2",\n]'),
        (6, 7, 'msg = """a\nb"""'),
    ]


def test_sql_statements_split_on_semicolons() -> None:
    text = "-- c\nDELETE FROM t\nWHERE id = 1;\nCREATE FUNCTION f() AS $$ a; b; $$;\nSELECT ';'\n"
    assert texts("sql", text) == [
        (2, 3, "DELETE FROM t\nWHERE id = 1;"),
        (4, 4, "CREATE FUNCTION f() AS $$ a; b; $$;"),
        (5, 5, "SELECT ';'"),
    ]


def test_other_languages_are_lines() -> None:
    assert texts("markdown", "# Title\n\ntext\n") == [(1, 1, "# Title"), (3, 3, "text")]
    assert texts("json", '{\n  "a": 1\n}\n') == [(1, 1, "{"), (2, 2, '"a": 1'), (3, 3, "}")]


# --- Statement API and truncation ---------------------------------------------------------------


def test_statement_fields_and_line_of() -> None:
    text = "x = 1\nfoo(a,\n    b)\n"
    st = stmts("python", text)[1]
    assert (st.start_line, st.end_line) == (2, 3)
    assert st.text == text[st.start : st.end]
    assert st.masked == st.text
    assert st.line_starts == (0, 7)
    assert st.line_of(0) == 2
    assert st.line_of(6) == 2
    assert st.line_of(7) == 3
    assert not st.truncated


def test_masked_slice_matches_masked_text() -> None:
    text = "call('a # b', c)  # d\n"
    st = stmts("python", text)[0]
    assert st.text == "call('a # b', c)"
    assert st.masked == "call('     ', c)"


def test_long_statement_is_split_and_marked_truncated() -> None:
    body = "".join(f"    {i},\n" for i in range(150))
    text = "x = [\n" + body + "]\ny = 1\n"
    found = stmts("python", text)
    chunks = [s for s in found if s.truncated]
    assert len(chunks) == 3
    assert [c.start_line for c in chunks] == [1, 65, 129]
    assert all(c.end_line - c.start_line + 1 <= MAX_LINES for c in chunks)
    assert chunks[-1].end_line == 152
    assert found[-1].text == "y = 1" and not found[-1].truncated


def test_overlong_line_is_cut_by_characters() -> None:
    text = "x = '" + "a" * (2 * MAX_CHARS + 10) + "'\n"
    found = stmts("python", text)
    assert len(found) == 3
    assert all(s.truncated and len(s.text) <= MAX_CHARS for s in found)
    assert "".join(s.text for s in found) == text.rstrip("\n")


def test_empty_text_has_no_statements() -> None:
    assert split(None, "python", lex("", "python"), "") == ()
    assert split("", "python", lex("", "python"), "") == ()
    assert texts("python", "\n\n# c\n") == []


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("javascript", "{" * 50_000 + "}" * 50_000),
        ("javascript", "(" * 100_000),
        ("go", "}" * 100_000),
        ("go", ";" * 100_000),
        ("go", "if " + ";" * 100_000),
        ("rust", "x {" * 30_000),
        ("python", "(" * 100_000),
        ("shell", "a \\\n" * 30_000),
        ("yaml", "- a\n" * 30_000),
        ("sql", ";" * 100_000),
        ("toml", "[" * 100_000),
        ("rust", "x\n" * 50_000),
    ],
)
def test_statements_are_linear(language: str, text: str) -> None:
    started = time.perf_counter()
    stmts(language, text)
    assert time.perf_counter() - started < 5.0


def test_go_and_rust_keyword_statements_open_blocks() -> None:
    go = (
        "func f() {\n\tfor i := 0; i < n; i++ {\n\t\ta()\n\t}\n"
        "\tif v[0] {\n\t\tc()\n\t}\n\tx := T{a: 1}\n}\n"
    )
    assert texts("go", go) == [
        (1, 1, "func f() {"),
        (2, 2, "for i := 0; i < n; i++ {"),
        (3, 3, "a()"),
        (4, 4, "}"),
        (5, 5, "if v[0] {"),
        (6, 6, "c()"),
        (7, 7, "}"),
        (8, 8, "x := T{a: 1}"),
        (9, 9, "}"),
    ]
    rust = (
        "fn f() {\n    if v[0] {\n        a();\n    }\n    let s = S { a: 1 };\n"
        "    let g = |x| {\n        x\n    };\n}\n"
    )
    assert texts("rust", rust) == [
        (1, 1, "fn f() {"),
        (2, 2, "if v[0] {"),
        (3, 3, "a();"),
        (4, 4, "}"),
        (5, 5, "let s = S { a: 1 };"),
        (6, 6, "let g = |x| {"),
        (7, 7, "x"),
        (8, 8, "};"),
        (9, 9, "}"),
    ]


def test_dockerfile_trailing_pipe_does_not_continue() -> None:
    assert texts("dockerfile", "RUN a |\nRUN b\n") == [(1, 1, "RUN a |"), (2, 2, "RUN b")]


def test_python_byte_order_mark_keeps_columns() -> None:
    text = "\ufeffx = 1; y = 2\nz = 3\n"
    assert texts("python", text) == [(1, 1, "x = 1"), (1, 1, "y = 2"), (2, 2, "z = 3")]


_BIG = 300_000


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("dockerfile", "FROM x\nRUN a \\\n" + "\n" * _BIG),
        ("dockerfile", "RUN a " + "\\" * 1000 + "\n" + "\n" * _BIG),
        ("dockerfile", "RUN a \\\n" + "  # c\n" * (_BIG // 6) + "  b\n"),
        ("javascript", "a" + "\n" * _BIG + ".b\n"),
        ("javascript", "x =\n" + "\n" * _BIG + "1"),
        ("javascript", "x =\n" + "// c\n" * (_BIG // 5) + "1"),
        ("typescript", "a\n" + "/* c */\n" * (_BIG // 8) + "?.b\n"),
        ("go", "x :=\n" + "\n" * _BIG + "1\n"),
        ("kotlin", "val x =\n" + "\n" * _BIG + "1\n"),
        ("rust", "let x = 1\n" + "\n" * _BIG + ";\n"),
        ("java", "int x =\n" + "// c\n" * (_BIG // 5) + "1;\n"),
        ("shell", "a \\\n" * (_BIG // 4)),
        ("shell", "a |\n" + "\n" * _BIG + "b\n"),
        ("python", "x = (\n" + "\n" * _BIG + ")\n"),
        ("python", "x = 1 \\\n" * (_BIG // 8) + "+ 1\n"),
        ("yaml", "a: |\n" + "  x\n" * (_BIG // 4)),
        ("toml", "a = [\n" + "# c\n" * (_BIG // 4) + "]\n"),
        ("sql", "SELECT 1\n" + "-- c\n" * (_BIG // 5) + ";\n"),
    ],
)
def test_statements_stay_linear_on_blank_lines_comments_and_continuations(
    language: str, text: str
) -> None:
    started = time.perf_counter()
    stmts(language, text)
    assert time.perf_counter() - started < 5.0
