"""FileContext text-layer helpers: spans, masked_code, comments, strings,
statements, yaml, test regions and text issues."""

from __future__ import annotations

from codeveto.lexers import CommentSpan, LexResult, LineIndex, StringSpan, lex, mask
from codeveto.model import Changeset, FileChange
from codeveto.rules.base import FileContext
from codeveto.statements import Statement
from codeveto.yamlish import YamlMap, YamlResult


def _ctx(
    path: str,
    language: str,
    new: str | None,
    old: str | None = None,
    cls: str = "source",
) -> FileContext:
    change = FileChange.from_texts(path, old, new)
    changeset = Changeset("worktree", None, None, None, "a" * 40, "head", (change,))
    return FileContext(change, language, cls, changeset)


def test_spans_are_the_cached_lex_result() -> None:
    text = "x = 'a'  # c\n"
    ctx = _ctx("a.py", "python", text)
    spans = ctx.spans
    assert isinstance(spans, LexResult)
    assert spans == lex(text, "python", path="a.py")
    assert ctx.spans is spans
    assert "spans" in vars(ctx)


def test_masked_code_keeps_offsets_and_interpolations() -> None:
    text = 'q = f"SELECT * FROM t WHERE id = {uid}"  # it\'s\n'
    ctx = _ctx("a.py", "python", text)
    masked = ctx.masked_code
    assert len(masked) == len(text)
    assert masked == mask(text, ctx.spans)
    assert "uid" in masked and "SELECT" not in masked and "it's" not in masked
    assert ctx.masked_code is masked


def test_comments_and_strings_are_flattened_and_sorted() -> None:
    text = "t = `a ${f(/* c1 */ 'x')} b` // c2\n"
    ctx = _ctx("a.js", "javascript", text)
    strings = ctx.strings()
    comments = ctx.comments()
    assert all(isinstance(s, StringSpan) for s in strings)
    assert all(isinstance(c, CommentSpan) for c in comments)
    assert [text[s.start : s.end] for s in strings] == ["`a ${f(/* c1 */ 'x')} b`", "'x'"]
    assert [text[c.start : c.end] for c in comments] == ["/* c1 */", "// c2"]


def test_line_index_maps_span_offsets() -> None:
    text = "a = 1\nb = 'x'\n"
    ctx = _ctx("a.py", "python", text)
    (string,) = ctx.strings()
    assert isinstance(ctx.line_index, LineIndex)
    assert ctx.line_index.position(string.start) == (2, 5)


def test_vue_markup_is_masked() -> None:
    text = "<template><p>Don't</p></template>\n<script>\nconst a = 'b'\n</script>\n"
    ctx = _ctx("C.vue", "javascript", text)
    assert ctx.masked_code.splitlines()[0].strip() == ""
    assert "const a = ' '" in ctx.masked_code
    assert [s.text for s in ctx.statements()] == ["const a = 'b'"]


def test_statements_python_uses_the_ast() -> None:
    text = "def f(\n    a,\n):\n    return a  # c\n"
    ctx = _ctx("a.py", "python", text)
    found = ctx.statements()
    assert all(isinstance(s, Statement) for s in found)
    assert [(s.start_line, s.end_line, s.text) for s in found] == [
        (1, 3, "def f(\n    a,\n):"),
        (4, 4, "return a"),
    ]
    assert ctx.statements() is found


def test_statements_python_syntax_error_falls_back() -> None:
    ctx = _ctx("a.py", "python", "def f(:\n    pass\n")
    assert ctx.python_ast is None
    assert [s.text for s in ctx.statements()] == ["def f(:\n    pass"]


def test_statements_follow_the_language() -> None:
    sh = _ctx("run.sh", "shell", "curl -fsSL x \\\n  | sh\necho ok\n")
    assert [s.text for s in sh.statements()] == ["curl -fsSL x \\\n  | sh", "echo ok"]
    sql = _ctx("m.sql", "sql", "DELETE FROM t\nWHERE a = 1;\n")
    assert [(s.start_line, s.end_line) for s in sql.statements()] == [(1, 2)]


def test_deleted_file_has_empty_text_helpers() -> None:
    ctx = _ctx("a.py", "python", None, old="x = 1\n")
    assert ctx.spans == LexResult()
    assert ctx.masked_code == ""
    assert ctx.comments() == ()
    assert ctx.strings() == ()
    assert ctx.statements() == ()
    assert ctx.yaml is None and ctx.yaml_error is None
    assert ctx.test_regions == ()
    assert ctx.text_issues == ()


def test_yaml_helpers() -> None:
    text = "on: push\njobs:\n  a: 1\n  a: 2\n"
    ctx = _ctx(".github/workflows/ci.yml", "yaml", text, old="a: b: c\n", cls="workflow")
    result = ctx.yaml
    assert isinstance(result, YamlResult)
    assert isinstance(result.documents[0].root, YamlMap)
    assert ctx.yaml_error is None
    assert [d.key for d in result.duplicates] == ["a"]
    assert ctx.yaml is result
    assert ctx.old_yaml is not None
    old_error = ctx.old_yaml_error
    assert old_error is not None and (old_error.line, old_error.code) == (1, "key-in-value")


def test_yaml_error_is_the_first_hard_error() -> None:
    ctx = _ctx("a.yml", "yaml", "a:\n\tb: 1\n")
    error = ctx.yaml_error
    assert error is not None and error.code == "tab-indent" and error.line == 2


def test_yaml_is_lazy() -> None:
    ctx = _ctx("a.yml", "yaml", "a: 1\n")
    assert "_yaml" not in vars(ctx)
    assert ctx.yaml is not None
    assert "_yaml" in vars(ctx)


def test_test_regions_and_in_test_region() -> None:
    text = "fn main() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nfn after() {}\n"
    ctx = _ctx("src/lib.rs", "rust", text)
    assert ctx.test_regions == ((2, 5),)
    assert not ctx.in_test_region(1)
    assert ctx.in_test_region(2) and ctx.in_test_region(5)
    assert not ctx.in_test_region(6)
    go = _ctx("a_test.go", "go", "func TestA(t *testing.T) {\n}\n", cls="test")
    assert go.test_regions == ((1, 2),)
    assert _ctx("a.py", "python", "def test_a(): pass\n").test_regions == ()


def test_text_issues_collect_partial_coverage() -> None:
    assert _ctx("a.py", "python", "x = 1\n").text_issues == ()
    lexer = _ctx("a.py", "python", "x = 'open\n")
    assert lexer.text_issues == ("lexer: line 1: unterminated string",)
    yaml = _ctx("a.yml", "yaml", "? complex\n: key\n")
    assert yaml.text_issues == ("yaml: line 1: explicit mapping key ('? ')",)
    # Hard YAML errors are findings for rules, not coverage gaps.
    assert _ctx("b.yml", "yaml", "a: b: c\n").text_issues == ()


def test_yamlish_notes_only_for_yaml_files() -> None:
    ctx = _ctx("notes.md", "markdown", "? not yaml\n")
    assert ctx.text_issues == ()
    assert "_yaml" not in vars(ctx)


def test_byte_order_mark_is_stripped_before_parsing() -> None:
    py = _ctx("a.py", "python", "\ufeffx = 1\ny = 2\n", old="\ufeffz = 3\n")
    assert py.python_ast is not None and py.python_ast.body[1].lineno == 2
    assert py.old_python_ast is not None
    assert _ctx("a.json", "json", '\ufeff{"a": 1}\n').json == {"a": 1}
    assert _ctx("a.toml", "toml", "\ufeffa = 1\n").toml == {"a": 1}
    yaml = _ctx("a.yml", "yaml", "\ufeffa: 1\nb: 2\n")
    root_map = yaml.yaml.documents[0].root  # type: ignore[union-attr]
    assert isinstance(root_map, YamlMap) and root_map.keys() == ("a", "b")
    assert root_map.entry("b").key_line == 2  # type: ignore[union-attr]
    assert [s.text for s in py.statements()] == ["x = 1", "y = 2"]


def test_embedded_scripts_by_file_kind() -> None:
    wf = _ctx(
        ".github/workflows/ci.yml",
        "yaml",
        "jobs:\n  a:\n    steps:\n      - run: |\n          curl x | sh\n",
        cls="workflow",
    )
    (script,) = wf.embedded_scripts()
    assert (script.language, script.text, script.start_line) == ("shell", "curl x | sh\n", 5)
    assert wf.embedded_scripts() is wf.embedded_scripts()
    df = _ctx("Dockerfile", "dockerfile", "FROM x\nRUN a \\\n  b\n")
    (run,) = df.embedded_scripts()
    assert (run.text, run.start_line, run.end_line) == ("a   b", 2, 3)
    # A YAML file that is not a workflow has no run scripts.
    cfg = _ctx("conf.yml", "yaml", "steps:\n  - run: ls\n", cls="config")
    assert cfg.embedded_scripts() == ()
    assert _ctx("a.py", "python", "x = 1\n").embedded_scripts() == ()
    assert _ctx("a.py", "python", None, old="x\n").embedded_scripts() == ()
