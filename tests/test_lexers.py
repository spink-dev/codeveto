from __future__ import annotations

import json
import os
import random
import time
from pathlib import Path

import pytest

from codeveto.lexers import (
    MAX_DEPTH,
    CommentSpan,
    Interp,
    LexResult,
    LineIndex,
    StringSpan,
    code_only,
    docker_escape,
    family,
    flatten,
    lex,
    mask,
    position,
    script_blocks,
)

GOLDEN = Path(__file__).parent / "data" / "lexers"


def strs(language: str, text: str, path: str | None = None) -> list[tuple[str, str]]:
    """Every string span as (kind, source text), nested ones included."""
    found, _ = flatten(lex(text, language, path=path))
    return [(s.kind, text[s.start : s.end]) for s in found]


def comms(language: str, text: str, path: str | None = None) -> list[tuple[str, str]]:
    _, found = flatten(lex(text, language, path=path))
    return [(c.kind, text[c.start : c.end]) for c in found]


def interps(language: str, text: str, path: str | None = None) -> list[str]:
    found, _ = flatten(lex(text, language, path=path))
    return [text[i.start : i.end] for s in found for i in s.interpolations]


def masked(language: str, text: str, path: str | None = None) -> str:
    return mask(text, lex(text, language, path=path))


def partial(language: str, text: str, path: str | None = None) -> LexResult:
    result = lex(text, language, path=path)
    assert result.partial, result
    assert result.issues
    return result


def clean(language: str, text: str, path: str | None = None) -> LexResult:
    result = lex(text, language, path=path)
    assert not result.partial, result.issues
    return result


# --- Positions ---------------------------------------------------------------------


def test_line_index_uses_git_numbering() -> None:
    text = "ab\r\ncd\n\nef"
    index = LineIndex(text)
    assert index.line_count == 4
    assert index.position(0) == (1, 1)
    assert index.position(2) == (1, 3)  # the CR belongs to line 1
    assert index.position(3) == (1, 4)  # so does the LF
    assert index.position(4) == (2, 1)
    assert index.position(7) == (3, 1)
    assert index.position(8) == (4, 1)
    assert index.position(10) == (4, 3)  # end of text
    assert index.offset(2, 2) == 5
    assert index.line_start(4) == 8


def test_line_index_trailing_newline_adds_no_line() -> None:
    assert LineIndex("a\n").line_count == 1
    assert LineIndex("a\nb").line_count == 2
    assert LineIndex("").line_count == 0
    assert LineIndex("a\n").position(2) == (1, 3)


def test_position_helper() -> None:
    assert position("x\ny = 'a'", 6) == (2, 5)


def test_lone_cr_does_not_start_a_line() -> None:
    assert LineIndex("a\rb\nc").position(2) == (1, 3)


# --- Python ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "kind"),
    [
        ("", "plain"),
        ("u", "plain"),
        ("U", "plain"),
        ("b", "plain"),
        ("B", "plain"),
        ("r", "raw"),
        ("R", "raw"),
        ("br", "raw"),
        ("Br", "raw"),
        ("bR", "raw"),
        ("BR", "raw"),
        ("rb", "raw"),
        ("Rb", "raw"),
        ("rB", "raw"),
        ("RB", "raw"),
        ("f", "fstring"),
        ("F", "fstring"),
        ("fr", "fstring"),
        ("Fr", "fstring"),
        ("fR", "fstring"),
        ("FR", "fstring"),
        ("rf", "fstring"),
        ("rF", "fstring"),
        ("Rf", "fstring"),
        ("RF", "fstring"),
        ("t", "tstring"),
        ("T", "tstring"),
        ("tr", "tstring"),
        ("Tr", "tstring"),
        ("tR", "tstring"),
        ("TR", "tstring"),
        ("rt", "tstring"),
        ("rT", "tstring"),
        ("Rt", "tstring"),
        ("RT", "tstring"),
    ],
)
@pytest.mark.parametrize("quote", ["'", '"', "'''", '"""'])
def test_python_prefixes(prefix: str, kind: str, quote: str) -> None:
    literal = f"{prefix}{quote}x{quote}"
    assert strs("python", f"v = {literal}\n") == [(kind, literal)]


@pytest.mark.parametrize("word", ["bar", "xr", "print", "ub", "bf", "fb", "_r", "r1", "ff"])
def test_python_identifier_before_quote_is_not_a_prefix(word: str) -> None:
    assert strs("python", f"{word}'x'\n") == [("plain", "'x'")]


def test_python_strings_and_comments_hide_each_other() -> None:
    text = 'a = \'# not a comment\'  # it\'s a comment "q"\nb = "x" # c\n'
    assert strs("python", text) == [("plain", "'# not a comment'"), ("plain", '"x"')]
    assert comms("python", text) == [("line", '# it\'s a comment "q"'), ("line", "# c")]


def test_python_escapes() -> None:
    text = "a = 'it\\'s' + \"q\\\"\" + '\\\\'\nb = 1\n"
    assert strs("python", text) == [
        ("plain", "'it\\'s'"),
        ("plain", '"q\\""'),
        ("plain", "'\\\\'"),
    ]


def test_python_raw_string_still_skips_an_escaped_quote() -> None:
    assert strs("python", 'r"\\"" + "x"\n') == [("raw", 'r"\\""'), ("plain", '"x"')]


def test_python_backslash_newline_continues_a_single_quoted_string() -> None:
    clean("python", "a = 'ab\\\ncd'\n")
    assert strs("python", "a = 'ab\\\ncd'\n") == [("plain", "'ab\\\ncd'")]


def test_python_triple_quoted_spans_lines_and_holds_quotes() -> None:
    text = "doc = '''it's \"q\" ''\n# not a comment\n'''\nx = 1 # c\n"
    assert strs("python", text) == [("plain", "'''it's \"q\" ''\n# not a comment\n'''")]
    assert comms("python", text) == [("line", "# c")]


def test_python_line_continuation_in_code() -> None:
    text = "x = 1 + \\\n    2  # c\n"
    clean("python", text)
    assert comms("python", text) == [("line", "# c")]


def test_python_fstring_fields_conversion_and_spec() -> None:
    text = 'f"a{b!r:>{width}} {c=} {d:{e}.{f}f} {{lit}} {g!s}"\n'
    assert interps("python", text) == ["b", "width", "c=", "d", "e", "f", "g"]
    out = masked("python", text)
    assert out == 'f"  b     width    c=   d  e   f             g   "\n'
    assert len(out) == len(text)


def test_python_fstring_same_quote_reuse_and_nesting() -> None:
    text = 'f"{x[\'k\']} {f\'{y}\'} {f"{z + "w"}"}"\n'
    clean("python", text)
    kinds = strs("python", text)
    assert kinds[0][0] == "fstring" and kinds[0][1] == text.rstrip("\n")
    assert ("plain", "'k'") in kinds
    assert ("fstring", "f'{y}'") in kinds
    assert ("plain", '"w"') in kinds


def test_python_deeply_nested_fstrings() -> None:
    text = "f\"{f'{f\"{f'{x}'}\"}'}\"\n"
    clean("python", text)
    assert [k for k, _ in strs("python", text)] == ["fstring"] * 4
    assert masked("python", text) == "f\" f' f\" f' x ' \" ' \"\n"


def test_python_fstring_with_dict_slices_and_lambda_in_brackets() -> None:
    text = 'f"{d[1:2]} {(lambda q: q)(1)} {a != b} {x:%H:%M}"\n'
    assert interps("python", text) == ["d[1:2]", "(lambda q: q)(1)", "a != b", "x"]


def test_python_fstring_quote_as_fill_character_in_spec() -> None:
    text = "f'{x:\"^10}' + 'y'\n"
    clean("python", text)
    assert strs("python", text) == [("fstring", "f'{x:\"^10}'"), ("plain", "'y'")]


def test_python_fstring_named_unicode_escape_is_not_a_field() -> None:
    text = 'f"\\N{EM DASH} {x}" + rf"\\N{y}"\n'
    assert interps("python", text) == ["x", "y"]


def test_python_multiline_fstring_field_with_comment() -> None:
    text = 'f"""{\n    x  # note\n}"""\n'
    clean("python", text)
    assert comms("python", text) == [("line", "# note")]


def test_python_tstring() -> None:
    text = 't"hello {name!r}"\n'
    assert strs("python", text) == [("tstring", 't"hello {name!r}"')]
    assert interps("python", text) == ["name"]


def test_python_unterminated_single_quote_ends_at_the_line() -> None:
    result = partial("python", "a = 'abc\nb = '# x'\n")
    assert "line 1" in result.issues[0]
    assert strs("python", "a = 'abc\nb = '# x'\n") == [("plain", "'abc"), ("plain", "'# x'")]


def test_python_unterminated_triple_quote_runs_to_the_end() -> None:
    text = 'x = 1\ns = """abc\n# c\n'
    result = partial("python", text)
    assert result.issues == ("line 2: unterminated string",)
    assert strs("python", text) == [("plain", '"""abc\n# c\n')]


def test_python_unterminated_fstring_field_is_partial() -> None:
    partial("python", 'f"{x"\n')
    partial("python", 'f"""{x\n')


def test_python_crlf() -> None:
    text = "a = 'x'  # c\r\nb = 'y\r\n"
    result = partial("python", text)
    assert comms("python", text) == [("line", "# c")]
    assert strs("python", text) == [("plain", "'x'"), ("plain", "'y")]
    assert result.issues == ("line 2: unterminated string",)


@pytest.mark.parametrize(
    "first",
    [
        "# coding: unicode_escape",
        "# -*- coding: utf-7 -*-",
        "# coding=raw_unicode_escape",
        "# vim: set fileencoding=utf-16 :",
        "# coding: no-such-codec",
    ],
)
def test_python_unsafe_encoding_cookie_is_partial(first: str) -> None:
    result = partial("python", first + "\nx = 1 # \\nprint('hidden')\n")
    assert result.issues[0].startswith("line 1: encoding cookie")


def test_python_cookie_on_line_two_after_a_comment() -> None:
    assert (
        partial("python", "#!/usr/bin/env python\n# coding: utf-7\n")
        .issues[0]
        .startswith("line 2:")
    )
    # Not after a code line: Python ignores it, and so does the lexer.
    clean("python", "x = 1\n# coding: utf-7\n")
    clean("python", "\n\n# coding: utf-7\n")


@pytest.mark.parametrize(
    "name",
    [
        "utf-8",
        "UTF-8",
        "utf8",
        "utf_8",
        "utf-8-sig",
        "latin-1",
        "latin1",
        "iso-8859-1",
        "iso8859-1",
        "ISO_8859_1",
        "ascii",
        "us-ascii",
        "cp1252",
        "windows-1252",
    ],
)
def test_python_ascii_compatible_cookies_are_fine(name: str) -> None:
    clean("python", f"# -*- coding: {name} -*-\nx = 'a'\n")


@pytest.mark.parametrize(
    ("language", "text", "kind"),
    [
        ("python", "\ufeffr'x' # c\n", "raw"),
        ("shell", "\ufeff# comment\necho 'x'\n", "raw"),
        ("yaml", "\ufeff# comment\na: 'x'\n", "raw"),
        ("text", "\ufeff# comment\nflask==1\n", None),
        ("dockerfile", "\ufeff# syntax=x\nRUN echo 'x'\n", "raw"),
        ("javascript", "\ufeff/'x'/.test(s)\n", "regex"),
        ("toml", "\ufeff# c\na = 'x'\n", "raw"),
    ],
)
def test_leading_byte_order_mark_is_whitespace(language: str, text: str, kind: str | None) -> None:
    path = "requirements.txt" if language == "text" else None
    result = clean(language, text, path)
    found, comments = flatten(result)
    if kind is not None:
        assert found[0].kind == kind
    if text.startswith("\ufeff#"):
        assert comments[0].start == 1
    assert LineIndex(text).position(1) == (1, 2)


# --- JavaScript and TypeScript ---------------------------------------------------------


def test_js_regex_versus_division() -> None:
    text = "const r = /a'b\\/c[/]/gi; const d = a / b / c; x = (y) / 2; z = [1] / 3;\n"
    clean("javascript", text)
    assert strs("javascript", text) == [("regex", "/a'b\\/c[/]/gi")]
    (span,) = flatten(lex(text, "javascript"))[0]
    assert text[span.content_start : span.content_end] == "a'b\\/c[/]"
    assert masked("javascript", text).startswith("const r = /         /gi;")


@pytest.mark.parametrize(
    "before",
    ["return", "typeof", "(", ",", "=", ":", "[", "!", "&&", "||", "?", "{", "}", ";", "+"],
)
def test_js_regex_allowed_after(before: str) -> None:
    text = f"{before} /'/.test(s)\n"
    clean("javascript", text)
    assert strs("javascript", text) == [("regex", "/'/")]


@pytest.mark.parametrize("before", ["a", "1", ")", "]", "x++", "this.n"])
def test_js_division_after_values(before: str) -> None:
    text = f"q = {before} / 2; s = 'a/b'\n"
    clean("javascript", text)
    assert strs("javascript", text) == [("plain", "'a/b'")]


def test_js_regex_after_a_comment_keeps_the_previous_token() -> None:
    text = "x = /* c */ /'/; y = a /* c */ / 2; z = 'q'\n"
    clean("javascript", text)
    assert strs("javascript", text) == [("regex", "/'/"), ("plain", "'q'")]


@pytest.mark.parametrize("head", ["if", "while", "for", "with"])
def test_js_regex_after_a_control_header(head: str) -> None:
    text = f'{head} (a) /"/.test(s) && eval(x) || /"/.test(t)\n'
    clean("javascript", text)
    assert strs("javascript", text) == [("regex", '/"/'), ("regex", '/"/')]
    assert "eval(x)" in masked("javascript", text)


def test_js_division_after_a_call_or_grouping_paren() -> None:
    text = "x = f(a) / 2 / 'q'; y = (a) / b; if (f(x) / 2) {}\n"
    clean("javascript", text)
    assert strs("javascript", text) == [("plain", "'q'")]


def test_js_regex_with_brackets_does_not_change_statements() -> None:
    from codeveto.statements import split

    text = (
        "const re = /[(]/;\nfoo(a,\n  b);\nbar();\n"
        "const r2 = /\\{/;\nfunction f() {\n  eval(x);\n}\n"
    )
    result = lex(text, "javascript")
    found = [s.text for s in split(text, "javascript", result, mask(text, result))]
    assert found == [
        "const re = /[(]/;",
        "foo(a,\n  b);",
        "bar();",
        "const r2 = /\\{/;",
        "function f() {",
        "eval(x);",
        "}",
    ]


def test_js_strings_with_comment_markers_and_comments_with_quotes() -> None:
    text = "a = 'http://x' // it's\nb = \"/* no */\" /* don't \" */\n"
    assert strs("javascript", text) == [("plain", "'http://x'"), ("plain", '"/* no */"')]
    assert comms("javascript", text) == [("line", "// it's"), ("block", "/* don't \" */")]


def test_js_doc_comment() -> None:
    assert comms("javascript", "/** d */ /**/ /* b */\n") == [
        ("doc", "/** d */"),
        ("block", "/**/"),
        ("block", "/* b */"),
    ]


def test_js_template_nesting() -> None:
    text = "t = `a${b + `c${d}e`}f${ {x: '}'}.x }`\n"
    clean("javascript", text)
    assert [k for k, _ in strs("javascript", text)] == ["template", "template", "plain"]
    assert interps("javascript", text) == ["b + `c${d}e`", " {x: '}'}.x ", "d"]
    # Interpolation code stays visible; its "${" and "}" are string content.
    assert masked("javascript", text) == "t = `   b + `   d  `     {x: ' '}.x  `\n"


def test_js_template_multiline_and_escapes() -> None:
    text = "t = `line\n\\` ${a} \\${b}`\n"
    clean("javascript", text)
    assert interps("javascript", text) == ["a"]


def test_js_unterminated_string_and_template() -> None:
    result = partial("javascript", "a = 'abc\nb = 1\n")
    assert result.issues == ("line 1: unterminated string",)
    partial("javascript", "t = `abc ${x\n")


def test_jsx_text_apostrophes_are_not_strings() -> None:
    text = (
        "const C = () => (\n"
        "  <div className=\"a\" title='b' data={x > 1 ? 'y' : \"z\"}>\n"
        "    Don't stop // not a comment\n"
        "    {/* real comment */}\n"
        "    <Item key={i} {...props} />\n"
        "    <>it's a fragment</>\n"
        "  </div>\n"
        ");\nconst s = 'after';\n"
    )
    clean("javascript", text, "c.jsx")
    assert strs("javascript", text, "c.jsx") == [
        ("plain", '"a"'),
        ("plain", "'b'"),
        ("plain", "'y'"),
        ("plain", '"z"'),
        ("plain", "'after'"),
    ]
    assert comms("javascript", text, "c.jsx") == [("block", "/* real comment */")]


def test_jsx_in_tsx_and_comparison_in_ts() -> None:
    text = "const a = <p>it's</p>; const b = 'q';\n"
    assert strs("typescript", text, "a.tsx") == [("plain", "'q'")]
    ts = "const f = <T,>(x: T) => x; if (a < b && c > d) { s = 'it' }\n"
    clean("typescript", ts, "a.ts")
    assert strs("typescript", ts, "a.ts") == [("plain", "'it'")]


def test_tsx_generic_arrow_is_not_jsx() -> None:
    text = "const f = <T extends object>(x: T) => x; const s = 'q';\n"
    clean("typescript", text, "a.tsx")
    assert strs("typescript", text, "a.tsx") == [("plain", "'q'")]


def test_jsx_comparison_after_value_is_not_jsx() -> None:
    text = "if (a <b) { s = 'it' }\n"
    assert strs("javascript", text, "a.jsx") == [("plain", "'it'")]


def test_unterminated_jsx_is_partial() -> None:
    partial("javascript", "x = <div>open\n", "a.jsx")


# --- Go, Rust, Java, Kotlin ------------------------------------------------------------


def test_go_strings_raw_and_runes() -> None:
    text = "s := `a\n\"b\" // no` + \"c\\\"\" + string('\\'') + string('x') // c\n"
    clean("go", text)
    assert strs("go", text) == [
        ("raw", '`a\n"b" // no`'),
        ("plain", '"c\\""'),
        ("char", "'\\''"),
        ("char", "'x'"),
    ]
    assert comms("go", text) == [("line", "// c")]


def test_go_comments_are_not_nested_or_doc() -> None:
    assert comms("go", "/* a /* b */ x := 1 /** d */\n") == [
        ("block", "/* a /* b */"),
        ("block", "/** d */"),
    ]


def test_rust_raw_strings_with_any_hash_count() -> None:
    text = 'a = r"x\\"; b = r#"say "hi""#; c = r##"a"#b"##; d = br#"x"#; e = cr"y";\n'
    clean("rust", text)
    assert strs("rust", text) == [
        ("raw", 'r"x\\"'),
        ("raw", 'r#"say "hi""#'),
        ("raw", 'r##"a"#b"##'),
        ("raw", 'br#"x"#'),
        ("raw", 'cr"y"'),
    ]


def test_rust_byte_and_c_strings_span_lines() -> None:
    text = 'let a = b"x\\"y";\nlet b = c"z";\nlet s = "multi\nline";\n'
    clean("rust", text)
    assert strs("rust", text) == [
        ("plain", 'b"x\\"y"'),
        ("plain", 'c"z"'),
        ("plain", '"multi\nline"'),
    ]


def test_rust_lifetimes_versus_char_literals() -> None:
    text = (
        "fn f<'a, 'b>(x: &'a str) -> char { 'outer: loop { break 'outer; } "
        "let c = 'x'; let n = '\\n'; let u = '\\u{1F600}'; let q = '\\''; b'z' }\n"
    )
    clean("rust", text)
    assert strs("rust", text) == [
        ("char", "'x'"),
        ("char", "'\\n'"),
        ("char", "'\\u{1F600}'"),
        ("char", "'\\''"),
        ("char", "b'z'"),
    ]


def test_rust_raw_identifier_is_code() -> None:
    assert strs("rust", 'let r#type = 1; let s = "q";\n') == [("plain", '"q"')]


def test_rust_nested_and_doc_comments() -> None:
    text = (
        "/* a /* b */ c */ x\n/// outer doc\n//! inner doc\n//// plain\n"
        "/** block doc */ /*! inner */ /*** plain */\n"
    )
    clean("rust", text)
    assert comms("rust", text) == [
        ("block", "/* a /* b */ c */"),
        ("doc", "/// outer doc"),
        ("doc", "//! inner doc"),
        ("line", "//// plain"),
        ("doc", "/** block doc */"),
        ("doc", "/*! inner */"),
        ("block", "/*** plain */"),
    ]


def test_rust_unterminated_nested_comment() -> None:
    result = partial("rust", "/* a /* b */\nfn main() {}\n")
    assert result.issues == ("line 1: unterminated block comment",)


def test_java_text_block_and_chars() -> None:
    text = 'String s = """\n    He said "hi" \\""" // no\n    """; char c = \'"\'; // yes\n'
    clean("java", text)
    assert strs("java", text) == [
        ("plain", '"""\n    He said "hi" \\""" // no\n    """'),
        ("char", "'\"'"),
    ]
    assert comms("java", text) == [("line", "// yes")]


def test_kotlin_templates_and_raw_strings() -> None:
    text = 'val s = "a $name ${x + "}"} \\$no" + """raw $y ${z} "q" """" + \'c\'\n'
    clean("kotlin", text)
    assert strs("kotlin", text) == [
        ("plain", '"a $name ${x + "}"} \\$no"'),
        ("plain", '"}"'),
        ("raw", '"""raw $y ${z} "q" """"'),
        ("char", "'c'"),
    ]
    assert interps("kotlin", text) == ["name", 'x + "}"', "y", "z"]


def test_kotlin_multi_dollar_strings() -> None:
    text = 'val s = $$"""$$x $y $${z} $$$w"""; val t = "q $a"\n'
    clean("kotlin", text)
    assert strs("kotlin", text)[0] == ("raw", '$$"""$$x $y $${z} $$$w"""')
    assert interps("kotlin", text) == ["x", "z", "w", "a"]
    single = 'val s = $$"$$x $y"\n'
    assert interps("kotlin", single) == ["x"]


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("java", "// \\u000a Runtime.exec(cmd);\n"),
        ("java", 'String s = "a\\u0022; exec(cmd); \\u0022";\n'),
        ("java", "/* \\u002a/ exec(cmd); /* */\n"),
        ("java", "int \\u0061 = 1;\n"),
        ("java", "char c = '\\uuuu005c';\n"),
        ("kotlin", "// \\u000d run()\n"),
        ("kotlin", "val \\u0061 = 1\n"),
    ],
)
def test_java_kotlin_unicode_escapes_are_partial(language: str, text: str) -> None:
    result = partial(language, text)
    assert "escape the compiler decodes before lexing" in result.issues[0]


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("java", 'String s = "caf\\u00e9"; // \\u00e9\n'),
        ("java", 'String s = "\\\\u000a";\n'),
        ("kotlin", 'val s = "\\u00e9"\n'),
    ],
)
def test_harmless_unicode_escapes_are_fine(language: str, text: str) -> None:
    clean(language, text)


def test_kotlin_nested_comments() -> None:
    assert comms("kotlin", "/* a /* b */ c */ /** d */\n") == [
        ("block", "/* a /* b */ c */"),
        ("doc", "/** d */"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "fun `it's an {enigma} '{0}'`() {}\n",
        'fun `say "hi" {here}`() {}\n',
        "val x = `don't`.length\n",
    ],
)
def test_kotlin_backtick_names_are_code(text: str) -> None:
    clean("kotlin", text)
    assert strs("kotlin", text) == []
    assert masked("kotlin", text) == text


@pytest.mark.parametrize("language", ["kotlin", "scala", "swift"])
def test_backtick_names_before_char_and_string(language: str) -> None:
    char = "'c'" if language != "swift" else '"c"'
    text = f'val `it\'s "q"` = {char}; val t = "s"\n'
    clean(language, text)
    kinds = [src for _, src in strs(language, text)]
    assert kinds == [char, '"s"']


def test_kotlin_unclosed_backtick_keeps_char_literal() -> None:
    text = "val a = `open 'c'\nval b = 'd'\n"
    clean("kotlin", text)
    assert strs("kotlin", text) == [("char", "'c'"), ("char", "'d'")]


# --- Shell and Dockerfile ---------------------------------------------------------------


def test_shell_quotes_and_word_start_comments() -> None:
    text = "echo 'it''s' \"a $b ${c:-\"d\"} $(e \"f\") `g` $1 $@\" $'x\\'y' a#b ${#arr} $# # c\n"
    clean("shell", text)
    assert strs("shell", text) == [
        ("raw", "'it'"),
        ("raw", "'s'"),
        ("plain", '"a $b ${c:-"d"} $(e "f") `g` $1 $@"'),
        ("plain", '"d"'),
        ("plain", '"f"'),
        ("plain", "$'x\\'y'"),
    ]
    assert interps("shell", text) == ["b", 'c:-"d"', 'e "f"', "g", "1", "@"]
    assert comms("shell", text) == [("line", "# c")]


def test_shell_escaped_quote_and_hash() -> None:
    text = "echo \\' \\\" \\# x # real\n"
    clean("shell", text)
    assert strs("shell", text) == []
    assert comms("shell", text) == [("line", "# real")]


def test_shell_command_substitution_with_comment_and_case() -> None:
    text = 'x=$(echo a # c\n)\ny="$(printf "%s" "$(date)")"\n'
    clean("shell", text)
    assert comms("shell", text) == [("line", "# c")]
    assert interps("shell", text) == ['printf "%s" "$(date)"', "date"]


def test_shell_arithmetic_is_not_a_heredoc() -> None:
    text = "echo $(( 1 << 2 )); (( x <<= 1 )); s='q'\n"
    clean("shell", text)
    assert strs("shell", text) == [("raw", "'q'")]


def test_shell_heredocs() -> None:
    text = (
        "cat <<EOF <<-'END' <<\"Q\" | grep x # c\n"
        "body $HOME $(date) 'not a string' # not a comment\n"
        "EOF\n"
        "\t\tliteral $x\n"
        "\tEND\n"
        "quoted \\$y\n"
        "Q\n"
        "echo 'after'\n"
        "cat <<< 'here string'\n"
    )
    clean("shell", text)
    assert strs("shell", text) == [
        ("heredoc", "body $HOME $(date) 'not a string' # not a comment\nEOF"),
        ("heredoc", "\t\tliteral $x\n\tEND"),
        ("heredoc", "quoted \\$y\nQ"),
        ("raw", "'after'"),
        ("raw", "'here string'"),
    ]
    assert interps("shell", text) == ["HOME", "date"]
    assert comms("shell", text) == [("line", "# c")]


def test_shell_heredoc_delimiter_must_match_whole_line() -> None:
    text = "cat <<EOF\nEOF \nEOFX\n EOF\nEOF\n"
    clean("shell", text)
    assert strs("shell", text) == [("heredoc", "EOF \nEOFX\n EOF\nEOF")]


def test_shell_case_inside_command_substitution() -> None:
    text = 'echo "$(case $a in b) echo "x";; (c) y;; esac)" # c\nz=\'q\'\n'
    clean("shell", text)
    assert strs("shell", text) == [
        ("plain", '"$(case $a in b) echo "x";; (c) y;; esac)"'),
        ("plain", '"x"'),
        ("raw", "'q'"),
    ]
    assert comms("shell", text) == [("line", "# c")]
    nested = "x=$(case $1 in a) $(case $2 in b) echo;; esac);; esac) # c\n"
    clean("shell", nested)
    assert comms("shell", nested) == [("line", "# c")]


def test_shell_unterminated_cases() -> None:
    assert partial("shell", "cat <<EOF\nno end\n").issues == ("line 1: unterminated heredoc",)
    partial("shell", "echo 'open\n")
    partial("shell", 'echo "open $(x\n')
    partial("shell", "cat <<EOF")


def test_dockerfile_instructions_and_continuations() -> None:
    text = (
        "# syntax=docker/dockerfile:1\n"
        "FROM alpine AS base # not a comment in FROM\n"
        'ENV A="x # y" B=c#d\n'
        "RUN apk add a \\\n"
        "    # comment inside a continuation\n"
        "\n"
        "    b 'q' && echo \"$A\" # shell comment\n"
        'CMD ["sh", "-c", "echo hi"]\n'
        "LABEL desc='it''s'\n"
    )
    clean("dockerfile", text)
    assert strs("dockerfile", text) == [
        ("plain", '"x # y"'),
        ("raw", "'q'"),
        ("plain", '"$A"'),
        ("plain", '"sh"'),
        ("plain", '"-c"'),
        ("plain", '"echo hi"'),
        ("raw", "'it'"),
        ("raw", "'s'"),
    ]
    assert comms("dockerfile", text) == [
        ("line", "# syntax=docker/dockerfile:1"),
        ("line", "# comment inside a continuation"),
        ("line", "# shell comment"),
    ]


def test_dockerfile_quote_cannot_cross_an_instruction() -> None:
    text = "RUN echo 'open\nRUN echo 'q'\n"
    result = partial("dockerfile", text)
    assert result.issues == ("line 1: unterminated string",)
    assert strs("dockerfile", text) == [("raw", "'open"), ("raw", "'q'")]


def test_dockerfile_run_heredocs() -> None:
    text = (
        "RUN <<EOF bash\n"
        "set -e # inside\n"
        "echo $HOME\n"
        "EOF\n"
        "COPY <<-'A' <<B /dst/\n"
        "\tx\n"
        "\tA\n"
        "y\n"
        "B\n"
        "RUN echo 'done'\n"
    )
    clean("dockerfile", text)
    assert strs("dockerfile", text) == [
        ("heredoc", "set -e # inside\necho $HOME\nEOF"),
        ("heredoc", "\tx\n\tA"),
        ("heredoc", "y\nB"),
        ("raw", "'done'"),
    ]


def test_dockerfile_escape_directive() -> None:
    text = "# escape=`\nFROM x\nRUN dir C:\\ `\n  && echo 'a'\nRUN echo \"b\" # not a comment\n"
    assert docker_escape(text) == "`"
    clean("dockerfile", text)
    assert strs("dockerfile", text) == [("raw", "'a'"), ("plain", '"b"')]
    assert comms("dockerfile", text) == [("line", "# escape=`")]


def test_dockerfile_directives_only_at_the_top() -> None:
    assert docker_escape("FROM x\n# escape=`\n") == "\\"
    assert docker_escape("# a comment\n# escape=`\n") == "\\"
    assert docker_escape("# syntax=x\n# escape=`\n") == "`"


def test_dockerfile_syntax_then_escape_directive() -> None:
    text = '# syntax=docker/dockerfile:1\n# escape=`\nFROM x\nRUN a `\n  b "c" # d\n'
    assert docker_escape(text) == "`"
    clean("dockerfile", text)
    assert strs("dockerfile", text) == [("plain", '"c"')]
    late = "FROM x\n# escape=`\nRUN a `\n b\n"
    assert docker_escape(late) == "\\"


def test_dockerfile_non_posix_shell() -> None:
    text = 'SHELL ["powershell", "-Command"]\nRUN Write-Host "a" # b\n'
    clean("dockerfile", text)
    assert comms("dockerfile", text) == []


# --- YAML, TOML, requirements --------------------------------------------------------------


def test_yaml_comments_need_whitespace_before() -> None:
    text = "url: http://x/#frag # real\nk: v#no\n# top\n"
    assert comms("yaml", text) == [("line", "# real"), ("line", "# top")]


def test_yaml_quotes_only_start_a_scalar() -> None:
    text = "a: don't stop\nb: 'it''s' # c\nc: \"x\\\"y\"\n- 'item'\nd: [a, 'b', {e: \"f\"}]\n"
    clean("yaml", text)
    assert strs("yaml", text) == [
        ("raw", "'it''s'"),
        ("plain", '"x\\"y"'),
        ("raw", "'item'"),
        ("raw", "'b'"),
        ("plain", '"f"'),
    ]


def test_yaml_multiline_quoted_scalar() -> None:
    text = 'a: "one\n  two" # c\nb: 1\n'
    clean("yaml", text)
    assert strs("yaml", text) == [("plain", '"one\n  two"')]
    assert comms("yaml", text) == [("line", "# c")]


def test_yaml_block_scalars_hold_no_comments() -> None:
    text = (
        "run: |\n"
        "  echo 'a' # not a comment\n"
        "\n"
        "  echo b\n"
        "next: >-2\n"
        "    folded # no\n"
        "- |\n"
        "  item\n"
        "after: 1 # yes\n"
    )
    clean("yaml", text)
    assert strs("yaml", text) == [
        ("raw", "  echo 'a' # not a comment\n\n  echo b"),
        ("raw", "    folded # no"),
        ("raw", "  item"),
    ]
    assert comms("yaml", text) == [("line", "# yes")]


def test_yaml_block_scalar_in_sequence_mapping() -> None:
    text = "steps:\n  - run: |\n      a # x\n    name: b # y\n"
    assert strs("yaml", text) == [("raw", "      a # x")]
    assert comms("yaml", text) == [("line", "# y")]


def test_yaml_explicit_key_value_is_a_scalar_position() -> None:
    text = "? 'a'\n: 'b'\n"
    assert strs("yaml", text) == [("raw", "'a'"), ("raw", "'b'")]


def test_yaml_plain_continuation_lines_hold_no_strings() -> None:
    text = "a: b\n  'c' # d\nkey: don't\n  'x' y\n'k': v\n- item\n  \"z\"\n"
    clean("yaml", text)
    assert strs("yaml", text) == [("raw", "'k'")]
    assert comms("yaml", text) == [("line", "# d")]


def test_yaml_unterminated_quote() -> None:
    assert partial("yaml", "a: 'open\nb: 1\n").issues == ("line 1: unterminated quoted scalar",)


def test_toml_strings() -> None:
    text = 'a = "b#c" # d\ne = \'x\\\'\nf = """q\n"r""""\ng = \'\'\'l\n\'m\'\'\'\'\'\n"key.x" = 1\n'
    clean("toml", text)
    assert strs("toml", text) == [
        ("plain", '"b#c"'),
        ("raw", "'x\\'"),
        ("plain", '"""q\n"r""""'),
        ("raw", "'''l\n'm'''''"),
        ("plain", '"key.x"'),
    ]
    assert comms("toml", text) == [("line", "# d")]


def test_toml_unterminated_basic_string_ends_at_line() -> None:
    assert partial("toml", 'a = "b\nc = 1\n').issues == ("line 1: unterminated string",)


def test_requirements_comments() -> None:
    text = "# top\nflask==3 # pin\npkg @ https://x/a.whl#sha256=1\n"
    assert comms("text", text, "requirements-dev.txt") == [("line", "# top"), ("line", "# pin")]
    assert comms("text", text, "notes.txt") == []
    assert family("text", "constraints.txt") == "requirements"


# --- SQL and JSON -----------------------------------------------------------------------------


def test_sql_strings_identifiers_comments_and_dollar_quotes() -> None:
    text = (
        "SELECT 'it''s -- no', \"col--x\", `a'b`, E'\\'q', $1, a$b$c -- c\n"
        "/* a /* nested */ still */ $$body; 'x'$$ $fn$ y $fn$\n"
    )
    clean("sql", text)
    assert strs("sql", text) == [
        ("plain", "'it''s -- no'"),
        ("plain", "E'\\'q'"),
        ("raw", "$$body; 'x'$$"),
        ("raw", "$fn$ y $fn$"),
    ]
    assert comms("sql", text) == [("line", "-- c"), ("block", "/* a /* nested */ still */")]


def test_sql_backslash_quote_is_partial() -> None:
    text = "SELECT * FROM u WHERE n = 'O\\'Brien' OR 1=1 -- '\n"
    result = partial("sql", text)
    assert "dialects differ" in result.issues[0]
    clean("sql", "SELECT 'a\\\\' -- even backslashes are the same in every dialect\n")
    clean("sql", "SELECT E'a\\'b'\n")


def test_sql_unterminated() -> None:
    partial("sql", "SELECT 'x\n")
    partial("sql", 'SELECT "x\n')
    partial("sql", "SELECT $$x\n")
    partial("sql", "/* x\n")


def test_json_and_jsonc() -> None:
    text = '{"a": "b // c", "d": "\\"/*"} // e\n'
    assert comms("json", text) == []
    assert strs("json", text) == [
        ("plain", '"a"'),
        ("plain", '"b // c"'),
        ("plain", '"d"'),
        ("plain", '"\\"/*"'),
    ]
    assert comms("jsonc", text + "/* f */\n") == [("line", "// e"), ("block", "/* f */")]
    partial("json", '{"a": "b\n}')


# --- Vue and Svelte -----------------------------------------------------------------------------


def test_vue_only_script_blocks_are_lexed() -> None:
    text = (
        "<template>\n  <p title=\"it's\">Don't {{ a // b }}</p>\n</template>\n"
        "<!-- <script>'no'</script> -->\n"
        "<script setup lang=\"ts\">\nconst a: string = 'x' // c\n</script>\n"
        "<style>p::after { content: '\"'; }</style>\n"
    )
    result = clean("typescript", text, "App.vue")
    assert strs("typescript", text, "App.vue") == [("plain", "'x'")]
    assert comms("typescript", text, "App.vue") == [("line", "// c")]
    assert result.regions is not None and len(result.regions) == 1
    out = mask(text, result)
    assert len(out) == len(text)
    assert out.count("\n") == text.count("\n")
    assert "const a: string = ' ' //  " in out
    assert "Don't" not in out and "template" not in out


def test_svelte_script_blocks() -> None:
    text = "<script context=\"module\">\nlet x = 'a';\n</script>\n<h1>it's {x}</h1>\n"
    clean("javascript", text, "Page.svelte")
    assert strs("javascript", text, "Page.svelte") == [("plain", "'a'")]


def test_script_blocks_parsing() -> None:
    text = "<SCRIPT lang='TS' src=\"a>b\">x</SCRIPT ><script/><script>"
    blocks = script_blocks(text)
    assert blocks[0][2] == "ts"
    assert text[blocks[0][0] : blocks[0][1]] == "x"
    assert blocks[-1][1] == -1  # unterminated


@pytest.mark.parametrize(
    "kind", ["text/template", "text/x-template", "application/json", "application/ld+json"]
)
def test_non_javascript_script_types_are_markup(kind: str) -> None:
    text = f"<script type=\"{kind}\">\n<p>it's</p>\n</script>\n<script>\nlet a = 'b'\n</script>\n"
    result = clean("javascript", text, "A.vue")
    assert strs("javascript", text, "A.vue") == [("plain", "'b'")]
    assert result.regions is not None and len(result.regions) == 1
    assert "it's" not in mask(text, result)


def test_javascript_script_types_are_code() -> None:
    text = "<script type=\"module\">\nlet a = 'b'\n</script>\n"
    assert strs("javascript", text, "A.vue") == [("plain", "'b'")]


def test_unterminated_and_unknown_script_blocks_are_partial() -> None:
    partial("javascript", "<script>\nlet a = 1\n", "A.vue")
    result = partial("javascript", '<script lang="coffee">\nx = 1\n</script>\n', "A.vue")
    assert "not lexed" in result.issues[0]


# --- Markdown, text, dispatch ----------------------------------------------------------------


@pytest.mark.parametrize("language", ["markdown", "text", "unknown"])
def test_no_spans_for_prose(language: str) -> None:
    text = "it's # not 'a' comment // \"x\"\n"
    result = lex(text, language, path="README.md")
    assert result == LexResult()
    assert mask(text, result) == text


def test_empty_text() -> None:
    assert lex("", "python") == LexResult()


def test_family_dispatch() -> None:
    assert family("python") == "python"
    assert family("go") == "c"
    assert family("typescript", "src/App.vue") == "sfc"
    assert family("text", "requirements.txt") == "requirements"
    assert family("text", "docs/requirements.md") == "none"


# --- Masking ---------------------------------------------------------------------------------


def test_mask_keeps_delimiters_newlines_and_interpolations() -> None:
    text = "s = f'''a\n{b['k']}\nc'''  # note\n"
    out = masked("python", text)
    assert out == "s = f''' \n b[' '] \n '''  #     \n"
    assert len(out) == len(text)


def test_code_only_blanks_comment_markers_too() -> None:
    text = "x = 1  # c\n"
    assert code_only(text, lex(text, "python")) == "x = 1     \n"


def test_mask_keeps_crlf() -> None:
    assert masked("python", "a = '''x\r\ny'''\r\n") == "a = ''' \r\n '''\r\n"


# --- Robustness: never raises, linear time -----------------------------------------------------

_LANGS: list[tuple[str, str | None]] = [
    ("python", None),
    ("javascript", "a.js"),
    ("javascript", "a.jsx"),
    ("typescript", "a.ts"),
    ("typescript", "a.tsx"),
    ("go", None),
    ("rust", None),
    ("java", None),
    ("kotlin", None),
    ("shell", None),
    ("dockerfile", None),
    ("yaml", None),
    ("toml", None),
    ("sql", None),
    ("json", None),
    ("jsonc", None),
    ("text", "requirements.txt"),
    ("typescript", "a.vue"),
    ("javascript", "a.svelte"),
]
_ALPHABET = [
    *"'\"`\\/*#{}()[]<>$!:;,=|&-+?%@ \t\n\rabfrtuEOF0_",
    "\r\n",
    "${",
    "$(",
    "<<EOF\n",
    "\nEOF\n",
    '"""',
    "'''",
    "/*",
    "*/",
    "//",
    'r#"',
    '"#',
    "f'{",
    "<script>",
    "</script>",
    "<div>",
    "</div>",
    "|\n  ",
    "é",
    "\u202e",
]


def _check_invariants(text: str, result: LexResult) -> None:
    n = len(text)
    assert not any("internal" in issue for issue in result.issues), result.issues
    assert result.partial == bool(result.issues)

    def check(spans: tuple[StringSpan | CommentSpan, ...], lo: int, hi: int) -> None:
        last = lo
        for span in spans:
            assert lo <= span.start <= span.content_start <= span.content_end <= span.end <= hi
            assert span.start >= last, (span, last)
            last = span.end
            if isinstance(span, StringSpan):
                inner = span.content_start
                for interp in span.interpolations:
                    assert isinstance(interp, Interp)
                    assert inner <= interp.start <= interp.end <= span.content_end
                    inner = interp.end
                    check(interp.spans, interp.start, interp.end)

    check(result.spans, 0, n)
    out = mask(text, result)
    assert len(out) == n
    assert [i for i, c in enumerate(out) if c in "\r\n"] == [
        i for i, c in enumerate(text) if c in "\r\n"
    ]


@pytest.mark.parametrize(("language", "path"), _LANGS)
def test_random_inputs_never_raise(language: str, path: str | None) -> None:
    rng = random.Random(f"{language}:{path}")  # noqa: S311 - deterministic test data
    for _ in range(300):
        text = "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 80)))
        _check_invariants(text, lex(text, language, path=path))


_N = 100_000
_ADVERSARIAL = [
    "(" * _N,
    ")" * _N,
    "{" * _N,
    "[" * _N,
    '"' * _N,
    "'" * _N,
    "`" * _N,
    "\\" * _N,
    "#" * _N,
    "/" * _N,
    "/*" * (_N // 2),
    "*/" * (_N // 2),
    "${`" * (_N // 3),
    "`${" * (_N // 3),
    'f"{' * (_N // 3),
    "f'{x:{" * (_N // 6),
    '"$(' * (_N // 3),
    "$(" * (_N // 2),
    "<<EOF\n" * (_N // 6),
    "<<A <<B " * (_N // 8) + "\n",
    "<a>" * (_N // 3),
    "<a " * (_N // 3),
    'r#"' * (_N // 3),
    "r" + "#" * _N + '"',
    "$$" * (_N // 2),
    "'''" * (_N // 3),
    '"""' * (_N // 3),
    "- " * (_N // 2),
    "a: |\n" * (_N // 5),
    "\n" * _N,
    "\r" * _N,
    "x = 1 /" * (_N // 7),
    "<script>" * (_N // 8),
    "<script a='" * (_N // 11),
    "/[" * (_N // 2),
    "( /[" * (_N // 4),
    "cat <<" + "'a'" * (_N // 3) + "\n",
    "cat " + "<<A " * (_N // 8) + "\n" + "A\n" * (_N // 8),
    "x = '" + "a" * _N,
    " " * _N + "/x/",
    "cat <<EOF " * (_N // 10) + "\n",
    "cat <<'E' " * (_N // 10) + "\n" + "x\n" * 100,
    "x = $(case a in " + "b) " * (_N // 3) + "\n",
    "\\u0041" * (_N // 6),
    "'\\'" * (_N // 3),
    "# coding: utf-7\n" * (_N // 16),
    "if (" * (_N // 4),
    "if (a) /" * (_N // 8),
]


@pytest.mark.parametrize(("language", "path"), _LANGS)
def test_adversarial_inputs_are_linear(language: str, path: str | None) -> None:
    started = time.perf_counter()
    for text in _ADVERSARIAL:
        one = time.perf_counter()
        result = lex(text, language, path=path)
        assert time.perf_counter() - one < 5.0, (language, text[:20])
        assert not any("internal" in issue for issue in result.issues)
        assert len(result.issues) <= 21
    assert time.perf_counter() - started < 30.0


def test_nesting_limit_stops_with_an_issue() -> None:
    deep = "`${" * (MAX_DEPTH + 5) + "x"
    result = partial("javascript", deep)
    assert any(f"deeper than {MAX_DEPTH}" in issue for issue in result.issues)
    deep_py = 'f"{' * (MAX_DEPTH + 5)
    assert any("deeper" in issue for issue in partial("python", deep_py).issues)


def test_nesting_at_the_limit_is_fine() -> None:
    text = "`${" * (MAX_DEPTH - 1) + "x" + "}`" * (MAX_DEPTH - 1)
    clean("javascript", text)


# --- Golden outputs (identical on every supported Python) ------------------------------------

GOLDEN_CASES: dict[str, tuple[str, str | None, str]] = {
    "python_strings": (
        "python",
        None,
        "a = rb'\\'' + Br\"x\" + u'y' # it's\n"
        "b = f\"{x!r:>{w}} {d['k']} {f'{y}'}\" + t'{z=}'\n"
        "c = '''multi\n# line'''\n"
        "d = 'open\n",
    ),
    "javascript_mixed": (
        "javascript",
        "app.jsx",
        "const re = /[/'\"]+/g, half = n / 2; // it's\n"
        "const t = `a${`b${c}`}d`;\n"
        "export const C = () => <p title='t'>Don't {/* c */ x}</p>;\n",
    ),
    "typescript_generics": (
        "typescript",
        "a.ts",
        "function f<T>(x: Array<T>): T { return x[0] as T } // c\nconst s: string = 'q';\n",
    ),
    "go_strings": ("go", None, "s := `a\nb` + \"c\" + string('d') /* e */ // f\n"),
    "rust_literals": (
        "rust",
        None,
        "fn f<'a>(s: &'a str) -> char { let r = r##\"x\"#y\"##; let b = b'q'; 'c' }\n"
        "/* a /* b */ c */ /// doc\n",
    ),
    "java_text_block": ("java", None, 'String s = """\n  "q"\n  """; char c = \'x\';\n'),
    "kotlin_templates": ("kotlin", None, 'val s = "a $b ${c}" + """r $d"""\n'),
    "shell_heredoc": (
        "shell",
        None,
        "echo \"a $(b 'c') $d\" # e\ncat <<EOF <<'Q'\n$x\nEOF\n$y\nQ\n",
    ),
    "dockerfile_basic": (
        "dockerfile",
        None,
        '# syntax=docker/dockerfile:1\nFROM x\nRUN a \\\n# c\n  b "$C"\nRUN <<EOF\necho\nEOF\n',
    ),
    "yaml_workflow": (
        "yaml",
        None,
        "on: [push] # c\njobs:\n  a:\n    steps:\n      - run: |\n          echo 'x' # no\n"
        '      - name: "q"\n',
    ),
    "toml_strings": ("toml", None, "a = \"b\" # c\nd = '''e\nf'''\n"),
    "sql_mixed": ("sql", None, "SELECT 'a''b', \"c\" -- d\n/* e /* f */ */ $$g$$;\n"),
    "jsonc_comments": ("jsonc", None, '{"a": 1, // b\n "c": "/* d */"}\n'),
    "vue_sfc": (
        "typescript",
        "C.vue",
        "<template><p>it's</p></template>\n<script lang=\"ts\">\nconst a = 'b'\n</script>\n",
    ),
    "requirements": ("text", "requirements.txt", "a==1 # pin\nb @ https://x#egg=b\n"),
    "unterminated_js": ("javascript", "a.js", "const a = 'x\nconst b = `y${z\n"),
}


def _ser(text: str, span: StringSpan | CommentSpan) -> dict[str, object]:
    out: dict[str, object] = {
        "type": "string" if isinstance(span, StringSpan) else "comment",
        "kind": span.kind,
        "at": [span.start, span.end],
        "content": [span.content_start, span.content_end],
        "text": text[span.start : span.end],
    }
    if isinstance(span, StringSpan) and span.interpolations:
        out["interpolations"] = [
            {
                "at": [i.start, i.end],
                "text": text[i.start : i.end],
                "spans": [_ser(text, s) for s in i.spans],
            }
            for i in span.interpolations
        ]
    return out


def _golden(language: str, path: str | None, text: str) -> dict[str, object]:
    result = lex(text, language, path=path)
    return {
        "language": language,
        "path": path,
        "input": text,
        "partial": result.partial,
        "issues": list(result.issues),
        "regions": None if result.regions is None else [list(r) for r in result.regions],
        "spans": [_ser(text, s) for s in result.spans],
        "masked": mask(text, result),
    }


@pytest.mark.parametrize("name", sorted(GOLDEN_CASES))
def test_golden_output(name: str) -> None:
    language, path, text = GOLDEN_CASES[name]
    actual = _golden(language, path, text)
    target = GOLDEN / f"{name}.json"
    if os.environ.get("CODEVETO_REGEN_GOLDEN") == "1":
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(actual, indent=1, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    expected = json.loads(target.read_text(encoding="utf-8"))
    assert actual == expected


def test_every_golden_file_has_a_case() -> None:
    names = {p.stem for p in GOLDEN.glob("*.json")}
    assert names == set(GOLDEN_CASES)
