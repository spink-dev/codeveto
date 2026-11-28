"""Lexers for C, C++, Objective-C, C#, Swift, Dart, Scala, Groovy and PHP (SPEC 14.2)."""

from __future__ import annotations

import inspect
import json
import os
import random
import re
import time
from pathlib import Path

import pytest

from codeveto import lexers
from codeveto.lexers import (
    MAX_DEPTH,
    CommentSpan,
    Interp,
    LexResult,
    StringSpan,
    family,
    flatten,
    lex,
    mask,
)

GOLDEN = Path(__file__).parent / "data" / "lexers-cfamily"

CFAMILY = ("c", "cpp", "objc", "csharp", "swift", "dart", "scala", "groovy")
LANGUAGES = (*CFAMILY, "php")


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


# --- Dispatch ----------------------------------------------------------------------------


@pytest.mark.parametrize("language", CFAMILY)
def test_cfamily_languages_use_the_c_family(language: str) -> None:
    assert family(language) == "c"
    assert family(language, "src/file.x") == "c"


def test_php_has_its_own_family() -> None:
    assert family("php") == "php"
    assert family("php", "templates/page.phtml") == "php"


def test_existing_families_are_unchanged() -> None:
    for language in ("javascript", "typescript", "go", "rust", "java", "kotlin"):
        assert family(language) == "c"
    assert family("typescript", "src/App.vue") == "sfc"


# --- C, C++, Objective-C ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "int a = 1'000'000;\n",
        "unsigned b = 0x1'FF;\n",
        "auto c = 0b1010'1010u;\n",
        "double d = 1'000.5e+3'0;\n",
        "int e = 0'7;\n",
    ],
)
def test_c_digit_separators_are_numbers(text: str) -> None:
    clean("cpp", text)
    assert strs("cpp", text) == []
    assert masked("cpp", text) == text


def test_c_character_literals_after_numbers_and_names() -> None:
    # Near misses: a quote after an operator, a prefix or a keyword is a literal.
    text = "x = 1 + 'a'; y = L'b' + u'c' + U'd' + u8'e'; case'f': z = '\\'' + '\"';\n"
    clean("cpp", text)
    assert strs("cpp", text) == [
        ("char", "'a'"),
        ("char", "L'b'"),
        ("char", "u'c'"),
        ("char", "U'd'"),
        ("char", "u8'e'"),
        ("char", "'f'"),
        ("char", "'\\''"),
        ("char", "'\"'"),
    ]


def test_c_unclosed_apostrophe_is_a_stray_token_to_the_end_of_the_line() -> None:
    # GCC and Clang read a ' without a closing quote on its line as one token
    # up to the line break: prose in #if 0 blocks and #error lines.
    text = (
        "#if 0\n"
        "This doesn't build \"yet\n"
        "#endif\n"
        '#error don\'t "use" this\n'
        "#pragma mark Providing the Layer's Content\nconst char *s = \"x\"; // it's\n"
    )
    clean("c", text)
    assert strs("c", text) == [("plain", '"x"')]
    assert comms("c", text) == [("line", "// it's")]


def test_c_unclosed_apostrophe_before_a_block_comment_is_partial() -> None:
    result = partial("c", "#error don't /* x\nint x;\n")
    assert "compilers may disagree" in result.issues[0]


def test_c_closed_quote_pair_on_a_prose_line_is_a_character_literal() -> None:
    # Compilers read 's prose, don' as one (multi-character) literal too.
    text = "#if 0\nIt's prose, don't\n#endif\n"
    clean("c", text)
    assert strs("c", text) == [("char", "'s prose, don'")]


@pytest.mark.parametrize(
    ("text", "span"),
    [
        ('s = R"(a"b)";\n', 'R"(a"b)"'),
        ('s = u8R"x(q)")x";\n', 'u8R"x(q)")x"'),
        ('s = LR"(/* not */ a)";\n', 'LR"(/* not */ a)"'),
        ('s = uR"(a)" UR"(b)";\n', 'uR"(a)"'),
        ('s = R"(\nline // no comment\n)";\n', 'R"(\nline // no comment\n)"'),
    ],
)
def test_cpp_raw_strings(text: str, span: str) -> None:
    clean("cpp", text)
    assert strs("cpp", text)[0] == ("raw", span)
    assert comms("cpp", text) == []


def test_cpp_raw_string_near_misses() -> None:
    # An identifier ending in R is not a raw-string prefix.
    assert strs("cpp", 'x = FOOR"(a\\")";\n') == [("plain", '"(a\\")"')]
    partial("cpp", 's = R"waytoolongdelimiter_x(a)waytoolongdelimiter_x";\n')
    partial("cpp", 's = R"(never closed\n')


def test_c_string_prefixes_and_objc_strings() -> None:
    text = 'a = L"w" u8"x" u"y" U"z";\n'
    assert strs("cpp", text) == [
        ("plain", 'L"w"'),
        ("plain", 'u8"x"'),
        ("plain", 'u"y"'),
        ("plain", 'U"z"'),
    ]
    objc = 'NSString *s = @"it\'s"; NSLog(@"%@", s); // c\n'
    clean("objc", objc)
    assert strs("objc", objc) == [("plain", '@"it\'s"'), ("plain", '@"%@"')]
    assert comms("objc", objc) == [("line", "// c")]


def test_c_header_names_are_not_strings() -> None:
    text = "#  include <foo'bar.h>\n#import <x\"y.h>\n#include_next <z'.h>\n#include \"a'b.h\"\n"
    clean("objc", text)
    assert strs("objc", text) == [("plain", '"a\'b.h"')]
    # Near miss: a comparison is not a header name.
    near = "if (a <b) c = 'x';\n"
    assert strs("c", near) == [("char", "'x'")]


def test_c_line_splices() -> None:
    text = "// comment \\\nint hidden = 1;\nint shown;\n"
    clean("c", text)
    assert comms("c", text) == [("line", "// comment \\\nint hidden = 1;")]
    # Near miss: a backslash before other text does not continue the comment.
    assert comms("c", "// a \\ b\nint x;\n") == [("line", "// a \\ b")]
    assert strs("c", 'char *s = "a\\\nb";\n') == [("plain", '"a\\\nb"')]
    assert comms("c", "/* a *\\\n/ int x; /* b */\n") == [
        ("block", "/* a *\\\n/"),
        ("block", "/* b */"),
    ]


def test_c_doubtful_splices_are_partial() -> None:
    # GCC and Clang splice a backslash followed by spaces; MSVC does not.
    result = partial("c", "// comment \\  \nint x;\n")
    assert "whitespace" in result.issues[0]
    assert "splice" in partial("c", "x = a /\\\n/ comment?\n").issues[0]


def test_c_trigraph_backslash_is_partial() -> None:
    assert "trigraph" in partial("c", 'char *s = "what??/";\n').issues[0]
    assert "trigraph" in partial("cpp", "// a ??/\nint x;\n").issues[0]
    clean("c", 'char *s = "??=??(";\n')


def test_c_unterminated_constructs_are_partial() -> None:
    partial("c", 'char *s = "open\nint x;\n')
    partial("c", "/* open\n")
    partial("cpp", 'auto r = R"x(open)y";\n')


def test_c_doc_comments() -> None:
    text = "/// doc\n//// line\n/** doc */\n/**/\n"
    assert comms("cpp", text) == [
        ("doc", "/// doc"),
        ("line", "//// line"),
        ("doc", "/** doc */"),
        ("block", "/**/"),
    ]


# --- C# ------------------------------------------------------------------------------------


def test_csharp_verbatim_strings() -> None:
    text = 'var a = @"a""b";\nvar p = @"C:\\dir\\";\nvar m = @"line\n// not a comment";\n'
    clean("csharp", text)
    assert strs("csharp", text) == [
        ("raw", '@"a""b"'),
        ("raw", '@"C:\\dir\\"'),
        ("raw", '@"line\n// not a comment"'),
    ]
    assert comms("csharp", text) == []


def test_csharp_interpolated_strings() -> None:
    text = (
        'var a = $"{x:F2} {{literal}} {y,10:N0}";\n'
        'var b = $"{(c ? "x" : "y")} {Foo(n: 1)} {global::System.Math.PI}";\n'
    )
    clean("csharp", text)
    assert interps("csharp", text) == [
        "x",
        "y,10",
        '(c ? "x" : "y")',
        "Foo(n: 1)",
        "global::System.Math.PI",
    ]
    out = masked("csharp", text)
    assert out.startswith('var a = $" x        ')  # the format spec is string content
    assert "literal" not in out


def test_csharp_verbatim_interpolated_strings() -> None:
    text = 'var a = $@"v{x}""q\n{y}";\nvar b = @$"w{z}";\n'
    clean("csharp", text)
    assert strs("csharp", text) == [
        ("template", '$@"v{x}""q\n{y}"'),
        ("template", '@$"w{z}"'),
    ]
    assert interps("csharp", text) == ["x", "y", "z"]


def test_csharp_raw_strings() -> None:
    text = (
        'var a = """a "" b""";\nvar b = """\n  raw "q" {x} // no\n  """;\nvar c = """"x"""y"""";\n'
    )
    clean("csharp", text)
    assert strs("csharp", text) == [
        ("raw", '"""a "" b"""'),
        ("raw", '"""\n  raw "q" {x} // no\n  """'),
        ("raw", '""""x"""y""""'),
    ]
    assert comms("csharp", text) == []


def test_csharp_interpolated_raw_strings() -> None:
    text = 'var a = $"""{x} "q" """;\nvar b = $$"""{{y}} {z} {{{w}}}""";\n'
    clean("csharp", text)
    assert interps("csharp", text) == ["x", "y", "w"]
    # Near miss: with one $, two braces are an error, not a literal brace.
    partial("csharp", 'var c = $"""{{x}}""";\n')


def test_csharp_character_literals() -> None:
    text = "char a = '\\''; char b = '\"'; char c = '\\u0041';\n"
    clean("csharp", text)
    assert strs("csharp", text) == [("char", "'\\''"), ("char", "'\"'"), ("char", "'\\u0041'")]
    partial("csharp", "char d = 'ab\n")


def test_csharp_directive_lines() -> None:
    text = (
        "#region Don't touch \"this\n"
        "#if DEBUG // debug only\n"
        "x();\n"
        "#endif\n"
        "#error It's broken\n"
        "#pragma warning disable CS1591 // why\n"
    )
    clean("csharp", text)
    assert strs("csharp", text) == []
    assert comms("csharp", text) == [("line", "// debug only"), ("line", "// why")]


def test_csharp_multiline_span_crossing_an_if_section_is_partial() -> None:
    # Roslyn skips a disabled section as text, so where the comment ends
    # depends on the build's symbols.
    partial("csharp", "#if false\n/*\n#else\n*/ code();\n#endif\n")
    partial("csharp", "/*\n#if A\n*/ x();\n#endif\n")
    partial("csharp", 'var s = @"\n#endif\n";\n')
    # Near miss: a balanced section inside a comment is commented-out code.
    clean("csharp", "/*\n#if A\nfoo();\n#else\nbar();\n#endif\n*/ x();\n")


def test_csharp_unterminated_strings_are_partial() -> None:
    partial("csharp", 'var s = "open\nx();\n')
    partial("csharp", 'var s = "line \\\ncontinued";\n')
    partial("csharp", 'var s = $"{x\n')
    partial("csharp", 'var s = @"open\n')
    partial("csharp", 'var s = """open\n')


# --- Swift ---------------------------------------------------------------------------------


def test_swift_nested_and_doc_comments() -> None:
    text = "/* a /* b */ c */ let x = 1 /// doc\n"
    clean("swift", text)
    assert comms("swift", text) == [("block", "/* a /* b */ c */"), ("doc", "/// doc")]
    partial("swift", "/* a /* b */ c\nlet x = 1\n")


def test_swift_interpolation_holds_strings() -> None:
    text = 'let s = "a \\(b + "c") d \\(f(")")) \\n"\n'
    clean("swift", text)
    assert interps("swift", text) == ['b + "c"', 'f(")")']
    assert strs("swift", text)[0] == ("plain", text[8:-1])


def test_swift_extended_delimiters() -> None:
    text = 'let a = #"raw \\(no) \\#(yes) "quoted""#\nlet b = ##"a "# \\##(z)"##\n'
    clean("swift", text)
    assert strs("swift", text) == [
        ("raw", '#"raw \\(no) \\#(yes) "quoted""#'),
        ("raw", '##"a "# \\##(z)"##'),
    ]
    assert interps("swift", text) == ["yes", "z"]
    # Near miss: two plain strings next to a directive-like hash.
    assert strs("swift", 'let c = "a" + "b"\n#if DEBUG\n#endif\n') == [
        ("plain", '"a"'),
        ("plain", '"b"'),
    ]


def test_swift_multiline_strings() -> None:
    text = 'let s = """\n  multi \\(x) "q" "" \\\n  next\n  """\nlet t = 1\n'
    clean("swift", text)
    assert strs("swift", text) == [("plain", '"""\n  multi \\(x) "q" "" \\\n  next\n  """')]
    assert interps("swift", text) == ["x"]
    partial("swift", 'let s = """\n  open\n')


def test_swift_single_line_strings_end_at_the_line() -> None:
    partial("swift", 'let s = "open\nlet t = 1\n')
    partial("swift", 'let s = "open \\\nnext"\n')


@pytest.mark.parametrize(
    "text",
    [
        "let r = /ab+c/\n",
        "let r = x.firstMatch(of: /\\d+/)\n",
        "let q = (/a/)\n",
        "return /a b/\n",
        "let a = [/x/, /y/]\n",
        "let a = b\n/x/.wholeMatch(in: s)\n",
    ],
)
def test_swift_bare_regex_literals(text: str) -> None:
    clean("swift", text)
    assert all(kind == "regex" for kind, _ in strs("swift", text))
    assert strs("swift", text)


@pytest.mark.parametrize(
    "text",
    [
        "let a = b / c / d\n",
        "let a = b/c/d\n",
        "let f = arr.reduce(0, /)\n",
        "let g = foo(/, /)\n",
        "let h = x / 2 // half\n",
        "let i = (a) / (b) / c\n",
        "let j = / x/\n",
    ],
)
def test_swift_division_and_operator_references(text: str) -> None:
    clean("swift", text)
    assert [kind for kind, _ in strs("swift", text)] == []


def test_swift_ambiguous_slash_is_partial() -> None:
    result = partial("swift", "let a = foo /bar/\n")
    assert "regex literal or operator" in result.issues[0]


def test_swift_extended_regex_literals() -> None:
    text = 'let r = #/\n  a/b " // x\n  /#\nlet s = #/x"y/#\nlet t = ##/a/#b/##\n'
    clean("swift", text)
    assert strs("swift", text) == [
        ("regex", '#/\n  a/b " // x\n  /#'),
        ("regex", '#/x"y/#'),
        ("regex", "##/a/#b/##"),
    ]
    assert comms("swift", text) == []
    partial("swift", "let r = #/open\nlet x = 1\n")


def test_swift_backtick_identifiers_and_shebang() -> None:
    text = "#!/usr/bin/env swift\nlet `class` = 1 // c\n"
    clean("swift", text)
    assert comms("swift", text) == [("line", "#!/usr/bin/env swift"), ("line", "// c")]


# --- Dart ----------------------------------------------------------------------------------


def test_dart_strings_and_interpolation() -> None:
    text = "var s = '$name ${a + 'b'}' + \"$x$y\" + '\\$no';\n"
    clean("dart", text)
    assert strs("dart", text) == [
        ("plain", "'$name ${a + 'b'}'"),
        ("plain", "'b'"),
        ("plain", '"$x$y"'),
        ("plain", "'\\$no'"),
    ]
    assert interps("dart", text) == ["name", "a + 'b'", "x", "y"]


def test_dart_raw_and_triple_quoted_strings() -> None:
    text = (
        "var a = r'raw $not ${x}' + r\"\\d\";\n"
        "var b = '''multi $x\n''' + \"\"\"q ${y}\"\"\" + r'''$z\n''';\n"
    )
    clean("dart", text)
    assert strs("dart", text) == [
        ("raw", "r'raw $not ${x}'"),
        ("raw", 'r"\\d"'),
        ("plain", "'''multi $x\n'''"),
        ("plain", '"""q ${y}"""'),
        ("raw", "r'''$z\n'''"),
    ]
    assert interps("dart", text) == ["x", "y"]
    # Near miss: an identifier ending in r is not a raw prefix.
    assert interps("dart", "var c = bar'$x';\n") == ["x"]


def test_dart_nested_comments_and_unterminated_strings() -> None:
    text = "/* a /* b */ c */ var x = 1; /// doc\n"
    clean("dart", text)
    assert comms("dart", text) == [("block", "/* a /* b */ c */"), ("doc", "/// doc")]
    partial("dart", "var s = 'open\nvar t = 1;\n")
    partial("dart", "var s = '''open\n")
    partial("dart", "var s = '${a\n")


# --- Scala ---------------------------------------------------------------------------------


def test_scala_interpolators() -> None:
    text = (
        'val a = s"$x ${y + "q"}" + f"$z%2.2f" + raw"\\d$w" + sql"select $id"\n'
        'val b = s"$$ $" \\" \\\\" + json"""{"a": $c}"""\n'
    )
    clean("scala", text)
    assert [kind for kind, _ in strs("scala", text)] == [
        "template",
        "plain",
        "template",
        "template",
        "template",
        "template",
        "template",
    ]
    assert interps("scala", text) == ["x", 'y + "q"', "z", "w", "id", "c"]


def test_scala_plain_and_triple_strings() -> None:
    text = 'val a = "a\\"b" + """raw \\ $x "q" """ + """a""""\n'
    clean("scala", text)
    assert strs("scala", text) == [
        ("plain", '"a\\"b"'),
        ("raw", '"""raw \\ $x "q" """'),
        ("raw", '"""a""""'),
    ]
    assert interps("scala", text) == []
    # Near miss: a keyword before a quote is not an interpolator.
    assert strs("scala", 'if (x) return"y"\n') == [("plain", '"y"')]


def test_scala_characters_symbols_and_quotes() -> None:
    text = (
        "val a = 'x'; val b = '\\n'; val c = '\\''; val s = 'sym; val q = '{ 1 }; val t = '[Int]\n"
    )
    clean("scala", text)
    assert strs("scala", text) == [("char", "'x'"), ("char", "'\\n'"), ("char", "'\\''")]
    partial("scala", "val a = '\\n\n")


def test_scala_nested_comments() -> None:
    text = "/* a /* b */ c */ val x = 1 /** doc */\n"
    clean("scala", text)
    assert comms("scala", text) == [("block", "/* a /* b */ c */"), ("doc", "/** doc */")]


def test_scala_unicode_escapes_are_partial() -> None:
    # Scala 2 decodes \u escapes before lexing; Scala 3 does not.
    partial("scala", 'val s = "a\\u0022"\n')
    clean("scala", 'val s = "\\u00e9"\n')


# --- Groovy --------------------------------------------------------------------------------


def test_groovy_strings() -> None:
    text = "def a = \"$x.y.z ${w + 'q'} $\" + 'single $no' + '''multi\n$no''' + \"\"\"g\n$v\"\"\"\n"
    clean("groovy", text)
    assert strs("groovy", text) == [
        ("plain", "\"$x.y.z ${w + 'q'} $\""),
        ("plain", "'q'"),
        ("plain", "'single $no'"),
        ("plain", "'''multi\n$no'''"),
        ("plain", '"""g\n$v"""'),
    ]
    assert interps("groovy", text) == ["x.y.z", "w + 'q'", "v"]


@pytest.mark.parametrize(
    ("text", "slashy"),
    [
        ("def r = /a\\/b$c/\n", "/a\\/b$c/"),
        ("if (x =~ /re/) {}\n", "/re/"),
        ("def p = ~/a+/\n", "/a+/"),
        ("return /x/\n", "/x/"),
        ("assert s ==~ /\\d+/\n", "/\\d+/"),
        ("def x = a\n/ b /\n", "/ b /"),
        ("def m = [/a/, /b/]\n", "/a/"),
    ],
)
def test_groovy_slashy_strings_in_expression_position(text: str, slashy: str) -> None:
    clean("groovy", text)
    assert strs("groovy", text)[0] == ("raw", slashy)


@pytest.mark.parametrize(
    "text",
    [
        "def d = a / b / c\n",
        "def e = (a + b) / 2 / 3\n",
        "def f = list[0] / 2 / x\n",
        "def g = (a\n/ b) / c\n",
        "def h = 10 / 2\n",
        "def i = x++ / 2 / y\n",
        "def j = this / 2 / k\n",
        "def k = = / never closed\n",
    ],
)
def test_groovy_division(text: str) -> None:
    clean("groovy", text)
    assert strs("groovy", text) == []


def test_groovy_dollar_slashy_strings() -> None:
    text = "def a = $/x$$y $/ /z ${w} $v/$\ndef b = a$/c\n"
    clean("groovy", text)
    assert strs("groovy", text) == [("raw", "$/x$$y $/ /z ${w} $v/$")]
    assert interps("groovy", text) == ["w", "v"]


def test_groovy_shebang_and_jenkinsfile() -> None:
    text = '#!/usr/bin/env groovy\npipeline {\n  steps { sh "make ${params.T}" }\n}\n'
    clean("groovy", text, path="Jenkinsfile")
    assert comms("groovy", text, path="Jenkinsfile") == [("line", "#!/usr/bin/env groovy")]
    assert interps("groovy", text, path="Jenkinsfile") == ["params.T"]


def test_groovy_unterminated_strings_are_partial() -> None:
    partial("groovy", 'def s = "open\ndef t = 1\n')
    partial("groovy", "def s = '''open\n")
    partial("groovy", "def s = $/open\n")
    partial("groovy", 'def s = "${a\n')


# --- PHP ---------------------------------------------------------------------------------


def test_php_without_open_tag_is_all_markup() -> None:
    text = 'it\'s markup "x" /* y\n'
    result = clean("php", text)
    assert result.regions == ()
    assert result.spans == ()
    assert mask(text, result) == " " * (len(text) - 1) + "\n"


def test_php_regions_mask_markup() -> None:
    text = "<p>it's</p>\n<?php echo 'a'; ?>\n<b>\"</b><?= $x ?>\n<?PHP\nf();\n"
    result = clean("php", text)
    assert [(text[a:b]) for a, b in result.regions or ()] == [" echo 'a'; ", " $x ", "\nf();\n"]
    assert strs("php", text) == [("plain", "'a'")]
    out = mask(text, result)
    assert out.split("\n") == [
        " " * len("<p>it's</p>"),
        " " * len("<?php") + " echo ' '; " + "  ",
        " " * len('<b>"</b><?=') + " $x " + "  ",
        " " * len("<?PHP"),
        "f();",
        "",
    ]


def test_php_comments_end_at_close_tag() -> None:
    text = "<?php\n# hash ?> html it's <?php\n// slash ?>x<?php /* a ?> b */ #[Attr]\nf();"
    result = clean("php", text)
    assert comms("php", text) == [
        ("line", "# hash "),
        ("line", "// slash "),
        ("block", "/* a ?> b */"),
    ]
    assert len(result.regions or ()) == 3


def test_php_close_tag_inside_strings_is_text() -> None:
    text = "<?php $s = 'multi\nline ?> still'; $t = \"?>\"; ?>after"
    result = clean("php", text)
    assert strs("php", text) == [("plain", "'multi\nline ?> still'"), ("plain", '"?>"')]
    assert result.regions == ((5, text.index("?>after")),)


def test_php_interpolation() -> None:
    text = (
        '<?php $a = "x $b $c[0] $d[key] $e[$i] $f[-1] $g->h->i $j?->k '
        "{$l['m']} ${n} \\$o {$p->q()} $r[\";"
    )
    clean("php", text)
    assert interps("php", text) == [
        "$b",
        "$c[0]",
        "$d[key]",
        "$e[$i]",
        "$f[-1]",
        "$g->h",
        "$j?->k",
        "$l['m']",
        "n",
        "$p->q()",
        "$r",
    ]
    assert masked("php", text).startswith('      $a = "  $b $c[0] $d[key] $e[$i] $f[-1] $g->h   ')
    assert interps("php", "<?php `ls $dir {$x}`;") == ["$dir", "$x"]


def test_php_heredoc_and_nowdoc() -> None:
    text = (
        "<?php\n"
        "$a = <<<EOT\n"
        "    a {$b} $c it's\n"
        "    EOT;\n"
        "$d = <<<'NOW'\n"
        "  raw $e\n"
        "  NOW . 'x';\n"
        'f(<<<"Q"\n'
        "  q $g\n"
        "  Q, 1);\n"
    )
    clean("php", text)
    assert strs("php", text) == [
        ("heredoc", "    a {$b} $c it's\n    EOT"),
        ("heredoc", "  raw $e\n  NOW"),
        ("plain", "'x'"),
        ("heredoc", "  q $g\n  Q"),
    ]
    assert interps("php", text) == ["$b", "$c", "$g"]


def test_php_heredoc_closing_marker_must_end_the_label() -> None:
    text = "<?php\n$a = <<<EOT\nEOTX\n EOT_2\n EOT,\n);"
    clean("php", text)
    assert strs("php", text) == [("heredoc", "EOTX\n EOT_2\n EOT")]
    partial("php", "<?php\n$a = <<<EOT\nnever closed\n")


def test_php_attribute_is_code_and_short_tags_are_partial() -> None:
    text = "<?php\n#[Route('/x')]\nfunction f() {}\n"
    clean("php", text)
    assert strs("php", text) == [("plain", "'/x'")]
    assert comms("php", text) == []
    result = partial("php", "<? echo 1; ?>")
    assert "short_open_tag" in result.issues[0]
    # Near miss: an XML declaration is markup.
    assert clean("php", '<?xml version="1.0"?><p/>').regions == ()


def test_php_halt_compiler_ends_the_code() -> None:
    text = '<?php echo 1; __halt_compiler(); <?php "data /* x'
    result = clean("php", text)
    assert result.regions == ((5, text.index(" <?php")),)
    assert strs("php", text) == []


def test_php_unterminated_constructs_are_partial() -> None:
    partial("php", "<?php $s = 'open")
    partial("php", '<?php $s = "open {$x')
    partial("php", "<?php /* open")
    partial("php", '<?php $s = "{$a ?> b";')


# --- Masking --------------------------------------------------------------------------------

SAMPLES: dict[str, str] = {
    "c": (
        "#include <stdio.h> // io\n"
        "#define Q(x) #x /* str */\n"
        "int main(void) { char c = 'q'; int n = 1'000; /* it's */\n"
        '  printf("%d %s\\n", n, u8"x"); // done \\\n  continued\n}\n'
    ),
    "cpp": (
        'auto r = R"sql(SELECT "a" -- not)sql"; auto c = L\'x\';\n'
        "std::vector<int> v{1'000, 2}; /** doc */ // end\n"
    ),
    "objc": '@interface A : NSObject\n@end\nNSString *s = @"q"; // c\n',
    "csharp": (
        'var a = $"{b:F2} {{c}}" + @"d""e" + """f "g" h""";\n'
        'var i = $$"""{{j}} {k}"""; char l = \'\\\'\';\n'
        "#region it's\n/// <summary>doc</summary>\n"
    ),
    "swift": (
        'let a = "b \\(c + "d") e" + #"f \\#(g)"#\n'
        "let r = /h+/ /* i /* j */ k */\n"
        'let m = """\n  n \\(o)\n  """\n'
    ),
    "dart": "var a = 'b $c ${d + \"e\"}' + r'f $g' + '''h\n$i''';\n/* j /* k */ */\n",
    "scala": 'val a = s"b $c ${d}" + "e" + """f""" + \'g\' // h\n/* i /* j */ */\n',
    "groovy": "def a = \"b $c ${d}\" + 'e' + /f$g/ + $/h$$/$ // i\n/* j */\n",
    "php": (
        "<p>it's</p><?php\n$a = \"b $c {$d['e']}\" . 'f'; // g ?>\n"
        "<b>x</b><?= <<<EOT\n  h $i\n  EOT ?>"
    ),
}


def _expected_mask(text: str, result: LexResult) -> str:
    """Reference masking: blank every span content minus its interpolations."""
    blank = [False] * len(text)
    strings, comments = flatten(result)
    for span in (*strings, *comments):
        holes = span.interpolations if isinstance(span, StringSpan) else ()
        for i in range(span.content_start, span.content_end):
            if not any(h.start <= i < h.end for h in holes):
                blank[i] = True
    if result.regions is not None:
        inside = [False] * len(text)
        for a, b in result.regions:
            for i in range(a, b):
                inside[i] = True
        blank = [b or not inside[i] for i, b in enumerate(blank)]
    return "".join(" " if blank[i] and c not in "\r\n" else c for i, c in enumerate(text))


@pytest.mark.parametrize("language", LANGUAGES)
def test_mask_blanks_exactly_the_spans(language: str) -> None:
    text = SAMPLES[language]
    result = clean(language, text)
    assert result.spans
    out = mask(text, result)
    assert len(out) == len(text)
    assert out == _expected_mask(text, result)


@pytest.mark.parametrize("language", LANGUAGES)
def test_mask_round_trip_keeps_code(language: str) -> None:
    # Everything outside spans (and inside PHP regions) survives masking.
    text = SAMPLES[language]
    result = lex(text, language)
    out = mask(text, result)
    strings, comments = flatten(result)
    covered = [False] * len(text)
    for span in (*strings, *comments):
        for i in range(span.start, span.end):
            covered[i] = True
    for a, b in result.regions or ((0, len(text)),):
        for i in range(a, b):
            if not covered[i]:
                assert out[i] == text[i], (language, i, text[i])


# --- Robustness: random mutations, invariants, time ---------------------------------------------

_MUTATIONS = [
    *"'\"`\\/*#{}()[]<>$@!:;,=|&-+?%~^ \t\n\rrRLuU80_aex",
    "\r\n",
    "${",
    "{$",
    "$/",
    "/$",
    "\\(",
    "\\#(",
    '#"',
    '"#',
    "#/",
    "/#",
    '"""',
    "'''",
    "/*",
    "*/",
    "//",
    'R"(',
    ')"',
    '@"',
    '$"',
    '$$"""',
    "<?php ",
    "?>",
    "<<<EOT\n",
    "\nEOT\n",
    "#if A\n",
    "#endif\n",
    "\\\n",
    "??/",
    "é",
    "\u2028",
]


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 8)):
        op = rng.random()
        k = rng.randint(0, len(chars))
        if op < 0.4:
            chars.insert(k, rng.choice(_MUTATIONS))
        elif op < 0.7 and chars:
            del chars[min(k, len(chars) - 1)]
        elif chars:
            chars[min(k, len(chars) - 1)] = rng.choice(_MUTATIONS)
    return "".join(chars)


def _check_invariants(text: str, result: LexResult) -> None:
    n = len(text)
    assert not any("internal" in issue for issue in result.issues), result.issues
    assert result.partial == bool(result.issues)
    assert len(result.issues) <= 21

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
    if result.regions is not None:
        last = 0
        for a, b in result.regions:
            assert last <= a <= b <= n
            last = b
        for span in result.spans:
            assert any(a <= span.start and span.end <= b for a, b in result.regions)
    out = mask(text, result)
    assert len(out) == n
    assert [i for i, c in enumerate(out) if c in "\r\n"] == [
        i for i, c in enumerate(text) if c in "\r\n"
    ]


@pytest.mark.parametrize("language", LANGUAGES)
def test_random_mutations_of_real_snippets(language: str) -> None:
    rng = random.Random(f"cfamily:{language}")  # noqa: S311 - deterministic test data
    seeds = [SAMPLES[language], *(SAMPLES[other] for other in LANGUAGES if other != language)]
    for round_ in range(400):
        base = seeds[0] if round_ % 2 == 0 else rng.choice(seeds)
        text = _mutate(rng, base)
        _check_invariants(text, lex(text, language))


_MIB = 1 << 20


def _fill(unit: str) -> str:
    return (unit * (_MIB // len(unit) + 1))[:_MIB]


_ADVERSARIAL = {
    "common": [
        "'",
        '"',
        "/",
        "\\",
        "/*",
        "*/",
        "{",
        "}",
        "(",
        ")",
        "#",
        "$",
        "\n",
        "x = 1 /",
        "( /",
        "a'",
        '"\\',
    ],
    "c": ["1'", "a'b ", 'R"', 'u8R"a(', "#include <", "// \\\n", "/\\\n", "??/", "'\n", "a.b.c'"],
    "cpp": ['LR"(', "0x1'F", "'/*\n"],
    "objc": ['@"', "#import <a'"],
    "csharp": ['$"{', '$@"{', '@"', '$$"""{{', '"""', '""""', "{:", "#region '\n", "/*\n#else\n"],
    "swift": ['"\\(', '#"', "##", '#"\\#(', "#/", "( /a", " /a /", '"""\\(', "`"],
    "dart": ["'${", "r'", "'''", "'$a", "\"${'", "$"],
    "scala": ['s"${', 's"""$', "'a", "'\\", 'raw"', "\\u0022", "`"],
    "groovy": ['"${', "= /", "$/", "/$", "\n/", '"$a.', "'''", "(\n/"],
    "php": ["<?php ", "?>", "<?php '", '<?php "{$', "<<<A\n", "<?php <<<A\n", "${", "#", "//?>"],
}


@pytest.mark.parametrize("language", LANGUAGES)
def test_adversarial_mebibyte_is_linear(language: str) -> None:
    units = _ADVERSARIAL["common"] + _ADVERSARIAL[language]
    if language == "php":
        units = [u if u.startswith("<?php") else "<?php " + u for u in units]
    for unit in units:
        text = _fill(unit)
        started = time.perf_counter()
        result = lex(text, language)
        elapsed = time.perf_counter() - started
        # Linear lexers take about 0.8 s here and up to 3x that on CI runners; a quadratic
        # path takes minutes. Same bound as tests/test_lexers.py.
        assert elapsed < 5.0, (language, unit, elapsed)
        assert not any("internal" in issue for issue in result.issues)
        assert len(result.issues) <= 21


@pytest.mark.parametrize(
    ("language", "opener", "closer"),
    [
        ("csharp", '$"{', '}"'),
        ("swift", '"\\(', ')"'),
        ("dart", "'${", "}'"),
        ("scala", 's"${', '}"'),
        ("groovy", '"${', '}"'),
        ("php", '"{$', '}"'),
    ],
)
def test_nesting_limit(language: str, opener: str, closer: str) -> None:
    head = "<?php " if language == "php" else ""
    ok = head + opener * (MAX_DEPTH - 1) + "x" + closer * (MAX_DEPTH - 1)
    result = clean(language, ok)
    _check_invariants(ok, result)
    deep = head + opener * (MAX_DEPTH + 5) + "x"
    result = partial(language, deep)
    assert any(f"deeper than {MAX_DEPTH}" in issue for issue in result.issues)
    _check_invariants(deep, result)


# --- Version independence ------------------------------------------------------------------------

_FORBIDDEN = re.compile(
    r"\.(?:isidentifier|isalpha|isalnum|isdigit|isdecimal|isnumeric|isspace|isprintable|"
    r"casefold|lower|upper)\(|unicodedata|\\[wdsWDSb]"
)


@pytest.mark.parametrize("obj", ["_CxLexer", "_PhpLexer", "_XCode", "_XStr", "_PCode", "_PStr"])
def test_new_lexers_use_no_unicode_tables(obj: str) -> None:
    source = inspect.getsource(getattr(lexers, obj))
    assert _FORBIDDEN.search(source) is None
    for name in dir(lexers):
        value = getattr(lexers, name)
        if isinstance(value, re.Pattern) and (
            name.startswith(("_PHP", "_C_", "_PP_", "_CS_", "_SWIFT", "_GSTRING", "_SLASHY"))
            or name in ("_WORD_IDENT", "_HASH_RUN", "_QUOTE_RUN", "_OPEN_RUN", "_CLOSE_RUN")
        ):
            assert _FORBIDDEN.search(value.pattern) is None, name
            assert not value.flags & re.IGNORECASE or value.flags & re.ASCII, name


def test_non_ascii_identifiers_are_identifier_characters() -> None:
    # Every non-ASCII code point counts as an identifier character, on every Python.
    assert interps("groovy", 'def s = "$été.x ${y}"\n') == ["été.x", "y"]
    assert interps("scala", 's"$naïve"\n') == ["naïve"]
    assert interps("dart", "'$é'\n") == []  # Dart identifiers are ASCII
    assert interps("php", '<?php "$名前"') == ["$名前"]
    assert strs("scala", "val s = 'é'; val t = 'ébc\n") == [("char", "'é'")]
    assert strs("cpp", "auto x = 1'é;\n") == []  # a digit separator before a universal character


GOLDEN_CASES: dict[str, tuple[str, str | None, str]] = {
    "c_preprocessor": ("c", None, SAMPLES["c"] + "#if 0\nIt's prose\n#endif\n"),
    "cpp_literals": ("cpp", None, SAMPLES["cpp"]),
    "objc_strings": ("objc", None, SAMPLES["objc"]),
    "csharp_strings": ("csharp", None, SAMPLES["csharp"]),
    "swift_strings": ("swift", None, SAMPLES["swift"]),
    "dart_strings": ("dart", None, SAMPLES["dart"]),
    "scala_strings": ("scala", None, SAMPLES["scala"]),
    "groovy_strings": ("groovy", "Jenkinsfile", SAMPLES["groovy"]),
    "php_regions": ("php", None, SAMPLES["php"]),
    "unicode_identifiers": ("groovy", None, 'def s = "$été ${名前}" + /ü$x/\n'),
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
    assert {p.stem for p in GOLDEN.glob("*.json")} == set(GOLDEN_CASES)


# --- Statements (statements.split for these languages) -------------------------------------------


def stmt_texts(language: str, text: str) -> list[str]:
    from codeveto.statements import split

    result = lex(text, language)
    return [s.text for s in split(text, language, result, mask(text, result))]


def test_c_directives_are_their_own_statements() -> None:
    text = (
        "#include <stdio.h>\n"
        "#define MAX(a, b) \\\n"
        "    ((a) > (b) ? (a) : (b))\n"
        "  #  ifdef DEBUG\n"
        "int x = 1;\n"
        "#endif\n"
    )
    assert stmt_texts("c", text) == [
        "#include <stdio.h>",
        "#define MAX(a, b) \\\n    ((a) > (b) ? (a) : (b))",
        "#  ifdef DEBUG",
        "int x = 1;",
        "#endif",
    ]


def test_c_case_blocks_and_brace_initializers() -> None:
    text = "struct point origin = {0, 0};\nswitch (x) {\ncase 1: {\n    break;\n}\n}\n"
    assert stmt_texts("c", text) == [
        "struct point origin = {0, 0};",
        "switch (x) {",
        "case 1: {",
        "break;",
        "}",
        "}",
    ]


def test_cpp_brace_initialization_stays_in_its_statement() -> None:
    text = (
        "namespace app {\n"
        "class W : public B {\n"
        "  int get() const { return v_; }\n"
        "  auto f() -> int {\n"
        "    std::vector<int> v{1, 2};\n"
        "    return {1, 2};\n"
        "  }\n"
        "};\n"
        "}\n"
    )
    assert stmt_texts("cpp", text) == [
        "namespace app {",
        "class W : public B {",
        "int get() const {",
        "return v_;",
        "}",
        "auto f() -> int {",
        "std::vector<int> v{1, 2};",
        "return {1, 2};",
        "}",
        "};",
        "}",
    ]


def test_objc_interface_lines_and_methods() -> None:
    text = (
        "@interface Foo : NSObject\n"
        "@property int x;\n"
        "@end\n"
        "@implementation Foo\n"
        "- (void)run {\n"
        '  NSLog(@"%d", 1);\n'
        "}\n"
        "@end\n"
    )
    assert stmt_texts("objc", text) == [
        "@interface Foo : NSObject",
        "@property int x;",
        "@end",
        "@implementation Foo",
        "- (void)run {",
        'NSLog(@"%d", 1);',
        "}",
        "@end",
    ]


def test_csharp_initializers_and_blocks() -> None:
    text = (
        "var o = new Options\n"
        "{\n"
        "    Indent = true,\n"
        "};\n"
        "Foo(new Bar { A = 1 });\n"
        'var y = x switch { 1 => "a", _ => "b" };\n'
        'var p = new Person("a") { Age = 1 };\n'
        "list.ForEach(x => { Use(x); });\n"
        "if (a == b)\n"
        "{\n"
        "    Run();\n"
        "}\n"
        "class C<T> where T : new()\n"
        "{\n"
        "}\n"
        "#region it's\n"
    )
    assert stmt_texts("csharp", text) == [
        "var o = new Options\n{\n    Indent = true,\n};",
        "Foo(new Bar { A = 1 });",
        'var y = x switch { 1 => "a", _ => "b" };',
        'var p = new Person("a") { Age = 1 };',
        "list.ForEach(x => {",
        "Use(x);",
        "});",
        "if (a == b)\n{",
        "Run();",
        "}",
        "class C<T> where T : new()\n{",
        "}",
        "#region it's",
    ]


def test_newline_ends_statements_in_swift_scala_and_groovy() -> None:
    assert stmt_texts(
        "swift", 'import Foundation\nlet a = [1]\n    .map { $0 }\nlet b = "x"\n'
    ) == [
        "import Foundation",
        "let a = [1]\n    .map {",
        "$0",
        "}",
        'let b = "x"',
    ]
    assert stmt_texts("scala", "val a = 1 +\n  2\ndef f(x: Int): Int = {\n  x\n}\n") == [
        "val a = 1 +\n  2",
        "def f(x: Int): Int = {",
        "x",
        "}",
    ]
    assert stmt_texts("groovy", "pipeline {\n  agent any\n  sh '''\n  x\n  '''\n}\n") == [
        "pipeline {",
        "agent any",
        "sh '''\n  x\n  '''",
        "}",
    ]
    # Near miss: Dart, like Java, needs semicolons.
    assert stmt_texts("dart", "final a = 1\n    + 2;\nfinal b = {'k': 1};\n") == [
        "final a = 1\n    + 2;",
        "final b = {'k': 1};",
    ]


def test_php_statements_inside_regions() -> None:
    text = (
        "<p><?php if ($x): ?>\n<b><?= $y ?></b>\n<?php endif; ?>\n"
        "<?php\nfunction f() {\n  return 1;\n}\n"
    )
    assert stmt_texts("php", text) == [
        "if ($x):",
        "$y",
        "endif;",
        "function f() {",
        "return 1;",
        "}",
    ]
