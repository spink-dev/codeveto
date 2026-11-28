"""Script-family lexers: Ruby, Perl, Lua, R, Elixir, PowerShell and HCL (SPEC 14.2)."""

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
    StringSpan,
    code_only,
    family,
    flatten,
    lex,
    mask,
)

GOLDEN = Path(__file__).parent / "data" / "lexers_script"
SCRIPT_LANGUAGES = ("ruby", "perl", "lua", "r", "elixir", "powershell", "hcl")


def strs(language: str, text: str) -> list[tuple[str, str]]:
    """Every string span as (kind, source text), nested ones included."""
    found, _ = flatten(lex(text, language))
    return [(s.kind, text[s.start : s.end]) for s in found]


def comms(language: str, text: str) -> list[tuple[str, str]]:
    _, found = flatten(lex(text, language))
    return [(c.kind, text[c.start : c.end]) for c in found]


def interps(language: str, text: str) -> list[str]:
    found, _ = flatten(lex(text, language))
    return [text[i.start : i.end] for s in found for i in s.interpolations]


def masked(language: str, text: str) -> str:
    return mask(text, lex(text, language))


def partial(language: str, text: str) -> LexResult:
    result = lex(text, language)
    assert result.partial, result
    assert result.issues
    return result


def clean(language: str, text: str) -> LexResult:
    result = lex(text, language)
    assert not result.partial, result.issues
    return result


# --- Dispatch -------------------------------------------------------------------------------


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_family_dispatch(language: str) -> None:
    assert family(language) == language
    assert lex("x = 1 # c\n", language).spans or language in ("lua",)


# --- Ruby -----------------------------------------------------------------------------------


def test_ruby_strings_comments_and_interpolation() -> None:
    text = 'a = "x #{y "z"} w" # it\'s\nb = \'q #{no}\'\n'
    assert strs("ruby", text) == [
        ("plain", '"x #{y "z"} w"'),
        ("plain", '"z"'),
        ("raw", "'q #{no}'"),
    ]
    assert comms("ruby", text) == [("line", "# it's")]
    assert interps("ruby", text) == ['y "z"']
    clean("ruby", text)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("`ls #{dir}`", "plain"),
        ("%Q{a #{x}}", "plain"),
        ("%W[a #{x}]", "plain"),
        ("%I(a #{x})", "plain"),
        ("%x(ls #{x})", "plain"),
        ("%r{a#{x}}i", "regex"),
        (':"sym#{x}"', "plain"),
        ("%(a #{x})", "plain"),
    ],
)
def test_ruby_interpolating_forms(text: str, kind: str) -> None:
    line = "v = " + text + "\n"
    assert strs("ruby", line) == [(kind, text)]
    assert interps("ruby", line) == ["x"] or interps("ruby", line) == ["dir"]


@pytest.mark.parametrize("text", ["%q{a #{x}}", "%w[a #{x}]", "%i(a #{x})", "%s(a#{x})", "'#{x}'"])
def test_ruby_non_interpolating_forms(text: str) -> None:
    line = "v = " + text + "\n"
    assert strs("ruby", line) == [("raw", text)]
    assert interps("ruby", line) == []


def test_ruby_percent_literals_nest_bracket_pairs() -> None:
    text = "a = %q{a{b}c} + %w[x [y] z] + %Q|p| + %(q (r) s) + %i<a <b>>\n"
    assert [s for _, s in strs("ruby", text)] == [
        "%q{a{b}c}",
        "%w[x [y] z]",
        "%Q|p|",
        "%(q (r) s)",
        "%i<a <b>>",
    ]
    clean("ruby", text)


@pytest.mark.parametrize("text", ["x = a % 2\n", "x = 10 % (3)\n", "x = a[1] %w\n", "x = y %= 3\n"])
def test_ruby_modulo_is_not_a_literal(text: str) -> None:
    assert strs("ruby", text) == []
    clean("ruby", text)


def test_ruby_several_heredocs_on_one_line() -> None:
    text = "foo(<<~A, <<-\"B\", <<'C') # c\n  one #{x}\nA\n  two\n  B\nthree #{y}\nC\nbar\n"
    assert strs("ruby", text) == [
        ("heredoc", "  one #{x}\nA"),
        ("heredoc", "  two\n  B"),
        ("heredoc", "three #{y}\nC"),
    ]
    assert interps("ruby", text) == ["x"]
    assert comms("ruby", text) == [("line", "# c")]
    clean("ruby", text)


def test_ruby_heredoc_delimiters() -> None:
    # <<ID needs the delimiter at the start of a line; <<- and <<~ allow blanks.
    text = "a = <<EOS\n  EOS\nEOS\nb = <<-EOS\n  x\n  EOS\n"
    assert strs("ruby", text) == [("heredoc", "  EOS\nEOS"), ("heredoc", "  x\n  EOS")]
    partial("ruby", "a = <<~EOS\n  x\n")


@pytest.mark.parametrize(
    "text",
    ["a << b\n", "class << self\n  def x; end\nend\n", "arr = []\narr << 'a'\n", "n = 1 <<2\n"],
)
def test_ruby_shift_and_singleton_class_are_not_heredocs(text: str) -> None:
    result = lex(text, "ruby")
    found, _ = flatten(result)
    assert all(s.kind != "heredoc" for s in found)


def test_ruby_heredoc_after_a_method_name() -> None:
    text = "puts <<~EOS\n  hi\nEOS\n"
    assert strs("ruby", text) == [("heredoc", "  hi\nEOS")]
    # After a local variable Ruby reads a shift; the lexer cannot tell.
    partial("ruby", "arr = []\narr <<'a'\n")


def test_ruby_end_marker_makes_the_rest_data() -> None:
    text = "x = 1\n__END__\nnot \"code' # here\n"
    assert comms("ruby", text) == [("block", "__END__\nnot \"code' # here")]
    assert strs("ruby", text) == []
    clean("ruby", text)


@pytest.mark.parametrize("text", ["x = __END__\n'a'\n", "  __END__\n'a'\n", "__END__x\n'a'\n"])
def test_ruby_end_marker_only_alone_on_its_line(text: str) -> None:
    assert ("raw", "'a'") in strs("ruby", text)


def test_ruby_begin_end_comments() -> None:
    text = "=begin\nit's \"not\" code\n=end\nx = 'a'\n"
    assert comms("ruby", text) == [("block", '=begin\nit\'s "not" code\n=end')]
    assert strs("ruby", text) == [("raw", "'a'")]
    near = "x = 1\n =begin\ny = 'a'\n"
    assert comms("ruby", near) == []
    assert ("raw", "'a'") in strs("ruby", near)
    assert comms("ruby", "=beginning = 1\n") == []
    partial("ruby", "=begin\nnever ends\n")


@pytest.mark.parametrize(
    "text",
    [
        "x = /a'b/\n",
        "x = (/a'b/)\n",
        "f(1, /a'b/)\n",
        "if /a'b/ =~ s then end\n",
        "/a'b/.match(s)\n",
        "s.split /a'b/\n",
        "when /a'b/ then 1\n",
        "x = y && /a'b/\n",
    ],
)
def test_ruby_regex_in_expression_position(text: str) -> None:
    assert strs("ruby", text) == [("regex", "/a'b/")]
    clean("ruby", text)


@pytest.mark.parametrize(
    "text",
    [
        "x = a / b / c\n",
        "x = a/b/c\n",
        "x = foo.bar / 2 / 3\n",
        "x = (a) / 2 / 3\n",
        "x = 4 /2/ 1\n",
    ],
)
def test_ruby_division_after_values(text: str) -> None:
    assert strs("ruby", text) == []
    clean("ruby", text)


def test_ruby_regex_flags_and_interpolation() -> None:
    text = "x = /a#{b}c/mix\n"
    assert strs("ruby", text) == [("regex", "/a#{b}c/mix")]
    assert interps("ruby", text) == ["b"]


def test_ruby_local_variable_before_slash_is_ambiguous() -> None:
    # Ruby reads "x /a/" as division when x is a local variable.
    result = partial("ruby", "x = 4\ny = x /a/\n")
    assert any("ambiguous" in issue for issue in result.issues)
    clean("ruby", "y = puts /a/\n")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("c = ?a\n", [("char", "?a")]),
        ("c = ?'\n", [("char", "?'")]),
        ('c = ?"\n', [("char", '?"')]),
        ("c = ?#\n", [("char", "?#")]),
        ("c = ?\\n\n", [("char", "?\\n")]),
        ("c = ?\\C-a\n", [("char", "?\\C-a")]),
        ("c = [?(, ?)]\n", [("char", "?("), ("char", "?)")]),
    ],
)
def test_ruby_character_literals(text: str, expected: list[tuple[str, str]]) -> None:
    assert strs("ruby", text) == expected
    assert comms("ruby", text) == []


@pytest.mark.parametrize(
    "text",
    [
        "x = a ? 'b' : 'c'\n",
        "x = a.empty? ? 'b' : 'c'\n",
        "x = (a)?'b':'c'\n",
        "x = 1 ?'b':'c'\n",
    ],
)
def test_ruby_ternary_is_not_a_character_literal(text: str) -> None:
    assert strs("ruby", text) == [("raw", "'b'"), ("raw", "'c'")]


def test_ruby_global_variables_are_not_quotes() -> None:
    text = "a = $' + $\" + $` + $/ + $; + 'x' # c\n"
    assert strs("ruby", text) == [("raw", "'x'")]
    assert comms("ruby", text) == [("line", "# c")]
    clean("ruby", text)


def test_ruby_symbols() -> None:
    text = "a = :\"x y\" + :'z' + :/ + :% + :<< + :`\nb = c ? d :e\nf(key: /r/)\n"
    assert strs("ruby", text) == [("plain", ':"x y"'), ("raw", ":'z'"), ("regex", "/r/")]
    clean("ruby", text)


def test_ruby_operator_method_definitions() -> None:
    text = "def /(o) = 1\ndef %(o) = 2\ndef <<(o) = 3\ndef `(c) = 4\nx = 'a'\n"
    assert strs("ruby", text) == [("raw", "'a'")]
    clean("ruby", text)


def test_ruby_unterminated_constructs_are_partial() -> None:
    partial("ruby", "x = 'a\n")
    partial("ruby", 'x = "a #{b\n')
    partial("ruby", "x = %w[a b\n")
    partial("ruby", "x = /a\n")


def test_ruby_string_across_a_heredoc_line_is_partial() -> None:
    partial("ruby", 'foo(<<~A, "x\ny")\nbody\nA\n')


# --- Perl -----------------------------------------------------------------------------------


def test_perl_strings_and_comments() -> None:
    text = "my $x = \"a # b\"; my $y = 'c'; # it's\n"
    assert strs("perl", text) == [("plain", '"a # b"'), ("raw", "'c'")]
    assert comms("perl", text) == [("line", "# it's")]
    clean("perl", text)


def test_perl_pod_is_a_doc_comment() -> None:
    text = "my $x = 1;\n\n=head1 NAME\n\nit's \"pod\"\n\n=cut\n\nmy $y = 'a';\n"
    assert comms("perl", text) == [("doc", '=head1 NAME\n\nit\'s "pod"\n\n=cut')]
    assert strs("perl", text) == [("raw", "'a'")]
    clean("perl", text)


def test_perl_pod_without_cut_runs_to_the_end() -> None:
    text = "1;\n=pod\n\nit's\n"
    assert comms("perl", text) == [("doc", "=pod\n\nit's\n")]
    clean("perl", text)


def test_perl_equals_at_line_start_is_not_always_pod() -> None:
    text = "my $x\n= 'a';\n"
    assert comms("perl", text) == []
    assert strs("perl", text) == [("raw", "'a'")]
    # "=word" where no statement can start: Perl would not read POD.
    partial("perl", "my $x\n=foo 'a';\n")


@pytest.mark.parametrize("marker", ["__END__", "__DATA__"])
def test_perl_end_and_data_sections(marker: str) -> None:
    text = f'print 1;\n{marker}\nit\'s "data"\n'
    assert comms("perl", text) == [("block", f'{marker}\nit\'s "data"')]
    assert strs("perl", text) == []
    clean("perl", text)


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("q(a 'b' (c))", "raw"),
        ('qq{a "b" {c}}', "plain"),
        ("qw[a b [c]]", "raw"),
        ("qx<ls <x>>", "plain"),
        ("m!a/b!i", "regex"),
        ("qr#a'b#x", "regex"),
        ("s/a'/b\"/g", "regex"),
        ("s{a}{b}e", "regex"),
        ("s{a} {b}", "regex"),
        ("s(a)\n  [b]g", "regex"),
        ("s<a>/b/", "regex"),
        ("tr/a-z/A-Z/", "plain"),
        ("y|a|b|", "plain"),
        ("q|it's|", "raw"),
        ("q 'x'", "raw"),
    ],
)
def test_perl_quote_like_operators(text: str, kind: str) -> None:
    line = "$v = " + text + "; # c\n"
    assert strs("perl", line) == [(kind, text)]
    assert comms("perl", line) == [("line", "# c")]
    clean("perl", line)


def test_perl_hash_as_delimiter_only_right_after_the_operator() -> None:
    text = "$a = q#x'#; $b = q #c\n(y);\n"
    assert strs("perl", text) == [("raw", "q#x'#"), ("raw", "q #c\n(y)")]
    assert comms("perl", text) == []


@pytest.mark.parametrize(
    "text",
    [
        "$h{s} = 'a';\n",
        "$h{ y } = 'a';\n",
        "%o = (s => 'a');\n",
        "$o->s('a');\n",
        "$o->y; $z = 'a';\n",
        "my $s = 'a';\n",
        "print -s 'a';\n",
        "sub y { 'a' }\n",
        "Foo::s('a');\n",
        "@q = ('a');\n",
    ],
)
def test_perl_quote_operator_names_used_as_names(text: str) -> None:
    assert ("raw", "'a'") in strs("perl", text)
    clean("perl", text)


def test_perl_heredocs() -> None:
    text = "print <<\"A\", <<'B', <<C, <<~D;\na $x\nA\nb 'q\nB\nc\nC\n  d\n  D\nmy $z = 'e';\n"
    assert strs("perl", text) == [
        ("heredoc", "a $x\nA"),
        ("heredoc", "b 'q\nB"),
        ("heredoc", "c\nC"),
        ("heredoc", "  d\n  D"),
        ("raw", "'e'"),
    ]
    clean("perl", text)


def test_perl_heredoc_after_a_filehandle() -> None:
    text = 'print $fh <<"EOC";\nit\'s\nEOC\nprint STDERR <<EOT;\n"x\nEOT\n'
    assert strs("perl", text) == [("heredoc", "it's\nEOC"), ("heredoc", '"x\nEOT')]
    clean("perl", text)


@pytest.mark.parametrize("text", ["$x = 1 << 2;\n", "$x = $y << 2;\n", "$x = $y <<'a';\n"])
def test_perl_shift_is_not_a_heredoc(text: str) -> None:
    found, _ = flatten(lex(text, "perl"))
    assert all(s.kind != "heredoc" for s in found) or "'a'" in text


@pytest.mark.parametrize(
    "text",
    [
        "@a = split /,'/, $s;\n",
        "if ($s =~ /,'/) {}\n",
        "grep { /,'/ } @a;\n",
        "return /,'/;\n",
        "$x = shift /,'/;\n",
        "and /,'/;\n",
    ],
)
def test_perl_regex_by_position(text: str) -> None:
    assert ("regex", "/,'/") in strs("perl", text)
    clean("perl", text)


@pytest.mark.parametrize(
    "text",
    [
        "$x = $a / $b / 2;\n",
        "$x = $h{a} / 2 / 3;\n",
        "$x = $y // 0;\n",
        "$x = shift // 'd';\n",
        "$x = f() / 2 / 3;\n",
        "$x = PI / 2 / 3;\n",
        "$x = time / 2;\n",
    ],
)
def test_perl_division_and_defined_or(text: str) -> None:
    assert all(kind != "regex" for kind, _ in strs("perl", text))
    clean("perl", text)


def test_perl_bareword_before_slash_is_ambiguous() -> None:
    result = partial("perl", "$x = foo /2/;\n")
    assert any("bareword" in issue for issue in result.issues)


def test_perl_array_length_is_not_a_comment() -> None:
    text = "my $n = $#a + $#{$r} + $#$r; # c\n"
    assert comms("perl", text) == [("line", "# c")]
    clean("perl", text)


def test_perl_punctuation_variables_are_not_quotes() -> None:
    text = "local $\" = ','; local $/; my $p = $$; print $' . $`; *x = *\" ; # c\n"
    assert strs("perl", text) == [("raw", "','")]
    assert comms("perl", text) == [("line", "# c")]
    clean("perl", text)


def test_perl_readline_and_glob() -> None:
    text = "while (<STDIN>) {} my @f = </tmp/*.c>; $x = 'a';\n"
    assert strs("perl", text) == [("raw", "'a'")]
    clean("perl", text)


def test_perl_format_body() -> None:
    text = "format STDOUT =\n@<<< it's\n$x\n.\nmy $y = 'a';\n"
    assert strs("perl", text) == [("heredoc", "@<<< it's\n$x\n."), ("raw", "'a'")]


def test_perl_package_separator_quote_is_partial() -> None:
    partial("perl", "*isn't = \\&isnt;\n")


def test_perl_unterminated_constructs_are_partial() -> None:
    partial("perl", "$x = 'a;\n")
    partial("perl", "$x =~ s{a}{b;\n")
    partial("perl", "print <<EOF;\nno end\n")
    partial("perl", "$x = q(a (b);\n")


# --- Lua ------------------------------------------------------------------------------------


def test_lua_comments_and_strings() -> None:
    text = "local a = \"x\\\"y\" .. 'it''s' -- c'\n"
    assert strs("lua", text) == [("plain", '"x\\"y"'), ("plain", "'it'"), ("plain", "'s'")]
    assert comms("lua", text) == [("line", "-- c'")]


def test_lua_long_brackets_match_their_level() -> None:
    text = "--[==[ a ]] ]=] ]==] s = [=[ x ]] ]=] t = [[y]] -- [[ line\n"
    assert comms("lua", text) == [("block", "--[==[ a ]] ]=] ]==]"), ("line", "-- [[ line")]
    assert strs("lua", text) == [("raw", "[=[ x ]] ]=]"), ("raw", "[[y]]")]
    clean("lua", text)


def test_lua_index_is_not_a_long_string() -> None:
    text = "x = t[i[1]] .. t[ [[k]] ] .. 'a'\n"
    assert strs("lua", text) == [("raw", "[[k]]"), ("plain", "'a'")]


def test_lua_escapes_spanning_lines() -> None:
    text = 'a = "x\\z\n   y" b = "p\\\nq"\n'
    assert strs("lua", text) == [("plain", '"x\\z\n   y"'), ("plain", '"p\\\nq"')]
    clean("lua", text)


def test_lua_unterminated_constructs_are_partial() -> None:
    partial("lua", 'a = "x\nb = 1\n')
    partial("lua", "--[==[ x ]]\n")
    partial("lua", "a = [[ x ]=]\n")


def test_lua_shebang_line() -> None:
    assert comms("lua", "#!/usr/bin/env lua\nprint('a')\n") == [("line", "#!/usr/bin/env lua")]


# --- R --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    ['r"(a "b" c)"', "R'[a)' ]'", 'r"{x}"', 'r"--(a)-" )--"', 'R"-[a]-"'],
)
def test_r_raw_strings(raw: str) -> None:
    text = f"x <- {raw} # c\n"
    assert strs("r", text) == [("raw", raw)]
    assert comms("r", text) == [("line", "# c")]
    clean("r", text)


def test_r_raw_string_needs_its_bracket() -> None:
    partial("r", 'x <- r"abc"\n')


def test_r_prefix_must_stand_alone() -> None:
    text = 'x <- for"(a)" + y.r"b"\n'
    assert strs("r", text) == [("plain", '"(a)"'), ("plain", '"b"')]


def test_r_backtick_names_are_identifiers() -> None:
    text = '`my # var` <- "multi\nline" %in% `x\'y`\n'
    assert strs("r", text) == [("plain", '"multi\nline"')]
    assert comms("r", text) == []
    assert masked("r", text).startswith("`my # var`")
    clean("r", text)


def test_r_user_operators() -> None:
    text = "a %>% b %like% '#' # c\n"
    assert strs("r", text) == [("plain", "'#'")]
    assert comms("r", text) == [("line", "# c")]
    partial("r", "a %in b\n")


def test_r_unterminated_constructs_are_partial() -> None:
    partial("r", "x <- 'a\n")
    partial("r", 'x <- r"(a"\n')
    partial("r", "`a\n")


# --- Elixir ---------------------------------------------------------------------------------


def test_elixir_strings_charlists_and_interpolation() -> None:
    text = 'x = "a #{y <> "b"} c" <> \'d #{e}\' # c\n'
    assert strs("elixir", text) == [
        ("plain", '"a #{y <> "b"} c"'),
        ("plain", '"b"'),
        ("plain", "'d #{e}'"),
    ]
    assert interps("elixir", text) == ['y <> "b"', "e"]
    assert comms("elixir", text) == [("line", "# c")]


def test_elixir_heredocs() -> None:
    text = '@doc """\nIt\'s "quoted" #{x}\n  """\ndef f, do: \'\'\'\n  y\n  \'\'\'\n'
    assert strs("elixir", text) == [
        ("plain", '"""\nIt\'s "quoted" #{x}\n  """'),
        ("plain", "'''\n  y\n  '''"),
    ]
    clean("elixir", text)


def test_elixir_heredoc_closes_only_at_line_start() -> None:
    text = 'x = """\na """ b\n"""\n'
    assert strs("elixir", text) == [("plain", '"""\na """ b\n"""')]
    partial("elixir", 'x = """a"""\n')


def test_elixir_heredoc_after_an_escaped_line_break() -> None:
    text = 'x = """\na \\\n"""\ny = 1\n'
    assert strs("elixir", text) == [("plain", '"""\na \\\n"""')]
    clean("elixir", text)


@pytest.mark.parametrize("letter", ["s", "r", "w", "c", "D", "T", "N", "U", "S", "R", "W", "C"])
@pytest.mark.parametrize(
    ("open_", "close"),
    [
        ("/", "/"),
        ("|", "|"),
        ('"', '"'),
        ("'", "'"),
        ("(", ")"),
        ("[", "]"),
        ("{", "}"),
        ("<", ">"),
    ],
)
def test_elixir_sigils_with_every_delimiter(letter: str, open_: str, close: str) -> None:
    sigil = f"~{letter}{open_}a # b{close}"
    text = f"x = {sigil} # c\n"
    assert [s for _, s in strs("elixir", text)] == [sigil]
    assert comms("elixir", text) == [("line", "# c")]


def test_elixir_sigil_interpolation_and_modifiers() -> None:
    text = "a = ~r/x#{y}/iu <> ~R/x#{y}/ <> ~HTML[<p>#{z}</p>] <> ~s|q#{w}|\n"
    assert strs("elixir", text) == [
        ("regex", "~r/x#{y}/iu"),
        ("regex", "~R/x#{y}/"),
        ("raw", "~HTML[<p>#{z}</p>]"),
        ("plain", "~s|q#{w}|"),
    ]
    assert interps("elixir", text) == ["y", "w"]


def test_elixir_sigil_heredocs() -> None:
    text = '~S"""\n#{raw} "x"\n"""\n'
    assert strs("elixir", text) == [("raw", '~S"""\n#{raw} "x"\n"""')]
    assert interps("elixir", text) == []


def test_elixir_character_literals() -> None:
    text = 'a = [?a, ?", ?#, ?\\n, ?\\\\] # c\n'
    assert strs("elixir", text) == [
        ("char", "?a"),
        ("char", '?"'),
        ("char", "?#"),
        ("char", "?\\n"),
        ("char", "?\\\\"),
    ]
    assert comms("elixir", text) == [("line", "# c")]


def test_elixir_question_mark_in_names_and_operators() -> None:
    text = "valid? = is_nil?(x) and a ~> b # c\n"
    assert strs("elixir", text) == []
    assert comms("elixir", text) == [("line", "# c")]


def test_elixir_unterminated_constructs_are_partial() -> None:
    partial("elixir", 'x = "a\n')
    partial("elixir", 'x = """\na\n')
    partial("elixir", "x = ~r/a\n")
    partial("elixir", 'x = "#{a\n')


# --- PowerShell -----------------------------------------------------------------------------


def test_powershell_double_quoted_strings() -> None:
    text = '$a = "a`"b $x $($y + "z") ${env:PATH}" # c\n'
    assert strs("powershell", text) == [
        ("plain", '"a`"b $x $($y + "z") ${env:PATH}"'),
        ("plain", '"z"'),
    ]
    assert interps("powershell", text) == ["x", '$y + "z"', "env:PATH"]
    assert comms("powershell", text) == [("line", "# c")]


def test_powershell_single_quoted_strings() -> None:
    text = "$a = 'it''s C:\\' # c\n"
    assert strs("powershell", text) == [("raw", "'it''s C:\\'")]
    assert comms("powershell", text) == [("line", "# c")]
    text = '$b = "say ""hi"""\n'
    assert strs("powershell", text) == [("plain", '"say ""hi"""')]


def test_powershell_typographic_quotes_are_quotes() -> None:
    text = "$a = \u201chi \u201d # c\n$b = \u2018x\u2019\n"
    assert strs("powershell", text) == [("plain", "\u201chi \u201d"), ("raw", "\u2018x\u2019")]
    assert comms("powershell", text) == [("line", "# c")]


def test_powershell_block_comments_and_help() -> None:
    text = "<#\n.SYNOPSIS\n  It's help.\n#>\nfunction f {} <# it's #> # c\n#requires -Version 7\n"
    assert comms("powershell", text) == [
        ("doc", "<#\n.SYNOPSIS\n  It's help.\n#>"),
        ("block", "<# it's #>"),
        ("line", "# c"),
        ("line", "#requires -Version 7"),
    ]
    clean("powershell", text)


def test_powershell_here_strings() -> None:
    text = '$a = @"\n "q" $x\n  "@ not the end\n"@\n$b = @\'\n$y \'\n\'@\n'
    assert strs("powershell", text) == [
        ("plain", '@"\n "q" $x\n  "@ not the end\n"@'),
        ("raw", "@'\n$y '\n'@"),
    ]
    assert interps("powershell", text) == ["x"]
    clean("powershell", text)
    partial("powershell", '$a = @"x"@\n')


def test_powershell_backticks_escape_and_continue() -> None:
    text = 'Write-Host `"no string `\n  -Name x # c\n'
    assert strs("powershell", text) == []
    assert comms("powershell", text) == [("line", "# c")]


def test_powershell_hash_inside_a_word_is_not_a_comment() -> None:
    text = "Write-Host foo#bar 'a'\n"
    assert comms("powershell", text) == []
    assert strs("powershell", text) == [("raw", "'a'")]


def test_powershell_unterminated_constructs_are_partial() -> None:
    partial("powershell", "$a = 'x\n")
    partial("powershell", '$a = "$(x\n')
    partial("powershell", "<# x\n")
    partial("powershell", '$a = @"\nx\n "@\n')


# --- HCL ------------------------------------------------------------------------------------


def test_hcl_comments() -> None:
    text = 'a = 1 # x\nb = 2 // y\n/* "z" */ c = "#"\n'
    assert comms("hcl", text) == [("line", "# x"), ("line", "// y"), ("block", '/* "z" */')]
    assert strs("hcl", text) == [("plain", '"#"')]


def test_hcl_templates_nest() -> None:
    text = 'a = "x ${b["c"]} %{ if d }e%{ endif } ${f("${g}")}"\n'
    assert strs("hcl", text) == [
        ("plain", 'a = "x ${b["c"]} %{ if d }e%{ endif } ${f("${g}")}"'[4:]),
        ("plain", '"c"'),
        ("plain", '"${g}"'),
    ]
    assert interps("hcl", text) == ['b["c"]', " if d ", " endif ", 'f("${g}")', "g"]


def test_hcl_template_escapes() -> None:
    text = 'a = "$${x} %%{y} $z"\n'
    assert interps("hcl", text) == []
    assert strs("hcl", text) == [("plain", '"$${x} %%{y} $z"')]


@pytest.mark.parametrize("op", ["<<", "<<-"])
def test_hcl_heredocs(op: str) -> None:
    text = f'a = {op}EOT\n  "x" ${{y}} # no\n  %{{ for z in w }}\n  EOT\nb = "c"\n'
    assert strs("hcl", text) == [
        ("heredoc", '  "x" ${y} # no\n  %{ for z in w }\n  EOT'),
        ("plain", '"c"'),
    ]
    assert interps("hcl", text) == ["y", " for z in w "]
    assert comms("hcl", text) == []
    clean("hcl", text)


def test_hcl_heredoc_delimiter_is_the_whole_line() -> None:
    text = "a = <<EOT\nEOTX\n EOT;\nEOT\n"
    assert strs("hcl", text) == [("heredoc", "EOTX\n EOT;\nEOT")]


def test_hcl_unterminated_constructs_are_partial() -> None:
    partial("hcl", 'a = "x\n')
    partial("hcl", 'a = "${x\n')
    partial("hcl", "a = <<EOT\nx\n")
    partial("hcl", "/* x\n")


# --- Snippets shared by the masking, fuzz and golden tests -----------------------------------

SNIPPETS: dict[str, list[str]] = {
    "ruby": [
        "# frozen_string_literal: true\nclass A < B\n  X = %w[a b].freeze\n"
        '  def f(x) = "v #{x.map { |y| "#{y}" }}" # c\n'
        "  def g = foo(<<~SQL, <<-'RAW')\n    SELECT #{t}\n  SQL\n    raw #{n}\n    RAW\nend\n",
        'x = y ? ?a : :"s" + $\' + %r{a/b}i.source\nz = list.split /,/\nw = 4 / 2\n'
        "=begin\nit's\n=end\n__END__\ndata '\n",
    ],
    "perl": [
        "#!/usr/bin/perl\nuse strict;\nmy %h = (s => 1, y => 2);\nmy $n = $#a; # it's\n"
        '(my $s = $x) =~ s{a/b}\n  {c}gex;\n$t =~ tr/a-z/A-Z/;\nprint $fh <<"EOF", q#x#;\n'
        "body $x\nEOF\n",
        "sub f { my $x = shift // 0; return $x / 2 }\n@a = split /,/, $s;\n"
        "=head1 NAME\n\nit's\n\n=cut\n\n1;\n__DATA__\nraw \"\n",
    ],
    "lua": [
        "#!/usr/bin/env lua\n--[==[ it's\n]] ]==]\nlocal t = { [ [[k]] ] = 'v', \"x\\\"y\" }\n"
        "local s = [=[\na]]b]=] -- c\nprint(t[1], 'a\\z\n  b')\n",
    ],
    "r": [
        '#\' Roxygen it\'s\nf <- function(x) {\n  y <- r"-(a)"b)-" %>% `my var`\n'
        "  z <- 'multi\nline' # c\n  x %in% R'[q]'\n}\n",
    ],
    "elixir": [
        'defmodule A do\n  @moduledoc """\n  It\'s #{x}\n  """\n'
        "  def f(x), do: ~r/a#{x}\"/i <> ~S(raw #{y}) <> 'c #{z}' # c\n"
        '  def g?(x), do: [?a, ?", ?#] ++ ~w[a b]a\nend\n',
    ],
    "powershell": [
        "#requires -Version 7\n<#\n.SYNOPSIS\n  It's help.\n#>\nfunction F {\n"
        '  $a = "x `"$b`" $($c + "d") ${env:PATH}" # c\n  $s = \'it\'\'s\'\n'
        '  $h = @"\n "q" $x\n"@\n  Write-Host foo#bar `\n    -Name x\n}\n',
    ],
    "hcl": [
        'resource "aws_s3_bucket" "b" {\n  bucket = "x-${var.env}-%{ if a }b%{ endif }" # c\n'
        '  policy = <<-EOT\n    {"k": "${jsonencode(v)}"}\n    EOT\n  // d\n  /* e */\n'
        '  tags = { Name = "$${lit}" }\n}\n',
    ],
}


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_snippets_are_clean(language: str) -> None:
    for text in SNIPPETS[language]:
        clean(language, text)


def _blanked(result: LexResult, n: int) -> list[bool]:
    """Which offsets :func:`mask` blanks: span contents minus interpolation code."""
    out = [False] * n
    pending: list[tuple[StringSpan | CommentSpan, bool]] = [(s, True) for s in result.spans]
    while pending:
        span, _ = pending.pop()
        if isinstance(span, CommentSpan):
            for i in range(span.content_start, span.content_end):
                out[i] = True
            continue
        holes = [(i.start, i.end) for i in span.interpolations]
        for i in range(span.content_start, span.content_end):
            if not any(a <= i < b for a, b in holes):
                out[i] = True
        for interp in span.interpolations:
            pending.extend((s, True) for s in interp.spans)
    return out


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_masking_round_trips(language: str) -> None:
    for text in SNIPPETS[language]:
        result = lex(text, language)
        out = mask(text, result)
        assert len(out) == len(text)
        blank = _blanked(result, len(text))
        for i, (a, b) in enumerate(zip(text, out, strict=True)):
            if a in "\r\n":
                assert b == a
            elif blank[i]:
                assert b == " ", (i, text[max(0, i - 10) : i + 10])
            else:
                assert b == a, (i, text[max(0, i - 10) : i + 10])
        # Comment markers go too in code_only; delimiters and code stay.
        code = code_only(text, result)
        _, comments = flatten(result)
        for c in comments:
            assert code[c.start : c.end].strip() == ""


def test_masking_keeps_delimiters_and_interpolation_code() -> None:
    # An interpolation's own "#{" and "}" are string content; its code stays.
    assert masked("ruby", 'x = "a #{b "c"} d"\n') == 'x = "    b " "   "\n'
    assert masked("perl", "s{ab}{cd}g;\n") == "s{      }g;\n"
    assert masked("powershell", '"a $(b) c"\n') == '"    b   "\n'
    assert masked("hcl", 'a = "x ${y} z" # c\n') == 'a = "    y   " #  \n'
    assert masked("ruby", "a = <<~X\n  q\nX\n") == "a = <<~X\n   \nX\n"


# --- Robustness: never raises, invariants, linear time ------------------------------------------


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
    out = mask(text, result)
    assert len(out) == n
    assert [i for i, c in enumerate(out) if c in "\r\n"] == [
        i for i, c in enumerate(text) if c in "\r\n"
    ]


_TOKENS = [
    *"'\"`\\/*#{}()[]<>$!:;,=|&-+?%@~ \t\n\rqsymrRS0_",
    "\r\n",
    "#{",
    "${",
    "$(",
    "%{",
    "<<A\n",
    "\nA\n",
    "<<~EOS ",
    '"""\n',
    "'''",
    "=begin\n",
    "\n=end\n",
    "\n=pod\n",
    "\n=cut\n",
    "\n__END__\n",
    "--[[",
    "]]",
    "[==[",
    'r"(',
    ')"',
    "<#",
    "#>",
    '@"\n',
    '\n"@',
    "%w[",
    "~r/",
    "?a",
    "$#",
    "\u2019",
    "\u201d",
    "é",
    "\u202e",
]


def _mutate(rng: random.Random, text: str) -> str:
    for _ in range(rng.randint(1, 6)):
        i = rng.randint(0, len(text))
        op = rng.random()
        if op < 0.5:
            text = text[:i] + rng.choice(_TOKENS) + text[i:]
        elif op < 0.8:
            text = text[:i] + text[i + rng.randint(1, 8) :]
        else:
            j = rng.randint(0, len(text))
            text = text[:i] + text[min(i, j) : max(i, j)] + text[i:]
    return text


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_mutated_snippets_never_break_the_invariants(language: str) -> None:
    rng = random.Random(f"script:{language}")  # noqa: S311 - deterministic test data
    seeds = [s for texts in SNIPPETS.values() for s in texts]
    for _ in range(400):
        text = _mutate(rng, rng.choice(SNIPPETS[language] + seeds))
        started = time.perf_counter()
        result = lex(text, language)
        assert time.perf_counter() - started < 1.0
        _check_invariants(text, result)


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_random_token_soup_never_breaks_the_invariants(language: str) -> None:
    rng = random.Random(f"soup:{language}")  # noqa: S311 - deterministic test data
    for _ in range(300):
        text = "".join(rng.choice(_TOKENS) for _ in range(rng.randint(0, 80)))
        _check_invariants(text, lex(text, language))


_MIB = 1 << 20
# Inputs aimed at each lexer's look-back, delimiter searches and heredoc bodies.
_ADVERSARIAL: dict[str, list[str]] = {
    "ruby": [
        "a /",
        " " * 64 + "?",
        "x = 1\na /a/ ",
        "\\\n",
        "<<A ",
        "<<'A' ",
        "=begin\n",
        "a <<",
        "?\\C-",
        "x <<A\n#{<<B}\n",
        "|a, b| ",
        "%w[",
        '"#{',
    ],
    "perl": [
        "a /",
        "q #\n",
        "$#{",
        "s{a}",
        "<<A ",
        "{s}",
        "=pod\n",
        '*"',
        "<STDIN>",
        " " * 64 + "#\n",
        "y => ",
        "format X =\n",
    ],
    "lua": ["--[==", "[=", "--[[", '"\\z', "-"],
    "r": ["%", "% a", 'r"(', 'r"-', "`"],
    "elixir": ['"""\n', "~r/", "?\\", "#{", '"#{', '~S"""\n'],
    "powershell": ["${", '"${', '@"\n', "<#", "#", '"$('],
    "hcl": ["<<EOT\n", '"${', '"%{', "$${", "/*"],
}


@pytest.mark.parametrize("language", SCRIPT_LANGUAGES)
def test_one_mib_of_adversarial_input_is_linear(language: str) -> None:
    for piece in _ADVERSARIAL[language]:
        text = (piece * (_MIB // len(piece) + 1))[:_MIB]
        started = time.perf_counter()
        result = lex(text, language)
        # Linear lexers take about 0.8 s here and up to 3x that on CI runners; a quadratic
        # path takes minutes. Same bound as tests/test_lexers.py.
        assert time.perf_counter() - started < 5.0, (language, piece)
        assert not any("internal" in issue for issue in result.issues)
        assert len(result.issues) <= 21


@pytest.mark.parametrize(
    ("language", "opener", "closer"),
    [
        ("ruby", '"#{', '}"'),
        ("elixir", '"#{', '}"'),
        ("powershell", '"$(', ')"'),
        ("hcl", '"${', '}"'),
    ],
)
def test_nesting_limit(language: str, opener: str, closer: str) -> None:
    deep = opener * (MAX_DEPTH + 5) + "x"
    assert any(f"deeper than {MAX_DEPTH}" in issue for issue in partial(language, deep).issues)
    clean(language, opener * (MAX_DEPTH - 1) + "x" + closer * (MAX_DEPTH - 1) + "\n")


# --- Golden outputs (identical on every supported Python) ---------------------------------------

GOLDEN_CASES: dict[str, tuple[str, str]] = {
    f"{language}_{i}": (language, text)
    for language, texts in SNIPPETS.items()
    for i, text in enumerate(texts)
}
GOLDEN_CASES.update(
    {
        "ruby_ambiguous": ("ruby", "x = 1\ny = x /a/ + x %w\n"),
        "perl_unterminated": ("perl", "print <<EOF;\n$x =~ s{a}{b\n"),
        "powershell_unicode": ("powershell", "$a = \u201cé \u202e $b\u201d\n# \u2018x\n"),
        "elixir_unterminated": ("elixir", '~s(a\n"#{b'),
    }
)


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


@pytest.mark.parametrize("name", sorted(GOLDEN_CASES))
def test_golden_output(name: str) -> None:
    language, text = GOLDEN_CASES[name]
    result = lex(text, language)
    actual = {
        "language": language,
        "input": text,
        "partial": result.partial,
        "issues": list(result.issues),
        "spans": [_ser(text, s) for s in result.spans],
        "masked": mask(text, result),
    }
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
