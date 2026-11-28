"""Statements for the script-family languages: Ruby, Perl, Lua, R, Elixir, PowerShell, HCL."""

from __future__ import annotations

import time

import pytest

from codeveto.lexers import lex, mask
from codeveto.statements import split


def texts(language: str, text: str) -> list[tuple[int, int, str]]:
    result = lex(text, language)
    return [
        (s.start_line, s.end_line, s.text)
        for s in split(text, language, result, mask(text, result))
    ]


# --- Ruby ------------------------------------------------------------------------------


def test_ruby_heredocs_join_their_opening_line() -> None:
    assert texts("ruby", "x = foo(<<~A)\n  body\nA\ny = 1\n") == [
        (1, 3, "x = foo(<<~A)\n  body\nA"),
        (4, 4, "y = 1"),
    ]
    assert texts("ruby", "x = foo(<<~A, <<~B)\n  a\nA\n  b\nB\ny = 1\n") == [
        (1, 5, "x = foo(<<~A, <<~B)\n  a\nA\n  b\nB"),
        (6, 6, "y = 1"),
    ]


def test_ruby_brackets_join_but_blocks_do_not() -> None:
    text = (
        "h = {\n"  # 1
        "  a: 1,\n"  # 2
        "  b: [2],\n"  # 3
        "}\n"  # 4
        "items.each do |x|\n"  # 5
        "  puts x\n"  # 6
        "end\n"  # 7
        "foo(xs.map do |x|\n"  # 8
        "  x + 1\n"  # 9
        "end)\n"  # 10
        "xs.each { |x|\n"  # 11
        "  y = x\n"  # 12
        "}\n"  # 13
        "{\n"  # 14
        "  a: 1\n"  # 15
        "}\n"  # 16
    )
    assert texts("ruby", text) == [
        (1, 4, "h = {\n  a: 1,\n  b: [2],\n}"),
        (5, 5, "items.each do |x|"),
        (6, 6, "puts x"),
        (7, 7, "end"),
        (8, 8, "foo(xs.map do |x|"),
        (9, 9, "x + 1"),
        (10, 10, "end)"),
        (11, 11, "xs.each { |x|"),
        (12, 12, "y = x"),
        (13, 13, "}"),
        (14, 16, "{\n  a: 1\n}"),  # a hash literal at the start of a statement
    ]


def test_ruby_continuations() -> None:
    text = (
        "z = a +\n"  # 1
        "  b\n"  # 2
        "w = foo \\\n"  # 3
        "  bar\n"  # 4
        "q = list\n"  # 5
        "  .map(&:to_s)\n"  # 6
        "  &.first\n"  # 7
        "ok = a &&\n"  # 8
        "  b\n"  # 9
    )
    assert texts("ruby", text) == [
        (1, 2, "z = a +\n  b"),
        (3, 4, "w = foo \\\n  bar"),
        (5, 7, "q = list\n  .map(&:to_s)\n  &.first"),
        (8, 9, "ok = a &&\n  b"),
    ]


def test_ruby_near_misses_end_the_statement() -> None:
    # Block parameters, predicate and bang methods, an escaped backslash,
    # a symbol named "do" and an endless range-like "..." do not continue.
    text = (
        "xs.each do |x|\n"  # 1
        "  y = x.empty?\n"  # 2
        "  z = x.save!\n"  # 3
        "  w = foo \\\\\n"  # 4
        "  v = :do\n"  # 5
        "  bar(...)\n"  # 6
        "end\n"  # 7
    )
    assert [(a, b) for a, b, _ in texts("ruby", text)] == [(n, n) for n in range(1, 8)]


# --- Perl ------------------------------------------------------------------------------


def test_perl_heredoc_and_semicolons() -> None:
    text = (
        "print <<EOF;\n"  # 1
        "body\n"  # 2
        "EOF\n"  # 3
        "my $y = 1;\n"  # 4
        "my $z = foo($a)\n"  # 5
        "  . $b;\n"  # 6
    )
    assert texts("perl", text) == [
        (1, 3, "print <<EOF;\nbody\nEOF"),
        (4, 4, "my $y = 1;"),
        (5, 6, "my $z = foo($a)\n  . $b;"),
    ]


def test_perl_hash_literals_join_and_blocks_do_not() -> None:
    text = (
        "sub foo {\n"  # 1
        "  my $h = {\n"  # 2
        "    a => { b => 1 },\n"  # 3
        "  };\n"  # 4
        "  if ($x)\n"  # 5
        "  {\n"  # 6
        "    bar();\n"  # 7
        "  }\n"  # 8
        "  return {\n"  # 9
        "    c => 2,\n"  # 10
        "  };\n"  # 11
        "}\n"  # 12
        "my $s = $h{a};\n"  # 13
    )
    assert texts("perl", text) == [
        (1, 1, "sub foo {"),
        (2, 4, "my $h = {\n    a => { b => 1 },\n  };"),
        (5, 6, "if ($x)\n  {"),
        (7, 7, "bar();"),
        (8, 8, "}"),
        (9, 11, "return {\n    c => 2,\n  };"),
        (12, 12, "}"),
        (13, 13, "my $s = $h{a};"),
    ]


# --- Lua -------------------------------------------------------------------------------


def test_lua_long_strings_tables_and_blocks() -> None:
    text = (
        "x = [[\n"  # 1
        "body\n"  # 2
        "]]\n"  # 3
        "local t = {\n"  # 4
        "  a = { 1 },\n"  # 5
        "}\n"  # 6
        "pcall(function()\n"  # 7
        "  foo()\n"  # 8
        "end)\n"  # 9
        "for i = 1, 3 do\n"  # 10
        "  bar(i)\n"  # 11
        "end\n"  # 12
    )
    assert texts("lua", text) == [
        (1, 3, "x = [[\nbody\n]]"),
        (4, 6, "local t = {\n  a = { 1 },\n}"),
        (7, 7, "pcall(function()"),
        (8, 8, "foo()"),
        (9, 9, "end)"),
        (10, 10, "for i = 1, 3 do"),
        (11, 11, "bar(i)"),
        (12, 12, "end"),
    ]


def test_lua_continuations_and_near_misses() -> None:
    text = (
        "if a and\n"  # 1
        "  b then\n"  # 2
        "  c()\n"  # 3
        "end\n"  # 4
        "local s = a\n"  # 5
        "  .. b\n"  # 6
        "obj\n"  # 7
        "  :method()\n"  # 8
        "return ...\n"  # 9
        "::label::\n"  # 10
    )
    assert texts("lua", text) == [
        (1, 2, "if a and\n  b then"),
        (3, 3, "c()"),
        (4, 4, "end"),
        (5, 6, "local s = a\n  .. b"),
        (7, 8, "obj\n  :method()"),
        (9, 9, "return ..."),
        (10, 10, "::label::"),
    ]


# --- R ---------------------------------------------------------------------------------


def test_r_strings_brackets_blocks_and_operators() -> None:
    text = (
        'x <- "a\n'  # 1
        'b"\n'  # 2
        "f <- function(a) {\n"  # 3
        "  a + 1\n"  # 4
        "}\n"  # 5
        "z <- df %>%\n"  # 6
        "  filter(x)\n"  # 7
        "l <- list(\n"  # 8
        "  a = 1\n"  # 9
        ")\n"  # 10
        "lapply(xs, function(i) {\n"  # 11
        "  i\n"  # 12
        "})\n"  # 13
        "y <- 1\n"  # 14
        "y\n"  # 15
    )
    assert texts("r", text) == [
        (1, 2, 'x <- "a\nb"'),
        (3, 3, "f <- function(a) {"),
        (4, 4, "a + 1"),
        (5, 5, "}"),
        (6, 7, "z <- df %>%\n  filter(x)"),
        (8, 10, "l <- list(\n  a = 1\n)"),
        (11, 11, "lapply(xs, function(i) {"),
        (12, 12, "i"),
        (13, 13, "})"),
        (14, 14, "y <- 1"),
        (15, 15, "y"),
    ]


# --- Elixir ----------------------------------------------------------------------------


def test_elixir_heredocs_maps_blocks_and_pipes() -> None:
    text = (
        'x = """\n'  # 1
        "body\n"  # 2
        '"""\n'  # 3
        "defmodule A do\n"  # 4
        "  def f(x) do\n"  # 5
        "    x\n"  # 6
        "    |> g()\n"  # 7
        "  end\n"  # 8
        "  def h, do:\n"  # 9
        "    1\n"  # 10
        "  m = %{\n"  # 11
        "    a: 1\n"  # 12
        "  }\n"  # 13
        "end\n"  # 14
        "Enum.map(xs, fn x ->\n"  # 15
        "  x + 1\n"  # 16
        "end)\n"  # 17
    )
    assert texts("elixir", text) == [
        (1, 3, 'x = """\nbody\n"""'),
        (4, 4, "defmodule A do"),
        (5, 5, "def f(x) do"),
        (6, 7, "x\n    |> g()"),
        (8, 8, "end"),
        (9, 10, "def h, do:\n    1"),
        (11, 13, "m = %{\n    a: 1\n  }"),
        (14, 14, "end"),
        (15, 15, "Enum.map(xs, fn x ->"),
        (16, 16, "x + 1"),
        (17, 17, "end)"),
    ]


def test_elixir_near_misses() -> None:
    # A clause arrow, a closed binary and atoms named like keywords end the line.
    text = (
        "case x do\n"  # 1
        "  {:ok, v} ->\n"  # 2
        "    v\n"  # 3
        "end\n"  # 4
        "b = <<1, 2>>\n"  # 5
        "c = [:do, :end]\n"  # 6
        "d = 3\n"  # 7
    )
    assert [(a, b) for a, b, _ in texts("elixir", text)] == [(n, n) for n in range(1, 8)]
    joined = texts("elixir", "with {:ok, a} <- f(),\n     {:ok, b} <- g(a) do\n  b\nend\n")
    assert joined[0][:2] == (1, 2)


# --- PowerShell ------------------------------------------------------------------------


def test_powershell_here_strings_blocks_and_continuations() -> None:
    text = (
        '$a = @"\n'  # 1
        "body\n"  # 2
        '"@\n'  # 3
        "function Foo {\n"  # 4
        "  $h = @{\n"  # 5
        "    a = 1\n"  # 6
        "  }\n"  # 7
        "  Get-Item x |\n"  # 8
        "    Select-Object y\n"  # 9
        "  Get-Item `\n"  # 10
        "    -Path z\n"  # 11
        "  $c = $a -and\n"  # 12
        "    $b\n"  # 13
        "  Get-ChildItem -Recurse\n"  # 14
        "  $xs | ForEach-Object {\n"  # 15
        "    $_\n"  # 16
        "  }\n"  # 17
        "}\n"  # 18
    )
    assert texts("powershell", text) == [
        (1, 3, '$a = @"\nbody\n"@'),
        (4, 4, "function Foo {"),
        (5, 7, "$h = @{\n    a = 1\n  }"),
        (8, 9, "Get-Item x |\n    Select-Object y"),
        (10, 11, "Get-Item `\n    -Path z"),
        (12, 13, "$c = $a -and\n    $b"),
        (14, 14, "Get-ChildItem -Recurse"),
        (15, 15, "$xs | ForEach-Object {"),
        (16, 16, "$_"),
        (17, 17, "}"),
        (18, 18, "}"),
    ]


def test_powershell_near_misses() -> None:
    # A wildcard, an escaped backtick and a switch parameter end the line.
    text = "Get-ChildItem *\nWrite-Host ``\nRemove-Item x -Force\n"
    assert [(a, b) for a, b, _ in texts("powershell", text)] == [(1, 1), (2, 2), (3, 3)]


# --- HCL -------------------------------------------------------------------------------


def test_hcl_heredocs_objects_and_blocks() -> None:
    text = (
        "a = <<EOT\n"  # 1
        "  body\n"  # 2
        "EOT\n"  # 3
        'resource "x" "y" {\n'  # 4
        "  tags = {\n"  # 5
        "    a = 1\n"  # 6
        "  }\n"  # 7
        "  n = 2\n"  # 8
        "}\n"  # 9
        "c = [\n"  # 10
        "  { b = 1 },\n"  # 11
        "]\n"  # 12
    )
    assert texts("hcl", text) == [
        (1, 3, "a = <<EOT\n  body\nEOT"),
        (4, 4, 'resource "x" "y" {'),
        (5, 7, "tags = {\n    a = 1\n  }"),
        (8, 8, "n = 2"),
        (9, 9, "}"),
        (10, 12, "c = [\n  { b = 1 },\n]"),
    ]


def test_hcl_does_not_join_on_operators() -> None:
    # Outside brackets an HCL attribute ends at its line break.
    assert texts("hcl", "a = b +\nc = 1\n") == [(1, 1, "a = b +"), (2, 2, "c = 1")]


# --- Robustness ------------------------------------------------------------------------


def test_unbalanced_closers_are_ignored() -> None:
    assert texts("ruby", "end\n)\n}\nx = 1\n") == [
        (1, 1, "end"),
        (2, 2, ")"),
        (3, 3, "}"),
        (4, 4, "x = 1"),
    ]


_BIG = 200_000


@pytest.mark.parametrize(
    ("language", "text"),
    [
        ("ruby", "(" * _BIG),
        ("ruby", "do\n" * (_BIG // 3) + ")" * (_BIG // 3)),
        ("lua", "if x then\n" * (_BIG // 10) + "end\n" * (_BIG // 4)),
        ("elixir", "x |>\n" + "\n" * _BIG + "y\n"),
        ("perl", "foo\n" * (_BIG // 4)),
        ("powershell", "a `\n" * (_BIG // 4)),
        ("hcl", "{" * _BIG),
        ("r", "x <- y +\n" + "# c\n" * (_BIG // 4) + "z\n"),
        ("ruby", "x = <<~A\n" + "a\n" * (_BIG // 2) + "A\n"),
    ],
)
def test_script_statements_are_linear(language: str, text: str) -> None:
    started = time.perf_counter()
    texts(language, text)
    assert time.perf_counter() - started < 5.0
