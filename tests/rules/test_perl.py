"""Edge cases of the perl pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "lib/Shop/Report.pm"
STRICT = "use strict;\nuse warnings;\n"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


# --- two-arg-open -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        'open(FH, ">$file") or die;',
        "open FH, $file or die;",
        'open(my $fh, "<$path") || die;',
        "open my $fh, $path;",
        'CORE::open(FH, ">>$log");',
        "if (open(my $fh, $path)) { }",
        "open(OUT, qq{> $dir/out.txt});",
        "open(OUT, '>' . $path) or die;",
        "open(local *FH, $path);",
    ],
)
def test_two_arg_open_forms(call: str) -> None:
    assert _lines(STRICT + call + "\n", "perl/two-arg-open") == [3]


@pytest.mark.parametrize(
    "call",
    [
        "open(my $fh, '<', $path) or die;",
        'open my $fh, "<", $path or die;',
        "open(my $fh, '<:encoding(UTF-8)', $path);",
        'open(STDERR, ">&STDOUT");',
        "open(my $kid, '-|') // die;",
        'open(LOG, ">/var/log/app.log");',
        'open(my $fh, "-|", "git", "log");',
        "open(FH);",
        "$obj->open($path);",
        "IO::File->open($path, 'r');",
        "sub open { my ($self, $p) = @_ }",
        "my %h = (open => $x, close => $y);",
        "my $v = $opts{open};",
        "# open(FH, $file)",
        'print "open(FH, $file)";',
        "my $re = qr/open\\(FH, \\$file\\)/;",
    ],
)
def test_two_arg_open_near_misses_are_quiet(call: str) -> None:
    assert _lines(STRICT + call + "\n", "perl/two-arg-open") == []


def test_two_arg_open_across_lines() -> None:
    text = STRICT + "open(\n    FH,\n    $path\n) or die;\n"
    assert _lines(text, "perl/two-arg-open") == [3]


def test_two_arg_open_in_pod_and_heredoc_is_quiet() -> None:
    text = STRICT + "=pod\n\nopen(FH, $file);\n\n=cut\n\nprint <<EOT;\nopen(FH, $file);\nEOT\n"
    assert _lines(text, "perl/two-arg-open") == []


def test_two_arg_open_existing_debt_is_not_reported() -> None:
    old = STRICT + 'open(FH, ">$file") or die;\n'
    new = STRICT + 'open(FH, ">$file")  or die "cannot write";\n'
    assert _lines(new, "perl/two-arg-open", old=old) == []


# --- no-strict --------------------------------------------------------------------------

BODY = "sub total {\n    my ($self) = @_;\n    return $self->{total};\n}\n\n1;\n"


@pytest.mark.parametrize(
    "pragma",
    [
        "use strict;",
        "use strict 'vars';",
        "use v5.12;",
        "use v5.36;",
        "use 5.012;",
        "use 5.014_001;",
        "use 5.36.0;",
        "use Moose;",
        "use Mojo::Base -base;",
        "use Mojo::Base 'Mojolicious::Controller', -signatures;",
        "use Modern::Perl '2018';",
        "use common::sense;",
        "use strictures 2;",
        "use Test2::V0;",
    ],
)
def test_no_strict_pragmas_that_count(pragma: str) -> None:
    text = f"package Shop::Report;\n{pragma}\n\n" + BODY
    assert _lines(text, "perl/no-strict") == []


@pytest.mark.parametrize(
    "pragma",
    ["use warnings;", "use 5.010;", "use v5.10;", "use feature 'say';", "use strictly;", ""],
)
def test_no_strict_pragmas_that_do_not_count(pragma: str) -> None:
    text = f"package Shop::Report;\n{pragma}\n\n" + BODY
    assert _lines(text, "perl/no-strict") == [1]


def test_no_strict_in_pod_or_string_does_not_count() -> None:
    text = (
        "package Shop::Report;\n\n=pod\n\nuse strict;\n\n=cut\n\nmy $hint = 'use strict;';\n" + BODY
    )
    assert _lines(text, "perl/no-strict") == [1]


def test_no_strict_after_end_does_not_count() -> None:
    text = "package Shop::Report;\n" + BODY + "__END__\nuse strict;\n"
    assert _lines(text, "perl/no-strict") == [1]


@pytest.mark.parametrize(
    "path",
    ["t/basic.t", "t/lib/Fixture.pm", "xt/author/pod.t", "lib/Shop/Report.pod"],
)
def test_no_strict_quiet_for_tests_and_non_perl(path: str) -> None:
    assert _lines("package Fixture;\n" + BODY, "perl/no-strict", path) == []


def test_no_strict_quiet_for_data_files() -> None:
    data = "+{\n   locale_version => 1.29,\n   entry => <<'ENTRY',\n0041 ; [.1]\nENTRY\n};\n"
    table = "# generated\n\n$X{'a'} = 's';\n$X{'b'} = 't';\nreturn <<'END';\n1\nEND\n"
    assert _lines(data, "perl/no-strict", "lib/Locale/es.pl") == []
    assert _lines(table, "perl/no-strict", "lib/unicore/To/Jg.pl") == []


def test_no_strict_script_with_shebang() -> None:
    text = "#!/usr/bin/perl -w\n$x = shift;\nprint $x;\nexit 0;\n"
    assert _lines(text, "perl/no-strict", "bin/run.pl") == [1]


def test_no_strict_only_new_files() -> None:
    old = "package Shop::Report;\n" + BODY
    new = "package Shop::Report;\n# report totals\n" + BODY
    assert _lines(new, "perl/no-strict", old=old) == []
