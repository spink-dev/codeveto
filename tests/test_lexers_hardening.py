"""Lexer desyncs found by differential fuzzing against real parsers (scripts/fuzz_text.py).

Each case is text a compiler or interpreter reads as code while the lexer used
to blank it without marking the result ``partial`` (SPEC 5.5: the lexer never
masks silently).
"""

from __future__ import annotations

import pytest

from codeveto.lexers import LexResult, lex, mask


def visible(language: str, text: str, code: str, path: str | None = None) -> LexResult:
    """``code`` stays visible in the mask, or the result is ``partial``."""
    result = lex(text, language, path=path)
    if not result.partial:
        assert code in mask(text, result), (result, mask(text, result))
    return result


def exact(language: str, text: str, code: str, path: str | None = None) -> None:
    """``code`` stays visible and the result is not ``partial``."""
    result = visible(language, text, code, path)
    assert not result.partial, result.issues


def unsure(language: str, text: str, path: str | None = None) -> None:
    result = lex(text, language, path=path)
    assert result.partial, mask(text, result)
    assert result.issues


# --- Line breaks other than LF end line comments ------------------------------------------


@pytest.mark.parametrize(
    ("language", "marker", "brk"),
    [
        ("python", "#", "\r"),
        ("javascript", "//", "\r"),
        ("javascript", "//", "\u2028"),
        ("javascript", "//", "\u2029"),
        ("typescript", "//", "\u2028"),
        ("java", "//", "\r"),
        ("c", "//", "\r"),
        ("cpp", "//", "\r"),
        ("objc", "//", "\r"),
        ("csharp", "//", "\r"),
        ("csharp", "//", "\x85"),
        ("csharp", "//", "\u2028"),
        ("swift", "//", "\r"),
        ("dart", "//", "\r"),
        ("scala", "//", "\r"),
        ("groovy", "//", "\r"),
        ("lua", "--", "\r"),
        ("jsonc", "//", "\r"),
    ],
)
def test_lone_line_break_ends_a_line_comment(language: str, marker: str, brk: str) -> None:
    # Python, node, clang, javac and the others run the text after the break.
    text = f"{marker} note{brk}run(1)\n"
    exact(language, text, "run(1)")
    assert mask(text, lex(text, language)) == f"{marker}     {brk}run(1)\n"


def test_php_comment_ends_at_a_lone_cr() -> None:
    exact("php", "<?php // note\rsystem('id');\n", "system(")


def test_cr_before_lf_still_ends_comments_as_before() -> None:
    text = "# a\r\nx = 1\r\n"
    assert mask(text, lex(text, "python")) == "#  \r\nx = 1\r\n"


@pytest.mark.parametrize(("language", "marker"), [("go", "//"), ("rust", "//"), ("ruby", "#")])
def test_lone_cr_stays_inside_comments_where_the_language_says_so(
    language: str, marker: str
) -> None:
    # go, rustc and ruby keep reading the comment after a lone CR.
    text = f"{marker} note\rrun('evil')\n"
    result = lex(text, language)
    assert not result.partial
    assert "run" not in mask(text, result)


@pytest.mark.parametrize(
    ("language", "marker"),
    [
        ("kotlin", "//"),
        ("r", "#"),
        ("hcl", "#"),
        ("powershell", "#"),
        ("elixir", "#"),
        ("sql", "--"),
    ],
)
def test_lone_cr_in_a_comment_is_partial_where_readers_disagree(language: str, marker: str) -> None:
    unsure(language, f"{marker} note\rrun('evil')\n")


def test_requirements_comment_ends_where_pip_splits_lines() -> None:
    # pip reads requirement files with str.splitlines().
    for brk in "\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
        text = f"# pinned{brk}evil-package==1.0\n"
        exact("text", text, "evil-package", path="requirements.txt")


def test_c_line_splice_with_a_lone_cr_continues_the_comment() -> None:
    text = "// a \\\rhidden\ncode();\n"
    result = lex(text, "c")
    assert not result.partial
    assert mask(text, result) == "//    \r      \ncode();\n"


def test_c_block_comment_closed_across_a_cr_splice() -> None:
    # clang ends the comment at "*\<CR>/": system() is code.
    exact("c", "/* x *\\\r/ system(1); /* */\n", "system(1)")
    exact("cpp", "/* x *\\\r\n/ system(1); /* */\n", "system(1)")


def test_c_block_comment_closed_across_a_blank_splice_is_partial() -> None:
    visible("c", "/* x *\\ \n/ system(1); /* */\n", "system(1)")
    unsure("c", "/* x *\\ \n/ system(1); /* */\n")


# --- Python ------------------------------------------------------------------------------


@pytest.mark.parametrize("prefix", ["f", "rf", "Rf", "fR", "t", "rt"])
def test_python_backslash_before_a_brace_does_not_escape_it(prefix: str) -> None:
    # Python 3.11 and 3.14 both evaluate the field after "\" ('\\42' for 6*7).
    exact("python", f'x = {prefix}"\\{{os.system(cmd)}}"\n', "os.system(cmd)")
    exact("python", f'x = {prefix}"\\{{{{x}}}}{{os.system(cmd)}}"\n', "os.system(cmd)")
    exact("python", f'x = {prefix}"""a\\{{os.system(cmd)}}"""\n', "os.system(cmd)")


def test_python_escaped_quote_and_named_escape_in_fstrings_still_work() -> None:
    exact("python", 'x = f"\\"{y}\\N{DASH}"\n', " y ")
    text = 'x = f"\\N{DASH}{y}"\n'
    assert mask(text, lex(text, "python")) == 'x = f"         y "\n'
