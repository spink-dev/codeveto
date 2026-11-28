"""Edge cases of the php pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
PHP_RULES = (
    "php/preg-replace-eval",
    "php/extract-superglobal",
    "php/include-from-input",
    "php/removed-mysql-api",
    "php/debug-output",
    "php/error-suppression",
)


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = "src/a.php", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def test_markup_outside_code_regions_never_matches() -> None:
    text = (
        "<h1>Debugging</h1>\n"
        "<pre>var_dump($x); dd($y); print_r($z);</pre>\n"
        "<p>include $_GET['page']; extract($_POST); mysql_query($q);</p>\n"
        "<p>preg_replace('/x/e', $r, $s); @fopen($f)</p>\n"
        "<?php echo $title; ?>\n"
        "<p>@unlink($f) after the code region</p>\n"
    )
    for rule in PHP_RULES:
        assert _lines(text, rule, path="templates/help.phtml") == [], rule


def test_comment_closed_by_end_tag_resumes_markup() -> None:
    text = "<?php // var_dump($x) ?> dd($y) <?php\n$a = 1;\n"
    assert _lines(text, "php/debug-output") == []


def test_heredoc_and_nowdoc_bodies_are_strings() -> None:
    text = (
        "<?php\n"
        "$doc = <<<TXT\n"
        "    mysql_query($q); var_dump($x); @fopen($f);\n"
        "    TXT;\n"
        "$now = <<<'TXT'\n"
        "    include $_GET['p']; extract($_GET);\n"
        "    TXT;\n"
    )
    for rule in PHP_RULES:
        assert _lines(text, rule) == [], rule


def test_include_reads_interpolated_input_in_a_heredoc() -> None:
    text = "<?php\ninclude <<<P\n    pages/{$_GET['p']}.php\n    P;\n"
    assert _lines(text, "php/include-from-input") == [2]


@pytest.mark.parametrize(
    ("key", "expected"),
    [("DOCUMENT_ROOT", []), ("SCRIPT_FILENAME", []), ("PATH_INFO", [2]), ("HTTP_HOST", [2])],
)
def test_include_server_keys(key: str, expected: list) -> None:
    text = f"<?php\nrequire $_SERVER['{key}'] . '/x.php';\n"
    assert _lines(text, "php/include-from-input") == expected


def test_include_multiline_expression_reports_the_keyword_line() -> None:
    text = "<?php\ninclude_once __DIR__\n    . '/modules/'\n    . $_COOKIE['module'];\n"
    assert _lines(text, "php/include-from-input") == [2]


def test_include_input_only_in_a_condition_is_quiet() -> None:
    text = "<?php\ninclude empty($_POST['ajax']) ? 'page.php' : 'fragment.php';\n"
    assert _lines(text, "php/include-from-input") == []


def test_preg_replace_concatenated_pattern_without_literal_end_is_quiet() -> None:
    text = "<?php\n$r = preg_replace('/' . $word . $flags, 'x', $s);\n"
    assert _lines(text, "php/preg-replace-eval") == []


def test_preg_replace_e_in_the_replacement_is_not_a_modifier() -> None:
    text = "<?php\n$r = preg_replace('/x/i', '/y/e', $s);\n"
    assert _lines(text, "php/preg-replace-eval") == []


def test_preg_filter_and_uppercase_name() -> None:
    text = "<?php\n$a = preg_filter('~a~e', 'b', $s);\n$b = PREG_REPLACE('/a/me', 'b', $s);\n"
    assert _lines(text, "php/preg-replace-eval") == [2, 3]


def test_mysql_constant_and_mysqli_are_quiet() -> None:
    text = "<?php\n$row = mysqli_fetch_array($r, MYSQLI_ASSOC);\n$m = MYSQL_ASSOC;\n"
    assert _lines(text, "php/removed-mysql-api") == []


def test_existing_debt_on_an_edited_line_is_not_reported_again() -> None:
    old = "<?php\nvar_dump($cart);\nmysql_query($q);\n"
    new = "<?php\nvar_dump($cart);   \nmysql_query($q);\n$x = 1;\n"
    assert _lines(new, "php/debug-output", old=old) == []
    assert _lines(new, "php/removed-mysql-api", old=old) == []


def test_print_r_with_return_flag_is_quiet() -> None:
    text = "<?php\n$s = print_r($x, TRUE);\nerror_log(print_r(\n    $x,\n    true\n));\n"
    assert _lines(text, "php/debug-output") == []


def test_dd_inside_an_unrelated_method_is_reported() -> None:
    text = (
        "<?php\n"
        "class Orders\n"
        "{\n"
        "    public function dumpster(): void\n"
        "    {\n"
        "        dump($this->items);\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "php/debug-output") == [6]


def test_error_suppression_evidence_ignores_the_receiver() -> None:
    old = "<?php\n$ok = @$conn->close();\n"
    new = "<?php\n$ok = @$connection->close();\n"
    assert _lines(new, "php/error-suppression", old=old) == []


def test_email_and_annotations_are_not_suppression() -> None:
    text = "<?php\n#[Route('/x')]\n$to = 'a@b.c';\n/** @var Foo $f @see bar() */\n$x = $a@$b;\n"
    assert _lines(text, "php/error-suppression") == []


def test_test_files_still_report_removed_mysql() -> None:
    text = "<?php\nmysql_connect('localhost');\n"
    assert _lines(text, "php/removed-mysql-api", path="tests/DbTest.php") == [2]
