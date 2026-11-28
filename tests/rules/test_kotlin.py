"""Edge cases of the kotlin pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "app/src/main/kotlin/com/example/A.kt"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[tuple]:
    return [
        (f.line, f.severity.value) for f in _review(F(path, old, text)).findings if f.rule == rule
    ]


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [line for line, _ in _found(text, rule, path, old)]


@pytest.mark.parametrize(
    ("call", "severity"),
    [
        ("TODO()", "error"),
        ('TODO("Not yet implemented")', "error"),
        ('TODO("implement paging")', "error"),
        ('TODO("")', "error"),
        ('kotlin.TODO("later")', "error"),
        ('TODO("unreachable: the state machine never gets here")', "warning"),
        ("TODO(reason)", "warning"),
    ],
)
def test_todo_severity_follows_the_reason(call: str, severity: str) -> None:
    text = f"fun f(reason: String): Int = {call}\n"
    assert _found(text, "kotlin/todo-call") == [(1, severity)]


@pytest.mark.parametrize(
    "path",
    [
        "app/src/test/kotlin/A.kt",
        "shared/src/commonTest/kotlin/A.kt",
        "app/src/androidTest/kotlin/A.kt",
        "lib/src/testFixtures/kotlin/A.kt",
        "okhttp-testing-support/src/main/kotlin/A.kt",
        "core/testing/src/main/kotlin/A.kt",
        "benchmarks/src/jmh/kotlin/A.kt",
    ],
)
def test_test_code_is_quiet(path: str) -> None:
    text = (
        "fun f(x: String?) = runBlocking {\n"
        "    GlobalScope.launch { }\n"
        "    try { g() } catch (e: Exception) { }\n"
        "    x!!.length + TODO()\n"
        "}\n"
    )
    findings = [f for f in _review(F(path, None, text)).findings if f.rule.startswith("kotlin/")]
    assert findings == []


def test_todo_in_comments_strings_and_names_is_quiet() -> None:
    text = (
        "// TODO() later\n"
        '/* TODO("x") */\n'
        'val s = "TODO()"\n'
        'val r = """TODO()"""\n'
        "fun myTODO() = 1\n"
        "val y = obj.TODO()\n"
    )
    assert _lines(text, "kotlin/todo-call") == []


def test_todo_inside_a_template_is_code() -> None:
    assert _lines('val s = "x ${TODO()}"\n', "kotlin/todo-call") == [1]


def test_run_blocking_declaration_is_not_a_call() -> None:
    text = (
        "public fun <T> runBlocking(block: () -> T): T = block()\n"
        "fun main(args: Array<String>): Unit = runBlocking<Unit> { }\n"
        "fun helper() = runBlocking { }\n"
    )
    assert _lines(text, "kotlin/run-blocking") == [3]


def test_run_blocking_inside_main_lambda_is_quiet() -> None:
    text = (
        "fun main() {\n"
        "    listOf(1, 2).forEach {\n"
        "        runBlocking { work(it) }\n"
        "    }\n"
        "}\n"
        "class Service {\n"
        "    fun run() {\n"
        "        listOf(1).forEach { runBlocking { work(it) } }\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "kotlin/run-blocking") == [8]


def test_global_scope_import_is_quiet() -> None:
    text = (
        "import kotlinx.coroutines.GlobalScope\n\n@OptIn(DelicateCoroutinesApi::class)\nval x = 1\n"
    )
    assert _lines(text, "kotlin/global-scope") == []


def test_not_null_assertion_variants() -> None:
    text = (
        "fun f(a: Array<String?>, m: Map<String, Int>) {\n"
        "    val x = a[0]!!.length\n"
        '    val y = m.get("k")!! + 1\n'
        "    val z = !!true\n"
        "    val w = a[1] != null\n"
        "}\n"
    )
    assert _lines(text, "kotlin/not-null-assertion") == [2, 3]


def test_not_null_assertion_existing_debt_is_not_reported_again() -> None:
    old = "fun f(u: User?) {\n    val n = u!!.name\n}\n"
    new = "fun f(u: User?) {\n    val n = u!!.name  // name\n    val m = 1\n}\n"
    assert _lines(new, "kotlin/not-null-assertion", old=old) == []


def test_kotlin_empty_catch_with_comment_or_value_is_quiet() -> None:
    text = (
        "fun f() {\n"
        "    try { g() } catch (e: Exception) { /* fine */ }\n"
        "    val v = try { g() } catch (e: Exception) { null }\n"
        "    try { g() } catch (e: IllegalStateException) {}\n"
        "}\n"
    )
    assert _lines(text, "kotlin/empty-catch") == [4]


def test_java_files_are_not_kotlin() -> None:
    text = "class A { void f() { TODO(); } }\n"
    assert _lines(text, "kotlin/todo-call", path="src/main/java/A.java") == []
