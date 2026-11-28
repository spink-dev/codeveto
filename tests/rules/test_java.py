"""Edge cases of the java pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "src/main/java/com/example/A.java"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def test_string_equality_in_text_blocks_and_chars_is_quiet() -> None:
    text = (
        "class A {\n"
        '    String t = """\n'
        '        if (s == "x") {}\n'
        '        """;\n'
        "    boolean q(char c) { return c == '\"'; }\n"
        "    boolean n(String s) { return s != null && s.length() >= 2; }\n"
        "}\n"
    )
    assert _lines(text, "java/string-reference-equality") == []


def test_string_equality_against_a_text_block_is_reported() -> None:
    text = (
        "class A {\n"
        "    boolean f(String s) {\n"
        '        return s == """\n'
        '            x""";\n'
        "    }\n"
        "}\n"
    )
    assert _lines(text, "java/string-reference-equality") == [3]


def test_string_equality_reported_in_tests_too() -> None:
    text = 'class ATest {\n    void t(String s) { assert s == "x"; }\n}\n'
    path = "src/test/java/com/example/ATest.java"
    assert _lines(text, "java/string-reference-equality", path=path) == [2]


def test_string_equality_existing_debt_is_not_reported_again() -> None:
    old = 'class A {\n    boolean f(String s) { return s == "x"; }\n}\n'
    new = 'class A {\n    boolean f(String  s) { return s == "x"; }\n    int g() { return 1; }\n}\n'
    assert _lines(new, "java/string-reference-equality", old=old) == []


def test_removing_hashcode_reports_the_class() -> None:
    old = (
        "class P {\n"
        "    int x;\n"
        "    public boolean equals(Object o) { return o instanceof P p && p.x == x; }\n"
        "    public int hashCode() { return x; }\n"
        "}\n"
    )
    new = (
        "class P {\n"
        "    int x;\n"
        "    public boolean equals(Object o) { return o instanceof P p && p.x == x; }\n"
        "}\n"
    )
    found = [
        (f.line, f.side.value)
        for f in _review(F(SRC, old, new)).findings
        if f.rule == "java/equals-without-hashcode"
    ]
    assert len(found) == 1


def test_equals_delegating_to_super_and_collection_subclasses_are_quiet() -> None:
    text = (
        "abstract class Conv<A> {\n"
        "    @Override\n"
        "    public boolean equals(@Nullable Object object) {\n"
        "        return super.equals(object);\n"
        "    }\n"
        "}\n"
        "final class Fast<E> extends ImmutableSortedSet<E> {\n"
        "    @Override\n"
        "    public boolean equals(@Nullable Object object) {\n"
        "        return object == this || super.equals(object);\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "java/equals-without-hashcode") == []


def test_equals_in_anonymous_class_reports_the_enclosing_body() -> None:
    text = (
        "class Keys {\n"
        "    Object key() {\n"
        "        return new Object() {\n"
        "            @Override public boolean equals(Object o) { return o == this; }\n"
        "        };\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "java/equals-without-hashcode") == [3]


@pytest.mark.parametrize(
    "name", ["ignored", "expected", "tolerated", "unused", "_", "acceptable", "ok"]
)
def test_empty_catch_with_an_intentional_name(name: str) -> None:
    text = (
        "class A {\n"
        "    void f() {\n"
        f"        try {{ g(); }} catch (Exception {name}) {{}}\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "java/empty-catch") == []


def test_empty_catch_in_test_support_modules_is_quiet() -> None:
    text = "class H {\n    void f() {\n        try { g(); } catch (Exception e) {}\n    }\n}\n"
    path = "guava-testlib/src/com/google/common/testing/H.java"
    assert _lines(text, "java/empty-catch", path=path) == []
    assert _lines(text, "java/empty-catch") == [3]


def test_emptied_catch_block_is_reported() -> None:
    head = "class A {\n    void f() {\n        try { g(); } catch (Exception e) {\n"
    tail = "        }\n    }\n}\n"
    old = head + "            log(e);\n" + tail
    new = head + tail
    assert _lines(new, "java/empty-catch", old=old) == [3]


def test_system_exit_in_lambda_inside_main_is_quiet() -> None:
    text = (
        "public final class Main {\n"
        "    public static void main(String[] args) throws Exception {\n"
        "        Runtime.getRuntime().addShutdownHook(new Thread(() -> {\n"
        "            flush();\n"
        "        }));\n"
        "        args.forEach(a -> { if (a.isEmpty()) { System.exit(2); } });\n"
        "    }\n"
        "\n"
        "    static void fail() {\n"
        "        java.lang.System.exit(1);\n"
        "    }\n"
        "}\n"
    )
    assert _lines(text, "java/system-exit") == [10]


def test_print_stack_trace_with_a_writer_is_quiet() -> None:
    text = (
        "class A {\n    void f(Exception e) {\n        e.printStackTrace(System.out);\n    }\n}\n"
    )
    assert _lines(text, "java/print-stack-trace") == []


def test_kotlin_files_are_not_java() -> None:
    text = 'fun f(s: String) = s == "x"\n'
    assert _lines(text, "java/string-reference-equality", path="src/main/kotlin/a.kt") == []
