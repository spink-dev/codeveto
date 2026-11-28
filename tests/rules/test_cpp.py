"""Edge cases of the cpp pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = "src/a.c", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def test_system_header_declarations_are_not_calls() -> None:
    # Precision audit: the macOS SDK headers declare every function the pack looks for.
    text = (
        '__deprecated_msg("use fgets")\n'
        "char\t*gets(char *) __attribute__((deprecated));\n"
        "char *strcpy(char *__restrict __dst, const char *__src);\n"
        "int\t sprintf(char * __restrict, const char * __restrict, ...) __printflike(2, 3);\n"
        "void *\n"
        "\tmemset(void *__b, int __c, size_t __len);\n"
        "void\t*alloca(size_t);\n"
        "int printf(const char *, ...);\n"
        "#define\talloca(size)\t__alloca(size)\n"
        "#undef gets\n"
    )
    found = [f.rule for f in _review(F("include/stdio.h", None, text)).findings]
    assert not [r for r in found if r.startswith("cpp/") and r != "cpp/alloca"]
    assert _lines(text, "cpp/alloca", path="include/stdio.h") == []


def test_calls_after_casts_keywords_and_operators() -> None:
    text = (
        "int f(char *b, const char *m) {\n"
        "    (void)printf(m);\n"
        "    if (!gets(b)) return 0;\n"
        "    return printf(m);\n"
        "}\n"
    )
    assert _lines(text, "cpp/format-string") == [2, 4]
    assert _lines(text, "cpp/gets") == [3]


def test_call_split_over_lines_reports_its_first_line() -> None:
    text = "void f(char *p) {\n    memset(p,\n           1,\n           0);\n}\n"
    assert _lines(text, "cpp/memset-swapped-args") == [2]


def test_members_and_other_namespaces_are_not_the_c_function() -> None:
    text = (
        "void f(Serial &s, Log *log, const char *m, char *b) {\n"
        "    s.printf(m);\n"
        "    log->printf(m);\n"
        "    fmt::printf(m);\n"
        "    my::gets(b);\n"
        "    std::printf(m);\n"
        "}\n"
    )
    assert _lines(text, "cpp/format-string", path="src/a.cpp") == [6]
    assert _lines(text, "cpp/gets", path="src/a.cpp") == []


def test_strings_and_comments_never_match() -> None:
    text = (
        "void f(void) {\n"
        '    puts("gets(buf) strcpy(a, b) alloca(n) memset(p, 1, 0)");\n'
        "    /* printf(msg); */\n"
        "    // sprintf(buf, x);\n"
        "}\n"
    )
    result = _review(F("src/a.c", None, text))
    assert not [f for f in result.findings if f.rule.startswith("cpp/")]


@pytest.mark.parametrize(
    ("fmt", "flagged"),
    [
        ('"%s"', True),
        ('"%d %[^\\n]"', True),
        ('"%ls"', True),
        ('"%63s"', False),
        ('"%*s %d"', False),
        ('"%ms"', False),
        ('"100%%s"', False),
        ('"%d"', False),
    ],
)
def test_scanf_widths(fmt: str, flagged: bool) -> None:
    text = f"void f(char *w, int *n) {{\n    scanf({fmt}, w, n);\n}}\n"
    assert _lines(text, "cpp/unsafe-string-function") == ([2] if flagged else [])


def test_unsafe_string_function_skips_tests() -> None:
    text = 'void t(void) {\n    char b[8];\n    strcpy(b, "ok");\n}\n'
    assert _lines(text, "cpp/unsafe-string-function", path="tests/str_test.c") == []
    assert _lines(text, "cpp/unsafe-string-function", path="src/str.c") == [3]


def test_generated_and_vendored_files_are_quiet() -> None:
    text = "void f(char *b) {\n    gets(b);\n}\n"
    assert _lines(text, "cpp/gets", path="third_party/lib/a.c") == []
    assert _lines(text, "cpp/gets", path="proto/msg.pb.cc") == []


def test_existing_call_on_a_modified_line_is_not_reported() -> None:
    old = "void f(char *b) {\n    strcpy(b, src);\n}\n"
    new = "void f(char *b) {\n    strcpy(b,  src);  /* note */\n}\n"
    assert _lines(new, "cpp/unsafe-string-function", old=old) == []


def test_using_namespace_scopes() -> None:
    text = (
        "#pragma once\n"
        "#ifdef __cplusplus\n"
        'extern "C" {\n'
        "#endif\n"
        "namespace outer { inline namespace v1 {\n"
        "using namespace detail;\n"
        "} }\n"
        "template <class T> struct S { void f() { using namespace std; } };\n"
        "auto g = [] { using namespace std::chrono; };\n"
        "#define USE_STD using namespace std;\n"
        "using namespace std::literals;\n"
        "#ifdef __cplusplus\n"
        "}\n"
        "#endif\n"
    )
    assert _lines(text, "cpp/using-namespace-in-header", path="include/a.hpp") == [6, 11]
    assert _lines(text, "cpp/using-namespace-in-header", path="src/a.cpp") == []
