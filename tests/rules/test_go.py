"""Edge cases of the go pack beyond its examples."""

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


def _lines(text: str, rule: str, path: str = "pkg/a/a.go", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


# --- go/defer-in-loop ---------------------------------------------------------------


def test_defer_after_a_loop_with_a_multiline_signature() -> None:
    text = (
        "package a\n"
        "\n"
        "// Run runs.\n"
        "func Run(\n"
        "\tctx context.Context,\n"
        "\tn int,\n"
        ") error {\n"
        "\tfor i := 0; i < n; i++ {\n"
        "\t\twork(i)\n"
        "\t}\n"
        "\tdefer done()\n"
        "\treturn nil\n"
        "}\n"
    )
    assert _lines(text, "go/defer-in-loop") == []


def test_defer_in_a_loop_inside_a_func_literal_is_reported() -> None:
    text = (
        "package a\n"
        "\n"
        "func Run(xs []int) {\n"
        "\tgo func() {\n"
        "\t\tfor _, x := range xs {\n"
        "\t\t\tif x > 0 {\n"
        "\t\t\t\tdefer log(x)\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}()\n"
        "}\n"
    )
    assert _lines(text, "go/defer-in-loop") == [7]


def test_defer_in_composite_literal_loop_header() -> None:
    text = (
        "package a\n"
        "\n"
        "func Run() {\n"
        "\tfor _, p := range []point{{1, 2}, {3, 4}} {\n"
        "\t\tdefer p.release()\n"
        "\t}\n"
        "}\n"
    )
    assert _lines(text, "go/defer-in-loop") == [5]


def test_defer_existing_debt_is_not_reported() -> None:
    old = "package a\n\nfunc R(fs []F) {\n\tfor _, f := range fs {\n\t\tdefer f.Close()\n\t}\n}\n"
    new = old.replace("func R(", "func Run(")
    assert _lines(new, "go/defer-in-loop", old=old) == []


# --- go/panic ----------------------------------------------------------------------------


def test_panic_in_test_files_is_not_reported() -> None:
    text = 'package a\n\nfunc helper(t *testing.T) {\n\tpanic("x")\n}\n'
    assert _lines(text, "go/panic", path="pkg/a/a_test.go") == []


def test_panic_method_and_identifier_are_not_calls() -> None:
    text = "package a\n\nfunc F(r *R) {\n\tr.panic(1)\n\tpanicky := 1\n\t_ = panicky\n}\n"
    assert _lines(text, "go/panic") == []


def test_panic_in_a_method_is_reported() -> None:
    text = 'package a\n\nfunc (s *Store) Get() {\n\tpanic("todo")\n}\n'
    assert _lines(text, "go/panic") == [4]


def test_panic_generated_code_is_not_read() -> None:
    text = 'package a\n\nfunc F() {\n\tpanic("x")\n}\n'
    assert _lines(text, "go/panic", path="pkg/a/a.pb.go") == []


# --- go/ignored-error ------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "_ = w.Close()",
        "_, _ = io.Copy(dst, src)",
        "b, _ := json.Marshal(v)",
        "a, b, _ := parse(s)",
    ],
)
def test_ignored_error_reported(line: str) -> None:
    assert _lines(f"package a\n\nfunc F() {{\n\t{line}\n}}\n", "go/ignored-error") == [4]


@pytest.mark.parametrize(
    "line",
    [
        "v, _ := <-ch",
        "_, err := f()",
        "for _, x := range xs {",
        "var _ Interface = (*T)(nil)",
        "r, _ := utf8.DecodeRuneInString(s)",
        "x, _ := x.(int)",
    ],
)
def test_ignored_error_near_misses(line: str) -> None:
    assert _lines(f"package a\n\nfunc F() {{\n\t{line}\n}}\n", "go/ignored-error") == []


# --- go/print-debug ----------------------------------------------------------------------


def test_print_debug_skips_test_functions_and_strings() -> None:
    text = (
        "package a\n"
        "\n"
        "func TestX(t *testing.T) {\n"
        '\tfmt.Println("in test")\n'
        "}\n"
        "\n"
        "func F() {\n"
        '\tmsg := "fmt.Println(x)"\n'
        "\tsprint := fmt.Sprint(msg)\n"
        "\t_ = sprint\n"
        "}\n"
    )
    assert _lines(text, "go/print-debug", path="pkg/a/x_test.go") == []
    assert _lines(text, "go/print-debug") == []
