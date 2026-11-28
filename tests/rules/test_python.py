"""Edge cases of the python pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
RULE_ERRORS = ("rule-error", "rule-hits", "rule-budget")


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind in RULE_ERRORS]
    return result


def _hits(rule: str, new: str, old: str | None = None, path: str = "src/app.py") -> list[int]:
    result = _review(FileChange.from_texts(path, old, new))
    return sorted(f.line or 0 for f in result.findings if f.rule == f"python/{rule}")


def _findings(rule: str, new: str, path: str = "src/app.py"):
    result = _review(FileChange.from_texts(path, None, new))
    return [f for f in result.findings if f.rule == f"python/{rule}"]


# --- shared mechanics ---------------------------------------------------------------


def test_unparsable_file_reports_only_syntax_error() -> None:
    result = _review(FileChange.from_texts("src/app.py", None, "x is 'a'\ndef f(:\n"))
    assert {f.rule for f in result.findings if f.rule.startswith("python/")} <= {
        "python/syntax-error"
    }


def test_lone_carriage_return_maps_ast_lines_to_git_lines() -> None:
    # Python ends a line at a lone CR, Git does not: AST line 3 is Git line 2.
    text = "a = 1\rb = 2\nc = x is 'a'\n"
    assert _hits("is-literal", text) == [2]


def test_column_counts_characters_after_a_bom_and_non_ascii() -> None:
    found = _findings("is-literal", "\ufeffé = x is 'a'\n")
    assert [(f.line, f.column) for f in found] == [(1, 6)]


def test_existing_hit_on_a_modified_line_is_not_reported_again() -> None:
    old = "def f(x):\n    return x is 'a'\n"
    new = "def f(x):\n    return  x is 'a'  # reformatted\n"
    assert _hits("is-literal", new, old) == []


def test_multi_line_node_reports_its_first_changed_line() -> None:
    old = "D = {\n    'a': 1,\n    'b': 2,\n}\n"
    new = "D = {\n    'a': 1,\n    'b': 2,\n    'a': 3,\n}\n"
    assert _hits("duplicate-dict-key", new, old) == [4]


# --- rule details ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("keys", "dup"),
    [
        ("1: 0, 1.0: 0", True),
        ("0: 0, -0.0: 0", True),
        ("None: 0, None: 1", True),
        ("b'a': 0, 'a': 0", False),
        ("1: 0, '1': 0", False),
        ("x: 0, x: 1", False),
    ],
)
def test_duplicate_dict_key_uses_python_equality(keys: str, dup: bool) -> None:
    assert bool(_hits("duplicate-dict-key", f"D = {{{keys}}}\n")) is dup


def test_is_literal_ignores_singletons() -> None:
    text = "a = x is None\nb = x is not True\nc = x is ...\nd = x is y\n"
    assert _hits("is-literal", text) == []


def test_return_in_nested_function_inside_finally_is_fine() -> None:
    text = (
        "def f():\n    try:\n        pass\n    finally:\n"
        "        def g():\n            return 1\n        cb = lambda: 2\n"
    )
    assert _hits("return-in-finally", text) == []


def test_break_in_loop_else_inside_finally_leaves_the_finally() -> None:
    text = (
        "for a in b:\n    try:\n        pass\n    finally:\n"
        "        for c in d:\n            pass\n        else:\n            break\n"
    )
    assert _hits("return-in-finally", text) == [8]


@pytest.mark.parametrize(
    "text",
    [
        "def breakpoint():\n    pass\n\nbreakpoint()\n",
        "pdb = Pdb()\npdb.set_trace()\n",
        "if __debug__:\n    breakpoint()\n",
        "x = breakpoint\n",
    ],
)
def test_debugger_silent_cases(text: str) -> None:
    assert _hits("debugger", text) == []


def test_debugger_via_dunder_import_and_alias() -> None:
    text = "__import__('pdb').set_trace()\nimport pudb as p\np.set_trace()\n"
    assert _hits("debugger", text) == [1, 3]


def test_debugger_skips_test_files() -> None:
    assert _hits("debugger", "breakpoint()\n", path="tests/test_app.py") == []


@pytest.mark.parametrize(
    "text",
    [
        "def BuildError(x):\n    return x\n\nBuildError(1)\n",
        "self.LogError('x')\n",
        "Error('x')\n",
        "UnknownError('not imported or defined')\n",
    ],
)
def test_missing_raise_silent_cases(text: str) -> None:
    assert _hits("missing-raise", text) == []


def test_missing_raise_through_imported_module() -> None:
    assert _hits("missing-raise", "from app import errors\nerrors.QuotaError('x')\n") == [2]


@pytest.mark.parametrize(
    ("old", "new", "breaks"),
    [
        ("def f(a, b): pass\n", "def f(a, b, *args): pass\n", False),
        ("def f(a, b): pass\n", "def f(a, *args, **kw): pass\n", False),
        ("def f(a, /): pass\n", "def f(x, /): pass\n", False),
        ("def f(a): pass\n", "def f(a, /): pass\n", True),
        ("def f(a, b=1): pass\n", "def f(a, b): pass\n", True),
        ("def f(a, *, k=1): pass\n", "def f(a, *, k): pass\n", True),
        ("def f(a, *, k): pass\n", "def f(a, k): pass\n", False),
        ("def f(a, b=1): pass\n", "def f(a): pass\n", False),
        ("class C:\n    def m(self, a): pass\n", "class C:\n    def m(self, b): pass\n", True),
        (
            "class C:\n    def m(self, a): pass\n",
            "class C:\n    @staticmethod\n    def m(a): pass\n",
            False,
        ),
        ("class _C:\n    def m(self, a): pass\n", "class _C:\n    def m(self): pass\n", False),
        (
            "class C:\n    def __init__(self, a): pass\n",
            "class C:\n    def __init__(self): pass\n",
            True,
        ),
    ],
)
def test_signature_break_cases(old: str, new: str, breaks: bool) -> None:
    assert bool(_hits("signature-break", new, old)) is breaks


def test_signature_break_ignores_private_modules() -> None:
    old, new = "def f(a): pass\n", "def f(b): pass\n"
    assert _hits("signature-break", new, old, path="src/pkg/_impl.py") == []
    assert _hits("signature-break", new, old, path="src/pkg/impl.py") == [1]


def test_requests_tracks_from_imports_and_attribute_sessions() -> None:
    text = (
        "from requests import get, Session\n\n\nclass Api:\n"
        "    def __init__(self):\n        self.http = Session()\n\n"
        "    def one(self, u):\n        return self.http.get(u)\n\n"
        "def two(u):\n    return get(u)\n"
    )
    assert _hits("requests-without-timeout", text) == [9, 12]


def test_requests_needs_the_import() -> None:
    assert _hits("requests-without-timeout", "def f(requests):\n    requests.get(1)\n") == []


def test_loop_closure_nested_def_called_at_once_is_fine() -> None:
    text = "for i in range(3):\n    def show():\n        print(i)\n    show()\n"
    assert _hits("loop-closure", text) == []


def test_loop_closure_decorated_def_escapes() -> None:
    text = "for name in names:\n    @app.route(name)\n    def view():\n        return name\n"
    assert _hits("loop-closure", text) == [3]


def test_loop_closure_lambda_stored_in_dict() -> None:
    text = "for key in keys:\n    table[key] = lambda: key\n"
    assert _hits("loop-closure", text) == [2]


def test_unreachable_code_after_continue() -> None:
    text = "for x in y:\n    continue\n    x += 1\n"
    assert _hits("unreachable-code", text) == [2]


def test_redefinition_after_use_is_fine() -> None:
    text = "def f():\n    pass\n\nregister(f)\n\ndef f():\n    pass\n"
    assert _hits("redefined-function", text) == []


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("src/tool.py", "#!/usr/bin/env python3\nprint(1)\n"),
        ("src/app.py", "from rich import print\nprint(1)\n"),
        ("src/app.py", "if __name__ == '__main__':\n    print(1)\n"),
        ("src/app/cli.py", "print(1)\n"),
        ("src/app/cli/run.py", "print(1)\n"),
        ("src/app/serve_cli.py", "print(1)\n"),
        ("tests/test_app.py", "print(1)\n"),
    ],
)
def test_print_call_silent_cases(path: str, text: str) -> None:
    assert _hits("print-call", text, path=path) == []


def test_print_call_is_opt_in() -> None:
    meta = REGISTRY.get("python/print-call").meta  # type: ignore[union-attr]
    assert meta.default_enabled is False


def test_eq_none_inside_query_builder_is_fine() -> None:
    assert _hits("eq-none", "q = select(t).where(and_(t.c.a == None, t.c.b != 1))\n") == []
    assert _hits("eq-none", "ok = None == value\n") == [1]


def test_deep_nesting_does_not_fail_rules() -> None:
    text = "x = " + "(" * 150 + "1" + ")" * 150 + "\n" + "y = x is 'a'\n"
    assert _hits("is-literal", text) == [2]
