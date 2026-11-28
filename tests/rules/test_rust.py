"""Edge cases of the rust pack beyond its examples."""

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


def _lines(text: str, rule: str, path: str = "src/lib.rs", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def test_whole_file_cfg_test_module_is_test_code() -> None:
    text = '#![cfg(test)]\n\nfn helper() {\n    x().unwrap();\n    panic!("x");\n    todo!();\n}\n'
    for rule in ("rust/unwrap", "rust/panic", "rust/todo-macro"):
        assert _lines(text, rule, path="src/test_util.rs") == []


def test_unimplemented_is_a_warning_and_todo_an_error() -> None:
    # Precision audit: libc and serde use unimplemented!() on purpose in trait impls.
    text = (
        "impl Clone for Raw {\n"
        '    fn clone(&self) -> Raw { unimplemented!("traits") }\n'
        "}\n"
        "pub fn later() -> u8 { todo!() }\n"
    )
    found = [
        (f.line, f.severity.value)
        for f in _review(F("src/lib.rs", None, text)).findings
        if f.rule == "rust/todo-macro"
    ]
    assert found == [(2, "warning"), (4, "error")]


def test_cfg_all_test_region() -> None:
    text = (
        "pub fn f() -> u8 { 1 }\n"
        "\n"
        '#[cfg(all(test, feature = "slow"))]\n'
        "mod slow {\n"
        "    #[test]\n"
        "    fn t() { super::f().checked_add(1).unwrap(); }\n"
        "}\n"
        "\n"
        "pub fn g() -> u8 { Some(1).unwrap() }\n"
    )
    assert _lines(text, "rust/unwrap") == [9]


@pytest.mark.parametrize("path", ["benches/parse.rs", "crates/cli/build.rs", "x/examples/a.rs"])
def test_scripts_may_unwrap_and_panic(path: str) -> None:
    text = 'fn main() {\n    let a = f().unwrap();\n    panic!("{a}");\n}\n'
    assert _lines(text, "rust/unwrap", path=path) == []
    assert _lines(text, "rust/panic", path=path) == []


def test_raw_strings_chars_and_lifetimes_are_not_code() -> None:
    text = (
        "pub fn f<'a>(s: &'a str) -> &'a str {\n"
        '    let _r = r#"x.unwrap() dbg!(1) unsafe { } todo!()"#;\n'
        "    let _c = '{';\n"
        "    s\n"
        "}\n"
    )
    for rule in ("rust/unwrap", "rust/dbg-macro", "rust/unsafe-block", "rust/todo-macro"):
        assert _lines(text, rule) == []


def test_unwrap_lookalikes() -> None:
    text = (
        "pub fn f(o: Option<u8>) -> u8 {\n"
        "    o.unwrap_or_default() + o.unwrap_or(1) + unwrap(o)\n"
        "}\n"
    )
    assert _lines(text, "rust/unwrap") == []


def test_existing_unwrap_on_a_moved_line_is_not_reported() -> None:
    old = "fn a() {\n    x().unwrap();\n}\n\nfn b() {}\n"
    new = "fn b() {}\n\nfn a() {\n    x().unwrap();\n}\n"
    assert _lines(new, "rust/unwrap", old=old) == []


def test_dbg_macro_in_tests_directory_is_still_reported() -> None:
    assert _lines("#[test]\nfn t() {\n    dbg!(1);\n}\n", "rust/dbg-macro", path="tests/a.rs") == [
        3
    ]


def test_transmute_copy_and_allow_inner_attribute() -> None:
    text = "#![allow(unused)]\nfn f(x: A) -> B {\n    unsafe { mem::transmute_copy(&x) }\n}\n"
    assert _lines(text, "rust/transmute") == [3]
    assert _lines(text, "rust/allow-attribute") == [1]
