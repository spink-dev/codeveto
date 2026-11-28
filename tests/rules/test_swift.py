"""Edge cases of the swift pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules

REGISTRY = load_rules()
F = FileChange.from_texts
SRC = "Sources/App/Store.swift"
PLIST = "App/Info.plist"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = SRC, old: str | None = None) -> list[int]:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


def _plist(body: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0">\n'
        "<dict>\n" + body + "</dict>\n</plist>\n"
    )


# --- force-try --------------------------------------------------------------------------


def test_force_try_forms() -> None:
    text = (
        "let a = try! load()\n"
        "let b = try!load()\n"
        "let c = try! await fetch()\n"
        "let d = (try! decode()).value\n"
    )
    assert _lines(text, "swift/force-try") == [1, 2, 3, 4]


def test_force_try_in_text_and_safe_forms_is_quiet() -> None:
    text = (
        "// try! load()\n"
        "/* try! /* nested */ try! */\n"
        'let s = "try! \\(name)"\n'
        'let r = #"try! x"#\n'
        'let m = """\n'
        "try! inside\n"
        '"""\n'
        "let a = try load()\n"
        "let b = try? load()\n"
    )
    assert _lines(text, "swift/force-try") == []


def test_force_try_inside_interpolation_is_code() -> None:
    assert _lines('let s = "\\(try! value())"\n', "swift/force-try") == [1]


@pytest.mark.parametrize(
    "path",
    [
        "Tests/AppTests/StoreTests.swift",
        "Sources/NIOTestUtils/Helpers.swift",
        "Sources/XCTVapor/XCTApplication.swift",
        "Benchmarks/Benchmarks/Core/Benchmarks.swift",
        "Sources/NIOPerformanceTester/main.swift",
        "Sources/NIOEmbedded/AsyncTestingChannel.swift",
    ],
)
def test_force_try_quiet_in_test_code(path: str) -> None:
    assert _lines("let a = try! load()\n", "swift/force-try", path) == []


def test_force_try_existing_debt_is_not_reported() -> None:
    old = "func f() {\n    let a = try! load()\n}\n"
    new = "func f() {\n    let a  = try! load()\n    print(a)\n}\n"
    assert _lines(new, "swift/force-try", old=old) == []


def test_force_try_on_a_new_call_is_reported() -> None:
    old = "func f() {\n    let a = try! load()\n}\n"
    new = "func f() {\n    let a = try! loadAll()\n}\n"
    assert _lines(new, "swift/force-try", old=old) == [2]


# --- ats-disabled -----------------------------------------------------------------------


def test_ats_value_on_the_same_line() -> None:
    text = _plist("<key>NSAllowsArbitraryLoads</key><true/>\n")
    assert _lines(text, "swift/ats-disabled", PLIST) == [4]


def test_ats_false_and_other_keys_are_quiet() -> None:
    text = _plist(
        "<key>NSAllowsArbitraryLoads</key>\n<false/>\n"
        "<key>NSAllowsArbitraryLoadsInWebContent</key>\n<true/>\n"
        "<key>NSAllowsLocalNetworking</key>\n<true/>\n"
        "<key>Note</key>\n<string>NSAllowsArbitraryLoads true</string>\n"
    )
    assert _lines(text, "swift/ats-disabled", PLIST) == []


def test_ats_in_a_comment_is_quiet() -> None:
    text = _plist(
        "<!--\n<key>NSAllowsArbitraryLoads</key>\n<true/>\n-->\n"
        "<key>CFBundleName</key>\n<string>App</string>\n"
    )
    assert _lines(text, "swift/ats-disabled", PLIST) == []


def test_ats_key_without_a_value_is_quiet() -> None:
    text = _plist("<dict>\n<key>NSAllowsArbitraryLoads</key>\n</dict>\n<true/>\n")
    assert _lines(text, "swift/ats-disabled", PLIST) == []


@pytest.mark.parametrize(
    "path",
    ["Config/Other.plist", "Tests/Info.plist", "Info.plist.txt", "AppTests/Info.plist"],
)
def test_ats_only_app_info_plists(path: str) -> None:
    text = _plist("<key>NSAllowsArbitraryLoads</key>\n<true/>\n")
    assert _lines(text, "swift/ats-disabled", path) == []


def test_ats_unchanged_entry_is_not_reported() -> None:
    old = _plist("<key>NSAllowsArbitraryLoads</key>\n<true/>\n<key>A</key>\n<string>1</string>\n")
    new = _plist("<key>NSAllowsArbitraryLoads</key>\n<true/>\n<key>A</key>\n<string>2</string>\n")
    assert _lines(new, "swift/ats-disabled", PLIST, old=old) == []


def test_ats_in_a_large_plist_is_found() -> None:
    filler = "<key>K</key>\n<string>v</string>\n" * 3000
    text = _plist(filler + "<key>NSAllowsArbitraryLoads</key>\n<true/>\n")
    assert _lines(text, "swift/ats-disabled", PLIST) == [6004]
