"""Prefilters: each skips work only where its rule cannot report.

A prefilter is a necessary condition of its rule's findings, taken from the
rule's own patterns. Two checks: every bad example's file passes the
prefilters of its rule, and on every example file of every pack the
prefiltered rules report exactly the same with their prefilters forced open.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from functools import cache
from typing import Any

import pytest

from codeveto.engine import DefaultPolicy, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules, pack_names, security
from codeveto.rules.base import Example, FileContext, Registry, bad
from codeveto.rules.examples import example_changeset, load_examples

REGISTRY = load_rules()
POLICY = DefaultPolicy(all_rules=True)

PREFILTERS: list[tuple[Any, str, tuple[str, ...]]] = [
    (security, "_hostkey_py_may_hit", ("security/host-key-verification-disabled",)),
    (security, "_hostkey_strings_may_hit", ("security/host-key-verification-disabled",)),
    (security, "_remote_code_py_may_hit", ("security/model-remote-code",)),
    (security, "_archive_py_may_hit", ("security/archive-extraction",)),
    (security, "_tls_py_may_hit", ("security/tls-verification-disabled",)),
    (security, "_deser_py_may_hit", ("security/unsafe-deserialization",)),
    (security, "_ww_py_may_hit", ("security/world-writable",)),
    (security, "_jwt_py_may_hit", ("security/jwt-verification-disabled",)),
]
"""(module, prefilter, rules it gates): each prefilter answers ``True`` to let a file
(or a line) through."""

EXTRA_BAD: dict[str, list[Example]] = {
    "security/host-key-verification-disabled": [
        bad(
            "deploy/run.go",
            "package deploy\n\n"
            "func Run(h string) error {\n"
            '\treturn exec.Command("ssh", "-o", "StrictHostKeyChecking=no", h).Run()  // expect\n'
            "}\n",
        ),
        bad(
            "scripts/sync.js",
            'spawn("ssh", ["-o", "UserKnownHostsFile=/dev/null", host]);  // expect\n',
        ),
    ],
}
"""Bad cases for code paths no example of the rule goes through (string-literal options)."""


@cache
def _all_examples() -> tuple[Example, ...]:
    examples = tuple(
        example
        for pack in pack_names()
        for examples in load_examples(pack).values()
        for example in examples
    )
    return examples + tuple(e for extra in EXTRA_BAD.values() for e in extra)


def _bad_examples(rule_id: str) -> list[Example]:
    examples = load_examples(rule_id.split("/", 1)[0]).get(rule_id, ())
    return [e for e in examples if e.kind == "bad"] + EXTRA_BAD.get(rule_id, [])


def _registry(rule_ids: tuple[str, ...]) -> Registry:
    registry = Registry()
    for rule_id in rule_ids:
        entry = REGISTRY.get(rule_id)
        assert entry is not None, rule_id
        registry.register(entry)
    return registry


def _report(changeset: Changeset, registry: Registry) -> list[tuple[object, ...]]:
    result = review(changeset, registry=registry, policy=POLICY)
    found: list[tuple[object, ...]] = [
        (f.rule, f.path, f.side.value, f.line, f.column, f.severity.value, f.message, f.evidence)
        for f in result.findings
    ]
    found += [(i.kind, i.path, i.rule) for i in result.issues]
    found += [(c.path, c.status.value, c.reasons) for c in result.coverage]
    return found


@pytest.mark.parametrize(("module", "name", "rule_ids"), PREFILTERS, ids=[p[1] for p in PREFILTERS])
def test_bad_examples_pass_their_prefilter(
    module: Any, name: str, rule_ids: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bad example whose finding comes through the gated code (it is gone with the
    prefilter shut) passes the prefilter."""
    original: Callable[..., bool] = getattr(module, name)
    contexts: list[FileContext] = []
    passed: set[str] = set()
    shut = False

    def recording(*args: Any, **kwargs: Any) -> bool:
        if shut:
            return False
        result = original(*args, **kwargs)
        # A file prefilter gets the rule's _File, or the file's whole text.
        for ctx in contexts:
            if result and any(getattr(a, "ctx", None) is ctx or a is ctx.new_text for a in args):
                passed.add(ctx.path)
        return result

    real_init = FileContext.__init__

    def init(self: FileContext, *args: Any, **kwargs: Any) -> None:
        real_init(self, *args, **kwargs)
        contexts.append(self)

    monkeypatch.setattr(module, name, recording)
    monkeypatch.setattr(FileContext, "__init__", init)
    checked = 0
    for rule_id in rule_ids:
        registry = _registry((rule_id,))
        for example in _bad_examples(rule_id):
            changeset = example_changeset(example)
            contexts.clear()
            passed.clear()
            shut = False
            result = review(changeset, registry=registry, policy=POLICY)
            found = {(f.path, f.line) for f in result.findings if f.rule == rule_id}
            shut = True
            result = review(changeset, registry=registry, policy=POLICY)
            shut = False
            gated = found - {(f.path, f.line) for f in result.findings if f.rule == rule_id}
            for path, _ in gated:
                assert path in passed, (rule_id, example.note, path)
                checked += 1
    assert checked, f"no bad example of {rule_ids} is found through {name}"


def test_prefilters_change_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every prefiltered rule reports the same on every example file of every pack with its
    prefilters forced open."""
    rule_ids = {r for _, _, rules in PREFILTERS for r in rules}
    registry = _registry(tuple(sorted(rule_ids)))
    changesets = [example_changeset(e) for e in _all_examples()]
    gated = [_report(cs, registry) for cs in changesets]
    for module, name, _ in PREFILTERS:
        monkeypatch.setattr(module, name, lambda *args, **kwargs: True)
    opened = [_report(cs, registry) for cs in changesets]
    assert gated == opened
    assert sum(1 for report in gated for row in report if len(row) == 8) > 50


def test_python_words_hold_every_identifier_field() -> None:
    """``_PyFacts.words`` reads every AST field that holds an identifier (Python 3.13+ lists
    the field types)."""
    missing = []
    for name in dir(ast):
        node = getattr(ast, name)
        if not (isinstance(node, type) and issubclass(node, ast.AST)):
            continue
        if node in (ast.Constant, ast.TypeIgnore):  # a value; a type comment's tag
            continue
        for field, kind in (getattr(node, "_field_types", None) or {}).items():
            listed = field in security._PY_NAME_FIELDS.get(node, ())
            if "str" in str(kind) and field != "type_comment" and not listed:
                missing.append(f"{name}.{field}")
    assert not missing, missing


def test_python_words_hold_names_and_string_constants() -> None:
    text = (
        "import a.b as c\n"
        "from d.e import f as g\n"
        "class H:\n"
        "    def i(self, j, *k, l=1, **m):\n"
        "        global n\n"
        "        o.p(q=r, **s)\n"
        "        x = b'bytes'\n"
        "        return 'str\\x41' 'concat'\n"
        "try:\n"
        "    pass\n"
        "except E as t:\n"
        "    pass\n"
    )
    change = FileChange.from_texts("w.py", None, text)
    changeset = Changeset("range", None, None, None, None, "base", files=(change,))
    ctx = FileContext(change, "python", "source", changeset)
    facts = ctx.memo(security._py_facts_of)
    assert facts is ctx.memo(security._py_facts_of)
    words = set(facts.words.split("\n"))
    expected = {"a.b", "c", "d.e", "f", "g", "H", "i", "self", "j", "k", "l", "m", "n", "o"}
    expected |= {"p", "q", "r", "s", "strAconcat", "E", "t"}
    assert expected <= words
    assert "bytes" not in words
    assert facts.mentions("Aconc")
    assert not facts.mentions("strA concat")
    assert facts.mentions_folded("straconcat")


def test_fold_keeps_every_ascii_word_re_i_finds() -> None:
    text = "".join(chr(c) for c in range(0x80, 0x110000) if not 0xD800 <= c < 0xE000)
    special = set(re.findall("[a-z]", text, re.I))
    dotted_i, dotless_i, long_s, kelvin = (chr(c) for c in (0x130, 0x131, 0x17F, 0x212A))
    assert special == {dotted_i, dotless_i, long_s, kelvin}
    assert all(security._fold(c).isascii() for c in special)
    assert {c for c in text if any(x.isascii() for x in c.lower())} <= special
    option = f"{long_s}trictHo{long_s}t{kelvin}eyCheck{dotted_i}ng=no"
    tricky = f'cmd := []string{{"ssh", "-o", "{option}"}}'
    assert security._SSH_NOCHECK.search(tricky)
    assert "stricthostkeychecking" in security._fold(tricky)
