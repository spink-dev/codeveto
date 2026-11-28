"""Generic example tests for every registered rule (SPEC 5.3).

Every rule needs an ``EXAMPLES`` entry in ``codeveto.rules.examples.<pack>``
with at least two bad and two good examples. Each example is reviewed once,
as a changeset, by the full engine with every rule enabled; a bad example must
produce exactly its expected locations for its rule, a good example no hit of
its rule and no ``error`` from any rule, and no example may make a rule fail.
A bad example with ``min_python`` newer than the running interpreter expects no
hit of its rule there (the rule may only report on that Python or a newer one).
"""

from __future__ import annotations

import sys
from functools import cache

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.rules import load_rules, pack_names
from codeveto.rules.base import Example, Severity
from codeveto.rules.examples import example_changeset, load_examples

REGISTRY = load_rules()
RULES = REGISTRY.all()
POLICY = DefaultPolicy(all_rules=True)


def _examples(rule_id: str) -> tuple[Example, ...]:
    return load_examples(rule_id.split("/", 1)[0]).get(rule_id, ())


CASES = [
    pytest.param(rule.id, i, id=f"{rule.id}:{example.kind}:{i}")
    for rule in RULES
    for i, example in enumerate(_examples(rule.id))
]


@cache
def _result(rule_id: str, index: int) -> EngineResult:
    return review(example_changeset(_examples(rule_id)[index]), registry=REGISTRY, policy=POLICY)


def test_some_rules_are_registered() -> None:
    assert RULES, "no rules were discovered"


@pytest.mark.parametrize("rule_id", [r.id for r in RULES])
def test_rule_has_enough_examples(rule_id: str) -> None:
    examples = _examples(rule_id)
    assert examples, f"{rule_id} has no EXAMPLES entry in codeveto.rules.examples"
    kinds = [e.kind for e in examples]
    assert kinds.count("bad") >= 2, f"{rule_id} needs at least 2 bad examples"
    assert kinds.count("good") >= 2, f"{rule_id} needs at least 2 good examples"


@pytest.mark.parametrize("pack", pack_names())
def test_examples_only_name_registered_rules(pack: str) -> None:
    stale = sorted(set(load_examples(pack)) - {r.id for r in REGISTRY.by_pack(pack)})
    assert not stale, f"examples for unknown rules: {stale}"


@pytest.mark.parametrize(("rule_id", "index"), CASES)
def test_example(rule_id: str, index: int) -> None:
    example = _examples(rule_id)[index]
    result = _result(rule_id, index)
    errors = [i for i in result.issues if i.kind in ("rule-error", "rule-hits", "rule-budget")]
    assert not errors, f"rules failed on this example: {errors}"
    got = sorted((f.path, f.line or 0, f.side.value) for f in result.findings if f.rule == rule_id)
    if example.kind == "bad":
        want = sorted((path, line or 0, side.value) for path, line, side in example.expect)
        if example.min_python is not None and sys.version_info[:2] < example.min_python:
            want = []
        assert got == want, f"{rule_id} bad example {index}: {example.note}"
    else:
        assert not got, f"{rule_id} good example {index} produced hits: {example.note}"
        blocking = [
            (f.rule, f.path, f.line)
            for f in result.findings
            if REGISTRY.get(f.rule).meta.severity is Severity.ERROR  # type: ignore[union-attr]
        ]
        assert not blocking, f"good example of {rule_id} produced error findings: {blocking}"
