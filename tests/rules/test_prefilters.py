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

from codeveto import languages
from codeveto.engine import DefaultPolicy, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import agent, load_rules, pack_names, secrets, security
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
    (security, "_may_occur", tuple(r.id for r in REGISTRY.by_pack("security"))),
    (
        security,
        "_any_statement",
        (
            "security/sql-interpolation",
            "security/shell-injection",
            "security/eval",
            "security/jwt-verification-disabled",
            "security/xss-sink",
            "security/weak-hash",
            "security/fast-password-hash",
            "security/insecure-random",
            "security/ssrf",
            "security/open-redirect",
            "security/request-path-traversal",
            "security/template-injection",
            "security/world-writable",
        ),
    ),
    (
        secrets,
        "_may_match",
        ("secrets/private-key", "secrets/url-credentials", "secrets/generic-assignment"),
    ),
    (secrets, "_holds", ("secrets/private-key",)),
    (agent, "_may_flag", ("agent/auto-approve-enabled",)),
]
"""(module, prefilter, rules it gates): each prefilter answers ``True`` to let a file
(or a line) through."""

PROVIDER_RULES = tuple(sorted(secrets.PROVIDERS))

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


def test_bad_examples_pass_the_provider_gate() -> None:
    checked = 0
    for rule_id in PROVIDER_RULES:
        gate = secrets._provider_gate(secrets.PROVIDERS[rule_id])
        assert gate is not None, rule_id
        for example in _bad_examples(rule_id):
            for path, _, _ in example.expect:
                text = example.files[path].new or ""
                assert gate.search(text), (rule_id, example.note)
                lines = [line for line in text.split("\n") if gate.search(line)]
                assert lines, (rule_id, example.note)
                checked += 1
    assert checked >= 2 * len(PROVIDER_RULES)


def test_prefilters_change_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every prefiltered rule reports the same on every example file of every pack with its
    prefilters forced open."""
    rule_ids = {r for _, _, rules in PREFILTERS for r in rules} | set(PROVIDER_RULES)
    registry = _registry(tuple(sorted(rule_ids)))
    changesets = [example_changeset(e) for e in _all_examples()]
    gated = [_report(cs, registry) for cs in changesets]
    for module, name, _ in PREFILTERS:
        monkeypatch.setattr(module, name, lambda *args, **kwargs: True)
    monkeypatch.setattr(secrets, "_provider_gate", lambda providers: None)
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
        # A value (and the deprecated aliases of Constant that Python 3.13 still defines, such
        # as ``_ast_Ellipsis``, which the parser never produces); a type comment's tag.
        if issubclass(node, (ast.Constant, ast.TypeIgnore)):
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
    assert facts.mentions_any_case("STRACONCAT")


@pytest.mark.parametrize(
    ("pattern", "flags", "needles"),
    [
        (
            r"(?<![\w.])(?:flask\s*\.\s*)?render_template_string\s*\(",
            0,
            ("render_template_string",),
        ),
        (r"\bverify(?:_ssl)?\s*=\s*False\b", 0, ("verify",)),
        (r"ab|cd(?:ef)?", 0, ("ab", "cd")),
        (r"(?:x{2,}|y+)z", 0, ("z",)),
        (r"(?:xx|yy)z", 0, ("xx", "yy")),
        (r"a?b*", 0, None),
        (r"[ab]c|d", 0, ("c", "d")),
        (r"StrictHostKeyChecking", re.I, ("StrictHostKeyChecking",)),
        (r"(?i:Kelvin)x", 0, ("Kelvin",)),
        (r"(['\"])\1caf\u00e9", re.I, ("caf\u00e9",)),
        (r"(?=abc)def", 0, ("def",)),
        (r"x|(?!y)", 0, None),
    ],
)
def test_literals_of_patterns(pattern: str, flags: int, needles: tuple[str, ...] | None) -> None:
    found = security._literals(re.compile(pattern, flags))
    assert (found[0] if found else None) == needles


def _security_patterns() -> list[re.Pattern[str]]:
    """The security pack's patterns that prefilters read: scanned patterns and sink tables."""
    found: list[re.Pattern[str]] = []

    def visit(value: object, depth: int) -> None:
        if isinstance(value, re.Pattern):
            found.append(value)
        elif depth < 4 and isinstance(value, dict):
            for v in value.values():
                visit(v, depth + 1)
        elif depth < 4 and isinstance(value, (tuple, list)):
            for v in value:
                visit(v, depth + 1)
        elif isinstance(value, (security._Pat, security._XssPat)):
            visit(value.regex, depth + 1)

    tables = ("SINK", "HASH", "RANDOM", "_EVAL_TEXT")
    for name, value in vars(security).items():
        if isinstance(value, dict) and not any(w in name for w in tables):
            continue
        if isinstance(value, re.Pattern):
            continue  # helpers matched at a known offset, not searched
        visit(value, 0)
    for table in (security._TEMPLATE_SINKS, security._SSRF_SINKS, security._REDIRECT_SINKS):
        for sinks in table.values():
            found.append(security._prefilter(sinks))  # the flow rules' statement prefilters
    return found


def test_every_match_holds_one_of_its_literals() -> None:
    """Each match of a security pattern in the example files (text and masked code) holds
    one of the pattern's literals."""
    patterns = [(p, security._literals(p)) for p in _security_patterns()]
    assert sum(1 for _, found in patterns if found) > 300
    texts: list[str] = []
    for example in _all_examples():
        changeset = example_changeset(example)
        for change in changeset.files:
            if change.new_text:
                language = languages.classify(change.path, text=change.new_text).language
                ctx = FileContext(change, language, "source", changeset)
                texts += [change.new_text, ctx.masked_code]
    corpus = "\n".join(texts)
    matched = 0
    for pattern, found in patterns:
        if found is None:
            continue
        needles, ignorecase = found
        for m in pattern.finditer(corpus):
            matched += 1
            text = m.group()
            held = ignorecase.search(text) if ignorecase else any(n in text for n in needles)
            assert held, (pattern.pattern, needles, text)
    assert matched > 1000


def test_any_case_literals_match_where_re_i_does() -> None:
    """``re.I`` matches four non-ASCII letters to ASCII ones (U+0130 and U+0131 to i,
    U+017F to s, the Kelvin sign to k): a prefilter that looks in any case finds them too."""
    dotted_i, long_s, kelvin = (chr(c) for c in (0x130, 0x17F, 0x212A))
    option = f"{long_s}trictHo{long_s}t{kelvin}eyCheck{dotted_i}ng=no"
    tricky = f'cmd := []string{{"ssh", "-o", "{option}"}}'
    assert security._SSH_NOCHECK.search(tricky)
    assert security._any_case(security._SSH_NOCHECK_OPTIONS).search(tricky)
    assert "stricthostkeychecking" not in tricky.lower()
    found = security._literals(re.compile("Strict" + "HostKeyChecking", re.I))
    assert found is not None and found[1] is not None and found[1].search(tricky)


def test_any_case_check_of_ascii_text_matches_re_i() -> None:
    needles = ("stricthostkeychecking", "userknownhostsfile")
    for text in ("ssh -o StrictHostKeyChecking=no", "UserKnownHostsFILE", "ssh -o Strict=no"):
        assert security._holds_any_case(text, needles) == bool(
            security._any_case(needles).search(text)
        )
