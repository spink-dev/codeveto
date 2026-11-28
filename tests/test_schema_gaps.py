"""Schema validator paths the main schema tests leave out.

A malformed schema must raise :class:`SchemaError` rather than validate
anything; untrusted instances with odd shapes (non-string keys, tuples,
objects of other types, deep nesting through a reference) must be refused
with an error, never accepted or crash.
"""

from __future__ import annotations

import re

import pytest

from codeveto import schema
from codeveto.schema import SchemaError, validate


@pytest.mark.parametrize(
    ("bad", "message"),
    [
        ({"type": []}, "invalid type"),
        ({"type": ["string", "date"]}, "invalid type"),
        ({"anyOf": []}, "anyOf must be a non-empty array"),
        ({"oneOf": {"type": "string"}}, "oneOf must be a non-empty array"),
        ({"required": "name"}, "required must be an array of strings"),
        ({"required": [1]}, "required must be an array of strings"),
        ({"enum": "a"}, "enum must be an array"),
        ({"additionalProperties": 1}, "additionalProperties must be a boolean or a schema"),
        ({"pattern": 5}, "pattern must be a string"),
        ({"pattern": "("}, "invalid pattern"),
        ({"pattern": "a" * (schema.MAX_PATTERN_LENGTH + 1)}, "longer than"),
        ({"pattern": "^(a|b+)+$"}, "nests unbounded repeats"),
        ({"pattern": "^(?=(a+)+)x$"}, "nests unbounded repeats"),
        ({"pattern": "^(?:x|(?:a+)*)$"}, "nests unbounded repeats"),
        ({"$ref": "http://example.invalid/s.json"}, "only #/$defs/<name> references"),
        ({"$ref": 5}, "only #/$defs/<name> references"),
        ({"properties": {"a": []}}, "schema is not an object"),
        ({"items": {"format": "date"}}, "unsupported keyword"),
    ],
)
def test_malformed_schemas_are_refused(bad: dict[str, object], message: str) -> None:
    with pytest.raises(SchemaError, match=re.escape(message)):
        validate("x", bad)


def test_unsupported_keywords_reports_non_object_subschemas() -> None:
    found = schema.unsupported_keywords({"properties": {"a": True, "b": {"if": {}}}})
    assert found == ["#/properties/a: schema is not an object", "#/properties/b: if"]


def test_schema_nested_too_deeply_is_refused() -> None:
    deep: dict[str, object] = {"type": "string"}
    for _ in range(70):
        deep = {"items": deep}
    with pytest.raises(SchemaError, match="nests too deeply"):
        validate([], deep)


def test_unresolvable_reference_is_a_schema_error() -> None:
    with pytest.raises(SchemaError, match="unresolvable reference"):
        validate("x", {"$ref": "#/$defs/missing"})
    with pytest.raises(SchemaError, match="schema is not an object"):
        validate("x", {"$defs": {"a": "string"}, "$ref": "#/$defs/a"})


def test_recursive_reference_stops_at_the_depth_limit() -> None:
    node = {
        "$defs": {"node": {"type": "array", "items": {"$ref": "#/$defs/node"}}},
        "$ref": "#/$defs/node",
    }
    value: list[object] = []
    for _ in range(200):
        value = [value]
    errors = validate(value, node)
    assert errors and all("nests too deeply" in e for e in errors)
    assert validate([[[]]], node) == []


def test_non_string_keys_are_refused() -> None:
    errors = validate({1: "x", "a": "y"}, {"type": "object", "additionalProperties": False})
    assert "/: non-string key 1" in errors
    assert "/: unexpected property 'a'" in errors


def test_additional_properties_schema_checks_every_extra_value() -> None:
    sub = {"type": "object", "properties": {"a": {"type": "string"}}}
    sub["additionalProperties"] = {"type": "integer"}
    assert validate({"a": "x", "b": 1, "c": 2}, sub) == []
    assert validate({"a": "x", "b": "no"}, sub) == ["/b: expected integer, got string"]


def test_tuples_are_arrays_and_other_objects_are_named() -> None:
    assert validate(("a", "b"), {"type": "array", "items": {"type": "string"}}) == []
    errors = validate({1, 2}, {"type": "array"})
    assert errors == ["/: expected array, got set"]
    assert validate(b"x", {"type": "string"}) == ["/: expected string, got bytes"]


@pytest.mark.parametrize(
    ("value", "expected", "equal"),
    [
        ({"a": [1, 2]}, {"a": [1, 2]}, True),
        ({"a": [1, 2]}, {"a": [1, True]}, False),
        ({"a": 1}, {"b": 1}, False),
        ({"a": 1}, {"a": 1.0}, True),
        ([1], (1,), True),
        ([1], [1, 1], False),
        (None, "null", False),
        ({}, [], False),
    ],
)
def test_const_compares_json_values(value: object, expected: object, equal: bool) -> None:
    assert (validate(value, {"const": expected}) == []) is equal


def test_ecma_end_keeps_literal_dollars() -> None:
    assert validate("a$b", {"pattern": "^a\\$b$"}) == []
    assert validate("a$", {"pattern": "^a[$]$"}) == []
    assert validate("a]$", {"pattern": "^a[]]\\$$"}) == []
    assert validate("x\n", {"pattern": "^x$"}) == ["/: does not match '^x$'"]


def test_error_list_is_capped() -> None:
    sub = {"type": "array", "items": {"type": "string"}}
    errors = validate(list(range(schema.MAX_ERRORS * 3)), sub)
    assert len(errors) == schema.MAX_ERRORS
