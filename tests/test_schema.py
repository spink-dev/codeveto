"""The stdlib JSON Schema subset validator, cross-checked against ``jsonschema``."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from codeveto import schema
from codeveto.engine import BENIGN_REASONS
from codeveto.schema import SchemaError, unsupported_keywords, validate

DATA = Path(str(resources.files("codeveto").joinpath("data")))
SCHEMAS = sorted(DATA.glob("*.schema.json"))


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text("utf-8"))


def _walk(node: object, path: str = "#") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        found.append((path, node))
        for key in ("items", "additionalProperties"):
            if isinstance(node.get(key), dict):
                found += _walk(node[key], f"{path}/{key}")
        for key in ("properties", "$defs"):
            for name, sub in node.get(key, {}).items():
                found += _walk(sub, f"{path}/{key}/{name}")
        for key in ("anyOf", "oneOf"):
            for i, sub in enumerate(node.get(key, [])):
                found += _walk(sub, f"{path}/{key}/{i}")
    return found


def test_there_is_a_report_schema() -> None:
    assert DATA / "report-v1.schema.json" in SCHEMAS


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.name)
def test_schemas_use_only_supported_keywords(path: Path) -> None:
    data = _load(path)
    assert unsupported_keywords(data) == []
    validate(None, data)  # the schema itself passes the validator's own checks
    jsonschema.Draft202012Validator.check_schema(data)


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.name)
def test_every_object_is_closed_and_every_field_typed(path: Path) -> None:
    for where, node in _walk(_load(path)):
        if node.get("type") == "object" or "properties" in node:
            assert node.get("additionalProperties") is False, where
            for name in node.get("required", []):
                assert name in node["properties"], f"{where}: {name}"
        if where.split("/")[-2:-1] == ["properties"]:
            assert {"type", "enum", "const", "$ref", "anyOf", "oneOf"} & node.keys(), where


def test_benign_reasons_match_the_engine() -> None:
    data = _load(DATA / "report-v1.schema.json")
    assert set(data["$defs"]["benign_reasons"]["enum"]) == set(BENIGN_REASONS)


def test_unsupported_keywords_are_reported_and_refused() -> None:
    bad = {"type": "object", "properties": {"a": {"type": "string", "format": "email"}}}
    assert unsupported_keywords(bad) == ["#/properties/a: format"]
    with pytest.raises(SchemaError, match="format"):
        validate({"a": "x"}, bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "string", "pattern": "(a+)+$"},
        {"type": "string", "pattern": "(?:x*y?)*"},
        {"type": "string", "pattern": "a" * 300},
        {"type": "string", "pattern": "("},
        {"$ref": "https://example.invalid/schema"},
        {"type": "strng"},
        {"anyOf": []},
        {"required": "a"},
    ],
)
def test_malformed_or_unbounded_schemas_raise(bad: dict[str, Any]) -> None:
    with pytest.raises(SchemaError):
        validate("x", bad)


def test_unresolvable_reference_raises() -> None:
    with pytest.raises(SchemaError):
        validate(1, {"$ref": "#/$defs/missing"})


# --- semantics, cross-checked with jsonschema ---------------------------------------

CASES: list[tuple[dict[str, Any], object]] = []


def _case(sch: dict[str, Any], *instances: object) -> None:
    CASES.extend((sch, value) for value in instances)


_case({"type": "integer"}, 1, 1.0, 1.5, True, "1", None, -3)
_case({"type": "number"}, 1, 2.5, True, "2", None)
_case({"type": "boolean"}, True, False, 0, 1, None)
_case({"type": "null"}, None, 0, "", False)
_case({"type": "string"}, "", "x", 1, None)
_case({"type": "array"}, [], [1], {}, "x")
_case({"type": "object"}, {}, {"a": 1}, [], None)
_case({"type": ["string", "null"]}, None, "a", 1)
_case({"enum": [1, "a", None]}, 1, 1.0, True, "a", None, "b", 2)
_case({"enum": [True]}, True, 1, 1.0)
_case({"const": 0}, 0, 0.0, False, None)
_case({"const": [1, {"a": True}]}, [1, {"a": True}], [1, {"a": 1}], [True, {"a": True}])
_case({"minimum": 1, "maximum": 3}, 0, 1, 3, 3.5, "x", True)
_case({"minLength": 2, "maxLength": 3}, "a", "ab", "abc", "abcd", "日本", 5)
# "a/b\n" is not cross-checked: Python's jsonschema lets "$" match before a final
# line break, ECMA-262 (and schema.py) do not; see test_dollar_is_the_end_of_the_string.
_case({"pattern": "^[a-z]+/[a-z-]+$"}, "hygiene/conflict-marker", "Bad/x", 3)
_case({"pattern": "b"}, "abc", "xyz")
_case(
    {
        "type": "object",
        "additionalProperties": False,
        "required": ["a"],
        "properties": {"a": {"type": "integer"}, "b": {"type": "string"}},
    },
    {"a": 1},
    {"a": 1, "b": "x"},
    {"b": "x"},
    {"a": "1"},
    {"a": 1, "c": 2},
    [],
)
_case(
    {"type": "object", "additionalProperties": {"type": "integer"}},
    {"x": 1, "y": 2},
    {"x": "1"},
)
_case({"type": "array", "items": {"type": "integer", "minimum": 0}}, [0, 1], [0, -1], [1, "x"])
_case({"anyOf": [{"type": "string"}, {"type": "integer", "minimum": 5}]}, "a", 7, 3, None)
_case({"oneOf": [{"type": "integer"}, {"minimum": 0}]}, -1, 1, 1.5, "x")
_case(
    {
        "$defs": {"oid": {"type": "string", "pattern": "^[0-9a-f]{40}$"}},
        "type": "object",
        "additionalProperties": False,
        "properties": {"anchor": {"anyOf": [{"$ref": "#/$defs/oid"}, {"type": "null"}]}},
    },
    {"anchor": "a" * 40},
    {"anchor": None},
    {"anchor": "a" * 39},
    {"anchor": 1},
)


@pytest.mark.parametrize(("sch", "instance"), CASES)
def test_agrees_with_jsonschema(sch: dict[str, Any], instance: object) -> None:
    expected = jsonschema.Draft202012Validator(sch).is_valid(instance)
    assert schema.is_valid(instance, sch) is expected


def test_errors_name_the_json_pointer() -> None:
    sch = {
        "type": "object",
        "properties": {"items": {"type": "array", "items": {"type": "integer"}}},
    }
    assert validate({"items": [1, "x"]}, sch) == ["/items/1: expected integer, got string"]
    assert validate({"a/b": 1}, {"type": "object", "additionalProperties": False}) == [
        "/: unexpected property 'a/b'"
    ]


@pytest.mark.parametrize(
    ("pattern", "value", "valid"),
    [
        ("^[0-9a-f]{40}$", "a" * 40, True),
        ("^[0-9a-f]{40}$", "a" * 40 + "\n", False),
        ("^[0-9a-f]{16}$", "0123456789abcdef\n", False),
        ("^[0-9A-Za-z.+-]+$", "1.0\n", False),
        ("^a\\$$", "a$", True),
        ("^[$]$", "$", True),
        ("^[]$]x$", "$x", True),
        ("^[^]$]x$", "$x", False),
        ("b", "abc", True),
        ("c$", "abc", True),
        ("c$", "abc\n", False),
    ],
)
def test_dollar_is_the_end_of_the_string(pattern: str, value: str, valid: bool) -> None:
    assert schema.is_valid(value, {"type": "string", "pattern": pattern}) is valid


def _patterns(node: object) -> list[str]:
    if isinstance(node, dict):
        found = [node["pattern"]] if isinstance(node.get("pattern"), str) else []
        return found + [p for value in node.values() for p in _patterns(value)]
    if isinstance(node, list):
        return [p for value in node for p in _patterns(value)]
    return []


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.name)
def test_every_shipped_pattern_matches_the_whole_string(path: Path) -> None:
    patterns = _patterns(json.loads(path.read_text("utf-8")))
    for pattern in patterns:
        assert pattern.startswith("^") and pattern.endswith("$"), pattern
