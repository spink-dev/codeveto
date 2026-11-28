"""A small standard-library validator for the JSON Schema subset our schemas use.

CodeVeto validates its own reports (tests, ``publish``) and untrusted inputs
without a runtime dependency, so it carries this validator for the subset of
JSON Schema draft 2020-12 that ``data/*.schema.json`` uses:

``type`` (one name or a list), ``properties``, ``required``,
``additionalProperties`` (``false`` or a schema), ``items`` (one schema),
``enum``, ``const``, ``minimum``, ``maximum``, ``minLength``, ``maxLength``,
``pattern``, ``$ref`` to ``#/$defs/<name>``, ``anyOf`` and ``oneOf``, plus the
annotations ``$schema``, ``$id``, ``$defs``, ``title``, ``description`` and
``$comment``. :func:`unsupported_keywords` lists anything else a schema uses
(a test asserts it finds nothing), and :func:`validate` refuses a schema with
unsupported keywords instead of ignoring them.

Semantics follow the specification where the subset touches it: booleans are
not numbers, ``integer`` accepts integral floats, ``enum``/``const`` compare
JSON values (``1`` does not equal ``true``), string lengths count code
points, ``pattern`` is a search (unanchored unless the pattern anchors it) and
``$`` matches only at the very end of the string, as in ECMA-262 (Python's
``$`` would also match before a final line break, letting ``"<oid>\\n"`` pass
``^[0-9a-f]{40}$``). Every pattern under ``data/`` is anchored at both ends, so
it must match the whole string (tested).
Patterns must be bounded: at most :data:`MAX_PATTERN_LENGTH` characters and no
unbounded repeat inside another unbounded repeat, so matching stays linear.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterator, Mapping
from functools import lru_cache
from re import _constants as _sre  # type: ignore[attr-defined]
from re import _parser as _sre_parse  # type: ignore[attr-defined]

__all__ = [
    "ANNOTATIONS",
    "MAX_ERRORS",
    "MAX_PATTERN_LENGTH",
    "SUPPORTED_KEYWORDS",
    "SchemaError",
    "is_valid",
    "unsupported_keywords",
    "validate",
]

ANNOTATIONS = frozenset({"$schema", "$id", "$defs", "$comment", "title", "description"})
ASSERTIONS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "pattern",
        "$ref",
        "anyOf",
        "oneOf",
    }
)
SUPPORTED_KEYWORDS = ANNOTATIONS | ASSERTIONS
MAX_PATTERN_LENGTH = 256
#: Validation stops collecting after this many errors.
MAX_ERRORS = 100
_MAX_DEPTH = 64

_TYPES = frozenset({"null", "boolean", "object", "array", "number", "integer", "string"})
_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT, getattr(_sre, "POSSESSIVE_REPEAT", _sre.MAX_REPEAT)}


class SchemaError(ValueError):
    """The schema itself is malformed or uses keywords outside the subset."""


# --- schema checks -------------------------------------------------------------------


def _subschemas(schema: Mapping[str, object]) -> Iterator[tuple[str, object]]:
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), Mapping):
            yield key, schema[key]
    for key in ("properties", "$defs"):
        table = schema.get(key)
        if isinstance(table, Mapping):
            for name, sub in table.items():
                yield f"{key}/{name}", sub
    for key in ("anyOf", "oneOf"):
        options = schema.get(key)
        if isinstance(options, list):
            for i, sub in enumerate(options):
                yield f"{key}/{i}", sub


def unsupported_keywords(schema: object, path: str = "#") -> list[str]:
    """``<json-pointer>: <keyword>`` for every keyword outside the subset, recursively."""
    if not isinstance(schema, Mapping):
        return [f"{path}: schema is not an object"]
    found = [f"{path}: {key}" for key in schema if key not in SUPPORTED_KEYWORDS]
    for key, sub in _subschemas(schema):
        found.extend(unsupported_keywords(sub, f"{path}/{key}"))
    return found


def _nested_unbounded(pattern: str) -> bool:
    def walk(parsed: object, inside: bool) -> bool:
        for op, av in parsed:  # type: ignore[attr-defined]
            if op in _REPEATS:
                _, high, sub = av
                unbounded = high == _sre.MAXREPEAT
                if (unbounded and inside) or walk(sub, inside or unbounded):
                    return True
            elif op is _sre.SUBPATTERN:
                if walk(av[-1], inside):
                    return True
            elif op is _sre.BRANCH:
                if any(walk(branch, inside) for branch in av[1]):
                    return True
            elif op in (_sre.ASSERT, _sre.ASSERT_NOT) and walk(av[1], inside):
                return True
        return False

    return walk(_sre_parse.parse(pattern), False)


def _ecma_end(pattern: str) -> str:
    """``pattern`` with every ``$`` anchor written as ``\\Z`` (end of string only).

    An escaped ``\\$`` and a ``$`` inside a character class stay literal.
    """
    out: list[str] = []
    i, in_class = 0, False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
            # A "]" right after "[" or "[^" is a literal member, not the end.
            lead = (
                3 if pattern[i + 1 : i + 3] == "^]" else 2 if pattern[i + 1 : i + 2] == "]" else 1
            )
            out.append(pattern[i : i + lead])
            i += lead
            continue
        elif ch == "$":
            out.append("\\Z")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@lru_cache(maxsize=256)
def _pattern(pattern: str) -> re.Pattern[str]:
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise SchemaError(f"pattern longer than {MAX_PATTERN_LENGTH} characters")
    try:
        compiled = re.compile(_ecma_end(pattern))
    except re.error as exc:
        raise SchemaError(f"invalid pattern {pattern!r}: {exc}") from None
    if _nested_unbounded(pattern):
        raise SchemaError(f"pattern {pattern!r} nests unbounded repeats")
    return compiled


def _check_schema(schema: object, path: str = "#", depth: int = 0) -> None:
    if depth > _MAX_DEPTH:
        raise SchemaError(f"{path}: schema nests too deeply")
    if not isinstance(schema, Mapping):
        raise SchemaError(f"{path}: schema is not an object")
    bad = [key for key in schema if key not in SUPPORTED_KEYWORDS]
    if bad:
        raise SchemaError(f"{path}: unsupported keyword(s) {', '.join(sorted(bad))}")
    kind = schema.get("type")
    names = kind if isinstance(kind, list) else [kind] if kind is not None else []
    if any(n not in _TYPES for n in names) or (isinstance(kind, list) and not kind):
        raise SchemaError(f"{path}: invalid type {kind!r}")
    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            raise SchemaError(f"{path}: pattern must be a string")
        _pattern(schema["pattern"])
    ref = schema.get("$ref")
    if ref is not None and (not isinstance(ref, str) or not ref.startswith("#/$defs/")):
        raise SchemaError(f"{path}: only #/$defs/<name> references are supported")
    for key in ("anyOf", "oneOf"):
        if key in schema and (not isinstance(schema[key], list) or not schema[key]):
            raise SchemaError(f"{path}: {key} must be a non-empty array")
    if "required" in schema and not (
        isinstance(schema["required"], list) and all(isinstance(r, str) for r in schema["required"])
    ):
        raise SchemaError(f"{path}: required must be an array of strings")
    if "enum" in schema and not isinstance(schema["enum"], list):
        raise SchemaError(f"{path}: enum must be an array")
    additional = schema.get("additionalProperties")
    if additional is not None and not isinstance(additional, bool | Mapping):
        raise SchemaError(f"{path}: additionalProperties must be a boolean or a schema")
    for key, sub in _subschemas(schema):
        _check_schema(sub, f"{path}/{key}", depth + 1)


# --- validation ----------------------------------------------------------------------


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _type_ok(value: object, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "boolean":
        return isinstance(value, bool)
    if name == "object":
        return isinstance(value, Mapping)
    if name == "array":
        return isinstance(value, list | tuple)
    if name == "string":
        return isinstance(value, str)
    if name == "number":
        return _is_number(value) and not (isinstance(value, float) and not math.isfinite(value))
    # integer
    if isinstance(value, bool):
        return False
    return isinstance(value, int) or (
        isinstance(value, float) and math.isfinite(value) and value.is_integer()
    )


def _json_equal(a: object, b: object) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    if isinstance(a, str) or isinstance(b, str) or a is None or b is None:
        return type(a) is type(b) and a == b
    if isinstance(a, list | tuple) and isinstance(b, list | tuple):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return False


def _pointer(path: str, key: object) -> str:
    part = str(key).replace("~", "~0").replace("/", "~1")
    return f"{path}/{part}"


class _Validator:
    def __init__(self, root: Mapping[str, object]) -> None:
        self.root = root
        self.errors: list[str] = []

    def error(self, path: str, problem: str) -> None:
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(f"{path or '/'}: {problem}")

    def resolve(self, ref: str) -> Mapping[str, object]:
        defs = self.root.get("$defs")
        name = ref.removeprefix("#/$defs/")
        if not isinstance(defs, Mapping) or not isinstance(defs.get(name), Mapping):
            raise SchemaError(f"unresolvable reference {ref!r}")
        return defs[name]  # type: ignore[return-value]

    def matches(self, value: object, schema: Mapping[str, object], depth: int) -> bool:
        probe = _Validator(self.root)
        probe.check(value, schema, "", depth)
        return not probe.errors

    def check(self, value: object, schema: Mapping[str, object], path: str, depth: int) -> None:
        if depth > _MAX_DEPTH:
            self.error(path, "value nests too deeply")
            return
        if "$ref" in schema:
            self.check(value, self.resolve(schema["$ref"]), path, depth + 1)  # type: ignore[arg-type]
        kind = schema.get("type")
        if kind is not None:
            names = kind if isinstance(kind, list) else [kind]
            if not any(_type_ok(value, n) for n in names):  # type: ignore[union-attr]
                self.error(path, f"expected {' or '.join(names)}, got {_kind(value)}")  # type: ignore[arg-type]
                return
        if "const" in schema and not _json_equal(value, schema["const"]):
            self.error(path, f"must equal {schema['const']!r}")
        if "enum" in schema and not any(_json_equal(value, e) for e in schema["enum"]):  # type: ignore[union-attr]
            self.error(path, f"must be one of {schema['enum']!r}")
        if _is_number(value):
            low, high = schema.get("minimum"), schema.get("maximum")
            if low is not None and value < low:  # type: ignore[operator]
                self.error(path, f"must be >= {low}")
            if high is not None and value > high:  # type: ignore[operator]
                self.error(path, f"must be <= {high}")
        if isinstance(value, str):
            self.string(value, schema, path)
        if isinstance(value, Mapping):
            self.object(value, schema, path, depth)
        if isinstance(value, list | tuple) and isinstance(schema.get("items"), Mapping):
            for i, item in enumerate(value):
                self.check(item, schema["items"], _pointer(path, i), depth + 1)  # type: ignore[arg-type]
        if "anyOf" in schema and not any(
            self.matches(value, option, depth + 1)
            for option in schema["anyOf"]  # type: ignore[union-attr]
        ):
            self.error(path, "matches none of anyOf")
        if "oneOf" in schema:
            count = sum(self.matches(value, o, depth + 1) for o in schema["oneOf"])  # type: ignore[union-attr]
            if count != 1:
                self.error(path, f"matches {count} of oneOf, expected exactly 1")

    def string(self, value: str, schema: Mapping[str, object], path: str) -> None:
        low, high = schema.get("minLength"), schema.get("maxLength")
        if low is not None and len(value) < low:  # type: ignore[operator]
            self.error(path, f"shorter than {low} characters")
        if high is not None and len(value) > high:  # type: ignore[operator]
            self.error(path, f"longer than {high} characters")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and not _pattern(pattern).search(value):
            self.error(path, f"does not match {pattern!r}")

    def object(
        self, value: Mapping[object, object], schema: Mapping[str, object], path: str, depth: int
    ) -> None:
        for key in value:
            if not isinstance(key, str):
                self.error(path, f"non-string key {key!r}")
        properties = schema.get("properties")
        props: Mapping[str, object] = properties if isinstance(properties, Mapping) else {}
        for name in schema.get("required", ()):  # type: ignore[union-attr]
            if name not in value:
                self.error(path, f"missing required property {name!r}")
        additional = schema.get("additionalProperties")
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            if key in props:
                self.check(item, props[key], _pointer(path, key), depth + 1)  # type: ignore[arg-type]
            elif additional is False:
                self.error(path, f"unexpected property {key!r}")
            elif isinstance(additional, Mapping):
                self.check(item, additional, _pointer(path, key), depth + 1)


def _kind(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if _is_number(value):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list | tuple):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def validate(instance: object, schema: Mapping[str, object]) -> list[str]:
    """Errors of ``instance`` against ``schema`` as ``<json-pointer>: <problem>`` (empty if valid).

    Raises :class:`SchemaError` when the schema is malformed or uses a
    keyword outside the supported subset.
    """
    _check_schema(schema)
    validator = _Validator(schema)
    validator.check(instance, schema, "", 0)
    return validator.errors


def is_valid(instance: object, schema: Mapping[str, object]) -> bool:
    """Does ``instance`` satisfy ``schema``?"""
    return not validate(instance, schema)
