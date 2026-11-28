"""The fixed system prompt, the wire schema and the protocol constants (SPEC 9.2).

Both files ship in the package and are read as bytes, so their SHA-256 digests
(part of every ``packet_id``) are byte-stable. Nothing from the repository is
ever added to the system prompt; :func:`system_prompt` with
``embed_schema=True`` only appends the fixed wire schema (the OpenAI-compatible
``json_object`` and ``prompt`` response formats).
"""

from __future__ import annotations

import hashlib
import json
from functools import cache
from importlib import resources
from typing import Any

__all__ = [
    "CATEGORIES",
    "MAX_EXPLANATION_CHARS",
    "MAX_FINDINGS_PER_PACKET",
    "MAX_RESPONSE_BYTES",
    "MAX_SUGGESTION_CHARS",
    "MAX_TITLE_CHARS",
    "PROTOCOL",
    "SEVERITIES",
    "canonical",
    "prompt_sha256",
    "schema_sha256",
    "system_prompt",
    "wire_schema",
]

PROTOCOL = "codeveto-ai/1"
"""Version of the packet and response contract; part of every ``packet_id``."""

CATEGORIES: tuple[str, ...] = (
    "correctness",
    "security",
    "reliability",
    "concurrency",
    "performance",
    "compatibility",
    "testing",
    "maintainability",
)
SEVERITIES: tuple[str, ...] = ("high", "medium", "low")

MAX_FINDINGS_PER_PACKET = 8
MAX_TITLE_CHARS = 120
MAX_EXPLANATION_CHARS = 600
MAX_SUGGESTION_CHARS = 600
MAX_RESPONSE_BYTES = 256 * 1024

_PROMPT = "data/prompts/system.md"
_SCHEMA = "data/ai-wire.schema.json"
_SCHEMA_INTRO = (
    "\n## Response schema\n\n"
    "Your answer must be one JSON object that validates against this JSON Schema:\n\n"
)


@cache
def _bytes(name: str) -> bytes:
    return resources.files("codeveto").joinpath(name).read_bytes()


def canonical(value: object) -> bytes:
    """Canonical JSON (sorted keys, no spaces, UTF-8, no NaN) for every digest."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


@cache
def _system(embed_schema: bool) -> str:
    text = _bytes(_PROMPT).decode("utf-8")
    if embed_schema:
        schema = json.dumps(json.loads(_bytes(_SCHEMA)), indent=2, ensure_ascii=True)
        text = f"{text}{_SCHEMA_INTRO}{schema}\n"
    return text


def system_prompt(*, embed_schema: bool = False) -> str:
    """The system prompt as shipped (plus the wire schema when ``embed_schema``)."""
    return _system(embed_schema)


def wire_schema() -> dict[str, Any]:
    """The wire schema (a fresh copy each call)."""
    return json.loads(_bytes(_SCHEMA))


def prompt_sha256() -> str:
    """SHA-256 of the shipped system prompt bytes."""
    return hashlib.sha256(_bytes(_PROMPT)).hexdigest()


def schema_sha256() -> str:
    """SHA-256 of the shipped wire schema bytes."""
    return hashlib.sha256(_bytes(_SCHEMA)).hexdigest()
