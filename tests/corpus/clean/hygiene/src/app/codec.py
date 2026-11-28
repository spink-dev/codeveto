"""Length-prefixed frames.

The wire format is documented in docs/frames.md. Nothing here is generated;
see the @generated marker rules in CONTRIBUTING for files that are.
"""

from __future__ import annotations

import struct

SEPARATOR = b"\x00"
HEADER = struct.Struct(">I")


def encode(payload: bytes) -> bytes:
    # The header holds the payload length, big endian. A zero-length
    # payload is valid and encodes to the header alone, so callers can
    # send keep-alives without a special case.
    return HEADER.pack(len(payload)) + payload


def decode(frame: bytes) -> bytes:
    (size,) = HEADER.unpack_from(frame)
    body = frame[HEADER.size : HEADER.size + size]
    if len(body) != size:  # noqa: PLR2004 - explicit length check reads better
        raise ValueError("truncated frame")
    return body


def split(stream: bytes) -> list[bytes]:
    # Example:
    #   split(b"a\x00b") returns [b"a", b"b"]
    # (the separator never appears inside a frame)
    return stream.split(SEPARATOR)
