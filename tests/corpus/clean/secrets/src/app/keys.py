"""Key handling helpers: names the PEM markers and token formats, holds no keys."""

from __future__ import annotations

import hashlib
import hmac
import re
from pathlib import Path

PRIVATE_KEY_HEADER = "-----BEGIN PRIVATE KEY-----"
PRIVATE_KEY_FOOTER = "-----END PRIVATE KEY-----"
RSA_KEY_HEADER = "-----BEGIN RSA PRIVATE KEY-----"

TOKEN_PATTERNS = {
    "github": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    "gitlab": re.compile(r"\bglpat-[0-9A-Za-z_-]{20}\b"),
    "slack": re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{10,}\b"),
    "stripe": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
    "aws": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
}

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
RELEASE_KEY_FINGERPRINT = "4AEE18F83AFDEB23"


def load_private_key(path: Path) -> bytes:
    data = path.read_bytes()
    if not data.lstrip().startswith(PRIVATE_KEY_HEADER.encode()):
        raise ValueError("not a PKCS#8 private key")
    return data


def redact_tokens(text: str) -> str:
    for name, pattern in TOKEN_PATTERNS.items():
        text = pattern.sub(f"<{name}-token>", text)
    return text


def verify_signature(secret: bytes, body: bytes, signature: str) -> bool:
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def hash_api_key(api_key: str, *, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", api_key.encode(), salt, 600_000)
    return digest.hex()


def password_is_strong(password: str) -> bool:
    return len(password) >= 12 and not password.isalpha()
