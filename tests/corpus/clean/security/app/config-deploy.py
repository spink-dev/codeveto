"""Release helpers: fetch the build, unpack it and push it to the hosts."""

from __future__ import annotations

import hashlib
import os
import ssl
import tarfile
from pathlib import Path

import bcrypt
import paramiko
import requests
import yaml
from Crypto.Cipher import AES
from transformers import AutoTokenizer

try:
    from yaml import CSafeLoader as Loader
except ImportError:  # pragma: no cover - pure-Python fallback
    from yaml import SafeLoader as Loader

CA_BUNDLE = os.environ.get("DEPLOY_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt")
TOKENIZER_REVISION = "3f1c2b7e9d0a4c5b6e8f7a9b0c1d2e3f4a5b6c7d"


def load_manifest(text: str) -> dict:
    return yaml.load(text, Loader=Loader)


def fetch(url: str, dest: Path) -> str:
    response = requests.get(url, timeout=30, verify=CA_BUNDLE)
    response.raise_for_status()
    dest.write_bytes(response.content)
    return hashlib.sha256(response.content).hexdigest()


def unpack(archive: Path, target: Path) -> None:
    os.umask(0o027)
    with tarfile.open(archive) as tar:
        tar.extractall(target, filter="data")
    os.chmod(target, 0o750)


def tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=CA_BUNDLE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def connect(host: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username="deploy")
    return client


def seal(key: bytes, nonce: bytes, data: bytes) -> tuple[bytes, bytes]:
    return AES.new(key, AES.MODE_GCM, nonce=nonce).encrypt_and_digest(data)


def hash_admin_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def tokenizer():
    return AutoTokenizer.from_pretrained(
        "acme/release-notes-tokenizer", trust_remote_code=True, revision=TOKENIZER_REVISION
    )
