"""Account storage: parameterised SQL, safe subprocess use and real CSPRNG tokens."""

from __future__ import annotations

import ast
import hashlib
import hmac
import os
import secrets
import shlex
import subprocess
import tempfile
from pathlib import Path

import jwt
import requests
import yaml
from flask import request, send_from_directory
from sqlalchemy import bindparam, text
from werkzeug.utils import secure_filename

ACCOUNTS_TABLE = "accounts"
UPLOADS = Path("/srv/app/uploads")


def find_account(cur, account_id: int):
    # Never write cur.execute(f"... {account_id}") here; values go as parameters.
    cur.execute("SELECT id, email FROM accounts WHERE id = %s", (account_id,))
    return cur.fetchone()


def find_many(cur, ids: list[int]):
    marks = ", ".join(["%s"] * len(ids))
    cur.execute(f"SELECT id, email FROM accounts WHERE id IN ({marks})", ids)
    return cur.fetchall()


def count_accounts(cur) -> int:
    cur.execute(f"SELECT COUNT(*) FROM {ACCOUNTS_TABLE}")
    return cur.fetchone()[0]


def page(session, limit: int, offset: int):
    query = text("SELECT id FROM accounts ORDER BY id LIMIT :limit OFFSET :offset")
    query = query.bindparams(bindparam("limit"), bindparam("offset"))
    return session.execute(query, {"limit": limit, "offset": offset}).all()


def archive(path: str) -> None:
    subprocess.run(["tar", "czf", "/srv/backups/accounts.tgz", path], check=True)
    subprocess.run(f"du -sh {shlex.quote(path)}", shell=True, check=True)
    status = "git status --short"
    subprocess.run(status, shell=True, check=True)


def load_settings(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def parse_literal(value: str):
    return ast.literal_eval(value)


def fetch_profile(url: str, ca_bundle: str) -> dict:
    return requests.get(url, timeout=10, verify=ca_bundle).json()


def issue_reset_token() -> str:
    return secrets.token_urlsafe(32)


def password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def sign(payload: bytes, key: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha1).hexdigest()


def etag(body: bytes) -> str:
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def asset_checksum(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def claims(token: str, key: str) -> dict:
    kid = jwt.get_unverified_header(token)["kid"]
    return jwt.decode(token, key[kid], algorithms=["RS256"], audience="accounts")


def export_csv(rows: list[str]) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
        fh.write("\n".join(rows))
    os.chmod(fh.name, 0o600)
    return fh.name


def prepare_dirs() -> None:
    os.makedirs("/srv/app/cache", mode=0o777, exist_ok=True)
    os.chmod("/srv/app/cache", 0o750)


def download():
    return send_from_directory(UPLOADS, request.args["file"])


def upload():
    upload = request.files["file"]
    upload.save(UPLOADS / secure_filename(upload.filename))


def evaluate(model, batch):
    model.eval()
    return model(batch)
