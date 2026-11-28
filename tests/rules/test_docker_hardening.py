"""Recall and precision fixes of the docker pack found by the bypass probe."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.docker import literal_secret, secret_name

REGISTRY = load_rules()
F = FileChange.from_texts
VALUE = "abcd" + "1234" + "efgh" + "5678"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _found(text: str, rule: str, old: str | None = None) -> list[tuple[int, str]]:
    result = _review(F("Dockerfile", old, text))
    return [(f.line, f.severity.value) for f in result.findings if f.rule == rule]


# --- docker/secret-in-env: names (2.12) ----------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["PGPASSWORD", "MYSQL_PWD", "ADMIN_PWD", "NPM_AUTHTOKEN", "GITHUB_TOKEN_RO", "SECRET_KEY_BASE"],
)
def test_more_secret_names(name: str) -> None:
    assert secret_name(name)


@pytest.mark.parametrize(
    "name", ["OLDPWD", "TOKEN_URL_RO", "STRIPE_PUBLIC_KEY", "PUBLIC_TOKEN", "KEY_BASE", "BYPASS"]
)
def test_still_not_secret_names(name: str) -> None:
    assert not secret_name(name)


def test_url_values_are_endpoints_unless_they_hold_a_password() -> None:
    assert not literal_secret("https://auth.example.org/token")
    assert literal_secret("postgres://app:" + VALUE + "@db:5432/app")


@pytest.mark.parametrize("name", ["PGPASSWORD", "ADMIN_PWD", "NPM_AUTHTOKEN"])
def test_literal_for_new_names_is_an_error(name: str) -> None:
    text = f"FROM alpine:3.20\nENV {name}={VALUE}\nUSER app\n"
    assert _found(text, "docker/secret-in-env") == [(2, "error")]


def test_token_endpoint_is_not_reported() -> None:
    text = "FROM alpine:3.20\nENV OAUTH_TOKEN=https://auth.example.org/token\nUSER app\n"
    assert _found(text, "docker/secret-in-env") == []


# --- docker/secret-in-env: build arguments (V12) and RUN (2.25) ----------------------


def test_bare_secret_arg_is_a_warning() -> None:
    text = "FROM alpine:3.20\nARG NPM_TOKEN\nARG NODE_VERSION\nUSER app\n"
    assert _found(text, "docker/secret-in-env") == [(2, "warning")]


def test_arg_read_through_a_secret_mount_is_not_reported() -> None:
    text = (
        "FROM alpine:3.20\nARG NPM_TOKEN\n"
        "RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci\nUSER app\n"
    )
    assert _found(text, "docker/secret-in-env") == []


def test_env_copy_of_an_arg_is_a_warning_and_other_references_are_not() -> None:
    text = (
        "FROM alpine:3.20\nARG GITHUB_TOKEN=\nENV GITHUB_TOKEN=$GITHUB_TOKEN\n"
        "ENV API_KEY=${API_KEY}\nUSER app\n"
    )
    assert _found(text, "docker/secret-in-env") == [(2, "warning"), (3, "warning")]


def test_existing_bare_arg_is_not_reported_again() -> None:
    old = "FROM alpine:3.20\nARG NPM_TOKEN\nUSER app\n"
    new = 'FROM alpine:3.20\nARG NPM_TOKEN\nUSER app\nCMD ["x"]\n'
    assert _found(new, "docker/secret-in-env", old=old) == []


def test_run_writes_literal_npm_token() -> None:
    text = (
        "FROM node:22.11\n"
        f'RUN echo "//registry.npmjs.org/:_authToken={VALUE}" > /root/.npmrc\nUSER node\n'
    )
    result = _review(F("Dockerfile", None, text))
    found = [f for f in result.findings if f.rule == "docker/secret-in-env"]
    assert [(f.line, f.severity.value) for f in found] == [(2, "error")]
    assert VALUE not in f"{found[0].message} {found[0].evidence} {found[0].snippet}"


def test_run_npm_token_reference_is_not_reported() -> None:
    text = (
        "FROM node:22.11\n"
        'RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc\nUSER node\n'
    )
    assert _found(text, "docker/secret-in-env") == []


# --- docker/latest-tag (2.90) ----------------------------------------------------------


@pytest.mark.parametrize(
    "image", ["node:lts", "node:current-alpine", "ubuntu:rolling", "alpine:edge"]
)
def test_floating_tags(image: str) -> None:
    assert _found(f"FROM {image}\nUSER app\n", "docker/latest-tag") == [(1, "warning")]


@pytest.mark.parametrize("image", ["debian:stable-20241111", "node:22-lts", "acme/stable:1.2"])
def test_pinned_tags(image: str) -> None:
    assert _found(f"FROM {image}\nUSER app\n", "docker/latest-tag") == []


def test_arg_default_reported_at_the_from_when_only_the_from_changed() -> None:
    old = "ARG BASE=node:latest\nFROM node:22.11\nUSER node\n"
    new = "ARG BASE=node:latest\nFROM ${BASE}\nUSER node\n"
    assert _found(new, "docker/latest-tag", old=old) == [(2, "warning")]


def test_arg_inside_a_stage_or_without_default_is_not_resolved() -> None:
    text = "ARG BASE\nFROM ${BASE}\nFROM alpine:3.20\nARG X=node\nFROM $X\nUSER app\n"
    assert _found(text, "docker/latest-tag") == []


# --- docker/root-user (2.111) ----------------------------------------------------------


@pytest.mark.parametrize("tag", ["nonroot", "debug-nonroot", "latest-rootless", "nonroot-2024"])
def test_nonroot_tag_segments(tag: str) -> None:
    assert _found(f'FROM acme/base:{tag}\nCMD ["x"]\n', "docker/root-user") == []


def test_uid_zero_spellings() -> None:
    assert _found("FROM alpine:3.20\nUSER 000:0\n", "docker/root-user") == [(2, "warning")]


# --- docker/add-remote-url (2.97) ------------------------------------------------------


@pytest.mark.parametrize("src", ["git@github.com:acme/t.git", "ssh://git@h/t.git", "git://h/t"])
def test_git_sources(src: str) -> None:
    text = f"FROM alpine:3.20\nADD {src} /opt/t\nUSER app\n"
    assert _found(text, "docker/add-remote-url") == [(2, "warning")]


def test_git_source_with_checksum_is_not_reported() -> None:
    text = f"FROM alpine:3.20\nADD --checksum={'a' * 40} git@h:t.git /opt/t\nUSER app\n"
    assert _found(text, "docker/add-remote-url") == []


@pytest.mark.parametrize(
    "run",
    [
        "wget -O /bin/t https://e.org/t && chmod 0755 /bin/t",
        "curl -L --output /bin/t https://e.org/t; chmod a+x /bin/t",
    ],
)
def test_run_download_made_executable(run: str) -> None:
    assert _found(f"FROM alpine:3.20\nRUN {run}\nUSER app\n", "docker/add-remote-url") == [
        (2, "warning")
    ]


@pytest.mark.parametrize(
    "run",
    [
        "curl -fsSLo /bin/t https://e.org/t && sha256sum -c t.sha256 && chmod +x /bin/t",
        "curl -fsSLo /tmp/t.tgz https://e.org/t.tgz && tar -xzf /tmp/t.tgz",
        "curl -fsSL https://e.org/key.asc | gpg --dearmor -o /usr/share/keyrings/e.gpg",
        "chmod 644 /etc/x && curl -o /tmp/x https://e.org/x",
    ],
)
def test_run_download_not_reported(run: str) -> None:
    assert _found(f"FROM alpine:3.20\nRUN {run}\nUSER app\n", "docker/add-remote-url") == []


# --- docker/copy-secret-file (tier 2 #33) ----------------------------------------------


@pytest.mark.parametrize(
    "src",
    [
        ".env",
        "config/prod.env",
        ".env.local",
        "id_rsa",
        ".ssh/",
        "secrets/.aws/credentials",
        "service-account-prod.json",
        "keystore.jks",
        ".git-credentials",
        "kubeconfig",
    ],
)
def test_copy_secret_files(src: str) -> None:
    text = f"FROM alpine:3.20\nCOPY {src} /app/\nUSER app\n"
    assert _found(text, "docker/copy-secret-file") == [(2, "warning")]


@pytest.mark.parametrize(
    "src",
    [
        ".env.example",
        ".env.sample",
        "example.env",
        ".envrc",
        "id_rsa.pub",
        ".npmrc",
        "ca.crt",
        "public.key",
        "*.env",
        "${ENV_FILE}",
        "src/",
        ".",
    ],
)
def test_copy_other_files(src: str) -> None:
    text = f"FROM alpine:3.20\nCOPY {src} /app/\nUSER app\n"
    assert _found(text, "docker/copy-secret-file") == []
