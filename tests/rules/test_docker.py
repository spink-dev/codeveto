"""Edge cases of the docker pack beyond its examples."""

from __future__ import annotations

import pytest

from codeveto.engine import DefaultPolicy, EngineResult, review
from codeveto.model import Changeset, FileChange
from codeveto.rules import load_rules
from codeveto.rules.docker import literal_secret, secret_name

REGISTRY = load_rules()
F = FileChange.from_texts
VALUE = "s3" + "cr3t-" + "v4lue-" + "0042"


def _review(*files: FileChange) -> EngineResult:
    changeset = Changeset("range", None, None, None, None, "base", files=files)
    result = review(changeset, registry=REGISTRY, policy=DefaultPolicy(all_rules=True))
    assert not [i for i in result.issues if i.kind.startswith("rule")], result.issues
    return result


def _lines(text: str, rule: str, path: str = "Dockerfile", old: str | None = None) -> list:
    return [f.line for f in _review(F(path, old, text)).findings if f.rule == rule]


# --- docker/secret-in-env ------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["DB_PASSWORD", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY", "STRIPE_API_KEY", "client-secret"],
)
def test_secret_names(name: str) -> None:
    assert secret_name(name)


@pytest.mark.parametrize(
    "name", ["GPG_KEY", "TOKEN_URL", "PASSWORD_FILE", "AWS_ACCESS_KEY_ID", "BYPASS", "PWD"]
)
def test_not_secret_names(name: str) -> None:
    assert not secret_name(name)


@pytest.mark.parametrize("value", ["", "${X}", "$X", "changeme", "<token>", "xxxx", "1", "/run/s"])
def test_not_literal_secrets(value: str) -> None:
    assert not literal_secret(value)


def test_secret_value_is_redacted_everywhere() -> None:
    text = f'FROM alpine:3.20\nENV API_TOKEN="{VALUE}"\nUSER nobody\n'
    result = _review(F("Dockerfile", None, text))
    (finding,) = [f for f in result.findings if f.rule == "docker/secret-in-env"]
    shown = f"{finding.message} {finding.evidence} {finding.snippet}"
    assert VALUE not in shown


def test_secret_in_heredoc_and_onbuild_is_not_an_instruction() -> None:
    text = (
        "FROM alpine:3.20\n"
        "RUN <<EOF\n"
        f"ENV DB_PASSWORD={VALUE}\n"
        "EOF\n"
        f"ONBUILD ARG NPM_TOKEN={VALUE}\n"
        "USER nobody\n"
    )
    assert _lines(text, "docker/secret-in-env") == []


def test_secret_in_lowercase_instruction() -> None:
    text = f"FROM alpine:3.20\narg NPM_TOKEN={VALUE}\nUSER nobody\n"
    assert _lines(text, "docker/secret-in-env") == [2]


# --- docker/latest-tag ---------------------------------------------------------------


def test_latest_tag_stage_names_are_case_insensitive() -> None:
    text = "FROM golang:1.23 AS Build\nFROM build\nFROM BUILD AS final\nUSER app\n"
    assert _lines(text, "docker/latest-tag") == []


def test_latest_tag_existing_line_is_not_reported() -> None:
    old = "FROM ubuntu\nUSER app\n"
    new = 'FROM ubuntu\nUSER app\nCMD ["x"]\n'
    assert _lines(new, "docker/latest-tag", old=old) == []


# --- docker/root-user ----------------------------------------------------------------


def test_root_user_inherited_from_an_earlier_stage() -> None:
    text = 'FROM python:3.13 AS base\nUSER app\nFROM base\nCMD ["x"]\n'
    assert _lines(text, "docker/root-user") == []


def test_root_user_only_final_stage_counts() -> None:
    text = 'FROM python:3.13 AS build\nUSER app\nFROM python:3.13-slim\nCMD ["x"]\n'
    assert _lines(text, "docker/root-user") == [3]


def test_root_user_from_build_arg_is_not_reported() -> None:
    assert _lines("FROM alpine:3.20\nUSER ${APP_USER}\n", "docker/root-user") == []


def test_root_user_numeric_with_group() -> None:
    assert _lines("FROM alpine:3.20\nUSER 0:0\n", "docker/root-user") == [2]


def test_root_user_removing_user_reports_at_the_deletion() -> None:
    old = 'FROM alpine:3.20\nCOPY a /a\nUSER app\nCMD ["/a"]\n'
    new = 'FROM alpine:3.20\nCOPY a /a\nCMD ["/a"]\n'
    assert len(_lines(new, "docker/root-user", old=old)) == 1


def test_root_user_heredoc_line_is_not_an_instruction() -> None:
    text = "FROM alpine:3.20\nRUN <<EOF\nUSER app\nEOF\n"
    assert _lines(text, "docker/root-user") == [1]


# --- docker/add-remote-url -----------------------------------------------------------


def test_add_remote_url_continuation() -> None:
    text = "FROM alpine:3.20\nADD \\\n    https://example.com/a.tgz \\\n    /opt/\nUSER app\n"
    assert _lines(text, "docker/add-remote-url") == [3]


def test_add_destination_url_like_text_is_not_a_source() -> None:
    text = "FROM alpine:3.20\nADD app.tgz /srv/https://\nUSER app\n"
    assert _lines(text, "docker/add-remote-url") == []
