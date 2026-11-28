"""The trusted workflow context of a CI run: event payload, repository and API URLs.

Everything here comes from the runner (``GITHUB_*`` variables and the event
payload at ``GITHUB_EVENT_PATH``, which the forge writes), never from the
change under review. Values are still validated strictly: repository names,
pull-request numbers and commit IDs must have their exact shape, and the
event's repository must be the repository the job runs in.

Supported events (SPEC 10.4, 10.5):

- ``pull_request_target`` (GitHub and Forgejo): base ``pull_request.base.sha``,
  head ``pull_request.head.sha``, merge-base comparison.
- ``merge_group`` (GitHub): ``merge_group.base_sha..head_sha``, direct.
- ``push`` (GitHub): ``before..after``, direct; a zero ``before`` (new
  branch) compares with the merge base with the default branch, so the base
  is not known from the event alone (``base`` is ``None``); ``deleted``
  marks a branch deletion.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codeveto import jsonsafe
from codeveto.publish import PublishError
from codeveto.publish.http import validate_base_url

__all__ = [
    "MAX_EVENT_BYTES",
    "Event",
    "is_oid",
    "read_capped",
    "read_event",
    "strict_json",
]

MAX_EVENT_BYTES = 32 * 1024 * 1024
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_NUMBER = re.compile(r"[1-9][0-9]{0,17}")
_GITHUB_EVENTS = frozenset({"pull_request_target", "merge_group", "push"})
_FORGEJO_EVENTS = frozenset({"pull_request_target"})


def is_oid(value: object) -> bool:
    """Is ``value`` a full lowercase SHA-1 or SHA-256 commit ID?"""
    return isinstance(value, str) and _OID.fullmatch(value) is not None


def _zero(value: str) -> bool:
    return set(value) == {"0"}


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise ValueError(f"JSON constant {name} is not allowed")


def strict_json(raw: bytes, *, what: str) -> Any:
    """Parse ``raw`` as strict JSON: UTF-8, no duplicate keys, no ``NaN``/``Infinity``."""
    try:
        return jsonsafe.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PublishError(f"{what} is not strict JSON") from exc


def read_capped(path: str, cap: int, what: str) -> bytes:
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(cap + 1)
    except OSError as exc:
        raise PublishError(f"cannot read the {what}") from exc
    if len(data) > cap:
        raise PublishError(f"the {what} is larger than {cap} bytes")
    return data


def _oid(value: object, what: str) -> str:
    if not is_oid(value):
        raise PublishError(f"the event's {what} is not a commit ID")
    return str(value)


def _get(data: object, *keys: str) -> Any:
    for key in keys:
        if not isinstance(data, Mapping):
            return None
        data = data.get(key)
    return data


def _repo(value: object, what: str) -> str:
    if (
        not isinstance(value, str)
        or not _REPO.fullmatch(value)
        or any(part in {".", ".."} for part in value.split("/"))
    ):
        raise PublishError(f"invalid {what}")
    return value


@dataclass(frozen=True, slots=True)
class Event:
    """One validated CI event (see the module docstring)."""

    forge: str
    name: str
    repo: str
    server_url: str
    api_url: str
    head: str
    base: str | None
    comparison: str
    number: int | None = None
    fork: bool = False
    deleted: bool = False
    ref: str | None = None
    default_branch: str | None = None

    @property
    def is_pull_request(self) -> bool:
        return self.number is not None

    @property
    def owner(self) -> str:
        return self.repo.split("/", 1)[0]

    @property
    def name_only(self) -> str:
        return self.repo.split("/", 1)[1]


def read_event(environ: Mapping[str, str], forge: str) -> Event:
    """The validated event of this run, or :class:`PublishError` (``unsupported event`` etc.)."""
    name = environ.get("GITHUB_EVENT_NAME", "")
    allowed = _GITHUB_EVENTS if forge == "github" else _FORGEJO_EVENTS
    if name not in allowed:
        raise PublishError(f"unsupported event {name!r}" if name else "no GITHUB_EVENT_NAME")
    repo = _repo(environ.get("GITHUB_REPOSITORY"), "GITHUB_REPOSITORY")
    server = validate_base_url(
        environ.get("GITHUB_SERVER_URL") or ("https://github.com" if forge == "github" else ""),
        what="GITHUB_SERVER_URL",
    )
    if forge == "github":
        api = validate_base_url(
            environ.get("GITHUB_API_URL") or "https://api.github.com", what="GITHUB_API_URL"
        )
    else:
        api = server + "/api/v1"
    path = environ.get("GITHUB_EVENT_PATH")
    if not path:
        raise PublishError("no GITHUB_EVENT_PATH")
    payload = strict_json(read_capped(path, MAX_EVENT_BYTES, "event payload"), what="the event")
    if not isinstance(payload, Mapping):
        raise PublishError("the event payload is not an object")
    full_name = _get(payload, "repository", "full_name")
    if not isinstance(full_name, str) or full_name.casefold() != repo.casefold():
        raise PublishError("the event's repository is not GITHUB_REPOSITORY")
    default_branch = _get(payload, "repository", "default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        default_branch = None
    common = {"forge": forge, "name": name, "repo": repo, "server_url": server, "api_url": api}
    if name == "pull_request_target":
        pr = payload.get("pull_request")
        number = payload.get("number", _get(pr, "number"))
        if isinstance(number, bool) or not _NUMBER.fullmatch(str(number)):
            raise PublishError("the event has no pull request number")
        base_repo = _get(pr, "base", "repo", "full_name")
        if not isinstance(base_repo, str) or base_repo.casefold() != repo.casefold():
            raise PublishError("the pull request's base repository is not GITHUB_REPOSITORY")
        head_repo = _get(pr, "head", "repo", "full_name")
        fork = not isinstance(head_repo, str) or head_repo.casefold() != repo.casefold()
        return Event(
            **common,
            head=_oid(_get(pr, "head", "sha"), "pull_request.head.sha"),
            base=_oid(_get(pr, "base", "sha"), "pull_request.base.sha"),
            comparison="merge-base",
            number=int(number),
            fork=fork,
            ref=f"refs/pull/{int(number)}/head",
            default_branch=default_branch,
        )
    if name == "merge_group":
        group = payload.get("merge_group")
        head_ref = _get(group, "head_ref")
        return Event(
            **common,
            head=_oid(_get(group, "head_sha"), "merge_group.head_sha"),
            base=_oid(_get(group, "base_sha"), "merge_group.base_sha"),
            comparison="direct",
            ref=head_ref if isinstance(head_ref, str) and head_ref.startswith("refs/") else None,
            default_branch=default_branch,
        )
    ref = payload.get("ref")
    if not isinstance(ref, str) or not ref.startswith("refs/"):
        raise PublishError("the push event has no ref")
    after = payload.get("after")
    before = payload.get("before")
    if payload.get("deleted") is True or (isinstance(after, str) and after and _zero(after)):
        return Event(
            **common,
            head=_oid(before, "before") if is_oid(before) else "0" * 40,
            base=None,
            comparison="direct",
            deleted=True,
            ref=ref,
            default_branch=default_branch,
        )
    head = _oid(after, "after")
    before_oid = _oid(before, "before")
    if _zero(before_oid):
        return Event(
            **common,
            head=head,
            base=None,
            comparison="merge-base",
            ref=ref,
            default_branch=default_branch,
        )
    return Event(
        **common,
        head=head,
        base=before_oid,
        comparison="direct",
        ref=ref,
        default_branch=default_branch,
    )
