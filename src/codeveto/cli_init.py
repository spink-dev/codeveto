"""``codeveto init github|forgejo [--repo PATH] [--force] [...]``: write a CI workflow.

- ``github`` writes ``.github/workflows/codeveto.yml``: the SPEC 10.4 template
  (``pull_request_target`` and ``merge_group``, block-style concurrency,
  ``actions/checkout`` pinned by commit SHA). The CodeVeto action is pinned to
  ``--action-sha`` or :data:`ACTION_SHA`, the commit of this version that the
  release workflow writes into the built package (a commit cannot contain its
  own SHA). Without either, ``init github`` refuses, unless ``--allow-tag``
  asks for the movable ``vX.Y`` minor tag, which the file then says plainly.
- ``forgejo`` writes ``.forgejo/workflows/codeveto.yml`` (SPEC 10.5): ``run:``
  steps only, installing exactly this version with ``--require-hashes``. The
  wheel hashes come from PyPI's JSON API for this version (HTTPS to
  ``pypi.org`` only), or from ``--hash`` when given. Without network and
  without ``--hash`` it fails with instructions: it never writes an unpinned
  install.

An existing workflow is never overwritten without ``--force``, and a
symlinked ``.github``/``.forgejo`` or ``workflows`` directory or workflow file
is refused (the write could land outside the repository). The file is written
atomically. Exit 0 on success, 2 otherwise.
"""

from __future__ import annotations

import argparse
import os
import re
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from codeveto import __version__, jsonsafe
from codeveto.cli import error_line

__all__ = [
    "ACTION_REPO",
    "ACTION_SHA",
    "CHECKOUT",
    "InitError",
    "forgejo_workflow",
    "github_workflow",
    "pypi_wheel_hashes",
    "run",
]

ACTION_REPO = "spink-dev/codeveto"
#: Commit SHA of this version's release, filled in at release; ``None`` until then.
ACTION_SHA: str | None = None
#: ``actions/checkout`` pinned by commit SHA (the version this repository's CI uses).
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
PYPI_URL = "https://pypi.org/pypi/codeveto/{version}/json"
PYPI_TIMEOUT = 20
PYPI_MAX_BYTES = 4 * 1024 * 1024
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
_OID = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"\d+\.\d+\.\d+")
_TARGETS = {
    "github": Path(".github") / "workflows" / "codeveto.yml",
    "forgejo": Path(".forgejo") / "workflows" / "codeveto.yml",
}


class InitError(Exception):
    """``init`` cannot write the workflow; the message says what to do."""


def _template(name: str) -> str:
    return resources.files("codeveto").joinpath(f"data/templates/{name}").read_text("utf-8")


def _minor_tag(version: str) -> str:
    major, minor = version.split(".")[:2]
    return f"v{major}.{minor}"


def github_workflow(
    version: str = __version__, action_sha: str | None = None, *, allow_tag: bool = False
) -> str:
    """The GitHub workflow text for ``version``, pinned to ``action_sha``.

    Without a SHA it raises :class:`InitError`, unless ``allow_tag`` pins the
    movable minor tag (with a comment saying it is one).
    """
    if action_sha is not None:
        if not _OID.fullmatch(action_sha):
            raise InitError("--action-sha must be a full 40-hex lowercase commit SHA")
        action = f"{ACTION_REPO}@{action_sha} # v{version}"
    elif allow_tag:
        action = (
            f"{ACTION_REPO}@{_minor_tag(version)} "
            "# a movable tag, not a pin: replace it with a release's full commit SHA"
        )
    else:
        raise InitError(
            f"this codeveto build does not know the commit of its release (v{version}); "
            "pass --action-sha <full commit SHA of the release> to pin the action, "
            f"or --allow-tag to use the movable {_minor_tag(version)} tag"
        )
    text = _template("github-codeveto.yml")
    return text.replace("@@CHECKOUT@@", CHECKOUT).replace("@@ACTION@@", action)


def forgejo_workflow(hashes: Sequence[str], version: str = __version__) -> str:
    """The Forgejo workflow text installing ``codeveto==version`` with ``hashes``."""
    if not hashes or not all(_SHA256.fullmatch(h) for h in hashes):
        raise InitError("every --hash must be sha256: followed by 64 lowercase hex digits")
    if not _VERSION.fullmatch(version):
        raise InitError(f"codeveto {version} is not a release version; pass a release's hashes")
    requirement = " ".join([f"codeveto=={version}", *(f"--hash={h}" for h in hashes)])
    text = _template("forgejo-codeveto.yml")
    return text.replace("@@VERSION@@", version).replace("@@REQUIREMENT@@", requirement)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect becomes an HTTPError: hashes come from pypi.org only


def _on_pypi(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname == "pypi.org" and parts.port in (None, 443)


def _fetch_pypi(url: str) -> bytes:
    if not _on_pypi(url):
        raise InitError("hashes are only ever taken from https://pypi.org")
    request = urllib.request.Request(  # noqa: S310 - https://pypi.org only (checked)
        url, headers={"Accept": "application/json", "User-Agent": f"codeveto/{__version__}"}
    )
    opener = urllib.request.build_opener(_NoRedirect())
    with opener.open(request, timeout=PYPI_TIMEOUT) as response:
        if not _on_pypi(response.geturl()):
            raise InitError("PyPI's answer came from another host")
        return response.read(PYPI_MAX_BYTES + 1)  # type: ignore[no-any-return]


def pypi_wheel_hashes(
    version: str = __version__, fetch: Callable[[str], bytes] | None = None
) -> list[str]:
    """``sha256:<hex>`` of every wheel PyPI lists for ``codeveto==version``."""
    if not _VERSION.fullmatch(version):
        raise InitError(
            f"codeveto {version} is not a release version, so PyPI has no hashes for it; "
            "pass --hash sha256:<wheel digest> of the release to install"
        )
    url = PYPI_URL.format(version=version)
    hint = (
        f"pass --hash sha256:<digest> of the codeveto-{version} wheel "
        f"(listed at https://pypi.org/project/codeveto/{version}/#files) to pin it without "
        "network access; init never writes an unpinned install"
    )
    try:
        raw = (fetch or _fetch_pypi)(url)
    except urllib.error.HTTPError as exc:
        raise InitError(f"PyPI has no codeveto {version} (HTTP {exc.code}); {hint}") from None
    except (urllib.error.URLError, OSError, TimeoutError):
        raise InitError(f"could not reach PyPI to pin codeveto {version}; {hint}") from None
    if len(raw) > PYPI_MAX_BYTES:
        raise InitError(f"PyPI's answer for codeveto {version} is too large; {hint}")
    try:
        data: Any = jsonsafe.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InitError(f"PyPI's answer for codeveto {version} is not JSON; {hint}") from None
    info = data.get("info") if isinstance(data, dict) else None
    files = data.get("urls") if isinstance(data, dict) else None
    if not isinstance(info, dict) or info.get("version") != version or not isinstance(files, list):
        raise InitError(f"PyPI's answer is not for codeveto {version}; {hint}")
    if info.get("yanked") is True:
        raise InitError(f"codeveto {version} was yanked from PyPI; use another release")
    hashes = []
    for entry in files:
        if not isinstance(entry, dict) or entry.get("packagetype") != "bdist_wheel":
            continue
        if entry.get("yanked") is not False:
            continue  # yanked (or of unknown status): never pinned
        digest = (entry.get("digests") or {}).get("sha256")
        if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
            hashes.append(f"sha256:{digest}")
    if not hashes:
        raise InitError(f"PyPI lists no wheel for codeveto {version}; {hint}")
    return sorted(set(hashes))


def _target(repo: Path, forge: str) -> Path:
    if not repo.is_dir():
        raise InitError(f"{repo} is not a directory")
    relative = _TARGETS[forge]
    current = repo
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise InitError(f"{current} is a symbolic link; refusing to write through it")
    return repo / relative


def _write(path: Path, text: str, *, force: bool) -> None:
    if (path.exists() or path.is_symlink()) and not force:
        raise InitError(f"{path} already exists; pass --force to overwrite it")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".codeveto-", suffix=".yml", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


_NEXT = {
    "github": (
        "Next: commit it on the default branch, make 'codeveto / review' a required check, "
        "and protect .github/workflows/ with CODEOWNERS or a ruleset."
    ),
    "forgejo": (
        "Next: commit it on the default branch, make the 'codeveto / review' status required "
        "in branch protection, and protect .forgejo/workflows/."
    ),
}


def run(args: argparse.Namespace, *, fetch: Callable[[str], bytes] | None = None) -> int:
    """Write the workflow for ``args.forge`` into ``args.repo``."""
    repo = Path(args.repo or ".")
    try:
        target = _target(repo, args.forge)
        if (target.exists() or target.is_symlink()) and not args.force:
            raise InitError(f"{target} already exists; pass --force to overwrite it")
        if args.forge == "github":
            sha = getattr(args, "action_sha", None) or ACTION_SHA
            text = github_workflow(action_sha=sha, allow_tag=getattr(args, "allow_tag", False))
        else:
            hashes = list(args.hash) if args.hash else pypi_wheel_hashes(fetch=fetch)
            text = forgejo_workflow(hashes)
        _write(target, text, force=args.force)
    except InitError as exc:
        error_line(f"init: {exc}")
        return 2
    except OSError as exc:
        error_line(f"init: cannot write the workflow ({type(exc).__name__})")
        return 2
    print(f"wrote {target}")
    if args.forge == "github" and not (getattr(args, "action_sha", None) or ACTION_SHA):
        print(
            f"note: the action uses the movable {_minor_tag(__version__)} tag; replace it "
            "with the release's full commit SHA."
        )
    print(_NEXT[args.forge])
    return 0
