"""``codeveto init github|forgejo``: outputs, pins, ``--force`` and the PyPI hash lookup."""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
from pathlib import Path

import pytest
from actionsim import load, pinned, uses_lines, walk_runs

from codeveto import __version__, cli_init
from codeveto.cli import main

SPEC_GITHUB = """\
name: codeveto
on:
  pull_request_target:
  merge_group:
permissions: {}
concurrency:   # block style: ${{ }} is not valid inside a { } flow mapping
  group: codeveto-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
jobs:
  review:
    name: codeveto / review
    runs-on: ubuntu-latest
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1, base branch only
        with: { fetch-depth: 0, persist-credentials: false, submodules: false, lfs: false }
      - uses: spink-dev/codeveto@ACTION
        with: { fail-on: error }
"""
WHEEL = "a" * 64
OTHER = "b" * 64


def _args(  # type: ignore[no-untyped-def]
    forge: str,
    repo: Path,
    *,
    force: bool = False,
    hashes: list[str] | None = None,
    action_sha: str | None = None,
    allow_tag: bool = False,
):
    return argparse.Namespace(
        forge=forge,
        repo=str(repo),
        force=force,
        hash=hashes,
        action_sha=action_sha,
        allow_tag=allow_tag,
    )


def _pypi(version: str = __version__, digests: tuple[str, ...] = (WHEEL,)) -> bytes:
    urls = [
        {"packagetype": "bdist_wheel", "filename": f"codeveto-{version}-py3-none-any.whl",
         "digests": {"sha256": d}, "yanked": False}
        for d in digests
    ]  # fmt: skip
    urls.append({"packagetype": "sdist", "digests": {"sha256": OTHER}, "yanked": False})
    return json.dumps({"info": {"version": version}, "urls": urls}).encode()


# --- github ---------------------------------------------------------------------------


def test_github_template_with_a_release_sha() -> None:
    sha = "c" * 40
    text = cli_init.github_workflow("0.1.0", sha)
    assert text == SPEC_GITHUB.replace("ACTION", f"{sha} # v0.1.0")
    assert all(pinned(u) for u in _uses(text))


def test_github_template_without_a_release_sha_needs_allow_tag() -> None:
    with pytest.raises(cli_init.InitError, match=r"--action-sha .* or --allow-tag"):
        cli_init.github_workflow("0.1.0", None)
    text = cli_init.github_workflow("0.1.0", None, allow_tag=True)
    assert (
        "uses: spink-dev/codeveto@v0.1 # a movable tag, not a pin: replace it with a "
        "release's full commit SHA" in text
    )
    with pytest.raises(cli_init.InitError, match="40-hex"):
        cli_init.github_workflow("0.1.0", "C" * 40)


@pytest.mark.skipif(os.name != "posix", reason="needs a POSIX shell")
def test_the_release_step_writes_the_commit_into_the_package(tmp_path: Path) -> None:
    import shutil
    import subprocess

    release = load(Path(__file__).parent.parent / ".github" / "workflows" / "release.yml")
    step = next(
        s
        for s in release["jobs"]["build"]["steps"]
        if s.get("name") == "Write the release commit into codeveto.cli_init.ACTION_SHA"
    )
    assert step["if"] == "github.event_name == 'push'"  # dry runs keep None
    package = tmp_path / "src" / "codeveto"
    package.mkdir(parents=True)
    shutil.copy(cli_init.__file__, package / "cli_init.py")
    sha = "f" * 40
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "COMMIT": sha}
    done = subprocess.run(
        ["bash", "-e", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr
    text = (package / "cli_init.py").read_text()
    assert f'ACTION_SHA: str | None = "{sha}"' in text.splitlines()
    assert sorted(p.name for p in package.iterdir()) == ["cli_init.py"]
    bad = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=tmp_path,
        env={**env, "COMMIT": "main"},
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0  # not a SHA (and the placeholder is gone)


def test_the_release_placeholder_line_exists_exactly_once() -> None:
    # .github/workflows/release.yml replaces this exact line with the tag's commit SHA.
    source = Path(cli_init.__file__).read_text(encoding="utf-8").splitlines()
    assert source.count("ACTION_SHA: str | None = None") == 1
    release = (Path(__file__).parent.parent / ".github" / "workflows" / "release.yml").read_text()
    assert "placeholder='ACTION_SHA: str | None = None'" in release
    assert "codeveto/cli_init.py" in release and 'ACTION_SHA: str | None = \\"$COMMIT\\"' in release


def _uses(text: str) -> list[str]:
    return [line.split("uses:", 1)[1].strip() for line in text.splitlines() if "uses:" in line]


def test_init_github_refuses_a_tag_pin_unless_asked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_init, "ACTION_SHA", None)
    target = tmp_path / ".github" / "workflows" / "codeveto.yml"
    assert main(["init", "github", "--repo", str(tmp_path)]) == 2
    assert "--allow-tag" in capsys.readouterr().err
    assert not target.exists()
    assert main(["init", "github", "--repo", str(tmp_path), "--allow-tag"]) == 0
    minor = ".".join(__version__.split(".")[:2])
    assert f"@v{minor} # a movable tag" in target.read_text()
    assert f"movable v{minor} tag" in capsys.readouterr().out
    sha = "d" * 40
    assert main(["init", "github", "--repo", str(tmp_path), "--force", "--action-sha", sha]) == 0
    assert f"spink-dev/codeveto@{sha} # v{__version__}" in target.read_text()
    assert main(["init", "github", "--repo", str(tmp_path), "--force", "--action-sha", "x"]) == 2
    monkeypatch.setattr(cli_init, "ACTION_SHA", "e" * 40)
    assert main(["init", "github", "--repo", str(tmp_path), "--force"]) == 0
    assert f"spink-dev/codeveto@{'e' * 40} # v{__version__}" in target.read_text()


def test_init_github_writes_and_refuses_to_overwrite(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_init, "ACTION_SHA", "c" * 40)
    assert main(["init", "github", "--repo", str(tmp_path)]) == 0
    target = tmp_path / ".github" / "workflows" / "codeveto.yml"
    assert target.read_text() == cli_init.github_workflow(action_sha="c" * 40)
    out = capsys.readouterr().out
    assert f"wrote {target}" in out
    assert "codeveto / review" in out
    target.write_text("mine\n")
    assert main(["init", "github", "--repo", str(tmp_path)]) == 2
    assert "already exists; pass --force" in capsys.readouterr().err
    assert target.read_text() == "mine\n"
    assert main(["init", "github", "--repo", str(tmp_path), "--force"]) == 0
    assert target.read_text().startswith("name: codeveto\n")
    assert [p.name for p in target.parent.iterdir()] == ["codeveto.yml"]  # no temp file left


def test_generated_workflows_parse_and_follow_the_rules(tmp_path: Path) -> None:
    for forge, hashes in (("github", None), ("forgejo", [f"sha256:{WHEEL}"])):
        assert cli_init.run(_args(forge, tmp_path, hashes=hashes, action_sha="c" * 40)) == 0
    github = tmp_path / ".github" / "workflows" / "codeveto.yml"
    forgejo = tmp_path / ".forgejo" / "workflows" / "codeveto.yml"
    for path in (github, forgejo):
        data = load(path)
        assert list(data["on"]) == (
            ["pull_request_target", "merge_group"] if path == github else ["pull_request_target"]
        )
        for script in walk_runs(data):
            assert "${{" not in script
    assert all(pinned(u) for u in uses_lines(github))
    assert uses_lines(forgejo) == []  # run: steps only


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_init_refuses_symlinked_directories(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".github").symlink_to(outside, target_is_directory=True)
    assert cli_init.run(_args("github", repo, force=True)) == 2
    assert list(outside.iterdir()) == []


# --- forgejo --------------------------------------------------------------------------


def test_forgejo_pins_the_version_by_hash_from_pypi(tmp_path: Path) -> None:
    seen: list[str] = []

    def fetch(url: str) -> bytes:
        seen.append(url)
        return _pypi(digests=(WHEEL, OTHER))

    assert cli_init.run(_args("forgejo", tmp_path), fetch=fetch) == 0
    assert seen == [f"https://pypi.org/pypi/codeveto/{__version__}/json"]
    text = (tmp_path / ".forgejo" / "workflows" / "codeveto.yml").read_text()
    requirement = f"codeveto=={__version__} --hash=sha256:{WHEEL} --hash=sha256:{OTHER}"
    assert f"printf '%s\\n' '{requirement}'" in text
    assert "--require-hashes" in text and "--only-binary=:all:" in text
    assert "@@" not in text


def test_forgejo_explicit_hash_needs_no_network(tmp_path: Path) -> None:
    def fetch(url: str) -> bytes:
        raise AssertionError("no network with --hash")

    assert cli_init.run(_args("forgejo", tmp_path, hashes=[f"sha256:{OTHER}"]), fetch=fetch) == 0
    text = (tmp_path / ".forgejo" / "workflows" / "codeveto.yml").read_text()
    assert f"--hash=sha256:{OTHER}'" in text


@pytest.mark.parametrize("bad", ["sha256:abc", f"md5:{WHEEL}", f"sha256:{WHEEL.upper()}", ""])
def test_forgejo_rejects_malformed_hashes(
    tmp_path: Path, bad: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli_init.run(_args("forgejo", tmp_path, hashes=[bad])) == 2
    assert "sha256:" in capsys.readouterr().err
    assert not (tmp_path / ".forgejo").exists()


@pytest.mark.parametrize(
    ("fetch_result", "message"),
    [
        (urllib.error.URLError("offline"), "could not reach PyPI"),
        (OSError("offline"), "could not reach PyPI"),
        (urllib.error.HTTPError("u", 404, "nf", None, None), "PyPI has no codeveto"),  # type: ignore[arg-type]
        (b"not json", "not JSON"),
        (_pypi(version="9.9.9"), "not for codeveto"),
        (json.dumps({"info": {"version": __version__}, "urls": []}).encode(), "no wheel"),
    ],
)
def test_forgejo_without_hashes_fails_with_instructions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fetch_result: object, message: str
) -> None:
    def fetch(url: str) -> bytes:
        if isinstance(fetch_result, BaseException):
            raise fetch_result
        return fetch_result  # type: ignore[return-value]

    assert cli_init.run(_args("forgejo", tmp_path), fetch=fetch) == 2
    err = capsys.readouterr().err
    assert message in err
    assert "--hash sha256:" in err
    assert "never writes an unpinned install" in err
    assert not (tmp_path / ".forgejo").exists()


def test_forgejo_refuses_a_development_version() -> None:
    with pytest.raises(cli_init.InitError, match="not a release version"):
        cli_init.pypi_wheel_hashes("0.1.0.dev1", fetch=lambda url: b"")


def test_forgejo_does_not_ask_pypi_when_the_workflow_exists(tmp_path: Path) -> None:
    target = tmp_path / ".forgejo" / "workflows" / "codeveto.yml"
    target.parent.mkdir(parents=True)
    target.write_text("mine\n")

    def fetch(url: str) -> bytes:
        raise AssertionError("must not fetch")

    assert cli_init.run(_args("forgejo", tmp_path), fetch=fetch) == 2
    assert target.read_text() == "mine\n"


def test_forgejo_never_pins_a_yanked_release_or_file(tmp_path: Path) -> None:
    files = json.loads(_pypi(digests=(WHEEL, OTHER)))
    files["urls"][0]["yanked"] = True
    hashes = cli_init.pypi_wheel_hashes(fetch=lambda url: json.dumps(files).encode())
    assert hashes == [f"sha256:{OTHER}"]
    files["urls"][1]["yanked"] = True
    with pytest.raises(cli_init.InitError, match="no wheel"):
        cli_init.pypi_wheel_hashes(fetch=lambda url: json.dumps(files).encode())
    files["info"]["yanked"] = True
    with pytest.raises(cli_init.InitError, match="yanked"):
        cli_init.pypi_wheel_hashes(fetch=lambda url: json.dumps(files).encode())


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.org/pypi/codeveto/0.1.0/json",
        "https://pypi.org.evil.example/pypi/codeveto/0.1.0/json",
        "https://files.pythonhosted.org/x",
        "https://pypi.org:8443/pypi/codeveto/0.1.0/json",
    ],
)
def test_pypi_fetch_is_https_to_pypi_org_only(url: str) -> None:
    with pytest.raises(cli_init.InitError, match=r"pypi\.org"):
        cli_init._fetch_pypi(url)


def test_pypi_redirects_are_not_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import urllib.error

    class Opener:
        def __init__(self, final: str) -> None:
            self.final = final

        def open(self, request: object, timeout: float) -> object:
            final = self.final

            class Response(io.BytesIO):
                def geturl(self) -> str:
                    return final

            return Response(b"{}")

    handlers: list[object] = []

    def build_opener(*args: object) -> Opener:
        handlers.extend(args)
        return Opener("https://evil.example/json")

    monkeypatch.setattr(cli_init.urllib.request, "build_opener", build_opener)
    with pytest.raises(cli_init.InitError, match="another host"):
        cli_init._fetch_pypi(cli_init.PYPI_URL.format(version="0.1.0"))
    assert any(isinstance(h, cli_init._NoRedirect) for h in handlers)
    assert cli_init._NoRedirect().redirect_request() is None
    assert urllib.error.HTTPError  # a refused redirect surfaces as HTTPError: "PyPI has no"
