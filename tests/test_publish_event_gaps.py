"""Untrusted publishing inputs the publish tests leave out: event payloads,
forge API answers and pull request diffs.

Each malformed input must be refused with a :class:`PublishError` (or read
conservatively, such as a file with no known lines), never used as if valid.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakeforge import Reply, fake_forge
from publishdata import REPO, TOKEN, pr_event, write_json
from reportdata import OIDS

from codeveto.publish import PublishError, pull
from codeveto.publish.diff import from_github_files, parse_hunks, parse_unified
from codeveto.publish.event import read_event
from codeveto.publish.http import Client, HttpError


def _env(tmp: Path, payload: object, name: str = "pull_request_target") -> dict[str, str]:
    return {
        "GITHUB_EVENT_NAME": name,
        "GITHUB_EVENT_PATH": str(write_json(tmp / "event.json", payload)),
        "GITHUB_REPOSITORY": REPO,
    }


# --- events ---------------------------------------------------------------------------


def test_event_path_is_required_and_must_be_readable(tmp_path: Path) -> None:
    env = _env(tmp_path, pr_event())
    with pytest.raises(PublishError, match="no GITHUB_EVENT_PATH"):
        read_event({**env, "GITHUB_EVENT_PATH": ""}, "github")
    with pytest.raises(PublishError, match="cannot read the event payload"):
        read_event({**env, "GITHUB_EVENT_PATH": str(tmp_path / "absent.json")}, "github")
    with pytest.raises(PublishError, match="cannot read the event payload"):
        read_event({**env, "GITHUB_EVENT_PATH": str(tmp_path)}, "github")


@pytest.mark.parametrize("payload", [[], "event", 7, None])
def test_event_payload_must_be_an_object(tmp_path: Path, payload: object) -> None:
    with pytest.raises(PublishError, match="not an object"):
        read_event(_env(tmp_path, payload), "github")


@pytest.mark.parametrize(
    "repo", ["octo", "octo/demo/x", "../demo", "octo/..", "octo/.", "oc to/demo", ""]
)
def test_repository_names_are_validated(tmp_path: Path, repo: str) -> None:
    env = {**_env(tmp_path, pr_event()), "GITHUB_REPOSITORY": repo}
    with pytest.raises(PublishError, match="GITHUB_REPOSITORY"):
        read_event(env, "github")


def test_repository_comparison_ignores_case_only(tmp_path: Path) -> None:
    payload = pr_event()
    payload["repository"]["full_name"] = REPO.upper()
    assert read_event(_env(tmp_path, payload), "github").repo == REPO
    payload["repository"] = "octo/demo"  # not an object: no full name
    with pytest.raises(PublishError, match="not GITHUB_REPOSITORY"):
        read_event(_env(tmp_path, payload), "github")


@pytest.mark.parametrize("ref", [None, "", "heads/x", 5])
def test_push_event_needs_a_full_ref(tmp_path: Path, ref: object) -> None:
    payload = {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "ref": ref,
        "before": OIDS["base"],
        "after": OIDS["head"],
    }
    with pytest.raises(PublishError, match="no ref"):
        read_event(_env(tmp_path, payload, "push"), "github")


def test_event_owner_and_name(tmp_path: Path) -> None:
    event = read_event(_env(tmp_path, pr_event()), "github")
    assert (event.owner, event.name_only) == tuple(REPO.split("/"))
    payload = pr_event()
    payload["repository"]["default_branch"] = ""
    assert read_event(_env(tmp_path, payload), "github").default_branch is None


# --- forge answers ----------------------------------------------------------------------


def test_api_paths_must_be_absolute() -> None:
    client = Client("https://api.github.com", TOKEN)
    with pytest.raises(PublishError, match="start with /"):
        client.json("GET", "repos/x")


def test_pagination_refuses_a_page_that_is_not_a_list() -> None:
    with fake_forge() as forge:
        forge.route("GET", "/items", Reply(200, {"items": []}))
        client = Client(forge.url, TOKEN)
        with pytest.raises(HttpError, match="did not return a list"):
            client.paginate("/items")


def test_empty_body_reads_as_null() -> None:
    with fake_forge() as forge:
        forge.route("GET", "/empty", Reply(200, raw=b"  \n"))
        assert Client(forge.url, TOKEN).json("GET", "/empty") is None


def test_pull_request_that_cannot_be_read_counts_as_an_error(tmp_path: Path) -> None:
    event = read_event(_env(tmp_path, pr_event()), "github")
    with fake_forge() as forge:
        forge.route("GET", f"/repos/{REPO}/pulls/7", Reply(200, ["not", "an", "object"]))
        with pytest.raises(HttpError, match="could not be read"):
            pull.moved(Client(forge.url, TOKEN), event)


def test_author_of_malformed_items_is_unknown() -> None:
    for item in (None, [], {"user": None}, {"user": {"login": 5}}, {"user": "octocat"}):
        assert pull.author(item) is None
    assert pull.author({"user": {"login": "octocat"}}) == "octocat"


# --- diffs ----------------------------------------------------------------------------


def test_hunk_reader_skips_no_newline_markers_inside_a_hunk() -> None:
    patch = "@@ -1,2 +1,2 @@\n-a\n\\ No newline at end of file\n+b\n c\n"
    lines = parse_hunks(patch, "x")
    assert (lines.deleted, lines.added) == ({1}, {1})


def test_github_entries_that_are_not_files_are_skipped() -> None:
    files = from_github_files(
        [
            "not an entry",
            {"filename": ""},
            {"filename": 5, "patch": "@@ -1 +1 @@\n-a\n+b"},
            {"filename": "ok.txt", "patch": "@@ -1 +1 @@\n-a\n+b"},
            {"filename": "big.bin", "patch": None},
        ]
    )
    assert set(files) == {"ok.txt", "big.bin"}
    assert files["big.bin"].known is False


def test_quoted_paths_with_escapes() -> None:
    diff = (
        'diff --git "a/q\\"x\\101\\q.txt" "b/q\\"x\\101\\q.txt"\n'
        '--- "a/q\\"x\\101\\q.txt"\n'
        '+++ "b/q\\"x\\101\\q.txt"\n'
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
    )
    files = parse_unified(diff)
    assert set(files) == {'q"xAq.txt'}
    assert files['q"xAq.txt'].added == {1}


def test_unparsable_header_still_reads_the_file_from_its_patch_lines() -> None:
    diff = (
        "diff --git a/one b/two three\n"  # not a rename header Git would write
        "--- a/one\n"
        "+++ b/one\n"
        "@@ -1 +1 @@\n"
        "-a\n"
        "+b\n"
        "diff --git a/x\n"  # no path at all, and no patch lines
        "Binary files differ\n"
    )
    files = parse_unified(diff)
    assert set(files) == {"one"}
    assert files["one"].added == {1}
