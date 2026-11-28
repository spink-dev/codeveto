"""The publish HTTP client, event reader and diff parser."""

from __future__ import annotations

from pathlib import Path

import pytest
from fakeforge import Reply, fake_forge
from publishdata import REPO, TOKEN, pr_event, write_json
from reportdata import OIDS

from codeveto.publish import PublishError
from codeveto.publish.diff import from_github_files, parse_hunks, parse_unified, placement
from codeveto.publish.event import read_event, strict_json
from codeveto.publish.http import Client, HttpError, validate_base_url

# --- base URLs ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://api.github.com",
        "https://git.example.org/forgejo/",
        "https://git.example.org:8443",
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://[::1]:3000",
    ],
)
def test_valid_base_urls(url: str) -> None:
    assert validate_base_url(url) == url.rstrip("/")


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://api.github.com",
        "ftp://example.org",
        "https://user:pw@example.org",
        "https://example.org/?q=1",
        "https://example.org/#x",
        "https://example.org/a/../b",
        "https://exa mple.org",
        "https://example.org:0",
        "https://example.org:99999",
        "https://example.org\\@evil",
        "https://example.org/\nx",
    ],
)
def test_invalid_base_urls(url: str) -> None:
    with pytest.raises(PublishError):
        validate_base_url(url)


def test_client_needs_a_token() -> None:
    with pytest.raises(PublishError, match="GITHUB_TOKEN"):
        Client("https://api.github.com", "")
    with pytest.raises(PublishError):
        Client("https://api.github.com", "a\nb")


# --- requests -------------------------------------------------------------------------


def test_redirects_are_not_followed_and_carry_no_token() -> None:
    with fake_forge() as forge:
        forge.route("GET", "/moved", Reply(302, {}, {"Location": f"{forge.url}/target"}))
        forge.json("GET", "/target", {"ok": True})
        client = Client(forge.url, TOKEN, sleep=lambda s: None)
        with pytest.raises(HttpError, match="returned HTTP 302") as info:
            client.json("GET", "/moved")
        assert info.value.status == 302
        assert TOKEN not in str(info.value)
        assert forge.calls_to("GET", "/target") == []


def test_rate_limit_reset_is_honoured_but_capped() -> None:
    sleeps: list[float] = []
    with fake_forge() as forge:
        forge.route(
            "GET",
            "/x",
            Reply(403, {}, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1005"}),
            Reply(403, {}, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "999999"}),
            Reply(200, [1]),
        )
        client = Client(forge.url, TOKEN, sleep=sleeps.append, clock=lambda: 1000.0)
        assert client.json("GET", "/x") == [1]
    assert sleeps == [6.0, 30.0]


def test_retries_are_bounded() -> None:
    sleeps: list[float] = []
    with fake_forge() as forge:
        forge.route("GET", "/x", Reply(503, {}))
        client = Client(forge.url, TOKEN, sleep=sleeps.append, retries=3)
        with pytest.raises(HttpError, match="HTTP 503"):
            client.json("GET", "/x")
        assert len(forge.calls) == 4
    assert sleeps == [1.0, 2.0, 4.0]


def test_plain_403_and_404_are_not_retried() -> None:
    with fake_forge() as forge:
        forge.route("GET", "/x", Reply(403, {"message": "forbidden"}))
        client = Client(forge.url, TOKEN, sleep=lambda s: None)
        with pytest.raises(HttpError) as info:
            client.json("GET", "/x")
        assert info.value.status == 403
        assert len(forge.calls) == 1


def test_connection_failure_message_has_no_url_or_token() -> None:
    with fake_forge() as forge:
        url = forge.url
    client = Client(url, TOKEN, sleep=lambda s: None, timeout=1, retries=1)
    with pytest.raises(HttpError, match="no response from the API") as info:
        client.json("GET", "/x")
    assert TOKEN not in str(info.value)
    assert url not in str(info.value)


def test_invalid_json_and_large_responses_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from codeveto.publish import http

    with fake_forge() as forge:
        forge.route("GET", "/nan", Reply(200, raw=b'{"a": NaN}'))
        forge.route("GET", "/big", Reply(200, raw=b"[" + b"1," * 100 + b"1]"))
        client = Client(forge.url, TOKEN)
        with pytest.raises(HttpError, match="invalid JSON"):
            client.json("GET", "/nan")
        monkeypatch.setattr(http, "MAX_RESPONSE_BYTES", 50)
        with pytest.raises(HttpError, match="too large"):
            client.json("GET", "/big")


def test_pagination_stops_at_a_short_page_and_reports_truncation() -> None:
    with fake_forge() as forge:
        forge.route("GET", "/items", lambda call: Reply(200, [call.query["page"]] * 2))
        client = Client(forge.url, TOKEN)
        items, complete = client.paginate("/items", per_page=2, max_pages=3)
        assert (items, complete) == (["1", "1", "2", "2", "3", "3"], False)
        forge.route("GET", "/short", lambda call: Reply(200, ["a"] if call.query["page"] else []))
        assert client.paginate("/short", per_page=2) == (["a"], True)


# --- events ---------------------------------------------------------------------------


def _env(tmp: Path, payload: object, name: str = "pull_request_target") -> dict[str, str]:
    return {
        "GITHUB_EVENT_NAME": name,
        "GITHUB_EVENT_PATH": str(write_json(tmp / "event.json", payload)),
        "GITHUB_REPOSITORY": REPO,
    }


def test_pull_request_event(tmp_path: Path) -> None:
    event = read_event(_env(tmp_path, pr_event(fork=True)), "github")
    assert (event.base, event.head, event.number, event.fork) == (
        OIDS["base"],
        OIDS["head"],
        7,
        True,
    )
    assert event.api_url == "https://api.github.com"
    assert event.ref == "refs/pull/7/head"
    forgejo = read_event(
        {**_env(tmp_path, pr_event()), "GITHUB_SERVER_URL": "https://git.example.org"}, "forgejo"
    )
    assert forgejo.api_url == "https://git.example.org/api/v1"
    assert forgejo.fork is False


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e["pull_request"]["head"].update(sha="ABC"),
        lambda e: e["pull_request"]["base"].update(sha=None),
        lambda e: e.update(number=True),
        lambda e: e.update(number="7; rm"),
        lambda e: e["pull_request"]["base"]["repo"].update(full_name="evil/demo"),
        lambda e: e["repository"].update(full_name="evil/demo"),
    ],
)
def test_bad_pull_request_events(tmp_path: Path, change: object) -> None:
    payload = pr_event()
    change(payload)  # type: ignore[operator]
    with pytest.raises(PublishError):
        read_event(_env(tmp_path, payload), "github")


def test_push_events(tmp_path: Path) -> None:
    base = {"repository": {"full_name": REPO, "default_branch": "main"}, "ref": "refs/heads/x"}
    event = read_event(
        _env(tmp_path, {**base, "before": OIDS["base"], "after": OIDS["head"]}, "push"), "github"
    )
    assert (event.base, event.head, event.comparison, event.deleted) == (
        OIDS["base"],
        OIDS["head"],
        "direct",
        False,
    )
    new = read_event(
        _env(tmp_path, {**base, "before": "0" * 40, "after": OIDS["head"]}, "push"), "github"
    )
    assert (new.base, new.comparison) == (None, "merge-base")
    gone = read_event(
        _env(
            tmp_path, {**base, "before": OIDS["base"], "after": "0" * 40, "deleted": True}, "push"
        ),
        "github",
    )
    assert gone.deleted


def test_event_payload_must_be_strict_json(tmp_path: Path) -> None:
    path = tmp_path / "event.json"
    path.write_text('{"repository": {}, "repository": {}}')
    env = {"GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": str(path), "GITHUB_REPOSITORY": REPO}
    with pytest.raises(PublishError, match="strict JSON"):
        read_event(env, "github")
    with pytest.raises(PublishError):
        strict_json(b'{"a": Infinity}', what="x")


def test_deeply_nested_event_payload_is_not_strict_json(tmp_path: Path) -> None:
    # Python 3.15's decoder returns a 100,000-deep list; every version must refuse it.
    path = tmp_path / "event.json"
    path.write_text('{"repository": ' + "[" * 100_000 + "]" * 100_000 + "}")
    env = {"GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": str(path), "GITHUB_REPOSITORY": REPO}
    with pytest.raises(PublishError, match="strict JSON"):
        read_event(env, "github")


# --- diffs ----------------------------------------------------------------------------


def test_parse_hunks_counts_lines() -> None:
    patch = (
        "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n@@ -10 +10,2 @@\n-x\n+y\n+z\n\\ No newline at end of file"
    )
    lines = parse_hunks(patch)
    assert lines.added == {2, 10, 11}
    assert lines.deleted == {2, 10}


def test_github_files_without_patch_are_unknown() -> None:
    files = from_github_files(
        [{"filename": "a.bin"}, {"filename": "b.txt", "patch": "@@ -0,0 +1 @@\n+x"}, 3]
    )
    assert files["a.bin"].known is False
    assert files["b.txt"].added == {1}
    finding = {"path": "a.bin", "line": 4, "side": "new"}
    assert placement(finding, files) == "summary"
    assert placement({**finding, "path": "b.txt", "line": 1}, files) == "inline"
    assert placement({**finding, "path": "b.txt", "line": 2}, files) is None
    assert placement({**finding, "path": "c.txt"}, files) is None
    assert placement({**finding, "path": "b.txt", "line": None}, files) == "summary"


def test_parse_unified_diff() -> None:
    diff = (
        "diff --git a/src/a.py b/src/a.py\n"
        "index 1..2 100644\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "--- not a header\n"
        "+++ not a header either\n"
        " keep\n"
        'diff --git "a/sp ace\\303\\251.txt" "b/sp ace\\303\\251.txt"\n'
        "new file mode 100644\n"
        "--- /dev/null\n"
        '+++ "b/sp ace\\303\\251.txt"\n'
        "@@ -0,0 +1 @@\n"
        "+new\n"
        "diff --git a/old.txt b/new.txt\n"
        "similarity index 90%\n"
        "rename from old.txt\n"
        "rename to new.txt\n"
        "--- a/old.txt\n"
        "+++ b/new.txt\n"
        "@@ -5 +5 @@\n"
        "-five\n"
        "+FIVE\n"
        "diff --git a/gone.txt b/gone.txt\n"
        "deleted file mode 100644\n"
        "--- a/gone.txt\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-bye\n"
        "diff --git a/img.png b/img.png\n"
        "Binary files a/img.png and b/img.png differ\n"
    )
    files = parse_unified(diff)
    assert set(files) == {"src/a.py", "sp aceé.txt", "new.txt", "gone.txt", "img.png"}
    assert files["src/a.py"].deleted == {1} and files["src/a.py"].added == {1}
    assert files["sp aceé.txt"].added == {1}
    assert files["new.txt"].added == {5} and files["new.txt"].deleted == {5}
    assert files["gone.txt"].deleted == {1}
    assert files["img.png"].known is False
