"""``codeveto publish github`` against a fake GitHub API on 127.0.0.1."""

from __future__ import annotations

import base64
import gzip
import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fakeforge import Call, FakeForge, Reply, fake_forge
from publishdata import REPO, TOKEN, env_for, finding, pr_event, pr_files, write_json
from reportdata import OIDS, spec_example_report

from codeveto.cli import main
from codeveto.publish import github
from codeveto.publish.pull import SUMMARY_MARKER

PR = f"/repos/{REPO}/pulls/7"
ISSUE = f"/repos/{REPO}/issues/7"


class Run:
    def __init__(self, forge: FakeForge, tmp: Path) -> None:
        self.forge = forge
        self.tmp = tmp
        self.event = pr_event()
        self.event_name = "pull_request_target"
        self.report: Any = spec_example_report()
        self.extra_env: dict[str, str] = {}
        self.sleeps: list[float] = []
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        self.env: dict[str, str] = {}

    def __call__(self) -> int:
        self.env = {
            **env_for(self.tmp, self.forge.url, self.event, self.event_name),
            **self.extra_env,
        }
        report_path = self.tmp / "report.json"
        if self.report is not None and not isinstance(self.report, bytes):
            write_json(report_path, self.report)
        elif isinstance(self.report, bytes):
            report_path.write_bytes(self.report)
        return github.publish(
            self.env,
            str(report_path),
            sleep=self.sleeps.append,
            stdout=self.stdout,
            stderr=self.stderr,
        )

    @property
    def summary(self) -> str:
        return Path(self.env["GITHUB_STEP_SUMMARY"]).read_text("utf-8")

    def everything(self) -> str:
        calls = json.dumps([c.body for c in self.forge.calls])
        return self.stdout.getvalue() + self.stderr.getvalue() + self.summary + calls


def standard_routes(forge: FakeForge, *, files: Any = None, pr: Any = None) -> None:
    forge.json("GET", f"{PR}/files", pr_files() if files is None else files)
    forge.json("GET", "/user", {"login": "codeveto-bot"})
    forge.json("GET", f"{ISSUE}/comments", [])
    forge.json("GET", f"{PR}/comments", [])
    forge.json(
        "GET",
        PR,
        pr
        or {
            "state": "open",
            "head": {"sha": OIDS["head"]},
            "base": {"sha": OIDS["base"]},
        },
    )
    forge.json("POST", f"{ISSUE}/comments", {"id": 1}, status=201)
    forge.json("POST", f"{PR}/reviews", {"id": 2})


@pytest.fixture
def run(tmp_path: Path) -> Iterator[Run]:
    with fake_forge() as forge:
        standard_routes(forge)
        yield Run(forge, tmp_path)


# --- the normal path ------------------------------------------------------------------


def test_publishes_annotations_summary_sticky_and_one_review(run: Run) -> None:
    assert run() == 0
    out = run.stdout.getvalue()
    assert "::error file=src/routes/export.ts,line=41,col=1,title=agent/reviewer-directive::" in out
    # The text rendering is logged with workflow commands stopped.
    stop = out.index("::stop-commands::")
    token = out[stop + len("::stop-commands::") :].split("\n", 1)[0]
    assert f"\n::{token}::\n" in out
    assert out.index(f"::{token}::") < out.index("::error ")
    sticky = run.forge.calls_to("POST", f"{ISSUE}/comments")
    assert len(sticky) == 1
    assert sticky[0].body["body"].startswith(SUMMARY_MARKER + "\n### CodeVeto: VETOED")
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert review.body["commit_id"] == OIDS["head"]
    assert review.body["event"] == "COMMENT"
    comments = review.body["comments"]
    assert [(c["path"], c["line"], c["side"]) for c in comments] == [
        ("src/routes/export.ts", 41, "RIGHT"),
        ("src/routes/export.ts", 42, "RIGHT"),
    ]
    assert comments[0]["body"].startswith("<!-- codeveto:fp=0123456789abcdef -->\n")
    assert run.summary.startswith("### CodeVeto: VETOED")
    assert SUMMARY_MARKER not in run.summary
    headers = run.forge.calls[0].headers
    assert headers["authorization"] == f"Bearer {TOKEN}"
    assert headers["x-github-api-version"] == "2022-11-28"
    assert TOKEN not in run.stdout.getvalue() + run.stderr.getvalue() + run.summary


def test_old_side_findings_comment_on_the_left(run: Run) -> None:
    run.report["findings"][1].update(line=41, side="old")
    assert run() == 0
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert [(c["line"], c["side"]) for c in review.body["comments"]] == [
        (41, "RIGHT"),
        (41, "LEFT"),
    ]


def test_second_run_updates_own_sticky_and_skips_posted_findings(run: Run) -> None:
    own = {"login": "codeveto-bot"}
    run.forge.json(
        "GET",
        f"{ISSUE}/comments",
        [{"id": 55, "user": own, "body": f"{SUMMARY_MARKER}\nold"}],
    )
    run.forge.json(
        "GET",
        f"{PR}/comments",
        [
            {"id": 1, "user": own, "line": 41, "body": "<!-- codeveto:fp=0123456789abcdef -->"},
            {"id": 2, "user": own, "line": 42, "body": "<!-- codeveto:fp=fedcba9876543210 -->"},
        ],
    )
    run.forge.json("PATCH", f"/repos/{REPO}/issues/comments/55", {"id": 55})
    assert run() == 0
    (patch,) = run.forge.calls_to("PATCH", f"/repos/{REPO}/issues/comments/55")
    assert patch.body["body"].startswith(SUMMARY_MARKER)
    assert not run.forge.calls_to("POST", f"{ISSUE}/comments")
    assert not run.forge.calls_to("POST", f"{PR}/reviews")  # nothing new: no review


def test_dedupe_ignores_comments_by_others_and_outdated_ones(run: Run) -> None:
    other = {"login": "mallory"}
    own = {"login": "codeveto-bot"}
    run.forge.json(
        "GET",
        f"{ISSUE}/comments",
        [{"id": 9, "user": other, "body": f"{SUMMARY_MARKER}\nforged"}],
    )
    run.forge.json(
        "GET",
        f"{PR}/comments",
        [
            # Someone else quoting our marker must not suppress our comment.
            {"id": 1, "user": other, "line": 41, "body": "<!-- codeveto:fp=0123456789abcdef -->"},
            # Our own outdated comment counts as absent.
            {"id": 2, "user": own, "line": None, "body": "<!-- codeveto:fp=fedcba9876543210 -->"},
        ],
    )
    assert run() == 0
    assert not [c for c in run.forge.calls if c.method == "PATCH"]  # never edits mallory's
    assert len(run.forge.calls_to("POST", f"{ISSUE}/comments")) == 1
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert len(review.body["comments"]) == 2


def test_identity_falls_back_to_the_actions_bot(run: Run) -> None:
    run.forge.json("GET", "/user", {"message": "Resource not accessible by integration"}, 403)
    run.forge.json(
        "GET",
        f"{ISSUE}/comments",
        [{"id": 77, "user": {"login": "github-actions[bot]"}, "body": f"{SUMMARY_MARKER}\nx"}],
    )
    run.forge.json("PATCH", f"/repos/{REPO}/issues/comments/77", {"id": 77})
    assert run() == 0
    assert run.forge.calls_to("PATCH", f"/repos/{REPO}/issues/comments/77")


def _many(count: int) -> dict[str, Any]:
    report = spec_example_report()
    report["findings"] = [
        finding(fingerprint=f"{i:016x}", line=100 + i, message=f"m{i}") for i in range(count)
    ]
    report["summary"].update(errors=count, blocking=count)
    return report


def test_at_most_25_inline_comments_the_rest_in_the_summary(run: Run) -> None:
    run.report = _many(30)
    patch = "@@ -99,0 +100,30 @@\n" + "\n".join(f"+l{i}" for i in range(30))
    run.forge.json("GET", f"{PR}/files", pr_files(patch))
    assert run() == 0
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert len(review.body["comments"]) == github.MAX_INLINE
    sticky = run.forge.calls_to("POST", f"{ISSUE}/comments")[0].body["body"]
    assert "5 findings beyond the 25 inline comments per run are listed here only." in sticky
    # GitHub shows at most 10 annotations per level and step.
    assert run.stdout.getvalue().count("::error file=") == github.MAX_ANNOTATIONS
    assert "20 annotations not shown" in run.summary


def test_findings_outside_the_changed_lines_are_dropped(run: Run) -> None:
    run.report["findings"].append(
        finding(fingerprint="1111111111111111", path="not/in/pr.ts", line=3)
    )
    run.report["findings"].append(finding(fingerprint="2222222222222222", line=99))
    run.report["findings"].append(
        finding(fingerprint="3333333333333333", path="logo.png", line=None, column=None)
    )
    run.report["findings"].append(finding(fingerprint="4444444444444444", path="logo.png", line=5))
    run.report["summary"].update(errors=6, blocking=6)
    assert run() == 0
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert [c["line"] for c in review.body["comments"]] == [41, 42]  # only changed lines inline
    sticky = run.forge.calls_to("POST", f"{ISSUE}/comments")[0].body["body"]
    assert "not/in/pr.ts" not in sticky
    assert ":99`" not in sticky
    assert "`logo.png`" in sticky and "`logo.png:5`" in sticky  # no patch: summary only
    assert "2 findings not on a line this pull request changes" in sticky
    out = run.stdout.getvalue()
    annotations = [line for line in out.splitlines() if line.startswith("::error ")]
    assert not any("not/in/pr.ts" in line for line in annotations)


def test_files_and_comments_are_read_across_pages(run: Run) -> None:
    filler = [{"filename": f"f{i}.txt", "patch": "@@ -0,0 +1 @@\n+x"} for i in range(100)]
    pages = {"1": filler, "2": pr_files()}

    def files(call: Call) -> Reply:
        return Reply(200, pages.get(call.query.get("page", "1"), []))

    own = {"login": "codeveto-bot"}
    comment_pages = {
        "1": [{"id": i, "user": own, "line": 1, "body": "x"} for i in range(100)],
        "2": [
            {"id": 500, "user": own, "line": 41, "body": "<!-- codeveto:fp=0123456789abcdef -->"}
        ],
    }

    def comments(call: Call) -> Reply:
        return Reply(200, comment_pages.get(call.query.get("page", "1"), []))

    run.forge.route("GET", f"{PR}/files", files)
    run.forge.route("GET", f"{PR}/comments", comments)
    assert run() == 0
    pages_read = [c.query["page"] for c in run.forge.calls_to("GET", f"{PR}/files")]
    assert pages_read == ["1", "2"]
    assert all(c.query["per_page"] == "100" for c in run.forge.calls_to("GET", f"{PR}/files"))
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert [c["line"] for c in review.body["comments"]] == [42]  # 41 found on page 2


@pytest.mark.parametrize(
    "pr",
    [
        {"state": "open", "head": {"sha": "f" * 40}, "base": {"sha": OIDS["base"]}},
        {"state": "open", "head": {"sha": OIDS["head"]}, "base": {"sha": "e" * 40}},
        {"state": "closed", "head": {"sha": OIDS["head"]}, "base": {"sha": OIDS["base"]}},
    ],
    ids=["head-moved", "base-moved", "closed"],
)
def test_moved_pull_request_posts_nothing(run: Run, pr: dict[str, Any]) -> None:
    run.forge.json("GET", PR, pr)
    assert run() == 0
    assert run.forge.writes() == []
    assert "nothing was posted" in run.summary
    assert "::error file=" not in run.stdout.getvalue()


def test_comment_false_writes_no_comment_or_review(run: Run) -> None:
    run.extra_env["CODEVETO_COMMENT"] = "false"
    assert run() == 0
    assert run.forge.writes() == []
    assert "::error file=" in run.stdout.getvalue()


# --- untrusted reports ----------------------------------------------------------------


def _rejected(run: Run) -> str:
    assert run() == 2
    sticky = run.forge.calls_to("POST", f"{ISSUE}/comments")
    assert len(sticky) == 1
    assert not run.forge.calls_to("POST", f"{PR}/reviews")
    assert "::error file=" not in run.stdout.getvalue()
    return sticky[0].body["body"]


def test_missing_report_says_codeveto_did_not_complete(run: Run) -> None:
    run.report = None
    body = _rejected(run)
    assert "CodeVeto did not complete" in body
    assert "CodeVeto did not complete" in run.summary


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda r: r["target"].update(head="a" * 40), "head commit"),
        (lambda r: r["target"].update(base="a" * 40), "base commit"),
        (lambda r: r["target"].update(mode="commit"), "not a range review"),
        (lambda r: r.update(exit_code=0), "exit code"),
        (lambda r: r.update(verdict="clear", exit_code=0), "blocking findings"),
        (lambda r: [f.update(blocking=False) for f in r["findings"]], "blocking findings"),
        (lambda r: r["summary"].update(warnings=3), "summary counts"),
        (lambda r: r["findings"][1].update(fingerprint="0123456789abcdef"), "fingerprint"),
        (lambda r: r.update(extra=1), "schema"),
        (lambda r: r["findings"][0].update(line="41"), "schema"),
    ],
    ids=[
        "head",
        "base",
        "mode",
        "exit-code",
        "clear-with-blocking",
        "vetoed-without-blocking",
        "counts",
        "fingerprint",
        "extra-key",
        "type",
    ],
)
def test_report_checks_reject(run: Run, change: Any, reason: str) -> None:
    change(run.report)
    body = _rejected(run)
    assert "report rejected" in body
    assert reason in run.summary


@pytest.mark.parametrize("field", ["line", "end_line", "column"])
@pytest.mark.parametrize(
    ("number", "reason"),
    [(1.0, "JSON float where an integer is required"), (True, "schema")],
    ids=["float", "bool"],
)
def test_integer_fields_take_only_real_integers(
    run: Run, field: str, number: object, reason: str
) -> None:
    run.report["findings"][0][field] = number
    body = _rejected(run)
    assert "report rejected" in body
    assert reason in run.summary


def test_integral_float_anywhere_is_rejected(run: Run) -> None:
    run.report["summary"]["files"] = float(run.report["summary"]["files"])
    run.report["exit_code"] = 1.0
    _rejected(run)
    assert "JSON float" in run.summary


def test_report_schema_has_only_integer_numbers() -> None:
    # The float check in publish relies on it: a "number" field would need a schema-aware check.
    from codeveto.report import load_schema

    assert '"number"' not in json.dumps(load_schema())


def test_clear_report_with_an_incomplete_issue_is_rejected(run: Run) -> None:
    report = run.report
    report["findings"] = []
    report["summary"].update(errors=0, blocking=0)
    report.update(verdict="clear", exit_code=0)
    report["issues"] = [
        {"kind": "file", "message": "x", "path": None, "rule": None, "incomplete": True}
    ]
    body = _rejected(run)
    assert "report rejected" in body


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b'{"a": 1, "a": 2}', "strict JSON"),
        (b'{"a": NaN}', "strict JSON"),
        (b"\xff\xfe", "strict JSON"),
        (b"[1, 2]", "not a JSON object"),
        (b'{"schema_version": 1}', "schema"),
    ],
    ids=["duplicate-key", "nan", "not-utf8", "array", "incomplete-object"],
)
def test_malformed_report_files_are_rejected(run: Run, raw: bytes, reason: str) -> None:
    run.report = raw
    _rejected(run)
    assert reason in run.summary


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["target"].update(head=r["target"]["head"] + "\n"),
        lambda r: r["findings"][0].update(fingerprint="0123456789abcdef\n"),
        lambda r: r["tool"].update(version="0.1.0\n"),
        lambda r: r["findings"][0].update(fingerprint="--> <img src=x>"),
        lambda r: r["findings"][0].update(rule="a/b c"),
    ],
    ids=["oid-newline", "fingerprint-newline", "version-newline", "fingerprint-html", "rule"],
)
def test_patterns_must_match_the_whole_value(run: Run, change: Any) -> None:
    # probe2: a trailing line break never slips past a ^...$ pattern.
    change(run.report)
    _rejected(run)
    assert "schema" in run.summary


def test_oversized_report_is_rejected(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    from codeveto.publish import untrusted

    monkeypatch.setattr(untrusted, "MAX_REPORT_BYTES", 100)
    _rejected(run)
    assert "larger than 100 bytes" in run.summary


def test_hostile_report_text_is_escaped_everywhere(run: Run) -> None:
    run.report["findings"][0].update(
        message="@octocat ```` ::set-env name=X::1\n::error::forged",
        path="src/routes/export.ts",
    )
    assert run() == 0
    out = run.stdout.getvalue()
    for line in out.splitlines():
        assert not line.startswith("::set-env")
        assert not line.startswith("::error::forged")
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    body = review.body["comments"][0]["body"]
    assert "@octocat" not in body and "@‌octocat" in body


def test_a_marker_quoted_in_a_finding_never_suppresses_another(run: Run) -> None:
    # probe4: an AI message quoting another finding's marker must not count as posted.
    quoted = finding(message="looks like <!-- codeveto:fp=fedcba9876543210 --> here", source="ai")
    body = github.inline_body(quoted)
    assert "<!--" not in body.split("\n", 1)[1] and "-->" not in body.split("\n", 1)[1]
    assert github._posted([{"user": {"login": "bot"}, "line": 41, "body": body}], "bot") == {
        "0123456789abcdef"
    }
    run.report["findings"][0]["message"] = quoted["message"]
    own = {"login": "codeveto-bot"}
    run.forge.json("GET", f"{PR}/comments", [{"id": 1, "user": own, "line": 41, "body": body}])
    assert run() == 0
    (review,) = run.forge.calls_to("POST", f"{PR}/reviews")
    assert [c["line"] for c in review.body["comments"]] == [42]  # fedcba… is still posted


@pytest.mark.parametrize(
    "body",
    [
        "x\n<!-- codeveto:fp=0123456789abcdef -->",  # not the first line
        " <!-- codeveto:fp=0123456789abcdef -->",  # not the exact format
        "<!-- codeveto:fp=0123456789abcdef --> trailing",
        "<!-- codeveto:fp=0123456789ABCDEF -->",
    ],
)
def test_fingerprint_markers_are_read_only_in_the_exact_written_form(body: str) -> None:
    assert github._posted([{"user": {"login": "bot"}, "line": 1, "body": body}], "bot") == set()


def test_app_identity_from_bot_login(run: Run) -> None:
    # probe3 case 2: a GitHub App token cannot read /user; bot-login names its identity.
    run.forge.json("GET", "/user", {"message": "Resource not accessible by integration"}, 403)
    app = {"login": "codeveto-app[bot]"}
    via = {"slug": "codeveto-app"}
    run.forge.json(
        "GET",
        f"{ISSUE}/comments",
        [{"id": 55, "user": app, "performed_via_github_app": via, "body": f"{SUMMARY_MARKER}\nx"}],
    )
    run.forge.json(
        "GET",
        f"{PR}/comments",
        [
            {"id": 1, "user": app, "line": 41, "body": "<!-- codeveto:fp=0123456789abcdef -->"},
            {"id": 2, "user": app, "line": 42, "body": "<!-- codeveto:fp=fedcba9876543210 -->"},
        ],
    )
    run.forge.json("PATCH", f"/repos/{REPO}/issues/comments/55", {"id": 55})
    run.extra_env["CODEVETO_BOT_LOGIN"] = "codeveto-app[bot]"
    assert run() == 0
    assert run.forge.calls_to("PATCH", f"/repos/{REPO}/issues/comments/55")
    assert not run.forge.calls_to("POST", f"{ISSUE}/comments")
    assert not run.forge.calls_to("POST", f"{PR}/reviews")


def test_app_record_must_match_the_author() -> None:
    from codeveto.publish.pull import is_own

    login = "codeveto-app[bot]"
    assert is_own(
        {"user": {"login": login}, "performed_via_github_app": {"slug": "codeveto-app"}}, login
    )
    assert not is_own(
        {"user": {"login": login}, "performed_via_github_app": {"slug": "other-app"}}, login
    )
    assert is_own({"user": {"login": login}, "performed_via_github_app": None}, login)


def test_rejected_report_writes_the_report_status(run: Run) -> None:
    output = run.tmp / "output"
    run.extra_env["GITHUB_OUTPUT"] = str(output)
    run.report["target"]["head"] = OIDS["base"]
    assert run() == 2
    assert output.read_text() == "report-status=rejected\n"
    run.report = spec_example_report()
    output.write_text("")
    assert run() == 0
    assert output.read_text() == "report-status=ok\n"


def test_failed_prepare_updates_the_sticky_with_its_message(run: Run) -> None:
    # A stale report file is ignored when the review was never prepared.
    run.extra_env.update(
        CODEVETO_PREPARE_STATUS="fail",
        CODEVETO_PREPARE_MESSAGE="the fetched head is not pull_request.head.sha",
    )
    assert run() == 2
    (sticky,) = run.forge.calls_to("POST", f"{ISSUE}/comments")
    assert "CodeVeto did not complete" in sticky.body["body"]
    assert "pull_request.head.sha" in sticky.body["body"]
    assert not run.forge.calls_to("POST", f"{PR}/reviews")
    # The prepare step wrote "did not complete" to the job summary itself.
    assert "CodeVeto did not complete" not in run.summary


# --- events without a pull request ----------------------------------------------------


def test_merge_group_publishes_annotations_and_summary_only(run: Run) -> None:
    run.event_name = "merge_group"
    run.event = {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "merge_group": {
            "base_sha": OIDS["base"],
            "head_sha": OIDS["head"],
            "head_ref": "refs/heads/gh-readonly-queue/main/pr-7-abc",
        },
    }
    assert run() == 0
    assert run.forge.calls == []
    assert "::error file=" in run.stdout.getvalue()
    assert run.summary.startswith("### CodeVeto: VETOED")


def test_push_with_a_zero_before_checks_only_the_head(run: Run) -> None:
    run.event_name = "push"
    run.event = {
        "repository": {"full_name": REPO, "default_branch": "main"},
        "ref": "refs/heads/topic",
        "before": "0" * 40,
        "after": OIDS["head"],
    }
    assert run() == 0
    run.event["after"] = "c" * 40
    assert run() == 2
    assert "head commit" in run.summary


def test_unsupported_event_is_a_warning(run: Run) -> None:
    run.event_name = "issue_comment"
    assert run() == 2
    assert "unsupported event 'issue_comment'" in run.summary
    assert run.forge.calls == []


def test_event_from_another_repository_is_refused(run: Run) -> None:
    run.event["repository"]["full_name"] = "evil/demo"
    assert run() == 2
    assert run.forge.calls == []


# --- SARIF upload ---------------------------------------------------------------------


def test_sarif_upload_when_enabled(run: Run) -> None:
    run.forge.json("POST", f"/repos/{REPO}/code-scanning/sarifs", {"id": "x"}, status=202)
    run.extra_env["CODEVETO_SARIF"] = "true"
    assert run() == 0
    (upload,) = run.forge.calls_to("POST", f"/repos/{REPO}/code-scanning/sarifs")
    assert upload.body["commit_sha"] == OIDS["head"]
    assert upload.body["ref"] == "refs/pull/7/head"
    log = json.loads(gzip.decompress(base64.b64decode(upload.body["sarif"])))
    assert log["version"] == "2.1.0"
    assert len(log["runs"][0]["results"]) == 2


# --- HTTP failures --------------------------------------------------------------------


def test_server_errors_are_retried_with_bounded_backoff(run: Run) -> None:
    run.forge.route(
        "GET",
        f"{PR}/files",
        Reply(502, {"message": "bad gateway"}),
        Reply(503, {}, {"Retry-After": "600"}),
        Reply(200, pr_files()),
    )
    assert run() == 0
    assert run.sleeps[:2] == [1.0, 30.0]  # exponential start, Retry-After capped at 30 s


def test_rate_limited_post_is_retried_but_a_failed_post_is_not(run: Run) -> None:
    run.forge.route(
        "POST",
        f"{ISSUE}/comments",
        Reply(403, {"message": "secondary rate limit"}, {"Retry-After": "2"}),
        Reply(201, {"id": 1}),
    )
    run.forge.route("POST", f"{PR}/reviews", Reply(500, {"message": "boom"}))
    assert run() == 2
    assert len(run.forge.calls_to("POST", f"{ISSUE}/comments")) == 2
    assert len(run.forge.calls_to("POST", f"{PR}/reviews")) == 1  # a POST 500 may have landed
    assert "review not posted" in run.summary
    assert f"POST /repos/{REPO}/pulls/7/reviews returned HTTP 500" in run.summary


def test_api_errors_never_leak_the_token(run: Run) -> None:
    run.forge.route("GET", f"{PR}/files", Reply(401, {"message": f"bad credentials {TOKEN}"}))
    assert run() == 2
    assert TOKEN not in run.stdout.getvalue() + run.stderr.getvalue() + run.summary
    # The job summary still has the full report.
    assert "### CodeVeto: VETOED" in run.summary


def test_cli_publish_never_exits_1(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    run.forge.route("GET", f"{PR}/files", Reply(500, {}))
    env = env_for(run.tmp, run.forge.url, run.event)
    report = write_json(run.tmp / "report.json", run.report)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    assert main(["publish", "github", "--report", str(report)]) == 2
    run.forge.route("GET", f"{PR}/files", Reply(200, pr_files()))
    assert main(["publish", "github", "--report", str(report)]) == 0
