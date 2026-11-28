"""The MCP server: protocol conformance, launch binding, tools, and a real stdio session."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from gitrepo import GitRepo

from codeveto.git import GitError
from codeveto.integrations import mcp
from codeveto.integrations.mcp import Binding, ReviewOutcome, Server

CONFLICT = "<<<<<<< HEAD\na = 1\n=======\na = 2\n>>>>>>> other\n"
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "tests", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}
REPORT: dict[str, Any] = {
    "verdict": "vetoed",
    "exit_code": 1,
    "findings": [
        {
            "path": "notes.txt",
            "line": 1,
            "side": "new",
            "rule": "hygiene/conflict-marker",
            "severity": "error",
            "message": "Conflict marker",
        }
    ],
    "issues": [],
    "coverage": [],
}


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A private user-config home for every review (child processes inherit it)."""
    home = tmp_path / "user-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("APPDATA", str(home / "AppData"))
    monkeypatch.setenv("CODEVETO_DETERMINISTIC", "1")
    monkeypatch.delenv("CODEVETO_DEBUG", raising=False)


def _binding(**overrides: Any) -> Binding:
    values: dict[str, Any] = {
        "repo": "/nowhere",
        "mode": "worktree",
        "anchor": "a" * 40,
        "anchor_source": "explicit",
    }
    values.update(overrides)
    return Binding(**values)


class FakeReview:
    def __init__(self, outcome: ReviewOutcome | None = None) -> None:
        self.calls: list[Binding] = []
        self.outcome = outcome or ReviewOutcome(REPORT, 1)

    def __call__(self, binding: Binding) -> ReviewOutcome:
        self.calls.append(binding)
        return self.outcome


def _line(message: Any) -> bytes:
    return json.dumps(message).encode()


def _rpc(method: str, params: Any = None, ident: Any = 1) -> dict[str, Any]:
    request: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        request["params"] = params
    if ident is not None:
        request["id"] = ident
    return request


def _init(version: str = "2025-11-25") -> dict[str, Any]:
    params = {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t"}}
    return _rpc("initialize", params, 0)


def _ready(version: str = "2025-11-25", **kwargs: Any) -> tuple[Server, FakeReview]:
    review = kwargs.pop("review", None) or FakeReview()
    server = Server(_binding(**kwargs), review=review)
    assert "result" in server.handle(_line(_init(version)))
    assert server.handle(_line(_rpc("notifications/initialized", ident=None))) is None
    return server, review


def _call(server: Server, name: str, arguments: Any = None, ident: Any = 5) -> dict[str, Any]:
    params: dict[str, Any] = {"name": name}
    if arguments is not None:
        params["arguments"] = arguments
    return server.handle(_line(_rpc("tools/call", params, ident)))


def _code(response: dict[str, Any]) -> int:
    return response["error"]["code"]


# --- handshake and version negotiation --------------------------------------------------


@pytest.mark.parametrize("version", ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"])
def test_initialize_echoes_a_supported_legacy_version(version: str) -> None:
    server = Server(_binding(), review=FakeReview())
    result = server.handle(_line(_init(version)))["result"]
    assert result["protocolVersion"] == version
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"]["name"] == "codeveto"
    assert "a" * 40 in result["instructions"]
    assert ("title" in result["serverInfo"]) == (version >= "2025-06-18")
    assert "resultType" not in result


@pytest.mark.parametrize("requested", ["1999-01-01", "2026-07-28", "latest"])
def test_initialize_with_an_unknown_version_offers_the_newest_legacy_one(requested: str) -> None:
    server = Server(_binding(), review=FakeReview())
    assert server.handle(_line(_init(requested)))["result"]["protocolVersion"] == "2025-11-25"


def test_initialize_needs_a_version_and_happens_once() -> None:
    server = Server(_binding(), review=FakeReview())
    assert _code(server.handle(_line(_rpc("initialize", {"capabilities": {}})))) == -32602
    assert _code(server.handle(_line(_rpc("initialize", {"protocolVersion": 7})))) == -32602
    assert "result" in server.handle(_line(_init()))
    assert _code(server.handle(_line(_init()))) == -32600


def test_only_ping_before_initialize() -> None:
    server = Server(_binding(), review=FakeReview())
    assert server.handle(_line(_rpc("ping", {}, 1))) == {"jsonrpc": "2.0", "id": 1, "result": {}}
    for method in ("tools/list", "tools/call"):
        response = server.handle(_line(_rpc(method, {}, 2)))
        assert _code(response) == -32600
        assert "2026-07-28" in response["error"]["message"]


# --- tools/list --------------------------------------------------------------------------


def test_tools_list_names_schemas_and_annotations() -> None:
    server, _ = _ready()
    tools = server.handle(_line(_rpc("tools/list", {}, 2)))["result"]["tools"]
    assert [t["name"] for t in tools] == ["review", "get_ai_packets", "submit_ai_review"]
    for tool in tools[:2]:
        assert tool["inputSchema"] == {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        }
    assert tools[2]["inputSchema"]["required"] == ["responses"]
    assert tools[2]["inputSchema"]["additionalProperties"] is False
    assert all(t["annotations"]["readOnlyHint"] for t in tools)
    assert all(t["annotations"]["openWorldHint"] is False for t in tools)
    assert "repository data" in tools[0]["description"]


def test_tools_list_drops_fields_older_revisions_do_not_know() -> None:
    server, _ = _ready("2024-11-05")
    tools = server.handle(_line(_rpc("tools/list", None, 2)))["result"]["tools"]
    assert all("annotations" not in t and "title" not in t for t in tools)
    server, _ = _ready("2025-03-26")
    tools = server.handle(_line(_rpc("tools/list", {}, 2)))["result"]["tools"]
    assert all("annotations" in t and "title" not in t for t in tools)


def test_tools_list_rejects_a_cursor() -> None:
    server, _ = _ready()
    assert _code(server.handle(_line(_rpc("tools/list", {"cursor": "x"}, 2)))) == -32602


# --- tools/call -------------------------------------------------------------------------


def test_review_returns_agent_text_and_the_report() -> None:
    server, review = _ready()
    result = _call(server, "review", {})["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    assert text.splitlines()[0].startswith("codeveto review: worktree mode, anchor " + "a" * 40)
    assert "notes.txt:1 hygiene/conflict-marker error Conflict marker" in text
    assert text.endswith("verdict vetoed exit 1\n")
    assert result["structuredContent"] == REPORT
    assert len(review.calls) == 1


def test_review_without_structured_content_before_2025_06_18() -> None:
    server, _ = _ready("2025-03-26")
    result = _call(server, "review")["result"]
    assert "structuredContent" not in result
    assert json.loads(result["content"][1]["text"]) == REPORT


def test_review_sanitizes_repository_text_and_shows_anchor_notes() -> None:
    hostile = dict(REPORT, findings=[dict(REPORT["findings"][0], path="a\x1b[2J\nb.txt")])
    server, _ = _ready(
        review=FakeReview(ReviewOutcome(hostile, 1)), anchor_notes=("anchored at HEAD",)
    )
    text = _call(server, "review")["result"]["content"][0]["text"]
    assert "\x1b" not in text and "a\\x1b[2J\\nb.txt:1" in text
    assert "\nnote: anchored at HEAD\n" in text


def test_review_without_a_report_is_a_tool_error() -> None:
    server, _ = _ready(review=FakeReview(ReviewOutcome(None, 2, "git error: \x1b[31mboom")))
    result = _call(server, "review")["result"]
    assert result["isError"] is True
    assert "exit 2" in result["content"][0]["text"]
    assert "\x1b" not in result["content"][0]["text"]


@pytest.mark.parametrize(
    "arguments",
    [
        {"repo": "/other"},
        {"anchor": "b" * 40},
        {"base": "HEAD~5"},
        {"head": "main"},
        {"config": "../evil.toml"},
        {"no_repo_config": True},
        {"ai": "claude", "ai_model": "x", "ai_base_url": "http://evil.invalid"},
        {"fail_on": "never"},
        {"format": "json", "output": "x.json"},
    ],
)
def test_review_arguments_cannot_change_the_binding(arguments: dict[str, Any]) -> None:
    server, review = _ready()
    result = _call(server, "review", arguments)["result"]
    assert result["isError"] is True
    assert "takes no arguments" in result["content"][0]["text"]
    assert "fixed when the server started" in result["content"][0]["text"]
    assert review.calls == []


def test_unknown_tool_and_malformed_calls_are_protocol_errors() -> None:
    server, review = _ready()
    assert _code(_call(server, "mutate", {})) == -32602
    assert "Unknown tool: mutate" in _call(server, "mutate")["error"]["message"]
    assert _code(server.handle(_line(_rpc("tools/call", {}, 6)))) == -32602
    assert _code(server.handle(_line(_rpc("tools/call", {"name": 3}, 6)))) == -32602
    assert _code(_call(server, "review", ["repo"])) == -32602
    assert _code(_call(server, "review", "x")) == -32602
    assert review.calls == []


def test_null_arguments_mean_none() -> None:
    server, review = _ready()
    params = {"name": "review", "arguments": None}
    assert server.handle(_line(_rpc("tools/call", params, 7)))["result"]["isError"] is False
    assert len(review.calls) == 1


def test_a_handler_failure_is_an_internal_error_and_the_server_goes_on() -> None:
    def broken(binding: Binding) -> ReviewOutcome:
        raise RuntimeError("bug")

    server, _ = _ready(review=broken)
    assert _code(_call(server, "review")) == -32603
    assert server.handle(_line(_rpc("ping", {}, 9)))["result"] == {}


def test_an_oversized_tool_result_becomes_a_tool_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp, "MAX_RESPONSE", 2000)
    big = dict(REPORT, issues=[{"message": "x" * 5000, "incomplete": True}])
    server, _ = _ready(review=FakeReview(ReviewOutcome(big, 2)))
    result = _call(server, "review")["result"]
    assert result["isError"] is True
    assert "size limit" in result["content"][0]["text"]


# --- AI tools ---------------------------------------------------------------------------


@pytest.fixture
def no_harness(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever this build contains, make ``codeveto.ai.harness`` unimportable."""
    monkeypatch.setitem(sys.modules, "codeveto.ai.harness", None)


@pytest.mark.usefixtures("no_harness")
@pytest.mark.parametrize(
    ("name", "arguments"),
    [("get_ai_packets", {}), ("submit_ai_review", {"responses": {"run_id": "r", "responses": []}})],
)
def test_ai_tools_report_an_unavailable_ai_layer(name: str, arguments: dict[str, Any]) -> None:
    server, _ = _ready()
    result = _call(server, name, arguments)["result"]
    assert result["isError"] is True
    assert result["content"] == [{"type": "text", "text": "AI layer not available in this build"}]


@pytest.fixture
def fake_harness(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    module = types.ModuleType("codeveto.ai.harness")

    def build_packets(repo: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(("build", {"repo": repo, **kwargs}))
        return {"protocol": 1, "run_id": "r1", "packets": [{"packet_id": "p1"}]}

    def verify_responses(repo: str, responses: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(("verify", {"repo": repo, "responses": responses, **kwargs}))
        return REPORT

    module.build_packets = build_packets  # type: ignore[attr-defined]
    module.verify_responses = verify_responses  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "codeveto.ai.harness", module)
    return calls


def test_ai_tools_call_the_harness_with_the_bound_revision(
    fake_harness: list[tuple[str, dict[str, Any]]],
) -> None:
    server, _ = _ready(mode="range", base="b" * 40, head="HEAD", comparison="direct")
    packets = _call(server, "get_ai_packets", {})["result"]
    assert packets["isError"] is False
    assert json.loads(packets["content"][0]["text"])["run_id"] == "r1"
    assert packets["structuredContent"]["packets"] == [{"packet_id": "p1"}]
    responses = {"run_id": "r1", "responses": [{"packet_id": "p1", "findings": []}]}
    verified = _call(server, "submit_ai_review", {"responses": responses})["result"]
    assert verified["isError"] is False
    assert verified["content"][0]["text"].endswith("verdict vetoed exit 1\n")
    revision = {
        "repo": "/nowhere",
        "base": "b" * 40,
        "head": "HEAD",
        "comparison": "direct",
        "anchor": "a" * 40,
    }
    assert fake_harness == [("build", revision), ("verify", {**revision, "responses": responses})]


@pytest.mark.parametrize(
    "revision",
    [
        {"mode": "range", "base": "b" * 40, "head": "HEAD", "comparison": "direct"},
        {"mode": "commit", "commit": "c" * 40},
        {"mode": "staged"},
        {"mode": "worktree"},
    ],
)
def test_the_adapter_matches_the_real_harness_signatures(revision: dict[str, Any]) -> None:
    import inspect

    from codeveto.ai import harness
    from codeveto.integrations import mcp_ai

    bound = {"repo": "/nowhere", "anchor": "a" * 40, **revision}
    kwargs = mcp_ai._harness_kwargs(bound)
    inspect.signature(harness.build_packets).bind(bound["repo"], **kwargs)
    inspect.signature(harness.verify_responses).bind(bound["repo"], {}, **kwargs)
    assert kwargs.get("staged", False) is (revision["mode"] == "staged")


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"responses": []},
        {"responses": "x"},
        {"responses": {}, "repo": "/other"},
        {"responses": {}, "anchor": "b" * 40},
    ],
)
def test_submit_ai_review_validates_its_arguments(
    fake_harness: list[tuple[str, dict[str, Any]]], arguments: dict[str, Any]
) -> None:
    server, _ = _ready()
    assert _call(server, "submit_ai_review", arguments)["result"]["isError"] is True
    assert fake_harness == []


def test_submit_ai_review_caps_the_responses_document(
    fake_harness: list[tuple[str, dict[str, Any]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp, "MAX_RESPONSES", 100)
    server, _ = _ready()
    result = _call(server, "submit_ai_review", {"responses": {"pad": "x" * 200}})["result"]
    assert result["isError"] is True
    assert fake_harness == []


# --- JSON-RPC conformance ---------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b"not json",
        b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"x"}',
        b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
        b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":Infinity}}',
        b'{"jsonrpc":"2.0","id":1,"method":"\xff"}',
        b"[" * 100_000,
        b"[" * 100_000 + b"]" * 100_000,  # parses on Python 3.15 without the limit
    ],
)
def test_malformed_json_is_a_parse_error(raw: bytes) -> None:
    server, _ = _ready()
    response = server.handle(raw)
    assert response == {"jsonrpc": "2.0", "id": None, "error": response["error"]}
    assert _code(response) == -32700


@pytest.mark.parametrize(
    "message",
    [
        1,
        "ping",
        None,
        {"id": 1, "method": "ping"},
        {"jsonrpc": "1.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": True, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
        {"jsonrpc": "2.0", "id": None, "method": "ping"},
        {"jsonrpc": "2.0", "id": {}, "method": "ping"},
    ],
)
def test_invalid_requests(message: Any) -> None:
    server, _ = _ready()
    response = server.handle(_line(message))
    assert (response["id"], _code(response)) == (None, -32600)


def test_requests_with_bad_method_or_params() -> None:
    server, _ = _ready()
    assert _code(server.handle(_line({"jsonrpc": "2.0", "id": 1, "method": 5}))) == -32600
    assert _code(server.handle(_line(_rpc("ping", [1], 2)))) == -32602
    assert _code(server.handle(_line(_rpc("resources/list", {}, 3)))) == -32601
    assert server.handle(_line(_rpc("tools/list", None, "x")))["id"] == "x"


def test_notifications_and_stray_responses_get_no_reply() -> None:
    server, review = _ready()
    assert server.handle(_line(_rpc("notifications/cancelled", {"requestId": 1}, None))) is None
    assert server.handle(_line(_rpc("tools/call", {"name": "review"}, None))) is None
    assert server.handle(_line({"jsonrpc": "2.0", "id": 4, "result": {}})) is None
    assert review.calls == []


def test_batches_only_under_2025_03_26() -> None:
    server, _ = _ready()
    batch = [_rpc("ping", {}, 1), _rpc("ping", {}, 2)]
    assert _code(server.handle(_line(batch))) == -32600
    server, _ = _ready("2025-03-26")
    replies = server.handle(_line([*batch, _rpc("notifications/initialized", ident=None)]))
    assert [r["id"] for r in replies] == [1, 2]
    assert _code(server.handle(_line([]))) == -32600
    assert _code(server.handle(_line([_rpc("ping", {}, n) for n in range(17)]))) == -32600
    assert server.handle(_line([_rpc("notifications/initialized", ident=None)])) is None


# --- modern (2026-07-28) per-request metadata -------------------------------------------


def test_server_discover_and_stateless_calls() -> None:
    server = Server(_binding(), review=FakeReview())
    result = server.handle(_line(_rpc("server/discover", {"_meta": META}, "d")))["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"][0] == "2026-07-28"
    assert "2025-11-25" in result["supportedVersions"]
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "codeveto"
    tools = server.handle(_line(_rpc("tools/list", {"_meta": META}, 2)))["result"]
    assert tools["resultType"] == "complete" and len(tools["tools"]) == 3
    params = {"name": "review", "arguments": {}, "_meta": META}
    result = server.handle(_line(_rpc("tools/call", params, 3)))["result"]
    assert result["resultType"] == "complete" and result["structuredContent"] == REPORT
    assert server.legacy_version is None


def test_modern_errors() -> None:
    server = Server(_binding(), review=FakeReview())
    wrong = dict(META, **{"io.modelcontextprotocol/protocolVersion": "1900-01-01"})
    response = server.handle(_line(_rpc("tools/list", {"_meta": wrong}, 1)))
    assert _code(response) == -32022
    assert response["error"]["data"] == {
        "supported": list(mcp.SUPPORTED_VERSIONS),
        "requested": "1900-01-01",
    }
    legacy = dict(META, **{"io.modelcontextprotocol/protocolVersion": "2025-11-25"})
    assert _code(server.handle(_line(_rpc("tools/list", {"_meta": legacy}, 2)))) == -32022
    caps = {k: v for k, v in META.items() if not k.endswith("clientCapabilities")}
    assert _code(server.handle(_line(_rpc("tools/list", {"_meta": caps}, 3)))) == -32602
    assert _code(server.handle(_line(_rpc("server/discover", {}, 4)))) == -32602
    assert _code(server.handle(_line(_rpc("initialize", {"_meta": META}, 5)))) == -32601
    bad = dict(META, **{"io.modelcontextprotocol/protocolVersion": 2026})
    assert _code(server.handle(_line(_rpc("ping", {"_meta": bad}, 6)))) == -32602


# --- the stdio loop ---------------------------------------------------------------------


def _serve(server: Server, data: bytes) -> list[dict[str, Any]]:
    out = io.BytesIO()
    assert mcp.serve_streams(server, io.BytesIO(data), out) == 0
    lines = out.getvalue().split(b"\n")
    assert lines[-1] == b""
    return [json.loads(line) for line in lines[:-1]]


def test_oversized_input_is_discarded_and_the_server_goes_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mcp, "MAX_LINE", 1000)
    server, _ = _ready()
    big = _line(_rpc("ping", {"padding": "x" * 200_000}, 1))
    replies = _serve(server, big + b"\n" + _line(_rpc("ping", {}, 2)) + b"\n")
    assert replies[0]["id"] is None and replies[0]["error"]["code"] == -32600
    assert replies[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_blank_lines_crlf_and_unterminated_last_line() -> None:
    server, _ = _ready()
    data = b"\n\r\n" + _line(_rpc("ping", {}, 1)) + b"\r\n" + _line(_rpc("ping", {}, 2))
    assert [r["id"] for r in _serve(server, data)] == [1, 2]


def test_every_output_line_is_one_ascii_json_message() -> None:
    hostile = dict(REPORT, issues=[{"message": "line\nbreak\u2028\x1b", "incomplete": True}])
    server, _ = _ready(review=FakeReview(ReviewOutcome(hostile, 2)))
    data = _line(_rpc("tools/call", {"name": "review"}, 1)) + b"\n"
    out = io.BytesIO()
    mcp.serve_streams(server, io.BytesIO(data), out)
    raw = out.getvalue()
    assert raw.count(b"\n") == 1 and raw.isascii()
    assert json.loads(raw)["result"]["structuredContent"]["issues"][0]["message"].startswith(
        "line\n"
    )


# --- launch binding ---------------------------------------------------------------------


def _args(repo: Path | str, **flags: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "repo": str(repo),
        "base": None,
        "head": None,
        "comparison": None,
        "staged": False,
        "commit": None,
        "anchor": None,
    }
    values.update(flags)
    return argparse.Namespace(**values)


@pytest.fixture
def repo(make_git_repo: Callable[..., GitRepo]) -> GitRepo:
    r = make_git_repo()
    r.commit_files({"README.md": "# demo\n"}, "clean")
    r.commit_files({"notes.txt": CONFLICT}, "conflict")
    return r


@pytest.mark.parametrize(
    "flags",
    [
        {"staged": True, "base": "HEAD"},
        {"commit": "HEAD", "staged": True},
        {"head": "HEAD"},
        {"comparison": "direct"},
    ],
)
def test_bind_usage_errors(repo: GitRepo, flags: dict[str, Any]) -> None:
    with pytest.raises(mcp.BindError):
        mcp.bind(_args(repo.path, **flags))


def test_bind_needs_an_existing_directory(tmp_path: Path) -> None:
    for repo in (tmp_path / "missing", "", "a\0b"):
        with pytest.raises(mcp.BindError):
            mcp.bind(_args(repo))


def test_bind_range_resolves_base_and_anchor_once(repo: GitRepo) -> None:
    root, tip = repo.rev("HEAD~1"), repo.rev("HEAD")
    binding = mcp.bind(_args(repo.path, base="HEAD~1"))
    assert (binding.mode, binding.base, binding.head) == ("range", root, "HEAD")
    assert (binding.anchor, binding.anchor_source) == (root, "base")
    assert binding.comparison == "merge-base"
    assert binding.repo == str(repo.path.resolve())
    assert binding.review_args() == [
        f"--repo={repo.path.resolve()}",
        f"--base={root}",
        "--head=HEAD",
        "--comparison=merge-base",
        f"--anchor={root}",
    ]
    direct = mcp.bind(_args(repo.path, base=tip, head="HEAD", comparison="direct"))
    assert (direct.anchor, direct.anchor_source) == (tip, "base")
    explicit = mcp.bind(_args(repo.path, base="HEAD~1", anchor=root))
    assert explicit.anchor_source == "explicit"


def test_bind_commit_mode(repo: GitRepo) -> None:
    root, tip = repo.rev("HEAD~1"), repo.rev("HEAD")
    binding = mcp.bind(_args(repo.path, commit="HEAD"))
    assert (binding.commit, binding.anchor, binding.anchor_source) == (tip, root, "parent")
    first = mcp.bind(_args(repo.path, commit=root))
    assert (first.anchor, first.anchor_source) == (None, "none")
    assert "--anchor" not in " ".join(first.review_args())


def test_bind_worktree_and_staged_anchor_at_launch(repo: GitRepo) -> None:
    tip = repo.rev("HEAD")
    worktree = mcp.bind(_args(repo.path))
    assert (worktree.mode, worktree.anchor, worktree.anchor_source) == ("worktree", tip, "head")
    assert worktree.anchor_notes
    staged = mcp.bind(_args(repo.path, staged=True, anchor=repo.rev("HEAD~1")))
    assert (staged.mode, staged.anchor_source) == ("staged", "explicit")
    assert staged.review_args()[1] == "--staged"


@pytest.mark.parametrize("anchor", ["HEAD", "abc123", "f" * 40, "main"])
def test_bind_rejects_an_invalid_anchor(repo: GitRepo, anchor: str) -> None:
    with pytest.raises(GitError):
        mcp.bind(_args(repo.path, anchor=anchor))
    with pytest.raises(GitError):
        mcp.bind(_args(repo.path, base="HEAD~1", anchor=anchor))


def test_unborn_head_at_launch_refuses_once_commits_exist(git_repo: GitRepo) -> None:
    git_repo.write("a.txt", "one\n")
    binding = mcp.bind(_args(git_repo.path))
    assert (binding.anchor, binding.anchor_source) == (None, "unborn")
    first = mcp.run_review(binding)
    assert first.report is not None, first.error
    git_repo.commit("first")
    later = mcp.run_review(binding)
    assert later.report is None and "restart codeveto mcp with --anchor" in (later.error or "")


# --- the real server over stdio ---------------------------------------------------------


def _session(
    repo: Path, messages: list[Any], *flags: str, raw: bytes = b""
) -> subprocess.CompletedProcess[bytes]:
    data = b"".join(_line(m) + b"\n" for m in messages) + raw
    return subprocess.run(
        [sys.executable, "-I", "-m", "codeveto", "mcp", "--repo", str(repo), *flags],
        input=data,
        capture_output=True,
        timeout=120,
        check=False,
        env=os.environ.copy(),
    )


def _replies(run: subprocess.CompletedProcess[bytes]) -> dict[Any, dict[str, Any]]:
    lines = run.stdout.split(b"\n")
    assert lines[-1] == b""
    return {r["id"]: r for r in map(json.loads, lines[:-1])}


@pytest.fixture
def stdio_repo(repo: GitRepo) -> Iterator[GitRepo]:
    before = repo.git("status", "--porcelain=v1")
    yield repo
    assert repo.git("status", "--porcelain=v1") == before


def test_stdio_session_reviews_the_bound_range(stdio_repo: GitRepo) -> None:
    root = stdio_repo.rev("HEAD~1")
    messages = [
        _rpc("tools/list", {}, "early"),
        _init(),
        _rpc("notifications/initialized", ident=None),
        _rpc("tools/list", {}, 2),
        _rpc("tools/call", {"name": "review", "arguments": {}}, 3),
        _rpc("tools/call", {"name": "review", "arguments": {"repo": "/"}}, 4),
        _rpc("tools/call", {"name": "review", "arguments": {"base": "HEAD"}}, 5),
        _rpc("tools/call", {"name": "nope"}, 6),
        _rpc("ping", {}, 7),
    ]
    run = _session(stdio_repo.path, messages, "--base", "HEAD~1")
    assert run.returncode == 0, run.stderr
    assert f"anchor {root} (base, fixed at server start)".encode() in run.stderr
    by_id = _replies(run)
    assert set(by_id) == {"early", 0, 2, 3, 4, 5, 6, 7}
    assert by_id["early"]["error"]["code"] == -32600
    assert by_id[0]["result"]["protocolVersion"] == "2025-11-25"
    assert len(by_id[2]["result"]["tools"]) == 3
    review = by_id[3]["result"]
    assert review["isError"] is False
    report = review["structuredContent"]
    assert report["verdict"] == "vetoed" and report["exit_code"] == 1
    assert report["target"]["anchor"] == root
    assert any(f["rule"] == "hygiene/conflict-marker" for f in report["findings"])
    text = review["content"][0]["text"]
    assert "notes.txt:1 hygiene/conflict-marker error" in text
    assert text.endswith("verdict vetoed exit 1\n")
    assert by_id[4]["result"]["isError"] and by_id[5]["result"]["isError"]
    assert by_id[6]["error"]["code"] == -32602
    assert by_id[7]["result"] == {}


def test_stdio_session_staged_and_modern(repo: GitRepo) -> None:
    repo.write("staged.txt", CONFLICT)
    repo.stage("staged.txt")
    before = repo.git("status", "--porcelain=v1")
    params = {"name": "review", "_meta": META}
    run = _session(repo.path, [_rpc("tools/call", params, 1)], "--staged")
    assert run.returncode == 0, run.stderr
    result = _replies(run)[1]["result"]
    assert result["resultType"] == "complete"
    findings = result["structuredContent"]["findings"]
    assert {f["path"] for f in findings} == {"staged.txt"}
    assert repo.git("status", "--porcelain=v1") == before


def test_stdio_oversized_input_keeps_serving(stdio_repo: GitRepo) -> None:
    big = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"' + b"x" * (5 << 20) + b'"}}\n'
    run = _session(stdio_repo.path, [_init(), _rpc("ping", {}, 2)], raw=big + b"garbage\n")
    assert run.returncode == 0, run.stderr
    lines = [json.loads(line) for line in run.stdout.splitlines()]
    assert [line.get("id") for line in lines] == [0, 2, None, None]
    assert [line["error"]["code"] for line in lines[2:]] == [-32600, -32700]


def test_stdio_launch_errors_exit_2_with_empty_stdout(stdio_repo: GitRepo) -> None:
    for flags in (("--staged", "--base", "HEAD"), ("--anchor", "HEAD"), ("--base", "nope")):
        run = _session(stdio_repo.path, [_init()], *flags)
        assert (run.returncode, run.stdout) == (2, b"")
        assert run.stderr.startswith(b"codeveto: ")
