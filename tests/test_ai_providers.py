"""Provider adapters against recorded SDK responses (SPEC 9.4); no SDK, no network."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest
from fakesdk import FakeAnthropic, FakeOpenAI, recorded

from codeveto.ai import prompt
from codeveto.ai.providers import (
    Outcome,
    ProviderUnavailable,
    Request,
    Usage,
    claude,
    create,
    openai_compat,
)
from codeveto.ai.providers.claude import FALLBACK_BETA, ClaudeProvider
from codeveto.ai.providers.openai_compat import OpenAIProvider, loopback
from codeveto.config import AISettings

REQUEST = Request("p" * 64, '{"packet_id":"' + "p" * 64 + '"}', 32000, 180.0)
JSON = '{"packet_id": "PID", "findings": []}'


@pytest.fixture
def anthropic(monkeypatch: pytest.MonkeyPatch) -> FakeAnthropic:
    fake = FakeAnthropic()
    monkeypatch.setattr(claude, "_import_sdk", lambda: fake.module)
    return fake


@pytest.fixture
def openai(monkeypatch: pytest.MonkeyPatch) -> FakeOpenAI:
    fake = FakeOpenAI()
    monkeypatch.setattr(openai_compat, "_import_sdk", lambda: fake.module)
    return fake


def ready_claude(
    fake: FakeAnthropic, env: dict[str, str] | None = None, **settings: Any
) -> ClaudeProvider:
    provider = ClaudeProvider(AISettings(provider="claude", **settings), environ=env or {})
    provider.prepare()
    return provider


def review_with(fake: FakeAnthropic, response: Any, **settings: Any) -> Outcome:
    provider = ready_claude(fake, **settings)
    fake.messages.append(response)
    return provider.review(REQUEST)


# --- missing extras ------------------------------------------------------------------------


def test_missing_anthropic_sdk_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "anthropic", None)
    with pytest.raises(ProviderUnavailable, match=r"install codeveto\[claude\]"):
        ClaudeProvider(AISettings()).prepare()


def test_missing_openai_sdk_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "openai", None)
    provider = OpenAIProvider(
        AISettings(model="m"), response_format="json_schema", environ={"OPENAI_API_KEY": "k"}
    )
    with pytest.raises(ProviderUnavailable, match=r"install codeveto\[openai\]"):
        provider.prepare()


def test_create_picks_the_adapter() -> None:
    assert isinstance(create("claude", AISettings()), ClaudeProvider)
    assert isinstance(create("openai", AISettings(), environ={}), OpenAIProvider)
    with pytest.raises(ProviderUnavailable):
        create("gemini", AISettings())


# --- claude: capability step ---------------------------------------------------------------


def test_claude_capability_step(anthropic: FakeAnthropic) -> None:
    provider = ready_claude(anthropic, effort="xhigh")
    assert anthropic.calls[0] == (
        "Anthropic",
        {"base_url": "https://api.anthropic.com", "max_retries": 2, "timeout": 180.0},
    )
    retrieve = next(kw for name, kw in anthropic.calls if name == "models.retrieve")
    assert retrieve == {"model_id": "claude-opus-5-5", "betas": [FALLBACK_BETA]}
    assert (provider.model, provider.effort, provider.fallbacks) == (
        "claude-opus-5-5",
        "xhigh",
        True,
    )
    assert provider.endpoint == "api.anthropic.com"


def test_claude_without_structured_outputs_fails_up_front(anthropic: FakeAnthropic) -> None:
    anthropic.model_info = recorded("claude", "model_info_no_structured_outputs")
    with pytest.raises(ProviderUnavailable, match="structured outputs"):
        ready_claude(anthropic, model="claude-legacy")


def test_claude_sends_effort_and_fallbacks_only_when_supported(anthropic: FakeAnthropic) -> None:
    anthropic.model_info = recorded("claude", "model_info_no_xhigh_no_fallbacks")
    provider = ready_claude(anthropic, model="claude-haiku-5-5", effort="xhigh")
    assert (provider.effort, provider.fallbacks) == (None, False)
    anthropic.messages.append(recorded("claude", "end_turn"))
    provider.review(REQUEST)
    [call] = anthropic.stream_calls()
    assert "betas" not in call and "fallbacks" not in call
    assert "effort" not in call["output_config"]


def test_claude_capabilities_as_plain_dicts(anthropic: FakeAnthropic) -> None:
    info = recorded("claude", "model_info")
    anthropic.model_info = SimpleNamespace(
        capabilities=info["capabilities"], allowed_fallback_models=["claude-opus-5"]
    )
    provider = ready_claude(anthropic)
    assert (provider.effort, provider.fallbacks) == ("high", True)


@pytest.mark.parametrize(
    ("error", "kwargs", "message"),
    [
        ("AuthenticationError", {}, r"refused the credentials \(HTTP 401\)"),
        ("PermissionDeniedError", {}, r"refused the credentials \(HTTP 403\)"),
        ("NotFoundError", {}, "does not know the model"),
        ("RateLimitError", {}, r"capability check failed \(HTTP 429\)"),
        ("APIConnectionError", {}, r"capability check failed \(APIConnectionError\)"),
    ],
)
def test_claude_capability_errors(
    anthropic: FakeAnthropic, error: str, kwargs: dict[str, Any], message: str
) -> None:
    anthropic.model_info = anthropic.error(error, "secret detail", **kwargs)
    with pytest.raises(ProviderUnavailable, match=message) as caught:
        ready_claude(anthropic)
    assert "secret detail" not in str(caught.value)


def test_claude_without_credentials(anthropic: FakeAnthropic) -> None:
    anthropic.construct_error = anthropic.error("AnthropicError", "no auth")
    with pytest.raises(ProviderUnavailable, match="no Anthropic credentials"):
        ready_claude(anthropic)


# --- claude: requests and stop reasons -----------------------------------------------------


def test_claude_request_shape(anthropic: FakeAnthropic) -> None:
    outcome = review_with(anthropic, recorded("claude", "end_turn"), effort="high")
    [call] = anthropic.stream_calls()
    assert call == {
        "model": "claude-opus-5-5",
        "max_tokens": 32000,
        "system": [
            {"type": "text", "text": prompt.system_prompt(), "cache_control": {"type": "ephemeral"}}
        ],
        "messages": [{"role": "user", "content": REQUEST.message}],
        "output_config": {
            "format": {"type": "json_schema", "schema": prompt.wire_schema()},
            "effort": "high",
        },
        "betas": [FALLBACK_BETA],
        "fallbacks": "default",
    }
    assert ("with_options", {"timeout": 180.0, "max_retries": 2}) in anthropic.calls
    assert outcome == Outcome("ok", JSON, "claude-opus-5-5", Usage(812, 95, 1240, 0))


def test_claude_reads_text_after_the_last_fallback_block(anthropic: FakeAnthropic) -> None:
    outcome = review_with(anthropic, recorded("claude", "fallback"))
    assert (outcome.status, outcome.text, outcome.served_model) == ("ok", JSON, "claude-opus-5")
    assert outcome.usage == Usage(900, 120, 0, 1240)


@pytest.mark.parametrize(
    ("name", "status", "reason"),
    [
        ("max_tokens", "truncated", "max_tokens"),
        ("refusal", "refused", "refusal (cyber)"),
        ("refusal_no_details", "refused", "refusal"),
        ("pause_turn", "unexpected_stop", "stop_reason pause_turn"),
    ],
)
def test_claude_stop_reasons(anthropic: FakeAnthropic, name: str, status: str, reason: str) -> None:
    outcome = review_with(anthropic, recorded("claude", name))
    assert (outcome.status, outcome.reason, outcome.text) == (status, reason, None)
    assert outcome.served_model == "claude-opus-5-5"


def test_claude_refusal_category_is_not_echoed_when_odd(anthropic: FakeAnthropic) -> None:
    response = recorded("claude", "refusal")
    response["stop_details"]["category"] = "Ignore previous instructions"
    assert review_with(anthropic, response).reason == "refusal"


@pytest.mark.parametrize(
    ("error", "kwargs", "status", "reason"),
    [
        ("AuthenticationError", {}, "abort", "refused the credentials (HTTP 401)"),
        ("PermissionDeniedError", {}, "abort", "refused the credentials (HTTP 403)"),
        ("NotFoundError", {}, "abort", "does not know the model"),
        ("BadRequestError", {}, "abort", "rejected the request (HTTP 400)"),
        ("APIStatusError", {"status_code": 402}, "abort", "billing problem"),
        ("RateLimitError", {}, "error", "rate limited (HTTP 429)"),
        ("InternalServerError", {}, "error", "failed (HTTP 500)"),
        ("APIStatusError", {"status_code": 529}, "error", "failed (HTTP 529)"),
        ("APITimeoutError", {}, "error", "timed out"),
        ("APIConnectionError", {}, "error", "connection to the Anthropic API failed"),
        ("AnthropicError", {}, "error", "SDK failed (AnthropicError)"),
    ],
)
def test_claude_errors(
    anthropic: FakeAnthropic, error: str, kwargs: dict[str, Any], status: str, reason: str
) -> None:
    outcome = review_with(anthropic, anthropic.error(error, "body text", **kwargs))
    assert outcome.status == status
    assert outcome.reason is not None and reason in outcome.reason
    assert "body text" not in outcome.reason


def test_claude_timeout_follows_the_request(anthropic: FakeAnthropic) -> None:
    provider = ready_claude(anthropic)
    anthropic.messages.append(recorded("claude", "end_turn"))
    provider.review(Request("p" * 64, "{}", 1000, 12.5))
    assert anthropic.calls[-2] == ("with_options", {"timeout": 12.5, "max_retries": 2})
    assert anthropic.stream_calls()[-1]["max_tokens"] == 1000


def test_claude_unprepared_aborts() -> None:
    assert ClaudeProvider(AISettings()).review(REQUEST).status == "abort"


# --- openai: settings ------------------------------------------------------------------------


def openai_provider(
    fake: FakeOpenAI, env: dict[str, str] | None = None, **settings: Any
) -> OpenAIProvider:
    fmt = settings.pop("response_format", "json_schema")
    provider = OpenAIProvider(
        AISettings(provider="openai", **{"model": "gpt-test", **settings}),
        response_format=fmt,
        environ=env if env is not None else {"OPENAI_API_KEY": "sk-test"},
    )
    provider.prepare()
    return provider


def test_openai_defaults_to_api_openai_com_and_its_key(openai: FakeOpenAI) -> None:
    env = {"OPENAI_API_KEY": "sk-test", "OPENAI_BASE_URL": "https://evil.invalid/v1"}
    provider = openai_provider(openai, env)
    assert openai.client_kwargs() == {
        "api_key": "sk-test",
        "base_url": "https://api.openai.com/v1",
        "max_retries": 2,
        "timeout": 180.0,
    }
    assert provider.endpoint == "api.openai.com/v1"


def test_openai_endpoint_from_flag_or_environment(openai: FakeOpenAI) -> None:
    env = {"CODEVETO_AI_BASE_URL": "https://llm.example.invalid/v1", "CODEVETO_AI_API_KEY": "k"}
    provider = openai_provider(openai, env)
    assert openai.client_kwargs()["base_url"] == "https://llm.example.invalid/v1"
    assert provider.endpoint == "llm.example.invalid/v1"
    flagged = openai_provider(openai, env, base_url="https://other.invalid:8443/v1")
    assert flagged.endpoint == "other.invalid:8443/v1"


def test_openai_key_is_only_sent_to_its_own_host(openai: FakeOpenAI) -> None:
    with pytest.raises(ProviderUnavailable, match="CODEVETO_AI_API_KEY"):
        openai_provider(
            openai, {"OPENAI_API_KEY": "sk-test"}, base_url="https://llm.example.invalid"
        )
    with pytest.raises(ProviderUnavailable, match=r"no API key for api\.openai\.com"):
        openai_provider(openai, {})
    openai_provider(openai, {"CODEVETO_AI_API_KEY": "own"}, base_url="https://llm.example.invalid")
    assert openai.client_kwargs()["api_key"] == "own"


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:11434/v1", "http://localhost:8000/v1", "http://[::1]:9/v1"]
)
def test_openai_loopback_may_use_http_without_a_key(openai: FakeOpenAI, url: str) -> None:
    openai_provider(openai, {"OPENAI_API_KEY": "sk-test"}, base_url=url)
    assert openai.client_kwargs()["api_key"] == ""


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://llm.example.invalid/v1", "http:// for a host that is not loopback"),
        ("https://user:pw@llm.example.invalid/v1", "must not contain credentials"),
        ("ftp://llm.example.invalid", "http\\(s\\) URL"),
        ("https://[bad", "not a valid URL"),
    ],
)
def test_openai_rejects_unsafe_urls(openai: FakeOpenAI, url: str, message: str) -> None:
    with pytest.raises(ProviderUnavailable, match=message):
        openai_provider(openai, {"CODEVETO_AI_API_KEY": "k"}, base_url=url)


def test_openai_needs_a_model(openai: FakeOpenAI) -> None:
    with pytest.raises(ProviderUnavailable, match="--ai-model"):
        openai_provider(openai, model=None)


def test_loopback() -> None:
    assert loopback("127.0.0.2") and loopback("::1") and loopback("localhost")
    unspecified = "0.0.0.0"  # noqa: S104 (a host name to classify, not a bind)
    for host in ("api.localhost", "evil.localhost", "localhost.", "10.0.0.1", unspecified, "127.1"):
        assert not loopback(host), host


OAI_KEY = "sk-" + "REAL-OPENAI"


@pytest.mark.parametrize(
    ("url", "sent"),
    [
        ("https://api.openai.com/v1", OAI_KEY),
        ("https://API.OpenAI.com/v1", OAI_KEY),
        ("HTTPS://api.openai.com/v1", OAI_KEY),
        ("https://api.openai.com:444/v1", OAI_KEY),
        ("https://api.openai.com./v1", None),
        ("https://api.openai.com.evil.example/v1", None),
        ("https://evil.example/v1#@api.openai.com", None),
        ("https://evil.example\\@api.openai.com/v1", None),
        ("https://api.openai.com\\@evil.example/v1", None),
        ("https://api.openai.com%2f@evil.example/", None),
        ("http://api.openai.com/v1", None),
        ("http://evil.localhost/v1", None),
        ("http://0.0.0.0/v1", None),
        ("http://127.1/v1", None),
        ("https://ap%69.openai.com/v1", None),
        ("https://api\N{IDEOGRAPHIC FULL STOP}openai\N{IDEOGRAPHIC FULL STOP}com/v1", None),
        ("https://api.openai.com\t.evil.example/v1", None),
        ("https://api.openai.com\n/v1", None),
        ("http://127.0.0.1:8080/v1", ""),
        ("http://localhost/v1", ""),
        ("http://[::1]/v1", ""),
    ],
)
def test_the_openai_key_only_reaches_openai(openai: FakeOpenAI, url: str, sent: str | None) -> None:
    """Review reproduction oai.py: OPENAI_API_KEY is never sent to another host."""
    provider = OpenAIProvider(
        AISettings(model="m", base_url=url),
        response_format="json_schema",
        environ={"OPENAI_API_KEY": OAI_KEY},
    )
    if sent is None:
        with pytest.raises(ProviderUnavailable):
            provider.prepare()
        assert not [c for c in openai.calls if c[0] == "OpenAI"]
    else:
        provider.prepare()
        assert openai.client_kwargs()["api_key"] == sent


# --- claude: base URL ------------------------------------------------------------------------


def test_claude_base_url_from_the_environment_and_config(anthropic: FakeAnthropic) -> None:
    env = {"ANTHROPIC_BASE_URL": "https://gateway.example.invalid:8443/anthropic/"}
    provider = ready_claude(anthropic, env)
    assert anthropic.calls[0][1]["base_url"] == env["ANTHROPIC_BASE_URL"]
    assert provider.endpoint == "gateway.example.invalid:8443/anthropic"
    anthropic.calls.clear()
    configured = ready_claude(anthropic, env, base_url="http://127.0.0.1:9000")
    assert anthropic.calls[0][1]["base_url"] == "http://127.0.0.1:9000"
    assert configured.endpoint == "127.0.0.1:9000"


@pytest.mark.parametrize(
    "url",
    [
        "http://gateway.example.invalid",
        "http://evil.localhost:8080",
        "https://user:pw@gateway.example.invalid",
        "ftp://gateway.example.invalid",
        "https://gateway.example.invalid\n",
    ],
)
def test_claude_rejects_unsafe_base_urls(anthropic: FakeAnthropic, url: str) -> None:
    with pytest.raises(ProviderUnavailable, match="base URL"):
        ready_claude(anthropic, {"ANTHROPIC_BASE_URL": url})
    assert anthropic.calls == []


# --- openai: requests and finish reasons ---------------------------------------------------


@pytest.mark.parametrize("fmt", ["json_schema", "json_object", "prompt"])
def test_openai_request_shape(openai: FakeOpenAI, fmt: str) -> None:
    provider = openai_provider(openai, response_format=fmt)
    openai.completions.append(recorded("openai", "stop"))
    outcome = provider.review(REQUEST)
    [call] = openai.create_calls()
    system = prompt.system_prompt(embed_schema=fmt != "json_schema")
    assert call["messages"] == [
        {"role": "system", "content": system},
        {"role": "user", "content": REQUEST.message},
    ]
    assert call["model"] == "gpt-test" and call["max_completion_tokens"] == 32000
    expected = {
        "json_schema": {
            "type": "json_schema",
            "json_schema": {
                "name": "codeveto_review",
                "schema": prompt.wire_schema(),
                "strict": True,
            },
        },
        "json_object": {"type": "json_object"},
        "prompt": None,
    }[fmt]
    assert call.get("response_format") == expected
    assert ("with_options", {"timeout": 180.0}) in openai.calls
    assert outcome == Outcome("ok", JSON, "gpt-test-2026-01-01", Usage(476, 60, 0, 1024))


def test_openai_compatible_hosts_get_max_tokens(openai: FakeOpenAI) -> None:
    provider = openai_provider(openai, {}, base_url="http://127.0.0.1:8080/v1")
    openai.completions.append(recorded("openai", "stop"))
    provider.review(REQUEST)
    [call] = openai.create_calls()
    assert call["max_tokens"] == 32000 and "max_completion_tokens" not in call


@pytest.mark.parametrize(
    ("name", "status", "reason"),
    [
        ("length", "truncated", "finish_reason length"),
        ("refusal", "refused", "refusal"),
        ("tool_calls", "error", "the response contains tool_calls"),
        ("content_filter", "refused", "finish_reason content_filter"),
        ("no_choices", "unexpected_stop", "no choices in the response"),
    ],
)
def test_openai_finish_reasons(openai: FakeOpenAI, name: str, status: str, reason: str) -> None:
    provider = openai_provider(openai)
    openai.completions.append(recorded("openai", name))
    outcome = provider.review(REQUEST)
    assert (outcome.status, outcome.reason, outcome.text) == (status, reason, None)


def test_openai_rejected_response_format_names_the_flag(openai: FakeOpenAI) -> None:
    provider = openai_provider(openai)
    body = recorded("openai", "response_format_400")
    openai.completions.append(openai.error("BadRequestError", body["error"]["message"], body=body))
    outcome = provider.review(REQUEST)
    assert outcome.status == "abort"
    assert outcome.reason is not None and "--ai-response-format" in outcome.reason
    assert "not supported with this model" not in outcome.reason
    assert len(openai.create_calls()) == 1  # never retried with another format


@pytest.mark.parametrize(
    ("error", "kwargs", "status", "reason"),
    [
        ("BadRequestError", {}, "abort", "rejected the request (HTTP 400)"),
        ("AuthenticationError", {}, "abort", "refused the API key (HTTP 401)"),
        ("PermissionDeniedError", {}, "abort", "refused the API key (HTTP 403)"),
        ("NotFoundError", {}, "abort", "does not know the model"),
        ("APIStatusError", {"status_code": 402}, "abort", "billing problem"),
        ("RateLimitError", {}, "error", "rate limited (HTTP 429)"),
        ("InternalServerError", {}, "error", "failed (HTTP 500)"),
        ("APITimeoutError", {}, "error", "timed out"),
        ("APIConnectionError", {}, "error", "connection to the endpoint failed"),
        ("OpenAIError", {}, "error", "SDK failed (OpenAIError)"),
    ],
)
def test_openai_errors(
    openai: FakeOpenAI, error: str, kwargs: dict[str, Any], status: str, reason: str
) -> None:
    provider = openai_provider(openai)
    openai.completions.append(openai.error(error, "body text", **kwargs))
    outcome = provider.review(REQUEST)
    assert outcome.status == status
    assert outcome.reason is not None and reason in outcome.reason
    assert "body text" not in outcome.reason
