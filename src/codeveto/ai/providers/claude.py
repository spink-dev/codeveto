"""The ``claude`` provider: the Anthropic Python SDK (``codeveto[claude]``, SPEC 9.4).

The base URL is ``[ai] base_url`` / ``--ai-base-url``, else
``ANTHROPIC_BASE_URL``, else ``https://api.anthropic.com``, checked like the
OpenAI-compatible one (https, or http only for ``localhost`` and literal
loopback IPs; no user info) and passed to the client explicitly;
``ai.endpoint`` records its host, port and path. Calls follow the SDK's
documented surface:

- capability step: ``client.beta.models.retrieve(model,
  betas=["server-side-fallback-2026-07-01"])``. ``capabilities.structured_outputs``
  must be supported (else the pass fails up front); ``effort`` is sent only
  when the model supports that level; ``fallbacks`` only when the model lists
  ``allowed_fallback_models`` (the beta header makes the API publish them).
- each packet: ``client.with_options(timeout=T, max_retries=2).beta.messages.stream(
  model=..., max_tokens=N, system=[{"type": "text", "text": SYSTEM,
  "cache_control": {"type": "ephemeral"}}], messages=[{"role": "user",
  "content": PACKET}], output_config={"effort": E, "format": {"type":
  "json_schema", "schema": WIRE}}, betas=["server-side-fallback-2026-07-01"],
  fallbacks="default")`` and ``stream.get_final_message()``. ``T`` is 180 s
  or the time left before the pass deadline, whichever is less. No
  ``thinking`` and no sampling parameters are sent.

Only ``stop_reason == "end_turn"`` is accepted; ``max_tokens`` is
``truncated``, ``refusal`` is ``refused`` (with ``stop_details.category``),
anything else ``unexpected_stop``. JSON is read from ``text`` blocks only, and
only those after the last ``fallback`` block (a streamed answer keeps the
declined model's partial text before the switch). Authentication, permission,
not-found, bad-request and billing errors abort the pass; rate limits, other
HTTP errors, connection errors and timeouts fail the packet after the SDK's
retries. ``served_model`` is the response's ``model`` (the fallback model when
one answered).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from types import ModuleType
from typing import Any

from codeveto.ai import prompt
from codeveto.ai.providers import (
    Outcome,
    ProviderUnavailable,
    Request,
    check_base_url,
    usage_of,
)

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MODEL",
    "FALLBACK_BETA",
    "MAX_RETRIES",
    "REQUEST_TIMEOUT_S",
    "ClaudeProvider",
]

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_BASE_URL = "https://api.anthropic.com"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
REQUEST_TIMEOUT_S = 180.0
MAX_RETRIES = 2
INSTALL_HINT = "install codeveto[claude]"
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,40}")


def _import_sdk() -> ModuleType:
    try:
        import anthropic  # optional extra, imported only when used
    except ImportError:
        raise ProviderUnavailable(
            f"the claude provider needs the Anthropic SDK, which is not installed: {INSTALL_HINT}"
        ) from None
    return anthropic


def _get(obj: object, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _status(exc: BaseException) -> str:
    code = getattr(exc, "status_code", None)
    return f"HTTP {code}" if isinstance(code, int) else type(exc).__name__


def _token(value: object) -> str | None:
    return value if isinstance(value, str) and _TOKEN.fullmatch(value) else None


def _answer(content: object) -> str:
    parts: list[str] = []
    for block in content or ():  # type: ignore[attr-defined]
        kind = _get(block, "type")
        if kind == "fallback":
            parts = []  # a declined model's partial text comes before the switch
        elif kind == "text":
            text = _get(block, "text")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts)


class ClaudeProvider:
    """Anthropic Messages API adapter (see the module docstring)."""

    name = "claude"

    def __init__(self, settings: object, *, environ: Mapping[str, str] | None = None) -> None:
        env = os.environ if environ is None else environ
        self.base_url: str = (
            getattr(settings, "base_url", None) or env.get("ANTHROPIC_BASE_URL") or DEFAULT_BASE_URL
        )
        self.model: str | None = getattr(settings, "model", None) or DEFAULT_MODEL
        self.requested_effort: str | None = getattr(settings, "effort", None)
        self.effort: str | None = None
        self.endpoint: str | None = None
        self.fallbacks = False
        self._sdk: ModuleType | None = None
        self._client: Any = None

    def prepare(self) -> None:
        endpoint = check_base_url(self.base_url)
        sdk = _import_sdk()
        try:
            client = sdk.Anthropic(
                base_url=endpoint.url, max_retries=MAX_RETRIES, timeout=REQUEST_TIMEOUT_S
            )
        except sdk.AnthropicError:
            raise ProviderUnavailable(
                "no Anthropic credentials were found (set ANTHROPIC_API_KEY or sign in "
                "with `ant auth login`)"
            ) from None
        self.endpoint = endpoint.shown
        try:
            info = client.with_options(
                timeout=REQUEST_TIMEOUT_S, max_retries=MAX_RETRIES
            ).beta.models.retrieve(self.model, betas=[FALLBACK_BETA])
        except (sdk.AuthenticationError, sdk.PermissionDeniedError) as exc:
            raise ProviderUnavailable(
                f"the Anthropic API refused the credentials ({_status(exc)})"
            ) from None
        except sdk.NotFoundError:
            raise ProviderUnavailable(
                "the Anthropic API does not know the model (HTTP 404); check --ai-model"
            ) from None
        except sdk.AnthropicError as exc:
            raise ProviderUnavailable(
                f"the model capability check failed ({_status(exc)})"
            ) from None
        capabilities = _get(info, "capabilities")
        structured = _get(_get(capabilities, "structured_outputs"), "supported")
        if capabilities is not None and structured is not True:
            raise ProviderUnavailable(
                "the model does not support structured outputs, which the AI pass needs; "
                "choose another model with --ai-model"
            )
        effort = _get(capabilities, "effort")
        level = self.requested_effort
        if capabilities is None or (
            level and _get(effort, "supported") is True and _get(_get(effort, level), "supported")
        ):
            self.effort = level
        self.fallbacks = bool(_get(info, "allowed_fallback_models"))
        self._sdk, self._client = sdk, client

    def review(self, request: Request) -> Outcome:
        sdk, client = self._sdk, self._client
        if sdk is None or client is None:
            return Outcome("abort", reason="the claude provider was not prepared")
        output_config: dict[str, object] = {
            "format": {"type": "json_schema", "schema": prompt.wire_schema()}
        }
        if self.effort:
            output_config["effort"] = self.effort
        kwargs: dict[str, object] = {
            "model": self.model,
            "max_tokens": request.max_tokens,
            "system": [
                {
                    "type": "text",
                    "text": prompt.system_prompt(),
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            "messages": [{"role": "user", "content": request.message}],
            "output_config": output_config,
        }
        if self.fallbacks:
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        try:
            scoped = client.with_options(timeout=request.timeout, max_retries=MAX_RETRIES)
            with scoped.beta.messages.stream(**kwargs) as stream:
                message = stream.get_final_message()
        except (sdk.AuthenticationError, sdk.PermissionDeniedError) as exc:
            return Outcome(
                "abort", reason=f"the Anthropic API refused the credentials ({_status(exc)})"
            )
        except sdk.NotFoundError:
            return Outcome("abort", reason="the Anthropic API does not know the model (HTTP 404)")
        except sdk.BadRequestError:
            return Outcome("abort", reason="the Anthropic API rejected the request (HTTP 400)")
        except sdk.RateLimitError:
            return Outcome("error", reason="rate limited (HTTP 429)")
        except sdk.APIStatusError as exc:
            if getattr(exc, "status_code", None) == 402:
                return Outcome(
                    "abort", reason="the Anthropic API reported a billing problem (HTTP 402)"
                )
            return Outcome("error", reason=f"the Anthropic API failed ({_status(exc)})")
        except sdk.APITimeoutError:
            return Outcome("error", reason="the request timed out")
        except sdk.APIConnectionError:
            return Outcome("error", reason="the connection to the Anthropic API failed")
        except sdk.AnthropicError as exc:
            return Outcome("error", reason=f"the Anthropic SDK failed ({type(exc).__name__})")
        return _outcome(message)


def _outcome(message: object) -> Outcome:
    raw = _get(message, "usage")
    usage = usage_of(
        input_tokens=_get(raw, "input_tokens"),
        output_tokens=_get(raw, "output_tokens"),
        cache_creation_input_tokens=_get(raw, "cache_creation_input_tokens"),
        cache_read_input_tokens=_get(raw, "cache_read_input_tokens"),
    )
    served = _get(message, "model")
    served = served if isinstance(served, str) else None
    stop = _get(message, "stop_reason")
    if stop == "end_turn":
        return Outcome("ok", _answer(_get(message, "content")), served, usage)
    if stop == "max_tokens":
        return Outcome("truncated", None, served, usage, "max_tokens")
    if stop == "refusal":
        category = _token(_get(_get(message, "stop_details"), "category"))
        reason = f"refusal ({category})" if category else "refusal"
        return Outcome("refused", None, served, usage, reason)
    label = _token(stop) or "unknown"
    return Outcome("unexpected_stop", None, served, usage, f"stop_reason {label}")
