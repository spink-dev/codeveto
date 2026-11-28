"""The ``openai`` provider: any OpenAI-compatible endpoint via the ``openai`` SDK (SPEC 9.4).

- Endpoint: ``--ai-base-url`` / user config ``[ai] base_url``, else
  ``CODEVETO_AI_BASE_URL``, else ``https://api.openai.com/v1``; the SDK gets it
  explicitly, so ``OPENAI_BASE_URL`` is never consulted. ``http://`` is
  refused except for loopback hosts, and a URL with user info is refused.
- Key: ``CODEVETO_AI_API_KEY``; for ``api.openai.com`` only, ``OPENAI_API_KEY``
  when that is unset. Any other host needs ``CODEVETO_AI_API_KEY`` (a loopback
  host may go without one, an empty key is sent).
- ``--ai-model`` (or user config ``[ai] model``) is required.
- ``client.with_options(timeout=T).chat.completions.create(model=...,
  messages=[system, user], max_completion_tokens=N | max_tokens=N,
  response_format=...)`` with ``max_completion_tokens`` on api.openai.com and
  the widely supported ``max_tokens`` elsewhere. ``--ai-response-format``:
  ``json_schema`` (default, ``strict: true``), ``json_object``, or ``prompt``
  (no response format); the last two embed the wire schema in the system
  prompt. A 400 that mentions ``response_format`` aborts the pass with an
  issue naming the flag; it is never downgraded silently.
- A response fails its packet when it has ``tool_calls``, a non-null
  ``refusal`` (``refused``), ``finish_reason`` ``length`` (``truncated``),
  ``content_filter`` (``refused``) or anything else but ``stop``
  (``unexpected_stop``). ``ai.endpoint`` records the host.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

from codeveto.ai import prompt
from codeveto.ai.providers import Outcome, ProviderUnavailable, Request, usage_of

__all__ = ["DEFAULT_BASE_URL", "MAX_RETRIES", "REQUEST_TIMEOUT_S", "OpenAIProvider", "loopback"]

DEFAULT_BASE_URL = "https://api.openai.com/v1"
OPENAI_HOST = "api.openai.com"
REQUEST_TIMEOUT_S = 180.0
MAX_RETRIES = 2
INSTALL_HINT = "install codeveto[openai]"
RESPONSE_FORMATS = ("json_schema", "json_object", "prompt")
_SCHEMA_NAME = "codeveto_review"


def _import_sdk() -> ModuleType:
    try:
        import openai  # optional extra, imported only when used
    except ImportError:
        raise ProviderUnavailable(
            f"the openai provider needs the OpenAI SDK, which is not installed: {INSTALL_HINT}"
        ) from None
    return openai


def loopback(host: str) -> bool:
    """Is ``host`` a loopback name or address?"""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _get(obj: object, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _status(exc: BaseException) -> str:
    code = getattr(exc, "status_code", None)
    return f"HTTP {code}" if isinstance(code, int) else type(exc).__name__


def _mentions_response_format(exc: BaseException) -> bool:
    body = getattr(exc, "body", None)
    try:
        text = f"{getattr(exc, 'message', '')} {json.dumps(body, default=str)}"
    except (TypeError, ValueError):
        text = str(getattr(exc, "message", ""))
    return "response_format" in text


class OpenAIProvider:
    """OpenAI-compatible Chat Completions adapter (see the module docstring)."""

    name = "openai"
    effort: str | None = None

    def __init__(
        self, settings: object, *, response_format: str, environ: Mapping[str, str]
    ) -> None:
        self.model: str | None = getattr(settings, "model", None)
        self.response_format = response_format
        self.base_url: str = (
            getattr(settings, "base_url", None)
            or environ.get("CODEVETO_AI_BASE_URL")
            or DEFAULT_BASE_URL
        )
        self.endpoint: str | None = None
        self._environ = environ
        self._sdk: ModuleType | None = None
        self._client: Any = None

    def _check_url(self) -> tuple[str, str]:
        try:
            parts = urlsplit(self.base_url)
            host = parts.hostname
            port = parts.port
        except ValueError:
            raise ProviderUnavailable("the AI base URL is not a valid URL") from None
        if parts.scheme not in ("https", "http") or not host:
            raise ProviderUnavailable("the AI base URL must be an http(s) URL with a host")
        if parts.username is not None or parts.password is not None:
            raise ProviderUnavailable(
                "the AI base URL must not contain credentials; use CODEVETO_AI_API_KEY"
            )
        if parts.scheme == "http" and not loopback(host):
            raise ProviderUnavailable(
                "the AI base URL uses http:// for a host that is not loopback; use https://"
            )
        return host, host if port is None else f"{host}:{port}"

    def _key(self, host: str) -> str:
        env = self._environ
        key = env.get("CODEVETO_AI_API_KEY")
        if host == OPENAI_HOST:
            key = key or env.get("OPENAI_API_KEY")
            if not key:
                raise ProviderUnavailable(
                    "no API key for api.openai.com: set CODEVETO_AI_API_KEY or OPENAI_API_KEY"
                )
            return key
        if key is None:
            if loopback(host):
                return ""
            raise ProviderUnavailable(
                f"set CODEVETO_AI_API_KEY for the AI endpoint {host} "
                "(OPENAI_API_KEY is only sent to api.openai.com)"
            )
        return key

    def prepare(self) -> None:
        if self.response_format not in RESPONSE_FORMATS:
            raise ProviderUnavailable(f"unknown --ai-response-format {self.response_format!r}")
        if not self.model:
            raise ProviderUnavailable(
                "the openai provider needs a model: pass --ai-model or set [ai] model "
                "in user config"
            )
        host, self.endpoint = self._check_url()
        key = self._key(host)
        sdk = _import_sdk()
        try:
            self._client = sdk.OpenAI(
                api_key=key,
                base_url=self.base_url,
                max_retries=MAX_RETRIES,
                timeout=REQUEST_TIMEOUT_S,
            )
        except sdk.OpenAIError:
            raise ProviderUnavailable("the OpenAI client could not be created") from None
        self._sdk = sdk

    def _kwargs(self, request: Request) -> dict[str, object]:
        embed = self.response_format != "json_schema"
        kwargs: dict[str, object] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": prompt.system_prompt(embed_schema=embed)},
                {"role": "user", "content": request.message},
            ],
        }
        if urlsplit(self.base_url).hostname == OPENAI_HOST:
            kwargs["max_completion_tokens"] = request.max_tokens
        else:
            kwargs["max_tokens"] = request.max_tokens
        if self.response_format == "json_schema":
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": _SCHEMA_NAME,
                    "schema": prompt.wire_schema(),
                    "strict": True,
                },
            }
        elif self.response_format == "json_object":
            kwargs["response_format"] = {"type": "json_object"}
        return kwargs

    def review(self, request: Request) -> Outcome:
        sdk, client = self._sdk, self._client
        if sdk is None or client is None:
            return Outcome("abort", reason="the openai provider was not prepared")
        try:
            completion = client.with_options(timeout=request.timeout).chat.completions.create(
                **self._kwargs(request)
            )
        except sdk.BadRequestError as exc:
            if _mentions_response_format(exc):
                return Outcome(
                    "abort",
                    reason=(
                        f"the endpoint rejected response_format {self.response_format} "
                        "(HTTP 400); choose another with --ai-response-format "
                        "(json_schema, json_object or prompt)"
                    ),
                )
            return Outcome("abort", reason="the endpoint rejected the request (HTTP 400)")
        except (sdk.AuthenticationError, sdk.PermissionDeniedError) as exc:
            return Outcome("abort", reason=f"the endpoint refused the API key ({_status(exc)})")
        except sdk.NotFoundError:
            return Outcome("abort", reason="the endpoint does not know the model (HTTP 404)")
        except sdk.RateLimitError:
            return Outcome("error", reason="rate limited (HTTP 429)")
        except sdk.APIStatusError as exc:
            if getattr(exc, "status_code", None) == 402:
                return Outcome("abort", reason="the endpoint reported a billing problem (HTTP 402)")
            return Outcome("error", reason=f"the endpoint failed ({_status(exc)})")
        except sdk.APITimeoutError:
            return Outcome("error", reason="the request timed out")
        except sdk.APIConnectionError:
            return Outcome("error", reason="the connection to the endpoint failed")
        except sdk.OpenAIError as exc:
            return Outcome("error", reason=f"the OpenAI SDK failed ({type(exc).__name__})")
        return _outcome(completion)


def _outcome(completion: object) -> Outcome:
    raw = _get(completion, "usage")
    prompt_tokens = _get(raw, "prompt_tokens")
    cached = _get(_get(raw, "prompt_tokens_details"), "cached_tokens")
    prompt_count = prompt_tokens if isinstance(prompt_tokens, int) else 0
    cached_count = cached if isinstance(cached, int) and 0 <= cached <= prompt_count else 0
    usage = usage_of(
        input_tokens=prompt_count - cached_count,
        output_tokens=_get(raw, "completion_tokens"),
        cache_read_input_tokens=cached_count,
    )
    served = _get(completion, "model")
    served = served if isinstance(served, str) else None
    choices = _get(completion, "choices") or []
    if not choices:
        return Outcome("unexpected_stop", None, served, usage, "no choices in the response")
    choice = choices[0]
    message = _get(choice, "message")
    if _get(message, "tool_calls"):
        return Outcome("error", None, served, usage, "the response contains tool_calls")
    if _get(message, "refusal") is not None:
        return Outcome("refused", None, served, usage, "refusal")
    finish = _get(choice, "finish_reason")
    if finish == "stop":
        content = _get(message, "content")
        return Outcome("ok", content if isinstance(content, str) else "", served, usage)
    if finish == "length":
        return Outcome("truncated", None, served, usage, "finish_reason length")
    if finish == "content_filter":
        return Outcome("refused", None, served, usage, "finish_reason content_filter")
    label = finish if finish in ("tool_calls", "function_call") else "other"
    return Outcome("unexpected_stop", None, served, usage, f"finish_reason {label}")
