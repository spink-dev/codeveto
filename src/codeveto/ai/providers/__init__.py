"""AI provider adapters (SPEC 9.4) and the interface the runner uses.

A provider turns one :class:`Request` (a packet's JSON text, an output token
cap and a timeout) into one :class:`Outcome`. Providers never parse or trust
the model's answer; :mod:`codeveto.ai.verify` does. The optional SDKs are
imported inside the adapters' methods only, so CodeVeto runs without them;
a missing SDK is a :class:`ProviderUnavailable` naming the extra to install.

Outcome statuses:

- ``ok``: the model finished normally; ``text`` is its answer.
- ``truncated``: the output token cap was reached.
- ``refused``: the model or a safety system declined (``reason`` says how).
- ``unexpected_stop``: any other stop or finish reason.
- ``error``: this packet failed (rate limit, server error, connection,
  timeout) after the SDK's own retries.
- ``abort``: the pass cannot continue (authentication, permission, unknown
  model, a rejected request); ``reason`` is the one issue the report shows.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import urlsplit

__all__ = [
    "Endpoint",
    "Outcome",
    "OutcomeStatus",
    "Provider",
    "ProviderUnavailable",
    "Request",
    "Usage",
    "check_base_url",
    "create",
    "loopback",
    "usage_of",
]

OutcomeStatus = Literal["ok", "truncated", "refused", "unexpected_stop", "error", "abort"]


class ProviderUnavailable(Exception):
    """The pass cannot start (missing SDK or credentials, bad settings, capability check)."""


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0

    @property
    def total_input(self) -> int:
        return self.input_tokens + self.cache_creation_input_tokens + self.cache_read_input_tokens

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            self.input_tokens + other.input_tokens,
            self.output_tokens + other.output_tokens,
            self.cache_creation_input_tokens + other.cache_creation_input_tokens,
            self.cache_read_input_tokens + other.cache_read_input_tokens,
        )


@dataclass(frozen=True, slots=True)
class Request:
    packet_id: str
    message: str
    max_tokens: int
    timeout: float


@dataclass(frozen=True, slots=True)
class Outcome:
    status: OutcomeStatus
    text: str | None = None
    served_model: str | None = None
    usage: Usage = Usage()
    reason: str | None = None


class Provider(Protocol):
    """What the runner needs from a provider."""

    name: str
    model: str | None
    endpoint: str | None
    effort: str | None

    def prepare(self) -> None:
        """Build the client and run the capability step; raise :class:`ProviderUnavailable`."""

    def review(self, request: Request) -> Outcome:
        """Send one packet; never raise for API or network errors (return an outcome)."""


def loopback(host: str) -> bool:
    """Is ``host`` exactly ``localhost`` or a literal loopback IP address?"""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, slots=True)
class Endpoint:
    """A checked base URL: its host and the endpoint the report shows."""

    url: str
    host: str
    shown: str  # host, port and path, without scheme or user info


def check_base_url(url: str) -> Endpoint:
    """Accept ``https://`` URLs, and ``http://`` only for loopback hosts.

    Spaces, control characters, user info and a missing host are refused
    (:class:`ProviderUnavailable`).
    """
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise ProviderUnavailable("the AI base URL must not contain spaces or control characters")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ProviderUnavailable("the AI base URL is not a valid URL") from None
    if parts.scheme not in ("https", "http") or not host:
        raise ProviderUnavailable("the AI base URL must be an http(s) URL with a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ProviderUnavailable("the AI base URL must not contain credentials")
    if parts.scheme == "http" and not loopback(host):
        raise ProviderUnavailable(
            "the AI base URL uses http:// for a host that is not loopback; use https://"
        )
    shown = f"[{host}]" if ":" in host else host
    if port is not None:
        shown += f":{port}"
    return Endpoint(url, host, shown + parts.path.rstrip("/"))


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def usage_of(**counts: object) -> Usage:
    """A :class:`Usage` from SDK counters (``None`` and junk count as 0)."""
    return Usage(**{name: _count(value) for name, value in counts.items()})


def create(
    name: str,
    settings: object,
    *,
    response_format: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> Provider:
    """The provider called ``name`` for the effective ``[ai]`` settings."""
    env = os.environ if environ is None else environ
    if name == "claude":
        from codeveto.ai.providers.claude import ClaudeProvider

        return ClaudeProvider(settings, environ=env)
    if name == "openai":
        from codeveto.ai.providers.openai_compat import OpenAIProvider

        return OpenAIProvider(
            settings, response_format=response_format or "json_schema", environ=env
        )
    raise ProviderUnavailable(f"unknown AI provider {name!r}")
