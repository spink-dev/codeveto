"""A small JSON-over-HTTPS client for forge APIs, standard library only (``urllib``).

- Base URLs must be ``https`` (plain ``http`` only to a loopback host, for
  tests and local forges), with no credentials, query or fragment.
- Every request has a timeout. Redirects are never followed (a redirect could
  carry the token to another host); the ``Authorization`` header is also
  added as an unredirected header.
- Retries with bounded backoff: rate limits (429, or 403 with
  ``Retry-After`` or ``X-RateLimit-Remaining: 0``) for every method; server
  errors (500, 502, 503, 504) and connection failures only for ``GET``,
  ``PUT`` and ``PATCH``, since a ``POST`` that failed late may already have
  created its comment. Waits honour ``Retry-After`` and
  ``X-RateLimit-Reset`` but never exceed :data:`MAX_WAIT` seconds each.
- Responses are capped at :data:`MAX_RESPONSE_BYTES` and decoded as strict
  JSON (no ``NaN``).
- Errors are :class:`HttpError` with the method, the path and the status
  only: never the token, a header, a response body or a URL query.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from codeveto import __version__, jsonsafe
from codeveto.publish import PublishError

__all__ = [
    "MAX_RESPONSE_BYTES",
    "MAX_WAIT",
    "Client",
    "HttpError",
    "Response",
    "validate_base_url",
]

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_WAIT = 30.0
_RETRY_STATUSES = frozenset({500, 502, 503, 504})
_IDEMPOTENT = frozenset({"GET", "PUT", "PATCH"})
_LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
_HOST = re.compile(r"[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]")
_PATH = re.compile(r"(?:/[A-Za-z0-9._~-](?:[A-Za-z0-9._~-]|/(?=[A-Za-z0-9._~-]))*)?/?")


class HttpError(PublishError):
    """An API request failed; ``status`` is the HTTP status, ``None`` for a network failure."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def validate_base_url(raw: object, *, what: str = "API URL") -> str:
    """``raw`` without a trailing slash, or :class:`PublishError` when it is not a safe base URL."""
    if not isinstance(raw, str) or not raw or re.search(r"[\s\\\x00-\x1f\x7f]", raw):
        raise PublishError(f"invalid {what}")
    url = urlsplit(raw)
    host = url.hostname or ""
    secure = url.scheme == "https" or (url.scheme == "http" and host in _LOOPBACK)
    if (
        not secure
        or not host
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or not _PATH.fullmatch(url.path)
        or any(part in {".", ".."} for part in url.path.split("/"))
    ):
        raise PublishError(f"invalid {what}")
    try:
        port = url.port
    except ValueError as exc:
        raise PublishError(f"invalid {what}") from exc
    netloc_host = url.netloc.rsplit(":", 1)[0] if port is not None else url.netloc
    if port == 0 or not _HOST.fullmatch(netloc_host):
        raise PublishError(f"invalid {what}")
    return raw.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


@dataclass(frozen=True, slots=True)
class Response:
    """A decoded API response."""

    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        if not self.body.strip():
            return None
        try:
            return jsonsafe.loads(self.body.decode("utf-8"), parse_constant=_no_constant)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise HttpError("the API returned invalid JSON", self.status) from exc


def _no_constant(name: str) -> Any:
    raise ValueError(f"JSON constant {name} is not allowed")


class Client:
    """Requests against one API base URL with one token (see the module docstring).

    ``auth`` is the ``Authorization`` scheme: ``Bearer`` for GitHub, ``token``
    for Forgejo. ``sleep`` and ``clock`` are injectable for tests.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        auth: str = "Bearer",
        headers: Mapping[str, str] | None = None,
        timeout: float = 20.0,
        retries: int = 3,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        if not token or any(ch in token for ch in "\r\n\x00"):
            raise PublishError("no usable API token (set GITHUB_TOKEN)")
        self._authorization = f"{auth} {token}"
        self._headers = {
            "Accept": "application/json",
            "User-Agent": f"codeveto/{__version__}",
            **(headers or {}),
        }
        self.timeout = timeout
        self.retries = max(0, retries)
        self._sleep = sleep or (lambda seconds: time.sleep(seconds))
        self._clock = clock or (lambda: time.time())
        host = urlsplit(self.base_url).hostname or ""
        proxies: urllib.request.ProxyHandler = (
            urllib.request.ProxyHandler({}) if host in _LOOPBACK else urllib.request.ProxyHandler()
        )
        self._opener = urllib.request.build_opener(proxies, _NoRedirect())

    # -- one request --------------------------------------------------------------------

    def _wait(self, attempt: int, headers: Mapping[str, str]) -> float:
        retry_after = headers.get("retry-after", "")
        if retry_after.isdigit():
            return min(float(retry_after), MAX_WAIT)
        reset = headers.get("x-ratelimit-reset", "")
        if headers.get("x-ratelimit-remaining") == "0" and reset.isdigit():
            return min(max(0.0, float(reset) - self._clock()) + 1.0, MAX_WAIT)
        return min(float(2**attempt), MAX_WAIT)

    @staticmethod
    def _rate_limited(status: int, headers: Mapping[str, str]) -> bool:
        if status == 429:
            return True
        return status == 403 and (
            "retry-after" in headers or headers.get("x-ratelimit-remaining") == "0"
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        query: Mapping[str, object] | None = None,
        accept: str | None = None,
    ) -> Response:
        """Send one request (with retries); a non-2xx final status raises :class:`HttpError`."""
        if not path.startswith("/"):
            raise PublishError("API paths start with /")
        url = self.base_url + path
        if query:
            url += "?" + urlencode({k: str(v) for k, v in query.items()})
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        label = f"{method} {path}"
        attempt = 0
        while True:
            request = urllib.request.Request(url, data=data, method=method)  # noqa: S310
            for key, value in self._headers.items():
                request.add_header(key, value)
            if accept:
                request.add_header("Accept", accept)
            if data is not None:
                request.add_header("Content-Type", "application/json")
            request.add_unredirected_header("Authorization", self._authorization)
            status: int | None = None
            headers: dict[str, str] = {}
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    status = response.status
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                status = exc.code
                headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
                exc.close()
                retry = self._rate_limited(status, headers) or (
                    status in _RETRY_STATUSES and method in _IDEMPOTENT
                )
                if retry and attempt < self.retries:
                    self._sleep(self._wait(attempt, headers))
                    attempt += 1
                    continue
                raise HttpError(f"{label} returned HTTP {status}", status) from None
            except (OSError, http.client.HTTPException):  # URLError, timeouts, resets
                if method in _IDEMPOTENT and attempt < self.retries:
                    self._sleep(self._wait(attempt, {}))
                    attempt += 1
                    continue
                raise HttpError(f"{label} failed: no response from the API") from None
            if len(raw) > MAX_RESPONSE_BYTES:
                raise HttpError(f"{label}: response too large", status)
            return Response(status, headers, raw)

    def json(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        query: Mapping[str, object] | None = None,
    ) -> Any:
        """The decoded JSON body of one request."""
        return self.request(method, path, body=body, query=query).json()

    def paginate(
        self,
        path: str,
        *,
        query: Mapping[str, object] | None = None,
        per_page: int = 100,
        max_pages: int = 30,
        limit_param: str = "per_page",
    ) -> tuple[list[Any], bool]:
        """Every item of a list endpoint, page by page: ``(items, complete)``.

        Stops at the first page shorter than ``per_page``; ``complete`` is
        false when ``max_pages`` pages were read and more may exist.
        """
        items: list[Any] = []
        for page in range(1, max_pages + 1):
            params = {**(query or {}), limit_param: per_page, "page": page}
            data = self.json("GET", path, query=params)
            if not isinstance(data, list):
                raise HttpError(f"GET {path} did not return a list")
            items.extend(data)
            if len(data) < per_page:
                return items, True
        return items, False
