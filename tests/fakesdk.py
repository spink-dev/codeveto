"""Stand-ins for the ``anthropic`` and ``openai`` SDK modules, fed with recorded responses.

They reproduce what the adapters rely on: the client constructors and
``with_options``, ``beta.models.retrieve``, ``beta.messages.stream(...)`` as
a context manager with ``get_final_message()``, ``chat.completions.create``,
and each SDK's exception hierarchy (status errors carry ``status_code`` and
``body``; the timeout error is a connection error). Responses are the
recorded JSON in ``tests/data/ai/`` turned into attribute objects, as the
SDKs' pydantic models expose them. Every call is recorded; nothing touches a
network.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

__all__ = ["FakeAnthropic", "FakeOpenAI", "objectify", "recorded"]

DATA = Path(__file__).parent / "data" / "ai"


def recorded(provider: str, name: str) -> Any:
    """A recorded response (raw JSON data) from ``tests/data/ai/<provider>.json``."""
    return json.loads((DATA / f"{provider}.json").read_text("utf-8"))[name]


def objectify(value: Any) -> Any:
    """JSON data as nested attribute objects (lists stay lists)."""
    if isinstance(value, dict):
        return SimpleNamespace(**{k: objectify(v) for k, v in value.items()})
    if isinstance(value, list):
        return [objectify(v) for v in value]
    return value


def _errors(module: ModuleType, base_name: str) -> None:
    base = type(base_name, (Exception,), {})
    api = type("APIError", (base,), {})

    def status_init(
        self: Any, message: str = "", *, status_code: int = 400, body: Any = None
    ) -> None:
        Exception.__init__(self, message)
        self.message = message
        self.status_code = status_code
        self.body = body

    status = type("APIStatusError", (api,), {"__init__": status_init})
    module.__dict__.update({base_name: base, "APIError": api, "APIStatusError": status})
    for name, code in (
        ("BadRequestError", 400),
        ("AuthenticationError", 401),
        ("PermissionDeniedError", 403),
        ("NotFoundError", 404),
        ("RateLimitError", 429),
        ("InternalServerError", 500),
    ):

        def init(self: Any, message: str = "", *, body: Any = None, _code: int = code) -> None:
            status_init(self, message, status_code=_code, body=body)

        module.__dict__[name] = type(name, (status,), {"__init__": init})
    connection = type("APIConnectionError", (api,), {})
    module.__dict__["APIConnectionError"] = connection
    module.__dict__["APITimeoutError"] = type("APITimeoutError", (connection,), {})


class _Stream:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome

    def __enter__(self) -> _Stream:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def get_final_message(self) -> Any:
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return objectify(self.outcome)


class FakeAnthropic:
    """A fake ``anthropic`` module: set ``model_info`` and ``messages`` (data or exceptions)."""

    def __init__(self) -> None:
        self.module = ModuleType("anthropic")
        _errors(self.module, "AnthropicError")
        self.model_info: Any = recorded("claude", "model_info")
        self.messages: list[Any] = []
        self.construct_error: BaseException | None = None
        self.calls: list[tuple[str, dict[str, Any]]] = []
        fake = self

        class Client:
            base_url = "https://api.anthropic.com"

            def __init__(self, **kwargs: Any) -> None:
                if fake.construct_error is not None:
                    raise fake.construct_error
                fake.calls.append(("Anthropic", kwargs))
                self.beta = SimpleNamespace(
                    models=SimpleNamespace(retrieve=self._retrieve),
                    messages=SimpleNamespace(stream=self._stream),
                )

            def with_options(self, **kwargs: Any) -> Client:
                fake.calls.append(("with_options", kwargs))
                return self

            def _retrieve(self, model_id: str, **kwargs: Any) -> Any:
                fake.calls.append(("models.retrieve", {"model_id": model_id, **kwargs}))
                if isinstance(fake.model_info, BaseException):
                    raise fake.model_info
                return objectify(fake.model_info)

            def _stream(self, **kwargs: Any) -> _Stream:
                fake.calls.append(("messages.stream", kwargs))
                outcome = fake.messages.pop(0)
                if isinstance(outcome, BaseException) and getattr(outcome, "_on_open", False):
                    raise outcome
                return _Stream(outcome)

        self.module.Anthropic = Client  # type: ignore[attr-defined]

    def error(self, name: str, message: str = "", **kwargs: Any) -> BaseException:
        return getattr(self.module, name)(message, **kwargs)

    def stream_calls(self) -> list[dict[str, Any]]:
        return [kw for name, kw in self.calls if name == "messages.stream"]


class FakeOpenAI:
    """A fake ``openai`` module: set ``completions`` (data or exceptions)."""

    def __init__(self) -> None:
        self.module = ModuleType("openai")
        _errors(self.module, "OpenAIError")
        self.completions: list[Any] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        fake = self

        class Client:
            def __init__(self, **kwargs: Any) -> None:
                fake.calls.append(("OpenAI", kwargs))
                self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

            def with_options(self, **kwargs: Any) -> Client:
                fake.calls.append(("with_options", kwargs))
                return self

            def _create(self, **kwargs: Any) -> Any:
                fake.calls.append(("chat.completions.create", kwargs))
                outcome = fake.completions.pop(0)
                if isinstance(outcome, BaseException):
                    raise outcome
                return objectify(outcome)

        self.module.OpenAI = Client  # type: ignore[attr-defined]

    def error(self, name: str, message: str = "", **kwargs: Any) -> BaseException:
        return getattr(self.module, name)(message, **kwargs)

    def create_calls(self) -> list[dict[str, Any]]:
        return [kw for name, kw in self.calls if name == "chat.completions.create"]

    def client_kwargs(self) -> dict[str, Any]:
        return next(kw for name, kw in self.calls if name == "OpenAI")
