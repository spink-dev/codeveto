"""A fake forge API on 127.0.0.1 for publish tests (``urllib`` talks to a real local server).

Routes map ``(method, path)`` to a handler or a list of canned responses
(served in order, the last one repeating). Every request is recorded with
its method, path, query, headers and decoded JSON body.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

__all__ = ["Call", "FakeForge", "Reply", "fake_forge"]


@dataclass
class Reply:
    status: int = 200
    body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    raw: bytes | None = None


@dataclass
class Call:
    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    body: Any


Handler = Callable[[Call], Reply]


class FakeForge:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Handler | list[Reply]] = {}
        self.calls: list[Call] = []
        self.lock = threading.Lock()
        self.url = ""

    def route(self, method: str, path: str, *replies: Reply | Handler) -> None:
        if len(replies) == 1 and callable(replies[0]):
            self.routes[(method, path)] = replies[0]  # type: ignore[assignment]
        else:
            self.routes[(method, path)] = list(replies)  # type: ignore[arg-type]

    def json(self, method: str, path: str, body: Any, status: int = 200) -> None:
        self.route(method, path, Reply(status, body))

    def handle(self, call: Call) -> Reply:
        with self.lock:
            self.calls.append(call)
            entry = self.routes.get((call.method, call.path))
            if entry is None:
                return Reply(404, {"message": "Not Found"})
            if callable(entry):
                return entry(call)
            reply = entry[0]
            if len(entry) > 1:
                entry.pop(0)
            return reply

    def calls_to(self, method: str, path: str) -> list[Call]:
        return [c for c in self.calls if c.method == method and c.path == path]

    def writes(self) -> list[Call]:
        return [c for c in self.calls if c.method != "GET"]


def _make_handler(forge: FakeForge) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:  # keep test output quiet
            return

        def _serve(self) -> None:
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            body = json.loads(raw) if raw else None
            call = Call(
                self.command,
                parts.path,
                {k: v[-1] for k, v in parse_qs(parts.query).items()},
                {k.lower(): v for k, v in self.headers.items()},
                body,
            )
            reply = forge.handle(call)
            data = (
                reply.raw
                if reply.raw is not None
                else (b"" if reply.body is None else json.dumps(reply.body).encode())
            )
            self.send_response(reply.status)
            for key, value in reply.headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _serve

    return _Handler


@contextmanager
def fake_forge() -> Iterator[FakeForge]:
    forge = FakeForge()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(forge))
    forge.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield forge
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
