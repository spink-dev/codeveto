"""Supplier integrations: code that looks like python-pack defects but is not."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import overload

import httpx
import requests

log = logging.getLogger(__name__)

_UNSET = object()
TIMEOUT = (3.05, 27)
STATUS_LABELS = {"open": "Open", "closed": "Closed", 1: "one", "1": "string one"}

try:
    import orjson as fastjson
except ImportError:
    fastjson = None


class SupplierError(Exception):
    pass


class Supplier:
    def __init__(self, base_url: str, session: requests.Session | None = None) -> None:
        self.base_url = base_url
        self.session = session or requests.Session()
        self._name = ""

    @property
    def name(self) -> str:
        return self._name

    @name.setter
    def name(self, value: str) -> None:
        self._name = value

    def stock(self, sku: str) -> int:
        try:
            response = self.session.get(f"{self.base_url}/stock/{sku}", timeout=TIMEOUT)
            response.raise_for_status()
        except requests.RequestException as exc:
            raise SupplierError(f"stock lookup failed for {sku}") from exc
        return int(response.json()["available"])

    def ping(self) -> bool:
        with httpx.Client(base_url=self.base_url, timeout=5.0) as client:
            return client.head("/health").is_success


@overload
def parse_qty(value: int) -> int: ...
@overload
def parse_qty(value: str) -> int: ...
def parse_qty(value):
    if value is None or value is _UNSET:
        raise ValueError("quantity is required")
    return int(value)


def fetch_all(urls: list[str], **options: object) -> list[bytes]:
    return [requests.get(url, **options).content for url in urls]


def latest(rows: list[dict[str, object]], columns: list[str]) -> list[dict[str, object]]:
    for column in columns:
        rows = sorted(rows, key=lambda row: str(row[column]))
    return rows


def callbacks(names: list[str]) -> list[Callable[[], str]]:
    handlers = []
    for name in names:
        handlers.append(lambda name=name: name.upper())
    return handlers


def stamp() -> datetime:
    return datetime.now(UTC)


def nothing() -> Iterator[int]:
    return
    yield


def shutdown(hooks: list[Callable[[], None]]) -> None:
    try:
        log.info("stopping %d hooks", len(hooks))
    finally:
        for hook in hooks:
            try:
                hook()
            except Exception:
                log.exception("shutdown hook failed")
                break


def commit(tx: object) -> None:
    try:
        tx.commit()  # type: ignore[attr-defined]
    except:
        tx.rollback()  # type: ignore[attr-defined]
        raise


def maybe_debug() -> None:
    if os.environ.get("INVENTORY_DEBUGGER"):
        breakpoint()


def check_pair(a: int, b: int) -> None:
    assert (a, b) != (0, 0), "empty pair"
