"""Stock operations backed by a repository."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Protocol

from inventory.models import InsufficientStock, Product, StockLevel

log = logging.getLogger(__name__)


class Repository(Protocol):
    def get(self, sku: str) -> StockLevel | None: ...

    def save(self, level: StockLevel) -> None: ...

    def begin(self) -> None: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...


class UnknownProduct(LookupError):
    pass


@contextmanager
def transaction(repo: Repository) -> Iterator[Repository]:
    repo.begin()
    try:
        yield repo
    except Exception:
        repo.rollback()
        raise
    else:
        repo.commit()


def reserve_all(repo: Repository, order: Iterable[tuple[str, int]]) -> list[StockLevel]:
    """Reserve every line of an order, or nothing at all."""
    reserved: list[StockLevel] = []
    with transaction(repo):
        for sku, amount in order:
            level = repo.get(sku)
            if level is None:
                raise UnknownProduct(sku)
            try:
                level.reserve(amount)
            except InsufficientStock as exc:
                log.warning("cannot reserve %s x%d: %s", sku, amount, exc)
                raise
            repo.save(level)
            reserved.append(level)
    return reserved


def low_stock(levels: Iterable[StockLevel], threshold: int = 5) -> list[Product]:
    return sorted(
        (level.product for level in levels if level.free < threshold),
        key=lambda product: product.sku,
    )
