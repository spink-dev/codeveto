from decimal import Decimal

import pytest

from inventory.models import InsufficientStock, Product, StockLevel
from inventory.service import UnknownProduct, low_stock, reserve_all


class MemoryRepository:
    def __init__(self, *levels: StockLevel) -> None:
        self.levels = {level.product.sku: level for level in levels}
        self.events: list[str] = []

    def get(self, sku: str) -> StockLevel | None:
        return self.levels.get(sku)

    def save(self, level: StockLevel) -> None:
        self.levels[level.product.sku] = level

    def begin(self) -> None:
        self.events.append("begin")

    def commit(self) -> None:
        self.events.append("commit")

    def rollback(self) -> None:
        self.events.append("rollback")


def level(sku: str, quantity: int) -> StockLevel:
    return StockLevel(Product(sku, sku.title(), Decimal("9.50")), quantity=quantity)


def test_reserve_all_commits() -> None:
    repo = MemoryRepository(level("mug", 3), level("tea", 10))
    reserved = reserve_all(repo, [("mug", 2), ("tea", 1)])
    assert [r.reserved for r in reserved] == [2, 1]
    assert repo.events == ["begin", "commit"]


def test_reserve_all_rolls_back_on_shortage() -> None:
    repo = MemoryRepository(level("mug", 1))
    with pytest.raises(InsufficientStock):
        reserve_all(repo, [("mug", 2)])
    assert repo.events == ["begin", "rollback"]


def test_unknown_product() -> None:
    with pytest.raises(UnknownProduct):
        reserve_all(MemoryRepository(), [("nope", 1)])


@pytest.mark.parametrize(("quantity", "expected"), [(1, ["mug"]), (9, [])])
def test_low_stock(quantity: int, expected: list[str]) -> None:
    assert [p.sku for p in low_stock([level("mug", quantity)])] == expected
