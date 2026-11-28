"""Domain models for the inventory service."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal


class Status(enum.StrEnum):
    ACTIVE = "active"
    DISCONTINUED = "discontinued"


@dataclass(frozen=True, slots=True)
class Product:
    sku: str
    name: str
    price: Decimal
    status: Status = Status.ACTIVE
    tags: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.sku:
            raise ValueError("a product needs a SKU")
        if self.price < 0:
            raise ValueError(f"price of {self.sku} must not be negative")

    @property
    def available(self) -> bool:
        return self.status is Status.ACTIVE


@dataclass(slots=True)
class StockLevel:
    product: Product
    quantity: int = 0
    reserved: int = 0
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def free(self) -> int:
        return max(self.quantity - self.reserved, 0)

    def reserve(self, amount: int) -> None:
        if amount <= 0:
            raise ValueError("reserve a positive amount")
        if amount > self.free:
            raise InsufficientStock(self.product.sku, requested=amount, free=self.free)
        self.reserved += amount
        self.updated_at = datetime.now(UTC)


class InsufficientStock(Exception):
    def __init__(self, sku: str, *, requested: int, free: int) -> None:
        super().__init__(f"{sku}: requested {requested}, only {free} free")
        self.sku = sku
        self.requested = requested
        self.free = free
