"""Generic helpers written with Python 3.12 syntax (PEP 695, PEP 701)."""

from collections.abc import Callable, Iterable

type Pair[T] = tuple[T, T]
type Index[K, V] = dict[K, list[V]]


def group_by[K, V](items: Iterable[V], key: Callable[[V], K]) -> Index[K, V]:
    groups: Index[K, V] = {}
    for item in items:
        groups.setdefault(key(item), []).append(item)
    return groups


def bounds[T: (int, float)](values: Iterable[T]) -> Pair[T]:
    ordered = sorted(values)
    return ordered[0], ordered[-1]


class Registry[T]:
    def __init__(self) -> None:
        self._items: dict[str, T] = {}

    def add(self, name: str, item: T) -> None:
        self._items[name] = item

    def describe(self) -> str:
        names = ", ".join(sorted(self._items))
        return f"registry with {len(self._items)} items: {f"{names}" if names else "none"}"


def label(record: dict[str, str]) -> str:
    return f"{record["sku"]} ({record.get("name", "unnamed")})"
