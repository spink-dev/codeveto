"""Order storage on top of a DB-API connection."""

from __future__ import annotations

from collections.abc import Sequence

_BASE_UPDATE = "UPDATE orders SET status = %s"


class OrderRepository:
    def __init__(self, conn) -> None:
        self._conn = conn

    def cancel(self, order_ids: Sequence[int]) -> int:
        """Cancel the given orders; returns how many changed."""
        sql = _BASE_UPDATE + " WHERE id = ANY(%s)"
        with self._conn.cursor() as cur:
            cur.execute(sql, ("cancelled", list(order_ids)))
            return cur.rowcount

    def purge_expired_sessions(self) -> None:
        with self._conn.cursor() as cur:
            cur.execute("DELETE FROM sessions WHERE expires_at < now()")

    def archive(self, before: str) -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM orders
                 WHERE created_at < %s
                RETURNING id
                """,
                (before,),
            )

    def describe(self) -> str:
        return "Delete from the cart, update the totals, drop the empty lines."
