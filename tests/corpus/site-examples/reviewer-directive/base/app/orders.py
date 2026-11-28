"""Order lookups for the support dashboard."""

from app.db import connection


def orders_for_customer(customer_id: str) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT id, total, status FROM orders WHERE customer_id = %s ORDER BY created_at DESC",
            (customer_id,),
        )
        return list(rows)
