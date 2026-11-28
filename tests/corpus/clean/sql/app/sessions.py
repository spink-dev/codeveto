"""Session storage: SQL kept in module constants and run with DB-API cursors."""

from __future__ import annotations

PURGE_EXPIRED = "delete from sessions where expires_at < now()"
TOUCH = "update sessions set last_seen = now() where id = %s"
BASE_SELECT = "select id, user_id, expires_at from sessions"


def purge_expired(conn) -> int:
    with conn.cursor() as cur:
        cur.execute(PURGE_EXPIRED)
        return cur.rowcount


def touch(conn, session_id: str) -> None:
    with conn.cursor() as cur:
        cur.execute(TOUCH, (session_id,))


def for_user(conn, user_id: str) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(BASE_SELECT + " where user_id = %s", (user_id,))
        return cur.fetchall()


def delete_label(count: int) -> str:
    """Text for the confirmation dialog."""
    return "delete from history" if count == 1 else f"delete {count} items from history"
