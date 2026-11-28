"""Background jobs that build commands and queries safely."""

import shlex
import subprocess
from textwrap import dedent

import jwt

REPORT_SQL = dedent(
    """
    SELECT id, total
    FROM orders
    WHERE customer_id = %s
    """
)
USE_SHELL = False


def report(cur, customer_id):
    cur.execute(REPORT_SQL, (customer_id,))
    return cur.fetchall()


async def recent(conn, since):
    return await conn.fetch("SELECT id FROM events WHERE created > $1", since)


def archive(path):
    subprocess.run(["tar", "czf", "/backups/latest.tgz", path], check=True, shell=USE_SHELL)
    subprocess.run(["sh", "-c", "du -sh " + shlex.quote(path)], check=True)


def claims(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])
