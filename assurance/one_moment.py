"""Many reads that see one state of the database.

Without this, each query of a long read sees what was committed when it began, and an answer made of
twenty of them may describe a state that never was. :func:`one_moment` gives every read made in it
the same snapshot:

- on PostgreSQL a transaction that is ``REPEATABLE READ`` and ``READ ONLY``: a write in it is refused;
- on SQLite a transaction that begins ``DEFERRED``. This service begins its own ``IMMEDIATE``, which
  takes the one write lock of the whole database, and a stop needs that lock. A deferred one takes
  none as long as it only reads, and nothing in it may write.

It takes no lock a stop waits for. Inside a transaction somebody else opened it can change nothing,
and what is read is what that transaction sees: a route that needs one moment is marked so that no
request transaction wraps it.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from django.db import connection, transaction


@contextmanager
def one_moment() -> Iterator[None]:
    if connection.in_atomic_block:
        yield
        return
    lite = connection.vendor == "sqlite"
    mode = connection.transaction_mode if lite else None
    if lite:
        connection.ensure_connection()
        connection.transaction_mode = "DEFERRED"
    try:
        with transaction.atomic():
            if lite:
                connection.transaction_mode = mode
            elif connection.vendor == "postgresql":
                with connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            yield
    finally:
        if lite:
            connection.transaction_mode = mode
