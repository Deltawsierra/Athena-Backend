"""Many reads that see one state of the database, where that holds nobody back.

Without this, each query of a long read sees what was committed when it began, and an answer made of
many of them may describe a state that never was. :func:`one_moment` gives the reads made in it one
snapshot where it can, and hands back whether it did (:class:`Reads`):

- on PostgreSQL a transaction that is ``REPEATABLE READ`` and ``READ ONLY``: it takes no lock that a
  write waits for, and a write in it is refused;
- on SQLite in the journal mode ``wal``, a transaction that begins ``DEFERRED``: there a writer does
  not wait for a reader. This service begins its own ``IMMEDIATE``, which takes the one write lock of
  the whole database, and a stop needs that lock.

**Everywhere else there is no snapshot.** In SQLite's other journal modes an open read holds a shared
lock, and the commit of a stop waits for it until it gives up. So the mode is asked for first, with no
transaction open, and unless the answer is ``wal`` each read stands alone and is over when it is read:
also where the mode cannot be read, and on a database this module does not know. The reads then
follow one another, and whoever shows them has to say so. A reader that goes through its rows while it
works holds that lock as long; :func:`in_whole_batches` reads them without.

Inside a transaction somebody else opened, nothing is known of what it sees. This module opens nothing
there, sets nothing on it, and answers :data:`NOT_KNOWN`. A route that needs one moment is marked so
that no request transaction wraps it.

**It has an end.** A snapshot that stays open keeps SQLite's log growing and keeps PostgreSQL from
cleaning up. After ``seconds`` the next read is refused and a read under way is broken off, with
:class:`TookTooLong`. Work between two reads is not broken off: it is held at the next one, and on
PostgreSQL the server ends a transaction that stays idle for that long.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from django.db import DatabaseError, connection, transaction

ONE, EACH, NOT_KNOWN = "one_snapshot", "one_after_the_other", "not_known"
#: How many steps of SQLite's machine lie between two looks at the clock.
_STEPS = 20_000
#: What ends a part of a transaction, and is never refused.
_ENDS = ("SAVEPOINT", "RELEASE", "ROLLBACK")


@dataclass(frozen=True)
class Reads:
    """What the reads made in :func:`one_moment` saw: :data:`ONE`, :data:`EACH` or :data:`NOT_KNOWN`."""

    see: str


class TookTooLong(Exception):
    """The reads were not over in the time they had."""


def _snapshot_holds_nobody_back() -> bool:
    if connection.vendor == "postgresql":
        return True
    if connection.vendor != "sqlite":
        return False
    try:
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode")
            row = cursor.fetchone()
    except DatabaseError:
        return False
    return row is not None and str(row[0]).lower() == "wal"


class _Clock:
    def __init__(self, seconds: float) -> None:
        self.seconds, self.ends, self.said = seconds, time.monotonic() + seconds, False

    def over(self) -> bool:
        return time.monotonic() >= self.ends

    def before_each(self, execute, sql, params, many, context):
        if self.over() and not str(sql).lstrip().upper().startswith(_ENDS):
            raise TookTooLong
        return execute(sql, params, many, context)  # not-a-decision-writer: another's statement, handed on as it came

    def while_one_runs(self) -> int:
        """SQLite breaks the statement off where this is not 0: once, so that what ends the transaction can run."""
        if self.said or not self.over():
            return 0
        self.said = True
        return 1


@contextmanager
def _snapshot(clock: _Clock) -> Iterator[None]:
    lite, mode = connection.vendor == "sqlite", None
    if lite:
        mode, connection.transaction_mode = connection.transaction_mode, "DEFERRED"
    try:
        with transaction.atomic():
            if lite:
                connection.transaction_mode = mode
            else:
                most = f"{max(1, int(clock.seconds * 1000))}ms"
                with connection.cursor() as cursor:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                    # For this transaction alone, as SET LOCAL is.
                    cursor.execute(
                        "SELECT set_config('statement_timeout', %s, true), set_config('idle_in_transaction_session_timeout', %s, true)",
                        [most, most])
            yield
    finally:
        if lite:
            connection.transaction_mode = mode


@contextmanager
def one_moment(seconds: float) -> Iterator[Reads]:
    """Reads that share one snapshot where that holds nobody back, over after ``seconds``."""
    clock = _Clock(seconds)
    connection.ensure_connection()
    anothers = connection.in_atomic_block or not connection.get_autocommit()
    shared = not anothers and _snapshot_holds_nobody_back()
    lite = connection.connection if connection.vendor == "sqlite" else None
    if lite is not None:
        lite.set_progress_handler(clock.while_one_runs, _STEPS)
    try:
        with connection.execute_wrapper(clock.before_each):
            if shared:
                with _snapshot(clock):
                    yield Reads(ONE)
            else:
                yield Reads(NOT_KNOWN if anothers else EACH)
    except DatabaseError as broken_off:
        if clock.over():
            raise TookTooLong from broken_off
        raise
    finally:
        if lite is not None:
            lite.set_progress_handler(None, 0)


def in_whole_batches(rows, size: int) -> Iterator:
    """The rows of the query ``rows`` in its order, ``size`` read at a time and each batch to its end, so
    that no read is open while the caller works on one. The memory of ``iterator(chunk_size=size)``,
    and a query more for each batch. A row removed meanwhile is left out."""
    keys = list(rows.values_list("pk", flat=True))
    whole = rows.model._default_manager.all()
    if rows.query.select_related:
        whole = whole.select_related(*rows.query.select_related)
    for start in range(0, len(keys), size):
        some = keys[start : start + size]
        found = whole.in_bulk(some)
        yield from (found[key] for key in some if key in found)
