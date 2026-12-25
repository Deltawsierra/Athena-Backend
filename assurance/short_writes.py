"""Many rows written without holding a stop back.

A write transaction holds what a stop needs: on SQLite the one write lock of the whole
database, on PostgreSQL the rows it wrote. So a writer of many rows reads and computes with
no transaction open, writes a bounded number in each one (:func:`in_short_writes`), and
holds nothing between two (:func:`let_a_stop_in`)."""

from __future__ import annotations

import time

from django.db import connection, transaction

#: How long one transaction is meant to hold what it holds. By time and not by count: a
#: finding can be large and a machine busy, and what is written goes through the ORM, whose
#: own work is most of it. Two hundred findings held the lock for half a second.
AIM_SECONDS = 0.2

#: How many rows the first transaction writes, and the most any does. Each next one writes
#: twice as many while they take well under :data:`AIM_SECONDS`, and half as many once they
#: take longer.
FIRST = 25
AT_ONCE = 200

#: How long nothing is held between two transactions. SQLite's lock has no queue: whoever
#: waits for it asks again, at least every 100 ms (its default busy handler). A gap a little
#: longer is met by every stop that waits; a shorter one can be missed again and again.
GAP_SECONDS = 0.11


def let_a_stop_in() -> None:
    """Hold nothing for :data:`GAP_SECONDS`. Inside a caller's open transaction, nothing:
    what is held there is held until the caller ends it. On PostgreSQL, nothing: a lock
    there has a queue."""
    if connection.vendor == "sqlite" and not connection.in_atomic_block:
        time.sleep(GAP_SECONDS)


def in_short_writes(rows, write) -> None:
    """``write`` the ``rows`` some at a time, each time in a transaction of its own that
    lasts about :data:`AIM_SECONDS`, holding nothing between two. ``write`` is given what
    was read and computed before, and does nothing but write.

    Inside a caller's open transaction, in that one, :data:`AT_ONCE` at a time: nothing is
    let go there before it ends, and it is what undoes a write that fails."""
    rows = list(rows)
    if connection.in_atomic_block:
        for start in range(0, len(rows), AT_ONCE):
            write(rows[start:start + AT_ONCE])
        return
    start, at_once = 0, min(FIRST, AT_ONCE)
    while start < len(rows):
        began = time.monotonic()
        with transaction.atomic():
            write(rows[start:start + at_once])
        took = time.monotonic() - began
        start += at_once
        if took > AIM_SECONDS:
            at_once = max(1, at_once // 2)
        elif took < AIM_SECONDS / 3:
            at_once = min(AT_ONCE, at_once * 2)
        let_a_stop_in()
