"""Writing a row, under the one lock of this package, and reading the rows of a thread back.

The lock is a row of a table of this package (:class:`~assurance.handovers.models.Turn`), written first
in each transaction that writes here. Whoever reads the rows to decide something writes what they
decided under the same lock, so no two decide from the same state, and the numbers of the rows rise
in the order in which the other side can see them. It is waited for :data:`LOCK_S` at most and never
held while anybody is asked over the network.

**No stop takes it, and it takes nothing a stop waits for.** It writes tables of this package alone,
and reads the others without a lock. On SQLite, where one lock covers the whole database, it is held
only for the reading and the inserts of one step."""

import contextlib
from collections import defaultdict
from collections.abc import Iterable

from django.db import DatabaseError, transaction
from django.db.models import F, Q
from mythos_core import handover as ho

from safety.limit import waiting_at_most

from .models import Row, Turn

LOCK_S = 2.0
_WRITING = "writing"


class NotWritten(Exception):
    """Nothing was written and nothing was given out. The same may be asked again."""


@contextlib.contextmanager
def alone(seconds: float = LOCK_S):
    try:
        with waiting_at_most(seconds), transaction.atomic():
            if not Turn.objects.filter(name=_WRITING).update(taken=F("taken") + 1):
                Turn(name=_WRITING).save(force_insert=True)
            yield
    except DatabaseError as exc:
        raise NotWritten(f"the handovers could not be written ({type(exc).__name__})") from None


def of(deployment: int, pair: str, handover: str | None = None) -> dict[str, list[Row]]:
    """The rows of each thread of a pair in their order, the stops of the deployment in every one."""
    mine = Q(pair=pair) if handover is None else Q(pair=pair, handover=handover)
    threads: dict[str, list[Row]] = defaultdict(list)
    stops = []
    for row in Row.objects.filter(mine | Q(pair=""), deployment_id=deployment):
        if row.pair:
            if row.handover not in threads:
                threads[row.handover] += stops
            threads[row.handover].append(row)
        else:
            stops.append(row)
            for rows in threads.values():
                rows.append(row)
    return dict(threads)


def last_own(rows: list[Row]) -> int:
    """The newest row of the thread's own, so that a stop does not stir every thread."""
    return max(row.pk for row in rows if row.pair)


def of_stops(deployment: int) -> list[Row]:
    return list(Row.objects.filter(deployment_id=deployment, pair=""))


def after_a_stop(known: list[Row], stopped: bool | None, marks: Iterable[str]) -> list[Row]:
    """The rows that what is on record of the stops calls for, not written yet: one ``stopped`` for
    each stop nobody wrote down, also for one that was lifted before anybody here looked, and one
    ``lifted`` when none stands. ``known`` are the deployment's rows of stops so far."""
    written = {row.mark for row in known if row.mark}
    new = [Row(what=ho.STOPPED, mark=mark) for mark in marks if mark not in written]
    stands = known[-1].what == ho.STOPPED if known else False
    if stopped and not stands and not new:
        new.append(Row(what=ho.STOPPED))
    if stopped is False and (stands or new):
        new.append(Row(what=ho.LIFTED))
    return new
