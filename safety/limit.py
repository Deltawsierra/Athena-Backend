"""How long a stop waits for the database, and what it says when it is not let in.

A stop's write needs a lock: on SQLite the one write lock of the whole database, on
PostgreSQL its row's. Somebody else can hold it -- a large ingest, a transaction left open
by hand -- and a stop waited as long as any write may, twenty seconds, and then answered a
bare 500.

:func:`limited` goes on every stop route where it is wired
(``tests/test_a_stop_not_let_in_says_so_in_two_seconds.py`` reads the list of them). For a
request judged a stop (:mod:`safety.stops`), no statement waits longer than
:data:`STOP_WAITS_AT_MOST_SECONDS` for a lock. One that would is refused, nothing is saved,
and the answer is :func:`not_in_force`.

It bounds what a stop waits. It does not put it in force.
"""

from __future__ import annotations

import functools
import logging
from contextlib import contextmanager

from django.db import DatabaseError, connection
from django.http import JsonResponse

from .stops import is_stop, view_name

#: The longest one statement of a stop waits for a lock.
STOP_WAITS_AT_MOST_SECONDS = 2.0
#: How long whoever sent an owed stop waits before sending it again.
RETRY_AFTER_SECONDS = 1

#: PostgreSQL's codes for a lock not given: not in time, or refused to end a deadlock.
_POSTGRESQL = frozenset({"55P03", "40P01"})
#: SQLite's: SQLITE_BUSY and SQLITE_LOCKED, each the low byte of its extended codes.
_SQLITE = frozenset({5, 6})


def lock_refused(exc) -> bool:
    """Whether the database raised ``exc`` because a lock was not given. The statement
    that waited for it then did nothing."""
    cause = getattr(exc, "__cause__", None)
    if not isinstance(exc, DatabaseError) or cause is None:
        return False
    code = getattr(cause, "sqlite_errorcode", None)
    return getattr(cause, "sqlstate", None) in _POSTGRESQL or (isinstance(code, int) and code & 0xFF in _SQLITE)


@contextmanager
def waiting_at_most(seconds):
    """While this runs, no statement of this connection waits longer than ``seconds`` for a
    lock; then the connection is as it was. Set on the driver's own connection, so it is no
    statement of the stop's. A failure to set it is logged, and the stop goes on."""
    put_back = None
    try:
        connection.ensure_connection()
        put_back = _set(connection, int(seconds * 1000))
    except Exception:  # noqa: BLE001 - a stop is made whether or not its wait could be bounded
        logging.getLogger(__name__).exception("a stop's wait for the database could not be bounded")
    try:
        yield
    finally:
        if put_back is not None:
            try:
                put_back()
            except Exception:  # noqa: BLE001 - the stop is made; a connection that cannot be put back is not used again
                connection.close()


def _set(own, milliseconds):
    raw = own.connection
    if own.vendor == "sqlite":
        before = int(raw.execute("PRAGMA busy_timeout").fetchone()[0])
        # Each names no table and writes no row: a pragma takes no parameter, so its digits
        # are formatted in, from an int.
        raw.execute(f"PRAGMA busy_timeout = {milliseconds:d}")  # not-a-decision-writer: an int, the wait
        return lambda: raw.execute(f"PRAGMA busy_timeout = {before:d}")  # not-a-decision-writer: an int, put back
    if own.vendor == "postgresql":
        def ask(value):
            with raw.cursor() as cursor:
                cursor.execute("SELECT current_setting('lock_timeout'), set_config('lock_timeout', %s, false)", [value])
                return cursor.fetchone()[0]

        before = ask(f"{milliseconds:d}ms")
        return lambda: ask(before)
    return None


def not_in_force_body(code="stop_owed", **more) -> dict:
    """What a stop says that the database did not let in: one shape for every stop. Whoever
    reads ``owed`` true sends the same request again."""
    return {
        "code": code,
        "in_force": False,
        "owed": True,
        "detail": (
            "NOT in force: nothing was saved. Something else is writing to the database and did not let this stop in "
            f"within {STOP_WAITS_AT_MOST_SECONDS:g} seconds. Send it again."
        ),
        **more,
    }


#: The headers of that answer. A 503, never a 202: nothing here keeps it.
NOT_IN_FORCE_HEADERS = {"Retry-After": str(RETRY_AFTER_SECONDS), "Cache-Control": "no-store"}


def say_owed(what) -> None:
    """Log that a stop was not let in, from another thread: a stop waits on no log sink."""
    try:
        from assurance.oplog import log_later

        log_later(logging.ERROR, "NOT in force: %s was not let into the database within %g s and was answered as owed",
                  what, STOP_WAITS_AT_MOST_SECONDS, logger_name=__name__)
    except Exception:  # noqa: BLE001 - the answer says it; only the log is missing
        logging.getLogger(__name__).error("NOT in force: %s was answered as owed", what)


def limited(view):
    """``view``, a stop route's: a stop made through it waits a bounded time for a lock, and
    says :func:`not_in_force_body` where it was refused one. Any other request, and any
    other failure -- which may have come after the stop was saved -- is as it was."""

    @functools.wraps(view)
    def bounded(request, *args, **kwargs):
        if not is_stop(request):
            return view(request, *args, **kwargs)
        try:
            with waiting_at_most(STOP_WAITS_AT_MOST_SECONDS):
                return view(request, *args, **kwargs)
        except DatabaseError as exc:
            if not lock_refused(exc):
                raise
            say_owed(view_name(request) or "a stop")
            return JsonResponse(not_in_force_body(), status=503, headers=NOT_IN_FORCE_HEADERS)

    bounded.waits_at_most = STOP_WAITS_AT_MOST_SECONDS
    return bounded
