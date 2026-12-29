"""The handovers cannot use up the threads of a process.

At most :data:`AT_ONCE` of the eight are in this package at any moment, the wire's among them; the
next caller is told 503 at once and nothing was done. Two of the eight answer nothing but stops
(``serve.sh``). Each answer here waits for the engine, and one that hangs holds these and no more."""

from __future__ import annotations

import functools
import threading

from django.db import DatabaseError
from django.http import JsonResponse

from . import rows

AT_ONCE = 2
_rooms = threading.BoundedSemaphore(AT_ONCE)


def in_a_room(view):
    """``view`` on one of :data:`AT_ONCE` threads, or 503 at once."""

    @functools.wraps(view)
    def held(*args, **kwargs):
        if not _rooms.acquire(blocking=False):
            return _later(f"{AT_ONCE} others are reading handovers; nothing was done")
        try:
            return view(*args, **kwargs)
        except rows.NotWritten as exc:
            return _later(f"{exc}; nothing was done")
        except DatabaseError as exc:
            return _later(f"the database did not answer ({type(exc).__name__}); nothing was done")
        finally:
            _rooms.release()

    return held


def _later(why: str) -> JsonResponse:
    return JsonResponse({"detail": why}, status=503, headers={"Retry-After": "2", "Cache-Control": "no-store"})
