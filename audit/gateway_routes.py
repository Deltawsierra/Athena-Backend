"""What each route does with a request the gateway got no decision for: it goes on, or it waits.

The engine that judges a request can be gone, slow or answering nonsense. Every request then goes
on, unjudged and counted (:mod:`audit.unanswered`). That is what a route does until an admin has
chosen otherwise for it, beforehand: ``wait`` means that such a request is refused for now, with
nothing done, and may be sent again.

**What no choice reaches** (:func:`outside`): every route that has a stop on it, every way to a
stop, signing in, the two probes, the gateway's own pages and the admin site. No choice is taken
for one, and a row that names one is never read as a choice. A stop does not come here at all: the
gateway leads it past itself before it asks the engine (:mod:`safety.stops`).

**A press ends it.** "This process refuses nothing from now on" is what the press that turns
blocking off promises (:mod:`safety.gateway`), so it ends every wait chosen before it: at once in
the process that took it, and in each other one with its next read. A choice made after the press
holds again. The press reads none of this and waits for none of it.

A request reads a set in memory (:func:`waits`). A thread of its own reads the choices about every
second. A process that has not read them yet, or not for :data:`STALE_AFTER_SECONDS`, lets every
request go on: it cannot know then what was chosen, or whether somebody pressed.

A choice is a row that is never rewritten, with who made it, when and why.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from typing import NamedTuple

from django.apps import apps
from django.db import connections
from django.db.models import Max

from safety import degraded, gateway, stops

from . import unanswered

logger = logging.getLogger(__name__)

GO_ON, WAIT = "go_on", "wait"
CHOICES = (GO_ON, WAIT)
#: How often the choices are read: with one that waits on record, and with none.
READ_EVERY_SECONDS = 1.0
READ_EVERY_SECONDS_WITH_NONE = 5.0
STALE_AFTER_SECONDS = 10.0
#: When a caller is asked to send a held request again.
RETRY_AFTER_SECONDS = 5

#: Routes no choice is taken for beside the stops and the ways to one, and why.
_OUTSIDE = {
    "health": "a probe: held, it would take this service away from its users",
    "readiness": "a probe: held, it would take this service away from its users",
    "contracts-take-back": "what a customer takes back is in force at once, and waits for nothing",
    "gateway-routes": "where these choices are made and taken back",
}


class _Kept(NamedTuple):
    read_at: float
    presses: int
    waiting: frozenset


_KEPT: list = [None]
_FOLLOWER: list = []
_STARTING = [threading.Lock()]


def outside(name: str | None) -> str | None:
    """Why no choice is taken for the route ``name``, or None where one is."""
    if name is None:
        return "no route of this service"
    if name in stops.EXEMPT_ROUTES or name.startswith("failsafe:"):
        return "a stop is on this route, and a stop always passes"
    if name in stops.WAYS_TO_A_STOP or name in unanswered.NEVER_WAITS:
        return "a person goes through it to reach a stop, and it always passes"
    if name.startswith("admin:"):
        return "the admin site, from which work can be stopped too"
    return _OUTSIDE.get(name)


def choosable() -> dict[tuple[str, str], str]:
    """Each route and method a choice is taken for, and the kind of operation it is."""
    return {
        (name, method): klass
        for name, methods in sorted(degraded.ROUTES.items()) if outside(name) is None
        for method, klass in sorted(methods.items()) if method != "ANY"
    }


def waits(request) -> bool:
    """Whether ``request``, which has no decision, is held for now. Reads memory only."""
    kept, name = _KEPT[0], stops.view_name(request)
    if kept is None or outside(name) is not None:
        return False
    if time.monotonic() - kept.read_at > STALE_AFTER_SECONDS or kept.presses != gateway.presses()[0]:
        return False
    method = (request.method or "").upper()
    return (name, "GET" if method == "HEAD" else method) in kept.waiting


# ------------------------------------------------------------------------- the choices


def in_force() -> dict[tuple[str, str], object]:
    """The newest choice of each route and method on record."""
    from .models import GatewayRouteChoice

    newest = GatewayRouteChoice.objects.order_by().values("route", "method").annotate(last=Max("id")).values("last")
    return {(row.route, row.method): row for row in GatewayRouteChoice.objects.filter(id__in=newest)}


def pressed_at():
    """When a person last turned blocking off, as recorded, or None."""
    from safety.models import GatewayModeChange

    return GatewayModeChange.objects.filter(why="turned_off").order_by("-at").values_list("at", flat=True).first()


def ended(row, at) -> bool:
    """Whether a press at ``at`` ended this choice to wait."""
    return row.choice == WAIT and at is not None and row.at <= at


def load() -> None:
    """Read the choices into this process."""
    began, (presses, owed) = time.monotonic(), gateway.presses()
    rows, at = in_force(), pressed_at()
    waiting = frozenset() if owed else frozenset(
        key for key, row in rows.items() if row.choice == WAIT and not ended(row, at) and outside(row.route) is None)
    _KEPT[0] = _Kept(began, presses, waiting)


def _follow() -> None:
    apps.ready_event.wait()
    said_at = 0.0
    while True:
        try:
            load()
        except Exception as exc:  # noqa: BLE001 - whatever it is, it is read again, and no request waits for it
            if time.monotonic() >= said_at:
                said_at = time.monotonic() + gateway.SAY_AGAIN_SECONDS
                logger.error("Which routes wait without a decision could not be read (%s); it is read again, and after "
                             "%g s without it every request goes on", type(exc).__name__, STALE_AFTER_SECONDS)
        finally:
            connections.close_all()
        kept = _KEPT[0]
        time.sleep(READ_EVERY_SECONDS if kept is not None and kept.waiting else READ_EVERY_SECONDS_WITH_NONE)


def follow() -> None:
    """Have this process follow the choices, from its first request that is no stop. Waits for
    nothing and never raises. A test process and a management command do not follow them."""
    if _FOLLOWER and _FOLLOWER[0][0] == os.getpid():
        return
    from pentest.owed_stops import wanted

    if "pytest" in sys.modules or not wanted() or not _STARTING[0].acquire(blocking=False):
        return
    try:
        if not (_FOLLOWER and _FOLLOWER[0][0] == os.getpid()):
            thread = threading.Thread(target=_follow, name="gateway-routes", daemon=True)
            thread.start()
            _FOLLOWER[:] = [(os.getpid(), thread)]
    except RuntimeError as exc:
        logger.error("Which routes wait could not be followed in this process (%s)", type(exc).__name__)
    finally:
        _STARTING[0].release()


def _after_fork_in_child() -> None:
    _STARTING[0] = threading.Lock()
    _FOLLOWER.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
