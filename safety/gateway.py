"""Whether the gateway blocks or watches, who changed that and when, and the one press that ends blocking.

Two things can each say watch, and either is enough: the setting ``DEFENDER_MONITOR_ONLY``, and a
press of one person (``POST /api/audit/gateway/watch/``). A press is a stop (:mod:`safety.stops`):
the gateway never judges it and no throttle holds it. It is in force in the process that takes it
before anything is read or written. Then it is recorded, and every other process that serves
follows within about :data:`READ_EVERY_SECONDS`. It lasts: neither a restart nor the setting undoes
it. Only ``manage.py gateway_block`` does, and that records who ran it.

A press that the database does not let in is kept here and written again until it is in. The answer
says so, because until then the other processes go on as they were, and a restart would forget it.

A request reads two values in memory, and nothing else. A process that serves watches until it has
read the record once: it cannot know before then that nobody turned blocking off.

Each change is a row of ``GatewayModeChange``, which is never rewritten, and so is the mode a
process starts in when it is another than the last one recorded. A row says who, or that a setting
did. It does not say that anybody approved blocking: nothing here records an approval.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import uuid

from django.apps import apps
from django.conf import settings
from django.db import IntegrityError, connections, transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

#: What the engine is told of this gateway with every request, in the core's words
#: (``mythos_core.action_assurance.gate``; a test holds the two together): whether it acts on
#: the answer or only watches. An engine that is not told takes a gateway as watching, and
#: holds no address for it.
SHADOW, ENFORCING = "SHADOW", "ENFORCING"
#: How often a process that serves reads whether somebody turned blocking off or on.
READ_EVERY_SECONDS = 1.0
#: How often it says again that it cannot read that.
SAY_AGAIN_SECONDS = 60.0
KEEPER_THREAD = "gateway-mode"

_GUARD = threading.Lock()  # held for a few assignments, never while anything is read or written
_OFF = [False]  # a person turned blocking off
_READ = [True]  # the record has been read here; a process that serves starts with False (on_ready)
_PRESSES = [0]  # how many presses this process took: a read that began before one never undoes it
_OWED: list[dict] = []  # presses taken here that are not recorded yet

_WANTED = [False]
_WAKE = threading.Event()
_KEEPER: list = []


def watches_by_setting() -> bool:
    return bool(getattr(settings, "DEFENDER_MONITOR_ONLY", True))


def blocks(allowed_by_setting: bool) -> bool:
    """Whether the gateway refuses what the engine would refuse. Read in memory."""
    return allowed_by_setting and _READ[0] and not _OFF[0]


def mode() -> str:
    return ENFORCING if blocks(not watches_by_setting()) else SHADOW


# --------------------------------------------------------------------------- the press


def watch_now(user) -> dict:
    """End blocking in this process, now, and return the change to record. Reads and writes
    nothing outside memory."""
    before = mode()
    change = {
        "change": uuid.uuid4(), "at": timezone.now(), "before": before, "mode": SHADOW, "why": "turned_off",
        "by_pk": user.pk, "by_username": user.get_username()[:150],
    }
    with _GUARD:
        _OFF[0] = True
        _PRESSES[0] += 1
        _OWED.append(change)
    return change


def record(change: dict) -> None:
    """Write a change of this process, once however often it is asked for."""
    from .models import GatewayModeChange

    try:
        with transaction.atomic():  # a refused insert undoes itself and nothing around it
            GatewayModeChange(**change).save()
    except IntegrityError:
        if not GatewayModeChange.objects.filter(change=change["change"]).exists():
            raise
    with _GUARD:
        if change in _OWED:
            _OWED.remove(change)


def owed() -> None:
    """A press of this process is not recorded: have the keeper write it. Waits for nothing."""
    if _WANTED[0]:
        start()
    _WAKE.set()


# --------------------------------------------------------------------------- the keeper


def look() -> None:
    """Record what is owed, and take over what other processes recorded."""
    from .models import GatewayModeChange

    for change in list(_OWED):
        record(change)
    presses = _PRESSES[0]
    last = GatewayModeChange.objects.filter(why__in=("turned_off", "turned_on")).order_by("-pk")
    turned_off = last.values_list("why", flat=True).first() == "turned_off"
    with _GUARD:
        if presses == _PRESSES[0]:
            _OFF[0], _READ[0] = turned_off, True


def say_how_it_starts() -> None:
    """Record the mode this process starts in, if it is another than the last one recorded, and
    say in the log that nobody approved it where it blocks."""
    from .models import GatewayModeChange

    now = mode()
    if now == ENFORCING:
        logger.error("The gateway blocks by a setting. No named person approved it. "
                     "POST /api/audit/gateway/watch/ ends it at once.")
    last = GatewayModeChange.objects.order_by("-pk").values_list("pk", "mode").first()
    if last is not None and last[1] == now:
        return
    try:
        # Several processes start at once: the first one's row stands for all of them.
        with transaction.atomic():
            GatewayModeChange(before=last[1] if last else "", mode=now, why="setting",
                              started_after=last[0] if last else 0).save()
    except IntegrityError:
        pass


def _keep(wake) -> None:
    apps.ready_event.wait()
    started, say_at = False, 0.0
    while True:
        wake.clear()
        try:
            look()
            if not started:
                say_how_it_starts()
                started = True
        except Exception as exc:  # noqa: BLE001 - whatever it is, what is in memory stands and it is read again
            if time.monotonic() >= say_at:
                say_at = time.monotonic() + SAY_AGAIN_SECONDS
                logger.error("Whether somebody turned blocking off could not be read or recorded (%s); it is tried again "
                             "every %g s, and the gateway here %s", type(exc).__name__, READ_EVERY_SECONDS,
                             "blocks" if mode() == ENFORCING else "watches")
        finally:
            connections.close_all()
        # Where the setting says watch there is nobody to follow, only a press to record.
        wake.wait(SAY_AGAIN_SECONDS if watches_by_setting() and not _OWED else READ_EVERY_SECONDS)


def on_ready() -> None:
    """The app's ready hook: a process that serves follows the record from its start. Starts a
    thread and reads nothing. A test process and a management command do not."""
    from pentest.owed_stops import wanted

    if "pytest" in sys.modules or not wanted():
        return
    _WANTED[0], _READ[0] = True, False
    start()


def start() -> None:
    """Start this process's keeper if it has none. Never raises: without a thread the process
    goes on with what it knows, and the next press asks for one again."""
    if _KEEPER and _KEEPER[0][0] == os.getpid() and _KEEPER[0][1].is_alive():
        return
    try:
        thread = threading.Thread(target=_keep, args=(_WAKE,), name=KEEPER_THREAD, daemon=True)
        thread.start()
        _KEEPER[:] = [(os.getpid(), thread)]
    except RuntimeError as exc:
        logger.error("What the gateway does could not be followed in this process (%s)", type(exc).__name__)


def _after_fork_in_child() -> None:
    """A forked worker has none of its parent's threads, and its locks as they stood."""
    global _GUARD, _WAKE
    _GUARD, _WAKE = threading.Lock(), threading.Event()
    _KEEPER.clear()
    if _WANTED[0]:
        start()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
