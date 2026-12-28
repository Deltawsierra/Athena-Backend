"""Whether the gateway blocks or watches, who changed that and when, and the one press that ends blocking.

Three things can each say watch, and any one is enough: the setting ``DEFENDER_MONITOR_ONLY``, a
press of one person (``POST /api/audit/gateway/watch/``), and the lack of a record that two named
people signed and that is in force now (:mod:`audit.gateway_record`, :mod:`audit.gateway_approval`).
Under such a record the gateway refuses what it lists and nothing else, until the day it ends.

A press is a stop (:mod:`safety.stops`): the gateway never judges it and no throttle holds it. It is
in force in the process that takes it before anything is read or written. Then it is recorded, and
every other process that serves follows within about :data:`READ_EVERY_SECONDS`. It lasts: neither a
restart nor the setting undoes it, and no one person does. Only two signatures made after it bring
blocking back.

A press that the database does not let in is kept here and written again until it is in. The answer
says so, because until then the other processes go on as they were, and a restart would forget it.

A request reads a few values in memory, and nothing else (:func:`standing`). A process that serves
watches until it has read the record once, and again when it has not been able to read it for
:data:`STALE_AFTER_SECONDS`: it cannot know then that nobody turned blocking off.

Each change is a row of ``GatewayModeChange``, which is never rewritten, and so is the mode a
process starts in when it is another than the last one recorded. A row says who: the person whose
press it was, the two who signed, or that a setting did and nobody by name.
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

from audit import gateway_record as gr

logger = logging.getLogger(__name__)

#: What the engine is told of this gateway with every request, in the core's words
#: (``mythos_core.action_assurance.gate``; a test holds the two together): whether it acts on
#: the answer or only watches. An engine that is not told takes a gateway as watching, and
#: holds no address for it.
SHADOW, ENFORCING = gr.SHADOW, gr.ENFORCING
#: How often a process that serves reads whether somebody turned blocking off or on.
READ_EVERY_SECONDS = 1.0
#: How often it says again that it cannot read that.
SAY_AGAIN_SECONDS = 60.0
#: How long what was read stands without being read again.
STALE_AFTER_SECONDS = 10.0
#: How often what the gateway saw is written down, and blocking that nobody approved said again.
WRITE_SEEN_EVERY_SECONDS = 900.0
SAY_UNAPPROVED_EVERY_SECONDS = 86400.0
KEEPER_THREAD = "gateway-mode"

_GUARD = threading.Lock()  # held for a few assignments, never while anything is read or written
_OFF = [False]  # a person turned blocking off
_READ = [True]  # the record has been read here; a process that serves starts with False (on_ready)
_READ_AT = [0.0]  # the monotonic clock when it last was
_STANDING = [gr.watching("not_read_yet")]  # what the record says, as last read
_PRESSES = [0]  # how many presses this process took: a read that began before one never undoes it
_OWED: list[dict] = []  # presses taken here that are not recorded yet

_WANTED = [False]
_WAKE = threading.Event()
_KEEPER: list = []


def watches_by_setting() -> bool:
    return bool(getattr(settings, "DEFENDER_MONITOR_ONLY", True))


_BY_THE_SETTING = gr.watching("setting_says_watch")


def standing(allowed_by_setting: bool) -> gr.Standing:
    """Whether the gateway refuses, what, and why (:class:`audit.gateway_record.Standing`, true
    only while it refuses). Read in memory, for one request."""
    if not allowed_by_setting:
        return _BY_THE_SETTING
    if _OFF[0]:
        return gr.watching("turned_off")
    if not _READ[0]:
        return gr.watching("not_read_yet")
    if _WANTED[0] and time.monotonic() - _READ_AT[0] > STALE_AFTER_SECONDS:
        return gr.watching("stale")
    now = _STANDING[0]
    if now and now.ends_at is not None and timezone.now() >= now.ends_at:
        return gr.watching("expired")
    return now


def blocks(allowed_by_setting: bool) -> bool:
    """Whether the gateway refuses anything. Read in memory."""
    return bool(standing(allowed_by_setting))


def presses() -> tuple[int, bool]:
    """How many presses this process took, and whether one of them is not recorded yet. Read in
    memory, by what a request without a decision does (:mod:`audit.gateway_routes`)."""
    return _PRESSES[0], bool(_OWED)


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
    """Record what is owed, and take over what is on record: the last press, whoever took it,
    and what two people signed since."""
    from audit import gateway_approval

    from .models import GatewayModeChange

    for change in list(_OWED):
        record(change)
    presses, began = _PRESSES[0], time.monotonic()
    off_at = GatewayModeChange.objects.filter(why="turned_off").order_by("-at").values_list("at", flat=True).first()
    now = gateway_approval.read(off_at)
    with _GUARD:
        if presses == _PRESSES[0]:
            _OFF[0], _READ[0], _READ_AT[0], _STANDING[0] = False, True, began, now


def say_nobody_approved_it() -> bool:
    """Say in the log that nobody approved blocking, where a setting alone turned it on."""
    if standing(not watches_by_setting()).why != "by_a_setting":
        return False
    logger.error("The gateway blocks by a setting. No named person approved it. "
                 "POST /api/audit/gateway/watch/ ends it at once, and two people can sign a record for it "
                 "(README, \"Who turns blocking on\").")
    return True


def say_how_it_stands() -> bool:
    """Record how the gateway stands here, if it is another mode than the last one recorded, or
    blocks under another record. Whether a row was written."""
    from .models import GatewayModeChange

    now = standing(not watches_by_setting())
    last = GatewayModeChange.objects.order_by("-pk").first()
    if last is not None and last.mode == now.mode and (not now or last.record_digest == now.record):
        return False
    by_setting = now.why in ("by_a_setting", "setting_says_watch")
    try:
        # Several processes see one change at once: the first one's row stands for all of them.
        with transaction.atomic():
            GatewayModeChange(
                before=last.mode if last else "", mode=now.mode, why="setting" if by_setting else now.why,
                record_digest=now.record if now else "", signed_by=list(now.signers) if now else [],
                started_after=last.pk if last else 0).save()
    except IntegrityError:
        return False
    if last is not None and last.mode == ENFORCING and not now:
        logger.error("The gateway stopped blocking and only watches: %s", gr.WHY[now.why])
    elif now:
        logger.warning("The gateway blocks: %s", gr.WHY[now.why])
    return True


def _keep(wake) -> None:
    from audit import gateway_approval

    apps.ready_event.wait()
    say_at, unapproved_at, seen_at = 0.0, None, time.monotonic()
    while True:
        wake.clear()
        try:
            look()
            say_how_it_stands()
            now = time.monotonic()
            due = unapproved_at is None or now - unapproved_at >= SAY_UNAPPROVED_EVERY_SECONDS
            if due and say_nobody_approved_it():
                unapproved_at = now
            every_stretch = now - seen_at >= WRITE_SEEN_EVERY_SECONDS
            gateway_approval.write_seen(every_stretch)
            seen_at = now if every_stretch else seen_at
        except Exception as exc:  # noqa: BLE001 - whatever it is, what is in memory stands for a few seconds and it is read again
            if time.monotonic() >= say_at:
                say_at = time.monotonic() + SAY_AGAIN_SECONDS
                logger.error("Whether somebody turned blocking off, or signed for it, could not be read or recorded (%s); "
                             "it is tried again every %g s, and the gateway here %s", type(exc).__name__,
                             READ_EVERY_SECONDS, "blocks, for a few seconds more" if mode() == ENFORCING else "watches")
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
