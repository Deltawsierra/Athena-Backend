"""Whether this gateway refuses, or only watches, as this process knows it now.

A request asks :func:`current`, which reads memory and nothing else: no database, no file, no
lock. A thread of this process (:func:`_keep`) reads the record, the signatures and the last
off, every second where the setting lets the gateway block and every minute where it does not,
and puts the answer there. One it could not refresh for :data:`STALE_AFTER` seconds is
watching, and so is anything missing, ended or unreadable: the gateway fails to watching and
says why (:data:`audit.gateway_record.WHY`).

THREE THINGS CAN SAY WATCH, and any one of them is enough: this service's setting
(``DEFENDER_MONITOR_ONLY``), a person's off (:func:`turn_off_here`), and the record.

AN INSTALLATION THAT BLOCKED BEFORE RECORDS WERE KEPT goes on as it was, by its setting alone,
until the day its operator names (:data:`REQUIRED_FROM_ENV`), until a person turns it off, or
until a record is first in force. It is logged as an error at every start and once a day, for
no named person approved it. The migration that made these tables wrote which installations
those are. Any other needs a record from its first day.

NO STOP COMES HERE. ``audit.middleware`` asks whether a request is a stop first, and hands a
stop on without asking this. Turning blocking off is itself a stop: it is put in this
process's memory, which waits for nothing, and then written.
"""

from __future__ import annotations

import contextlib
import logging
import os
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from django.db import IntegrityError, connection, transaction
from django.utils import timezone

from . import gateway_record as gr

logger = logging.getLogger(__name__)

#: The file of approvers (``achilles.approvers/1``, public halves only), and which of its
#: customers this gateway is for; the file's one customer where it names one alone.
APPROVERS_ENV = "ATHENA_GATEWAY_APPROVERS"
TENANT_ENV = "ATHENA_GATEWAY_TENANT"
#: The day, YYYY-MM-DD, from which an installation that blocked by a setting needs a record.
REQUIRED_FROM_ENV = "ATHENA_GATEWAY_RECORD_REQUIRED_FROM"

EVERY_SECONDS = 1.0
EVERY_SECONDS_WHILE_THE_SETTING_WATCHES = 60.0
STALE_AFTER = 10.0
#: How often what was seen is written down, and an unapproved blocking said again.
WRITE_SEEN_EVERY = 900.0
SAY_AGAIN_EVERY = 86400.0
#: The word the migration leaves for an installation that was there before the records.
BEFORE_RECORDS = "installed_before_records"
MAX_APPROVERS_BYTES = 1024 * 1024
MAX_ROUTES = 500


@dataclass(frozen=True)
class _Held:
    standing: gr.Standing
    read_at: float
    #: The wall clock when the reading began: a later off is not in it.
    began: datetime


_held: _Held | None = None
#: ``(when, who, saved)``: the last off this process took, or None.
_off_here: tuple[datetime, str, bool] | None = None
_rules: str | None = None
_thread: threading.Thread | None = None
_thread_of: int | None = None
#: False in a test run: a test reads when it means to.
reads_by_itself = True

_seen_lock = threading.Lock()
_seen: dict = {"since": None, "judged": 0, "matched": {}}


# ---------------------------------------------------------------- what a request asks


def current(setting_says_watch: bool) -> gr.Standing:
    """How the gateway stands for one request. Reads memory only."""
    if setting_says_watch:
        return _BY_THE_SETTING
    held, off = _held, _off_here
    if off is not None and (held is None or off[0] >= held.began):
        return gr.watching("turned_off")
    if held is None:
        return gr.watching("not_read_yet")
    if time.monotonic() - held.read_at > STALE_AFTER:
        return gr.watching("stale")
    ends = held.standing.ends_at
    if held.standing and ends is not None and timezone.now() >= ends:
        return gr.watching("expired")
    return held.standing


_BY_THE_SETTING = gr.watching("setting_says_watch")


def seen(decision, route: str) -> None:
    """Count one answer of the engine's: the types it matched, by the route it was about, and
    which rules it judged by. An engine that does not name its rules is not counted, for a
    signature is for rules somebody can name."""
    global _rules
    rules = decision.get("rules_digest")
    if not isinstance(rules, str) or not rules.startswith("sha256:"):
        return
    matched = decision.get("matched")
    types = {one for one in matched if one in gr.TYPES} if isinstance(matched, list) else set()
    if str(decision.get("reason")).startswith("rate_limit"):
        types.add(gr.REQUEST_RATE)
    with _seen_lock:
        if _rules != rules:
            _write_later_locked()
            _rules = rules
        if _seen["since"] is None:
            _seen["since"] = timezone.now()
        _seen["judged"] += 1
        for one in types:
            routes = _seen["matched"].setdefault(one, Counter())
            routes[route if route in routes or len(routes) < MAX_ROUTES else "other"] += 1


_to_write: list = []


def _write_later_locked() -> None:
    """Close the stretch being counted, for the thread to write. The lock is held."""
    if _seen["since"] is not None and _rules is not None:
        _to_write.append({
            "since": _seen["since"], "until": timezone.now(), "rules_digest": _rules, "judged": _seen["judged"],
            "matched": {kind: dict(routes) for kind, routes in _seen["matched"].items()}})
    _seen.update(since=None, judged=0, matched={})


def rules_now() -> str | None:
    """The rules the engine last said it judges by: what this process heard, or what another
    wrote down last."""
    if _rules is not None:
        return _rules
    from .models import GatewayWatched

    return GatewayWatched.objects.order_by("-until", "-id").values_list("rules_digest", flat=True).first()


def setting_says_watch() -> bool:
    """What this service's setting says, for a read of the mode. The gateway itself reads it
    once, when it is loaded."""
    from django.conf import settings

    return bool(getattr(settings, "DEFENDER_MONITOR_ONLY", True))


# ------------------------------------------------------------------------ turned off


def turn_off_here(by_ref: str) -> datetime:
    """Turn blocking off in this process, now. Memory only: it waits for nothing, asks nothing
    and cannot fail. :func:`write_off` then tells the others."""
    global _off_here
    at = timezone.now()
    _off_here = (at, by_ref, False)
    return at


def write_off() -> None:
    """Write this process's off, for every other process and every later start."""
    global _off_here
    off = _off_here
    if off is None or off[2]:
        return
    from .models import GatewayOff

    with transaction.atomic():
        GatewayOff(at=off[0], by_ref=off[1]).save()
    if _off_here is off:
        _off_here = (off[0], off[1], True)


# ------------------------------------------------------------------------ the record


class ApproversUnreadable(Exception):
    """The file of approvers is not there, or cannot be read as one."""


def approvers(at: datetime):
    """The approvers this gateway trusts, and the customer it is for."""
    from failsafe.signing import operator_keyring
    from mythos_core import approval_statement as signed

    path = os.environ.get(APPROVERS_ENV)
    if not path:
        raise ApproversUnreadable(f"{APPROVERS_ENV} names no file of approvers")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_APPROVERS_BYTES + 1)
        # A key that also stops the engine is refused as an approver's: the two are apart.
        operators = [key.public_bytes_raw() for key in operator_keyring().values()]
        keyring = signed.approver_keyring(raw, at=at, other_roles={"operator": operators})
    except (OSError, ValueError) as refused:
        raise ApproversUnreadable(f"the file of approvers cannot be read: {type(refused).__name__}") from None
    tenants = sorted({approver.tenant for approver in keyring.approvers()})
    tenant = os.environ.get(TENANT_ENV) or (tenants[0] if len(tenants) == 1 else "")
    if tenant not in tenants:
        raise ApproversUnreadable(f"{TENANT_ENV} does not name one customer of the file of approvers")
    return keyring, tenant


def _blocks_by_its_setting(now: datetime, off_at: datetime | None) -> bool:
    """Whether this installation still blocks as it did before records were kept."""
    from .models import GatewayModeChange

    if off_at is not None:
        return False
    day = os.environ.get(REQUIRED_FROM_ENV)
    if day:
        try:
            if now.date() >= date.fromisoformat(day):
                return False
        except ValueError:
            logger.error("%s is not a day, YYYY-MM-DD, so a record is needed now", REQUIRED_FROM_ENV)
            return False
    return (
        GatewayModeChange.objects.filter(why=BEFORE_RECORDS).exists()
        and not GatewayModeChange.objects.filter(why="in_force").exists()
    )


def read(now: datetime | None = None) -> gr.Standing:
    """How the gateway stands by what is on record, whatever the setting says."""
    from failsafe.models import FailsafeStopMark

    from .models import GatewayOff, GatewayRecord, GatewaySignature

    now = now or timezone.now()
    off = GatewayOff.objects.order_by("-at", "-id").values_list("at", flat=True).first()
    here = _off_here
    off_at = max((one for one in (off, here[0] if here else None) if one is not None), default=None)
    record = GatewayRecord.objects.order_by("-id").first()
    document, envelopes, stopped_at, keyring = None, [], None, None
    if record is not None:
        document = record.document
        rows = list(GatewaySignature.objects.filter(record_id=record.pk).order_by("id"))
        newest = max([record.drafted_at, *(row.received_at for row in rows)])
        if now < newest - timedelta(minutes=5):
            return gr.watching("clock_unsure")
        envelopes = [row.envelope for row in rows]
        audience = document.get("audience") if isinstance(document, dict) else None
        stopped_at = FailsafeStopMark.objects.filter(engine_id=audience).values_list("last_ready_at", flat=True).first()
        try:
            keyring, tenant = approvers(now)
        except ApproversUnreadable:
            keyring = None
        else:
            if tenant != document.get("tenant"):
                return gr.watching("unreadable")
    standing = gr.standing(
        document, envelopes, keyring, at=now, off_at=off_at, stopped_at=stopped_at, rules_digest=_rules)
    if not standing and _blocks_by_its_setting(now, off_at):
        return gr.Standing(gr.ENFORCING, "by_a_setting", blocks=None)
    return standing


def refresh() -> gr.Standing:
    """Read the record and keep the answer for the requests of this process."""
    global _held
    began = timezone.now()
    standing = read(began)
    _held = _Held(standing, time.monotonic(), began)
    return standing


def write_change(standing: gr.Standing) -> bool:
    """Write that the gateway stands as it does, if that is not what was last written."""
    from .models import GatewayModeChange, GatewayOff

    last = GatewayModeChange.objects.order_by("-id").first()
    if last is not None and (last.mode, last.why, last.record_digest) == (standing.mode, standing.why, standing.record):
        return False
    by = list(standing.signers)
    if standing.why == "turned_off":
        by = [who for who in GatewayOff.objects.order_by("-at", "-id").values_list("by_ref", flat=True)[:1]]
    try:
        with transaction.atomic():
            GatewayModeChange(
                mode=standing.mode, why=standing.why, record_digest=standing.record, by=by,
                after=0 if last is None else last.pk).save()
    except IntegrityError:
        return False  # another process saw the same change and wrote it
    was_blocking = last is not None and last.mode == gr.ENFORCING
    if was_blocking and not standing and standing.why != "turned_off":
        logger.error("The gateway stopped blocking and only watches: %s", gr.WHY[standing.why])
    else:
        logger.warning("The gateway is now %s: %s", "blocking" if standing else "watching", gr.WHY[standing.why])
    return True


def write_seen(every_stretch: bool = True) -> None:
    """Write what this process has seen since it last did."""
    from .models import GatewayWatched

    with _seen_lock:
        if every_stretch:
            _write_later_locked()
        rows, _to_write[:] = list(_to_write), []
    for row in rows:
        with transaction.atomic():
            GatewayWatched(**row).save()


# ------------------------------------------------------------------------ the thread


def keep(setting_says_watch: bool) -> None:
    """Start this process's reader where it has none: at a request, so that a process forked
    from one that had a reader starts its own. Never on a stop's path."""
    global _thread, _thread_of
    if not reads_by_itself or (_thread_of == os.getpid() and _thread is not None and _thread.is_alive()):
        return
    _thread_of = os.getpid()
    _thread = threading.Thread(target=_keep, args=(setting_says_watch,), name="gateway-mode", daemon=True)
    with contextlib.suppress(RuntimeError):  # none can be started now: the next request tries again
        _thread.start()


def _keep(setting_says_watch: bool) -> None:
    wrote_seen, said = time.monotonic(), 0.0
    while True:
        try:
            with contextlib.suppress(Exception):
                write_off()
            standing = refresh()
            shown = _BY_THE_SETTING if setting_says_watch else standing
            write_change(shown)
            now = time.monotonic()
            if shown.why == "by_a_setting" and (not said or now - said >= SAY_AGAIN_EVERY):
                said = now
                logger.error(
                    "The gateway blocks by a setting, and no named person approved it. Two people can sign a record for "
                    "it (README, \"Who turns blocking on\").")
            if now - wrote_seen >= WRITE_SEEN_EVERY:
                wrote_seen = now
                write_seen()
            else:
                write_seen(every_stretch=False)
        except Exception as exc:  # noqa: BLE001 - what could not be read is watching, once STALE_AFTER has passed
            logger.error("The gateway's record could not be read (%s): it watches until it can be", type(exc).__name__)
        finally:
            connection.close()
        time.sleep(EVERY_SECONDS_WHILE_THE_SETTING_WATCHES if setting_says_watch else EVERY_SECONDS)
