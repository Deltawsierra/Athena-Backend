"""What two people signed for the gateway, as this installation reads it: the file of approvers,
the record and its signatures, what the gateway saw while it watched, and whether an
installation goes on as it did before records were kept.

:mod:`safety.gateway` asks :func:`read` in a thread of its own, never in a request, and keeps
the answer in memory; a request reads that and nothing here. Anything missing, ended or
unreadable is watching, with its reason (:data:`audit.gateway_record.WHY`).

AN INSTALLATION THAT BLOCKED BEFORE RECORDS WERE KEPT goes on as it was, by its setting alone,
until the day its operator names (:data:`REQUIRED_FROM_ENV`), until a person turns it off, or
until a record is first in force. No named person approved it, and the gateway says so. The
migration that made the columns for it (``safety.0003``) left word which installations those
are. Any other needs a record from its first day.
"""

from __future__ import annotations

import logging
import os
import threading
from collections import Counter
from datetime import date, datetime, timedelta

from django.db import transaction
from django.utils import timezone

from . import gateway_record as gr

logger = logging.getLogger(__name__)

#: The file of approvers (``achilles.approvers/1``, public halves only), and which of its
#: customers this gateway is for; the file's one customer where it names one alone.
APPROVERS_ENV = "ATHENA_GATEWAY_APPROVERS"
TENANT_ENV = "ATHENA_GATEWAY_TENANT"
#: The day, YYYY-MM-DD, from which an installation that blocked by a setting needs a record.
REQUIRED_FROM_ENV = "ATHENA_GATEWAY_RECORD_REQUIRED_FROM"
MAX_APPROVERS_BYTES = 1024 * 1024
MAX_ROUTES = 500

#: The rules the engine last said, in this process, that it judges by.
_rules: str | None = None
_seen_lock = threading.Lock()  # held for a few assignments, never while anything is written
_seen: dict = {"since": None, "judged": 0, "matched": {}}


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


def _after_fork_in_child() -> None:
    """A forked worker's lock is its own, and what its parent had counted is its parent's to write."""
    global _seen_lock
    _seen_lock = threading.Lock()
    _seen.update(since=None, judged=0, matched={})
    _to_write.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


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


def _was_here_before() -> bool:
    """Whether this installation was here before records were kept (``safety.0003``)."""
    from safety.models import GatewayModeChange

    return GatewayModeChange.objects.filter(why="before").exists()


def _blocks_by_its_setting(now: datetime, off_at: datetime | None) -> bool:
    """Whether this installation still blocks as it did before records were kept."""
    from safety.models import GatewayModeChange

    if off_at is not None or not _was_here_before():
        return False
    day = os.environ.get(REQUIRED_FROM_ENV)
    if day:
        try:
            if now.date() >= date.fromisoformat(day):
                return False
        except ValueError:
            logger.error("%s is not a day, YYYY-MM-DD, so a record is needed now", REQUIRED_FROM_ENV)
            return False
    return not GatewayModeChange.objects.filter(why="in_force").exists()


def read(off_at: datetime | None, now: datetime | None = None) -> gr.Standing:
    """How the gateway stands by what is on record, whatever the setting says. ``off_at`` is
    when a person last turned blocking off: nothing signed before it counts."""
    from failsafe.models import FailsafeStopMark

    from .models import GatewayRecord, GatewaySignature

    now = now or timezone.now()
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
        return gr.BY_A_SETTING
    return standing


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
