"""How much work got done while a customer's own system was out, from their own order records.

:func:`record` is the only writer of :class:`OutageCounts`. A person posts what their order system
or their paper holds: how many orders were finished, in which window, and how. What that comes to
per hour, and as a share of a usual day, is Mythos-Core's (``mythos_core.fallback_throughput``):
nothing is added across two ways of working, an exercise is no outage, and a count that cannot be
used is listed with why. A figure nobody can work out reads "not known".

``began_at`` and ``ended_at`` are the outage as its owner says it. Whether the counts cover it is
said (``counted_within``) and never filled in: an hour nobody counted is not an hour with no work.

:func:`hand_in` records the orders themselves, hour by hour and by route, with the hours of the weeks
before: what was usual for those hours, what was done and what is missing is worked out from them
(:mod:`.outage_orders`). It is the next version of the same outage, and a later version keeps them.

It is work, and never money: no figure here is turned into a cost, and no loss figure reads this. The
one amount is what is missing at the customer's own value for one order, where they gave one.
It is of a system of the customer's. An outage in our own products is :mod:`.own_incidents`. No
stop, pause, revoke or withdrawal reads this, writes it or waits for it.
"""

from __future__ import annotations

import re
import uuid as uuids
from datetime import datetime

from django.db.models import Max
from django.utils import timezone

from . import admission, outage_orders, versions
from .models import OutageCounts
from .own_incidents import _exactly, _moment
from .refusals import RecordRefused, only
from .repair_plans import _text as text_of

SCHEMA = "mythos.outage-counts/v1"
UNREADABLE = "it cannot be read: it is not as it was recorded"
METHODS = {"paper": "on paper", "by_hand": "by hand", "another_route": "another way", "usual": "as usual"}
WORK_ONLY = "It counts work, and says nothing of what the outage cost."
MAX_COUNTS = 200
_COUNT = ("id", "process", "unit", "method", "done", "from", "to", "basis")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def digest(row: OutageCounts) -> str:
    return versions.digest_of(SCHEMA, row.deployment, row, {"outage": row.outage_ref, "document": row.document})


def _measure(counts: list[dict]) -> dict:
    from mythos_core.fallback_throughput import measure_fallback

    return measure_fallback(counts)


def _count(given: object, now: datetime) -> dict:
    given = dict(_exactly(given, "each count", _COUNT))
    for name in ("from", "to"):
        at = _moment(given[name], name, now)
        if at is None:
            raise RecordRefused("moment_malformed", "a count says from when to when")
        given[name] = admission.spelled(datetime.fromisoformat(at))
    for name in ("id", "process", "unit"):
        text_of(given[name], name, 200)
    return given


def record(deployment, body: object, *, by) -> OutageCounts:
    """Record ``by``'s next version of one outage. A body that names no outage opens one."""
    from mythos_core import fallback_throughput as ft

    body, now = only(body, frozenset({"outage", "document", "why", "supersedes"}), frozenset({"document"}), "an outage"), timezone.now()
    ref, before = body.get("outage"), None
    if ref is None:
        ref = str(uuids.uuid4())
    else:
        before = _newest(deployment, ref)
    given = _exactly(body["document"], "an outage", ("system", "began_at", "ended_at", "source", "counts"))
    began, ended = _moment(given["began_at"], "began_at", now), _moment(given["ended_at"], "ended_at", now)
    if began is not None and ended is not None and datetime.fromisoformat(ended) <= datetime.fromisoformat(began):
        raise RecordRefused("moment_malformed", "ended_at is after began_at")
    if not isinstance(given["counts"], list) or len(given["counts"]) > MAX_COUNTS:
        raise RecordRefused("list_malformed", f"counts is a list of at most {MAX_COUNTS}")
    counts = [_count(one, now) for one in given["counts"]]
    wrong = [one for one in _measure(counts)["unmatched"] if one["why"] != "windows_overlap"]
    if wrong:
        raise RecordRefused("count_malformed", f"a count cannot be used: {ft.UNMATCHED[wrong[0]['why']]}")
    document = {"system": text_of(given["system"], "system", 200), "began_at": began, "ended_at": ended,
                "source": text_of(given["source"], "source", 300), "counts": counts}
    if before is not None and "orders" in before.document:
        document["orders"] = _whole(before).document["orders"]
    return _append(deployment, ref, document, body, by=by, now=now)


def _newest(deployment, ref: object) -> OutageCounts:
    """The newest version of the outage ``ref`` names."""
    row = None
    if isinstance(ref, str) and _UUID.fullmatch(ref) is not None:
        row = OutageCounts.objects.filter(deployment_id=deployment.pk, outage_ref=ref).order_by("-version").first()
    if row is None:
        raise RecordRefused("subject_unknown", "no outage is on record here under that number")
    row.deployment = deployment
    return row


def _whole(row: OutageCounts) -> OutageCounts:
    if not versions.intact(row, digest):
        raise RecordRefused("nothing_on_record", UNREADABLE)
    return row


def _append(deployment, ref: str, document: dict, body: dict, *, by, now: datetime) -> OutageCounts:
    return versions.append(
        OutageCounts, deployment, {"outage_ref": ref}, {"document": document}, what="this outage",
        why="" if body.get("why") is None else text_of(body["why"], "why"), supersedes=body.get("supersedes"), digest=digest,
        by=by, now=now)


def hand_in(deployment, outage: str, said: object, *, by, file: bytes | None = None) -> OutageCounts:
    """Record the orders counted for one outage as its next version: from ``file``, a CSV file, or
    from the list ``said`` holds."""
    fields = {*outage_orders.FIELDS, "why", "supersedes"} | (set() if file is not None else {"orders"})
    needed = {"time_zone", "why", "supersedes"} | (set() if file is not None else {"orders"})
    said, now = only(said, frozenset(fields), frozenset(needed), "what is said of the orders"), timezone.now()
    document = _whole(_newest(deployment, outage)).document
    try:
        rows = said["orders"] if file is None else outage_orders.rows_of_file(file)
        orders = outage_orders.check(said, rows, now, from_file=file is not None)
    except outage_orders.OrdersRefused as refused:
        raise RecordRefused("orders_malformed", str(refused)) from None
    return _append(deployment, outage, {**document, "orders": orders}, said, by=by, now=now)


# ----------------------------------------------------------------------------- reading


def _decimal(fraction: dict | None, times: int = 1) -> str:
    """A fraction with one digit after the point, rounded down, and "exactly" lost on nobody:
    the fraction itself stands beside it."""
    if fraction is None:
        return "not known"
    tenths = fraction["numerator"] * times * 10 // fraction["denominator"]
    return f"{tenths // 10}.{tenths % 10}"


def _line(one: dict) -> str:
    from mythos_core.fallback_throughput import NOT_MEASURED

    said = (f"{one['process']}, {METHODS[one['method']]}: {one['done']} {one['unit']} in {_decimal(one['hours'])} hours, "
            f"{_decimal(one['per_hour'])} an hour, {one['basis']}")
    if one["method"] == "usual":
        return f"{said}."
    if one["share_of_usual"] is None:
        return f"{said}. As a share of a usual day: not known, {'; '.join(NOT_MEASURED[why] for why in one['not_measured'])}."
    return f"{said}. That is {_decimal(one['share_of_usual'], 100)} in every 100 of a usual day, which is {one['usual_basis']}."


def _within(document: dict) -> bool | None:
    """Whether every count but the usual ones lies inside the outage as stated, or None: not known."""
    began, ended = document["began_at"], document["ended_at"]
    of = [one for one in document["counts"] if one["method"] != "usual"]
    if began is None or ended is None or not of:
        return None
    first, last = datetime.fromisoformat(began), datetime.fromisoformat(ended)
    return all(first <= datetime.fromisoformat(one["from"]) and datetime.fromisoformat(one["to"]) <= last for one in of)


def _read(row: OutageCounts) -> dict:
    from mythos_core.fallback_throughput import UNMATCHED

    word = {"digest": row.content_digest, "version": row.version, "why": row.why or None, "by": row.by_name, "at": row.at.isoformat()}
    if not versions.intact(row, digest):
        return {"outage": row.outage_ref, "because": UNREADABLE, "document": None, "figures": [], "left_out": [], "counted_within": None,
                "from_orders": None, "says": WORK_ONLY, "word": word}
    # The rows themselves are pages of their own (:func:`rows_page`): there may be thousands.
    document, orders = {name: said for name, said in row.document.items() if name != "orders"}, row.document.get("orders")
    measured = _measure(document["counts"])
    return {
        "outage": row.outage_ref, "because": None, "document": document,
        "from_orders": None if orders is None else outage_orders.answer(document["began_at"], document["ended_at"], orders),
        "figures": [{**one, "reads": _line(one)} for one in measured["groups"]],
        "left_out": [{**one, "says": UNMATCHED[one["why"]]} for one in measured["unmatched"]],
        "counted_within": _within(row.document), "says": WORK_ONLY, "word": word}


def page(deployment, *, offset: int, page_size: int) -> dict:
    """The newest version of each outage, the last recorded first."""
    ids = [one["last"] for one in OutageCounts.objects.filter(deployment_id=deployment.pk).order_by()
           .values("outage_ref").annotate(last=Max("id")).order_by("-last")]
    rows = list(OutageCounts.objects.filter(id__in=ids[offset : offset + page_size]).order_by("-id"))
    for row in rows:
        row.deployment = deployment
    return {"total": len(ids), "offset": offset, "page_size": page_size, "outages": [_read(row) for row in rows]}


def of(deployment, row: OutageCounts) -> dict:
    row.deployment = deployment
    return _read(row)


def rows_page(deployment, outage: str, *, offset: int, page_size: int) -> dict:
    """The counted hours handed in for one outage, by hour, as they were read."""
    row = _newest(deployment, outage)
    word = {"digest": row.content_digest, "version": row.version}
    if not versions.intact(row, digest):
        return {"outage": outage, "because": UNREADABLE, "word": word, "total": None, "offset": offset, "page_size": page_size,
                "rows": []}
    rows = row.document.get("orders", {}).get("rows", [])
    return {
        "outage": outage, "because": None, "word": word, "total": len(rows), "offset": offset, "page_size": page_size,
        "rows": [{"hour": hour, "route": route, "count": count} for hour, route, count in rows[offset : offset + page_size]]}
