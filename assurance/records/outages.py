"""How much work got done while a customer's own system was out, from their own order records.

:func:`record` is the only writer of :class:`OutageCounts`. A person posts what their order system
or their paper holds: how many orders were finished, in which window, and how. What that comes to
per hour, and as a share of a usual day, is Mythos-Core's (``mythos_core.fallback_throughput``):
nothing is added across two ways of working, an exercise is no outage, and a count that cannot be
used is listed with why. A figure nobody can work out reads "not known".

``began_at`` and ``ended_at`` are the outage as its owner says it. Whether the counts cover it is
said (``counted_within``) and never filled in: an hour nobody counted is not an hour with no work.

It is work, and never money: no figure here is turned into a cost, and no loss figure reads this.
It is of a system of the customer's. An outage in our own products is :mod:`.own_incidents`. No
stop, pause, revoke or withdrawal reads this, writes it or waits for it.
"""

from __future__ import annotations

import re
import uuid as uuids
from datetime import datetime

from django.db.models import Max
from django.utils import timezone

from . import admission, versions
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
    ref = body.get("outage")
    if ref is None:
        ref = str(uuids.uuid4())
    elif not isinstance(ref, str) or _UUID.fullmatch(ref) is None or not OutageCounts.objects.filter(
            deployment_id=deployment.pk, outage_ref=ref).exists():
        raise RecordRefused("subject_unknown", "no outage is on record here under that number")
    given = _exactly(body["document"], "an outage", ("system", "began_at", "ended_at", "source", "counts"))
    began, ended = _moment(given["began_at"], "began_at", now), _moment(given["ended_at"], "ended_at", now)
    if began is not None and ended is not None and datetime.fromisoformat(ended) <= datetime.fromisoformat(began):
        raise RecordRefused("moment_malformed", "ended_at is after began_at")
    if not isinstance(given["counts"], list) or not 1 <= len(given["counts"]) <= MAX_COUNTS:
        raise RecordRefused("list_malformed", f"counts is a list of 1 to {MAX_COUNTS}")
    counts = [_count(one, now) for one in given["counts"]]
    wrong = [one for one in _measure(counts)["unmatched"] if one["why"] != "windows_overlap"]
    if wrong:
        raise RecordRefused("count_malformed", f"a count cannot be used: {ft.UNMATCHED[wrong[0]['why']]}")
    document = {"system": text_of(given["system"], "system", 200), "began_at": began, "ended_at": ended,
                "source": text_of(given["source"], "source", 300), "counts": counts}
    return versions.append(
        OutageCounts, deployment, {"outage_ref": ref}, {"document": document}, what="this outage",
        why="" if body.get("why") is None else text_of(body["why"], "why"), supersedes=body.get("supersedes"), digest=digest,
        by=by, now=now)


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
                "says": WORK_ONLY, "word": word}
    measured = _measure(row.document["counts"])
    return {
        "outage": row.outage_ref, "because": None, "document": row.document,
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
