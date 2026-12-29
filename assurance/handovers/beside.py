"""What the other side got through and is not closed, beside the release decision.

**It holds nothing back.** The decision, its signals and every receipt read none of this; it stands in the
answer of the decision as a thing of its own (the owner's decision of 29 December 2026), in plain sight
of whoever reads that decision. It names the kind of the weak spot, where, how severe and how the
thread stands, and no case.

It is worked out from this service's own rows. No engine and no other side is asked, and no stop reads
it. What could not be read is said to be not known, and never as none."""

from __future__ import annotations

import logging

from django.utils import timezone
from mythos_core import handover as ho

from . import gate, pairs, results, rows, threads
from .models import Row

SHOWN = 20
SAYS = "Beside the decision, and no part of it: it holds nothing back."


def of(deployment) -> dict:
    """Never raises: the decision is answered whatever becomes of this."""
    try:
        return _of(deployment)
    except Exception:  # noqa: BLE001 - the decision is answered all the same, and this says "not known"
        logging.getLogger(__name__).exception("what the other side got through could not be read")
        return _answer([], "what the other side handed over could not be read", known=False)


def _answer(found: list[dict], why: str | None, *, known: bool) -> dict:
    return {
        "known": known, "why": why, "holds_back": False, "says": SAYS,
        #: At least so many, where ``known`` is false and some could be read.
        "count": len(found) if known or found else None, "threads": found[:SHOWN],
    }


def _of(deployment) -> dict:
    here = set(Row.objects.filter(deployment_id=deployment.pk).exclude(pair="").order_by().values_list(
        "pair", flat=True).distinct())
    if not here:
        return _answer([], None, known=True)
    try:
        open_pairs = {pair.number: pair for pair in pairs.load().open_of(deployment.uuid)}
    except pairs.PairsNotRead:
        open_pairs = {}
    found, unread, now = [], len(here - set(open_pairs)), timezone.now()
    for number in sorted(here & set(open_pairs)):
        pair = open_pairs[number]
        kept = results.of(pair, deployment)
        for handover, one in rows.of(deployment.pk, number).items():
            thread = threads.read(pair, deployment, handover, one)
            unread += thread.lost
            read = _read(thread, kept, now)
            if read is not None:
                found.append(read)
    found.sort(key=lambda one: (ho.SEVERITIES.index(one["severity"]), one["got_through_at"]))
    why = f"{unread} of the pairs or threads of this system cannot be read now, so there may be more" if unread else None
    return _answer(found, why, known=not unread)


def _read(thread: threads.Thread, kept, now) -> dict | None:
    """The thread, if something got through in it and it is not closed."""
    said = [one.document for one in thread.documents]
    through = [one for one in said if ho.GOT_THROUGH in (one["what"], one.get("came_to"))]
    if not through:
        return None
    state = threads.stand(thread, gate.NOT_ASKED, kept, now).state.state
    if state == ho.CLOSED:
        return None
    first, last = thread.opener or through[0], through[-1]
    where = f"{ho.WORDS['kind'][first['kind']]}, {ho.WORDS['place'][first['place']]}"
    return {
        "handover": thread.number, "system": thread.pair.title, "kind": first["kind"], "place": first["place"],
        "severity": first.get("severity") or ho.NOT_KNOWN, "state": state,
        "says": f"{threads.NAMES[ho.TRYING]} got through, and it is not closed on both sides: {where}",
        "got_through_at": last.get("tried_at") or last["seen_at"],
    }
