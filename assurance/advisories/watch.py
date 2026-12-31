"""Promised fixes, watched to their day: what was said, what people saw, and how it stands.

Somebody says a fix will be out by a day. That is recorded in their words, with who said it
and where. On the day to look again a person looks, and records what they saw. How the promise
stands is read from those and never typed (:func:`stands`): the first line that applies.

============================  ================================================================
``installed``                 a look found the fix out, and a list sent since shows every copy
                              of the product past it
``out_not_installed``         a look found it out, and the newest list still shows one affected
``out_not_known_here``        a look found it out, and no list since can tell whether it is here
``withdrawn``                 the promise was taken back
``overdue``                   the promised day has passed and no look found the fix out
``look_now``                  the day to look again has come
``no_date_promised``          no day was ever given, so it is never overdue
``waiting``                   until the promised day
============================  ================================================================

- A date that was moved keeps the first one: the reading gives the first, the present one and
  how often it moved. A vague promise ("next quarter") is recorded for that period's last day,
  and the words are kept.
- A day ends at midnight UTC.
- A look that could not be made changes nothing but the day to look again.
- ``installed`` rests on a list and the advisories' reading of it, and on nobody's word.
- No date here is ours, and nothing here sends a mail or a request, or follows an address.

A promise changes no finding, claim or decision, and no stop reads one. Each write is one
insert after every check, and takes no lock on the deployment's row.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any
from urllib.parse import urlsplit

from django.db import IntegrityError, transaction

from assurance import days
from assurance.incident_scope import person_ref
from assurance.records import evidence
from assurance.records.refusals import RecordRefused, only

from .models import FixPromise, PromiseLook
from .product_ids import folded, of_address, product_id

INSTALLED, OUT_NOT_INSTALLED, OUT_NOT_KNOWN_HERE = "installed", "out_not_installed", "out_not_known_here"
WITHDRAWN, OVERDUE, LOOK_NOW = "withdrawn", "overdue", "look_now"
NO_DATE, WAITING = "no_date_promised", "waiting"
#: What a person is to act on first.
STATES = (
    OVERDUE, LOOK_NOW, OUT_NOT_INSTALLED, OUT_NOT_KNOWN_HERE, NO_DATE, WAITING, WITHDRAWN, INSTALLED,
)
#: The most promises of one deployment that are watched at once. One that corrects another
#: takes its place.
MAX_PROMISES = 500
MAX_LOOKS = 500
#: The looks that are served with a promise. All are counted, and served beside it.
LOOKS_SHOWN = 3

_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ADVISORY = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _conflict(code: str, reason: str) -> RecordRefused:
    refused = RecordRefused(code, reason)
    refused.status = 409
    return refused


def today(now: datetime) -> date:
    return now.astimezone(UTC).date()


# ------------------------------------------------------------------------ how it stands


@dataclass(frozen=True)
class Here:
    """What the newest lists say of a promised product: ``installed``, ``not_installed`` or
    None where they cannot tell, and the day of the list that says so."""

    installed: bool | None = None
    list_day: date | None = None


def stands(promise: Any, looks: Sequence[Any], here: Here, day: date) -> dict[str, Any]:
    """How ``promise`` stands on ``day``. ``looks`` are its looks in any order."""
    ordered = sorted(looks, key=lambda look: (look.looked_on, look.id))
    moves = [look for look in ordered if look.found == PromiseLook.MOVED]
    told = [look for look in ordered if look.found != PromiseLook.COULD_NOT_LOOK]
    present = moves[-1].new_date if moves else promise.promised_for
    last = told[-1] if told else None
    again = next((look.look_again_on for look in reversed(ordered) if look.look_again_on), promise.look_again_on)
    reading: dict[str, Any] = {
        "state": WAITING,
        "first_date": promise.promised_for,
        "present_date": present,
        "moved": len(moves),
        "look_again_on": again,
        "last_looked_on": ordered[-1].looked_on if ordered else None,
        "days_overdue": None,
        "nobody_looked_since": None,
        "list_day": None,
    }
    if last is not None and last.found == PromiseLook.OUT:
        since = here.list_day is not None and here.list_day >= last.looked_on
        reading.update(look_again_on=None, list_day=here.list_day)
        if here.installed is False:
            reading["state"] = OUT_NOT_INSTALLED
        else:
            reading["state"] = INSTALLED if here.installed and since else OUT_NOT_KNOWN_HERE
    elif last is not None and last.found == PromiseLook.WITHDRAWN:
        reading.update(state=WITHDRAWN, look_again_on=None)
    elif present is not None and present < day:
        reading.update(
            state=OVERDUE,
            days_overdue=(day - present).days,
            nobody_looked_since=not any(look.looked_on > present for look in told),
        )
    elif again <= day:
        reading["state"] = LOOK_NOW
    elif present is None:
        reading["state"] = NO_DATE
    return reading


def _here(deployment: Any, promises: Iterable[FixPromise], now: datetime) -> dict[int, Here]:
    """What the newest lists of ``deployment`` say of each promise that is about a product. A
    product is installed where every copy of it, in every place, is past the flaw: one that is
    affected settles it, and one nobody can tell of leaves it open."""
    from .ai_stack import newest_with_readings, said_of

    asked = {row.id: row for row in promises if row.product_id}
    if not asked:
        return {}
    wanted = {folded(row.product_id) for row in asked.values()}
    copies: dict[str, list[tuple[date, dict[str, Any] | None]]] = {}
    lists, more = newest_with_readings(deployment)
    for held, reading in lists:
        said, _unsaid = said_of(reading, now)
        for at, component in enumerate(held.components()):
            product = folded(component["product_id"])
            if product in wanted:
                copies.setdefault(product, []).append((today(held.recorded_at), said.get(at)))
    return {
        key: _of_copies(copies.get(folded(row.product_id), ()), row.advisory_id, every=not more)
        for key, row in asked.items()
    }


def _of_copies(copies: Sequence[tuple[date, dict[str, Any] | None]], advisory_id: str, *, every: bool) -> Here:
    if not copies:
        return Here()
    answers = [_answer(said, advisory_id) for _day, said in copies]
    if "affected" in answers:
        return Here(False, max(day for (day, _said), answer in zip(copies, answers, strict=True) if answer == "affected"))
    oldest = min(day for day, _said in copies)
    return Here(True if every and set(answers) == {"not_affected"} else None, oldest)


def _answer(said: dict[str, Any] | None, advisory_id: str) -> str | None:
    if said is None:
        return None
    if not advisory_id:
        return said["answer"]
    return next((one["answer"] for one in said["advisories"] if advisory_id in one["advisory_ids"]), None)


# ------------------------------------------------------------------------ what is written


def _line(body: Mapping[str, Any], name: str, most: int, *, required: bool = False) -> str:
    value = body.get(name)
    if value is None and not required:
        return ""
    if type(value) is not str or not value.isprintable() or len(value.strip()) > most or (required and not value.strip()):
        raise RecordRefused("text_malformed", f"{name} is one printable line of at most {most} characters")
    return value.strip()


def _day(body: Mapping[str, Any], name: str) -> date | None:
    value = body.get(name)
    if value is None:
        return None
    try:
        if type(value) is not str or _DAY.fullmatch(value) is None:
            raise ValueError
        read = date.fromisoformat(value)
    except ValueError:
        raise RecordRefused("day_malformed", f"{name} is a day, as YYYY-MM-DD") from None
    if not 2000 <= read.year < 2100:
        raise RecordRefused("day_malformed", f"{name} is a day of this century")
    return read


def _where(body: Mapping[str, Any], name: str, *, required: bool) -> str:
    """An address or a document's name. An address with a login in it is refused: it would be
    a secret on record. What stands here is never followed."""
    value = _line(body, name, 500, required=required)
    try:
        login = "://" in value and "@" in urlsplit(value).netloc
    except ValueError:
        login = True
    if login:
        raise RecordRefused("address_not_taken", f"{name} cannot be read, or has a login in it: leave the login out")
    return value


def _digest(body: Mapping[str, Any], name: str) -> str:
    value = body.get(name)
    if value is None:
        return ""
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise RecordRefused("digest_malformed", f"{name} is sha256: and 64 hexadecimal characters")
    return value


def _about(deployment: Any, body: Mapping[str, Any]) -> dict[str, str]:
    product, finding, advisory = body.get("product_id"), body.get("finding"), body.get("advisory_id")
    if (product is None) == (finding is None) or (finding is not None and advisory is not None):
        raise RecordRefused("about_one_thing", "a promise is about one product_id, with its advisory_id, or one finding")
    if finding is not None:
        if type(finding) is not str or _UUID.fullmatch(finding) is None:
            raise RecordRefused("finding_unknown", "no finding of this deployment has that uuid")
        if (evidence.FINDING, finding) not in evidence.standing(deployment, [(evidence.FINDING, finding)]):
            raise RecordRefused("finding_unknown", "no finding of this deployment has that uuid")
        return {"finding_ref": finding}
    if advisory is not None and (type(advisory) is not str or _ADVISORY.fullmatch(advisory) is None):
        raise RecordRefused("advisory_malformed", "advisory_id is an advisory's id, as its publisher writes it")
    return {"product_id": _product(product), "advisory_id": advisory or ""}


def _product(value: object) -> str:
    refused = RecordRefused(
        "product_malformed",
        "product_id is a package's address without a version (pkg:npm/name), or other:vendor/product for what has none",
    )
    if type(value) is not str or len(value) > 300:
        raise refused
    if value.startswith("other:"):
        made = product_id("other", value.removeprefix("other:"))
    else:
        read = of_address(value)
        made = None if read is None or read[1] is not None or "?" in value or "#" in value else read[0]
    if made is None:
        raise refused
    return made


_PROMISE_FIELDS = frozenset(
    {"product_id", "advisory_id", "finding", "said_by", "said_by_role", "said_where", "said_where_digest", "said_on",
     "words", "promised_for", "look_again_on", "supersedes"}
)


def current(deployment: Any):
    """The promises of ``deployment`` that no later one corrects."""
    corrected = FixPromise.objects.filter(deployment_id=deployment.pk, supersedes__isnull=False).values("supersedes")
    return FixPromise.objects.filter(deployment_id=deployment.pk).exclude(uuid__in=corrected)


def promise(deployment: Any, body: object, *, by: Any, now: datetime) -> FixPromise:
    """Record what somebody said of when a fix will be out."""
    body = only(
        body, _PROMISE_FIELDS, frozenset({"said_by", "said_where", "said_on", "words", "look_again_on"}), "a promise"
    )
    row = FixPromise(
        deployment=deployment,
        **_about(deployment, body),
        said_by=_line(body, "said_by", 200, required=True),
        said_by_role=_line(body, "said_by_role", 120),
        said_where=_where(body, "said_where", required=True),
        said_where_digest=_digest(body, "said_where_digest"),
        said_on=_needed(body, "said_on"),
        words=_line(body, "words", 300, required=True),
        promised_for=_day(body, "promised_for"),
        look_again_on=_needed(body, "look_again_on"),
        recorded_by_ref=person_ref(by.pk),
    )
    if row.said_on > days.furthest(now):
        raise RecordRefused("day_ahead", "said_on is after today")
    if row.look_again_on < row.said_on or (row.promised_for is not None and row.promised_for < row.said_on):
        raise RecordRefused("days_out_of_order", "promised_for and look_again_on are not before the day it was said")
    corrects = body.get("supersedes")
    if corrects is not None:
        if type(corrects) is not str or not current(deployment).filter(uuid=_uuid(corrects)).exists():
            raise _conflict("promise_not_current", "supersedes names no promise of this deployment that is in force")
        row.supersedes = corrects
    elif current(deployment).count() >= MAX_PROMISES:
        raise _conflict("too_many_promises", f"{MAX_PROMISES} promises of this deployment are watched already")
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise _conflict("raced", "another promise corrected this one at the same moment: read it first") from None
    return row


def _uuid(value: str) -> str:
    if _UUID.fullmatch(value) is None:
        raise _conflict("promise_not_current", "supersedes names no promise of this deployment that is in force")
    return value


def _needed(body: Mapping[str, Any], name: str) -> date:
    read = _day(body, name)
    if read is None:
        raise RecordRefused("day_malformed", f"{name} is a day, as YYYY-MM-DD")
    return read


_LOOK_FIELDS = frozenset(
    {"looked_on", "found", "saw", "where", "where_digest", "new_date", "said_by", "look_again_on"}
)
#: What a look found that leaves nothing more to look for.
_ENDS = (PromiseLook.OUT, PromiseLook.WITHDRAWN)


def look(deployment: Any, of: FixPromise, body: object, *, by: Any, now: datetime) -> PromiseLook:
    """Record what ``by`` saw when they looked for the fix ``of`` promises."""
    body = only(body, _LOOK_FIELDS, frozenset({"looked_on", "found", "saw"}), "a look")
    found = body["found"]
    if type(found) is not str or found not in dict(PromiseLook.FOUND):
        raise RecordRefused("found_unknown", f"found is one of {', '.join(name for name, _ in PromiseLook.FOUND)}")
    row = PromiseLook(
        promise=of,
        looked_on=_needed(body, "looked_on"),
        found=found,
        saw=_line(body, "saw", 300, required=True),
        where=_where(body, "where", required=found != PromiseLook.COULD_NOT_LOOK),
        where_digest=_digest(body, "where_digest"),
        new_date=_day(body, "new_date"),
        said_by=_line(body, "said_by", 200, required=found == PromiseLook.MOVED),
        look_again_on=_day(body, "look_again_on"),
        recorded_by_ref=person_ref(by.pk),
    )
    if row.looked_on > days.furthest(now) or row.looked_on < of.said_on:
        raise RecordRefused("day_out_of_reach", "looked_on is from the day of the promise to today")
    if (row.new_date is not None) != (found == PromiseLook.MOVED):
        raise RecordRefused("new_date_not_taken", "new_date is the date a promise was moved to, and goes with moved alone")
    if (row.look_again_on is None) != (found in _ENDS):
        raise RecordRefused(
            "look_again_on_not_taken", "look_again_on is needed until the fix is out or withdrawn, and not taken after"
        )
    if row.look_again_on is not None and row.look_again_on <= row.looked_on:
        raise RecordRefused("days_out_of_order", "look_again_on is after the day of this look")
    if row.new_date is not None and row.new_date < of.said_on:
        raise RecordRefused("days_out_of_order", "new_date is not before the day of the promise")
    if not current(deployment).filter(pk=of.pk).exists():
        raise _conflict("promise_not_current", "a later promise corrects this one: look for that")
    if PromiseLook.objects.filter(promise_id=of.pk).count() >= MAX_LOOKS:
        raise _conflict("too_many_looks", f"{MAX_LOOKS} looks are recorded for this promise already")
    with transaction.atomic():
        row.save()
    return row


# ------------------------------------------------------------------------ what is read


def _looks_of(rows: Sequence[FixPromise]) -> dict[int, list[PromiseLook]]:
    held: dict[int, list[PromiseLook]] = {row.id: [] for row in rows}
    for one in PromiseLook.objects.filter(promise__in=[row.id for row in rows]).order_by("looked_on", "id"):
        held[one.promise_id].append(one)
    return held


def read(deployment: Any, rows: Sequence[FixPromise], *, now: datetime) -> list[tuple[FixPromise, list, dict]]:
    """Each of ``rows`` with its looks and how it stands at ``now``."""
    looks = _looks_of(rows)
    out = [row for row in rows if any(one.found == PromiseLook.OUT for one in looks[row.id])]
    here = _here(deployment, out, now)
    return [(row, looks[row.id], stands(row, looks[row.id], here.get(row.id, Here()), today(now))) for row in rows]


def _urgency(one: tuple[FixPromise, list, dict]) -> tuple:
    row, _looks, reading = one
    return (STATES.index(reading["state"]), reading["present_date"] or date.max, -row.id)


def page(deployment: Any, *, now: datetime, offset: int, page_size: int) -> dict[str, Any]:
    """One page of the promises in force, the ones to act on first, and how many stand at each
    state over all of them."""
    rows = list(current(deployment).order_by("-id")[:MAX_PROMISES])
    found = sorted(read(deployment, rows, now=now), key=_urgency)
    counts = dict.fromkeys(STATES, 0)
    for _row, _looks, reading in found:
        counts[reading["state"]] += 1
    shown = found[offset : offset + page_size]
    return {
        "deployment": str(deployment.uuid),
        "as_of": today(now),
        "counts": counts,
        "promises": [served(*one) for one in shown],
        "promise_count": len(found), "returned": len(shown), "truncated": offset + len(shown) < len(found),
        "page_size": page_size, "offset": offset,
    }


def served(row: FixPromise, looks: Sequence[PromiseLook], reading: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "uuid": str(row.uuid),
        "product_id": row.product_id or None, "advisory_id": row.advisory_id or None, "finding": row.finding_ref or None,
        "said_by": row.said_by, "said_by_role": row.said_by_role or None,
        "said_where": row.said_where, "said_where_digest": row.said_where_digest or None,
        "said_on": row.said_on, "words": row.words, "promised_for": row.promised_for,
        "supersedes": None if row.supersedes is None else str(row.supersedes),
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
        "stands": dict(reading),
        "looks": [served_look(one) for one in list(reversed(looks))[:LOOKS_SHOWN]], "look_count": len(looks),
    }


def served_look(row: PromiseLook) -> dict[str, Any]:
    return {
        "uuid": str(row.uuid), "looked_on": row.looked_on, "found": row.found, "saw": row.saw,
        "where": row.where or None, "where_digest": row.where_digest or None, "new_date": row.new_date,
        "said_by": row.said_by or None, "look_again_on": row.look_again_on,
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
    }


def looks_page(deployment: Any, row: FixPromise, *, now: datetime, offset: int, page_size: int) -> dict[str, Any]:
    """One promise, how it stands, and every look for it, the newest first."""
    [(_row, looks, reading)] = read(deployment, [row], now=now)
    newest = list(reversed(looks))
    shown = newest[offset : offset + page_size]
    return {
        "promise": served(row, looks, reading),
        "in_force": current(deployment).filter(pk=row.pk).exists(),
        "looks": [served_look(one) for one in shown],
        "look_count": len(newest), "returned": len(shown), "truncated": offset + len(shown) < len(newest),
        "page_size": page_size, "offset": offset,
    }


def due(now: datetime) -> list[tuple[FixPromise, dict[str, Any]]]:
    """Every promise in force, of every deployment, that is overdue or whose day to look has
    come, the longest overdue first."""
    corrected = FixPromise.objects.filter(supersedes__isnull=False).values("supersedes")
    found = []
    rows = FixPromise.objects.exclude(uuid__in=corrected).select_related("deployment").order_by("id")
    batch: list[FixPromise] = []
    for row in rows.iterator(chunk_size=500):
        batch.append(row)
        if len(batch) == 500:
            found.extend(_due_of(batch, now))
            batch = []
    found.extend(_due_of(batch, now))
    return sorted(found, key=lambda one: (STATES.index(one[1]["state"]), -(one[1]["days_overdue"] or 0), one[0].id))


def _due_of(rows: Sequence[FixPromise], now: datetime) -> list[tuple[FixPromise, dict[str, Any]]]:
    looks = _looks_of(rows)
    read_rows = ((row, stands(row, looks[row.id], Here(), today(now))) for row in rows)
    return [(row, reading) for row, reading in read_rows if reading["state"] in (OVERDUE, LOOK_NOW)]
