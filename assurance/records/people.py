"""How many people an incident affects: counts, each a version, and every earlier one kept.

A count is made where the exports are, by ``tools/count_people.py``, which reads them, takes
each person once and prints counts alone. Posted here it becomes the next version of the
incident's count: the sources it read, the sources that are missing and why, how doubles were
taken out, and the fewest and the most people that it can be. Nobody types a total: the most
is what the sources and the doubles come to, and a document whose numbers do not come to it is
refused. A later version names the one before it and says why the number changed; the earlier
ones stay and are served.

A count is ``reported``: this service sees the numbers and not the exports. It holds no
person: a name or a reason with an ``@`` or a long number in it is refused.
"""

from __future__ import annotations

import datetime
import re

from django.db import IntegrityError, transaction
from django.utils.dateparse import parse_datetime

from assurance.incident_scope import person_ref

from . import evidence as ev
from .models import PeopleCount
from .refusals import RecordRefused, only
from .runs import digest

SCHEMA = "mythos.people-count/1"
MOST_SOURCES = 50
#: The largest number a count may hold: more people than there are.
MOST = 10 ** 11
LONGEST_NAME, LONGEST_WHY, LONGEST_REASON = 80, 300, 500
#: How far ahead of this service's clock a count may say that it was made.
AHEAD = datetime.timedelta(minutes=10)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
#: What a person is told by and a source is not.
_A_PERSON = re.compile(r"@|(?<![0-9A-Za-z])\d(?:[ ./-]?\d){8,}(?![0-9A-Za-z])")
_A_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")

_COUNT = frozenset({"schema", "counted_at", "sources", "missing", "doubles", "people"})
_SOURCE = frozenset({"name", "sha256", "told_apart_by", "rows", "rows_that_name_nobody", "people"})
_DOUBLES = frozenset({"within_a_source", "between_sources", "most_rows_of_one_person"})


def _refuse(said: str) -> RecordRefused:
    return RecordRefused("count_malformed", said)


def _words(value: object, longest: int, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > longest or not value.isprintable():
        raise _refuse(f"{what} is 1 to {longest} characters on one line")
    if _A_PERSON.search(_A_DATE.sub("", value)):
        raise RecordRefused("names_a_person", f"{what} holds an address or a long number: say it without")
    return value


def _number(value: object, what: str) -> int:
    if type(value) is not int or not 0 <= value <= MOST:
        raise _refuse(f"{what} is a whole number from 0")
    return value


def _source(source: object) -> dict:
    source = only(source, _SOURCE, _SOURCE, "a source")
    name = _words(source["name"], LONGEST_NAME, "a source's name")
    if not isinstance(source["sha256"], str) or _DIGEST.fullmatch(source["sha256"]) is None:
        raise _refuse(f"the digest of {name} is 64 of 0-9 and a-f")
    by = source["told_apart_by"]
    if not isinstance(by, list) or not 1 <= len(by) <= 20:
        raise _refuse(f"{name} names the 1 to 20 columns that tell a person apart")
    for column in by:
        _words(column, LONGEST_NAME, "a column's name")
    rows, nobody, people = (
        _number(source[each], f"{each} of {name}") for each in ("rows", "rows_that_name_nobody", "people")
    )
    if nobody > rows or people > rows - nobody or (people == 0) != (rows == nobody):
        raise _refuse(f"the numbers of {name} do not come to each other")
    return source


def checked(document: object, now: datetime.datetime) -> dict:
    """``document`` where it is a count whose numbers come to its total; refused otherwise."""
    document = only(document, _COUNT, _COUNT, "a count")
    if document["schema"] != SCHEMA:
        raise _refuse(f"a count is of {SCHEMA}")
    made = document["counted_at"]
    try:
        at = parse_datetime(made) if isinstance(made, str) and len(made) <= 40 else None
    except ValueError:
        at = None
    if at is None or at.tzinfo is None or at > now + AHEAD:
        raise _refuse("counted_at is a time with its zone, and not one still to come")
    sources, missing = document["sources"], document["missing"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= MOST_SOURCES:
        raise _refuse(f"a count reads 1 to {MOST_SOURCES} sources")
    if not isinstance(missing, list) or len(missing) > MOST_SOURCES:
        raise _refuse(f"a count names at most {MOST_SOURCES} missing sources, and an empty list where none is")
    sources = [_source(source) for source in sources]
    for source in missing:
        source = only(source, frozenset({"name", "why"}), frozenset({"name", "why"}), "a missing source")
        _words(source["name"], LONGEST_NAME, "a missing source's name")
        _words(source["why"], LONGEST_WHY, "why a source is missing")
    names = [source["name"] for source in (*sources, *missing)]
    if len(set(names)) != len(names):
        raise _refuse("a source is named once, read or missing")
    _comes_to(document, sources)
    return document


def _comes_to(document: dict, sources: list[dict]) -> None:
    """The total is what the sources and the doubles come to, and never a typed one."""
    doubles = only(document["doubles"], _DOUBLES, _DOUBLES, "what was taken out")
    within, between, most = (
        _number(doubles[each], each) for each in ("within_a_source", "between_sources", "most_rows_of_one_person")
    )
    people = only(document["people"], frozenset({"at_least", "at_most"}), frozenset({"at_least", "at_most"}), "a total")
    fewest, highest = _number(people["at_least"], "at_least"), _number(people["at_most"], "at_most")
    counted = sum(source["rows"] - source["rows_that_name_nobody"] for source in sources)
    in_sources = sum(source["people"] for source in sources)
    if within != counted - in_sources or highest != in_sources - between:
        raise _refuse("at_most is the people of every source less those that two sources share, and it is not that")
    if highest < max(source["people"] for source in sources) or not fewest <= highest or bool(fewest) != bool(highest):
        raise _refuse("at_least is no more than at_most, and at_most no less than the people of any one source")
    if (most == 0) != (counted == 0) or most > counted - highest + 1 or most * highest < counted:
        raise _refuse("most_rows_of_one_person does not fit the rows that were counted")


# --------------------------------------------------------------------- a count recorded
_FIELDS = frozenset({"finding", "count", "supersedes", "reason"})


def _incident(deployment, value: object) -> str:
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        raise RecordRefused("finding_required", "a count names its incident, a finding's uuid")
    if (ev.FINDING, value) not in ev.standing(deployment, [(ev.FINDING, value)]):
        raise RecordRefused("finding_unknown", "no finding of this deployment has that uuid")
    return value


def _said(document: dict) -> dict:
    """What a count says, without when it was made."""
    return {name: value for name, value in document.items() if name != "counted_at"}


def content_digest(row: PeopleCount, deployment) -> str:
    """The digest over everything a version says, its incident and its number included."""
    return digest({
        "deployment": str(deployment.uuid), "finding": row.finding_ref, "version": row.version,
        "supersedes": row.supersedes, "reason": row.reason, "count": row.document,
    })


def record(deployment, body: object, *, by, now: datetime.datetime) -> tuple[PeopleCount, PeopleCount | None]:
    """Record the next version of the count of one of ``deployment``'s incidents. That
    version, and the one before it."""
    body = only(body, _FIELDS, frozenset({"finding", "count"}), "a count")
    finding = _incident(deployment, body["finding"])
    document = checked(body["count"], now)
    head = PeopleCount.objects.filter(deployment_id=deployment.pk, finding_ref=finding).order_by("-version").first()
    if body.get("supersedes") != (None if head is None else head.content_digest):
        raise RecordRefused(
            "supersedes_not_head",
            "this incident has no count yet, so its first supersedes none" if head is None
            else f"supersedes is the content_digest of the count in force, version {head.version}",
        )
    reason = body.get("reason")
    if head is not None and _said(head.document) == _said(document):
        raise RecordRefused("nothing_changed", f"this is what version {head.version} already says")
    if head is not None or reason is not None:
        reason = _words(reason, LONGEST_REASON, "the reason a count changed")
    row = PeopleCount(
        deployment=deployment, finding_ref=finding, version=1 if head is None else head.version + 1,
        supersedes=None if head is None else head.content_digest, reason=reason or "", document=document,
        recorded_at=now, recorded_by_ref=person_ref(by.pk),
    )
    row.content_digest = content_digest(row, deployment)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "another count of this incident was recorded just now: read it first") from None
    return row, head


# ------------------------------------------------------------------------ a count read
def _people(number: int) -> str:
    return "1 person" if number == 1 else f"{number} people"


def says(document: dict) -> str:
    """The count in words that claim no more than it does."""
    fewest, most = document["people"]["at_least"], document["people"]["at_most"]
    read, missing = len(document["sources"]), len(document["missing"])
    nobody = sum(source["rows_that_name_nobody"] for source in document["sources"])
    said = _people(most) if fewest == most else f"Between {fewest} and {most} people"
    said += f" in the {'source' if read == 1 else f'{read} sources'} read."
    if missing:
        said += f" {missing} {'source is' if missing == 1 else 'sources are'} missing, so there may be more."
    if nobody == 1:
        said += " 1 row names nobody and is not in the count."
    elif nobody:
        said += f" {nobody} rows name nobody and are not in the count."
    return said


def _changed(row: PeopleCount, before: PeopleCount | None) -> dict | None:
    if before is None:
        return None
    now, was = row.document, before.document
    names, had = ({source["name"] for source in each["sources"]} for each in (now, was))
    return {
        "at_least": now["people"]["at_least"] - was["people"]["at_least"],
        "at_most": now["people"]["at_most"] - was["people"]["at_most"],
        "sources_added": sorted(names - had), "sources_gone": sorted(had - names),
        "sources_read_again": sorted(
            source["name"] for source in now["sources"]
            if source["name"] in had and source not in was["sources"]
        ),
    }


def _readable(row: PeopleCount, deployment) -> bool:
    return row.content_digest == content_digest(row, deployment)


def served(row: PeopleCount, before: PeopleCount | None, deployment, *, in_force: int) -> dict:
    """One version. One whose row no longer has its digest is unreadable, never a number."""
    head = {
        "count": str(row.uuid), "finding": row.finding_ref, "version": row.version, "supersedes": row.supersedes,
        "content_digest": row.content_digest, "in_force": row.version == in_force, "basis": "reported",
        "recorded_at": row.recorded_at.isoformat(), "recorded_by_ref": row.recorded_by_ref,
    }
    if not _readable(row, deployment):
        return {**head, "state": "unreadable", "says": "This count was changed after it was recorded. Count again."}
    document = row.document
    whole = not document["missing"] and not any(each["rows_that_name_nobody"] for each in document["sources"])
    exact = document["people"]["at_least"] == document["people"]["at_most"]
    known = before is not None and _readable(before, deployment)
    return {
        **head, "state": "complete" if whole and exact else "incomplete", "says": says(document),
        "reason": row.reason, "document": document, "changed": _changed(row, before if known else None),
    }


def page(deployment, *, finding: str | None, offset: int, page_size: int) -> dict:
    """The counts of ``deployment``'s incidents, the newest first, every version among them."""
    rows = PeopleCount.objects.filter(deployment_id=deployment.pk)
    if finding is not None:
        rows = rows.filter(finding_ref=finding)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset:offset + page_size])
    all_of = PeopleCount.objects.filter(
        deployment_id=deployment.pk, finding_ref__in={row.finding_ref for row in shown}
    )
    heads: dict[str, int] = {}
    earlier = {}
    for row in all_of.filter(version__in={row.version - 1 for row in shown}):
        earlier[(row.finding_ref, row.version)] = row
    for ref, version in all_of.values_list("finding_ref", "version"):
        heads[ref] = max(version, heads.get(ref, 0))
    return {
        "deployment": str(deployment.uuid),
        "people_counts": [
            served(row, earlier.get((row.finding_ref, row.version - 1)), deployment, in_force=heads[row.finding_ref])
            for row in shown
        ],
        "people_count_count": total, "offset": offset, "truncated": offset + len(shown) < total,
    }
