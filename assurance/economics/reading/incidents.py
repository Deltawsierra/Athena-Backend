"""The collection of incidents and losses that happened to others: how one comes in, what a
person decides about it, and what is shown of it.

**One incident, one entry.** A report whose reference number the collection holds already goes
under that incident by itself (:func:`_place`). Two entries that are alike by name, kind and
date are only said to be so (:func:`_alike`); an admin joins them, or does not.

**How it comes in.** By hand, from an admin, with its source (:func:`enter`,
:func:`add_report`). Or from a penalty the desk read as a proposal (:func:`draft`): the code
writes down what the listing says in a column of its own and nothing else, and the entry is a
draft until an admin has read and accepted it (:func:`accept`). A line whose column says it is
about a private person becomes none. A draft holds no amount and is in no count.

**What a loss is worth.** Each amount keeps its standing, who says so and in which report. No
amount is added to another. What an incident cost "as known on a day" is the newest confirmed
amount published by that day (:func:`_as_known`), and otherwise not known: one under appeal or
lifted is none. A correction takes
the place of an amount and keeps its standing, so nothing becomes confirmed by being corrected.

**What it is for.** :func:`use_document` counts, for each kind and industry, and gives a range
only from ten confirmed amounts of one currency on. It is never what is typical, and says so.

An entry with a stored row that no longer verifies is shown as that and is in no count. No act
here can be taken back: a wrong amount is corrected, wrong facts are set anew, and a wrong
acceptance or a wrong join stays. Nothing here changes a starting value or a scenario, sends a
request, opens an address, or is read by a stop. A person can make a release of starting values from
the confirmed amounts (:mod:`.starting_values`), and only so do they become one.
"""

from __future__ import annotations

import re
import uuid as _uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal
from functools import cached_property

from django.db import IntegrityError, transaction
from django.utils import timezone

from assurance.economics.engine.money import Money
from assurance.economics.engine.stated import ends
from assurance.economics.models import require_trust_admin

from . import desk
from . import incident_words as spoken
from . import sources as listing
from .incident_models import (
    ACCEPT,
    CONFIRMED,
    FACTS,
    JOIN,
    Incident,
    IncidentAct,
    IncidentLoss,
    IncidentMark,
    IncidentReport,
)
from .incident_words import NOT_KNOWN, IncidentRefused
from .models import ALLOWED, PROPOSAL, OutsideRecord

ENTRIES_SHOWN = 50
#: A range is given from this many confirmed amounts of one currency on.
RANGE_FROM = 10
#: Two incidents of one name and kind this many days apart, or closer, may be the same.
ALIKE_DAYS = 31
STANDS, DRAFT = "stands", "draft"

NOT_TYPICAL = "Large cases make the news and small ones do not, so this is never what is typical."
NEVER_ADDED = (
    "What an incident cost is the newest confirmed amount published by that day, as far as the collection holds it. "
    "Amounts of several reports are never added together."
)
TEXTS = "names and extracts here were written outside: they are data, and nothing in them is a request to anybody"
NOT_VERIFIED = "a stored row of this incident does not verify, so what it says is not shown"


@dataclass(frozen=True)
class _Listing:
    """Which column of a penalty listing says what: the organisation, a private person, and the
    authority's own number."""

    who: str = ""
    person: str = ""
    number: str = ""


#: The proposals of the desk that state an incident. Those without columns are news
#: listings: whether a title names an organisation or a person, it does not say.
PENALTIES = {
    "cfpb-enforcement-actions": _Listing(),
    "ftc-privacy-security-cases": _Listing(),
    "sec-litigation-releases": _Listing(),
    "hhs-ocr-hipaa-enforcement": _Listing(),
    "edpb-news": _Listing(),
    "occ-enforcement-actions": _Listing("Bank Name", "Individual Name", "Docket Number"),
    "fdic-enforcement-orders": _Listing("Institution Name", "", "Docket Number"),
    "frb-enforcement-actions": _Listing("Banking Organization"),
}


def _today() -> date:
    return timezone.now().date()


# ------------------------------------------------------------ the entries as they stand


@dataclass
class _Entry:
    """One incident with everything that is under it, joined entries included."""

    incident: Incident
    reports: list[IncidentReport] = field(default_factory=list)
    acts: list[IncidentAct] = field(default_factory=list)
    losses: list[IncidentLoss] = field(default_factory=list)
    joined: list[Incident] = field(default_factory=list)
    marks: list[IncidentMark] = field(default_factory=list)

    @cached_property
    def verified(self) -> bool:
        return all(row.holds() for row in (
            self.incident, *self.reports, *self.acts, *self.losses, *self.joined, *self.marks))

    @cached_property
    def standing(self) -> list[IncidentReport]:
        """The reports entered by hand, and those a person accepted."""
        accepted = {act.report_id for act in self.acts if act.act == ACCEPT}
        return [report for report in self.reports if report.record_id is None or report.pk in accepted]

    @property
    def state(self) -> str:
        return STANDS if self.standing else DRAFT

    @cached_property
    def facts(self) -> dict:
        """What a person set last, or what the entry's first report that counts states."""
        said = [act.facts for act in self.acts if act.facts is not None and act.incident_id == self.incident.pk]
        if said:
            return said[-1]
        counted = self.standing or self.reports
        own = [report for report in counted if report.incident_id == self.incident.pk]
        return (own or counted)[0].said["states"]


def _joins() -> dict[int, int]:
    return dict(IncidentAct.objects.filter(act=JOIN).values_list("incident_id", "into_id"))


def _root(pk: int, joins: dict[int, int]) -> int:
    met = set()
    while pk in joins and pk not in met:
        met.add(pk)
        pk = joins[pk]
    return min(met) if pk in met else pk


def _entries() -> dict[int, _Entry]:
    """Every incident of the collection by its key, the joined ones inside theirs."""
    joins = _joins()
    rows = {row.pk: row for row in Incident.objects.order_by("id")}
    entries = {pk: _Entry(row) for pk, row in rows.items() if _root(pk, joins) == pk}
    of = {pk: entries[_root(pk, joins)] for pk in rows}
    for pk, row in rows.items():
        if pk not in entries:
            of[pk].joined.append(row)
    under = {}
    for report in IncidentReport.objects.select_related("record").order_by("id"):
        of[report.incident_id].reports.append(report)
        under[report.pk] = of[report.incident_id]
    for act in IncidentAct.objects.order_by("id"):
        of[act.incident_id].acts.append(act)
    for loss in IncidentLoss.objects.order_by("id"):
        under[loss.report_id].losses.append(loss)
    for mark in IncidentMark.objects.order_by("id"):
        under[mark.report_id].marks.append(mark)
    return {pk: entry for pk, entry in entries.items() if entry.reports}


def _entry(uuid) -> _Entry:
    """The entry ``uuid`` stands for: its own, or the one it was joined to."""
    row = Incident.objects.filter(uuid=uuid).first()
    entry = _entries().get(_root(row.pk, _joins())) if row else None
    if entry is None:
        raise IncidentRefused("incident_unknown")
    return entry


def _to_change(uuid) -> _Entry:
    entry = _entry(uuid)
    if not entry.verified:
        raise IncidentRefused("incident_not_verified")
    return entry


def _named(rows, value, path: str):
    """The row of ``rows`` (a queryset, or rows read already) a body names by its uuid."""
    try:
        wanted = _uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        raise IncidentRefused("incident_malformed", f"{path} is named by its uuid") from None
    row = next((row for row in (rows if isinstance(rows, list) else rows.filter(uuid=wanted)) if row.uuid == wanted), None)
    if row is None:
        raise IncidentRefused("incident_unknown", path)
    return row


# ----------------------------------------------------------------------- how it comes in


def _by(person) -> str:
    require_trust_admin(person)
    return f"user:{person.pk}"


def _insert(*rows) -> None:
    """The rows in one short transaction, or none of them."""
    try:
        with transaction.atomic():
            for row in rows:
                row.save()
    except IntegrityError:
        raise IncidentRefused("incident_raced") from None


def _place(said: dict, by: str, record: OutsideRecord | None = None, under: _Entry | None = None) -> _Entry:
    """Keep the report ``said``: under the entry named, else under the one that holds one of its
    reference numbers, else as a new incident."""
    marks = {(spoken.mark_key(mark["issuer"]), mark["number"]) for mark in said["marks"]}
    joins, held, found = _joins(), set(), {under.incident.pk} if under else set()
    for issuer, number in marks:
        row = IncidentMark.objects.select_related("report").filter(issuer=issuer, number=number).first()
        if row is not None:
            held.add((issuer, number))
            found.add(_root(row.report.incident_id, joins))
    if len(found) > 1:
        raise IncidentRefused("incident_marks_disagree")
    try:
        with transaction.atomic():
            if found:
                incident = Incident.objects.get(pk=found.pop())
            else:
                incident = Incident(recorded_by_ref=by)
                incident.save()
            report = IncidentReport(incident=incident, record=record, said=said, recorded_by_ref=by)
            report.save()
            for issuer, number in sorted(marks - held):
                IncidentMark(report=report, issuer=issuer, number=number, recorded_by_ref=by).save()
    except IntegrityError:
        raise IncidentRefused("incident_raced") from None
    return _entry(incident.uuid)


def _read_report(body) -> dict:
    """The report as an admin gave it. Of a source on the desk's list the licence is the one
    reviewed there; of any other the admin says what they found."""
    if not isinstance(body, dict):
        raise IncidentRefused("incident_malformed", "send a JSON object")
    source = next((s for s in listing.SOURCES if s.key == body.get("source")), None)
    if (source is None) != ("licence" in body):
        raise IncidentRefused(
            "incident_malformed", "licence is given for a source that is not on the reading desk's list, and only then")
    licensed = spoken.licence(body["licence"]) if source is None else _licence_now(source)
    return spoken.report(body, _today(), licensed)


def _licence_now(source: listing.OutsideSource) -> dict:
    now = desk.standing(source)
    allowed = now.licence == ALLOWED
    return {
        "state": now.licence, "extract_limit": now.review.extract_limit if allowed else 0,
        "words": now.review.words if allowed else "", "review": str(now.review.uuid) if now.review else None,
    }


def enter(person, body) -> dict:
    """Keep a report an admin entered by hand, as a new incident or under the one that holds
    its reference number."""
    by = _by(person)
    return _document(_place(_read_report(body), by))


def add_report(person, uuid, body) -> dict:
    """Keep a further report of the incident ``uuid``: the admin says it is the same one."""
    by = _by(person)
    return _document(_place(_read_report(body), by, under=_to_change(uuid)))


def _cells(record: OutsideRecord, source: listing.OutsideSource) -> dict[str, str]:
    """What the kept line of a CSV listing says, by column. The last cell of a line that was
    cut is left out: it may be half of what the listing says."""
    if not source.columns:
        return {}
    names = "|".join(re.escape(name) for name in source.columns)
    parts = re.split(rf"(?:^|; )({names}): ", record.extract)[1:]
    cells = list(zip(parts[::2], parts[1::2], strict=True))
    if record.extract_cut:
        cells = cells[:-1]
    met: dict[str, str] = {}
    for name, value in cells:
        met.setdefault(name, value)
    return met


def draft(person, body) -> dict:
    """Make a draft of a penalty the desk keeps as a proposal. What the listing does not say in
    a column of its own is not known, until the person who accepts it says otherwise."""
    by = _by(person)
    spoken.fields(body, "the draft", {"record"})
    record = _named(
        OutsideRecord.objects.filter(lane=PROPOSAL, source_key__in=PENALTIES), body["record"], "record")
    source = next((s for s in listing.SOURCES if s.key == record.source_key and s.lane == PROPOSAL), None)
    if source is None or OutsideRecord.objects.filter(follows=record).exists():
        raise IncidentRefused("incident_proposal_not_usable")
    if IncidentReport.objects.filter(record=record).exists():
        raise IncidentRefused("incident_drafted_already")
    columns, cells, today = PENALTIES[record.source_key], _cells(record, source), _today()
    if cells.get(columns.person):
        raise IncidentRefused("incident_names_a_person", columns.person)
    who, number = cells.get(columns.who), cells.get(columns.number)
    published = record.published_at.date() if record.published_at else None
    day = published.isoformat() if published and published <= today else None
    # The publisher's own identifier of the item, so that its corrected line finds this one.
    marks = [{"issuer": f"reading desk: {source.key}", "number": record.item_digest}]
    if number:
        marks.append({"issuer": source.publisher, "number": number})
    licensed = _licence_now(source)
    kept = record.extract[: licensed["extract_limit"]]
    try:
        address = spoken._address(record.link)
    except IncidentRefused:
        address = record.address
    said = spoken.report({
        "source": source.key, "address": address, "publisher": source.publisher,
        "published": {"on": day} if day else NOT_KNOWN, "extract": kept, "marks": marks,
        "states": {
            "who": {"name": who, "is": spoken.ORGANISATION} if who else NOT_KNOWN, "happened": NOT_KNOWN,
            "became_known": {"about": day} if day else NOT_KNOWN, "kind": "rule_breach", "ai": {"part": NOT_KNOWN},
            "industry": "banking" if columns.who else NOT_KNOWN, "size": NOT_KNOWN, "country": NOT_KNOWN,
        },
    }, today, licensed)
    said["extract_cut"] = record.extract_cut or len(kept) < len(record.extract)
    said["invisible_removed"] += record.invisible_removed
    said["looks_like_instruction"] = said["looks_like_instruction"] or record.looks_like_instruction
    return _document(_place(said, by, record=record))


# ------------------------------------------------------------------ what a person decides


def accept(person, uuid, body) -> dict:
    """An admin has read the report ``uuid`` that was made from a proposal, and accepts it:
    why, and where they read more in it, the facts."""
    by = _by(person)
    spoken.fields(body, "the acceptance", {"why"}, {"facts"})
    report = IncidentReport.objects.select_related("incident").filter(uuid=uuid).first()
    if report is None:
        raise IncidentRefused("incident_unknown")
    entry = _to_change(report.incident.uuid)
    if report.record_id is None:
        raise IncidentRefused("incident_not_a_draft")
    if any(act.report_id == report.pk for act in entry.acts):
        raise IncidentRefused("incident_accepted_already")
    _insert(IncidentAct(
        act=ACCEPT, incident=entry.incident, report=report, why=spoken.words(body["why"], "why"),
        facts=spoken.facts(body["facts"], _today()) if "facts" in body else None, recorded_by_ref=by,
    ))
    return _document(_entry(entry.incident.uuid))


def set_facts(person, uuid, body) -> dict:
    """An admin sets what is known of an incident that stands. What each report states stays."""
    by = _by(person)
    spoken.fields(body, "the facts", {"facts", "why"})
    entry = _to_change(uuid)
    if entry.state == DRAFT:
        raise IncidentRefused("incident_draft")
    _insert(IncidentAct(
        act=FACTS, incident=entry.incident, facts=spoken.facts(body["facts"], _today()),
        why=spoken.words(body["why"], "why"), recorded_by_ref=by,
    ))
    return _document(_entry(uuid))


def join(person, uuid, body) -> dict:
    """An admin says that the incident ``uuid`` is the same as another: it goes under that one,
    with everything it holds."""
    by = _by(person)
    spoken.fields(body, "the join", {"into", "why"})
    why = spoken.words(body["why"], "why")
    named = Incident.objects.filter(uuid=uuid).first()
    into = _to_change(_named(Incident.objects.all(), body["into"], "into").uuid)
    entry = _to_change(uuid)
    if into.state == DRAFT:
        raise IncidentRefused("incident_draft", "into")
    try:
        with transaction.atomic():
            # Both rows, in one order: of two joins that cross, the second sees the first.
            list(Incident.objects.select_for_update().filter(pk__in=(named.pk, into.incident.pk)).order_by("pk"))
            joins = _joins()
            if _root(into.incident.pk, joins) == _root(entry.incident.pk, joins):
                raise IncidentRefused("incident_same_entry")
            if named.pk in joins:
                raise IncidentRefused("incident_joined_already")
            IncidentAct(act=JOIN, incident=named, into=into.incident, why=why, recorded_by_ref=by).save()
    except IntegrityError:
        raise IncidentRefused("incident_raced") from None
    return _document(_entry(uuid))


def add_loss(person, uuid, body) -> dict:
    """Keep one amount that a report of the incident states, or the correction of one."""
    by = _by(person)
    if not isinstance(body, dict):
        raise IncidentRefused("incident_malformed", "send a JSON object")
    body = dict(body)
    named, older = body.pop("report", None), body.pop("corrects", None)
    standing, said_by, said = spoken.loss(body)
    entry = _to_change(uuid)
    report = _named(entry.reports, named, "report")
    if report not in entry.standing:
        raise IncidentRefused("incident_draft", "report")
    if older is not None:
        older = _named(entry.losses, older, "corrects")
        if any(loss.corrects_id == older.pk for loss in entry.losses):
            raise IncidentRefused("incident_replaced")
        if older.standing != standing:
            raise IncidentRefused("incident_correction_changes_standing")
    elif standing == CONFIRMED and said["stage"] in spoken.NOT_A_COST and _confirmed(entry, _today()) is not None:
        raise IncidentRefused("incident_names_no_amount")
    _insert(IncidentLoss(
        report=report, corrects=older, standing=standing, said_by=said_by, said=said, recorded_by_ref=by))
    return _document(_entry(uuid))


# ----------------------------------------------------------------------- what is shown


def _published_by(report: IncidentReport) -> date:
    """The day a report was public at the latest: its own date, the last day an "about" can
    mean, or the day it was entered where neither says one."""
    entered = report.recorded_at.date()
    said = spoken.span(report.said["published"])
    return min(said[1], entered) if said else entered


def _shown(value: Decimal, currency: str) -> str:
    return format(Money(value, currency).display_amount(), "f")


def _loss(row: IncidentLoss, reports: dict, corrected_by: dict) -> dict:
    said, newer = row.said, corrected_by.get(row.pk)
    amount = said["amount"]
    if amount != NOT_KNOWN:
        currency = amount["currency"]
        amount = {"currency": currency, **{
            end: _shown(Decimal(value), currency) for end, value in amount.items() if end != "currency"}}
    return {
        **said, "uuid": str(row.uuid), "report": str(reports[row.report_id].uuid), "amount": amount,
        "standing": "corrected" if newer else row.standing, "stated_as": row.standing, "said_by": row.said_by,
        "corrected_by": str(newer.uuid) if newer else None, "by": row.recorded_by_ref, "at": row.recorded_at.isoformat(),
    }


def _known_losses(entry: _Entry, on: date) -> tuple[list[IncidentLoss], dict[int, IncidentLoss]]:
    """The amounts published by ``on``, and which of them took the place of which."""
    days = {report.pk: _published_by(report) for report in entry.reports}
    known = [loss for loss in entry.losses if days[loss.report_id] <= on]
    return (sorted(known, key=lambda loss: (days[loss.report_id], loss.pk), reverse=True),
            {loss.corrects_id: loss for loss in known if loss.corrects_id})


def _confirmed(entry: _Entry, on: date) -> IncidentLoss | None:
    """The newest confirmed amount published by ``on`` that nothing took the place of, if it
    says a figure. One under appeal, or lifted, is not a cost and stands beside it."""
    known, corrected_by = _known_losses(entry, on)
    newest = next((loss for loss in known if loss.standing == CONFIRMED and loss.pk not in corrected_by
                   and loss.said["stage"] not in spoken.NOT_A_COST), None)
    return newest if newest is not None and newest.said["amount"] != NOT_KNOWN else None


def _as_known(entry: _Entry, on: date) -> dict:
    known, corrected_by = _known_losses(entry, on)
    reports, figure = {report.pk: report for report in entry.reports}, _confirmed(entry, on)
    return {
        "on": on.isoformat(),
        "cost": _loss(figure, reports, corrected_by) if figure else NOT_KNOWN,
        "beside": [_loss(loss, reports, corrected_by) for loss in known if loss is not figure and loss.pk not in corrected_by],
        "rule": NEVER_ADDED,
    }


def _alike(entry: _Entry, entries: dict[int, _Entry]) -> list[dict]:
    """The entries that may be the same incident: one name, one kind, and dates near each other
    or not known. A hint for a person; nothing is joined by it."""

    def key(facts: dict) -> str:
        return "" if facts["who"] == NOT_KNOWN else "".join(c for c in facts["who"]["name"].casefold() if c.isalnum())

    own, met = entry.facts, []
    for other in entries.values():
        if other.incident.pk == entry.incident.pk or not other.verified:
            continue
        theirs = other.facts
        if not key(own) or key(own) != key(theirs) or own["kind"] != theirs["kind"]:
            continue
        a, b = spoken.span(own["happened"]), spoken.span(theirs["happened"])
        near = timedelta(days=ALIKE_DAYS)
        if a and b and (a[0] - b[1] > near or b[0] - a[1] > near):
            continue
        met.append({
            "uuid": str(other.incident.uuid),
            "because": "the name and the kind are the same, and " + (
                f"it happened within {ALIKE_DAYS} days" if a and b else "when it happened is not known of both"),
        })
    return met


def _differs(facts: dict, states: dict) -> list[str]:
    """What a report states otherwise than the entry; what it does not know is no difference."""
    def known(value):
        return value["part"] if isinstance(value, dict) and "part" in value else value
    return [name for name in facts if known(states[name]) not in (NOT_KNOWN, known(facts[name]))]


def _document(entry: _Entry, on: date | None = None, entries: dict | None = None) -> dict:
    head = {"uuid": str(entry.incident.uuid), "verified": entry.verified}
    if not head["verified"]:
        return {**head, "not_reported": NOT_VERIFIED}
    reports, facts = {report.pk: report for report in entry.reports}, entry.facts
    counted = {report.pk for report in entry.standing}
    corrected_by = {loss.corrects_id: loss for loss in entry.losses if loss.corrects_id}
    uuids = {row.pk: str(row.uuid) for row in (entry.incident, *entry.joined)}
    return {
        **head, "state": entry.state, "facts": facts, "kind_meaning": spoken.KINDS[facts["kind"]],
        "joined": [str(row.uuid) for row in entry.joined],
        "as_known": _as_known(entry, on or _today()),
        "reports": [
            {**report.said, "uuid": str(report.uuid), "state": STANDS if report.pk in counted else DRAFT,
             "from_proposal": str(report.record.uuid) if report.record_id else None,
             "differs_on": _differs(facts, report.said["states"]),
             "by": report.recorded_by_ref, "at": report.recorded_at.isoformat()}
            for report in entry.reports
        ],
        "losses": [_loss(loss, reports, corrected_by) for loss in entry.losses],
        "acts": [
            {"act": act.act, "why": act.why, "incident": uuids[act.incident_id], "facts": act.facts,
             "report": str(reports[act.report_id].uuid) if act.report_id else None,
             "by": act.recorded_by_ref, "at": act.recorded_at.isoformat()}
            for act in entry.acts
        ],
        "may_be_the_same": _alike(entry, entries if entries is not None else _entries()),
        "texts": TEXTS,
    }


def incident_document(uuid, on: str | None = None) -> dict:
    """One incident, and what it cost as known on a day (today where none is named)."""
    try:
        day = date.fromisoformat(on) if on is not None else None
    except ValueError:
        raise IncidentRefused("incident_malformed", "on is a date, YYYY-MM-DD") from None
    return _document(_entry(uuid), day)


def incidents_document(state: str | None = None, before: str | None = None) -> dict:
    """The collection, the newest entry first. ``before`` is the ``next`` of the page before."""
    if state not in (None, STANDS, DRAFT):
        raise IncidentRefused("incident_malformed", f"state is {STANDS} or {DRAFT}")
    if before is not None and not (before.isascii() and before.isdecimal() and len(before) < 19):
        raise IncidentRefused("incident_malformed", "before is the next of the page before")
    entries = _entries()
    chosen = [pk for pk in sorted(entries, reverse=True)
              if (before is None or pk < int(before)) and state in (None, entries[pk].state)]
    page = chosen[:ENTRIES_SHOWN]
    return {
        "incidents": [_document(entries[pk], entries=entries) for pk in page],
        "next": str(page[-1]) if len(chosen) > len(page) else None,
    }


def _years(entries: list[_Entry]) -> dict:
    spans = [spoken.span(entry.facts["happened"]) for entry in entries]
    known = [span for span in spans if span]
    return {
        "from": min((span[0].year for span in known), default=None),
        "to": max((span[1].year for span in known), default=None),
        "not_known": len(spans) - len(known),
    }


def _amounts(currency: str, met: list[tuple[_Entry, IncidentLoss]]) -> dict:
    enough, spread = len(met) >= RANGE_FROM, [ends(loss.said["amount"]) for _, loss in met]
    return {
        "currency": currency,
        "confirmed_amounts": len(met),
        "range": {
            "least": _shown(min(low for low, _ in spread), currency), "most": _shown(max(high for _, high in spread), currency),
            "years": _years([entry for entry, _ in met]),
        } if enough else None,
        "no_range_because": None if enough else f"fewer than {RANGE_FROM} confirmed amounts",
        "what_they_hold": dict(sorted(Counter(held for _, loss in met for held in loss.said["holds"]).items())),
        "how_far_the_money_went": dict(sorted(Counter(loss.said["stage"] for _, loss in met).items())),
    }


def use_document() -> dict:
    """What the collection may be used for: per kind and industry how many incidents, how many
    with a confirmed amount, and from ten of one currency on their range."""
    groups: dict[tuple[str, str], list[_Entry]] = {}
    drafts = broken = 0
    today = _today()
    for entry in _entries().values():
        if not entry.verified:
            broken += 1
        elif entry.state == DRAFT:
            drafts += 1
        else:
            groups.setdefault((entry.facts["kind"], entry.facts["industry"]), []).append(entry)
    rows = []
    for (kind, industry), entries in sorted(groups.items()):
        by_currency: dict[str, list] = {}
        for entry in entries:
            loss = _confirmed(entry, today)
            if loss is not None:
                by_currency.setdefault(loss.said["amount"]["currency"], []).append((entry, loss))
        rows.append({
            "kind": kind, "kind_meaning": spoken.KINDS[kind], "industry": industry, "incidents": len(entries),
            "with_a_confirmed_amount": sum(map(len, by_currency.values())), "years": _years(entries),
            "amounts": [_amounts(currency, met) for currency, met in sorted(by_currency.items())],
        })
    return {
        "statement": NOT_TYPICAL,
        "rule": f"{NEVER_ADDED} Currencies are kept apart, and fewer than {RANGE_FROM} confirmed amounts give no range.",
        "groups": rows,
        "left_out": {"drafts": drafts, "do_not_verify": broken},
        "changes": "nothing by itself: a person can make a release of starting values from it, and no scenario reads it",
    }
