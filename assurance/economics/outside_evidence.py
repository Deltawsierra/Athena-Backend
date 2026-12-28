"""What the reading desk read from outside, held against one deployment: which holes of its
own are being exploited, and how often and how long its declared providers were away.

**Exploited holes** (:func:`exploited_holes`). The newest catalogue on record is compared with
the deployment's newest component lists, as the advisories read them, and with its open
findings. By CVE number: ``exploited`` where an advisory says the installed version is
affected, or an open finding names the number. ``perhaps``, with its reason, where the
advisory cannot tell, or where a list and the catalogue share a product's name alone.
``none_found`` is said only of components the advisories' reading answered; of every other
one it is ``not_known``.

**Providers' outages** (:func:`provider_outages`). The provider of a deployment is the one its
assets declare; without one, or without a history of it, the answer is ``not_known``.

**Published changes of insurance** (:func:`published_questions`). The questions they make for
a broker, as :mod:`.reading.ahead` words them.

**No figure moves by itself.** A scenario shows that an event's frequency was stated before a
hole was known to be exploited (:func:`scenario_holes`), and proposes looking at it again. What
is offered is a source a person may name in a new statement (:data:`REF`), and
:func:`refuse_unknown` holds such a name to what is on record. No factor is applied anywhere.

What was read under a licence that no longer allows it is not used. It writes nothing, sends
nothing, and no stop reads it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime, time, timedelta
from fractions import Fraction
from typing import Any

from django.db.models import Max, Q, TextField
from django.db.models.functions import Cast

from assurance.advisories import watch
from assurance.advisories.ai_stack import newest_with_readings, said_of
from assurance.advisories.product_ids import folded
from assurance.models import RESOLVED_FINDING_STATUSES, Finding

from .engine import frequency_evidence as fe
from .engine.money import decimal_text
from .engine.parameters import Unit
from .engine.provenance import SourceType
from .models import EffectFinding, FrequencyEvidence, LossEvent, ScenarioOccurrence
from .reading import desk, exploited, outages
from .reading import sources as listing
from .reading.models import (
    ALLOWED,
    OutsideContents,
    OutsideLicenceReview,
    OutsideSighting,
)

EXPLOITED, PERHAPS, NONE_FOUND, NOT_KNOWN = "exploited", "perhaps", "none_found", "not_known"
#: How a statement names what was read: this, the uuid of the facts, ``#``, and the CVE number
#: or ``outages``.
REF = "outside-reading:"
_NAMED = re.compile(re.escape(REF) + r"\S*")
_REF = re.compile(re.escape(REF) + r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})#(CVE-[0-9]{4}-[0-9]{4,19}|outages)")
LOOK_AGAIN = "look at this event's frequency again, and state it anew in a new version if it no longer holds"
NOT_THE_CUSTOMERS = "the day the catalogue sets for US federal agencies, and no duty of this customer"
PROPOSED_AS = SourceType.EXPERT_ESTIMATE.value
#: Answers that are none: the advisories did not look, or did not know the product.
_UNREAD = frozenset({"not_looked", "product_not_matched"})
_SHARED_NAMES = frozenset({"multiple-products", "products"})
#: The most answers one history is joined from, and the most findings a list is ordered by.
MAX_ANSWERS = 1000
MAX_NAMED = 5000


# ------------------------------------------------------------------- what is held


def _allowed(key: str) -> bool:
    review = desk._newest(OutsideLicenceReview, key)
    return review is not None and review.state == ALLOWED


class Catalogue:
    """The newest catalogue on record, by CVE number and by product name."""

    def __init__(self, row: OutsideContents):
        facts = row.facts()
        self.row, self.version = row, facts["version"]
        self.made_on = row.made_at.astimezone(UTC).date()
        self.holes = {hole["cve"]: hole for hole in facts["holes"]}
        self.words = f"exploited, says the catalogue of {self.made_on.isoformat()}"

    def by_name(self) -> dict[str, list[str]]:
        names: dict[str, list[str]] = {}
        for number, hole in self.holes.items():
            product = _name(hole["product"])
            if product not in _SHARED_NAMES:
                for name in {product, f"{_name(hole['vendor'])}-{product}"}:
                    names.setdefault(name, []).append(number)
        return names

    def mark(self, finding: Finding) -> dict | None:
        """The word for a finding that is open and names a hole of the catalogue."""
        if finding.status in RESOLVED_FINDING_STATUSES:
            return None
        numbers = sorted(numbers_of(finding) & self.holes.keys())
        return {"words": self.words, "cves": numbers} if numbers else None


def catalogue() -> Catalogue | None:
    """The newest catalogue that may be used, or None."""
    for source in listing.SOURCES:
        if source.form == exploited.FORM and _allowed(source.key):
            row = OutsideContents.objects.filter(record__source_key=source.key).order_by("-id").first()
            return Catalogue(row) if row is not None else None
    return None


def _name(text: str) -> str:
    return folded("-".join(text.split()))


def numbers_of(finding: Finding) -> set[str]:
    """The CVE numbers a finding is about: in its title or type, or in the field of the
    engine's own record that is there for one. A number elsewhere in it is no claim."""
    said = [finding.title, finding.finding_type]
    raw = finding.raw if isinstance(finding.raw, Mapping) else {}
    for field in ("cve", "cve_id", "cves", "cve_ids"):
        value = raw.get(field)
        said += value if isinstance(value, list) else [value]
    return {number for one in said if isinstance(one, str) for number in exploited.CVE.findall(one.upper())}


# ---------------------------------------------------------------- exploited holes


def _promises(deployment: Any, now: datetime) -> list[tuple[Any, dict]]:
    rows = list(watch.current(deployment).order_by("-id")[: watch.MAX_PROMISES])
    return [(row, reading) for row, _looks, reading in watch.read(deployment, rows, now=now)]


def _fix(promises, numbers: Iterable[str], *, product: str | None, finding: str | None, fixed_in: list[str]) -> dict:
    """Whether a fix is out, installed or promised, and what says so."""
    wanted = set(numbers)
    for row, reading in promises:
        ours = row.finding_ref == finding if finding else (
            row.product_id and product and folded(row.product_id) == folded(product)
            and (not row.advisory_id or row.advisory_id in wanted)
        )
        if ours and reading["state"] != watch.WITHDRAWN:
            state = {watch.INSTALLED: "installed", watch.OUT_NOT_INSTALLED: "out", watch.OUT_NOT_KNOWN_HERE: "out"}.get(
                reading["state"], "promised")
            day = reading["present_date"]
            return {"state": state, "says": "the record of the promised fix", "promise": str(row.uuid),
                    "stands": reading["state"], "promised_for": day.isoformat() if day else None, "fixed_in": fixed_in}
    says = "the advisory names a version that holds it" if fixed_in else "neither an advisory nor a promise says"
    return {"state": "out" if fixed_in else NOT_KNOWN, "says": says, "promise": None, "stands": None,
            "promised_for": None, "fixed_in": fixed_in}


def _shown(held: Catalogue, number: str, state: str, how: str, where: dict, fix: dict) -> dict:
    hole = held.holes[number]
    return {
        "cve": number, "state": state, "how": how, "vendor": hole["vendor"], "product": hole["product"], "name": hole["name"],
        "known_since": hole["added"], "ransomware": hole["ransomware"],
        "catalogue_due_date": {"day": hole["due"], "is": NOT_THE_CUSTOMERS},
        "words": held.words if state == EXPLOITED else f"perhaps {held.words}",
        "where": where, "fix": fix, "source": f"{REF}{held.row.uuid}#{number}",
    }


def _of_component(held: Catalogue, names: dict, place: str, component: Mapping, one: Mapping | None, promises) -> list[dict]:
    where = {"place": place, "component": component["name"], "version": component["version"], "finding": None}
    product, found, settled = component["product_id"], [], set()
    for advisory in (one or {}).get("advisories", ()):
        for number in sorted({name.upper() for name in advisory["advisory_ids"]} & held.holes.keys()):
            settled.add(number)
            if advisory["answer"] == "not_affected":
                continue
            fixed = advisory["fixed_in"] or []
            fix = _fix(promises, advisory["advisory_ids"], product=product, finding=None,
                       fixed_in=[str(at) for at in (fixed if isinstance(fixed, (list, tuple)) else [fixed])])
            sure = advisory["answer"] == "affected"
            how = ("by its CVE number: an advisory says this version is affected" if sure
                   else f"by its CVE number, and the advisory cannot tell for this version ({advisory['reason']})")
            found.append(_shown(held, number, EXPLOITED if sure else PERHAPS, how, where, fix))
    for number in names.get(_name(component["name"].rsplit("/", 1)[-1].rsplit(":", 1)[-1]), ()):
        if number not in settled:
            fix = _fix(promises, [number], product=product, finding=None, fixed_in=[])
            found.append(_shown(held, number, PERHAPS, "by the product's name alone: the list gives a product and a version "
                                "and no CVE number, and the catalogue names no version", where, fix))
    return found


def exploited_holes(deployment: Any, *, now: datetime) -> dict:
    """The holes of ``deployment`` that the newest catalogue says are being exploited."""
    held = catalogue()
    if held is None:
        return {"deployment": str(deployment.uuid), "state": NOT_KNOWN, "catalogue": None, "holes": [], "places": [],
                "why": "no catalogue of exploited holes was read under a licence that allows it"}
    names, promises = held.by_name(), _promises(deployment, now)
    holes, places = [], []
    lists, more = newest_with_readings(deployment)
    for listed, reading in lists:
        said, _unsaid = said_of(reading, now)
        components, answered = listed.components(), 0
        for at, component in enumerate(components):
            one = said.get(at)
            answered += one is not None and one["answer"] not in _UNREAD
            holes += _of_component(held, names, listed.place, component, one, promises)
        places.append({
            "place": listed.place, "list": str(listed.uuid), "recorded_at": listed.recorded_at.isoformat(),
            "said_to_be_whole": listed.whole, "compared_by_number": answered,
            "not_known": len(components) - answered + listed.unread,
        })
    for finding in deployment.findings.exclude(status__in=RESOLVED_FINDING_STATUSES).only(
        "uuid", "title", "finding_type", "raw", "status"
    ):
        for number in sorted(numbers_of(finding) & held.holes.keys()):
            where = {"place": None, "component": None, "version": None, "finding": str(finding.uuid)}
            fix = _fix(promises, [number], product=None, finding=str(finding.uuid), fixed_in=[])
            holes.append(_shown(held, number, EXPLOITED, "by its CVE number: an open finding names it", where, fix))
    holes.sort(key=lambda hole: (hole["state"] != EXPLOITED, hole["known_since"], hole["cve"]))
    unknown = sum(one["not_known"] for one in places)
    if holes:
        state, why = holes[0]["state"], None
    elif not places:
        state, why = NOT_KNOWN, "this deployment has no component list on record"
    elif unknown or more:
        state, why = NOT_KNOWN, f"none found among the components compared, and {unknown} or more were not compared by number"
    else:
        state, why = NONE_FOUND, "every component of the lists on record was compared by CVE number"
    return {
        "deployment": str(deployment.uuid), "state": state, "why": why, "holes": holes, "places": places, "more_places": more,
        "catalogue": {
            "made_on": held.made_on.isoformat(), "version": held.version, "holes": len(held.holes),
            "read_at": held.row.record.read_at.isoformat(), "publisher_address": held.row.record.address,
            "does_not_say": "a hole that is not in the catalogue may be exploited all the same",
        },
    }


def exploited_first(rows, held: Catalogue | None):
    """The primary keys among ``rows`` (open findings of one deployment) the catalogue names."""
    if held is None:
        return []
    named = rows.exclude(status__in=RESOLVED_FINDING_STATUSES).annotate(raw_text=Cast("raw", TextField())).filter(
        Q(title__icontains="cve-") | Q(finding_type__icontains="cve-") | Q(raw_text__icontains="cve-")
    )
    return [finding.pk for finding in named.order_by("-last_seen")[:MAX_NAMED] if held.mark(finding)]


def scenario_holes(scenario: Any, *, now: datetime) -> dict:
    """Each event of ``scenario``: when its frequency was stated, and which exploited holes of
    the deployment became known after that day. It changes nothing."""
    found = exploited_holes(scenario.deployment, now=now)
    holes: dict[str, dict] = {}
    for hole in found["holes"]:
        if hole["state"] == EXPLOITED:
            holes.setdefault(hole["cve"], {**hole, "findings": set()})["findings"].add(hole["where"]["finding"])
    stated: dict[str, tuple[datetime, str]] = {}
    for model, words in ((ScenarioOccurrence, "the statement of how often its events come"),
                         (FrequencyEvidence, "the statement counted from records")):
        row = model.objects.filter(scenario=scenario).first()
        for event in (row.document.get("events") or []) if row is not None else []:
            stated[event["event_key"]] = (row.recorded_at, words)
    linked: dict[str, set[str]] = {}
    for key, finding in EffectFinding.objects.filter(effect__scenario=scenario).values_list(
        "effect__loss_event__event_key", "finding"
    ):
        linked.setdefault(key, set()).add(finding)
    events = []
    for key in LossEvent.objects.filter(scenario=scenario).order_by("event_key").values_list("event_key", flat=True):
        at, words = stated.get(key, (scenario.recorded_at, "the scenario version itself"))
        on = at.astimezone(UTC).date().isoformat()
        after = [{
            "cve": number, "known_since": hole["known_since"], "source": hole["source"], "fix": hole["fix"]["state"],
            "says": f"this event's frequency was stated before {number} was known to be exploited",
            "bears_on_it": "this event rests on a finding that names it" if hole["findings"] & linked.get(key, set())
            else "a hole of the same system: whether it bears on this event is for a person to say",
        } for number, hole in sorted(holes.items()) if on < hole["known_since"]]
        events.append({"event": key, "frequency_stated_on": on, "stated_in": words, "stated_before": after,
                       "proposed": LOOK_AGAIN if after else None})
    return {
        "scenario": str(scenario.uuid), "state": found["state"], "why": found["why"], "catalogue": found["catalogue"],
        "events": events, "changes_a_figure": False,
        "to_name_one": f"put its source in evidence_ref of a new statement; what is stated then is a person's ({PROPOSED_AS})",
    }


# --------------------------------------------------------------- providers' outages


def _declared(deployment: Any) -> list[str]:
    return sorted(set(deployment.assets.filter(provider__isnull=False).values_list("provider__name", flat=True)))


def _source_of(provider: str) -> listing.OutsideSource | None:
    return next((source for source in listing.SOURCES if _name(provider) in map(_name, source.providers)), None)


def _history(source: listing.OutsideSource):
    """The newest facts of ``source`` and the one history its answers make."""
    rows = list(OutsideContents.objects.filter(record__source_key=source.key).select_related("record").order_by("-id")[:MAX_ANSWERS])
    if not rows:
        return None
    again = dict(OutsideSighting.objects.filter(record__in=[row.record_id for row in rows]).order_by()
                 .values_list("record").annotate(last=Max("round__begun_at")))
    return rows[0], *outages.joined(
        (max(row.record.read_at, again.get(row.record_id, row.record.read_at)), row.facts()["entries"]) for row in rows)


def _hours(length: timedelta) -> str:
    return decimal_text(fe._rounded(Fraction(length // timedelta(seconds=1), 3600)))


def provider_outages(deployment: Any, *, since: date | None = None, service: str | None = None,
                     event: str = "provider-outage") -> dict:
    """For each declared provider: its outages in the window, how often a year and how long,
    and the statement a person may make with it."""
    providers = [_of_provider(name, since, service, event) for name in _declared(deployment)]
    return {
        "deployment": str(deployment.uuid), "providers": providers, "state": "read" if any(
            one["state"] == "read" for one in providers) else NOT_KNOWN,
        "why": None if providers else "no asset of this deployment declares its provider",
        "own_word": outages.OWN_WORD, "changes_a_figure": False,
    }


def _of_provider(name: str, since: date | None, service: str | None, event: str) -> dict:
    source = _source_of(name)
    nothing = {"provider": name, "source": source.key if source else None, "state": NOT_KNOWN}
    if source is None:
        return {**nothing, "why": "no published history of this provider is on the desk's list"}
    held = _history(source) if _allowed(source.key) else None
    if held is None:
        return {**nothing, "why": "its history was not read under a licence that allows it"}
    row, begins, until, entries = held
    services = sorted({one["service"] for one in entries})
    if service is not None:
        entries = [one for one in entries if one["service"] == service]
        if service not in services:
            return {**nothing, "why": "its history names no such service", "services": services}
    if since is not None:
        begins = max(begins, datetime.combine(since, time.min, UTC))
    length = outages.days(begins, until)
    window = {"from": begins.isoformat(), "to": until.isoformat(), "days": round(length, 1), "address": row.record.address}
    if length < outages.MIN_DAYS:
        return {**nothing, "state": "refused", "window": window,
                "why": f"a rate a year is read from at least {outages.MIN_DAYS} days of history, never stretched from fewer"}
    counted = [one for one in entries if one["bad"] not in outages.NO_OUTAGE]
    # The oldest entry marks where the history begins and is not counted.
    listed = [one for one in outages.outages(counted) if one["began"] > begins]
    merged = [one for one in outages.outages(counted, together=True) if one["began"] > begins]
    lengths = sorted(one["ended"] - one["began"] for one in merged if one["ended"])
    reference = f"{REF}{row.uuid}#outages"
    on = until.date()
    # What the gamma of the count and the window says of the rate, its own low and high.
    span = Fraction((until - begins) // timedelta(seconds=1), 86400)
    scale = decimal_text(fe._rounded(Fraction(fe.DAYS_A_YEAR) / span))
    rate = fe._measured(
        "provider_outage.rate", Unit.COUNT, {"id": "gamma", "version": 1, "params": {"shape": str(len(merged) + 1), "scale": scale}},
        (len(merged) + 1) * Fraction(fe.DAYS_A_YEAR) / span, SourceType.EXPERT_ESTIMATE, reference, on, {})
    stated = {"source_type": PROPOSED_AS, "evidence_ref": reference, "effective_date": on.isoformat()}
    a_year = {"low": decimal_text(rate.low), "base": decimal_text(rate.base), "high": decimal_text(rate.high)}
    draws = {"id": "negative_binomial", "version": 1, "params": {
        "size": str(len(merged) + 1), "probability": decimal_text(fe._rounded(span / (span + fe.DAYS_A_YEAR)))}}
    middle = lengths[len(lengths) // 2] if lengths else None
    return {
        "provider": name, "source": source.key, "state": "read", "why": None, "window": window, "services": services,
        "service": service, "outages": [_outage(one) for one in reversed(listed)],
        "not_counted": {"words": sorted(outages.NO_OUTAGE), "entries": len(entries) - len(counted)},
        "a_year": {**a_year, "outages": len(merged), "from": window["from"], "to": window["to"], "source": reference,
                   "is": "low and high are the 5th and 95th percentile of the rate the count and the window leave open; "
                   "outages of several services at the same time are one"},
        "how_long_hours": {"as_they_were": [_hours(one) for one in lengths], "without_a_known_end": len(merged) - len(lengths),
                           "from": window["from"], "to": window["to"], "source": reference},
        "offered": {
            "is": "a statement a person makes: that this provider's history holds for this event is theirs to say, so it "
            "is marked as an estimate. Nothing here states it",
            "events": [{"event_key": event, "frequency": {"unit": Unit.COUNT.value, **a_year, **stated, "distribution": draws}}],
            "outage_hours": {"unit": Unit.HOURS.value, "low": _hours(lengths[0]), "base": _hours(middle),
                             "high": _hours(lengths[-1]), **stated} if lengths else None,
        },
    }



def _outage(one: dict) -> dict:
    return {
        "services": one["services"], "began": one["began"].isoformat(), "ended": one["ended"].isoformat() if one["ended"] else None,
        "still_open": one["open"], "hours": _hours(one["ended"] - one["began"]) if one["ended"] else None,
        "providers_own_words": one["bad"], "entries": one["entries"],
    }


# ---------------------------------------------------------------- named as a source


def published_questions(deployment: Any, today: date) -> list[dict]:
    """What to ask a broker about the published changes that fall before a policy renews, for
    the insurance check's own list of questions."""
    from .reading import ahead

    return ahead.questions(deployment, today)


def refuse_unknown(deployment: Any, document: Mapping) -> str | None:
    """Why a source ``document`` names from here is not one, or None: the facts are on record
    and may be used, the hole stands in them, and a history is of a provider the deployment
    declares."""
    for reference in _references(document):
        read = _REF.fullmatch(reference)
        row = OutsideContents.objects.filter(uuid=read[1]).select_related("record").first() if read else None
        if row is None or not _allowed(row.record.source_key):
            return f"{reference[:120]}: nothing that was read from outside, and may be used, has that name"
        if read[2] == "outages":
            declared = {source.key for source in map(_source_of, _declared(deployment)) if source}
            if row.form not in outages.FORMS or row.record.source_key not in declared:
                return f"{reference}: no history of a provider this deployment declares"
        elif row.form != exploited.FORM or read[2] not in {hole["cve"] for hole in row.facts()["holes"]}:
            return f"{reference}: that catalogue does not hold this number"
    return None


def _references(value: object):
    """Every name of something read from outside, in whatever text of ``value`` it stands."""
    if isinstance(value, str):
        yield from _NAMED.findall(value)
    elif isinstance(value, Mapping):
        for inner in value.values():
            yield from _references(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _references(inner)
