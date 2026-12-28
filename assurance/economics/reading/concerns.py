"""What the news from outside means for ONE deployment (``docs/economics/spec-v1.md``, section 53).

The desk reads exploited holes, providers' outages, incidents of others, changes of insurance and
new duties. :func:`document` holds each against what is RECORDED of one deployment and lists, the
newest first, what may concern it: why, by which record; which scenarios it touches, with the figure
they show today; and one thing to do.

**Only a recorded link.** A hole: a component of its lists or an open finding of its own. An outage:
a provider its records name. An incident: it names a supplier or provider of this deployment (the
exact name, or another name a person stated for it; never one that only looks alike), or it hit
the industry recorded for it. A change of insurance: the kind entered for one of its policies. A
duty: its industry, country and kind of system each match.

**What has no link is counted, and never called harmless.** The end of the page says how many there
were, and which records are missing that a link could have come from.

Nothing here is a score, and nothing is called urgent: the order is the date, and what a source
says stands as its own quoted words. They are data. It writes nothing, moves no figure, claim or
release, sends nothing, and no stop reads it. It reads the installation's reading and this
deployment's own rows, and nobody else's.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, date, datetime, time, timedelta

from assurance.economics import exposure_report, insurance_check
from assurance.economics import outside_evidence as outside
from assurance.economics import provider_concentration as concentration
from assurance.economics.engine.concentration import HOURS_OF
from assurance.economics.models import CausalEffect, EffectFinding, FinancialScenario
from assurance.models import DeclaredComponent, Deployment
from assurance.records import sheets, suppliers

from . import ahead, incidents, outages, watch_words, watches
from . import sources as listing
from .incident_words import KINDS, NOT_KNOWN, span
from .watch_models import INSURANCE, OtherNames

MOST = 20
DAYS, MOST_DAYS = 90, 730
HOLE, OUTAGE, INCIDENT, CHANGE, DUTY = "exploited_hole", "outage", "incident", "insurance_change", "duty"
WHAT = (HOLE, OUTAGE, INCIDENT, CHANGE, DUTY)
#: The scenarios that price the same kind of event as an incident. A stated rule: by the type of
#: the effect, and for no other kind of incident.
SAME_KIND = {
    "data_leak": frozenset({
        "cross_customer_disclosure", "phi_disclosure", "record_access_unauthorised", "policyholder_data_disclosure",
        "sensitive_data_disclosure", "document_exposure", "tenant_isolation_breach", "data_exfiltrated",
        "research_data_compromised"}),
    "payment_fraud": frozenset({"agent_talked_into_payment", "funds_transfer_altered", "fraud_aml_control_failure"}),
    "outage": frozenset(HOURS_OF) | {
        "clinical_workflow_interrupted", "mission_interrupted", "production_interrupted", "rider_service_interrupted"},
    "wrong_output": frozenset({
        "customer_misstatement", "agent_payment_mistake", "credit_wrongly_granted", "credit_wrongly_refused",
        "claim_overpaid", "claim_wrongly_denied"}),
}
READS_AS = (
    "Each entry has a link that is on record. A link says that it may concern you, and not that it does. The order is "
    "the date; nothing here is rated."
)
NOT_HARMLESS = "no link found in what is recorded here: that does not say they do not concern you"
QUOTED = "the source's own words, as data: nothing in them is a request to anybody"


# ------------------------------------------------------------------ what is on record


class _Own:
    """What the records of one deployment say, each part read once."""

    def __init__(self, deployment: Deployment):
        self.deployment = deployment
        self.about = ahead.about_document(deployment)["stated"] or {}
        self.providers = concentration._named([deployment])
        self.names: dict[str, tuple[str, str]] = {}
        for row in deployment.assets.filter(provider__isnull=False).select_related("provider").order_by("id"):
            self._name(row.provider.name, row.provider.name, "the provider your system's record names")
        for name in DeclaredComponent.objects.filter(deployment=deployment).exclude(
                provider_name="").order_by("id").values_list("provider_name", flat=True):
            self._name(name, name, "the provider a component you declared names")
        self.sheets = [row for row in sheets._heads(deployment).order_by("key")
                       if suppliers.unreadable(sheets.as_sheet(row, deployment)) is None]
        for row in self.sheets:
            self._name(row.supplier, row.supplier, f"the supplier of your sheet \"{row.key}\"")
        self.other_names = next((row for row in OtherNames.objects.filter(deployment=deployment).order_by("-id") if row.holds()), None)
        self.not_on_record = []
        for row in self.other_names.said["names"] if self.other_names else ():
            known = self.names.get(watch_words.same_name(row["of"]))
            if known is None:
                self.not_on_record.append(row["of"])
                continue
            for also in row["also"]:
                self._name(also, known[0], f"another name you stated for {known[1]}")
        self._figures: dict[int, dict] = {}
        self.scenarios = list(FinancialScenario.objects.filter(deployment=deployment, superseded_by__isnull=True).order_by("id"))
        self.effects = list(CausalEffect.objects.filter(scenario__in=self.scenarios).order_by("id")
                            .values_list("scenario_id", "effect_type"))

    def _name(self, name: str, of: str, says: str) -> None:
        key = watch_words.same_name(name)
        if key:
            self.names.setdefault(key, (of, says if says.startswith("another") else f"{of}, {says}"))

    def touched(self, chosen: dict[int, str]) -> list[dict]:
        """The scenarios of ``chosen`` (by key, each with why), with the figure each shows today."""
        return [{"scenario": str(one.uuid), "title": one.title, "why": chosen[one.pk], "figure_today": self._figure(one)}
                for one in self.scenarios if one.pk in chosen]

    def _figure(self, scenario: FinancialScenario) -> dict:
        if scenario.pk not in self._figures:
            self._figures[scenario.pk] = _figure(scenario)
        return self._figures[scenario.pk]

    def pricing(self, types: frozenset[str], why: str) -> dict[int, str]:
        return {pk: why for pk, kind in self.effects if kind in types}


def _figure(scenario: FinancialScenario) -> dict:
    """The average and the bad-year figure of the run the exposure report would show, or why not."""
    built, why = exposure_report.read_version(scenario)
    lines = ((built or {}).get("summary") or {}).get("lines")
    if lines is None:
        return {"known": False, "why": why or "its latest run gives no figure"}
    line = next((name for name in ("retained_cash", "gross_cash") if (lines.get(name) or {}).get("severe_plausible")), None)
    if line is None:
        return {"known": False, "why": built["banner_reason"] or "its latest run gives no bad-year figure"}
    return {
        "known": True, "run": built["simulation"]["uuid"], "currency": built["currency"]["code"],
        "line": "after insurance" if line == "retained_cash" else "before insurance", "is_a": built["summary"]["basis"],
        "average": lines[line].get("mean"), "bad_year": lines[line].get("severe_plausible"), "banner": built["banner"],
    }


def _item(what: str, on, title: str, why: list[str], scenarios: list[dict], do: str, source: dict) -> dict:
    return {"what": what, "on": on, "title": title, "why": why, "scenarios": scenarios, "do": do,
            "source": {**source, "reads_as": QUOTED}}


# ------------------------------------------------------------------ each kind of news


def _holes(own: _Own, since: date, now: datetime) -> tuple[list[dict], int, list[str]]:
    found = outside.exploited_holes(own.deployment, now=now)
    catalogue = outside.catalogue()
    if catalogue is None:
        return [], 0, ["no catalogue of exploited holes was read under a licence that allows it"]
    by_number: dict[str, list[dict]] = {}
    for hole in found["holes"]:
        by_number.setdefault(hole["cve"], []).append(hole)
    items = []
    for number, places in by_number.items():
        first = places[0]
        named = {place["where"]["finding"] for place in places} - {None}
        linked = set(EffectFinding.objects.filter(effect__scenario__in=own.scenarios, finding__in=named)
                     .values_list("effect__scenario_id", flat=True)) if named else set()
        why = sorted({_named_where(one) for one in places})
        fix = next((one["fix"] for one in places if one["fix"]["state"] != outside.NOT_KNOWN), first["fix"])
        items.append(_item(
            HOLE, first["known_since"], f"{number}: {first['vendor']} {first['product']}", why,
            own.touched(dict.fromkeys(linked, "it rests on a finding that names this hole")), _fix(first, fix),
            {"publisher": "the catalogue of exploited holes", "address": found["catalogue"]["publisher_address"],
             "published": first["known_since"], "quoted": first["name"], "looks_like_instruction": False,
             "record": first["source"]}))
    recent = sum(hole["added"] >= since.isoformat() for number, hole in catalogue.holes.items() if number not in by_number)
    return items, recent, [] if found["places"] else ["no component list is on record for this deployment"]


def _named_where(hole: dict) -> str:
    """Where this deployment's records name the hole. What a record leaves empty is left out of the
    sentence, never written as a word."""
    where = hole["where"]
    if where["component"]:
        at = f"your list of {where['place']}" if where["place"] else "a list of yours that names no place"
        return " ".join(filter(None, (at, "holds", where["component"], where["version"]))) + f" ({hole['how']})"
    if where["finding"]:
        return f"your open finding {where['finding']} names it"
    return "a list of yours holds a component without a name that matches it"


def _fix(hole: dict, fix: dict) -> str:
    if hole["state"] != outside.EXPLOITED:
        return "Check whether the version you run is one of those that hold this hole, and record what you find."
    if fix["state"] == "installed":
        return "The fix is recorded as installed: have the attack tried again, so that it is shown and not only said."
    if fix["state"] == "out":
        versions = f" ({', '.join(fix['fixed_in'])})" if fix["fixed_in"] else ""
        return f"Install the version that holds the fix{versions}."
    if fix["state"] == "promised":
        return f"Hold the maker to the promised day ({fix['promised_for'] or 'no day is on record'}), and close the way to it until then."
    return "Ask the maker when a fix comes, and record the promise."


def _outages(own: _Own, since: date, now: datetime) -> tuple[list[dict], int, list[str]]:
    items, unlinked, missing, ours = [], 0, [], {}
    for key, provider in own.providers.items():
        source = outside._source_of(key)
        if source is not None:
            ours.setdefault(source.key, []).append((key, sorted(provider.names)))
    priced, others = {}, {}
    if own.providers:
        losses, stand_on, _unknown = concentration._losses([own.deployment], own.providers)
        priced = {key: {loss.scenario.pk for loss in rows} for key, rows in losses.items()}
        others = {key: {scenario.pk for _, scenario in rows} for key, rows in stand_on.items()}
    else:
        missing.append("no record of this deployment names a provider")
    start = datetime.combine(since, time.min, UTC)
    for source in listing.SOURCES:
        if source.form not in outages.FORMS or not outside._allowed(source.key):
            continue
        held = outside._history(source)
        if held is None:
            continue
        row, begins, _until, entries = held
        listed = [one for one in outages.outages([one for one in entries if one["bad"] not in outages.NO_OUTAGE])
                  if one["began"] > begins]
        if source.key not in ours:
            unlinked += sum(one["began"] >= start for one in listed)
            continue
        names = ", ".join(name for _, every in ours[source.key] for name in every)
        chosen = {pk: "it stands on a component of this provider" for key, _ in ours[source.key] for pk in others.get(key, ())}
        chosen |= {pk: "it prices an outage of this provider" for key, _ in ours[source.key] for pk in priced.get(key, ())}
        scenarios = own.touched(chosen)
        prices = any(pk in priced.get(key, ()) for key, _ in ours[source.key] for pk in chosen)
        for one in listed:
            shown = outside._outage(one)
            length = "still open when it was read" if shown["still_open"] or shown["hours"] is None else f"{shown['hours']} hours"
            items.append(_item(
                OUTAGE, one["began"].date().isoformat(), f"{names}: {', '.join(shown['services'])}, {length}",
                [f"your records name {names} as a provider"], scenarios,
                "Hold the length of this outage against the hours your scenario assumes, and state them anew in a new "
                "version if they no longer hold." if prices else
                "No scenario of yours prices an outage of this provider: write one.",
                {"publisher": source.publisher, "address": row.record.address, "published": one["began"].date().isoformat(),
                 "quoted": ", ".join(map(str, shown["providers_own_words"])), "looks_like_instruction": False, "record": f"{outside.REF}{row.uuid}#outages"}))
    return items, unlinked, missing


def _incidents(own: _Own, since: date, now: datetime) -> tuple[list[dict], int, list[str]]:
    items, unlinked = [], 0
    industry = own.about.get("industry", NOT_KNOWN)
    countries = own.about.get("countries", NOT_KNOWN)
    for entry in incidents._entries().values():
        if entry.state != incidents.STANDS or not entry.verified:
            continue
        facts = entry.facts
        report = max(entry.standing, key=lambda one: (_day(one.said["published"], one.recorded_at), one.pk))
        on = _day(report.said["published"], report.recorded_at)
        who = facts["who"]["name"] if isinstance(facts["who"], dict) else NOT_KNOWN
        named = own.names.get(watch_words.same_name(who)) if who != NOT_KNOWN else None
        same = industry not in (NOT_KNOWN, "other") and facts["industry"] == industry
        if named is None and not same:
            unlinked += on >= since.isoformat()
            continue
        why = []
        if named is not None:
            why.append(f"it names {who}: {named[1]}")
        if same:
            why.append(f"it hit {industry.replace('_', ' ')}, the industry recorded for you")
        if isinstance(countries, list) and facts["country"] != NOT_KNOWN and any(
                watch_words._place(facts["country"], mine) == watch_words._YES for mine in countries):
            why.append(f"it happened in {facts['country']}, a country recorded for you")
        chosen = own.pricing(SAME_KIND.get(facts["kind"], frozenset()), "it prices the same kind of event")
        if named is not None:
            do = f"Ask {named[0]} whether your data or your service was touched, and record the answer."
        elif chosen:
            do = "Read how it happened, and check whether your scenario of this kind holds such a case and such an amount."
        else:
            do = "No scenario of yours prices this kind of event: read how it happened, and decide whether you need one."
        items.append(_item(
            INCIDENT, on, f"{who if who != NOT_KNOWN else 'An organisation that was not named'}: {KINDS[facts['kind']]}", why,
            own.touched(chosen), do, {**_origin(report.said), "record": str(entry.incident.uuid)}))
    missing = [] if industry != NOT_KNOWN else ["the industry of this deployment is not recorded"]
    if not own.sheets:
        missing.append("no sheet of a supplier is on record")
    return items, unlinked, missing


def _changes(own: _Own, since: date, now: datetime) -> tuple[list[dict], int, list[str]]:
    rows, _broken = watches.standing(INSURANCE)
    wordings, resting = ahead._wordings(own.deployment), None
    kinds: dict[str, list[tuple[str, str]]] = {}
    for key in ahead._stated(own.deployment):
        kind = wordings[key][-1].said.get("kind") if key in wordings else None
        if kind is not None:
            kinds.setdefault(kind, []).append(key)
    items, unlinked = [], 0
    for row in rows:
        says = row.said["says"]
        if says["standing"] == watch_words.WITHDRAWN:
            continue
        on = _day(row.said["published"], row.recorded_at)
        touched = [(kind, key) for kind in says["policy_kinds"] for key in kinds.get(kind, ())]
        if not touched:
            unlinked += on >= since.isoformat()
            continue
        resting = insurance_check.what_rests_on(own.deployment) if resting is None else resting
        by_uuid = {str(one.uuid): one.pk for one in own.scenarios}
        chosen = {by_uuid[one["scenario"]]: f"it rests on the policy \"{key[1]}\"" for _, key in touched for one in resting.get(key, ())}
        items.append(_item(
            CHANGE, on, f"{says['who']}: {watch_words.CHANGES[says['what']]}",
            [f"your policy \"{key[1]}\" is entered as {kind.replace('_', ' ')}" for kind, key in touched], own.touched(chosen),
            "Ask your insurer or broker whether this will be part of your policy when it renews.",
            {**_origin(row.said), "record": str(row.uuid)}))
    return items, unlinked, [] if kinds else ["no policy is entered with its kind"]


def _duties(own: _Own, since: date, now: datetime) -> tuple[list[dict], int, list[str]]:
    from .watch_models import WatchEntry

    items, unlinked = [], 0
    found = ahead._duties(own.deployment)[0]
    rows = {str(row.uuid): row for row in WatchEntry.objects.filter(uuid__in=[one["entry"] for one in found])}
    for one in found:
        row = rows[one["entry"]]
        on = _day(row.said["published"], row.recorded_at)
        if one["fit"]["answer"] != watch_words.MAY:
            unlinked += on >= since.isoformat()
            continue
        items.append(_item(
            DUTY, on, f"{one['name']} ({one['jurisdiction']}), {ahead._from(one['from'])}", one["fit"]["because"], [],
            "It is recorded as a legal obligation of yours: check that somebody is named to report in time."
            if one["recorded_as"] else "Decide whether this duty is yours, and record it as a legal obligation if it is.",
            {**_origin(row.said), "record": one["entry"]}))
    respects = [name for name in ("industry", "countries", "systems") if own.about.get(name, NOT_KNOWN) == NOT_KNOWN]
    return items, unlinked, [f"not recorded of this deployment: {', '.join(respects)}"] if respects else []


def _day(stated, recorded_at: datetime) -> str:
    """The day a source was published, or the day it was recorded where that is not known."""
    known = span(stated)
    return (known[1] if known else recorded_at.astimezone(UTC).date()).isoformat()


def _origin(said: dict) -> dict:
    published = said["published"]
    if isinstance(published, dict):
        published = published.get("on") or published["about"]
    return {"publisher": said["publisher"], "address": said["address"], "published": published,
            "quoted": said["extract"], "looks_like_instruction": said["looks_like_instruction"]}


# ------------------------------------------------------------------------- the page


def document(deployment: Deployment, *, now: datetime, days: int = DAYS) -> dict:
    """The page of ``deployment``: what may concern it of the last ``days``, the newest first."""
    since = now.astimezone(UTC).date() - timedelta(days=days)
    own, linked, unlinked, missing = _Own(deployment), [], Counter(), []
    for what, read in zip(WHAT, (_holes, _outages, _incidents, _changes, _duties), strict=True):
        items, without, lacking = read(own, since, now)
        linked += items
        unlinked[what] += without
        missing += lacking
    recent = sorted((one for one in linked if one["on"] >= since.isoformat()),
                    key=lambda one: (one["on"], one["what"], one["title"]), reverse=True)
    count = unlinked.total()
    return {
        "deployment": str(deployment.uuid), "since": since.isoformat(), "days": days,
        "concerns": recent[:MOST], "more_with_a_link": max(0, len(recent) - MOST),
        "older_with_a_link": len(linked) - len(recent),
        "without_a_link": {"count": count, "says": f"{count} more, no link found", "means": NOT_HARMLESS,
                           "by_kind": {what: unlinked[what] for what in WHAT}},
        "a_link_could_come_from": sorted(set(missing)),
        "other_names_of_nobody_on_record": own.not_on_record,
        "reads_as": READS_AS, "changes_a_figure": False,
    }


def names_document(deployment: Deployment) -> dict:
    """The names on record that an incident is held against, and the other names stated."""
    own = _Own(deployment)
    row = own.other_names
    return {
        "deployment": str(deployment.uuid), "names": sorted({of for of, _ in own.names.values()}),
        "stated": None if row is None else {
            **row.said, "uuid": str(row.uuid), "digest": row.content_digest, "by": row.author_username, "at": row.recorded_at.isoformat()},
        "of_nobody_on_record": own.not_on_record,
        "compared": "without regard to case and spacing, and exact in all else: a name that only looks alike is no link",
    }


__all__ = ["DAYS", "MOST_DAYS", "document", "names_document"]
