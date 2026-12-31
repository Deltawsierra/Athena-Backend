"""What a person states by hand, read strictly: a tolerance line, a real loss, and the period
of a forecast.

:func:`tolerance` reads "we accept a chance of P that a year costs more than X".
:func:`loss` reads one real incident: what it cost and what came back, and where it is known the
day it was found, how it was classified, its report's number, its cost by year and its times.
What a plan says will be spent on it stands under ``planned`` and never among its costs.
:func:`measured_time` reads one time of a drill, an exercise or a replica. :func:`forecast_period`
reads the quarter or the year a forecast is fixed for, and :func:`period_complete` that such a
period is complete. Each returns the one document that is stored, every amount a decimal
string at no more digits than its currency has.

What is refused, each with its code (:data:`REFUSALS`): a number that is not a plain decimal
string; more digits than the currency's smallest unit; an estimate given as one exact figure; a
cost of nought that is not called a near miss; an e-mail address in any text. What is not known
is written ``unknown`` and never as a nought. It knows no person and asks for none: who had the
loss, who paid and who insured are words of a short list and not names.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from itertools import pairwise
from types import MappingProxyType

from .currency import minor_units
from .money import MoneyRefused, check_money_currency, decimal_text, parse_decimal
from .taxonomy import LossFamily

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "stated_malformed": "the document is not in the form this route reads",
        "stated_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
        "stated_amount_malformed": "an amount is one exact figure, or a low and a higher high, in its currency's units",
        "stated_estimate_is_exact": "an estimate is stated as a range, so that it never reads as a measurement",
        "stated_nought_is_a_near_miss": "a loss of nought is entered as a near miss, and a loss not known as unknown",
        "stated_chance_out_of_range": "the accepted chance is above 0 and below 1",
        "stated_replaced": "a newer entry has taken this one's place",
        "stated_confirmed_already": "it is confirmed already",
        "stated_second_person_required": "it is confirmed by a signed-in person other than the one who entered it",
        "stated_not_verified": "the stored row no longer gives its own digest or its key's mark",
        "stated_read_differs": "the digest sent is not this row's: what would be confirmed is not what was read",
        "forecast_period_has_begun": "a forecast is fixed before the first day of its period, never on it or after it",
        "forecast_none_in_force": "no approved version of this scenario has a completed run that could be fixed",
        "forecast_without_spread": "the result in force holds no spread of simulated years to hold a real period against",
        "forecast_period_not_over": "a period is stated complete after its last day",
    }
)

BEFORE_INSURANCE, AFTER_INSURANCE = "before_insurance", "after_insurance"
#: The result's line each measure is held against.
MEASURES = MappingProxyType({BEFORE_INSURANCE: "gross_cash", AFTER_INSURANCE: "retained_cash"})
OPEN, FINAL = "open", "final"
UNKNOWN, NONE = "unknown", "none"
ESTIMATE = "estimate"
REAL, MADE_UP = "real", "made_up"
#: How many months a forecast's period has.
MONTHS = MappingProxyType({"quarter": 3, "year": 12})
EVENTS_MAX = 10_000
SOURCES = ("invoice", "accounts", "bank_statement", "settlement", "decision_of_an_authority", ESTIMATE, "other")
#: Where a planned figure comes from. None of them says that anything was paid.
PLAN_SOURCES = ("budget", "offer", "order", ESTIMATE, "other")
PAYERS = ("insurer", "supplier", "tax", "other")
TEXT_MAX, AMOUNTS_MAX = 2000, 50
#: What an entry of the ledger may hold beside its cost, once it is known.
AFTERWARDS = ("found_on", "classified", "report_reference", "cost_by_year", "times")
#: The moments an incident is timed by, in their order.
MOMENTS = ("began", "noticed", "stopped", "back")
MINUTE = "%Y-%m-%dT%H:%MZ"
#: What is timed: until it was noticed, from there until it was stopped, from there until the
#: service was back, and the whole of it.
STAGES = NOTICE, STOP, BACK, WHOLE = ("notice", "stop", "back", "whole")
TIMED_IN = STOP_DRILL, EXERCISE, REPLICA = ("stop_drill", "exercise", "replica")
HOURS_MAX = 87_600
_ADDRESS = re.compile(r"[^\s@]@\s*[^\s@]|\(at\)|\[at\]", re.IGNORECASE)


class StatedRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def _fields(body, path: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(body, dict):
        raise StatedRefused("stated_malformed", f"{path} is an object")
    if set(body) - required - optional or required - set(body):
        raise StatedRefused("stated_malformed", f"{path} holds {sorted(required)} and may hold {sorted(optional)}")
    return body


def text(value, path: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > TEXT_MAX:
        raise StatedRefused("stated_malformed", f"{path} is a text of 1 to {TEXT_MAX} characters")
    if _ADDRESS.search(value):
        raise StatedRefused("stated_text_is_an_address", path)
    return value.strip()


def _one_of(value, words, path: str) -> str:
    if value not in words:
        raise StatedRefused("stated_malformed", f"{path} is one of {list(words)}")
    return value


def day(value, path: str) -> str:
    try:
        if isinstance(value, str) and date.fromisoformat(value).isoformat() == value:
            return value
    except ValueError:
        pass
    raise StatedRefused("stated_malformed", f"{path} is a date, YYYY-MM-DD")


def _figure(value, currency: str, path: str) -> Decimal:
    try:
        check_money_currency(currency)
        amount = parse_decimal(value, path)
    except MoneyRefused as refused:
        raise StatedRefused("stated_amount_malformed", f"{path}: {refused.code}") from None
    digits = minor_units(currency)
    if amount < 0 or digits is None or amount != round(amount, digits) or amount >= Decimal(10) ** 18:
        raise StatedRefused("stated_amount_malformed", f"{path} is nought or more, in {currency} at its smallest unit")
    return amount


def tolerance(body) -> dict:
    """The stored document of one tolerance line."""
    _fields(body, "the line", {"chance", "amount", "currency", "why", "from"}, {"measure"})
    try:
        chance = parse_decimal(body["chance"], "chance")
    except MoneyRefused:
        raise StatedRefused("stated_malformed", "chance is a decimal string, as 0.05") from None
    if not 0 < chance < 1 or len(decimal_text(chance)) > 14:
        raise StatedRefused("stated_chance_out_of_range")
    return {
        "chance": decimal_text(chance),
        "amount": decimal_text(_figure(body["amount"], body["currency"], "amount")),
        "currency": body["currency"],
        "measure": _one_of(body.get("measure", BEFORE_INSURANCE), tuple(MEASURES), "measure"),
        "why": text(body["why"], "why"),
        "from": day(body["from"], "from"),
    }


def _amount(body, path: str, named: str, words=None, sources=SOURCES) -> dict:
    body = _fields(body, path, {named, "currency", "source"}, {"exact", "low", "high"})
    source = _fields(body["source"], f"{path}.source", {"kind", "said"})
    held = {
        named: text(body[named], f"{path}.{named}") if words is None else _one_of(body[named], words, f"{path}.{named}"),
        "currency": body["currency"],
        "source": {"kind": _one_of(source["kind"], sources, f"{path}.source.kind"),
                   "said": text(source["said"], f"{path}.source.said")},
    }
    stated = set(body) & {"exact", "low", "high"}
    if stated == {"exact"}:
        if held["source"]["kind"] == ESTIMATE:
            raise StatedRefused("stated_estimate_is_exact", path)
        exact = _figure(body["exact"], body["currency"], f"{path}.exact")
        if exact == 0:
            raise StatedRefused("stated_nought_is_a_near_miss", path)
        return {**held, "exact": decimal_text(exact)}
    if stated != {"low", "high"}:
        raise StatedRefused("stated_amount_malformed", path)
    low, high = (_figure(body[end], body["currency"], f"{path}.{end}") for end in ("low", "high"))
    if low >= high:
        raise StatedRefused("stated_amount_malformed", path)
    return {**held, "low": decimal_text(low), "high": decimal_text(high)}


def _amounts(value, path: str, named: str, words=None, sources=SOURCES) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= AMOUNTS_MAX:
        raise StatedRefused("stated_malformed", f"{path} is a list of 1 to {AMOUNTS_MAX} amounts, or its word")
    return [_amount(entry, f"{path}[{at}]", named, words, sources) for at, entry in enumerate(value)]


def loss(body, today: date, begun: date | None = None) -> dict:
    """The stored document of one real loss, or of one near miss."""
    _fields(body, "the loss", {"kind", "what", "happened_on", "state"}, {"near_miss", "period", "costs", "recovered", "planned", *AFTERWARDS})
    near = body.get("near_miss", False)
    if type(near) is not bool:
        raise StatedRefused("stated_malformed", "near_miss is true or false")
    held = {
        "kind": _one_of(body["kind"], tuple(f.value for f in LossFamily), "kind"),
        "what": text(body["what"], "what"),
        "happened_on": day(body["happened_on"], "happened_on"),
        "period": None,
        "state": _one_of(body["state"], (OPEN, FINAL), "state"),
        "near_miss": near,
    }
    # ``begun``: the newest day that has begun anywhere. A day is that of the place it happened in; a moment is in UTC.
    begun = begun or today
    if date.fromisoformat(held["happened_on"]) > begun:
        raise StatedRefused("stated_malformed", "happened_on is not in the future")
    if body.get("period") is not None:
        period = _fields(body["period"], "period", {"from", "to"})
        held["period"] = {end: day(period[end], f"period.{end}") for end in ("from", "to")}
        if held["period"]["from"] > held["period"]["to"]:
            raise StatedRefused("stated_malformed", "the period ends after it begins")
    held.update(_afterwards(body, held, today, begun))
    if near:
        if {"costs", "recovered", "cost_by_year", "planned"} & set(body):
            raise StatedRefused("stated_malformed", "a near miss cost nought and got nothing back: it states no amounts")
        return {**held, "costs": [], "recovered": NONE}
    for name in ("costs", "recovered"):
        if name not in body:
            raise StatedRefused("stated_malformed", f"{name} is stated, or is the word {UNKNOWN}")
    held["costs"] = UNKNOWN if body["costs"] == UNKNOWN else _amounts(body["costs"], "costs", "for")
    held["recovered"] = (
        body["recovered"] if body["recovered"] in (UNKNOWN, NONE)
        else _amounts(body["recovered"], "recovered", "from", PAYERS)
    )
    if body.get("planned") is not None:
        held["planned"] = _amounts(body["planned"], "planned", "for", sources=PLAN_SOURCES)
    if body.get("cost_by_year") is not None:
        held["cost_by_year"] = _by_year(body["cost_by_year"], held)
    return held


def _afterwards(body: Mapping, held: Mapping, today: date, begun: date) -> dict:
    """What may be known of an incident later: the day it was found, how it was classified and by
    which role, its report's number, and the moments it can be timed by. Only what is stated is
    there, so an entry without them reads as it always did."""
    found: dict = {}
    if body.get("found_on") is not None:
        found["found_on"] = day(body["found_on"], "found_on")
        if not held["happened_on"] <= found["found_on"] <= begun.isoformat():
            raise StatedRefused("stated_malformed", "found_on is a day from happened_on to today")
    if body.get("classified") is not None:
        said = _fields(body["classified"], "classified", {"major", "by"})
        if type(said["major"]) is not bool:
            raise StatedRefused("stated_malformed", "classified.major is true or false")
        found["classified"] = {"major": said["major"], "by": text(said["by"], "classified.by")}
    if body.get("report_reference") is not None:
        found["report_reference"] = text(body["report_reference"], "report_reference")
    if body.get("times") is not None:
        found["times"] = _times(body["times"], {**held, **found}, today)
    return found


def minute(value: str) -> datetime:
    return datetime.strptime(value, MINUTE).replace(tzinfo=UTC)


def _times(value, held: Mapping, today: date) -> dict:
    said = _fields(value, "times", {MOMENTS[0]}, set(MOMENTS[1:]))
    if len(said) < 2:
        raise StatedRefused("stated_malformed", f"times holds began and one more of {list(MOMENTS[1:])}")
    read = []
    for name in (one for one in MOMENTS if one in said):
        try:
            read.append((name, minute(said[name])))
        except (TypeError, ValueError):
            raise StatedRefused("stated_malformed", f"times.{name} is a minute in UTC, as 2026-03-04T09:30Z") from None
    if any(a[1] > b[1] for a, b in pairwise(read)) or read[-1][1].date() > today:
        raise StatedRefused("stated_malformed", f"the times are in the order {list(MOMENTS)}, and none is in the future")
    at = {name: when.date().isoformat() for name, when in read}
    if at["began"] != held["happened_on"] or at.get("noticed", held.get("found_on")) != held.get("found_on", at.get("noticed")):
        raise StatedRefused("stated_malformed", "began is on happened_on, and noticed on found_on")
    return {name: when.strftime(MINUTE) for name, when in read}


def _by_year(value, held: Mapping) -> list[dict]:
    """What of the cost, and of what came back, fell into which calendar year. No year before the
    incident, each year and currency once, and all of them never more than the whole."""
    if not isinstance(value, list) or not 1 <= len(value) <= AMOUNTS_MAX:
        raise StatedRefused("stated_malformed", f"cost_by_year is a list of 1 to {AMOUNTS_MAX} years")
    found: dict[tuple[str, str], dict] = {}
    for at, one in enumerate(value):
        path = f"cost_by_year[{at}]"
        one = _fields(one, path, {"year", "currency", "cost", "recovered"})
        year = one["year"]
        if not isinstance(year, str) or not re.fullmatch(r"[12][0-9]{3}", year) or year < held["happened_on"][:4]:
            raise StatedRefused("stated_malformed", f"{path}.year is a year as 2026, not before the incident")
        back = one["recovered"]
        row = {"year": year, "currency": one["currency"],
               "cost": decimal_text(_figure(one["cost"], one["currency"], f"{path}.cost")),
               "recovered": UNKNOWN if back == UNKNOWN else decimal_text(_figure(back, one["currency"], f"{path}.recovered"))}
        if (year, one["currency"]) in found:
            raise StatedRefused("stated_malformed", f"{path}: this year and currency are there already")
        found[(year, one["currency"])] = row
    rows = [found[key] for key in sorted(found)]
    for name, whole in (("cost", held["costs"]), ("recovered", held["recovered"])):
        if whole == UNKNOWN:
            continue
        for currency in {row["currency"] for row in rows}:
            most = sum((ends(one)[1] for one in (whole if isinstance(whole, list) else []) if one["currency"] == currency), Decimal(0))
            if sum((Decimal(row[name]) for row in rows if row["currency"] == currency and row[name] != UNKNOWN), Decimal(0)) > most:
                raise StatedRefused("stated_malformed", f"cost_by_year: the years hold more {currency} under {name} than the whole")
    return rows


def measured_time(body, today: date) -> dict:
    """The stored document of one time that was measured where nothing real had happened: in a
    drill of the stop, in an exercise, or on a replica. What an incident took is in the ledger."""
    _fields(body, "the time", {"what", "how", "hours", "on", "said"})
    try:
        hours = parse_decimal(body["hours"], "hours")
    except MoneyRefused:
        raise StatedRefused("stated_malformed", "hours is a decimal string, as 0.25") from None
    if not 0 <= hours <= HOURS_MAX or len(decimal_text(hours)) > 14:
        raise StatedRefused("stated_malformed", f"hours is from 0 to {HOURS_MAX}")
    held = {"what": _one_of(body["what"], STAGES, "what"), "how": _one_of(body["how"], TIMED_IN, "how"),
            "hours": decimal_text(hours), "on": day(body["on"], "on"), "said": text(body["said"], "said")}
    if held["on"] > today.isoformat():
        raise StatedRefused("stated_malformed", "on is not in the future")
    return held


def forecast_period(body) -> dict:
    """The stored document of the period a forecast is for: a quarter or a year from the first
    day of a month, real, or ``made_up`` to exercise the arithmetic."""
    _fields(body, "the forecast", {"period"}, {"origin"})
    period = _fields(body["period"], "period", {"from", "length"})
    first = date.fromisoformat(day(period["from"], "period.from"))
    length = _one_of(period["length"], tuple(MONTHS), "period.length")
    if first.day != 1 or first.year > 9000:
        raise StatedRefused("stated_malformed", "a period begins on the first day of a month")
    month = first.month - 1 + MONTHS[length]
    last = date(first.year + month // 12, month % 12 + 1, 1) - timedelta(days=1)
    return {
        "origin": _one_of(body.get("origin", REAL), (REAL, MADE_UP), "origin"),
        "period": {"from": first.isoformat(), "to": last.isoformat(), "length": length},
    }


def period_complete(body, origin: str, currency: str) -> dict:
    """The stored document of "this period is complete": every loss of it is in the ledger.
    A made-up period has no ledger, so its statement says what is made up: how many events,
    and what they cost together."""
    if origin == REAL:
        _fields(body, "the statement", {"why"})
        return {"why": text(body["why"], "why")}
    _fields(body, "the statement of a made-up period", {"why", "events"}, {"cost"})
    events = body["events"]
    if type(events) is not int or not 0 <= events <= EVENTS_MAX or (events > 0) != ("cost" in body):
        raise StatedRefused(
            "stated_malformed", f"events is a whole number, 0 to {EVENTS_MAX}, and a cost is stated where one happened")
    if not events:
        return {"why": text(body["why"], "why"), "events": 0, "cost": {"exact": "0"}}
    cost = _fields(body["cost"], "cost", set(), {"exact", "low", "high"})
    if set(cost) not in ({"exact"}, {"low", "high"}):
        raise StatedRefused("stated_amount_malformed", "cost")
    cost = {end: decimal_text(_figure(cost[end], currency, f"cost.{end}")) for end in sorted(cost)}
    low, high = ends(cost)
    if high == 0 or ("low" in cost and low >= high):
        raise StatedRefused("stated_amount_malformed", "cost")
    return {"why": text(body["why"], "why"), "events": events, "cost": cost}


def ends(amount: Mapping) -> tuple[Decimal, Decimal]:
    """The least and the most an amount can be."""
    if "exact" in amount:
        return Decimal(amount["exact"]), Decimal(amount["exact"])
    return Decimal(amount["low"]), Decimal(amount["high"])


__all__ = [
    "AFTER_INSURANCE", "BEFORE_INSURANCE", "ESTIMATE", "FINAL", "MADE_UP", "MEASURES", "NONE", "OPEN", "PAYERS", "REAL",
    "REFUSALS", "SOURCES", "UNKNOWN", "StatedRefused", "ends", "forecast_period", "loss", "measured_time", "minute",
    "period_complete", "tolerance",
]
