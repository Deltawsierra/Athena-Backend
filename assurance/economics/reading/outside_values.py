"""Published values a person took over from outside: a price index, an exchange rate, what an hour of
work costs in a country, the price of an AI model, a study's range, and how a share price moved after
an incident (``docs/economics/spec-v1.md``, section 62).

**How one comes in.** Out of what the reading desk read (:func:`take`): the person names the record
and which value of it, and the program copies that value and its source. Or typed in with its page
and its day (:func:`enter`), as the desk's other collections take a report. No program takes one over.

**What it does.** Nothing by itself. It is shown with its source and its day, and it can be read
beside an amount (:func:`beside`): the amount as stated and the amount in today's money, or in
another currency, both, with the index or the rate and its date. That is a reading. No stored amount
is converted, and no figure of a scenario moves. An amount without a year is never adjusted.

**The price of an AI model** is what the provider states for a million tokens in and out, and from
when. An entry typed in says after how many days somebody should look again, and reads as due once
they are over. That is a reminder: nothing is read from the provider's page.

**A share price** after an incident is no money the organisation lost. It stands apart, names its
incident, and no amount is ever added to it or it to any.

The rows belong to the installation and hold nothing of a customer. No stop reads one.
"""

from __future__ import annotations

import re
import uuid as _uuid
from collections.abc import Callable, Mapping
from datetime import timedelta
from decimal import Decimal, localcontext
from types import MappingProxyType

from django.db import IntegrityError
from django.utils import timezone

from assurance.advisories import packing
from assurance.economics.engine import pack_registry, starting
from assurance.economics.engine.money import (
    Money,
    MoneyRefused,
    decimal_text,
    parse_decimal,
)
from assurance.economics.engine.parameters import MONEY_UNITS, Unit
from assurance.economics.models import (
    CostIndexObservation,
    FinancialSource,
    FXObservation,
    observation_rows_refusal,
    require_trust_admin,
)

from . import incident_words as spoken
from . import published_figures
from . import sources as listing
from .incident_words import NOT_KNOWN, fields
from .incidents import _licence_now
from .models import READ_ONLY, STRAIGHT, OutsideContents, OutsideRecord
from .starting_models import (
    ABOUT,
    AI_PRICE,
    HOUR,
    INDEX,
    RATE,
    SHARE_PRICE,
    STUDY,
    OutsideValue,
)

SHOWN = 100
HOURS_A_DAY = 8
MOST_PERIODS = 1500
_PERIOD = re.compile(r"[0-9]{4}(-(0[1-9]|1[0-2]))?")
_COUNTRY = re.compile(r"[A-Z]{2}")
_ORIGIN = {"source", "address", "publisher", "published"}

MOVES_NOTHING = (
    "nothing: a person takes a value over, and no figure of a scenario moves by itself"
)
APART = "A fall of the share price is what shareholders lost on that day, not money the organisation lost. It is never added to an amount."
READING = "a reading beside the amount: the amount as stated stays, and nothing stored is converted"
#: What the US Bureau of Labor Statistics asks everybody to state who shows what was read through its interface.
BLS_SAYS = "BLS.gov cannot vouch for the data or analyses derived from these data after the data have been retrieved from BLS.gov."
REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "outside_value_malformed": "the request is not in the form this route reads",
        "outside_value_text_is_an_address": "a text holds what looks like an e-mail address: no personal data is kept here",
        "outside_value_record_not_usable": "only the newest record of a source of published figures, whose rows verify, is taken over",
        "outside_value_not_in_the_record": "the record holds no such value",
        "outside_value_not_verified": "a stored row of it no longer gives its own digest or its key's mark",
        "outside_value_replaced": "a newer value has taken this one's place",
        "outside_value_replaces_another_kind": "a newer value takes the place of one of the same kind and of the same thing",
        "outside_value_another_currency": "the index or the rate is not of this amount's currency",
        "outside_value_unknown": "there is nothing of that id",
        "outside_value_raced": "another entry was recorded at the same moment; nothing was recorded, read again",
    }
)


class OutsideValueRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


def _malformed(detail: str) -> OutsideValueRefused:
    return OutsideValueRefused("outside_value_malformed", detail)


def _spoken(read: Callable, *args):
    """``read``'s answer, with a refusal of the collection's words under this module's codes."""
    try:
        return read(*args)
    except spoken.IncidentRefused as refused:
        code = refused.code.replace("incident_", "outside_value_", 1)
        raise OutsideValueRefused(
            code if code in REFUSALS else "outside_value_malformed", refused.detail
        ) from None


# --------------------------------------------------------------------------- what each says


def number(value, path: str, *, above_nought: bool = True) -> str:
    try:
        read = parse_decimal(value, path)
    except MoneyRefused:
        raise _malformed(f"{path} is a number written as text, as 1.25") from None
    if (above_nought and read <= 0) or len(value) > 40:
        raise _malformed(f"{path} is above nought and at most 40 characters")
    return decimal_text(read)


def _currency(value, path: str) -> str:
    try:
        return Money(Decimal(1), value).currency
    except (MoneyRefused, TypeError):
        raise _malformed(f"{path} is a currency, as EUR") from None


def _whole(value, path: str, least: int, most: int) -> int:
    if type(value) is not int or not least <= value <= most:
        raise _malformed(f"{path} is a whole number from {least} to {most}")
    return value


def _match(pattern: re.Pattern, value, path: str, form: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise _malformed(f"{path} is {form}")
    return value


def _on(value, path: str) -> str:
    return spoken._when({"on": value}, path, _today())["on"]


def _today():
    return timezone.now().date()


def _index(said) -> dict:
    fields(said, "says", {"name", "area", "currency", "base", "values"})
    values = said["values"]
    if not isinstance(values, dict) or not 0 < len(values) <= MOST_PERIODS:
        raise _malformed(f"values holds 1 to {MOST_PERIODS} periods")
    read = {
        _match(
            _PERIOD, period, "a period", "a year or a month, as 2025 or 2025-03"
        ): number(value, f"values.{period}")
        for period, value in values.items()
    }
    return {
        "name": spoken.words(said["name"], "name", 300),
        "area": spoken.words(said["area"], "area", 200),
        "currency": _currency(said["currency"], "currency"),
        "base": spoken.words(said["base"], "base", 60),
        "values": dict(sorted(read.items())),
    }


def _rate(said) -> dict:
    fields(said, "says", {"base", "quote", "rate", "on"})
    pair = _currency(said["base"], "base"), _currency(said["quote"], "quote")
    if pair[0] == pair[1]:
        raise _malformed("base and quote are two currencies")
    return {
        "base": pair[0],
        "quote": pair[1],
        "rate": number(said["rate"], "rate"),
        "on": _on(said["on"], "on"),
    }


def _hour(said) -> dict:
    fields(
        said,
        "says",
        {"country", "year", "currency", "an_hour", "covers"},
        {"provisional"},
    )
    if type(said.get("provisional", False)) is not bool:
        raise _malformed("provisional is true or false")
    return {
        "country": _match(_COUNTRY, said["country"], "country", "two capital letters"),
        "year": _match(re.compile(r"[0-9]{4}"), said["year"], "year", "a year"),
        "currency": _currency(said["currency"], "currency"),
        "an_hour": number(said["an_hour"], "an_hour"),
        "covers": spoken.words(said["covers"], "covers", 700),
        "provisional": said.get("provisional", False),
    }


def _ai_price(said) -> dict:
    fields(
        said,
        "says",
        {"provider", "model", "currency", "in", "out", "from", "look_again_after_days"},
        {"stated_as"},
    )
    return {
        "provider": spoken.words(said["provider"], "provider", 200),
        "model": spoken.words(said["model"], "model", 200),
        "currency": _currency(said["currency"], "currency"),
        "in": number(said["in"], "in"),
        "out": number(said["out"], "out"),
        "from": spoken._when(said["from"], "from", None),
        "stated_as": spoken.words(said["stated_as"], "stated_as", 500)
        if said.get("stated_as")
        else None,
        "look_again_after_days": _whole(
            said["look_again_after_days"], "look_again_after_days", 1, 366
        ),
    }


def asked_by(pack: object, question: object) -> tuple[str, str, Unit, str]:
    """The question ``question`` of the pack ``pack``: both names, its unit and what it asks."""
    held = pack_registry.PACKS.get(pack) if isinstance(pack, str) else None
    found = (
        None
        if held is None or not isinstance(question, str)
        else held.inputs.get(question) or held.attributes.get(question)
    )
    if found is None:
        raise _malformed(
            f"question names a figure that a template of the pack asks for, and pack one of {sorted(pack_registry.PACKS)}"
        )
    return held.pack_id, question, found.unit, found.meaning


def _counted(said, words: tuple, path: str) -> list[str]:
    if (
        not isinstance(said, list)
        or not said
        or any(one not in words for one in said)
        or len(set(said)) != len(said)
    ):
        raise _malformed(f"{path} is a list of {list(words)}, each once")
    return [one for one in words if one in said]


def _study(said) -> dict:
    fields(
        said,
        "says",
        {
            "pack",
            "question",
            "low",
            "base",
            "high",
            "range_is",
            "cases",
            "industries",
            "sizes",
            "countries",
            "from_year",
            "to_year",
            "missing",
        },
        {"currency"},
    )
    pack, question, unit, _ = asked_by(said["pack"], said["question"])
    if (unit in MONEY_UNITS) != ("currency" in said):
        raise _malformed(
            f"{question} is {unit.value}: a currency is given for an amount of money, and only then"
        )
    points = {
        at: number(said[at], at, above_nought=False) for at in ("low", "base", "high")
    }
    low, base, high = (Decimal(points[at]) for at in ("low", "base", "high"))
    if not 0 <= low <= base <= high or low == high or (unit is Unit.RATIO and high > 1):
        raise _malformed(
            "low, base and high are a range in their order, from nought; a share is at most 1"
        )
    years = [
        _whole(said[at], at, 1900, _today().year) for at in ("from_year", "to_year")
    ]
    countries = said["countries"]
    if (
        years[0] > years[1]
        or not isinstance(countries, list)
        or not 0 < len(countries) <= 60
    ):
        raise _malformed("from_year is not after to_year, and countries is a list")
    return {
        "pack": pack,
        "question": question,
        "unit": unit.value,
        "currency": _currency(said["currency"], "currency")
        if "currency" in said
        else None,
        **points,
        "range_is": spoken.words(said["range_is"], "range_is"),
        "cases": _whole(said["cases"], "cases", 1, 10**9),
        "industries": _counted(said["industries"], spoken.INDUSTRIES, "industries"),
        "sizes": _counted(said["sizes"], spoken.SIZES, "sizes"),
        "countries": sorted(
            {
                one
                if one == NOT_KNOWN
                else _match(
                    _COUNTRY, one, "a country", "two capital letters, or not_known"
                )
                for one in countries
            }
        ),
        "from_year": years[0],
        "to_year": years[1],
        "missing": spoken.words(said["missing"], "missing"),
    }


def _share_price(said) -> dict:
    from .incident_models import Incident

    fields(said, "says", {"incident", "low", "high", "days", "against"})
    low, high = (number(said[at], at, above_nought=False) for at in ("low", "high"))
    if Decimal(low) > Decimal(high) or Decimal(low) < -100:
        raise _malformed(
            "low and high are changes in percent, the lower first and not under -100"
        )
    return {
        "incident": str(_named(Incident, said["incident"], "incident").uuid),
        "low_percent": low,
        "high_percent": high,
        "days": _whole(said["days"], "days", 1, 366),
        "against": spoken.words(said["against"], "against", 300),
        "stands_apart": APART,
    }


READERS = MappingProxyType(
    {
        INDEX: _index,
        RATE: _rate,
        HOUR: _hour,
        AI_PRICE: _ai_price,
        STUDY: _study,
        SHARE_PRICE: _share_price,
    }
)
#: What a newer value of a kind must share with the one whose place it takes.
SAME = MappingProxyType(
    {
        INDEX: ("name", "area", "currency"),
        RATE: ("base", "quote"),
        HOUR: ("country", "currency"),
        AI_PRICE: ("provider", "model"),
        STUDY: ("pack", "question", "currency"),
        SHARE_PRICE: ("incident",),
    }
)


# ------------------------------------------------------------------------- how one comes in


def _named(model, value, path: str):
    try:
        row = model.objects.filter(uuid=_uuid.UUID(str(value))).first()
    except ValueError:
        raise _malformed(f"{path} is named by its uuid") from None
    if row is None:
        raise OutsideValueRefused("outside_value_unknown", path)
    return row


def value_named(value, about: str, path: str) -> OutsideValue:
    """The value a request names, which verifies and is of the kind ``about``."""
    row = _named(OutsideValue, value, path)
    if row.about != about:
        raise _malformed(f"{path} names a value of the kind {about}")
    if not row.holds():
        raise OutsideValueRefused("outside_value_not_verified", path)
    return row


def _same(name: object) -> str:
    return " ".join(str(name).casefold().split())


def _keep(
    about: str,
    says: dict,
    origin: dict,
    by: str,
    replaces,
    record: OutsideRecord | None = None,
) -> dict:
    older = None
    if replaces is not None:
        older = _named(OutsideValue, replaces, "replaces")
        if (
            older.about != about
            or not older.holds()
            or any(
                _same(older.said["says"][name]) != _same(says[name])
                for name in SAME[about]
            )
        ):
            raise OutsideValueRefused(
                "outside_value_replaces_another_kind", ", ".join(SAME[about])
            )
        if OutsideValue.objects.filter(replaces=older).exists():
            raise OutsideValueRefused("outside_value_replaced")
    row = OutsideValue(
        about=about,
        record=record,
        replaces=older,
        said={**origin, "says": says},
        recorded_by_ref=by,
    )
    try:
        row.save()
    except IntegrityError:
        raise OutsideValueRefused("outside_value_raced") from None
    return value_document(row)


def _by(person) -> str:
    require_trust_admin(person)
    return f"user:{person.pk}"


def enter(person, body) -> dict:
    """Keep a value an admin read and typed in, with its page and its day. Of a source on the desk's
    list the licence is the one reviewed there; of any other the admin says what they found."""
    by = _by(person)
    _spoken(
        fields, body, "the value", {*_ORIGIN, "about", "says"}, {"licence", "replaces"}
    )
    about = _spoken(spoken.one_of, body["about"], ABOUT, "about")
    source = next((one for one in listing.SOURCES if one.key == body["source"]), None)
    if (source is None) != ("licence" in body):
        raise _malformed(
            "licence is given for a source that is not on the reading desk's list, and only then"
        )
    licensed = (
        _spoken(spoken.licence, body["licence"])
        if source is None
        else _licence_now(source)
    )
    says = _spoken(READERS[about], body["says"])
    origin = _origin({name: body[name] for name in _ORIGIN}, licensed)
    if origin["published"] == NOT_KNOWN:
        raise _malformed("published is the day the page says, or the day it was read")
    return _keep(about, says, origin, by, body.get("replaces"))


def _origin(body: Mapping, licensed: Mapping) -> dict:
    held = _spoken(spoken.origin, {**body, "extract": ""}, _today(), licensed)
    return {
        name: held[name]
        for name in ("source", "address", "publisher", "published", "licence")
    }


def take(person, body) -> dict:
    """Take one value over from what the desk read. ``which`` says which one: for a rate ``base``,
    ``quote`` and ``on``; for an hour of work ``country`` and ``year``; for a model ``model``, the
    meters ``in`` and ``out`` and ``look_again_after_days``; for an index nothing."""
    by = _by(person)
    _spoken(fields, body, "the taking over", {"record", "which"}, {"replaces"})
    record = _named(OutsideRecord, body["record"], "record")
    source = next(
        (one for one in listing.SOURCES if one.key == record.source_key), None
    )
    if (
        source is None
        or source.lane != record.lane
        or OutsideRecord.objects.filter(follows=record).exists()
    ):
        raise OutsideValueRefused("outside_value_record_not_usable")
    if record.lane == STRAIGHT:
        about, says = _of_a_feed(record, body["which"])
    elif record.lane == READ_ONLY and source.form in published_figures.FORMS:
        about, says = _of_contents(record, body["which"])
    else:
        raise OutsideValueRefused("outside_value_record_not_usable")
    day = (record.published_at or record.read_at).date().isoformat()
    origin = _origin(
        {
            "source": source.key,
            "address": record.address,
            "publisher": source.publisher,
            "published": {"on": day},
        },
        _licence_now(source),
    )
    return _keep(
        about, _spoken(READERS[about], says), origin, by, body.get("replaces"), record
    )


def _one(rows: list, path: str) -> object:
    if len(rows) != 1:
        raise OutsideValueRefused("outside_value_not_in_the_record", path)
    return rows[0]


def _of_a_feed(record: OutsideRecord, which) -> tuple[str, dict]:
    """A value of the source version an official source was kept as, whose rows verify."""
    version = FinancialSource.objects.filter(uuid=record.kept_as).first()
    if version is None or observation_rows_refusal([version.pk]) is not None:
        raise OutsideValueRefused("outside_value_record_not_usable")
    if FXObservation.objects.filter(source=version).exists():
        _spoken(fields, which, "which", {"base", "quote", "on"})
        row = _one(
            list(
                FXObservation.objects.filter(
                    source=version,
                    base_currency=_currency(which["base"], "base"),
                    quote_currency=_currency(which["quote"], "quote"),
                    effective_date=_spoken(_on, which["on"], "on"),
                )[:2]
            ),
            "which",
        )
        return RATE, {
            "base": row.base_currency,
            "quote": row.quote_currency,
            "rate": decimal_text(row.rate),
            "on": which["on"],
        }
    _spoken(fields, which, "which", set())
    rows = list(
        CostIndexObservation.objects.filter(source=version).order_by(
            "period", "vintage_date"
        )
    )
    if not rows or version.source_key == "bls-ahe-total-private":
        raise OutsideValueRefused("outside_value_record_not_usable")
    newest = {row.period: decimal_text(row.value) for row in rows}
    return INDEX, {
        "name": f"{rows[0].series_id}, {rows[0].category}",
        "area": rows[0].geography,
        "currency": "USD",
        "base": rows[0].base,
        "values": newest,
    }


def _of_contents(record: OutsideRecord, which) -> tuple[str, dict]:
    held = OutsideContents.objects.filter(record=record).first()
    if (
        held is None
        or held.form not in published_figures.FORMS
        or held.digest != record.content_digest
    ):
        raise OutsideValueRefused("outside_value_record_not_usable")
    facts = held.facts()
    if packing.digest_of(facts) != held.digest:
        raise OutsideValueRefused("outside_value_not_verified", "record")
    if facts["holds"] == published_figures.PRICE_INDEX:
        _spoken(fields, which, "which", set())
        return INDEX, {
            name: facts[name] for name in ("name", "area", "currency", "base", "values")
        }
    if facts["holds"] == published_figures.HOURLY_COST:
        _spoken(fields, which, "which", {"country", "year"})
        row = _one(
            [
                one
                for one in facts["values"]
                if (one["country"], one["year"]) == (which["country"], which["year"])
            ],
            "which",
        )
        return HOUR, {
            "country": row["country"],
            "year": row["year"],
            "currency": facts["currency"],
            "an_hour": row["an_hour"],
            "covers": facts["covers"],
            "provisional": row["provisional"],
        }
    _spoken(fields, which, "which", {"model", "in", "out", "look_again_after_days"})
    meters = {
        side: _one(
            [one for one in facts["values"] if one["meter"] == which[side]], side
        )
        for side in ("in", "out")
    }
    return AI_PRICE, {
        "provider": facts["provider"],
        "model": which["model"],
        "currency": facts["currency"],
        **{side: meters[side]["price"] for side in ("in", "out")},
        "from": {"on": max(one["from"] for one in meters.values())},
        "look_again_after_days": which["look_again_after_days"],
        "stated_as": f"region {facts['region']}: "
        + ", ".join(meters[side]["meter"] for side in ("in", "out")),
    }


# ------------------------------------------------------------------------------ what is shown


def standing(about: str) -> list[OutsideValue]:
    """The values of one kind that nothing took the place of and that verify, the oldest first."""
    rows = list(OutsideValue.objects.filter(about=about).order_by("id"))
    replaced = {row.replaces_id for row in rows}
    return [row for row in rows if row.pk not in replaced and row.holds()]


def published_price(provider: str, model: str) -> OutsideValue | None:
    """The newest price on record that stands for a model of a provider, by their names."""
    wanted = _same(provider), _same(model)
    return next(
        (
            row
            for row in reversed(standing(AI_PRICE))
            if (_same(row.said["says"]["provider"]), _same(row.said["says"]["model"]))
            == wanted
        ),
        None,
    )


def look_again(row: OutsideValue) -> dict:
    due = row.recorded_at.date() + timedelta(
        days=row.said["says"]["look_again_after_days"]
    )
    return {
        "on": due.isoformat(),
        "is_due": _today() >= due,
        "says": f"this price was taken over on {row.recorded_at.date().isoformat()}: look at the provider's page again"
        if _today() >= due
        else None,
    }


def value_document(row: OutsideValue) -> dict:
    newer = OutsideValue.objects.filter(replaces=row).first()
    head = {
        "uuid": str(row.uuid),
        "about": row.about,
        "state": "replaced" if newer else "stands",
        "verified": row.holds(),
    }
    if not head["verified"]:
        return {**head, "not_reported": REFUSALS["outside_value_not_verified"]}
    more = {}
    if row.about == HOUR:
        says = row.said["says"]
        more["a_day"] = {
            "hours": HOURS_A_DAY,
            "cost": f"{Money(Decimal(says['an_hour']) * HOURS_A_DAY, says['currency']).display_amount():f}",
            "says": f"reckoned here: {HOURS_A_DAY} hours of work. The publisher states the hour, not the day.",
        }
    if row.said["source"].startswith("bls-"):
        more["publisher_asks_to_say"] = BLS_SAYS
    if row.about == AI_PRICE:
        more["look_again"] = look_again(row)
    return {
        **head,
        **row.said,
        **more,
        "taken_from_record": str(row.record.uuid) if row.record_id else None,
        "replaces": str(row.replaces.uuid) if row.replaces_id else None,
        "replaced_by": str(newer.uuid) if newer else None,
        "by": row.recorded_by_ref,
        "at": row.recorded_at.isoformat(),
        "changes": MOVES_NOTHING,
    }


def one_document(uuid) -> dict:
    return value_document(_named(OutsideValue, uuid, "the value"))


def values_document(about: str | None = None, before: str | None = None) -> dict:
    """The values, the newest first. ``before`` is the ``next`` of the page before."""
    if about not in (None, *ABOUT):
        raise _malformed(f"about is one of {list(ABOUT)}")
    if before is not None and not (
        before.isascii() and before.isdecimal() and len(before) < 19
    ):
        raise _malformed("before is the next of the page before")
    rows = OutsideValue.objects.select_related("record", "replaces").order_by("-id")
    if about is not None:
        rows = rows.filter(about=about)
    if before is not None:
        rows = rows.filter(pk__lt=int(before))
    page = list(rows[: SHOWN + 1])
    more, page = len(page) > SHOWN, page[:SHOWN]
    return {
        "values": [value_document(row) for row in page],
        "next": str(page[-1].pk) if more else None,
        "prices_to_look_at_again": sum(
            look_again(row)["is_due"] for row in standing(AI_PRICE)
        ),
        "changes": MOVES_NOTHING,
    }


def period_of(when) -> str | None:
    """The month a stored date is of, or its year where no month is known, or ``None``."""
    return None if when == NOT_KNOWN else (when.get("on") or when["about"])[:7]


def shown(value: Decimal, currency: str) -> str:
    return f"{Money(value, currency).display_amount():f}"


def with_index(
    amount: Decimal, currency: str, period: str | None, row: OutsideValue
) -> dict:
    """``amount`` as stated and in the money of the newest month of the index ``row``."""
    says = row.said["says"]
    if says["currency"] != currency:
        raise OutsideValueRefused(
            "outside_value_another_currency", f"{says['name']} is of {says['currency']}"
        )
    held = starting.in_money_of(amount, period, says["values"])
    today = held.pop("today")
    return {
        "as_stated": {
            "amount": shown(amount, currency),
            "currency": currency,
            "of": period or NOT_KNOWN,
        },
        "todays_money": None
        if today is None
        else {"amount": shown(today, currency), "currency": currency, "of": held["to"]},
        "index": {
            "value": str(row.uuid),
            "name": says["name"],
            "area": says["area"],
            "base": says["base"],
            "publisher": row.said["publisher"],
            "published": row.said["published"],
            **{
                name: held.get(name)
                for name in ("from", "from_value", "to", "to_value")
            },
        },
        "because": held["because"],
        "exact": today,
    }


def beside(
    amount: str | None = None,
    currency: str | None = None,
    when: str | None = None,
    index: str | None = None,
    rate: str | None = None,
) -> dict:
    """One amount as stated and beside it in today's money (``index``, with ``when``, a year or a
    month), or in another currency (``rate``)."""
    if (
        amount is None
        or currency is None
        or (index is None) == (rate is None)
        or (rate is not None and when is not None)
    ):
        raise _malformed("amount and currency, and either index with when, or rate")
    value, code = Decimal(number(amount, "amount")), _currency(currency, "currency")
    if index is not None:
        period = (
            None
            if when in (None, NOT_KNOWN)
            else _match(_PERIOD, when, "when", "a year, a month or not_known")
        )
        held = with_index(value, code, period, value_named(index, INDEX, "index"))
        held.pop("exact")
        return {**held, "reads_as": READING}
    row = value_named(rate, RATE, "rate")
    says = row.said["says"]
    if code not in (says["base"], says["quote"]):
        raise OutsideValueRefused(
            "outside_value_another_currency",
            f"the rate is of {says['base']} and {says['quote']}",
        )
    with localcontext(prec=starting.DIGITS):
        other = (
            value * Decimal(says["rate"])
            if code == says["base"]
            else value / Decimal(says["rate"])
        )
    into = says["quote"] if code == says["base"] else says["base"]
    return {
        "as_stated": {"amount": shown(value, code), "currency": code},
        "in_the_other_currency": {"amount": shown(other, into), "currency": into},
        "rate": {"value": str(row.uuid), **says, "publisher": row.said["publisher"]},
        "reads_as": READING,
    }
