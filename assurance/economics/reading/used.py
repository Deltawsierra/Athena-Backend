"""What one scenario took from outside, held against what is published now: its starting values, and
the price of an AI model its bill was reckoned with (``docs/economics/spec-v1.md``, sections 61, 62).

**A starting value** names its release. The scenario keeps that release for ever. When a newer one is
in force, or the one used was withdrawn, :func:`document` says so and gives both values.

**The price of a model** (:func:`price_stated`) is what a person says a scenario's bill, or the bill
test behind a measured value, was reckoned with: which provider and model, and what a million tokens
in and out cost. It is held against the newest price on record as the provider states it. Where the
statement says how many tokens one unit of the scenario takes, the published price of that unit is
given too.

**What it would change** (:func:`worth`) draws the scenario once with its own figure and once with the
newer one, by the functions of "what changed" (:mod:`..engine.instead`). It records nothing. **Nothing
changes by itself**: a person takes a value over into a new version. No stop, claim or release of
software reads any of it, and no other deployment's row is read.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date
from decimal import Decimal, localcontext
from uuid import UUID

from ..engine.money import MoneyRefused, decimal_text, parse_decimal
from ..engine.parameters import MONEY_UNITS, STARTING_VALUE, Parameter
from ..engine.provenance import SourceType
from ..engine.stated import StatedRefused, _fields, day, text
from ..models import FinancialScenario, ValueFromTest
from . import outside_values, starting_values
from .outside_values import OutsideValueRefused
from .starting_models import PriceStated, StartingRelease, StartingReleaseAct

BILL = "ai_price_per_unit"
MILLION = Decimal(1_000_000)
STANDS = "Nothing changes by itself: a person puts a newer value into a new version."
SHOWN = 50


# ---------------------------------------------------------------------- the price somebody states


def _price(value, path: str) -> str:
    try:
        read = parse_decimal(value, path)
    except MoneyRefused:
        raise StatedRefused(
            "stated_malformed", f"{path} is a number written as text, as 3.00"
        ) from None
    if read < 0 or len(value) > 40:
        raise StatedRefused("stated_malformed", f"{path} is not below nought")
    return decimal_text(read)


def _own(model, value, deployment_id: int, path: str):
    try:
        row = model.objects.filter(
            uuid=UUID(str(value)), deployment_id=deployment_id
        ).first()
    except ValueError:
        row = None
    if row is None:
        raise StatedRefused(
            "stated_malformed", f"{path} names no record of this deployment"
        )
    return row


def price_stated(said, deployment_id: int) -> dict:
    """The stored document. ``of`` names one scenario or one value of a bill test. For a test the
    prices are its file's own and are not typed in again; for a scenario ``price`` states them, and
    ``unit`` may say how many tokens one unit of its price takes."""
    _fields(
        said,
        "the statement",
        {"provider", "model", "of", "on", "because"},
        {"price", "unit"},
    )
    of = _fields(said["of"], "of", set(), {"scenario", "value_from_test"})
    if len(of) != 1:
        raise StatedRefused(
            "stated_malformed",
            "of names a scenario or a value_from_test: one of the two",
        )
    unit = None
    if "scenario" in of:
        row = _own(FinancialScenario, of["scenario"], deployment_id, "of.scenario")
        price = _fields(said.get("price"), "price", {"currency", "in", "out"})
        try:
            currency = outside_values._currency(price["currency"], "price.currency")
        except OutsideValueRefused as refused:
            raise StatedRefused("stated_malformed", refused.detail) from None
        held = {
            "currency": currency,
            "in": _price(price["in"], "price.in"),
            "out": _price(price["out"], "price.out"),
        }
        if "unit" in said:
            tokens = _fields(said["unit"], "unit", {"tokens_in", "tokens_out"})
            if any(
                type(n) is not int or not 0 <= n <= 10**9 for n in tokens.values()
            ) or not any(tokens.values()):
                raise StatedRefused(
                    "stated_malformed",
                    "unit says how many tokens in and out one unit takes, as whole numbers",
                )
            unit = {name: tokens[name] for name in ("tokens_in", "tokens_out")}
    else:
        row = _own(
            ValueFromTest, of["value_from_test"], deployment_id, "of.value_from_test"
        )
        if "price" in said or "unit" in said:
            raise StatedRefused(
                "stated_malformed",
                "a test's price list is its file's own: price and unit are not given",
            )
        held = row.said.get("price_list") if row.holds() else None
        if held is None:
            raise StatedRefused(
                "stated_malformed",
                "no price list was kept with this value: take its file in again",
            )
    return {
        "provider": text(said["provider"], "provider"),
        "model": text(said["model"], "model"),
        "of": {next(iter(of)): str(row.uuid)},
        "price": held,
        "unit": unit,
        "on": day(said["on"], "on"),
        "because": text(said["because"], "because"),
    }


def _of_a_unit(price: Mapping, unit: Mapping) -> Decimal:
    with localcontext(prec=40):
        return (
            Decimal(price["in"]) * unit["tokens_in"]
            + Decimal(price["out"]) * unit["tokens_out"]
        ) / MILLION


def _as_text(value: Decimal) -> str:
    """At most twelve places: far below what a unit's price is stated to."""
    return decimal_text(
        value.quantize(Decimal(10) ** -12).normalize() if value else value
    )


def price_document(row: PriceStated) -> dict:
    """A stated price beside the published one."""
    head = {"uuid": str(row.uuid), "verified": row.holds()}
    if not head["verified"]:
        return {
            **head,
            "not_reported": "the stored statement does not verify, so what it says is not shown",
        }
    said = row.said
    head.update(
        {
            **said,
            "by": row.author_username,
            "at": row.recorded_at.isoformat(),
            "changes_a_figure": False,
        }
    )
    published = outside_values.published_price(said["provider"], said["model"])
    if published is None:
        return {
            **head,
            "published": None,
            "differs": None,
            "says": "No published price of this model is on record, so nothing can be compared.",
        }
    price = published.said["says"]
    shown = {
        "value": str(published.uuid),
        "currency": price["currency"],
        "in": price["in"],
        "out": price["out"],
        "from": price["from"],
        "publisher": published.said["publisher"],
        "address": published.said["address"],
        "published": published.said["published"],
        "look_again": outside_values.look_again(published),
    }
    if price["currency"] != said["price"]["currency"]:
        return {
            **head,
            "published": shown,
            "differs": None,
            "says": "The two prices are in different currencies, and none is converted.",
        }
    differs = any(
        Decimal(price[side]) != Decimal(said["price"][side]) for side in ("in", "out")
    )
    unit = None
    if said["unit"] is not None:
        unit = {
            "stated": _as_text(_of_a_unit(said["price"], said["unit"])),
            "published": _as_text(_of_a_unit(price, said["unit"])),
        }
    return {
        **head,
        "published": shown,
        "differs": differs,
        "price_of_a_unit": unit,
        "says": "The price you stated is not the published one any more."
        if differs
        else "The price you stated is the published one on record.",
    }


def prices_document(deployment) -> dict:
    rows = PriceStated.objects.filter(deployment=deployment).order_by("-id")
    return {
        "prices": [price_document(row) for row in rows[:SHOWN]],
        "recorded": rows.count(),
        "statement": STANDS,
        "changes_a_figure": False,
    }


# ------------------------------------------------------------------ the starting values of a scenario


def _figures(scenario) -> tuple[object, dict[str, Parameter]]:
    from ..engine import scenario_simulation as ss
    from ..simulation_service import load_input

    si = load_input(scenario)
    return si, ss._named(si)


def _release(ref: str) -> tuple[StartingRelease | None, dict | None, dict]:
    """The release a figure names, the value in it, and what was done with the release."""
    uuid, _, key = ref[len(STARTING_VALUE) :].partition("#")
    try:
        row = StartingRelease.objects.filter(uuid=UUID(uuid)).first()
    except ValueError:
        row = None
    if row is None or not row.holds():
        return None, None, {}
    acts = {
        act.act: act
        for act in StartingReleaseAct.objects.filter(release=row)
        if act.holds()
    }
    return (
        row,
        next((value for value in row.document["values"] if value["key"] == key), None),
        acts,
    )


def _same_range(parameter: Parameter, value: Mapping) -> bool:
    return (
        value["range"] is not None
        and all(
            Decimal(Parameter.text(parameter.at(at))) == Decimal(value["range"][at])
            for at in ("low", "base", "high")
        )
        and (parameter.currency or None) == value["currency"]
    )


def _starting(name: str, parameter: Parameter, now: StartingRelease | None) -> dict:
    row, value, acts = _release(str(parameter.evidence_ref))
    stated = {
        "unit": parameter.unit.value,
        "currency": parameter.currency or None,
        **{at: Parameter.text(parameter.at(at)) for at in ("low", "base", "high")},
    }
    held = {
        "figure": name,
        "mark": starting_values.MARK,
        "stated": stated,
        "uses": None,
        "newer": None,
        "differs": None,
        "entry": None,
    }
    if row is None or value is None:
        return {
            **held,
            "says": "The release this figure names is not on record, or does not verify.",
        }
    held["uses"] = {
        "release": str(row.uuid),
        "number": row.number,
        "published_on": row.recorded_at.date().isoformat(),
        "key": value["key"],
        "range": value["range"],
        "cases": value["cases"],
        "is_the_releases_own": _same_range(parameter, value),
        "withdrawn": {
            "why": acts["withdraw"].why,
            "on": acts["withdraw"].recorded_at.date().isoformat(),
        }
        if "withdraw" in acts
        else None,
    }
    gone = (
        "The release this value is from was withdrawn. " if "withdraw" in acts else ""
    )
    if now is None or now.pk == row.pk:
        return {
            **held,
            "says": gone
            + (
                "No release is in force."
                if now is None
                else "This is the release in force."
            ),
        }
    newer = next(
        (one for one in now.document["values"] if one["key"] == value["key"]), None
    )
    said = next(
        (one for one in now.document["changes"] if one["key"] == value["key"]), None
    )
    held["newer"] = {
        "release": str(now.uuid),
        "number": now.number,
        "published_on": now.recorded_at.date().isoformat(),
        "range": newer and newer["range"],
        "cases": newer and newer["cases"],
        "no_value_because": newer["no_value_because"]
        if newer
        else "the question is not in this release",
        # What that release says changed is against the one before it, which need not be the one used here.
        "said_of_the_change": said
        if now.document["compared_with"] == str(row.uuid)
        else None,
    }
    if newer is None or newer["range"] is None:
        return {
            **held,
            "differs": True,
            "says": gone
            + "The release in force holds no value for this question any more.",
        }
    differs = not _same_range(parameter, newer)
    return {
        **held,
        "differs": differs,
        "entry": starting_values.entry_of(now, newer) if differs else None,
        "says": gone
        + (
            "A newer release holds another value for this question."
            if differs
            else "A newer release holds the same value."
        ),
    }


def _used(parameters: Mapping[str, Parameter]) -> list[dict]:
    now = starting_values.in_force()
    return [
        _starting(name, one, now)
        for name, one in sorted(parameters.items())
        if str(one.evidence_ref).strip().casefold().startswith(STARTING_VALUE)
    ]


def _prices(scenario) -> list[PriceStated]:
    """The newest statement of each model for this scenario version."""
    rows, met = [], set()
    for row in PriceStated.objects.filter(
        deployment_id=scenario.deployment_id
    ).order_by("-id"):
        key = (row.said["provider"].casefold(), row.said["model"].casefold())
        if row.said["of"].get("scenario") == str(scenario.uuid) and key not in met:
            met.add(key)
            rows.append(row)
    return rows


def document(scenario) -> dict:
    """What the scenario took from outside, and what is newer. Nothing is drawn."""
    _, parameters = _figures(scenario)
    return {
        "scenario": str(scenario.uuid),
        "starting_values": _used(parameters),
        "prices": [price_document(row) for row in _prices(scenario)],
        "statement": STANDS,
        "changes_a_figure": False,
    }


def _offered(scenario, figure: str, parameters: Mapping[str, Parameter]) -> dict:
    """The entry of the newer value for ``figure``: of a starting value, or of the bill's price."""
    from ..engine.instead import InsteadRefused

    found = next((one for one in _used(parameters) if one["figure"] == figure), None)
    if found is not None and found["entry"] is not None:
        return found["entry"]
    if figure.rpartition(".")[2] == BILL:
        for row in _prices(scenario):
            price = price_document(row)
            if (
                price["verified"]
                and price["differs"]
                and price["price_of_a_unit"] is not None
            ):
                amount = price["price_of_a_unit"]["published"]
                return {
                    "unit": "money_per_unit",
                    "low": amount,
                    "base": amount,
                    "high": amount,
                    "currency": price["price"]["currency"],
                    "source_type": SourceType.EXPERT_ESTIMATE.value,
                    "evidence_ref": f"outside-value:{price['published']['value']}",
                    "effective_date": outside_values._today().isoformat(),
                }
    raise InsteadRefused("instead_nothing_newer", figure[:200])


def worth(
    scenario,
    figure: str,
    *,
    seed: int,
    draws: int,
    severe_percentile: Decimal,
    check_time,
) -> dict:
    """What the newer value of ``figure`` would change, drawn and not recorded."""
    from ..engine import instead
    from ..engine import scenario_simulation as ss
    from ..engine.money import Money
    from ..engine.parameters import Unit

    si, parameters = _figures(scenario)
    entry = _offered(scenario, figure, parameters)
    unit = Unit(entry["unit"])

    def point(at: str):
        value = Decimal(entry[at])
        return Money(value, entry["currency"]) if unit in MONEY_UNITS else value

    new = Parameter(
        name=figure,
        unit=unit,
        source_type=SourceType(entry["source_type"]),
        low=point("low"),
        base=point("base"),
        high=point("high"),
        evidence_ref=entry["evidence_ref"],
        effective_date=date.fromisoformat(entry["effective_date"]),
    )
    form = (
        ss.parse_stated(entry["distribution"], figure)
        if entry.get("distribution")
        else None
    )
    return {
        "scenario": str(scenario.uuid),
        "figure": figure,
        "entry_for_a_new_version": entry,
        "statement": STANDS,
        **instead.compared(
            si,
            new,
            form,
            seed=seed,
            draws=draws,
            severe_percentile=severe_percentile,
            check_time=check_time,
        ),
    }


__all__ = ["document", "price_document", "price_stated", "prices_document", "worth"]
