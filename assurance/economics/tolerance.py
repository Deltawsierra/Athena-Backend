"""A stored result held against the lines an owner accepts: over, under, or cannot be said.

An accepted line says: "we accept a chance of P that a year costs more than X". :func:`held`
counts, in the stored reading of the result's simulated years, how many cost more than X. That
count over the number of years is the chance found; around it stands the interval those years
allow (:data:`METHOD`). Over: the whole interval lies above P. Under: the whole interval lies at
or below P. Otherwise it cannot be said, and why is written beside it. It runs no simulation.

What cannot be said, whatever the count: a result of one incident and not of a year; a result
with an unknown loss part that reads under, because an unknown is never a nought; a line in a
currency the result itself did not convert (no other rate is looked up); a result or a line
whose stored row does not verify. A line for the whole system held against one scenario says
that the others come on top.

It decides nothing. No release, claim or stop imports this module or reads what it says.
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal, localcontext

from django.utils import timezone

from . import tail_service
from .engine.money import decimal_text
from .engine.stated import MEASURES
from .models import FinancialScenario, SimulationCharts, SimulationResult, StatedConfirmation, ToleranceLine

OVER, UNDER, CANNOT_BE_SAID = "over", "under", "cannot be said"
WORDS = {"gross_cash": "before insurance", "retained_cash": "after insurance"}
METHOD = "Wilson interval at 0.95 from the number of simulated years"
DECIDES_NOTHING = "A line decides nothing: no release, no claim and no stop reads it."
_Z = Decimal("1.959963984540054")
_STEP = Decimal("0.000001")


def whole_scenario(scenario_id) -> set[int]:
    """Every version of the scenario ``scenario_id`` is a version of."""
    rows = FinancialScenario._base_manager
    first, seen = scenario_id, set()
    while first not in seen:
        seen.add(first)
        first = rows.filter(pk=first).values_list("supersedes_id", flat=True).first() or first
    step = {first}
    seen = set()
    while step:
        seen |= step
        step = set(rows.filter(supersedes_id__in=step).values_list("pk", flat=True)) - seen
    return seen


def standing_lines(deployment_id, day) -> tuple[list[tuple[ToleranceLine, StatedConfirmation]], list[dict]]:
    """The lines in force on ``day``, each with its confirmation, and what is not counted:
    of each line and those that replaced it, the newest confirmed one whose day has come."""
    lines = {row.pk: row for row in ToleranceLine.objects.filter(deployment_id=deployment_id).order_by("id")}
    confirmed = {row.line_id: row for row in StatedConfirmation.objects.filter(line_id__in=lines)}
    left, replaced, standing = [], set(), []
    for pk in sorted(lines, reverse=True):
        row, second = lines[pk], confirmed.get(pk)
        why = None
        if not row.holds() or (second is not None and not second.holds()):
            why = "the stored row does not verify"
        elif second is None:
            why = "not confirmed by a second person"
        elif row.said["from"] > day.isoformat():
            why = f"its day has not come: from {row.said['from']}"
        if pk not in replaced and why is None:
            standing.append((row, second))
        if row.replaces_id and (why is None or pk in replaced):
            replaced.add(row.replaces_id)
        if why is not None and pk not in replaced:
            left.append({"line": str(row.uuid), "why": why})
    return standing[::-1], left[::-1]


def _interval(count: int, n: int, *, upper: bool) -> Decimal:
    with localcontext() as context:
        context.prec = 40
        p, z2 = Decimal(count) / n, _Z * _Z
        half = _Z * (p * (1 - p) / n + z2 / (4 * n * n)).sqrt()
        edge = (p + z2 / (2 * n) + (half if upper else -half)) / (1 + z2 / n)
        return min(Decimal(1), max(Decimal(0), edge))


def _years_above(years: list, limit: Decimal, n: int) -> tuple[int, int]:
    """The fewest and the most simulated years that cost more than ``limit``."""
    least, most = 0, n
    for loss, above, at_or_above in years:
        if Decimal(loss) > limit:
            least = max(least, at_or_above)
        else:
            most = min(most, above)
    return least, most


def _amount_at(years: list, chance: Decimal, n: int) -> list[Decimal] | None:
    """Between which two amounts lies what a year passes with ``chance``; ``None`` where the
    years do not reach it."""
    wanted = chance * n
    if wanted < 10:
        return None
    higher = [Decimal(loss) for loss, above, _ in years if above <= wanted]
    lower = [Decimal(loss) for loss, above, _ in years if above >= wanted]
    return [max(lower), min(higher)] if lower and higher else None


def _years(result: SimulationResult, line: str) -> tuple[list | None, str | None]:
    """The stored spread of the years, or, for a result without a reading, the nine points of
    its stored curve; or why there is none."""
    reading, why = tail_service.reading_of(result)
    if reading is not None:
        held = reading["lines"].get(line)
        return (held["years"], None) if held else (None, "the result holds no insurance to read it after")
    charts = SimulationCharts.objects.filter(simulation=result).first()
    points = (((charts.charts.get("lines") or {}).get(line) or {}).get("exceedance") or []) if charts else []
    curve = [[p["loss"], p["draws_beyond"], p["draws_beyond"]] for p in points if p["loss"] is not None]
    return (curve, None) if curve else (None, why)


def _converted(result: SimulationResult, said: Mapping, code: str) -> tuple[Decimal | None, dict | None, str | None]:
    """The line's amount in the result's currency, by a rate the result itself used."""
    if said["currency"] == code:
        return Decimal(said["amount"]), None, None
    from .report import served_conversion

    used = {}
    for record in result.inputs.get("normalizations") or []:
        withheld = served_conversion(record).get("withheld")
        for point in (record.get("points") or {}).values():
            at, factor, dates = said["currency"], Decimal(1), []
            for step in point.get("chain") or []:
                if "from" in step and step["from"] == at != code:
                    at, factor = step["to"], factor * Decimal(step["factor"])
                    dates.append(step.get("rate_date"))
            if at == code:
                rate = decimal_text(factor)
                used[rate] = {"rate": None if withheld else rate, "rate_dates": dates, "withheld": withheld}
    if len(used) != 1:
        why = "converted nothing from" if not used else "used more than one rate for"
        return None, None, f"the line is in {said['currency']} and the result in {code}, and the result {why} " \
                           f"{said['currency']}: not compared"
    ((factor, shown),) = used.items()
    return Decimal(said["amount"]) * Decimal(factor), {**shown, "to": code}, None


def _percent(value: Decimal) -> str:
    return decimal_text((value * 100).quantize(Decimal("0.0001"))) + " %"


def _between(values: list[str], join: str = " to ") -> str:
    return values[0] if values[0] == values[1] else join.join(values)


def _against(result: SimulationResult, row: ToleranceLine, second: StatedConfirmation, shown, code: str,
             unverified: str | None) -> dict:
    said, n = row.said, result.draws
    accepted, line = Decimal(said["chance"]), MEASURES[said["measure"]]
    served = {
        "line": str(row.uuid), "for": "the whole system" if row.scenario_id is None else "this scenario",
        "accepted_chance": said["chance"], "amount": said["amount"], "currency": said["currency"],
        "measure": WORDS[line], "why": said["why"], "from": said["from"], "set_by": row.author_username,
        "confirmed_by": second.confirmer_username, "verdict": CANNOT_BE_SAID, "reason": None, "chance_found": None,
        "interval": None, "years": n, "method": METHOD, "distance_in_chance": None,
        "amount_reached_with_the_accepted_chance": None, "distance_in_amount": None, "converted": None,
    }
    line_said = (f"Accepted: a chance of {_percent(accepted)} that a year costs more than {said['currency']} "
                 f"{said['amount']} {WORDS[line]}.")

    def cannot(why: str) -> dict:
        return {**served, "reason": why, "sentence": f"{line_said} It cannot be said whether this is kept: {why}."}

    if unverified:
        return cannot(unverified)
    record = result.record
    if record.get("basis") != "annual_loss":
        return cannot("this result counts the loss of one incident and not of a year")
    limit, converted, why = _converted(result, said, code)
    if why:
        return cannot(why)
    years, why = _years(result, line)
    if years is None:
        return cannot(why)
    served["converted"] = converted
    least, most = _years_above(years, limit, n)
    low, high = _interval(least, n, upper=False), _interval(most, n, upper=True)
    found = [Decimal(least) / n, Decimal(most) / n]
    served["chance_found"] = [decimal_text(p.quantize(_STEP)) for p in found]
    served["interval"] = [decimal_text(p.quantize(_STEP)) for p in (low, high)]
    served["distance_in_chance"] = [decimal_text((p - accepted).quantize(_STEP)) for p in found]
    reached = _amount_at(years, accepted, n)
    if reached is not None:
        served["amount_reached_with_the_accepted_chance"] = [shown(decimal_text(v)) for v in reached]
        if not (converted and converted["withheld"]):
            served["distance_in_amount"] = [shown(decimal_text(v - limit)) for v in reached]
    counted = (f"{line_said} Found: {_between([_percent(p) for p in found])}, and between {_percent(low)} and "
               f"{_percent(high)} with the uncertainty of {n} simulated years.")
    if low > accepted:
        verdict, why, said_so = OVER, None, "The result is over the line."
    elif high > accepted:
        why = "the simulation's own uncertainty covers the line"
        verdict, said_so = CANNOT_BE_SAID, f"It cannot be said whether this is kept: {why}."
    elif record["scenario"].get("complete") is not True:
        why = "a part of the loss is unknown, and an unknown is not a nought"
        verdict, said_so = CANNOT_BE_SAID, f"It cannot be said whether this is kept: {why}."
    else:
        verdict, why, said_so = UNDER, None, "The result is under the line."
    if row.scenario_id is None:
        said_so += " The line is for the whole system and this is one scenario: any others come on top."
    return {**served, "verdict": verdict, "reason": why, "sentence": f"{counted} {said_so}"}


def held(result: SimulationResult, shown, code: str, *, unverified: str | None = None, day=None) -> dict:
    """Every line in force on ``day`` (today) held against ``result``. ``unverified`` says why
    the result's own rows are not to be read, where they are not."""
    day = day or timezone.now().date()
    standing, left = standing_lines(result.deployment_id, day)
    lines = [
        _against(result, row, second, shown, code, unverified) for row, second in standing
        if row.scenario_id is None or result.scenario_id in whole_scenario(row.scenario_id)
    ]
    return {"held_on": day.isoformat(), "lines": lines, "not_counted": left, "statement": DECIDES_NOTHING}


__all__ = [
    "CANNOT_BE_SAID", "DECIDES_NOTHING", "METHOD", "OVER", "UNDER", "held", "standing_lines", "whole_scenario",
]
