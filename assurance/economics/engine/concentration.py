"""One provider away, many losses in the same hour: the arithmetic
(``docs/economics/spec-v1.md``, section 46).

:func:`with_hours` reads one stored loss event as if the outage lasted N hours: only the
parameter that holds the length of the outage is read at N, and every other figure is the
scenario's own. :func:`years` takes the losses one outage brings and says what a year costs,
twice: with all of them in the same event, and as if each came at a moment of its own.

- **How often.** The outages of a year are a Poisson count at the stated rate. Together, a
  year costs the count times the sum. Apart, every loss has a count of its own at the same
  rate, and none knows of another.
- **The average year is the same both ways**, always. Only the bad years differ.
- **A bad year** is the average of the worst years, the share ``1 - severe`` of all of them
  (the expected shortfall of section 33). That measure is never lower together than apart.
  A single percentile could be, for something rare, and would mislead.
- **Exact, no draw.** The year's distribution is computed step by step (Panjer's rule for a
  compound Poisson sum) on a grid of money. Where the losses share a common step that is not
  too fine the grid is exact; else each loss is read to one part in :data:`GRID` of the sum,
  the same reading on both sides, and the answer says so.

Each loss stands at its base figure: how uncertain one loss is by itself is in its own
scenario's run, and is not in these two figures. Pure: no Django, no numpy, no clock.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import replace
from decimal import ROUND_HALF_EVEN, Decimal
from types import MappingProxyType

from . import formulas
from .loss import LossEvent
from .parameters import Parameter, Unit

SCHEMA = "mythos.economics.provider-concentration/v1"
#: What an effect that says "a provider was away" calls the length of it.
HOURS_OF: Mapping[str, str] = MappingProxyType({
    "provider_outage": "outage_hours", "platform_outage": "outage_hours", "ai_provider_failed": "hours_without_ai",
})
#: The effect types that speak of an AI provider, and of no other.
OF_AN_AI = frozenset({"ai_provider_failed"})
MAX_HOURS, MAX_A_YEAR = Decimal(8760), Decimal(24)
GRID, EXACT_GRID = 2000, 4000
REFUSALS: Mapping[str, str] = MappingProxyType({
    "provider_not_declared": "no system of this customer that you can read names a provider of that name",
    "concentration_over_limit": "more systems, or more scenarios that share one loss, than this view reads at once",
})
#: Past this many expected losses a year the first step of the rule is nought in binary64.
MAX_EXPECTED = 600


def with_hours(event: LossEvent, hours: Decimal) -> tuple[LossEvent, bool]:
    """``event`` with the length of its outage read as ``hours``, and whether any component
    reads that length at all."""
    names, read = frozenset(HOURS_OF.values()), False
    components = []
    for component in event.components:
        bindings = {}
        for cited in component.inputs:
            parameter = cited.parameter
            if parameter.unit is Unit.HOURS and parameter.name.rpartition(".")[2] in names:
                parameter, read = _at(parameter, hours), True
            bindings[cited.input.name] = parameter
        components.append(formulas.evaluate(
            component.component_id, component.family, component.formula.formula_id, component.formula.version, bindings,
            as_of=component.as_of))
    return replace(event, components=tuple(components)), read


def _at(parameter: Parameter, hours: Decimal) -> Parameter:
    return replace(parameter, low=hours, base=hours, high=hours)


def _units(losses: list[Decimal]) -> tuple[list[int], Decimal, bool]:
    """Each loss in whole steps of money, the step, and whether that is exact."""
    total = sum(losses, Decimal(0))
    places = max(0, *(-loss.normalize().as_tuple().exponent for loss in losses))
    whole = [int(loss.scaleb(places)) for loss in losses]
    step = math.gcd(*whole)
    if sum(whole) // step <= EXACT_GRID:
        return [one // step for one in whole], Decimal(step).scaleb(-places), True
    size = total / GRID
    return [max(1, int((loss / size).to_integral_value(ROUND_HALF_EVEN))) for loss in losses], size, False


def _bad_year(steps: list[int], rate: float, tail: float) -> float:
    """The average of the worst ``tail`` of all years, in steps, where each of ``steps``
    comes by itself, a Poisson count of ``rate`` times a year."""
    chance = [math.exp(-rate * len(steps))]
    below, mean_below, at = chance[0], 0.0, 0
    while below < 1.0 - tail:
        at += 1
        here = sum(step * chance[at - step] for step in steps if step <= at) * rate / at
        chance.append(here)
        below += here
        mean_below += at * here
    beyond = max(rate * sum(steps) - mean_below, 0.0)
    return (beyond + at * max(tail - (1.0 - below), 0.0)) / tail


def years(losses: Iterable[Decimal], a_year: Decimal, severe_percentile: Decimal) -> dict | None:
    """What a year costs with ``losses`` in the same event, and as if they came apart.
    ``None`` where there is no loss, or where there are too many a year to compute."""
    losses = [Decimal(loss) for loss in losses if loss > 0]
    if not losses or a_year <= 0 or float(a_year) * len(losses) > MAX_EXPECTED:
        return None
    steps, size, exact = _units(losses)
    rate, tail = float(a_year), float(1 - severe_percentile / 100)
    apart = _bad_year(steps, rate, tail)
    together = max(_bad_year([sum(steps)], rate, tail), apart)
    return {
        "average_year": sum(losses, Decimal(0)) * a_year,
        "bad_year_together": Decimal(repr(together)) * size,
        "bad_year_apart": Decimal(repr(apart)) * size,
        "chance_of_a_year_with_one": Decimal(repr(-math.expm1(-rate))),
        "exact": exact, "step": size,
    }


__all__ = ["HOURS_OF", "MAX_A_YEAR", "MAX_HOURS", "OF_AN_AI", "REFUSALS", "SCHEMA", "with_hours", "years"]
