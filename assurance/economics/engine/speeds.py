"""How long it takes to notice, to stop and to be back, from times that were measured
(``docs/economics/spec-v1.md``, section 58).

:func:`spread` gives the measured times as they are, with their count. Under :data:`ENOUGH` no
share is given: four times say what happened four times. From :data:`ENOUGH` on it gives the
middle one and the one that nine of ten were within, each read off the measured times and never
off a curve. A time known only to the day is a least and a most, and stays both.

:func:`an_hour_less` says what one hour less in every incident is worth in the average and in the
bad year: the same simulated years once more, each cost that is proportional to its hours taken
at its own hours less one (never below nought). It is of the loss before insurance.

It imports numpy with the simulation; no Django, no database, no clock.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal

import numpy as np

from . import scenario_simulation as ss
from . import simulation as sim
from .insurance_terms import DOWNTIME_HOURS
from .money import Money, decimal_text

SCHEMA = "mythos.economics.speeds/v1"
#: With fewer measured times than this, no share of them is given.
ENOUGH = 5
TOO_FEW = f"fewer than {ENOUGH} measured times: they are listed, and no share of them is given"
NINE_OF_TEN = Decimal("0.9")
REFUSALS: Mapping[str, str] = {
    "speeds_no_hours": "no cost of this scenario is proportional to how long an incident lasts, so an hour less changes nothing in it",
}


class SpeedsRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


@dataclass(frozen=True)
class Timed:
    """One measured time in hours: the least and the most it can have been."""

    least: Decimal
    most: Decimal


def _both(least: Decimal, most: Decimal) -> dict:
    return {"least": decimal_text(least), "most": decimal_text(most), "exact": least == most}


def spread(times: Iterable[Timed]) -> dict:
    """The shortest, the middle, the one nine of ten were within and the longest, with the count."""
    times = list(times)
    least, most, n = sorted(one.least for one in times), sorted(one.most for one in times), len(times)
    if not n:
        return {"count": 0, "why_no_share": "nothing was measured", "shortest": None, "middle": None, "nine_of_ten_within": None,
                "longest": None}

    def at(share: Decimal) -> dict:
        place = math.ceil(share * n) - 1
        return _both(least[place], most[place])

    few = n < ENOUGH
    return {
        "count": n, "why_no_share": TOO_FEW if few else None, "shortest": _both(least[0], most[0]),
        "middle": None if few else at(Decimal("0.5")),
        "nine_of_ten_within": None if few else {**at(NINE_OF_TEN), "times": math.ceil(NINE_OF_TEN * n), "of": n},
        "longest": _both(least[-1], most[-1]),
    }


def range_of(times: Iterable[Timed]) -> dict | None:
    """The measured times as a range a scenario can hold: the shortest, the middle and the
    longest. ``None`` under :data:`ENOUGH`. The middle of a time known to the day is the middle
    of that day."""
    times = list(times)
    n = len(times)
    if n < ENOUGH:
        return None
    middles = sorted((one.least + one.most) / 2 for one in times)
    low, high = min(one.least for one in times), max(one.most for one in times)
    return {
        "low": decimal_text(low), "base": decimal_text(middles[math.ceil(n / 2) - 1]), "high": decimal_text(high),
        "says": f"The range goes from the shortest to the longest of {n} measured times. If the next one is like them, it lies "
                f"outside about 2 times in {n + 1}.",
    }


def hours_read(si: ss.ScenarioInput) -> dict[int, str]:
    """The figure that holds the hours of each cost that is proportional to them, by its place."""
    return _hours_of(ss.plan(si))


def _hours_of(p) -> dict[int, str]:
    found = {}
    for index, c in enumerate(p.components):
        read = DOWNTIME_HOURS.get((c.component.formula.formula_id, c.component.formula.version))
        if c.estimated and c.cash and read is not None:
            found[index] = c.reads[read]
    return found


def an_hour_less(si: ss.ScenarioInput, *, seed: int, draws: int, severe_percentile: Decimal,
                 check_time: Callable[[str], None] = lambda stage: None) -> dict:
    """The average and the bad year of ``si`` before insurance as they are, and with every
    incident one hour shorter: the same years, the same draws."""
    p = ss.plan(si)
    names = _hours_of(p)
    if not names:
        raise SpeedsRefused("speeds_no_hours")
    s = ss._sample(p, seed, draws, check_time)
    random = sim.RunRandom(seed)
    order = ss.order_of(p, random)
    held: dict[str, np.ndarray | float] = {}
    for name in sorted(set(names.values())):
        r = p.resolved[name]
        if not r.drawn:
            held[name] = float(r.point)
        elif s.counts is not None and r.variation == ss.SHARED:
            held[name] = np.repeat(ss.draw_in_order(r, random, draws, order), s.counts)
        else:
            held[name] = ss.draw_in_order(r, random, s.occurrences, order)
    check_time("hours")
    saved = np.zeros(s.occurrences, dtype=np.float64)
    for index, name in names.items():
        hours = np.broadcast_to(np.asarray(held[name], dtype=np.float64), saved.shape)
        share = np.divide(np.minimum(hours, 1.0), hours, out=np.zeros(saved.shape), where=hours > 0.0)
        saved += s.components[index] * share
    gross = s.annual[ss.GROSS_CASH] if p.annual else s.scenario[ss.GROSS_CASH]
    less = sim.compound_annual(s.counts, saved) if p.annual else saved
    inputs = ss._headline_inputs(p)

    def block(vector: np.ndarray) -> dict:
        return ss._block(vector, currency=si.currency, severe=severe_percentile, annual=p.annual, inputs=inputs)

    now, then = block(gross), block(np.maximum(gross - less, 0.0))
    worth = {key: None if now[key] is None or then[key] is None else decimal_text(Decimal(now[key]) - Decimal(then[key]))
             for key in ("mean", "severe_plausible")}

    def shown(value: str | None) -> str | None:
        return None if value is None else f"{Money(Decimal(value), si.currency).display_amount():f}"

    return {
        "currency": si.currency, "of": "a year" if p.annual else "one incident", "before_insurance": True,
        "figures": sorted(set(names.values())), "draws": draws, "seed": str(seed),
        "average": {"now": shown(now["mean"]), "with_an_hour_less": shown(then["mean"]), "worth": shown(worth["mean"])},
        "bad_year": {"percentile": decimal_text(severe_percentile), "now": shown(now["severe_plausible"]),
                     "with_an_hour_less": shown(then["severe_plausible"]), "worth": shown(worth["severe_plausible"])},
    }


__all__ = ["ENOUGH", "REFUSALS", "SCHEMA", "TOO_FEW", "SpeedsRefused", "Timed", "an_hour_less", "hours_read", "range_of", "spread"]
