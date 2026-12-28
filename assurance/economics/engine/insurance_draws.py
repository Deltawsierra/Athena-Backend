"""The stated insurance policies (:mod:`.insurance_terms`) over every simulated year.

:func:`apply` takes the losses of each year through the policies in the order of their time:
all years' first losses at once, then all second ones, so a yearly term meets a loss only
after what came before it in its own year. The rule is :func:`.insurance_terms.settle`, the
one the exact arithmetic runs; only the numbers are arrays here (:class:`Vector`). Moments
of a year are in the order the run holds them (the order of their times, where events come at
times of their own); losses of one moment are taken in the scenario's order of events. In a
run without a frequency each draw is one policy year that holds one loss of each event.

It runs every :class:`.insurance_terms.Reading`: the counted one, which keeps the most with
the customer over the simulated years, gives each loss's recovery, what each policy paid and
why the rest stayed; the others give their year's payment only.
A year whose parts do not add up to its loss is refused as a broken rule, never served.

Pure: no Django, no I/O, no clock, no draw of its own.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

import numpy as np

from . import distributions as dist
from . import insurance_terms as it
from . import simulation as sim
from .money import decimal_text

#: How far a year's parts may lie from its loss, as a share of the loss: rounding only.
AGREEMENT = 1e-9
#: Values a year holds for each policy, beside one for each reading, by this module's count.
YEARLY_VALUES = 16


class Vector:
    """The arithmetic of binary64 arrays, element by element."""

    least, most = staticmethod(np.minimum), staticmethod(np.maximum)

    @staticmethod
    def scaled(part, new, whole):
        whole = np.asarray(whole, dtype=np.float64)
        ratio = np.divide(new, whole, out=np.zeros(np.broadcast(new, whole).shape), where=whole > 0.0)
        return part * ratio

    @staticmethod
    def where_positive(test, value):
        return np.where(np.asarray(test) > 0.0, value, 0.0)


@dataclass(frozen=True)
class Loss:
    """One event over every occurrence: its gross cash, and each cash component's kind,
    amount and, where it is downtime that states them, hours."""

    gross: np.ndarray
    costs: tuple[tuple[str, np.ndarray, np.ndarray | float | None], ...]


@dataclass(frozen=True)
class Outcome:
    """What the policies did: each event's recovery an occurrence (the counted reading's),
    and by year what each policy paid, whether its yearly maximum was used up, what stayed
    with the customer and why, and the payment under every other reading."""

    recoveries: tuple[np.ndarray, ...]
    paid: Mapping[str, np.ndarray]
    used_up: Mapping[str, np.ndarray]
    kept: Mapping[tuple[str, str | None, str | None], np.ndarray]
    otherwise: Mapping[str, np.ndarray]
    readings: tuple[it.Reading, ...]


def extra_values(terms: it.Terms, years: int) -> int:
    """The values :func:`apply` holds beside the run's lines: a few vectors of the years for
    each policy and each reading."""
    return (YEARLY_VALUES + 3 * len(terms.readings())) * len(terms.policies) * years


def apply(terms: it.Terms, figures: Mapping[str, np.ndarray | float], counts: np.ndarray, losses: Sequence[Loss],
          check_time: Callable[[str], None]) -> Outcome:
    """Every year's losses through the policies. ``figures`` holds each term by its role, one
    value or one a year; ``counts`` the moments of each year. Where another reading pays less
    over all years than the counted one, it is counted in its place."""
    readings = terms.readings()
    while True:
        outcome = _through(terms, readings, figures, counts, losses, check_time)
        least = sim._fsum(sum(outcome.paid.values()))
        less = [(total, index) for index, reading in enumerate(readings[1:], start=1)
                if (total := sim._fsum(outcome.otherwise[reading.name])) < least * (1.0 - AGREEMENT)]
        if not less:
            return outcome
        readings = terms.readings(readings[min(less)[1]].turned)


def _through(terms: it.Terms, readings: tuple[it.Reading, ...], figures: Mapping, counts: np.ndarray,
             losses: Sequence[Loss], check_time: Callable[[str], None]) -> Outcome:
    years = counts.size
    starts = np.cumsum(counts) - counts
    recoveries = tuple(np.zeros(loss.gross.size, dtype=np.float64) for loss in losses)
    paid = {policy.key: np.zeros(years) for policy in terms.policies}
    kept: dict = {}
    otherwise = {reading.name: np.zeros(years) for reading in readings[1:]}
    left = [{role: np.array(np.broadcast_to(value, (years,)), dtype=np.float64)
             for role, value in it.fresh(terms, figures).items()} for _ in readings]
    active, moment = np.flatnonzero(counts), 0
    while active.size:
        at = starts[active] + moment
        here = {role: value if isinstance(value, float) else value[active] for role, value in figures.items()}
        for event, loss in enumerate(losses):
            costs = [it.Cost(family, amount[at], hours if hours is None or isinstance(hours, float) else hours[at])
                     for family, amount, hours in loss.costs]
            if not any(cost.amount.any() for cost in costs):
                continue
            for index, reading in enumerate(readings):
                held = {role: value[active] for role, value in left[index].items()}
                done = it.settle(Vector, reading, here, held, costs)
                for role, value in held.items():
                    left[index][role][active] = value
                total = np.zeros(active.size)
                for key, amount in done.paid.items():
                    total += amount
                    if index == 0:
                        paid[key][active] += amount
                if index:
                    otherwise[reading.name][active] += total
                    continue
                recoveries[event][at] = np.minimum(total, loss.gross[at])
                for why, amount in done.kept.items():
                    if why not in kept:
                        kept[why] = np.zeros(years)
                    kept[why][active] += amount
        moment += 1
        active = active[counts[active] > moment]
        check_time("insurance")
    used_up = {policy.key: left[0][role] <= 0.0 for policy in terms.policies
               if (role := f"{policy.key}:{it.YEARLY_LIMIT}") in left[0]}
    _adds_up(counts, losses, paid, kept)
    return Outcome(recoveries, paid, used_up, kept, otherwise, readings)


def _adds_up(counts: np.ndarray, losses: Sequence[Loss], paid: Mapping, kept: Mapping) -> None:
    """Every year's cost went to one place: what was paid and what was kept are its loss."""
    gross, placed = np.zeros(counts.size), np.zeros(counts.size)
    for loss in losses:
        gross += sim.compound_annual(counts, loss.gross)
    for amounts in (*paid.values(), *kept.values()):
        placed += amounts
    if (np.abs(placed - gross) > AGREEMENT * np.maximum(gross, 1.0)).any():
        raise sim.InvariantBroken("what the policies paid and what stayed with the customer are not the year's loss")


def record(terms: it.Terms, outcome: Outcome, *, gross: np.ndarray, severe, counted: Mapping, summarise: Callable,
           uncovered: Mapping[str, list[str]], infinite: list[str], yearly: bool) -> dict:
    """What the report shows of the policies: what each paid on average and in a bad year, how
    often its yearly maximum was used up, what stayed with the customer and why, and, for
    each open question, the figure on both sides. A bad year is one of the worst by the loss
    BEFORE insurance. An average is ``None`` where a figure behind the loss has no mean."""
    worst = math.ceil(Fraction(gross.size) * (1 - Fraction(severe) / 100))
    bad = np.argsort(gross, kind="stable")[gross.size - worst:]

    def ways(amounts: np.ndarray) -> dict:
        if infinite:
            return {"on_average": None, "in_a_bad_year": None}
        return {"on_average": dist.float_text(sim._fsum(amounts) / amounts.size),
                "in_a_bad_year": dist.float_text(sim._fsum(amounts[bad]) / worst)}

    def share(flags: np.ndarray) -> str:
        return dist.float_text(float(np.count_nonzero(flags)) / flags.size)

    policies = []
    for policy in terms.policies:
        used = outcome.used_up.get(policy.key)
        policies.append({
            "key": policy.key, "above": policy.above, "covers": sorted(policy.covers), "paid": ways(outcome.paid[policy.key]),
            "yearly_maximum_used_up": None if used is None else {"share_of_years": share(used),
                                                                 "share_of_bad_years": share(used[bad])},
            "not_stated": policy.not_stated,
        })
    kept = [{"why": why, "words": it.WHY[why], "policy": policy, "kind": family,
             "components": uncovered.get(family, []) if family is not None else [], **ways(amounts)}
            for (why, policy, family), amounts in outcome.kept.items() if amounts.any()]
    kept.sort(key=lambda one: (list(it.WHY).index(one["why"]), one["policy"] or "", one["kind"] or ""))
    questions = []
    for name, amounts in outcome.otherwise.items():
        block = summarise(np.maximum(gross - amounts, 0.0))
        policy, _, asked = name.partition(":")
        questions.append({
            "question": asked or name, "policy": policy if asked else None, "words": _asked(outcome.readings, name),
            "counted_figures": {key: counted[key] for key in FIGURES}, "otherwise_figures": {key: block[key] for key in FIGURES},
            "difference": {key: None if counted[key] is None or block[key] is None
                           else decimal_text(Decimal(counted[key]) - Decimal(block[key])) for key in FIGURES},
        })
    return {
        "schema": it.SCHEMA, "version": it.VERSION, "digest": terms.digest, "statement": it.BY_THE_TERMS,
        "year": YEAR if yearly else ONE_LOSS, "bad_years": {"severe_percentile": str(severe), "years": worst, "of": gross.size,
                                                             "by": "the loss before insurance"},
        "policies": policies, "kept": kept, "open_questions": questions, "averages_undefined": infinite or None,
    }


FIGURES = ("mean", "p50", "p90", "severe_plausible")
YEAR = "each simulated year is one policy year; its losses are taken in the order of their time"
ONE_LOSS = "no frequency: each draw is taken as a policy year that holds one loss of each event"


def _asked(readings: tuple[it.Reading, ...], name: str) -> dict:
    """An open question in words: what the figure counts, and what the other side is."""
    if name == it.ALL_OTHER:
        return {"counted": "every open question on the side that keeps more with you", "otherwise": "every one on the other side"}
    key, _, asked = name.partition(":")
    held = {reading.name: reading.policies[key] for reading in readings if reading.name in (it.COUNTED, name)}
    if asked == it.ORDER:
        said = {which: "the order " + ", then ".join(step.replace("_", " ") for step in applied.order)
                for which, applied in held.items()}
    elif asked == it.DEFENCE:
        said = {which: "defence cost is paid beside the limits" if applied.outside else "defence cost uses up the limits"
                for which, applied in held.items()}
    else:
        kinds = ", ".join(sorted(held[name].policy.unclear))
        said = {which: f"the unclear exclusion holds: {kinds} not covered" if applied.unclear
                else f"the unclear exclusion does not hold: {kinds} covered" for which, applied in held.items()}
    return {"counted": said[it.COUNTED], "otherwise": said[name]}


__all__ = ["Loss", "Outcome", "Vector", "apply", "extra_values", "record"]
