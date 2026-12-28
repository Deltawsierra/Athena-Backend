"""What new evidence says about a figure in force (``mythos.economics.learning/v1``;
``docs/economics/spec-v1.md``, section 57).

Two kinds of figure are held against what was counted since:

- **How often** (:func:`often`), a rate a year. The figure as stated is read as a Gamma; so many
  incidents in so many days are a Poisson count of it; both together are the Gamma with the
  count added to its shape and the time added to its years (gamma-Poisson).
- **How many get through** (:func:`through`), a share. The figure as stated is read as a Beta;
  so many of so many tries are a binomial count of it; both together are the Beta with each
  added (beta-binomial).

**The weight of the statement** comes from the range the person gave and from nothing else: the
Gamma (or the Beta) has the stated base as its mean and holds nine tenths of itself between the
stated low and high. It then weighs as much as so many years of watching (or so many tries),
which is said in those words. A narrow range is a claim to know much, and weighs accordingly. A
figure stated as one exact number claims to be certain: no evidence could move it, so nothing is
put together and the answer says why.

**A contradiction** is read from the statement's own forecast: how likely it held a count this
low, or this high, before the count was made. Below :data:`UNLIKELY` on either side it is a
strong one, and is said first. **Little evidence** is said as well: where none was counted, how
often none would have been seen even if the figure is right.

The evidence alone is drawn as section 41 draws a count: Gamma(count + 1, time), and
Beta(1 + yes, 1 + no). Every low and high is the 5th and the 95th percentile.

Pure: no Django, no database, no clock, no random draw. Which records count, and that none
counts twice, is :mod:`assurance.economics.learning`'s.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Context, Decimal
from types import MappingProxyType

from . import distributions as dist
from .money import decimal_text

SCHEMA = "mythos.economics.learning/v1"
LOW, HIGH = 0.05, 0.95
WITHIN = HIGH - LOW
#: A count the statement held less likely than this, on its side, contradicts it strongly.
UNLIKELY = 0.025
#: Tries past which the forecast of a share is read from the share alone: the count's own
#: chance is then far smaller than the statement's width.
MOST_TRIES_SUMMED = 20_000
MOST_YEARS = Decimal(1000)
#: The vaguest a statement is read as: its shape is never below this.
LEAST_SHAPE, MOST_SHAPE = 0.5, 1e7
CERTAIN = (
    "it is stated as one exact number, which claims to be certain: no evidence could move it. State it as a range, and "
    "the two can be put together"
)
NEVER = "it is stated as nought: a figure that says never cannot be put together with a count. State it as a range above nought"

REFUSALS: Mapping[str, str] = MappingProxyType({
    "learning_figure_unknown": "this scenario version has no such figure that evidence could speak of",
    "learning_not_in_force": "a newer version has taken this one's place: evidence is held against the figure in force",
    "learning_window": "the days watched go from a first day to a later one, and end today at the latest",
    "learning_no_evidence": "nothing new is counted, so there is nothing to take",
    "learning_nothing_together": "the figure and the evidence cannot be put together, so there is no figure to take: state it anew",
    "learning_differs": "the digest sent is not this proposal's: what would be decided is not what was read",
    "learning_ended": "the scenario could not be read, so nothing was worked out",
})


class LearningRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


@dataclass(frozen=True)
class Weight:
    """A statement as two numbers. How often: ``first`` incidents in ``second`` years. How many
    get through: ``first`` that did and ``second`` that did not."""

    first: float
    second: float


def rounded(value: float) -> Decimal:
    """Four significant digits: more than any count here can tell apart."""
    return Context(prec=4, rounding=ROUND_HALF_EVEN).create_decimal_from_float(value)


def said(value: float) -> str:
    return decimal_text(rounded(value))


def _fit(mass: Callable[[float], float], least: float) -> float:
    """The largest shape whose mass within the stated range is nine tenths: from the narrowest
    down, so that a range open at nought is read by its high end. Never below ``least``."""
    steps = [least * (MOST_SHAPE / least) ** (i / 60) for i in range(61)]
    above = steps[-1]
    for below in reversed(steps[:-1]):
        if mass(below) < WITHIN:
            break
        above = below
    else:
        return least
    for _ in range(80):
        middle = math.sqrt(below * above)
        below, above = (middle, above) if mass(middle) < WITHIN else (below, middle)
    return above


def rate_weight(low: Decimal, base: Decimal, high: Decimal) -> Weight | None:
    """The Gamma of a stated yearly rate; ``None`` where it is one exact number, or nought."""
    if low == high or base <= 0:
        return None
    mean, at, to = float(base), float(low), float(high)

    def mass(shape: float) -> float:
        held = dist.Gamma(shape, mean / shape)
        return held.cdf(to) - (held.cdf(at) if at > 0 else 0.0)

    shape = _fit(mass, LEAST_SHAPE)
    return Weight(shape, shape / mean)


def share_weight(low: Decimal, base: Decimal, high: Decimal) -> Weight | None:
    """The Beta of a stated share; ``None`` where it is one exact number, or its base an end."""
    if low == high or not 0 < base < 1:
        return None
    mean, at, to = float(base), float(low), float(high)

    def mass(size: float) -> float:
        held = dist.BetaBinomialRate(mean * size, (1 - mean) * size)
        return (held.cdf(to) if to < 1 else 1.0) - (held.cdf(at) if at > 0 else 0.0)

    size = _fit(mass, LEAST_SHAPE)
    return Weight(mean * size, (1 - mean) * size)


def _ends(held: dist.Distribution, base: float) -> dict:
    return {"low": said(held.ppf(LOW)), "base": said(base), "high": said(held.ppf(HIGH))}


def rate_ends(weight: Weight) -> dict:
    return _ends(dist.Gamma(weight.first, 1 / weight.second), weight.first / weight.second)


def share_ends(weight: Weight) -> dict:
    return _ends(dist.BetaBinomialRate(weight.first, weight.second), weight.first / (weight.first + weight.second))


def long(years: float) -> str:
    """A time in the words a person uses for it."""
    if years >= 1:
        text = f"{years:.0f}" if years >= 10 else f"{years:.1f}".removesuffix(".0")
        return f"{text} {'year' if text == '1' else 'years'}"
    months = years * 12
    if months >= 1:
        return f"{months:.0f} {'month' if round(months) == 1 else 'months'}"
    days = max(1, round(years * 365))
    return f"{days} {'day' if days == 1 else 'days'}"


def _in_100(chance: float) -> str:
    if chance < 0.01:
        return "less than 1 time in 100"
    times = min(99, round(chance * 100))
    return f"about {times} {'time' if times == 1 else 'times'} in 100"


def _about(value: float) -> str:
    return f"{value:.0f}" if value >= 10 else f"{value:.1f}".removesuffix(".0")


def _against(few: float, many: float) -> tuple[str | None, float]:
    """On which side the count lies where the statement hardly held it possible."""
    if few < UNLIKELY and few <= many:
        return "lower", few
    if many < UNLIKELY:
        return "higher", many
    return None, min(few, many)


def often(weight: Weight | None, count: int, days: Decimal) -> dict:
    """``count`` incidents in ``days`` watched, held against a rate of ``weight``."""
    years = float(days / 365)
    alone = {**rate_ends(Weight(count + 1, years)), "count": count, "days": decimal_text(days), "watched": long(years),
             "seen_a_year": said(count / years)}
    alone["says"] = (f"{count} in {long(years)}. So small a count allows anything from {alone['low']} to {alone['high']} a year (9 times in 10); "
                     "the base is only the middle of that, no measurement." if count < 5 else
                     f"{count} in {long(years)}: from {alone['low']} to {alone['high']} a year (9 times in 10).")
    if weight is None:
        return {"alone": alone, "together": None, "weight": None, "contradiction": None, "little": None}
    forecast = dist.NegativeBinomial(weight.first, weight.second / (weight.second + years))
    few = forecast.cdf(count)
    many = 1.0 if count == 0 else 1.0 - forecast.cdf(count - 1)
    side, chance = _against(few, many)
    both = Weight(weight.first + count, weight.second + years)
    counts_like = long(weight.second)
    result = {
        "alone": alone,
        "together": {**rate_ends(both), "distribution": _yearly(both)},
        "weight": {
            "years": said(weight.second), "incidents": said(weight.first),
            "share_of_the_statement": said(weight.second / both.second),
            "says": f"Your estimate counts like {counts_like} of watching in which about {_about(weight.first)} came. "
                    f"The evidence counts as the {long(years)} it is.",
        },
        "contradiction": None, "little": None,
    }
    if side is not None:
        result["contradiction"] = {
            "side": side, "chance": said(max(chance, 1e-6)),
            "says": f"Your figure and the evidence contradict each other. If the figure were right, {count} or "
                    f"{'fewer' if side == 'lower' else 'more'} in {long(years)} would be seen {_in_100(chance)}. Look first at whether "
                    "the figure is of the same thing that was counted.",
        }
    elif count == 0:
        result["little"] = (
            f"No incident in {long(years)} says little: even if your figure is right, {_in_100(few)} none is seen in such a time."
            if few > 0.2 else
            f"No incident in {long(years)}: if your figure is right, that is seen {_in_100(few)}.")
    elif years < weight.second / 4:
        result["little"] = f"{long(years).capitalize()} of watching is short beside what your estimate counts as, so it moves the figure little."
    return result


def _yearly(weight: Weight) -> dict:
    """The count of a year whose rate is that Gamma, as a frequency states it."""
    return {"id": "negative_binomial", "version": 1, "params": {
        "size": _long(weight.first), "probability": _long(weight.second / (weight.second + 1))}}


def _long(value: float) -> str:
    """Twelve digits: a parameter the run computes with, where a short one would move the mean."""
    return decimal_text(Context(prec=12, rounding=ROUND_HALF_EVEN).create_decimal_from_float(value))


def _log_beta(a: float, b: float) -> float:
    return math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)


def _fewer_or_as_many(weight: Weight, yes: int, tries: int) -> float:
    """The chance the statement gave to at most ``yes`` of ``tries``."""
    if yes >= tries:
        return 1.0
    if yes < 0:
        return 0.0
    if tries > MOST_TRIES_SUMMED:
        return dist.BetaBinomialRate(weight.first, weight.second).cdf((yes + 0.5) / tries)
    whole = _log_beta(weight.first, weight.second)
    return min(1.0, math.fsum(
        math.exp(math.lgamma(tries + 1) - math.lgamma(k + 1) - math.lgamma(tries - k + 1)
                 + _log_beta(k + weight.first, tries - k + weight.second) - whole)
        for k in range(yes + 1)))


def through(weight: Weight | None, yes: int, tries: int) -> dict:
    """``yes`` of ``tries`` that got through, held against a share of ``weight``."""
    alone = {**share_ends(Weight(1 + yes, 1 + tries - yes)), "count": yes, "of": tries, "seen": said(yes / tries)}
    if weight is None:
        return {"alone": alone, "together": None, "weight": None, "contradiction": None, "little": None}
    side, chance = _against(_fewer_or_as_many(weight, yes, tries), 1.0 - _fewer_or_as_many(weight, yes - 1, tries))
    both, size = Weight(weight.first + yes, weight.second + tries - yes), weight.first + weight.second
    result = {
        "alone": alone,
        "together": {**share_ends(both), "distribution": {
            "id": "beta_binomial_rate", "version": 1,
            "params": {"alpha": _long(both.first), "beta": _long(both.second)}}},
        "weight": {
            "tries": said(size), "got_through": said(weight.first), "share_of_the_statement": said(size / (size + tries)),
            "says": f"Your estimate counts like {_about(size)} tries of which about {_about(weight.first)} got through. "
                    f"The evidence counts as the {tries} it is.",
        },
        "contradiction": None, "little": None,
    }
    if side is not None:
        result["contradiction"] = {
            "side": side, "chance": said(max(chance, 1e-6)),
            "says": f"Your figure and the evidence contradict each other. If the figure were right, {yes} or "
                    f"{'fewer' if side == 'lower' else 'more'} of {tries} would get through {_in_100(chance)}. Look first at whether the "
                    "figure is of the same thing that was tried.",
        }
    elif tries < size / 4:
        result["little"] = f"{tries} tries are few beside what your estimate counts as, so they move the figure little."
    return result


__all__ = [
    "CERTAIN", "NEVER", "REFUSALS", "SCHEMA", "UNLIKELY", "LearningRefused", "Weight", "long", "often", "rate_ends",
    "rate_weight", "said", "share_ends", "share_weight", "through",
]
