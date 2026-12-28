"""A range read off amounts that others lost, and an old amount in the money of a later month
(``docs/economics/spec-v1.md``, sections 61 and 62).

:func:`range_of` takes one amount for each case and gives the least, the middle and the most. It
draws no curve through them and corrects nothing. What it can say of the next case is exact and
needs no assumption about the shape: of ``n`` cases like each other, the next one lies between the
``r``-th from below and the ``r``-th from above ``n + 1 - 2r`` times in ``n + 1``. ``r`` is one until
nineteen cases, and then the largest that still holds nine tenths. Under :data:`ENOUGH` cases there
is no range.

It speaks of cases that were published with a confirmed amount, and of no others. How likely a small
loss is to be published is not known here, so nothing is taken off for it: it is said.

:func:`in_money_of` multiplies an amount by a published price index: its newest month over the month,
or the year, the amount is of. An amount without a year is never adjusted, and neither is one the
index does not reach.

:func:`shape_of` is the one assumption about a shape, and it is only for a run, which has to draw
from something: the lognormal whose middle is the middle of the range and whose spread puts as much
between the two ends as the count of cases says. Unlike a curve that ends at the most seen, it leaves
room for a case worse than any published. It is named as an assumption wherever it is shown.

Pure: no Django, no database, no clock, no randomness.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal, localcontext
from math import log
from statistics import NormalDist

METHOD = "mythos.economics.starting-values/v1"
#: From this many confirmed amounts on there is a range.
ENOUGH = 10
#: An amount this many months newer than the index's last month still counts as today's money.
LAG_MONTHS = 3
DIGITS = 40


def range_of(cases: Sequence[tuple[Decimal, Decimal]]) -> dict | None:
    """The range of ``cases``, each the least and the most its amount can be, or ``None`` where
    there are too few. ``holds`` says how often the next such case would lie in it."""
    n = len(cases)
    if n < ENOUGH:
        return None
    rank = max(1, (n + 1) // 20)
    with localcontext(prec=DIGITS):
        middles = sorted((low + high) / 2 for low, high in cases)
        base = middles[n // 2] if n % 2 else (middles[n // 2 - 1] + middles[n // 2]) / 2
    return {
        "low": sorted(low for low, _ in cases)[rank - 1],
        "base": base,
        "high": sorted(high for _, high in cases)[-rank],
        "rank": rank,
        "holds": {"times": n + 1 - 2 * rank, "of": n + 1},
    }


def shape_of(
    low: Decimal, base: Decimal, high: Decimal, times: int, of: int
) -> dict | None:
    """The distribution a run draws the range from, or ``None`` where the lognormal does not hold it:
    an end at nought, or a middle that lies at an end."""
    if not 0 < low < base < high:
        return None
    normal = NormalDist()
    sigma = log(high / low) / (2 * normal.inv_cdf((1 + times / of) / 2))
    between = normal.cdf(log(high / base) / sigma) - normal.cdf(log(low / base) / sigma)
    if between < 0.505:
        return None
    return {
        "id": "lognormal",
        "version": 1,
        "params": {"mu": f"{log(base):.10f}", "sigma": f"{sigma:.10f}"},
    }


def _months(period: str) -> int:
    return int(period[:4]) * 12 + int(period[5:7]) - 1


def newest_period(values: Mapping[str, str]) -> str | None:
    return max((period for period in values if len(period) == 7), default=None) or max(
        values, default=None
    )


def _of(values: Mapping[str, str], period: str) -> Decimal | None:
    """The index for a month; or for a year, as published, else the mean of its months: all twelve,
    or for the last year of the index those there are."""
    if period in values:
        return Decimal(values[period])
    if len(period) == 7:
        return None
    months = [
        Decimal(value)
        for name, value in values.items()
        if name.startswith(f"{period}-")
    ]
    if len(months) == 12 or (months and newest_period(values)[:4] == period):
        with localcontext(prec=DIGITS):
            return sum(months) / len(months)
    return None


def in_money_of(amount: Decimal, period: str | None, values: Mapping[str, str]) -> dict:
    """``amount`` of ``period`` (``YYYY`` or ``YYYY-MM``) in the money of the index's newest month:
    ``today`` with both index values, or ``today`` ``None`` and ``because``."""
    last = newest_period(values)
    if period is None:
        return {
            "today": None,
            "because": "when the amount is of is not known, so it is not adjusted",
        }
    if last is None:
        return {"today": None, "because": "the index holds no value"}
    if (
        len(period) == 7
        and len(last) == 7
        and 0 < _months(period) - _months(last) <= LAG_MONTHS
    ):
        return {
            "today": amount,
            "from": period,
            "to": last,
            "from_value": values[last],
            "to_value": values[last],
            "because": "the amount is newer than the index's newest month, so it stands as it was stated",
        }
    first = _of(values, period)
    if first is None:
        return {
            "today": None,
            "because": f"the index holds no value for {period}, so it is not adjusted",
        }
    with localcontext(prec=DIGITS):
        today = amount * Decimal(values[last]) / first
    return {
        "today": today,
        "from": period,
        "to": last,
        "from_value": format(first.normalize(), "f"),
        "to_value": values[last],
        "because": None,
    }


__all__ = [
    "ENOUGH",
    "LAG_MONTHS",
    "METHOD",
    "in_money_of",
    "newest_period",
    "range_of",
    "shape_of",
]
