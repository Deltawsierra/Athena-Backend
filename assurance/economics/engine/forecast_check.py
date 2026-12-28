"""The arithmetic of a forecast held against what happened, on exact decimals.

A forecast keeps how its simulated periods are spread, as :func:`.tail_shapes.years` writes it:
``[loss, periods above it, periods at or above it]`` from the worst down, of ``n`` periods.

- :func:`mark`: the smallest kept loss that at most ``1 - level`` of the periods pass, and how
  many of them pass it. That count is the forecast's own statement and is used as it is: where
  most periods cost nothing the 50 percent mark is nought, and fewer than half pass it.
- :func:`beyond`: the fewest and the most simulated periods that cost more than an amount.
- :func:`quantile_score`: the proper score of a set of marks (Gneiting and Raftery, 2007,
  section 6). For a mark ``q`` at level ``a`` and a real loss ``y`` it is ``a * (y - q)`` where
  the loss passed the mark and ``(1 - a) * (q - y)`` where it did not. A forecaster who states
  the marks they believe in has the lowest score to expect, so nobody gains by shading one.
- :func:`exact_interval`: the exact binomial interval (Clopper and Pearson, 1934).

A real loss known only as a range gives a least and a most, never a middle. It knows nothing of
rows, people or customers, and says of no forecast that it is right.
"""

from __future__ import annotations

from collections.abc import Sequence
from decimal import Decimal, localcontext

#: The marks a forecast is held against, each the share of periods said to stay at or below it.
LEVELS = (Decimal("0.5"), Decimal("0.8"), Decimal("0.9"), Decimal("0.95"))
CONFIDENCE = Decimal("0.95")
_STEPS = 60


def mark(spread: Sequence, n: int, level: Decimal) -> tuple[Decimal, int]:
    """The mark at ``level`` and how many of the ``n`` simulated periods cost more than it."""
    allowed = (1 - level) * n
    loss, above, _ = [kept for kept in spread if kept[1] <= allowed][-1]
    return Decimal(loss), above


def beyond(spread: Sequence, n: int, amount: Decimal) -> tuple[int, int]:
    """The fewest and the most simulated periods that cost more than ``amount``."""
    least, most = 0, n
    for loss, above, at_or_above in spread:
        if Decimal(loss) == amount:
            return above, above
        if Decimal(loss) > amount:
            least = max(least, at_or_above)
        else:
            most = min(most, above)
    return least, most


def _at(level: Decimal, stated: Decimal, happened: Decimal) -> Decimal:
    return level * (happened - stated) if happened >= stated else (1 - level) * (stated - happened)


def quantile_score(marks: Sequence[tuple[Decimal, Decimal]], low: Decimal, high: Decimal) -> tuple[Decimal, Decimal]:
    """The least and the most the average score of ``marks`` (level and stated amount) can be
    for a real loss between ``low`` and ``high``: one number where the two are the same."""
    least = most = Decimal(0)
    for level, stated in marks:
        ends = [_at(level, stated, low), _at(level, stated, high)]
        least += Decimal(0) if low <= stated <= high else min(ends)
        most += max(ends)
    return least / len(marks), most / len(marks)


def _at_most(k: int, n: int, p: Decimal) -> Decimal:
    """The chance of ``k`` or fewer of ``n`` at a chance of ``p`` each, 0 < p < 1."""
    term = total = (1 - p) ** n
    for i in range(k):
        term = term * (n - i) / (i + 1) * p / (1 - p)
        total += term
    return total


def _root(chance, wanted: Decimal) -> Decimal:
    """Where ``chance``, which falls as p grows, is ``wanted``."""
    low, high = Decimal(0), Decimal(1)
    for _ in range(_STEPS):
        middle = (low + high) / 2
        low, high = (middle, high) if chance(middle) > wanted else (low, middle)
    return (low + high) / 2


def exact_interval(k: int, n: int) -> tuple[Decimal, Decimal]:
    """The exact binomial interval at :data:`CONFIDENCE` for ``k`` of ``n``."""
    if not 0 <= k <= n or n < 1:
        raise ValueError("k of n, n at least one")
    tail = (1 - CONFIDENCE) / 2
    with localcontext() as context:
        context.prec = 40
        lower = Decimal(0) if k == 0 else _root(lambda p: _at_most(k - 1, n, p), 1 - tail)
        upper = Decimal(1) if k == n else _root(lambda p: _at_most(k, n, p), tail)
    return lower, upper


__all__ = ["CONFIDENCE", "LEVELS", "beyond", "exact_interval", "mark", "quantile_score"]
