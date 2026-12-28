"""What it is worth to know one figure before deciding (``docs/economics/spec-v1.md``, section 56):
the partial expected value of perfect information, by a regression on the run's own draws.

The method is Strong, Oakley and Brennan's (Medical Decision Making 34(3), 2014, 311 to 326): each
simulated year holds a drawn value of the figure and what each choice came to in that year. What a
choice comes to ON AVERAGE, given the figure, is the regression of the second on the first; the
year's own chance is the noise around it, which the regression averages out before the best choice
is taken. So one run is enough, and no run within a run is made.

:func:`worth` takes the figure's draws and, for every other choice, how much better it did than
today's choice in each year. It gives:

- ``value``: how much better one decides on average with the figure known. A figure that never
  changes the choice is worth nothing, however much the loss moves with it;
- ``chance``: how likely knowing it changes the choice, and ``when_wrong``: how much today's
  choice then costs, on average over those cases;
- ``error``: the standard error of ``value``, from the regression's coefficients drawn again
  :data:`AGAIN` times. The paper draws them from their normal distribution; here each draw
  weighs the residuals of :data:`BLOCKS` blocks of years, because the losses of a bad year spread
  more than those of a good one;
- ``noise``: the most a figure with nothing to say reached. The draws are shuffled
  :data:`SHUFFLES` times, which breaks every link with the loss and leaves the rest as it is. A
  value that does not pass every one of them, or not twice its own error, cannot be told from
  nothing (``told`` is false).

The regression is on the figure itself and a natural cubic spline of its rank (:data:`KNOTS`); a
figure that takes at most :data:`FEW_VALUES` values has the average at each. Pure numpy: no Django,
no I/O, no clock; every draw is from the generator handed in.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from itertools import pairwise

import numpy as np

METHOD = "partial expected value of perfect information, regression on the run's draws (Strong, Oakley and Brennan 2014)"
KNOTS = (0.05, 0.275, 0.5, 0.725, 0.95)
FEW_VALUES = 8
BLOCKS = 50
AGAIN = 200
SHUFFLES = 199
#: The error and the shuffles are read at this many evenly ranked years.
GRID = 512


@dataclass(frozen=True)
class Worth:
    value: float
    error: float
    noise: float
    chance: float
    when_wrong: float | None
    #: By other choice, how likely it is the best one once the figure is known.
    turns_to: tuple[float, ...]

    @property
    def told(self) -> bool:
        return self.value > max(self.noise, 2.0 * self.error)


def _spline(u: np.ndarray) -> list[np.ndarray]:
    """The curved terms of a natural cubic spline: straight below the first and past the last knot."""
    last, before = KNOTS[-1], KNOTS[-2]

    def over(knot: float) -> np.ndarray:
        return np.maximum(u - knot, 0.0) ** 3

    return [over(k) - over(before) * (last - k) / (last - before) + over(last) * (before - k) / (last - before)
            for k in KNOTS[:-2]]


def _basis(x: np.ndarray) -> np.ndarray | None:
    """Orthonormal columns that span the regression, or ``None`` for a figure that never moves."""
    values, at, counts = np.unique(x, return_inverse=True, return_counts=True)
    if values.size < 2:
        return None
    if values.size <= FEW_VALUES:
        columns = [(at == i).astype(np.float64) for i in range(values.size)]
    else:
        ends = np.cumsum(counts)
        rank = ((ends - (counts + 1) / 2 + 0.5) / x.size)[at]
        spread = float(x.std())
        plain = [] if not np.isfinite(spread) or spread == 0.0 else [(x - x.mean()) / spread]
        columns = [np.ones(x.size), rank, *plain, *_spline(rank)]
    table = np.column_stack(columns)
    table = table / np.sqrt((table * table).sum(axis=0))
    left, sizes, _ = np.linalg.svd(table, full_matrices=False)
    return left[:, sizes > sizes[0] * 1e-9]


def _gain(fitted: np.ndarray) -> np.ndarray:
    """The average of the best choice's gain, less the gain of the best choice on average: over
    the years along the last axis but one, the choices along the last."""
    best = np.maximum(fitted.max(axis=-1), 0.0).mean(axis=-1)
    return best - np.maximum(fitted.mean(axis=-2).max(axis=-1), 0.0)


def worth(x: np.ndarray, gains: np.ndarray, *, random: np.random.Generator,
          check_time: Callable[[str], None] = lambda stage: None) -> Worth | None:
    """What knowing ``x`` is worth. ``gains``: one row a year, one column for each OTHER choice,
    how much better it did than today's (today's is the best on average, so no column's mean is
    above zero by more than the sum's own rounding). ``None`` where the figure never moves."""
    x, gains = np.asarray(x, dtype=np.float64), np.asarray(gains, dtype=np.float64)
    if gains.ndim != 2 or x.shape != (gains.shape[0],) or gains.shape[1] < 1 or x.size < 10 * BLOCKS:
        raise ValueError("one value of the figure and one row of gains for each simulated year")
    q = _basis(x)
    if q is None:
        return None
    n = x.size
    held = q.T @ gains
    fitted = q @ held
    value = max(0.0, float(_gain(fitted)))
    best = np.where(fitted.max(axis=1) > 0.0, fitted.argmax(axis=1), -1)
    chance = float((best >= 0).mean())
    check_time("the value of a figure")

    # Years at evenly spread ranks of the figure stand for all of them from here on.
    order = np.argsort(x, kind="stable")
    seen = q[order[((np.arange(min(GRID, n)) + 0.5) * n / min(GRID, n)).astype(np.int64)]]
    left = gains - fitted
    edges = np.linspace(0, n, BLOCKS + 1).astype(np.int64)
    moved = np.stack([q[a:b].T @ left[a:b] for a, b in pairwise(edges)])
    weights = random.standard_normal((AGAIN, BLOCKS))
    drawn = held + np.einsum("rb,bkm->rkm", weights, moved)
    error = float(_gain(np.einsum("gk,rkm->rgm", seen, drawn)).std(ddof=1))

    noise = 0.0
    for at in range(SHUFFLES):
        shuffled = q[random.permutation(n)].T @ gains
        noise = max(noise, float(_gain(seen @ shuffled)))
        if at % 20 == 0:
            check_time("the noise of a figure")
    return Worth(value, error, noise, chance, value / chance if chance else None,
                 tuple(float((best == j).mean()) for j in range(gains.shape[1])))


__all__ = ["AGAIN", "BLOCKS", "GRID", "KNOTS", "METHOD", "SHUFFLES", "Worth", "worth"]
