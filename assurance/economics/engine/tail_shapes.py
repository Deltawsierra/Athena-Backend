"""How far a run's bad-year figure rests on the shape of the tail, and how its simulated
years are spread, made on the run's own draws.

A customer states three values of an amount: a low, a middle and a high. They do not state a
curve. Which curve is laid through the three is this service's choice, and the bad-year figure
rests on it. So the figure is made twice more, with one LIGHTER and one HEAVIER shape, both
reading the three values exactly as the run read them. The two shapes, and why these:

- **An expert's range** (the default, and a range stated as ``pert`` or ``triangular``): the
  run reads low as the least, middle as the most likely and high as the greatest value. The
  curve between them has one dial, the weight on the most likely value (4 in the run's PERT; a
  triangle spreads as a weight of 3 does). Lighter is twice the weight, heavier is half of it.
  The least, the most likely and the greatest value stay where they are.
- **A cost stated with a distribution without an upper end** (lognormal, gamma, generalized
  Pareto, spliced): the run reads high as a value that some losses pass. Every draw up to high
  stays the run's own draw, and so do the shares below low, below the middle and above high.
  Only what lies beyond high changes: it becomes a generalized Pareto tail with today's median
  excess over high, and a tail index a quarter lower (lighter) or a quarter higher (heavier)
  than today's own index there, read from today's median and upper-quarter excess (Pickands).
  The largest draw stays in the year it was in.

Not changed, and named as kept: a known single value, a share between nought and one stated
with its own distribution, a count, how often it happens, and a remediation option's effect.
Same seed, same draws of how often, same number of years. The figure of the run is never replaced.

Like :mod:`.charts`, the inputs are loaded again and refused unless they and the draws give the
run's digests. Every number that leaves is a decimal string. It imports numpy, so it is imported
only when called.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass, replace
from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType

import numpy as np

from . import distributions as dist
from . import scenario_simulation as ss
from . import simulation as sim
from .charts import ChartsRefused
from .money import decimal_text

SCHEMA = "mythos.economics.tail-reading/v1"
VERSION = 1
LIGHTER, HEAVIER = "lighter", "heavier"
#: The factor on the weight of the most likely value, for each shape.
WEIGHT_FACTOR = MappingProxyType({LIGHTER: 2.0, HEAVIER: 0.5})
#: The weight a triangle is read as: a symmetric PERT of weight 3 has its variance.
TRIANGLE_WEIGHT = 3.0
#: The step on the tail index, for each shape.
INDEX_STEP = MappingProxyType({LIGHTER: -0.25, HEAVIER: 0.25})
#: A tail holding less of the losses than this is no tail the draws could reach.
LEAST_SHARE_BEYOND = 1e-6
LEAST_INDEX, MOST_INDEX = -0.95, 2.0
#: The worst years kept one by one; past them each kept rank is half a percent further on.
RANKS_KEPT = 1000
RANK_STEP = 1.005
LINES = (ss.GROSS_CASH, ss.RETAINED_CASH)


@dataclass(frozen=True)
class _Retailed:
    """Today's distribution with only what lies beyond ``threshold`` drawn anew."""

    today: dist.Distribution
    tail: dist.GeneralizedPareto

    def sample(self, rng, n: int) -> np.ndarray:
        drawn = np.array(self.today.sample(rng, n), dtype=np.float64)
        beyond = np.flatnonzero(drawn > self.tail.threshold)
        if beyond.size:
            fresh = np.sort(self.tail.sample(rng, int(beyond.size)), kind="stable")
            drawn[beyond[np.argsort(drawn[beyond], kind="stable")]] = fresh
        return drawn


def _tail(today: dist.Distribution, high: float, step: float) -> dist.GeneralizedPareto | None:
    """The tail beyond ``high`` with today's median excess and an index ``step`` away from
    today's, or ``None`` where today's distribution holds nothing beyond it."""
    share = 1.0 - today.cdf(high)
    if share < LEAST_SHARE_BEYOND:
        return None
    middle = today.ppf(1.0 - share / 2.0) - high
    upper = today.ppf(1.0 - share / 4.0) - high
    if not (math.isfinite(upper) and 0.0 < middle < upper):
        return None
    index = min(MOST_INDEX, max(LEAST_INDEX, math.log2(upper / middle - 1.0) + step))
    if abs(index) < 1e-9:
        return dist.GeneralizedPareto(0.0, middle / math.log(2.0), high)
    return dist.GeneralizedPareto(index, middle * index / (2.0**index - 1.0), high)


def _reshaped(r: ss.Resolved, which: str, kept: dict[str, str], changed: set[str]) -> ss.Resolved:
    if r.contributors:
        return replace(r, contributors=tuple(_reshaped(c, which, kept, changed) for c in r.contributors))
    today = r.distribution
    if today is None:
        kept[r.name] = "one known value: it has no shape"
        return r
    if isinstance(today, (dist.Pert, dist.Triangular)):
        weight = today.shape if isinstance(today, dist.Pert) else TRIANGLE_WEIGHT
        other = dist.Pert(today.minimum, today.mode, today.maximum, source_type=today.source_type,
                          sparse=today.sparse, shape=weight * WEIGHT_FACTOR[which])
    elif type(today).KIND == dist.SEVERITY:
        tail = _tail(today, float(ss._amount(r.parameter.high)), INDEX_STEP[which])
        if tail is None:
            kept[r.name] = "its stated distribution reaches no further than the stated high value"
            return r
        other = _Retailed(today, tail)
    else:
        kept[r.name] = "a count or a share with its own stated distribution"
        return r
    changed.add(r.name)
    return replace(r, distribution=other)


def years(ordered: np.ndarray) -> list[list]:
    """How the simulated years are spread: ``[loss, years above it, years at or above it]``
    from the worst year down, the worst :data:`RANKS_KEPT` one by one."""
    n = int(ordered.size)
    ranks, rank = [], 1
    while rank < n:
        ranks.append(rank)
        rank = rank + 1 if rank < RANKS_KEPT else math.ceil(rank * RANK_STEP)
    ranks.append(n)
    values = np.unique(ordered[n - np.array(ranks)])[::-1]
    above = n - np.searchsorted(ordered, values, side="right")
    at = n - np.searchsorted(ordered, values, side="left")
    return [[dist.float_text(v), int(a), int(b)] for v, a, b in zip(values, above, at, strict=True)]


def reading(
    si: ss.ScenarioInput,
    *,
    seed: int,
    draws: int,
    severe_percentile,
    input_digest: str,
    outcomes_sha256: str,
    check_time: Callable[[str], None] | None = None,
) -> dict:
    """The run's years and its bad-year figure under the two other shapes, as one record of
    decimal strings; refused unless the inputs and the draws are the run's."""
    check_time = check_time or (lambda stage: None)
    severe = sim.check_severe_percentile(severe_percentile)
    level = Fraction(severe) / 100
    if ss.digest_of(ss.canonical_inputs(si, severe_percentile=severe)) != input_digest:
        raise ChartsRefused("inputs_changed", "another input digest")
    p = ss.plan(si)
    if not p.annual:
        ss._check_budget(p, draws, None)
    annual = p.annual
    # What says how often an event comes keeps its shape: only how much it costs is reshaped.
    how_often = frozenset(one.name for one in si.occurrence.parameters()) if si.occurrence is not None else frozenset()

    def ordered(plan, stage: str) -> tuple[dict[str, np.ndarray], np.ndarray | None, str | None]:
        sample = ss._sample(plan, seed, draws, check_time)
        digest = ss.outcomes_digest(ss._ordered_vectors(plan, sample)) if stage == "today" else None
        vectors = sample.annual if annual else sample.scenario
        held = {}
        for line in LINES:
            if vectors.get(line) is not None:
                if not np.isfinite(vectors[line]).all():
                    raise sim.SimulationRefused("out_of_range", f"a {line} draw is too large to hold as a float")
                held[line] = np.sort(vectors[line], kind="stable")
        check_time(f"tail shapes {stage}")
        return held, sample.counts, digest

    today, counts, digest = ordered(p, "today")
    if digest != outcomes_sha256:
        raise ChartsRefused("result_not_reproduced", f"{digest}, not {outcomes_sha256}")
    lines: dict[str, dict | None] = dict.fromkeys(LINES)
    for line, vector in today.items():
        band = sim.quantile_band(vector, level)
        lines[line] = {
            "years": years(vector),
            "figure": dist.float_text(sim.quantile(vector, level)),
            "band": [dist.float_text(edge) for edge in band],
        }
    kept: dict[str, str] = dict.fromkeys(how_often, "it says how often an event comes, not how much it costs")
    changed: set[str] = set()
    for which in (LIGHTER, HEAVIER):
        resolved = {
            name: r if name in how_often else _reshaped(r, which, kept, changed) for name, r in p.resolved.items()}
        held, other_counts, _ = ordered(replace(p, resolved=MappingProxyType(resolved)), which)
        if annual and not np.array_equal(counts, other_counts):
            raise sim.InvariantBroken("another shape of the tail changed how often the event happens")
        for line, vector in held.items():
            lines[line][which] = dist.float_text(sim.quantile(vector, level))
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "scenario_id": si.scenario_id,
        "seed": str(seed),
        "draws": draws,
        "input_digest": input_digest,
        "outcomes_sha256": outcomes_sha256,
        "basis": ss.ANNUAL_BASIS if annual else ss.PER_OCCURRENCE_BASIS,
        "reporting_currency": si.currency,
        "severe_percentile": decimal_text(Decimal(severe)),
        "weight_factor": {which: dist.float_text(value) for which, value in WEIGHT_FACTOR.items()},
        "tail_index_step": {which: dist.float_text(value) for which, value in INDEX_STEP.items()},
        "changed": sorted(changed),
        "kept": {name: kept[name] for name in sorted(kept) if name not in changed},
        "lines": lines,
    }


__all__ = ["HEAVIER", "LIGHTER", "LINES", "SCHEMA", "VERSION", "reading", "years"]
