"""How a quarter of a year is spread, made on a stored run's own draws.

A run simulates whole years. A forecast for a quarter needs a quarter's spread, and a quarter
of a year's loss is not one: most quarters hold nothing, and a bad one holds a whole event. So
every event of the run is placed in its year, and the first quarter of each simulated year is
kept. Where the events have times of their own (:mod:`.occurrence_draws`) those are the times;
elsewhere each comes at any time of the year alike, drawn from a stream of its own, so that
nothing the run drew is drawn anew. No season is known, and none is assumed.

Like :mod:`.tail_shapes`, the inputs are loaded again and refused unless they and the draws give
the run's digests. The loss is the run's own line before insurance. A policy's limits hold for a
year, so there is no quarter after insurance. It imports numpy, so it is imported only when called.
"""

from __future__ import annotations

from collections.abc import Callable

import numpy as np

from . import distributions as dist
from . import scenario_simulation as ss
from . import simulation as sim
from .charts import ChartsRefused
from .tail_shapes import years

SHARE = 0.25
STREAM = "forecast/time-of-year"


def spread(
    si: ss.ScenarioInput,
    *,
    seed: int,
    draws: int,
    severe_percentile,
    input_digest: str,
    outcomes_sha256: str,
    check_time: Callable[[str], None] | None = None,
) -> dict:
    """The first quarter of each simulated year: its spread, its mean loss, and how many
    events it holds on average, as decimal strings."""
    check_time = check_time or (lambda stage: None)
    severe = sim.check_severe_percentile(severe_percentile)
    if ss.digest_of(ss.canonical_inputs(si, severe_percentile=severe)) != input_digest:
        raise ChartsRefused("inputs_changed", "another input digest")
    plan = ss.plan(si)
    if not plan.annual:
        raise ChartsRefused("result_not_reproduced", "the run counts one incident and not a year")
    sample = ss._sample(plan, seed, draws, check_time)
    digest = ss.outcomes_digest(ss._ordered_vectors(plan, sample))
    if digest != outcomes_sha256:
        raise ChartsRefused("result_not_reproduced", f"{digest}, not {outcomes_sha256}")
    times = None if sample.moments is None else sample.moments.times
    if times is None:
        times = sim.substream(seed, STREAM).random(sample.occurrences)
    inside = times < SHARE
    loss = sim.compound_annual(sample.counts, np.where(inside, sample.scenario[ss.GROSS_CASH], 0.0))
    if not np.isfinite(loss).all():
        raise sim.SimulationRefused("out_of_range", "a quarter's loss is too large to hold as a float")
    check_time("a quarter")
    return {
        "spread": years(np.sort(loss, kind="stable")),
        "mean": dist.float_text(sim._fsum(loss) / draws),
        "events": dist.float_text(int(np.count_nonzero(inside)) / draws),
    }


__all__ = ["SHARE", "spread"]
