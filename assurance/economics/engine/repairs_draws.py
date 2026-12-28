"""What a set of repairs leaves of the loss, drawn (``docs/economics/spec-v1.md``, section 48).

Pure numpy, no Django and no clock of its own. One :class:`Side` is one scenario: its sample is
the engine's own (``scenario_simulation._sample``, the same streams), drawn once. A set of
options is then applied to every single loss of that sample, each option by its own draws: an
option that stops losses stops each with its own chance, one that makes them smaller makes what
the others left smaller. So two options on the same event never save the same loss twice, the
insurance is applied to what is left, year by year, and the figure of a set is never a sum.

That the options stop losses independently of each other is an assumption, and it is said in the
answer; :meth:`Study.strongest_alone` gives the figure where, on each loss, only the strongest
option of the set counts.

The single option a scenario already holds draws from the streams its residual run draws from:
alone, in a request for one scenario, it leaves that run's own figures.

:class:`Study` adds the scenarios year by year and keeps what it worked out. Its *worlds* hold
each uncertain cost and effect at one drawn value for all years: how often a set is the best is
counted over them.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from decimal import Decimal
from fractions import Fraction

import numpy as np

from . import insurance_draws as idr
from . import portfolio as ep
from . import repairs
from . import scenario_simulation as ss
from . import simulation as sim

#: A bad year: the loss one simulated year in twenty passes.
BAD_YEAR = Fraction(95, 100)
WORLDS = 200
#: The years each world is worked out over, at most.
WORLD_YEARS = 10_000
#: The years are cut into this many parts to see how much of a difference is the draw's own.
PARTS = 20
#: Student's t at 0.975 with ``PARTS - 1`` degrees of freedom.
_T = 2.093
BEFORE, AFTER = 0, 1


@dataclass(frozen=True)
class Act:
    """One option's effect on one scenario. ``held``: it is the option the scenario itself holds."""

    option: int
    key: str
    remediation: ss.Remediation
    held: bool


@dataclass(frozen=True)
class _Data:
    """One scenario's draws: the years' counts, each cash component's losses, and the insurance's terms."""

    counts: np.ndarray
    losses: Mapping[int, np.ndarray]
    terms: Mapping[str, np.ndarray | float]
    hours: Mapping[int, np.ndarray | float]

    @property
    def n(self) -> int:
        return int(self.counts.sum())

    def first(self, years: int, *, terms_by_year: bool) -> _Data:
        counts = self.counts[:years]
        n = int(counts.sum())

        def cut(value, size):
            return value[:size] if isinstance(value, np.ndarray) and value.ndim else value

        size = years if terms_by_year else n
        return _Data(counts, {i: v[:n] for i, v in self.losses.items()},
                     {k: cut(v, size) for k, v in self.terms.items()}, {k: cut(v, n) for k, v in self.hours.items()})


class Side:
    """One scenario's draws, and what they come to under any of the options that act on it."""

    def __init__(self, scenario: str, si: ss.ScenarioInput, acts: Sequence[Act], *, seed: int, draws: int, alone: bool,
                 check_time: Callable[[str], None]):
        self.scenario, self.si, self.check_time = scenario, si, check_time
        self.p = p = ss.plan(si)
        if not p.annual:
            raise repairs.RepairsRefused("repairs_no_yearly_loss", f"{scenario}: no frequency")
        lines = (ss.GROSS_CASH, ss.RETAINED_CASH) if si.insured else (ss.GROSS_CASH,)
        endless = sorted({name for line in lines for name in ep._undefined(scenario, p, line)[0]})
        if endless:
            raise repairs.RepairsRefused("repairs_no_yearly_loss", f"no mean: {', '.join(endless)}")
        self.insured = si.insured
        self.complete = all(c.estimated for c in p.components if c.cash)
        aside: dict = {}
        sample = ss._sample(p, seed, draws, check_time, aside=aside,
                            random=sim.RunRandom(seed) if alone else ep.OwnedRandom(seed, f"scenario:{scenario}"))
        cash = {i: v for i, v in sample.components.items() if p.components[i].cash}
        self.data = _Data(sample.counts, cash, aside["terms"], aside["hours"])
        n = self.data.n
        if n * (len(cash) + 3 * len(acts)) > sim.MAX_VALUES:
            raise repairs.RepairsRefused("repairs_over_limit", f"{n} losses under {len(acts)} options: choose a smaller policy")
        self.mask = 0
        self.factors: dict[int, np.ndarray] = {}
        self.hits: dict[int, frozenset[int]] = {}
        self.chances: dict[int, tuple] = {}
        #: By option, its plan and the streams its effect is drawn from (section 56 reads them again).
        self.effects: dict[int, tuple] = {}
        for act in acts:
            plan = ss.plan(replace(si, remediation=act.remediation)).remediation
            self.mask |= 1 << act.option
            self.hits[act.option] = plan.reduced
            if not plan.reduced:
                continue

            def fresh(act=act):
                # One stream each: an option's draws are never another's, nor the scenario's.
                return sim.RunRandom(seed) if alone and act.held else ep.OwnedRandom(seed, f"repair:{scenario}:{act.key}")

            self.effects[act.option] = (plan, fresh)
            self.factors[act.option] = ss._reduction_factor(replace(p, remediation=plan), fresh(), self.data.counts, draws, n)
            world = ep.OwnedRandom(seed, f"repair-world:{scenario}:{act.key}")
            stops = ss.draw_reduction(plan.frequency, world, WORLDS) if plan.keeps else None
            shrinks = ss.draw_reduction(plan.magnitude, world, WORLDS) if plan.scales else None
            kept = fresh().stream(ss.remediation_stream(ss.REMEDIATION_KEPT)).random(n) if plan.keeps else None
            self.chances[act.option] = (stops, shrinks, kept)
            check_time(f"option {act.key}")
        self.short = self.data.first(min(draws, WORLD_YEARS), terms_by_year=si.insurance is not None)
        self.uncertain = any(isinstance(v, np.ndarray) for held in self.chances.values() for v in held[:2])
        self._kept: dict[int, tuple[np.ndarray, np.ndarray]] = {}
        gross, retained = self.years(0)
        for mine, theirs in ((gross, sample.annual[ss.GROSS_CASH]), (retained, sample.annual[ss.RETAINED_CASH])):
            if theirs is not None and not np.allclose(mine, theirs, rtol=1e-9, atol=1e-6):
                raise sim.InvariantBroken("no repair at all gave another loss than the scenario's own run")

    def _lines(self, data: _Data, factors: Mapping[int, np.ndarray | float]) -> tuple[np.ndarray, np.ndarray]:
        """Each year's cash loss before and after insurance, every component times its factor."""
        n = data.n
        left = {i: v if i not in factors else v * factors[i] for i, v in data.losses.items()}
        gross, total = [], np.zeros(n)
        for event in range(len(self.si.events)):
            line = np.zeros(n)
            for i, v in left.items():
                if self.p.components[i].event == event:
                    line += v
            gross.append(line)
            total += line
        before = sim.compound_annual(data.counts, total)
        if not self.insured:
            return before, before
        if self.si.insurance is not None:
            held = [idr.Loss(line, tuple((self.p.components[i].component.family, v, data.hours.get(i))
                                         for i, v in left.items() if self.p.components[i].event == event))
                    for event, line in enumerate(gross)]
            paid = idr.apply(self.si.insurance, data.terms, data.counts, held, self.check_time).recoveries
            kept = sum((line - back for line, back in zip(gross, paid, strict=True)), np.zeros(n))
        else:
            kept = np.zeros(n)
            for event, line in enumerate(gross):
                kept += ss._insure(data.terms, self.si.policy, [(self.p.components[i], v) for i, v in left.items()
                                                               if self.p.components[i].event == event], line)[1]
        return before, sim.compound_annual(data.counts, kept)

    def _joined(self, mask: int, factor: Callable[[int], np.ndarray | float]) -> dict[int, np.ndarray | float]:
        out: dict[int, np.ndarray | float] = {}
        for option in repairs.bits(mask & self.mask):
            if option not in self.factors:
                continue
            mine = factor(option)
            for i in self.hits[option]:
                out[i] = mine if i not in out else out[i] * mine
        return out

    def years(self, mask: int) -> tuple[np.ndarray, np.ndarray]:
        """Each year's loss with the options of ``mask`` at work, before and after insurance."""
        mask &= self.mask
        if mask not in self._kept:
            found = self._lines(self.data, self._joined(mask, self.factors.__getitem__))
            if (len(self._kept) + 1) * 2 * found[0].size > sim.MAX_VALUES // (4 * repairs.MAX_SCENARIOS):
                return found
            self._kept[mask] = found
        return self._kept[mask]

    def world(self, mask: int, at: int) -> tuple[np.ndarray, np.ndarray]:
        """The same in one world: every effect at one value for all years."""
        n = self.short.n

        def factor(option: int):
            stops, shrinks, kept = self.chances[option]
            out: np.ndarray | float = 1.0
            if stops is not None:
                out = out * (kept[:n] < 1.0 - (stops if isinstance(stops, float) else stops[at]))
            if shrinks is not None:
                out = out * (1.0 - (shrinks if isinstance(shrinks, float) else shrinks[at]))
            return out

        return self._lines(self.short, self._joined(mask, factor))

    def strongest_alone(self, mask: int) -> tuple[np.ndarray, np.ndarray]:
        best: dict[int, tuple[float, int]] = {}
        for option in repairs.bits(mask & self.mask):
            for i in self.hits[option] if option in self.factors else ():
                left = float((self.data.losses[i] * self.factors[option]).sum()) if i in self.data.losses else 0.0
                best[i] = min(best.get(i, (left, option)), (left, option))
        return self._lines(self.data, {i: self.factors[option] for i, (_, option) in best.items()})


@dataclass(frozen=True)
class Figures:
    """One set's average and bad year, before and after insurance, whole and in each part of the years."""

    mean: tuple[float, float]
    bad: tuple[float, float]
    mean_parts: np.ndarray
    bad_parts: np.ndarray


def _bad(vectors: np.ndarray) -> np.ndarray:
    """The bad year along the last axis, by the engine's own quantile (type 7)."""
    return np.quantile(vectors, float(BAD_YEAR), axis=-1, method="linear")


def figures_of(lines: tuple[np.ndarray, np.ndarray]) -> Figures:
    means, bads, mean_parts, bad_parts = [], [], [], []
    for at, vector in enumerate(lines):
        if at and vector is lines[0]:
            means.append(means[0]), bads.append(bads[0]), mean_parts.append(mean_parts[0]), bad_parts.append(bad_parts[0])
            continue
        cut = vector[: vector.size // PARTS * PARTS].reshape(PARTS, -1)
        means.append(float(vector.mean()))
        bads.append(float(_bad(vector)))
        mean_parts.append(cut.mean(axis=1))
        bad_parts.append(_bad(cut))
    return Figures(tuple(means), tuple(bads), np.array(mean_parts), np.array(bad_parts))


class Study:
    """All scenarios together: what each set leaves, each set worked out once."""

    def __init__(self, sides: Sequence[Side], *, check_time: Callable[[str], None]):
        self.sides, self.check_time = list(sides), check_time
        self.insured = any(side.insured for side in sides)
        #: The most sets worked out while sets are still being tried; ``None`` for no bound.
        self.most: int | None = None
        self._figures: dict[int, Figures] = {}
        self._worlds: dict[tuple[int, int], tuple] = {}

    def years(self, mask: int) -> tuple[np.ndarray, np.ndarray]:
        lines = [side.years(mask) for side in self.sides]
        return self._sum(lines)

    def _sum(self, lines: Sequence[tuple[np.ndarray, np.ndarray]]) -> tuple[np.ndarray, np.ndarray]:
        n = lines[0][0].size
        before = ep.ordered_sum([one[BEFORE] for one in lines], n)
        return before, ep.ordered_sum([one[AFTER] for one in lines], n) if self.insured else before

    def figures(self, mask: int) -> Figures:
        if mask not in self._figures:
            if self.most is not None and len(self._figures) >= self.most:
                raise repairs.Enough
            self.check_time("a set of repairs")
            self._figures[mask] = figures_of(self.years(mask))
        return self._figures[mask]

    @property
    def looked_at(self) -> int:
        return len(self._figures)

    def world(self, mask: int, at: int) -> tuple[tuple[float, float], tuple[float, float]]:
        """``(average, bad year)`` of a set in one world, each before and after insurance."""
        if (mask, at) not in self._worlds:
            self.check_time("the drawn costs and effects")
            before, after = self._sum([side.world(mask, at) for side in self.sides])
            bad = float(_bad(before))
            self._worlds[mask, at] = (
                (float(before.mean()), float(before.mean()) if after is before else float(after.mean())),
                (bad, bad if after is before else float(_bad(after))),
            )
        return self._worlds[mask, at]

    def exact(self, mask: int) -> dict[str, tuple[Decimal, Decimal]]:
        """A set's figures as the engine serves them: the correctly rounded mean and the type-7 quantile."""
        return exact_of(self.years(mask))

    def strongest_alone(self, mask: int) -> dict[str, tuple[Decimal, Decimal]]:
        return exact_of(self._sum([side.strongest_alone(mask) for side in self.sides]))


def exact_of(lines: tuple[np.ndarray, np.ndarray]) -> dict[str, tuple[Decimal, Decimal]]:
    return {
        "mean": tuple(ep._mean_of(vector) for vector in lines),
        "bad": tuple(ss.dist.float_decimal(sim.quantile(np.sort(vector), BAD_YEAR)) for vector in lines),
    }


def told_apart(first: np.ndarray, second: np.ndarray) -> bool:
    """Whether two sets differ by more than the draw's own noise: the same years in parts, paired."""
    difference = second - first
    noise = float(difference.std(ddof=1)) / PARTS**0.5
    return abs(float(difference.mean())) > _T * noise


def drawn_costs(parameters: Mapping[str, object], key: str, seed: int, size: int = WORLDS,
                ) -> tuple[dict[str, np.ndarray | float], list[str]]:
    """Each cost in every world by the engine's rule for a figure stated as a range, and the names
    of those it has no rule for: they stay at their base, and the answer says so."""
    random, out, still = ep.OwnedRandom(seed, f"repair-cost:{key}"), {}, []
    for name, parameter in parameters.items():
        try:
            r = ss.resolve(parameter, None)
        except (ss.ScenarioSimulationRefused, ss.dist.DistributionRefused):
            out[name] = float(ss._amount(parameter.at(ss.Point.BASE)))
            still.append(name)
            continue
        out[name] = r.distribution.sample(random.stream(name), size) if r.drawn else float(r.point)
    return out, still


__all__ = ["AFTER", "BAD_YEAR", "BEFORE", "WORLDS", "Act", "Figures", "Side", "Study", "drawn_costs", "exact_of",
           "figures_of", "told_apart"]
