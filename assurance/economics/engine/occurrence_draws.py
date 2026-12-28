"""The draws of a run whose events come at frequencies of their own, or under a level
of oversight (:mod:`.occurrence`): how many times a year, when, and which event.

- **A moment is one occurrence of something.** Each leading event (one with its own
  frequency, or the scenario's for those that state nothing) draws its count of the
  year from its own stream; every occurrence draws its time of the year; the moments
  of a year are put in the order of their times. At a moment one leading event comes,
  and with it the events stated to come with it, always or where a uniform draw is
  below the year's stated share. An event's loss is counted at a moment it comes, once,
  and is zero at every other. So two events that come together share ONE moment, and
  the policy's terms meet each event at each moment as they meet an occurrence today.
- **A level of oversight moves counts, not figures.** The year's factor ``F`` is drawn
  once per simulated year from its range. The counts at the level the frequencies are
  stated for are the very counts the frequency draws. A level above it adds, to each
  year, a Poisson count of the year's rate times the increase (the rate GIVEN the count
  drawn: a negative binomial's and a zero-inflated Poisson's by their posterior), a
  level below it keeps each occurrence with the ratio's probability (binomial), one
  level at a time. So within one year a level above never holds fewer occurrences, and
  each level's counts are distributed as the stated frequency at the raised rate.

- **A frequency in three parts** (:mod:`.frequency_evidence`) draws each part once a year,
  multiplies them, and draws the year's count from a Poisson of the product. A level of
  oversight moves its last part, the share of successes that do harm: what the study
  measured. No share passes one, so there the factor holds only as far as it can.

Nothing here applies to a run without a statement. Pure: no Django, no I/O, no clock;
every draw is from the run's one seed, each from a stream of its own.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

import numpy as np

from . import distributions as dist
from . import simulation as sim
from .occurrence import ORDER, WEIGHTS

if TYPE_CHECKING:
    from .scenario_simulation import Resolved

STREAM_DOMAIN = "mythos.economics.occurrence-stream/v1"
#: Vectors of the moments' length :func:`moments` holds at its peak beside the masks:
#: the keys, their order, the leading event of each, the times and one uniform draw.
TEMPORARIES = 5
#: A time of the year is a whole number of these parts, so that a year plus a time is exact.
_PARTS = 2.0**32
SCENARIO = "scenario"


@dataclass(frozen=True)
class Lead:
    """A leading frequency: the scenario's (``key`` is :data:`SCENARIO`) or an event's."""

    key: str
    frequency: Resolved | None
    stream: str
    #: The three figures whose product is the rate, where ``frequency`` is ``None``.
    parts: tuple[Resolved, Resolved, Resolved] | None = None

    def figures(self) -> list:
        return [self.frequency] if self.parts is None else list(self.parts)


@dataclass(frozen=True)
class EventPlan:
    """How one event comes: the index of the lead it comes at, and, where it comes with
    another event, that event's index and its share (``None``: always)."""

    lead: int
    with_event: int | None = None
    share: Resolved | None = None


@dataclass(frozen=True)
class Plan:
    """A statement as a run applies it. ``timed``: some event states its own timing.
    ``order``: the events' indices, each after the one it comes with."""

    leads: tuple[Lead, ...]
    events: tuple[EventPlan, ...]
    order: tuple[int, ...]
    timed: bool
    factor: Resolved | None = None
    level: str | None = None
    stated_at: str | None = None

    @property
    def moves(self) -> bool:
        return self.factor is not None and self.level != self.stated_at

    def how_often(self, index: int) -> list:
        """The figures that decide how often event ``index`` comes: its lead's
        frequency, every share on the way to it, and the factor where it moves."""
        found, at = [], index
        while at is not None:
            event = self.events[at]
            if event.share is not None:
                found.append(event.share)
            at = event.with_event
        found += self.leads[self.events[index].lead].figures()
        return found + ([self.factor] if self.moves else [])

    def figures(self) -> list:
        """Every figure that decides how often anything comes, once each."""
        seen = {r.name: r for index in range(len(self.events)) for r in self.how_often(index)}
        return [seen[name] for name in sorted(seen)]


@dataclass(frozen=True)
class Yearly:
    """Every year's moments (``counts``), each lead's own, and the year's factor."""

    counts: np.ndarray
    by_lead: tuple[np.ndarray, ...]
    factor: np.ndarray | float | None


@dataclass(frozen=True)
class Moments:
    """Which event comes at each moment (``None``: at every one) and when."""

    came: tuple[np.ndarray | None, ...]
    times: np.ndarray | None


def stream(name: str) -> str:
    """The stream ``name`` draws from: never a parameter's, the frequency's or a
    remediation's."""
    return "o" + hashlib.sha256(STREAM_DOMAIN.encode("ascii") + b"\x00" + name.encode("utf-8")).hexdigest()[:40]


def _rates_given(distribution: dist.Distribution, counts: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Each year's annual rate, drawn from its distribution GIVEN the year's count."""
    kind = type(distribution)
    if kind is dist.Poisson:
        return np.full(counts.size, distribution.rate, dtype=np.float64)
    if kind is dist.NegativeBinomial:
        return rng.gamma(distribution.size + counts, 1.0 - distribution.probability)
    if kind is dist.ZeroInflatedPoisson:
        none, rate = distribution.zero_inflation, distribution.rate
        never = none / (none + (1.0 - none) * math.exp(-rate)) if none else 0.0
        return np.where((counts == 0) & (rng.random(counts.size) < never), 0.0, rate)
    raise sim.InvariantBroken(f"no rate is known for a count of {kind.ID}")


def ratio(factor: np.ndarray | float, stated_at: str, level: str) -> np.ndarray | float:
    """How many times as often at ``level`` as at ``stated_at``, for the factor drawn."""
    return factor ** float(WEIGHTS[level] - WEIGHTS[stated_at])


def most(ratios: np.ndarray | float, harms: np.ndarray | float) -> np.ndarray | float:
    """``ratios``, how many times as large a share becomes, held to what leaves the share
    ``harms`` at most one."""
    with np.errstate(divide="ignore"):
        return np.minimum(ratios, 1.0 / np.asarray(harms, dtype=np.float64))


def _by_parts(lead: Lead, random: sim.RunRandom, draws: int, draw: Callable) -> tuple[np.ndarray, tuple]:
    """Every year's count of a lead stated in parts, with the rate and the share that does
    harm it was drawn from."""
    attempts, succeeds, harms = (draw(r, random, draws) for r in lead.parts)
    rates = np.array(np.broadcast_to(attempts * succeeds * harms, (draws,)), dtype=np.float64)
    if not np.isfinite(rates).all() or rates.max(initial=0.0) > dist.MAX_COUNT_MEAN:
        raise sim.SimulationRefused("events_over_limit", f"{lead.key}: a year's rate above {dist.MAX_COUNT_MEAN:g}")
    counts = random.stream(stream(f"count/{lead.key}")).poisson(rates).astype(np.int64, copy=False)
    return counts, (rates, harms)


def at_level(lead: Lead, base: np.ndarray, factor: np.ndarray | float, stated_at: str, level: str,
             random: sim.RunRandom, drawn: tuple | None = None) -> np.ndarray:
    """``base``, the counts at ``stated_at``, moved to ``level``. ``drawn``: the rate and the
    share that does harm of a lead stated in parts. See the module's rules."""
    here, there = ORDER.index(stated_at), ORDER.index(level)
    counts, held = base, np.ones(base.size, dtype=np.float64)
    if there > here:
        rates = drawn[0] if drawn is not None else (
            _rates_given(lead.frequency.distribution, base, random.stream(stream(f"rate/{lead.key}"))))
        for step in ORDER[here + 1: there + 1]:
            now = np.broadcast_to(ratio(factor, stated_at, step), base.shape)
            if drawn is not None:
                now = np.broadcast_to(most(now, drawn[1]), base.shape)
            more = rates * np.maximum(now - held, 0.0)
            if not np.isfinite(more).all() or more.max(initial=0.0) > dist.MAX_COUNT_MEAN:
                raise sim.SimulationRefused("events_over_limit", f"{lead.key}: a year's rate above {dist.MAX_COUNT_MEAN:g}")
            counts = counts + random.stream(stream(f"more/{step}/{lead.key}")).poisson(more).astype(np.int64, copy=False)
            held = now
    for step in reversed(ORDER[there:here]):
        now = np.broadcast_to(ratio(factor, stated_at, step), base.shape)
        kept = np.clip(now / held, 0.0, 1.0)
        counts = random.stream(stream(f"fewer/{step}/{lead.key}")).binomial(counts, kept).astype(np.int64, copy=False)
        held = now
    return counts


def yearly(p: Plan, random: sim.RunRandom, draws: int, draw: Callable, level: str | None = None) -> Yearly:
    """Every simulated year's counts, at ``level`` (the chosen one where not given)."""
    factor = None if p.factor is None else draw(p.factor, random, draws)
    level = p.level if level is None else level
    by_lead = []
    for lead in p.leads:
        drawn = None
        if lead.parts is not None:
            counts, drawn = _by_parts(lead, random, draws, draw)
        else:
            counts = np.asarray(lead.frequency.distribution.sample(random.stream(lead.stream), draws), dtype=np.int64)
        if factor is not None and level != p.stated_at:
            counts = at_level(lead, counts, factor, p.stated_at, level, random, drawn)
        by_lead.append(counts)
    counts = by_lead[0] if len(by_lead) == 1 else np.sum(by_lead, axis=0, dtype=np.int64)
    return Yearly(counts, tuple(by_lead), factor)


def moments(p: Plan, y: Yearly, random: sim.RunRandom, draws: int, draw: Callable) -> Moments:
    """The moments of every year in the order of their times, and which event comes at each."""
    if not p.timed:
        return Moments((None,) * len(p.events), None)
    n, years = int(y.counts.sum()), np.arange(draws, dtype=np.float64)
    keys = np.concatenate([
        np.repeat(years, counts)
        + np.floor(random.stream(stream(f"time/{lead.key}")).random(int(counts.sum())) * _PARTS) / _PARTS
        for lead, counts in zip(p.leads, y.by_lead, strict=True)
    ])
    order = np.argsort(keys, kind="stable")
    keys = keys[order]
    times = keys - np.floor(keys)
    del keys
    who = np.repeat(np.arange(len(p.leads), dtype=np.int16), [int(c.sum()) for c in y.by_lead])[order]
    del order
    came: list[np.ndarray | None] = [None] * len(p.events)
    for index in p.order:
        event = p.events[index]
        if event.with_event is None:
            came[index] = None if len(p.leads) == 1 else who == event.lead
            continue
        came[index] = came[event.with_event]
        if event.share is not None:
            share = draw(event.share, random, draws)
            uniform = random.stream(stream(f"together/{event.share.name}")).random(n)
            joined = uniform < (share if isinstance(share, float) else np.repeat(share, y.counts))
            came[index] = joined if came[index] is None else joined & came[index]
    return Moments(tuple(came), times)


def extra_values(p: Plan, length: int, years: int) -> int:
    """The values a run holds beside the ones it holds without a statement: per year the
    counts of each lead, the moments', the factor and its steps; per moment, in a timed
    run, the times, one byte for each event and one more vector where a summary is made.
    :func:`moments`' own peak (:data:`TEMPORARIES`) comes before anything else is drawn,
    and is the caller's to compare with the rest."""
    held = (len(p.leads) + 5 + (4 if any(lead.parts is not None for lead in p.leads) else 0)) * years
    if p.timed:
        held += 2 * length + (len(p.events) * length) // 8 + 1
    return held


def yearly_of(came: np.ndarray | None, counts: np.ndarray) -> np.ndarray:
    """How often an event comes in each year, from the moments it comes at."""
    if came is None:
        return counts
    return sim.compound_annual(counts, came.astype(np.float64)).astype(np.int64)


def limits() -> dict:
    """What this module's draws rest on, for the versions of a run that uses it."""
    return {"temporaries": TEMPORARIES, "stream_domain": STREAM_DOMAIN,
            "weights": {key: f"{w.numerator}/{w.denominator}" for key, w in WEIGHTS.items()}}


def mean_counts(p: Plan, y_means: Mapping[int, float], shares: Mapping[str, float]) -> list[float]:
    """Each event's mean count a year, from each lead's mean and each share's value."""
    found = [0.0] * len(p.events)
    for index in p.order:
        event = p.events[index]
        found[index] = y_means[event.lead] if event.with_event is None else found[event.with_event]
        if event.share is not None:
            found[index] *= shares[event.share.name]
    return found


__all__ = ["SCENARIO", "EventPlan", "Lead", "Moments", "Plan", "Yearly", "at_level", "extra_values", "limits",
           "mean_counts", "moments", "most", "ratio", "stream", "yearly", "yearly_of"]
