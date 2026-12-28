"""What moved a loss between two runs of one scenario, each cause with its share (spec section 50).

Two runs read two sets of inputs. :func:`differences` lists what differs in what they read, and
under which cause it stands. :class:`Mix` builds the inputs in between: every cause taken from
the older or from the newer run. :func:`shares` draws each of them with ONE seed, replaces the
old by the new in every order and takes each cause's average effect (the Shapley value).

- **The same draws on both sides.** A parameter draws from its own stream by the seed and its
  name (:mod:`.scenario_simulation`), so what did not change draws the same years, and only
  what changed moves a year.
- **The shares add up** to the difference between the two ends, in whatever order: with at most
  :data:`EXACT_CAUSES` causes every combination is drawn; with more, orders are drawn, each with
  its reverse, and the error that leaves is stated beside the share.
- **Noise is not a change.** Each share is worked out again with each twentieth of the years left
  out. What is smaller than those years allow is not told as a difference. A cause that is not
  among the differences has no share; one that moves no year has the share nought, exactly.
- **Inputs that cannot be mixed** (a figure that only fits the scenario of its own side) are
  refused by the engine's own rules; the caller joins such causes and says so.

It says what the arithmetic gives and not why something was changed. Pure: no Django, no
database, no clock.
"""

from __future__ import annotations

import itertools
import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fractions import Fraction

import numpy as np

from . import occurrence as oc
from . import scenario_simulation as ss
from .formulas import LossComponent, evaluate
from .loss import LossEvent
from .parameters import Parameter
from .provenance import SourceType

HOLES, REPAIRS, PRICES, ASSUMPTIONS = (
    "new_holes",
    "repairs_confirmed",
    "prices_and_costs",
    "assumptions",
)
INSURANCE, EVIDENCE, STARTING, OTHER = (
    "insurance",
    "new_evidence",
    "starting_values",
    "scenario_rebuilt",
)
FORMULAS = "new_formulas"
#: Every cause but the engine's own, in the order it is shown, and what it means.
CAUSES: Mapping[str, str] = {
    FORMULAS: "A new version of the engine's formulas",
    HOLES: "New holes",
    REPAIRS: "Repairs that were confirmed",
    PRICES: "Changed prices and costs",
    ASSUMPTIONS: "Changed assumptions",
    INSURANCE: "Changed insurance",
    EVIDENCE: "New evidence",
    STARTING: "New starting values",
    OTHER: "The scenario was drawn up differently",
}
#: Up to this many causes every combination is drawn (256 of them); above it, orders are.
EXACT_CAUSES = 8
#: The most combinations drawn where orders are sampled.
MOST_SAMPLED = 512
#: The years are left out a part at a time to find what they allow to be told.
PARTS = 20
#: Student's t for 19 degrees of freedom, both sides together 0.05.
T_19 = 2.093
AVERAGE, BAD, CHANCE = "average_year", "bad_year", "chance_over_the_line"
FIGURES = (AVERAGE, BAD, CHANCE)
#: Where a figure comes from the customer's own records or from what was observed.
_EVIDENCE = frozenset(
    {SourceType.MYTHOS_OBSERVED, SourceType.CUSTOMER_PROVIDED, SourceType.CALCULATED}
)


@dataclass(frozen=True)
class Known:
    """What the caller's records say that the two inputs do not: the events a new finding was
    linked to, those whose finding is verified closed and no longer linked, and the event each
    effect belongs to. ``less_often`` is true where a retest showed that a control that makes
    the scenario rarer held."""

    new_findings: frozenset[str] = frozenset()
    closed_findings: frozenset[str] = frozenset()
    event_of: Mapping[str, str] = field(default_factory=dict)
    less_often: bool = False


@dataclass(frozen=True)
class Change:
    """One difference: its cause, what kind of thing it is (``where``) and which one (``key``)."""

    cause: str
    where: str
    key: str


# --------------------------------------------------------------------- what the two runs read


def _structure(event: LossEvent, *, versions: bool = True) -> tuple:
    return tuple(
        sorted(
            (
                c.component_id,
                c.family,
                c.formula.formula_id,
                c.formula.version if versions else 0,
                tuple(sorted((i.input.name, i.parameter.name) for i in c.inputs)),
            )
            for c in event.components
        )
    )


def _figure(parameter: Parameter, stated) -> tuple:
    """What of a parameter can move a figure: not its evidence's name, its dates or its row."""
    return (
        parameter.unit,
        parameter.text(parameter.low),
        parameter.text(parameter.base),
        parameter.text(parameter.high),
        parameter.currency,
        parameter.source_type,
        None if stated is None else ss.canonical_json(stated.as_json()),
    )


class _Side:
    """One run's inputs, taken apart."""

    def __init__(self, si: ss.ScenarioInput):
        self.si = si
        self.events = {event.loss_event_id: event for event in si.events}
        self.parameters = {
            cited.parameter.name: cited.parameter
            for event in si.events
            for c in event.components
            for cited in c.inputs
        }
        occurrence = si.occurrence
        self.timings = (
            {} if occurrence is None else {t.event_key: t for t in occurrence.timings}
        )
        self.oversight = None if occurrence is None else occurrence.oversight

    def _held(self, parameter: Parameter) -> tuple:
        return _figure(parameter, self.si.stated.get(parameter.name))

    def parameter(self, name: str) -> tuple:
        return self._held(self.parameters[name]), tuple(
            (one.name, self._held(one)) for one in self.si.derived.get(name, ())
        )

    def insurance(self) -> tuple:
        si = self.si
        rules = None if si.policy is None else tuple(sorted(si.policy.exclusions))
        if si.insurance is not None:
            rules = si.insurance.digest
        return rules, tuple(
            (role, term.name, self._held(term))
            for role, term in ss._insurance_terms(si)
        )

    def frequency(self) -> tuple | None:
        return None if self.si.frequency is None else self._held(self.si.frequency)

    def _own(self, parameter: Parameter | None) -> tuple | None:
        if parameter is None:
            return None
        form = self.si.occurrence.distributions.get(parameter.name)
        return _figure(
            parameter, None if form is None else ss.parse_stated(form, parameter.name)
        )

    def timing(self, key: str) -> tuple | None:
        t = self.timings.get(key)
        return (
            None
            if t is None
            else (
                self._own(t.frequency),
                t.comes_with,
                self._own(t.share),
                tuple(self._own(part) for part in t.parts or ()),
            )
        )

    def watched(self) -> tuple | None:
        o = self.oversight
        return (
            None
            if o is None
            else (o.level, o.stated_at, o.from_study, self._own(o.factor))
        )


def _of_source(new: Parameter, old: Parameter | None) -> str | None:
    """The cause a figure's new source alone decides, or ``None``."""
    if new.source_type is SourceType.INDUSTRY_BENCHMARK:
        return STARTING
    if new.source_type is SourceType.MYTHOS_OBSERVED:
        return EVIDENCE
    if (
        old is not None
        and new.source_type in _EVIDENCE
        and old.source_type not in _EVIDENCE
    ):
        return EVIDENCE
    return None


def _timing_cause(
    before: oc.Timing | None, now: oc.Timing | None, by_finding: str | None
) -> str:
    """The cause of a change in how one event comes: counted from records, a finding, its source."""
    if now is not None and now.parts:
        return EVIDENCE
    figure = None if now is None else now.frequency or now.share
    earlier = None if before is None else before.frequency or before.share
    return by_finding or (figure and _of_source(figure, earlier)) or ASSUMPTIONS


def differences(
    old: ss.ScenarioInput, new: ss.ScenarioInput, known: Known
) -> list[Change]:
    """Every difference in what the two runs read that can move a figure, each under ONE cause.

    A difference is counted by the first rule that fits: an event or a population that came with
    a new finding is a new hole; one that went with a finding verified closed is a repair; a
    term of the insurance is insurance; a figure from a study is a starting value; one that now
    rests on records and did not before is new evidence; an amount of money is a price; the
    rest is an assumption. An event nobody's finding explains is a scenario drawn up anew."""
    a, b = _Side(old), _Side(new)
    found: list[Change] = []

    def linked(event: str) -> str | None:
        return (
            HOLES
            if event in known.new_findings
            else REPAIRS
            if event in known.closed_findings
            else None
        )

    for key in sorted(set(a.events) ^ set(b.events)):
        fits = HOLES if key in b.events else REPAIRS
        found.append(Change(fits if linked(key) == fits else OTHER, "event", key))
    for key in sorted(set(a.events) & set(b.events)):
        if _structure(a.events[key]) != _structure(b.events[key]):
            only_formulas = _structure(a.events[key], versions=False) == _structure(
                b.events[key], versions=False
            )
            found.append(
                Change(
                    FORMULAS if only_formulas else linked(key) or OTHER,
                    "components",
                    key,
                )
            )
        if a.timing(key) != b.timing(key):
            found.append(
                Change(
                    _timing_cause(a.timings.get(key), b.timings.get(key), linked(key)),
                    "timing",
                    key,
                )
            )
    for name in sorted(set(a.parameters) & set(b.parameters)):
        if a.parameter(name) == b.parameter(name):
            continue
        before, now = a.parameters[name], b.parameters[name]
        by_finding = (
            linked(known.event_of.get(name.partition(".")[0], ""))
            if now.currency is None
            else None
        )
        found.append(
            Change(
                by_finding
                or _of_source(now, before)
                or (PRICES if now.currency is not None else ASSUMPTIONS),
                "parameter",
                name,
            )
        )
    if a.insurance() != b.insurance():
        found.append(Change(INSURANCE, "insurance", "insurance"))
    if (
        a.frequency() is not None
        and b.frequency() is not None
        and a.frequency() != b.frequency()
    ):
        before, now = old.frequency, new.frequency
        rarer = known.less_often and ss._amount(now.base) < ss._amount(before.base)
        found.append(
            Change(
                REPAIRS if rarer else _of_source(now, before) or ASSUMPTIONS,
                "frequency",
                now.name,
            )
        )
    if a.watched() != b.watched():
        study = (
            a.oversight is not None
            and b.oversight is not None
            and a.oversight.from_study
            and b.oversight.from_study
        )
        same_level = study and a.watched()[:3] == b.watched()[:3]
        found.append(
            Change(STARTING if same_level else ASSUMPTIONS, "oversight", oc.FACTOR)
        )
    return found


# --------------------------------------------------------------------- the inputs in between


class Mix:
    """The inputs in which some causes are the newer run's and the rest the older run's."""

    def __init__(
        self, old: ss.ScenarioInput, new: ss.ScenarioInput, changes: Iterable[Change]
    ):
        self.a, self.b = _Side(old), _Side(new)
        self.changes = list(changes)
        self.keys = list(self.b.events) + [
            key for key in self.a.events if key not in self.b.events
        ]

    def inputs(self, taken: Iterable[Change]) -> ss.ScenarioInput:
        a, b = self.a, self.b
        took = {(one.where, one.key) for one in taken}
        kept = {(one.where, one.key) for one in self.changes} - took

        def side(where: str, key: str) -> _Side:
            return a if (where, key) in kept else b

        stated, derived, chosen = {}, {}, {}

        def state(parameter: Parameter, of: _Side) -> None:
            if parameter.name in of.si.stated:
                stated[parameter.name] = of.si.stated[parameter.name]

        def figure(name: str) -> Parameter:
            if name not in chosen:
                of = (
                    b
                    if name not in a.parameters
                    else a
                    if name not in b.parameters
                    else side("parameter", name)
                )
                chosen[name] = replace(of.parameters[name], parameter_id="")
                state(of.parameters[name], of)
                if name in of.si.derived:
                    derived[name] = tuple(
                        replace(one, parameter_id="") for one in of.si.derived[name]
                    )
                    for one in of.si.derived[name]:
                        state(one, of)
            return chosen[name]

        def component(c: LossComponent) -> LossComponent:
            return evaluate(
                c.component_id,
                c.family,
                c.formula.formula_id,
                c.formula.version,
                {cited.input.name: figure(cited.parameter.name) for cited in c.inputs},
                as_of=c.as_of,
            )

        events = []
        for key in self.keys:
            if key not in a.events or key not in b.events:
                here = (
                    ("event", key) in took
                    if key in b.events
                    else ("event", key) in kept
                )
                if not here:
                    continue
                of = b if key in b.events else a
            else:
                of = side("components", key)
            event = of.events[key]
            events.append(
                LossEvent(
                    key, event.currency, tuple(component(c) for c in event.components)
                )
            )
        of = side("insurance", "insurance")
        for _, term in ss._insurance_terms(of.si):
            state(term, of)
        occurrence = self._occurrence([event.loss_event_id for event in events], side)
        frequency = None
        if occurrence is None or occurrence.reads_scenario_frequency(
            event.loss_event_id for event in events
        ):
            by = side("frequency", ss.FREQUENCY_PARAMETER)
            by = by if by.si.frequency is not None else a if by is b else b
            frequency = by.si.frequency
            if frequency is not None:
                state(frequency, by)
        return ss.ScenarioInput(
            scenario_id=b.si.scenario_id,
            currency=b.si.currency,
            events=tuple(events),
            policy=of.si.policy,
            stated=stated,
            frequency=frequency,
            derived=derived,
            occurrence=occurrence,
            insurance=of.si.insurance,
        )

    def _occurrence(
        self, present: list[str], side: Callable[[str, str], _Side]
    ) -> oc.Occurrence | None:
        a, b = self.a, self.b
        timings, distributions = [], {}

        def take(parameters: Iterable[Parameter | None], of: _Side) -> None:
            for one in parameters:
                if one is not None and one.name in of.si.occurrence.distributions:
                    distributions[one.name] = of.si.occurrence.distributions[one.name]

        for key in sorted(present):
            of = (
                b
                if key not in a.events
                else a
                if key not in b.events
                else side("timing", key)
            )
            timing = of.timings.get(key)
            if timing is not None:
                timings.append(timing)
                take((timing.frequency, timing.share, *(timing.parts or ())), of)
        of = side("oversight", oc.FACTOR)
        if of.oversight is not None:
            take((of.oversight.factor,), of)
        if not timings and of.oversight is None:
            return None
        return oc.Occurrence(tuple(timings), of.oversight, distributions, {})


# --------------------------------------------------------------------- the figures of one draw


def figures(
    si: ss.ScenarioInput,
    *,
    seed: int,
    draws: int,
    bad_year: Fraction,
    limit: tuple[str, float] | None,
    check_time: Callable[[str], None],
) -> np.ndarray:
    """The average year and the bad year after insurance, and the share of years above ``limit``
    (a line and an amount): each over all years, then with each twentieth of them left out."""
    plan = ss.plan(si)
    if not plan.annual:
        raise ss.ScenarioSimulationRefused(
            "frequency_missing", "a mix of the two runs says nothing of how often"
        )
    annual = ss._sample(plan, seed, draws, check_time).annual
    gross = annual[ss.GROSS_CASH]
    gross = np.zeros(draws) if gross is None else gross
    kept = annual[ss.RETAINED_CASH]
    kept = gross if kept is None else kept  # without insurance everything stays
    out = np.full((len(FIGURES), PARTS + 1), math.nan)
    part = draws // PARTS
    cut = part * PARTS
    without = [slice(at * part, (at + 1) * part) for at in range(PARTS)]
    whole = kept[:cut].reshape(PARTS, part).sum(axis=1)
    out[0, 0], out[0, 1:] = kept.mean(), (whole.sum() - whole) / (cut - part)
    out[1, 0] = ss.sim.quantile(np.sort(kept), bad_year)
    for at, gone in enumerate(without):
        out[1, at + 1] = np.quantile(
            np.delete(kept[:cut], gone), float(bad_year), method="linear"
        )
    if limit is not None:
        above = (gross if limit[0] == ss.GROSS_CASH else kept) > limit[1]
        counted = above[:cut].reshape(PARTS, part).sum(axis=1)
        out[2, 0], out[2, 1:] = above.mean(), (counted.sum() - counted) / (cut - part)
    return out


def error_of(values: np.ndarray) -> np.ndarray:
    """The standard error of each figure's first column, from those with a twentieth left out."""
    parts = values[..., 1:]
    spread = parts - parts.mean(axis=-1, keepdims=True)
    return np.sqrt((PARTS - 1) / PARTS * (spread * spread).sum(axis=-1))


@dataclass(frozen=True)
class Share:
    """One cause's part of each figure's change, its standard error and whether it can be told."""

    value: tuple[float, ...]
    error: tuple[float, ...]
    #: The part of ``error`` that comes from drawing orders in place of all of them.
    order_error: tuple[float, ...]

    def told(self, at: int) -> bool:
        return told(self.value[at], self.error[at])


def told(value: float, error: float) -> bool:
    """Whether a difference is more than the noise of the draw."""
    return value != 0.0 and abs(value) > T_19 * error


@dataclass(frozen=True)
class Shares:
    whole: Share
    each: tuple[Share, ...]
    combinations: int
    #: ``None`` where every combination was drawn, else how many orders were.
    orders: int | None


def _clean(values: np.ndarray, scale: np.ndarray) -> np.ndarray:
    """What is only the last digits of a sum of floats is nought."""
    return np.where(np.abs(values) <= 1e-9 * scale[:, None], 0.0, values)


def shares(count: int, value: Callable[[frozenset[int]], np.ndarray]) -> Shares:
    """The shares of ``count`` causes; ``value`` gives :func:`figures` with a set of them taken."""
    held: dict[frozenset[int], np.ndarray] = {}

    def at(taken: frozenset[int]) -> np.ndarray:
        if taken not in held:
            held[taken] = value(taken)
        return held[taken]

    everything = frozenset(range(count))
    first, last = at(frozenset()), at(everything)
    scale = np.maximum(np.abs(first[:, 0]), np.abs(last[:, 0]))

    def share(values: np.ndarray, order_error: np.ndarray | None = None) -> Share:
        values = _clean(values, scale)
        extra = np.zeros(len(FIGURES)) if order_error is None else order_error
        error = np.sqrt(error_of(values) ** 2 + extra**2)
        return Share(
            tuple(values[:, 0].tolist()), tuple(error.tolist()), tuple(extra.tolist())
        )

    whole = share(last - first)
    if count <= EXACT_CAUSES:
        weights = [
            math.factorial(s) * math.factorial(count - s - 1) / math.factorial(count)
            for s in range(count)
        ]
        each = []
        for one in range(count):
            others = sorted(everything - {one})
            total = np.zeros_like(first)
            for size in range(count):
                for some in itertools.combinations(others, size):
                    before = frozenset(some)
                    total += weights[size] * (at(before | {one}) - at(before))
            each.append(share(total))
        return Shares(whole, tuple(each), len(held), None)
    random = np.random.default_rng(0)
    pairs = []
    while len(pairs) < 2 or len(held) + 2 * count <= MOST_SAMPLED:
        order = random.permutation(count).tolist()
        moved = np.zeros((count, *first.shape))
        for run in (order, order[::-1]):
            taken: frozenset[int] = frozenset()
            for one in run:
                moved[one] += (at(taken | {one}) - at(taken)) / 2
                taken |= {one}
        pairs.append(moved)
    drawn = np.array(pairs)
    spread = drawn[..., 0].std(axis=0, ddof=1) / math.sqrt(len(pairs))
    spread = np.where(spread <= 1e-9 * scale, 0.0, spread)
    return Shares(
        whole,
        tuple(share(m, s) for m, s in zip(drawn.mean(axis=0), spread, strict=True)),
        len(held),
        2 * len(pairs),
    )


__all__: Sequence[str] = [
    "AVERAGE",
    "BAD",
    "CAUSES",
    "CHANCE",
    "EXACT_CAUSES",
    "FIGURES",
    "FORMULAS",
    "OTHER",
    "Change",
    "Known",
    "Mix",
    "Share",
    "Shares",
    "differences",
    "error_of",
    "figures",
    "shares",
    "told",
]
