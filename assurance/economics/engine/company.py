"""The scenarios of several systems of one customer in one figure, year by year
(``docs/economics/spec-v1.md``, section 59).

Every scenario is drawn once for the same simulated years and only then are the years added.

- **One shared cause happens once.** Scenarios that a person says one cause brings (a provider,
  a supplier, an identity service) have their occurrences from ONE sequence of events. It comes
  at the highest of their yearly rates, and a scenario with a lower rate takes part in as many of
  them as its own rate asks for: whoever takes part at a low share takes part in no event that a
  higher one misses. So each scenario keeps its own stated frequency, and none is made up. Each
  system bears its own loss of the event; the losses are of different systems and are added.
- **One loss in two scenarios of ONE system is counted once a year**, at the larger, by the
  portfolio's rule (:func:`.portfolio.shared_events`). Across systems that rule is not asked: the
  loss of one system is never the loss of another.
- **One policy for several systems is settled once**: all their losses in the order of their time
  through the same terms, so its yearly maximum, and every other yearly term, is there once. One
  shared event is one loss to it. What it pays for an event is shared out to the systems by their
  part in the event's loss.
- **What each system adds**: its part of the average, its part of the worst years (each adds up
  to the whole), and the bad year of the whole without it.
- **What the sum of the single bad years would say** stands beside, because it is what people
  add up: each system alone, with the whole policy to itself.

One currency only. Pure: no Django, no database, no clock; every draw is from the one seed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal

import numpy as np

from . import distributions as dist
from . import insurance_draws as idr
from . import portfolio as ep
from . import scenario_simulation as ss
from . import simulation as sim
from .insurance_terms import Terms
from .money import decimal_text

SCHEMA = "mythos.economics.company-total/v1"
VERSION = "mythos.economics.company-draws/v1"
GROSS, RETAINED = "before_insurance", "after_insurance"
TIME_STREAM, COUNT_STREAM, MARK_STREAM = "@time", "@count", "@mark"
_PARTS = 2.0**32
REFUSALS: Mapping[str, str] = {
    "company_malformed": "the request is not in the form this route reads",
    "company_scenario_unknown": "no scenario of this customer that you can read has this id",
    "company_scenario_superseded": "a newer version has taken this scenario's place: name the one in force",
    "company_nothing_to_total": "no scenario named can be put into the figure: each is listed with its reason",
    "company_cause_twice": "a scenario is brought by one shared cause at most",
    "company_cause_timed": "this scenario's events come at frequencies of their own, so one cause cannot bring it as a whole",
    "company_policy_twice": "a scenario's policies are one with one other statement at most",
    "company_policy_missing": "this scenario states no list of policies with their terms, so it holds none that could be shared",
    "company_policies_differ": "the policies said to be one are stated with different terms: state them alike first",
}


class CompanyRefused(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {REFUSALS[code]}{f' ({detail})' if detail else ''}")


@dataclass(frozen=True)
class Member:
    scenario: str
    system: str
    si: ss.ScenarioInput


@dataclass(frozen=True)
class Cause:
    key: str
    scenarios: tuple[str, ...]


@dataclass
class _Held:
    """One scenario's draws: its moments, and at each moment each event's costs."""

    member: Member
    plan: ss._Plan
    counts: np.ndarray
    keys: np.ndarray
    gross: list[np.ndarray]
    retained: list[np.ndarray]
    costs: list[list[tuple[str, np.ndarray, np.ndarray | float | None]]]
    terms: Mapping[str, np.ndarray | float]


def same_terms(a: Terms, b: Terms) -> bool:
    """Whether two lists of policies say the same: every term and figure, whatever each cites."""
    def said(terms: Terms):
        return [(p.key, p.covers, p.above, p.excludes, p.unclear, p.share_of, p.order, p.defence, p.defence_inside,
                 {role: (f.unit, f.low, f.base, f.high) for role, f in p.figures.items()})
                for p in sorted(terms.policies, key=lambda one: one.key)]
    return said(a) == said(b)


def timed(si: ss.ScenarioInput) -> bool:
    """Whether some event of ``si`` comes at a frequency of its own."""
    return ss.plan(si).occurrence is not None


def _times(counts: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """The moment of each occurrence, as its year and its part of the year, in order."""
    keys = np.repeat(np.arange(counts.size, dtype=np.float64), counts) + np.floor(rng.random(int(counts.sum())) * _PARTS) / _PARTS
    keys.sort(kind="stable")
    return keys


def _held_to(rates: np.ndarray, what: str) -> np.ndarray:
    if not np.isfinite(rates).all() or rates.max(initial=0.0) > dist.MAX_COUNT_MEAN:
        raise sim.SimulationRefused("events_over_limit", f"{what}: a year's rate above {dist.MAX_COUNT_MEAN:g}")
    return rates


def _of_a_cause(cause: Cause, plans: Mapping[str, ss._Plan], seed: int, draws: int) -> tuple[dict, np.ndarray]:
    """``({scenario: (its counts, its moments)}, the cause's own counts)``."""
    owner = f"cause:{cause.key}"
    # The same sub-stream for each: where two scenarios state one frequency, one rate is drawn.
    rates = {sid: _held_to(ep._rates(plans[sid].frequency.distribution, ep.OwnedRandom(seed, owner).stream(ep.RATE_STREAM), draws), sid)
             for sid in cause.scenarios}
    highest = np.max(list(rates.values()), axis=0)
    random = ep.OwnedRandom(seed, owner)
    counts = random.stream(COUNT_STREAM).poisson(highest).astype(np.int64, copy=False)
    keys = _times(counts, random.stream(TIME_STREAM))
    marks = random.stream(MARK_STREAM).random(keys.size)
    found = {}
    for sid, own in rates.items():
        share = np.divide(own, highest, out=np.zeros(draws), where=highest > 0.0)
        takes = marks < np.repeat(share, counts)
        found[sid] = (sim.compound_annual(counts, takes.astype(np.float64)).astype(np.int64), keys[takes])
    return found, counts


def _draw(member: Member, p: ss._Plan, brought: tuple[np.ndarray, np.ndarray] | None, seed: int, draws: int, check_time) -> _Held:
    owner = f"scenario:{member.scenario}"
    random, aside = ep.OwnedRandom(seed, owner), {}
    if p.occurrence is not None:
        s = ss._sample(p, seed, draws, check_time, random=random, aside=aside)
        years = np.repeat(np.arange(draws, dtype=np.float64), s.counts)
        keys = _times(s.counts, random.stream(TIME_STREAM)) if s.moments is None or s.moments.times is None else years + s.moments.times
    else:
        if brought is None:
            rates = _held_to(ep._rates(p.frequency.distribution, random.stream(ep.RATE_STREAM), draws), member.scenario)
            counts = random.stream(COUNT_STREAM).poisson(rates).astype(np.int64, copy=False)
            keys = _times(counts, random.stream(TIME_STREAM))
        else:
            counts, keys = brought
        s = ss._sample(p, seed, draws, check_time, random=random, counts=counts, aside=aside)
    costs: list[list] = [[] for _ in p.si.events]
    for index, c in enumerate(p.components):
        if c.estimated and c.cash:
            costs[c.event].append((c.component.family, s.components[index], aside["hours"].get(index)))
    gross = [line[ss.GROSS_CASH] for line in s.events]
    retained = [line[ss.GROSS_CASH] if line[ss.RETAINED_CASH] is None else line[ss.RETAINED_CASH] for line in s.events]
    return _Held(member, p, s.counts, keys, gross, retained, costs, aside["terms"])


def _yearly(held: _Held, vector: np.ndarray) -> np.ndarray:
    return sim.compound_annual(held.counts, vector)


def _once_in_a_system(held: Mapping[str, _Held], joined: Sequence[ep.Joined], draws: int) -> list[dict]:
    """Of one loss that several scenarios of one system hold, only the larger of a year stays."""
    said = []
    for one in joined:
        sets = ep.counted_sets(one)
        if sets is None:
            raise ep.PortfolioRefused("shared_too_complex", f"the shared loss event of {one.events[0].order}")
        at = [(held[e.scenario], [x.loss_event_id for x in held[e.scenario].member.si.events].index(e.event_key)) for e in one.events]
        years = [_yearly(h, h.gross[i]) for h, i in at]
        totals = np.stack([ep.ordered_sum([years[i] for i in chosen], draws) for chosen in sets])
        winner = np.argmax(totals, axis=0)
        for place, (h, i) in enumerate(at):
            stays = np.isin(winner, [n for n, chosen in enumerate(sets) if place in chosen]).astype(np.float64)
            keep = np.repeat(stays, h.counts)
            h.gross[i], h.retained[i] = h.gross[i] * keep, h.retained[i] * keep
            h.costs[i] = [(family, amount * keep, hours) for family, amount, hours in h.costs[i]]
        said.append({"events": [list(e.order) for e in one.events], "by": list(one.by),
                     "years_with_a_loss": int(np.count_nonzero(totals.max(axis=0) > 0.0))})
    return said


def _settled(group: Sequence[_Held], brought_by: Mapping[str, str], draws: int, check_time) -> tuple[dict[str, np.ndarray], idr.Outcome]:
    """``({scenario: what the policies paid for it each year}, what they did)``: every loss of
    ``group`` through one list of policies, whose yearly terms are there once."""
    terms = group[0].member.si.insurance
    moments = np.unique(np.concatenate([h.keys for h in group]))
    counts = np.bincount(np.floor(moments).astype(np.int64), minlength=draws).astype(np.int64)
    n = moments.size

    def spread_out(value, places):
        if value is None or isinstance(value, float):
            return value
        out = np.zeros(n)
        out[places] = value
        return out

    at = {h.member.scenario: np.searchsorted(moments, h.keys) for h in group}
    merged: dict[tuple, list] = {}
    for h in group:
        sid = h.member.scenario
        for index in range(len(h.gross)):
            # One shared event is one loss to the insurer; every other event is one of its own.
            merged.setdefault((brought_by[sid],) if sid in brought_by else (sid, index), []).append((h, index))
    losses, parts = [], []
    for events in merged.values():
        whole, costs = np.zeros(n), []
        for h, index in events:
            places = at[h.member.scenario]
            whole += spread_out(h.gross[index], places)
            costs += [(family, spread_out(amount, places), spread_out(hours, places)) for family, amount, hours in h.costs[index]]
        losses.append(idr.Loss(whole, tuple(costs)))
        parts.append(events)
    outcome = idr.apply(terms, group[0].terms, counts, losses, check_time)
    paid = {h.member.scenario: np.zeros(draws) for h in group}
    for loss, events, recovery in zip(losses, parts, outcome.recoveries, strict=True):
        share = np.divide(recovery, loss.gross, out=np.zeros(n), where=loss.gross > 0.0)
        for h, index in events:
            sid = h.member.scenario
            paid[sid] += _yearly(h, h.gross[index] * share[at[sid]])
    return paid, outcome


def _sum(vectors, draws: int) -> np.ndarray:
    return ep.ordered_sum(list(vectors), draws)


def _text(value: float) -> str:
    return dist.float_text(value)


def run(members: Sequence[Member], causes: Sequence[Cause], policies: Sequence[tuple[str, ...]], joined: Sequence[ep.Joined], *,
        seed: int, draws: int, severe_percentile: Decimal, currency: str, line: Mapping | None = None,
        check_time: Callable[[str], None] = lambda stage: None) -> dict:
    """The whole, each system's part of it, and what the sum of the single bad years would say.
    ``policies``: the scenarios whose list of policies is one, a tuple for each. ``joined``: the
    losses that scenarios of one system share. ``line``: the line accepted for the whole."""
    members = sorted(members, key=lambda one: one.scenario)
    plans = {m.scenario: ss.plan(m.si) for m in members}
    for m in members:
        p = plans[m.scenario]
        if p.frequency is None and p.occurrence is None:
            raise ep.PortfolioRefused("no_annual_loss", m.scenario)
        if m.si.currency != currency:
            raise CompanyRefused("company_malformed", f"{m.scenario} is in {m.si.currency}, and nothing is converted here")
    brought_by: dict[str, str] = {}
    for cause in causes:
        for sid in cause.scenarios:
            if sid in brought_by:
                raise CompanyRefused("company_cause_twice", sid)
            if plans[sid].occurrence is not None:
                raise CompanyRefused("company_cause_timed", sid)
            brought_by[sid] = f"cause:{cause.key}"
    held: dict[str, _Held] = {}
    cause_records, brought, values = [], {}, 0
    for cause in sorted(causes, key=lambda one: one.key):
        found, counts = _of_a_cause(cause, plans, seed, draws)
        brought.update(found)
        cause_records.append({"key": cause.key, "happens": int(counts.sum()), "years_with_one": int(np.count_nonzero(counts)), "of_years": draws,
                              "takes_part": {sid: int(own.sum()) for sid, (own, _) in found.items()}})
    check_time("shared causes")
    for m in members:
        one = held[m.scenario] = _draw(m, plans[m.scenario], brought.get(m.scenario), seed, draws, check_time)
        values += one.keys.size * (2 + sum(2 + 2 * len(costs) for costs in one.costs)) + 8 * draws
        if values > sim.MAX_VALUES:
            raise sim.SimulationRefused("values_over_budget", f"{values} values; at most {sim.MAX_VALUES}")
        check_time(f"scenario {m.scenario}")
    hasher = hashlib.sha256()
    for sid, one in held.items():
        ep._hash(hasher, f"{sid}/counts", one.counts)
        for index, vector in enumerate(one.gross):
            ep._hash(hasher, f"{sid}/{index}", vector)
    once = _once_in_a_system(held, joined, draws)

    gross = {sid: _sum((_yearly(h, v) for v in h.gross), draws) for sid, h in held.items()}
    # Each system alone: its own scenarios that share a policy share it there too.
    alone: dict[str, np.ndarray] = {}
    shared = {sid: number for number, group in enumerate(policies) for sid in group}
    together: dict[tuple, list[_Held]] = {}
    for sid, h in held.items():
        if h.member.si.insurance is None:
            alone[sid] = _sum((_yearly(h, v) for v in h.retained), draws)
        else:
            together.setdefault((h.member.system, shared.get(sid, sid)), []).append(h)
    for group in together.values():
        for sid, amounts in _settled(group, brought_by, draws, check_time)[0].items():
            alone[sid] = np.maximum(gross[sid] - amounts, 0.0)
    retained, policy_records = dict(alone), []
    for group in policies:
        paid, outcome = _settled([held[sid] for sid in sorted(group)], brought_by, draws, check_time)
        for sid, amounts in paid.items():
            retained[sid] = np.maximum(gross[sid] - amounts, 0.0)
        each = _sum((gross[sid] - alone[sid] for sid in sorted(group)), draws)
        policy_records.append({
            "scenarios": sorted(group),
            "policies": [{"key": key, "paid_on_average": _text(sim._fsum(amounts) / draws),
                          "yearly_maximum_used_up_in_years": int(np.count_nonzero(outcome.used_up[key])) if key in outcome.used_up else None,
                          "of_years": draws} for key, amounts in outcome.paid.items()],
            "paid_on_average": _text(sim._fsum(_sum(outcome.paid.values(), draws)) / draws),
            "paid_on_average_if_each_had_it_to_itself": _text(sim._fsum(each) / draws),
        })
    systems = sorted({m.system for m in members})
    of_system = {system: [m.scenario for m in members if m.system == system] for system in systems}
    insured = any(m.si.insured for m in members)

    def by_system(vectors: Mapping[str, np.ndarray]) -> dict[str, np.ndarray]:
        return {system: _sum((vectors[sid] for sid in sids), draws) for system, sids in of_system.items()}

    def inputs(sids) -> list:
        return [r for sid in sids for r in ss._headline_inputs(plans[sid])]

    def block(vector: np.ndarray, sids) -> dict:
        made = ss._block(vector, currency=currency, severe=severe_percentile, annual=True, inputs=inputs(sids))
        return {key: made[key] for key in ("mean", "standard_error_of_mean", "p50", "p90", "severe_plausible", "mean_undefined")}

    k = ep.tail_draws(draws, severe_percentile)
    everyone = list(held)
    lines, worst = {}, {}
    for name, vectors, single in ((GROSS, gross, gross), (RETAINED, retained, alone)):
        if name == RETAINED and not insured:
            continue
        mine = by_system(vectors)
        total = _sum((mine[system] for system in systems), draws)
        worst[name] = total
        whole = block(total, everyone)
        order = np.argsort(total, kind="stable")[draws - k:]
        parts = []
        for system in systems:
            own = by_system(single)[system]
            others = [one for one in systems if one != system]
            without = None
            if others and name == GROSS:
                without = block(_sum((mine[one] for one in others), draws), [sid for one in others for sid in of_system[one]])["severe_plausible"]
            known = whole["mean"] is not None
            parts.append({
                "system": system, "scenarios": of_system[system],
                "alone": {key: value for key, value in block(own, of_system[system]).items() if key in ("mean", "severe_plausible")},
                "adds_to_the_average": _text(sim._fsum(mine[system]) / draws) if known else None,
                "adds_to_the_worst_years": _text(sim._fsum(mine[system][order]) / k) if known else None,
                "bad_year_of_the_others": without,
            })
        single_bad = sum((Decimal(part["alone"]["severe_plausible"]) for part in parts), Decimal(0))
        lines[name] = {
            **whole, "average_of_the_worst_years": _text(sim._fsum(total[order]) / k) if whole["mean"] is not None else None,
            "worst_years": k, "of_years": draws, "systems": parts,
            "sum_of_the_single_bad_years": decimal_text(single_bad),
            "that_sum_is_off_by": decimal_text(single_bad - Decimal(whole["severe_plausible"])),
        }
        ep._hash(hasher, name, total)
        check_time(f"summary {name}")
    held_line = None
    if line is not None:
        measure = line["measure"] if line["measure"] in worst else GROSS
        above = int(np.count_nonzero(worst[measure] > float(line["amount"])))
        held_line = {"measure": measure, "years_above": above, "of_years": draws, "chance": decimal_text(Decimal(above) / draws),
                     "accepted": line["chance"], "over_the_line": Decimal(above) / draws > Decimal(line["chance"]),
                     "no_policy_so_before_insurance": measure != line["measure"]}
    record = {
        "schema": SCHEMA, "version": VERSION, "seed": str(seed), "draws": draws, "currency": currency,
        "severe_percentile": decimal_text(severe_percentile), "headline": RETAINED if insured else GROSS, "lines": lines,
        "causes": cause_records, "policies": policy_records, "one_loss_in_two_scenarios": once, "line": held_line,
        "outcomes_sha256": "sha256:" + hasher.hexdigest(),
    }
    ss.no_float(record)
    return record


__all__ = ["GROSS", "REFUSALS", "RETAINED", "SCHEMA", "VERSION", "Cause", "CompanyRefused", "Member", "run", "same_terms", "timed"]
