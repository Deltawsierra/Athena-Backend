"""What to measure next (``docs/economics/spec-v1.md``, section 56): which unknown, once known,
would most change a decision. The thin Django half of :mod:`.engine.information`.

Two decisions are read, each only where somebody recorded what it takes:

- **over or under an accepted line** (section 40): for each line in force, whether the chance of a
  year above its amount passes the accepted chance;
- **which repairs to buy** (section 48): of a recorded list, a budget and a number of years, the
  set within the budget for which its cost and the loss it leaves come to least together.

For each input it says how likely knowing it changes the decision, what today's decision costs on
average where it does, the error of that, and how the product can measure it, with the route.
Without a line and without a list there is no decision: then it says so, and gives only which
inputs move the figure most, by the sensitivity analysis (section 26.1).

**What can be known.** A figure drawn once a year stands for one value nobody knows, and can be
learnt. So can the RATE of an event; how many times it comes in one year is chance and cannot. A figure drawn
anew for every occurrence has no one value to learn. One stated as a single number is
not uncertain on record, however little stands behind it: nothing can be said of it, and it is
listed as that. What was measured already is asked as well, where it is still wide.

Nothing is recorded, no figure changes, and nothing here is on a stop path. The drawing modules
(and numpy) are imported only inside :func:`measure_next`.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal

from django.urls import reverse
from django.utils import timezone

from assurance.models import Deployment

from . import repairs, report, simulation_service, tolerance
from .engine import repairs as er
from .engine.money import Money
from .models import FinancialScenario, FinancialValidityCard, RepairList

SCHEMA = "mythos.economics.measure-next/v1"
#: The most scenarios one answer draws, inputs it works out for one decision, sets it chooses among
#: and simulated years it reads.
MOST_SCENARIOS = er.MAX_SCENARIOS
MOST_INPUTS = 40
MOST_SETS = 12
MOST_YEARS = 100_000
#: Without a decision: how many inputs that move the figure are shown for each scenario.
MOST_MOVERS = 10

ASSUMED_SOURCES = frozenset({"EXPERT_ESTIMATE", "INDUSTRY_BENCHMARK", "UNKNOWN"})
NO_DIFFERENCE = "Knowing it makes no difference that can be told."
NO_DECISION = (
    "There is no decision to inform: no accepted line in force can be held against a run, and no list of repairs with a "
    "budget was named. So nobody can say what knowing an input is worth. Shown is only which inputs move the figure most."
)
NOT_THIS = (
    "each input is asked alone: two together can matter where neither does by itself",
    "it is what knowing the input exactly would be worth at most; a measurement tells less",
    "what a measurement costs is not known here and is not taken off",
    "a line has no price: what a wrong reading of it costs is given as a distance in chance, not in money",
    "it rests on the ranges stated today: an input whose range is too narrow looks worth less than it is",
)


@dataclass(frozen=True)
class Input:
    """One figure that can be learnt: its value in every simulated year."""

    name: str
    scenario: str | None
    kind: str  # figure, rate, effect or cost
    unit: str
    sources: tuple[str, ...]
    drawn: object
    option: str | None = None


@dataclass
class _Drawn:
    """One scenario's years and every figure of them."""

    scenario: FinancialScenario
    currency: str
    insured: bool
    complete: bool
    lines: tuple  # each year's loss before and after insurance
    inputs: list[Input]
    single: list[dict] = field(default_factory=list)
    each_time: list[dict] = field(default_factory=list)


# ------------------------------------------------------------ how it can be measured


def _door(deployment: Deployment, *names: str, **more) -> dict | None:
    """The first of these routes the service has."""
    from django.urls import NoReverseMatch

    for name in names:
        try:
            return {"name": name, "address": reverse(name, kwargs={"uuid": deployment.uuid, **more})}
        except NoReverseMatch:
            continue
    return None


_OUTSIDE = ("outage", "without_ai", "interruption", "disruption", "standstill", "provider")
_BILL = ("spending_cap", "abuse_hours", "billed_use", "abuse_load", "extra_units", "until_noticed")
_ATTACK = ("success", "attempts", "mistake", "paid_out", "wrong_decision")


def how(deployment: Deployment, one: Input) -> list[dict]:
    """The ways the product has to measure an input, each with its door, the most direct first."""
    said = one.name.rsplit(".", 1)[-1]
    tests = ("deployment-economics-measured-values", "deployment-measured-runs")
    found = []

    def by(what: str, *names: str, **more) -> None:
        door = _door(deployment, *names, **more)
        if door is not None:
            found.append({"by": what, "door": door})

    if one.kind == "effect":
        by("a retest of what the repair mends, then a new list that cites it", "deployment-economics-repairs")
        return found
    if one.kind == "cost":
        by("an offer from whoever would do the work, then a new list with its price", "deployment-economics-repairs")
        return found
    if one.kind == "rate":
        by("counting the attempts and what came of them in your own records", "deployment-economics-scenario-frequency-evidence",
           scenario=one.scenario)
    if said.startswith("insurance_"):
        by("reading it in the policy, then a new version of your figures", "deployment-economics-parameter-set")
        return found
    if any(word in said for word in _BILL):
        by("the bill test, on a copy or with permission", *tests)
    if any(word in said for word in _ATTACK):
        by("the money test or a retest, on a copy", *tests)
    if any(word in said for word in _OUTSIDE):
        by("the provider's own history of outages", "deployment-economics-provider-outages")
    by("the ledger of real losses, as they come", "deployment-economics-losses")
    if one.unit == "ratio" and len(found) == 1:
        by("a measured run", *tests)
    return found


# ------------------------------------------------------------ the draws


def _draw(scenario: FinancialScenario, si, *, seed: int, draws: int, alone: bool, check_time: Callable[[str], None]) -> _Drawn:
    """The scenario's years as its own run draws them, with the value every figure had in each."""
    import numpy as np

    from .engine import occurrence_draws as od
    from .engine import portfolio as ep
    from .engine import scenario_simulation as ss
    from .engine import simulation as sim

    uuid, p = str(scenario.uuid), ss.plan(si)
    if not p.annual:
        raise er.RepairsRefused("repairs_no_yearly_loss", f"{uuid}: no frequency")

    def fresh():
        return sim.RunRandom(seed) if alone else ep.OwnedRandom(seed, f"scenario:{uuid}")

    aside: dict = {"yearly": {}}
    sample = ss._sample(p, seed, draws, check_time, random=fresh(), aside=aside)
    gross, kept = sample.annual[ss.GROSS_CASH], sample.annual[ss.RETAINED_CASH]
    drawn = _Drawn(scenario, si.currency, si.insured, all(c.estimated for c in p.components if c.cash),
                   (gross, gross if kept is None else kept), [])

    def sources(r) -> tuple[str, ...]:
        parts = r.contributors or (r,)
        return tuple(sorted({one.parameter.source_type.value for one in parts}))

    def add(r, kind: str, values) -> None:
        if isinstance(values, np.ndarray) and values.shape == (draws,) and values.min() < values.max():
            drawn.inputs.append(Input(r.name, uuid, kind, r.parameter.unit.value, sources(r), values))
        else:
            drawn.single.append({"scenario": uuid, "name": r.name, "source_types": list(sources(r))})

    by_term = {name: aside["terms"].get(role) for role, name in p.terms.items()}
    for name in sorted(p.resolved):
        r = p.resolved[name]
        if r.drawn and r.variation != ss.SHARED:
            drawn.each_time.append({"scenario": uuid, "name": name})
        else:
            add(r, "figure", aside["yearly"].get(name, by_term.get(name)) if r.drawn else None)
    if p.occurrence is None:
        add(p.frequency, "rate", od._rates_given(p.frequency.distribution, sample.counts,
                                                 fresh().stream(od.stream(f"rate/{od.SCENARIO}"))))
        return drawn
    leads = {lead.frequency.name: lead for lead in p.occurrence.leads if lead.parts is None}
    for r in p.frequencies():
        lead = leads.get(r.name)
        if lead is None:
            add(r, "figure", ss._draw(r, fresh(), draws))
            continue
        counts = np.asarray(r.distribution.sample(fresh().stream(lead.stream), draws), dtype=np.int64)
        add(r, "rate", od._rates_given(r.distribution, counts, fresh().stream(od.stream(f"rate/{lead.key}"))))
    return drawn


# ------------------------------------------------------------ what each input is worth


def _asked(deployment: Deployment, key: str, inputs: Sequence[Input], gains, *, seed: int, check_time, shown: Callable[[float], str],
           what: Callable[[float], str], turns: Callable[[int], str]) -> dict:
    """Every input against one decision: ``gains`` is how much better each other choice did, by year."""
    import numpy as np

    from .engine import information, portfolio

    def moves(one: Input) -> float:
        return max(abs(float(np.corrcoef(one.drawn, gains[:, j])[0, 1])) if gains[:, j].std() > 0 else 0.0
                   for j in range(gains.shape[1]))

    taken = list(inputs)
    if len(taken) > MOST_INPUTS:
        taken = sorted(taken, key=lambda one: (-moves(one), one.name))[:MOST_INPUTS]
    rows = []
    for one in taken:
        named = f"{one.scenario or ''}/{one.option or ''}/{one.name}"
        found = information.worth(one.drawn, gains, check_time=check_time,
                                  random=portfolio.OwnedRandom(seed, f"information:{key}:{named}").stream("weights"))
        row = {"name": one.name, "scenario": one.scenario, "option": one.option, "kind": one.kind, "unit": one.unit,
               "source_types": list(one.sources), "standing": "assumed" if set(one.sources) & ASSUMED_SOURCES else "on record",
               "makes_a_difference": found.told, "chance_it_changes_the_decision": None, "when_it_does_today_costs": None,
               "worth_on_average": shown(found.value), "error": shown(found.error), "noise": shown(found.noise),
               "turns_to": None, "says": NO_DIFFERENCE, "how_to_measure": how(deployment, one)}
        if found.told:
            best = max(range(len(found.turns_to)), key=found.turns_to.__getitem__)
            row.update(chance_it_changes_the_decision=f"{found.chance:.3f}", when_it_does_today_costs=shown(found.when_wrong),
                       turns_to=turns(best),
                       says=f"In {found.chance:.1%} of {gains.shape[0]} simulated years its value would change the decision, "
                            f"mostly to: {turns(best)}. {what(found.when_wrong)}")
        rows.append((found.told, found.value, row))
    rows.sort(key=lambda r: (not r[0], -r[1], r[2]["scenario"] or "", r[2]["name"]))
    first = rows[0][2] if rows and rows[0][0] else None
    return {
        "inputs": [row for _, _, row in rows], "inputs_not_worked_out": len(inputs) - len(taken),
        "measure_first": None if first is None else {k: first[k] for k in ("name", "scenario", "option", "says", "how_to_measure")},
        "says": f"Measure this first: {first['name']}{' (' + first['option'] + ')' if first['option'] else ''}." if first else
        "No single input, once known, would change this decision by anything that can be told.",
    }


def _points(value: float) -> str:
    return f"{value:.6f}"


def _lines(deployment: Deployment, drawn: Mapping[str, _Drawn], left_out: Sequence[dict], *, asked: FinancialScenario | None,
           seed: int, check_time) -> tuple[list[dict], list[dict]]:
    """Each accepted line in force as a decision: over it, or under it."""
    import numpy as np

    from .engine import portfolio as ep

    standing, _ = tolerance.standing_lines(deployment.pk, timezone.now().date())
    out, not_read = [], []
    for row, _second in standing:
        said, uuid = row.said, str(row.uuid)
        covers = None if row.scenario_id is None else tolerance.whole_scenario(row.scenario_id)
        sides = [d for d in drawn.values() if covers is None or d.scenario.pk in covers]
        at = 0 if tolerance.MEASURES[said["measure"]] == "gross_cash" else 1
        why = None
        if covers is not None and asked is not None and asked.pk not in covers:
            continue
        if covers is None and asked is not None:
            why = "the line is for the whole system and one scenario was asked for"
        elif not sides:
            why = "no scenario it covers has a run that can be read"
        elif any(d.currency != said["currency"] for d in sides):
            why = "the line is in another currency than the loss"
        elif at and not all(d.insured for d in sides):
            why = "not every scenario states a policy"
        elif len(sides) > 1:
            try:
                repairs._apart({str(d.scenario.uuid): d.scenario for d in sides}, ep)
            except er.RepairsRefused:
                why = "two scenarios hold the same loss event, which would count twice"
        if why:
            not_read.append({"line": uuid, "why": why})
            continue
        years = ep.ordered_sum([d.lines[at] for d in sides], sides[0].lines[at].size)
        above, accepted = years > float(said["amount"]), float(Decimal(said["chance"]))
        found = float(above.mean())
        over = found > accepted
        gains = (accepted - above.astype(np.float64)) * (1.0 if over else -1.0)
        now, other = ("over the line", "under the line") if over else ("under the line", "over the line")
        served = _asked(deployment, f"line:{uuid}", [one for d in sides for one in d.inputs], gains[:, None], seed=seed,
                        check_time=check_time, shown=_points, turns=lambda _, other=other: other,
                        what=lambda v: f"The chance then lies {v * 100:.2f} points on the other side of the line on average.")
        reason = None
        if not all(d.complete for d in sides):
            reason = "a part of the loss is unknown, and an unknown is not a nought"
        elif covers is None and left_out:
            reason = "some scenarios could not be read and are not in this figure"
        out.append({
            "decision": "over or under an accepted line", "line": uuid,
            "for": "the whole system" if covers is None else "one scenario", "scenarios": [str(d.scenario.uuid) for d in sides],
            "accepted_chance": said["chance"], "amount": said["amount"], "currency": said["currency"],
            "measure": tolerance.WORDS[tolerance.MEASURES[said["measure"]]],
            "today": now, "chance_found": _points(found), "years_above": int(above.sum()), "years": int(above.size),
            "careful": reason, "unit_of_worth": "chance", **served})
    return out, not_read


def _repairs(deployment: Deployment, row: RepairList, *, budget: Money, years: int, seed: int, policy: str, draws: int,
             drawn: dict[str, _Drawn], time_left: float, check_time) -> dict:
    """Which set to buy, as a decision: the set within the budget whose cost and remaining loss are
    least together, the rule by which section 48 says when more money no longer helps."""
    import numpy as np

    from .engine import scenario_simulation as ss

    answer = repairs._Answer(deployment, row, budget=budget, years=years, seed=seed, policy=policy, draws=draws, time_budget=time_left)
    line = len(answer.lines) - 1
    head = {"decision": "which repairs to buy", "list": str(row.uuid), "budget": answer.shown(budget.amount),
            "currency": answer.currency, "for_years": years, "measure": answer.lines[line].replace("_", " "),
            "rule": "the set within the budget for which its cost and the loss it leaves come to least together",
            "unit_of_worth": answer.currency}
    fits = [m for m in answer.masks if answer.board.cost(m) <= budget.amount]
    if len(fits) < 2:
        return {**head, "today": None, "inputs": [], "inputs_not_worked_out": 0, "measure_first": None,
                "says": "The budget leaves no choice between two sets, so there is no decision that knowing an input could change."}
    costs, inputs, single = [], [], []
    for i, held in enumerate(answer.options):
        option, key = held[0][1], answer.entries[i]["key"]
        parts, still = answer.rd.drawn_costs({"once": option.implementation_cost, "yearly": option.recurring_cost}, key, seed, draws)
        costs.append(np.broadcast_to(np.asarray(parts["once"]) + years * np.asarray(parts["yearly"]), (draws,)))
        for name, said in (("once", "what it costs once"), ("yearly", "what it costs a year")):
            stated = {"once": option.implementation_cost, "yearly": option.recurring_cost}[name]
            if isinstance(parts[name], np.ndarray):
                inputs.append(Input(said, None, "cost", "money", (stated.source_type.value,), parts[name], key))
            else:
                single.append({"scenario": None, "option": key, "name": said, "source_types": [stated.source_type.value],
                               "why": "a range with no spread stated" if name in still else "one number"})
    for side in answer.study.sides:
        if side.scenario not in drawn:
            drawn[side.scenario] = _draw(answer.scenarios[side.scenario], side.si, seed=seed, draws=draws,
                                         alone=len(answer.scenarios) == 1, check_time=check_time)
        inputs += drawn[side.scenario].inputs
        for i, (plan, fresh) in sorted(side.effects.items()):
            for r, said in ((plan.frequency if plan.keeps else None, "how many losses it stops"),
                            (plan.magnitude if plan.scales else None, "how much smaller it makes them")):
                if r is None:
                    continue
                given = {"scenario": side.scenario, "option": answer.entries[i]["key"], "name": said}
                if r.drawn:
                    inputs.append(Input(said, side.scenario, "effect", "ratio", (r.parameter.source_type.value,),
                                        ss.draw_reduction(r, fresh(), draws), answer.entries[i]["key"]))
                else:
                    single.append({**given, "source_types": [r.parameter.source_type.value], "why": "one number"})

    mean_cost = [float(c.mean()) for c in costs]

    def total(mask: int) -> float:
        return answer.value(mask, repairs.EXPECTED, line) + sum(mean_cost[i] for i in er.bits(mask))

    near = sorted(fits, key=lambda m: (total(m), answer.board.cost(m), m))[:MOST_SETS]
    today, others = near[0], near[1:]

    def by_year(mask: int):
        lost = sum(days * answer.study.years(mask & at_work)[line] for days, at_work in answer.segments) / er.DAYS_A_YEAR
        return lost + sum((costs[i] for i in er.bits(mask)), np.zeros(draws))

    held = by_year(today)
    gains = np.column_stack([held - by_year(m) for m in others])
    served = _asked(deployment, f"repairs:{row.uuid}", inputs, gains, seed=seed, check_time=check_time,
                    shown=lambda v: answer.shown(Decimal(repr(v))), turns=lambda j: answer._in_words(others[j]),
                    what=lambda v: f"Today's choice then costs {answer.shown(Decimal(repr(v)))} {answer.currency} more than the "
                                   f"better one on average, over {years} year(s).")
    best = er.pick(fits, lambda m: answer.value(m, repairs.EXPECTED, line), answer.board.cost)
    return {**head, "today": answer.board.names(today), "today_says": answer._in_words(today),
            "same_as_the_set_that_lowers_the_loss_most": best == today, "sets_compared": len(near), "sets_within_the_budget": len(fits),
            "required_first": answer.board.names(answer.starts[0]), "stated_as_one_number": single, **served}


def _movers(scenario: FinancialScenario) -> dict:
    """Which inputs move a scenario's figure most: the analysis its run's card holds."""
    result = report.latest_exposure_run(scenario)
    card = None if result is None else FinancialValidityCard.objects.filter(simulation=result).first()
    ranked = [] if card is None or not card.sensitivity else card.sensitivity.get("ranked") or []
    return {"scenario": str(scenario.uuid), "title": scenario.title,
            "inputs": [{key: one.get(key) for key in ("name", "rank", "importance", "direction", "source_types")}
                       for one in ranked[:MOST_MOVERS]],
            "says": "by their share of the figure's spread (rank correlation), not by what knowing them is worth" if ranked
            else "no analysis of a run is on record"}


# ------------------------------------------------------------ the answer


def measure_next(deployment: Deployment, *, seed: int, policy: str, draws: int, time_budget: float,
                 scenario: FinancialScenario | None = None, question: tuple[RepairList, Money, int] | None = None) -> dict:
    """The document. ``question``: a recorded list, a budget and the years. Records nothing."""
    from .engine import information
    from .engine import scenario_simulation as ss
    from .engine import simulation as sim
    from .engine.distributions import DistributionRefused
    from .paths import _current

    if draws > MOST_YEARS:
        raise er.RepairsRefused("repairs_over_limit", f"{draws} simulated years; at most {MOST_YEARS} are read here")
    deadline = time.monotonic() + time_budget

    def check_time(stage: str) -> None:
        if time.monotonic() > deadline:
            raise ss.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

    every = _current(deployment) if scenario is None else [scenario]
    drawn, left_out, ready = {}, [], {}
    if tolerance.standing_lines(deployment.pk, timezone.now().date())[0]:
        for row in every[:MOST_SCENARIOS]:
            try:
                repairs._ready(row)
                ready[str(row.uuid)] = (row, simulation_service.load_input(row))
            except er.RepairsRefused as refused:
                left_out.append({"scenario": str(row.uuid), "why": refused.detail})
        left_out += [{"scenario": str(row.uuid), "why": f"at most {MOST_SCENARIOS} scenarios are read"} for row in every[MOST_SCENARIOS:]]
    for uuid, (row, si) in sorted(ready.items()):
        try:
            drawn[uuid] = _draw(row, si, seed=seed, draws=draws, alone=len(ready) == 1, check_time=check_time)
        except (er.RepairsRefused, ss.ScenarioSimulationRefused, sim.SimulationRefused, DistributionRefused) as refused:
            if refused.code == "time_over_budget":
                raise
            left_out.append({"scenario": uuid, "why": refused.detail or refused.code})
    decisions, not_read = _lines(deployment, drawn, left_out, asked=scenario, seed=seed, check_time=check_time)
    if question is not None:
        row, budget, years = question
        if not row.holds():
            raise er.RepairsRefused("repairs_not_verified", str(row.uuid))
        # The list's scenarios are drawn as its own question draws them: alone where there is one.
        mine = {effect["scenario"] for entry in row.said["options"] for effect in entry["effects"]}
        same = dict(drawn) if (len(ready) == 1) == (len(mine) == 1) else {}
        decisions.append(_repairs(deployment, row, budget=budget, years=years, seed=seed, policy=policy, draws=draws, drawn=same,
                                  time_left=max(0.0, deadline - time.monotonic()), check_time=check_time))
        drawn = {**same, **drawn}
    seen = list(drawn.values())
    document = {
        "schema": SCHEMA, "deployment": str(deployment.uuid),
        "question": {"seed": str(seed), "policy": policy, "simulated_years": draws,
                     "scenario": None if scenario is None else str(scenario.uuid)},
        "says": f"{len(decisions)} decision(s) looked at." if decisions else NO_DECISION,
        "decisions": decisions, "lines_not_read": not_read, "scenarios_not_read": left_out,
        "moves_the_figure_most": [_movers(row) for row in every[:MOST_SCENARIOS]] if not decisions else None,
        "cannot_be_asked": {
            "stated_as_one_number": [one for d in seen for one in d.single],
            "another_value_each_time": [one for d in seen for one in d.each_time],
            "says": "A figure stated as one number is not uncertain on record, so nothing can be said of what knowing it is worth. "
                    "State a range to have it asked. One that is another each time has no single value to learn.",
        },
        "method": {"name": information.METHOD, "reference": "doi:10.1177/0272989X13505910",
                   "noise": f"an input makes a difference only where its worth passes all of {information.SHUFFLES} shuffles of its own "
                            "draws, and twice its own error"},
        "limitations": list(NOT_THIS), "recorded": False,
    }
    document["digest"] = report.digest_of(document)
    return document


__all__ = ["how", "measure_next"]
