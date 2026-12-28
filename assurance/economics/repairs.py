"""The best repairs for a given sum (``docs/economics/spec-v1.md``, section 48): the thin
Django half of :mod:`.engine.repairs` and :mod:`.engine.repairs_draws`.

- :func:`stated_list` reads a list of repair options a person typed in and holds every option
  to what section 28 holds the one recorded option to (:mod:`.remediation_service`): its
  reductions admitted by the run's own rule, its dependencies and targets found in this
  deployment, a cited retest that shows the control held.
- :func:`best` answers for one stored list, a budget and one to five years: the best allowed
  set for the average loss and for a bad year, before and after insurance, the same with only
  measured effects, the curve and where more money no longer helps, how sure that is, and each
  set against the accepted line.

**What money does not decide.** The hard security veto (:func:`.remediation_service.veto`) is
read for every scenario on the list when the question is asked. An open hard finding, or one
whose standing cannot be read, that an option repairs is repaired in every set, whatever that
option returns, and its cost comes off the budget first; one that no option repairs is named.
An option that lowers a protection people rely on or removes a human approval, by its author's
own answer or by its cited retest, is set aside and never proposed.

Every scenario must be a current version with a run of its own that a total may sum. Nothing is
recorded by :func:`best` and nothing here is on a stop path; the drawing modules (and numpy) are
imported only inside it.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from decimal import Decimal
from itertools import pairwise

from assurance.models import Deployment

from . import remediation_service, report, simulation_service, tolerance
from .engine import remediation as engine_remediation
from .engine import repairs as er
from .engine.money import Money, compute, decimal_text
from .models import (
    CausalEffect,
    FinancialScenario,
    RemediationOption,
    RepairList,
    ScenarioBuild,
    SimulationResult,
)

EXPECTED, BAD_YEAR = "expected_loss", "bad_year"
AIMS = (EXPECTED, BAD_YEAR)
LINES = ("before_insurance", "after_insurance")
MEASURED, ASSUMED = "measured", "assumed"
#: Of a set of worlds, the share in which one set must beat another to be told apart from it.
TOLD_APART = 0.9
#: Sets tried in every world, per question: the nearest to the best that fit the budget with their
#: costs at base, at their highest and at their lowest.
NEAREST = (("base", 8), ("high", 4), ("low", 4))
ALSO_SHOWN = 3

NOT_THIS = (
    "a figure is a modelled mean or a modelled bad year, not a forecast and not a guaranteed saving",
    "options are taken to stop losses independently of each other; where they stop the same ones, a set saves less: "
    "'if_only_the_strongest_counts' says how much is left then",
    "work on every option begins on the first day, an option counts from the day it and what it needs work, and its "
    "yearly cost is paid from the first day; money is not discounted",
    "a bad year is the loss one year in twenty passes once every repair in the set works; the repairs' whole cost is "
    "held against one such year",
    "whether an option lowers a protection or removes a human approval is its author's own answer, and the cited "
    "retest's where there is one",
)


# ------------------------------------------------------------ the list


def _scenarios(deployment_id: int, uuids) -> dict[str, FinancialScenario]:
    found = {str(row.uuid): row for row in FinancialScenario.objects.filter(deployment_id=deployment_id, uuid__in=uuids)}
    missing = sorted(set(uuids) - set(found))
    if missing:
        raise er.RepairsRefused("repairs_scenario_unknown", ", ".join(missing))
    return found


def stated_list(deployment_id: int, body) -> dict:
    """The list ``body`` states in its one spelling, checked against this deployment's records."""

    def recorded(uuid: str) -> tuple[str, Mapping]:
        row = RemediationOption.objects.filter(deployment_id=deployment_id, uuid=uuid).first()
        if row is None:
            raise er.RepairsRefused("repairs_option_unknown", f"recorded option {uuid}")
        return str(FinancialScenario.objects.get(pk=row.scenario_id).uuid), row.document

    said = er.parse_list(body, recorded)
    rows = _scenarios(deployment_id, {one["scenario"] for entry in said["options"] for one in entry["effects"]})
    for entry in said["options"]:
        names: set[tuple[str, str]] = set()
        for uuid, option in er.options_of(entry):
            scenario = rows[uuid]
            remediation_service._check_reductions(option)
            remediation_service._check_spine(scenario, option)
            if option.observed_by is not None:
                held, reasons, _ = remediation_service.control_held(scenario, option.observed_by)
                if not held:
                    known = remediation_service.resolve_retest(scenario, option.observed_by) is not None
                    raise engine_remediation.RemediationRefused(
                        "retest_control_not_held" if known else "retest_unverifiable", "; ".join(reasons))
            names |= {("finding", f) for f in remediation_service._linked_findings(scenario)}
            names |= {("effect", k) for k in CausalEffect.objects.filter(scenario=scenario).values_list("effect_key", flat=True)}
        cited = entry["option"]["utility_evidence"]
        if cited is not None and all(remediation_service.resolve_retest(rows[one["scenario"]], cited) is None
                                     for one in entry["effects"]):
            raise engine_remediation.RemediationRefused("retest_unverifiable", "utility_evidence")
        for one in entry["repairs"]:
            if (one["kind"], one["id"]) not in names:
                raise er.RepairsRefused("repair_names_nothing", f"{entry['key']}: {one['kind']} {one['id']}")
    return said


# ------------------------------------------------------------ what must be repaired


def _duties(entries: Sequence[Mapping], scenarios: Mapping[str, FinancialScenario], open_mask: int) -> tuple[list[dict], list[int]]:
    """Each open hard finding (or effect) the scenarios rest on, with the options that repair it."""
    found: dict[tuple, dict] = {}
    for uuid, scenario in scenarios.items():
        said = remediation_service.veto(scenario)
        for state, held in (("open", said["blockers"]), ("cannot_be_read", said["unreadable"])):
            for one in held:
                kind, name = one["kind"], one["id"]
                key = (kind, name) if kind == "finding" else (kind, name, uuid)
                entry = found.setdefault(key, {"kind": kind, "id": name, "state": state, "why": one["reason"],
                                               "scenarios": [], "_mask": 0})
                entry["scenarios"].append(uuid)
                for i, option in enumerate(entries):
                    if {"kind": kind, "id": name} in option["repairs"] and \
                            uuid in {effect["scenario"] for effect in option["effects"]}:
                        entry["_mask"] |= 1 << i
    duties, masks = [], []
    for entry in found.values():
        mask = entry.pop("_mask") & open_mask
        entry["repaired_by"] = [entries[i]["key"] for i in er.bits(mask)]
        duties.append(entry)
        if mask:
            masks.append(mask)
    return duties, masks


# ------------------------------------------------------------ the answer


def _engine():
    from .engine import portfolio as ep
    from .engine import repairs_draws

    return ep, repairs_draws


def _ready(scenario: FinancialScenario) -> tuple[SimulationResult, dict]:
    uuid = str(scenario.uuid)
    if FinancialScenario.objects.filter(supersedes=scenario).exists():
        raise er.RepairsRefused("repairs_scenario_not_ready", f"{uuid} was replaced by a newer version")
    result = SimulationResult.objects.exposure_runs().filter(scenario=scenario).order_by("-id").first()
    document = None if result is None else report.build_report(result)
    if document is None or not report.may_be_totalled(document):
        why = report.NO_RESULT if document is None else document.get("banner_reason") or "its latest run may not be summed"
        raise er.RepairsRefused("repairs_scenario_not_ready", f"{uuid}: {why}")
    return result, document


def _apart(scenarios: Mapping[str, FinancialScenario], ep) -> None:
    """Refused where two scenarios hold one loss event (section 33's rule)."""
    from . import portfolio

    refs = []
    for scenario in scenarios.values() if len(scenarios) > 1 else ():
        refs += portfolio._event_refs(scenario, ScenarioBuild.objects.filter(scenario=scenario).first(), Decimal(1), ep)
    shared = ep.shared_events(refs)
    if shared:
        raise er.RepairsRefused("repairs_scenarios_share_an_event",
                                ", ".join(f"{e.scenario}/{e.event_key}" for e in shared[0].events))


class _Answer:
    """One question worked out: the figures of every set looked at, and the document they are served in."""

    def __init__(self, deployment: Deployment, row: RepairList, *, budget: Money, years: int, seed: int, policy: str,
                 draws: int, time_budget: float):
        self.deployment, self.row, self.budget, self.years = deployment, row, budget, years
        self.seed, self.policy, self.draws = seed, policy, draws
        deadline = time.monotonic() + time_budget
        ep, self.rd = _engine()
        from .engine import scenario_simulation as ss

        def check_time(stage: str) -> None:
            if time.monotonic() > deadline:
                raise ss.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

        self.entries = row.said["options"]
        self.currency = row.said["currency"]
        if budget.currency != self.currency:
            raise er.RepairsRefused("repairs_currency_mixed", f"{budget.currency}, {self.currency}")
        self.scenarios = _scenarios(deployment.pk, {e["scenario"] for one in self.entries for e in one["effects"]})
        self.runs = {uuid: _ready(scenario) for uuid, scenario in sorted(self.scenarios.items())}
        _apart(self.scenarios, ep)
        self.options = [er.options_of(entry) for entry in self.entries]
        self.standing = [self._standing(i) for i in range(len(self.entries))]
        self.measured = sum(1 << i for i, one in enumerate(self.standing) if one["effect"] == MEASURED)
        self.costs = [er.cost_over(held[0][1], years) for held in self.options]
        aside = [i for i, one in enumerate(self.standing) if one["set_aside"]]
        open_mask = er.Board(self.entries, [Decimal(0)] * len(self.entries), aside=aside).open
        self.duties, masks = _duties(self.entries, self.scenarios, open_mask)
        base = [cost["base"] for cost in self.costs]
        self.board = er.Board(self.entries, base, aside=aside, duties=masks)
        self.high = er.Board(self.entries, [cost["high"] for cost in self.costs])
        self.low = er.Board(self.entries, [cost["low"] for cost in self.costs])
        self.starts = self.board.starts()
        self.study = self.rd.Study(self._sides(ss, check_time), check_time=check_time)
        self.lines = LINES if self.study.insured else LINES[:1]
        self.segments = self._segments()
        self.exhaustive = len(er.bits(self.board.open)) <= er.FEW
        self.sets: dict[int, dict] = {}
        self.exacts: dict[int, dict] = {}
        self.masks = self._look()
        self._draw_costs()

    # -------------------------------------------------- what stands behind it

    def _standing(self, i: int) -> dict:
        """Whether an option's effect was measured, and why it is set aside, if it is."""
        entry, why, measured = self.entries[i], [], True
        for uuid, option in self.options[i]:
            scenario = self.scenarios[uuid]
            if option.observed_by is None:
                measured = False
                why.append("nobody measured it: no retest is cited")
            else:
                held, reasons, _ = remediation_service.control_held(scenario, option.observed_by)
                if not held:
                    measured = False
                    why += reasons
        aside = [text for name, text in (
            ("lowers_a_protection", "it lowers a protection people rely on"),
            ("removes_a_human_approval", "it removes a human approval"),
        ) if entry[name]]
        cited = entry["option"]["utility_evidence"]
        if cited is not None and any(remediation_service.utility_retained(self.scenarios[uuid], cited)["status"] == "broken"
                                     for uuid, _ in self.options[i]):
            aside.append("its cited retest found legitimate use, or a behaviour that must stay, broken")
        return {"effect": MEASURED if measured else ASSUMED, "why": "a retest shows the control held" if measured
                else "; ".join(dict.fromkeys(why)), "set_aside": "; ".join(aside) or None}

    def _sides(self, ss, check_time) -> list:
        alone = len(self.scenarios) == 1
        sides = []
        for uuid, scenario in sorted(self.scenarios.items()):
            si = simulation_service.load_input(scenario)
            if si.currency != self.currency:
                raise er.RepairsRefused("repairs_currency_mixed", f"scenario {uuid} is in {si.currency}")
            acts = []
            for i, entry in enumerate(self.entries):
                for target, option in self.options[i]:
                    if target != uuid:
                        continue
                    digest = engine_remediation.option_digest(uuid, option.document)
                    held = entry["recorded"] is not None and target == entry["effects"][0]["scenario"]
                    acts.append(self.rd.Act(i, entry["key"], ss.Remediation(
                        option_id=entry["recorded"] or entry["key"], option_digest=digest,
                        frequency_reduction=option.frequency_reduction, magnitude_reduction=option.magnitude_reduction,
                        stated={n: ss.parse_stated(d, f"{n}.distribution") for n, d in option.distributions.items()},
                        families=option.families, components=option.components), held))
            sides.append(self.rd.Side(uuid, si, acts, seed=self.seed, draws=self.draws, alone=alone, check_time=check_time))
        return sides

    def _segments(self) -> list[tuple[int, int]]:
        """``(days, the options that work then)`` over the whole time asked for: an option works
        from the day it and everything it needs are there."""
        days = [held[0][1].time_to_implement_days for held in self.options]
        self.works_from = [max(days[j] for j in er.bits(self.board.closure[i])) for i in range(len(days))]
        end = self.years * er.DAYS_A_YEAR
        cuts = sorted({0, end, *(d for d in self.works_from if d < end)})
        return [(b - a, sum(1 << i for i, d in enumerate(self.works_from) if d <= a))
                for a, b in pairwise(cuts)]

    # -------------------------------------------------- what a set leaves

    def value(self, mask: int, aim: str, line: int) -> float:
        """What the search lowers: the loss over the whole time, or one bad year."""
        if aim == BAD_YEAR:
            return self.study.figures(mask).bad[line]
        return sum(days * self.study.figures(mask & at_work).mean[line] for days, at_work in self.segments) / er.DAYS_A_YEAR

    def _exact(self, mask: int) -> dict:
        if mask not in self.exacts:
            self.exacts[mask] = self.study.exact(mask)
        return self.exacts[mask]

    def loss(self, mask: int, aim: str, line: int) -> Decimal:
        """The same from the engine's own figures, unrounded."""
        if aim == BAD_YEAR:
            return self._exact(mask)["bad"][line]
        parts = [(days, self._exact(mask & at_work)["mean"][line]) for days, at_work in self.segments]
        return compute(lambda: sum((days * mean for days, mean in parts), Decimal(0)) / er.DAYS_A_YEAR)

    def saves(self, mask: int, aim: str, line: int) -> Decimal:
        return compute(lambda: self.loss(0, aim, line) - self.loss(mask, aim, line))

    def _look(self) -> list[int]:
        if self.exhaustive:
            return self.board.every()
        self.study.most, seen = er.MAX_SETS, set(self.starts[:1])
        for line in range(len(self.lines)):
            for aim in AIMS:
                seen |= self.board.explore(self.starts, lambda m, a=aim, at=line: self.value(m, a, at), self.budget.amount)
        self.study.most = None
        return sorted(seen)

    # -------------------------------------------------- how sure

    def _draw_costs(self) -> None:
        import numpy as np

        self.still, drawn = [], []
        #: By option, the most it can cost where a part of its cost has no spread to draw from.
        self.at_most: dict[int, float] = {}
        for i, held in enumerate(self.options):
            option = held[0][1]
            costs, still = self.rd.drawn_costs({"once": option.implementation_cost, "yearly": option.recurring_cost},
                                               self.entries[i]["key"], self.seed)
            self.still += [f"{self.entries[i]['key']}: {name}" for name in still]
            if still:
                once, yearly = (float(self.rd.ss._amount(cost.at(self.rd.ss.Point.HIGH))) for cost in
                                (option.implementation_cost, option.recurring_cost))
                self.at_most[i] = once + self.years * yearly
            drawn.append(np.broadcast_to(np.asarray(costs["once"]) + self.years * np.asarray(costs["yearly"]),
                                         (self.rd.WORLDS,)))
        self.drawn = np.array(drawn)
        spread = bool((self.drawn != self.drawn[:, :1]).any()) or any(side.uncertain for side in self.study.sides)
        self.worlds = self.rd.WORLDS if spread else 1

    def world_cost(self, mask: int, at: int) -> float:
        return float(sum(self.drawn[i][at] for i in er.bits(mask)))

    def over_budget(self, mask: int) -> str | None:
        """The chance that the set costs more than the sum, or ``None``: a cost held at its base was
        not drawn, so where its stated high end could pass the sum the chance is not known."""
        most = float(self.budget.amount) * (1 + er.SAME)
        if any(i in self.at_most for i in er.bits(mask)) and sum(
                self.at_most.get(i, float(self.drawn[i].max())) for i in er.bits(mask)) > most:
            return None
        return self._share(sum(self.world_cost(mask, w) > most for w in range(self.worlds)))

    def _share(self, count: int) -> str:
        return format(Decimal(count) / self.worlds, ".3f")

    def world_value(self, mask: int, at: int, aim: str, line: int) -> float:
        if aim == BAD_YEAR:
            return self.study.world(mask, at)[1][line]
        return sum(days * self.study.world(mask & at_work, at)[0][line] for days, at_work in self.segments) / er.DAYS_A_YEAR

    def _sure(self, best: int, aim: str, line: int) -> tuple[dict, list[int]]:
        """How often each option is in the best set over the worlds, and the sets that cannot be
        told apart from ``best``."""
        budget, pool = self.budget.amount, {best, self.starts[0]}
        for point, most in NEAREST:
            board = {"base": self.board, "high": self.high, "low": self.low}[point]
            fits = [m for m in self.masks if board.cost(m) <= budget]
            pool |= set(sorted(fits, key=lambda m: (self.value(m, aim, line), self.board.cost(m), m))[:most])
        most = float(budget) * (1 + er.SAME)
        seen: dict[int, int] = {}
        wins = dict.fromkeys(pool, 0)
        none = 0
        for at in range(self.worlds):
            values = {m: self.world_value(m, at, aim, line) for m in pool}
            for m in pool:
                wins[m] += values[best] < values[m] - er.SAME * max(abs(values[m]), 1.0)
            fits = [m for m in pool if self.world_cost(m, at) <= most]
            if not fits:
                none += 1
                continue
            chosen = er.pick(fits, values.__getitem__, lambda m, w=at: self.world_cost(m, w))
            seen[chosen] = seen.get(chosen, 0) + 1

        def parts(mask: int):
            if aim == BAD_YEAR:
                return self.study.figures(mask).bad_parts[line]
            return sum(days * self.study.figures(mask & w).mean_parts[line] for days, w in self.segments)

        near = [m for m in pool if m != best and self.board.cost(m) <= budget and
                (wins[m] < TOLD_APART * self.worlds or not self.rd.told_apart(parts(best), parts(m)))]
        near.sort(key=lambda m: (self.value(m, aim, line), self.board.cost(m), m))
        return {
            "worked_out": self.worlds,
            "basis": f"each uncertain cost and effect at one drawn value for all years, {self.worlds} times; the best "
            f"set within the budget chosen again each time, among the {len(pool)} sets nearest to the best"
            if self.worlds > 1 else "no cost and no effect on the list is stated as a range that is drawn",
            "this_set_is_the_best": self._share(seen.get(best, 0)),
            "option_is_in_the_best_set": {key: self._share(sum(n for m, n in seen.items() if m >> i & 1))
                                          for i, key in enumerate(self.board.keys)},
            "no_set_fits_the_budget": self._share(none),
        }, near[:ALSO_SHOWN]

    # -------------------------------------------------- the document

    def shown(self, amount: Decimal) -> str:
        return format(Money(amount, self.currency).display_amount(), "f")

    def name(self, mask: int) -> str:
        """The set's name in the document, its figures worked out once."""
        name = "+".join(self.board.names(mask)) or "nothing"
        if mask in self.sets:
            return name
        now, then = self._exact(0), self._exact(mask)
        one = self.study.strongest_alone(mask) if mask.bit_count() > 1 else None

        def both(figures) -> dict:
            return {line: self.shown(figures[at]) for at, line in enumerate(self.lines)}

        def added(aim: str, at: int) -> Decimal:
            return compute(lambda: sum((self.saves(1 << i, aim, at) for i in er.bits(mask)), Decimal(0)))

        self.sets[mask] = {
            "options": self.board.names(mask),
            "cost": {"low": self.shown(self.low.cost(mask)), "base": self.shown(self.board.cost(mask)),
                     "high": self.shown(self.high.cost(mask))},
            "within_the_budget": self.board.cost(mask) <= self.budget.amount,
            "chance_it_costs_more_than_the_budget": self.over_budget(mask),
            "all_at_work_from_day": max((self.works_from[i] for i in er.bits(mask)), default=0),
            "assumed_effects": [self.board.keys[i] for i in er.bits(mask & ~self.measured)],
            "expected_loss_a_year": {"now": both(now["mean"]), "with_the_set": both(then["mean"])},
            "bad_year": {"now": both(now["bad"]), "with_the_set": both(then["bad"])},
            "saves_over_the_years": {line: self.shown(self.saves(mask, EXPECTED, at)) for at, line in enumerate(self.lines)},
            "lowers_a_bad_year_by": {line: self.shown(self.saves(mask, BAD_YEAR, at)) for at, line in enumerate(self.lines)},
            "if_the_single_effects_were_added": {line: self.shown(added(EXPECTED, at)) for at, line in enumerate(self.lines)},
            "if_only_the_strongest_counts": None if one is None else {
                "expected_loss_a_year": both(one["mean"]), "bad_year": both(one["bad"])},
            "accepted_lines": self._lines_kept(mask),
        }
        return name

    def _lines_kept(self, mask: int) -> list[dict]:
        """The set against every line in force: the simulated years counted, as :mod:`.tolerance` counts them."""
        if not hasattr(self, "standing_lines"):
            from django.utils import timezone

            standing, _ = tolerance.standing_lines(self.deployment.pk, timezone.now().date())
            self.standing_lines = []
            for row, _ in standing:
                covers = None if row.scenario_id is None else tolerance.whole_scenario(row.scenario_id)
                sides = [s for s in self.study.sides if covers is None or self.scenarios[s.scenario].pk in covers]
                if sides:
                    self.standing_lines.append((row, sides))
        out = []
        for row, sides in self.standing_lines:
            said = row.said
            at = 0 if tolerance.MEASURES[said["measure"]] == "gross_cash" else 1
            entry = {"line": str(row.uuid), "for": "the whole system" if row.scenario_id is None else "one scenario",
                     "accepted_chance": said["chance"], "amount": said["amount"], "currency": said["currency"],
                     "measure": said["measure"], "chance_found": None, "interval": None}
            if said["currency"] != self.currency:
                out.append({**entry, "verdict": tolerance.CANNOT_BE_SAID, "reason": "the line is in another currency"})
                continue
            if at and not all(side.insured for side in sides):
                out.append({**entry, "verdict": tolerance.CANNOT_BE_SAID, "reason": "not every scenario states a policy"})
                continue
            years = sum(side.years(mask)[at] for side in sides)
            above = int((years > float(said["amount"])).sum())
            accepted = Decimal(said["chance"])
            low = tolerance._interval(above, self.draws, upper=False)
            high = tolerance._interval(above, self.draws, upper=True)
            reason = None
            if low > accepted:
                verdict = tolerance.OVER
            elif high > accepted or not all(side.complete for side in sides):
                verdict = tolerance.CANNOT_BE_SAID
                reason = "the simulation's own uncertainty covers the line" if high > accepted else \
                    "a part of the loss is unknown, and an unknown is not a nought"
            else:
                verdict = tolerance.UNDER
            out.append({**entry, "chance_found": decimal_text((Decimal(above) / self.draws).quantize(tolerance._STEP)),
                        "interval": [decimal_text(p.quantize(tolerance._STEP)) for p in (low, high)],
                        "verdict": verdict, "reason": reason})
        return out

    def _in_words(self, mask: int) -> str:
        return ", ".join(self.board.names(mask)) or "no repair"

    def _bound(self, best: int, aim: str, at: int) -> dict:
        """What is known of how far from the best the answer can be."""
        if self.exhaustive:
            return {"proven_best": True, "could_lower_further_at_most": "0",
                    "says": f"every allowed set was looked at ({len(self.masks)}): none within the budget lowers it more"}
        if aim == EXPECTED and at == 0:
            bounds = []
            for mask in {best, self.starts[0]}:
                gains = [(self.value(mask, aim, at) - self.value(mask | 1 << i, aim, at), float(self.board.costs[i]))
                         for i in er.bits(self.board.open & ~mask)]
                bounds.append(self.value(best, aim, at) - self.value(mask, aim, at)
                              + er.at_most_better(gains, float(self.budget.amount)))
            further = self.shown(Decimal(repr(max(0.0, min(bounds)))))
            return {"proven_best": False, "could_lower_further_at_most": further,
                    "says": f"not proven to be the best: {len(self.masks)} sets were looked at, not all. No set within the "
                    f"budget can lower it by more than {further} {self.currency} beyond this one"}
        return {"proven_best": False, "could_lower_further_at_most": None,
                "says": f"not proven to be the best: {len(self.masks)} sets were looked at, not all. How far off it can be "
                "is not known for this question"}

    def _curve(self, aim: str, at: int, best: int | None) -> tuple[dict, int]:
        steps = er.frontier(self.masks, lambda m: self.value(m, aim, at), self.board.cost)
        stop = er.last_worth(steps, lambda m: self.loss(m, aim, at), self.board.cost)
        keep = [stop] + [i for i, m in enumerate(steps) if m == best]
        places, rows, last = er.shown_steps(steps, keep), [], None
        for place in places:
            mask = steps[place]
            row = {"set": self.name(mask), "cost": self.shown(self.board.cost(mask)),
                   "lowers_by": self.shown(self.saves(mask, aim, at)), "step_costs": None, "step_lowers_by": None,
                   "step_costs_more_than_it_lowers": None}
            if last is not None:
                more = compute(lambda m=mask, b=last: self.board.cost(m) - self.board.cost(b))
                less = compute(lambda m=mask, b=last: self.loss(b, aim, at) - self.loss(m, aim, at))
                row.update(step_costs=self.shown(more), step_lowers_by=self.shown(less),
                           step_costs_more_than_it_lowers=more > less)
            rows.append(row)
            last = mask
        what = "the expected loss over these years" if aim == EXPECTED else "one bad year"
        cost = f"{self.shown(self.board.cost(steps[stop]))} {self.currency}"
        if stop == len(steps) - 1:
            says = f"every step on this list still lowers {what} by more than it costs, up to {cost}" if stop else \
                f"no further set on this list lowers {what} at all"
        elif steps[stop] == 0:
            says = f"no set on this list lowers {what} by as much as it costs"
        else:
            says = f"past {cost} ({self._in_words(steps[stop])}) every further set costs more than it lowers {what}"
        return {"aim": aim, "line": self.lines[at], "steps": rows, "sets_on_the_curve": len(steps),
                "more_money_no_longer_helps_after": {"set": self.name(steps[stop]),
                                                     "cost": self.shown(self.board.cost(steps[stop])), "says": says}}, stop

    def document(self) -> dict:
        budget, least = self.budget.amount, self.starts[0]
        fits = [m for m in self.masks if self.board.cost(m) <= budget]
        answers, curves = [], []
        for at, line in enumerate(self.lines):
            for aim in AIMS:
                best = er.pick(fits, lambda m, a=aim, i=at: self.value(m, a, i), self.board.cost) if fits else None
                curves.append(self._curve(aim, at, best)[0])
                if best is None:
                    continue
                proven = er.pick(fits, lambda m, a=aim, i=at: self.value(m & self.measured, a, i), self.board.cost)
                sure, near = self._sure(best, aim, at)
                saved = self.saves(best, aim, at)
                what = f"lowers the expected loss over {self.years} year(s) by" if aim == EXPECTED else "lowers a bad year by"
                answers.append({
                    "aim": aim, "line": line, "set": self.name(best),
                    "says": f"{self._in_words(best)}: costs {self.shown(self.board.cost(best))} {self.currency} and {what} "
                    f"{self.shown(saved)} {self.currency} {line.replace('_', ' ')}",
                    "how_good": self._bound(best, aim, at),
                    "how_sure": sure,
                    "cannot_be_told_apart": [self.name(m) for m in near],
                    "with_measured_effects_only": {
                        "set": self.name(proven),
                        "lowers_by": self.shown(self.saves(proven & self.measured, aim, at)),
                        "says": "an option nobody measured counts for nothing here; it is in the set only where it must be"},
                })
        uncovered = [one for one in self.duties if not one["repaired_by"]]
        short = compute(lambda: self.board.cost(least) - budget)
        if short > 0:
            state = "budget_does_not_reach"
            says = f"the budget does not reach what must be repaired whatever it returns: {self.shown(short)} {self.currency} are missing"
        elif least:
            state, says = "covered_first", f"{self._in_words(least)} must be done whatever it returns; its cost comes off the budget first"
        else:
            state, says = "nothing_required", "no option on this list repairs an open hard finding"
        if uncovered:
            says += f"; {len(uncovered)} open hard finding(s) or unreadable standing(s) have no repair on this list, and " \
                    "no set here settles them"
        served = {
            "schema": er.ANSWER_SCHEMA,
            "deployment": str(self.deployment.uuid),
            "list": {"uuid": str(self.row.uuid), "digest": self.row.content_digest, "by": self.row.author_username},
            "question": {"budget": self.shown(budget), "currency": self.currency, "years": self.years,
                         "seed": str(self.seed), "policy": self.policy, "simulated_years": self.draws},
            "scenarios": [{"scenario": uuid, "title": self.scenarios[uuid].title, "simulation": str(result.uuid),
                           "grade": document["grade"], "whole_loss_known": side.complete}
                          for (uuid, (result, document)), side in zip(self.runs.items(), self.study.sides, strict=True)],
            "required": {"state": state, "says": says, "least_set": self.name(least), "open_hard_findings": self.duties,
                         "cost": self.shown(self.board.cost(least)),
                         "left_of_the_budget": self.shown(compute(lambda: budget - self.board.cost(least))) if short <= 0 else None,
                         "statement": engine_remediation.VETO_STATEMENT},
            "options": [{
                "key": entry["key"], "title": entry["option"]["title"], "recorded": entry["recorded"],
                "scenarios": [one["scenario"] for one in entry["effects"]],
                "cost_over_the_years": {point: self.shown(amount) for point, amount in self.costs[i].items()},
                "once": self.options[i][0][1].document["implementation_cost"],
                "yearly": self.options[i][0][1].document["recurring_cost"],
                "works_from_day": self.works_from[i], "depends_on": entry["option"]["dependencies"],
                "needs": entry["needs"], "excludes": entry["excludes"], "repairs": entry["repairs"], **self.standing[i],
                "never_proposed": not self.board.open >> i & 1,
                "alone_lowers_the_expected_loss_by": {line: self.shown(self.saves(1 << i, EXPECTED, at))
                                                      for at, line in enumerate(self.lines)},
            } for i, entry in enumerate(self.entries)],
            "answers": answers,
            "curves": curves,
            "sets": {self.name(mask): held for mask, held in sorted(self.sets.items())},
            "how_it_was_looked_for": {
                "every_allowed_set": self.exhaustive, "sets_looked_at": len(self.masks),
                "says": f"every allowed set was looked at, as at most {er.FEW} options can be chosen" if self.exhaustive else
                f"more than {er.FEW} options can be chosen: sets were built one option at a time, not all of them"},
            "costs_held_at_their_base": self.still,
            "limitations": list(NOT_THIS),
            "recorded": False,
        }
        served["digest"] = report.digest_of(served)
        return served


def best(deployment: Deployment, row: RepairList, *, budget: Money, years: int, seed: int, policy: str, draws: int,
         time_budget: float) -> dict:
    """The answer for one stored list, or a refusal with its code. Records nothing."""
    if row.deployment_id != deployment.pk or not row.holds():
        raise er.RepairsRefused("repairs_not_verified", str(row.uuid))
    return _Answer(deployment, row, budget=budget, years=years, seed=seed, policy=policy, draws=draws,
                   time_budget=time_budget).document()


__all__ = ["AIMS", "LINES", "best", "stated_list"]
