"""The path to the money (``docs/economics/spec-v1.md``, section 55): which recorded weaknesses
lead to a costly event, over which authorities, and which one repair breaks the way.

The thin Django half of :mod:`.engine.paths`. It reads what is on record and adds nothing:

- **a weakness** is a finding a scenario's build names for an effect: a ``prerequisite`` (the event
  needs it, and every other prerequisite too) or an ``alternate_path`` (a way of its own). An
  ``amplifier`` makes the event worse and is no step. It counts as open only while somebody
  observed it and no retest shows it repaired;
- **an authority** is one the graph holds: a component declares that it calls, acts as or connects
  to another (:mod:`assurance.access`). A reference that could mean two components is not
  confirmed;
- **a gap** is drawn where the scenario names a weakness and the graph holds no way from its
  component to the one the event happens at. Nobody confirmed it, so the path does not count.

**What a repair takes away** is worked out by the engine as an option of repair
(:mod:`.engine.repairs_draws`, section 48) on the draws of the scenario's own run: where a repair
cuts every known open way to an event, that event stopped altogether. That is the MOST it can
do, as ways nobody recorded stay possible, and it is an assumption. Where a recorded list of repairs
holds an option for the weakness, that option's own effect is shown too, assumed or measured.
Where other known ways stay open, how much goes away is not known, and no figure is given.

It names weaknesses to their owner by the title they have. It holds no evidence text, no payload
and no step of an attack. "No known path" is never told as "no path". Nothing is recorded here and
nothing here is on a stop path; numpy is imported only inside :func:`_figures`.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from decimal import Decimal
from itertools import pairwise

from assurance.models import (
    AuthorityEdgeVersion,
    Deployment,
    EvidenceClass,
    Finding,
    evidence_strength,
)

from . import remediation_service, repairs, report, simulation_service
from .engine import paths as ep
from .engine import remediation as engine_remediation
from .engine import repairs as er
from .engine.money import compute
from .models import (
    CausalEffect,
    EffectFinding,
    FinancialScenario,
    LossComponent,
    LossEvent,
    RepairList,
)

#: The most scenarios, and the most weaknesses beside the ways, one answer holds.
MOST_SCENARIOS = er.MAX_SCENARIOS
MOST_BESIDE = 20
#: The most options of a recorded list worked out for one scenario.
MOST_NAMED = 12
#: How many lists of repairs are tried, newest first, until one verifies.
LISTS_TRIED = 10

PREREQUISITE, ALTERNATE, AMPLIFIER = "prerequisite", "alternate_path", "amplifier"
_HOPS = {"invokes": ("tools", "may call"), "acts as": ("identity", "acts as"), "connects to": ("server", "is connected to")}
_KINDS = {"invokes": "invokes", "acts as": "identity"}

NO_PATH_KNOWN = "No way to this event is on record. That does not say that there is none: it says that nobody recorded one."
NOT_THIS = (
    "a path is what is on record today: ways nobody recorded stay possible, whatever is repaired",
    ("a loss that goes away is the most a repair can do: the event stopped altogether, which is an assumption. It is not a "
     "forecast and not a guaranteed saving"),
    "a prerequisite is what the scenario's author named as one: the event is taken to need every one of them",
    "taking an authority away can stop work that needs it: that is not weighed here",
    "losses of different scenarios are not added up",
)


def _when(moment) -> str | None:
    return None if moment is None else moment.isoformat()


# ------------------------------------------------------------ what is on record


class _Record:
    """The deployment's graph and the findings the paths name, read once."""

    def __init__(self, deployment: Deployment, named: set[str]):
        from assurance import access, graph_refs

        every = list(deployment.assets.all().order_by("pk"))
        assets = graph_refs.in_graph(every)
        found, unresolved = access._build_edges(assets, *graph_refs.reference_index(every))
        self.assets = {str(a.uuid): a for a in assets}
        by_pk = {a.pk: str(a.uuid) for a in assets}
        unsure = {(row["source"], row["source_kind"], row["mechanism"], row["reference"]) for row in unresolved}
        since: dict[tuple[str, str, str], AuthorityEdgeVersion] = {}
        for row in AuthorityEdgeVersion.objects.filter(deployment=deployment, kind__in=_KINDS.values()).order_by(
                "noticed_at", "id"):
            since[row.kind, row.source, row.target] = row
        self.edges: dict[str, list[str]] = {}
        self.hops: dict[str, dict] = {}
        for pk, targets in found.items():
            source = by_pk[pk]
            for target, hop, _ in targets:
                to = str(target.uuid)
                if to not in self.assets:
                    continue
                mechanism, words = _HOPS[hop]
                one = self.assets[source]
                doubtful = any((one.name, one.kind, mechanism, str(ref).strip()) in unsure
                               for ref in (target.identifier, target.name))
                row = since.get((_KINDS.get(hop, ""), source, to))
                self.edges.setdefault(source, []).append(to)
                self.hops[f"authority:{source}>{to}"] = {
                    "kind": ep.AUTHORITY, "standing": ep.NOT_CONFIRMED if doubtful else ep.OPEN,
                    "says": f"{one.name} {words} {target.name}", "from": self.component(source), "to": self.component(to),
                    "why": "the reference could mean more than one component, or its row is out of date" if doubtful
                    else "declared in the inventory, and the graph holds it",
                    "proven": {"by_test": False, "evidence": "declared", "at": None,
                               "since": _when(row.noticed_at) if row is not None and row.in_force else None},
                    "record": {"kind": "component", "id": source}}
        self.findings = {str(f.uuid): f for f in Finding.objects.filter(deployment=deployment, uuid__in=named).select_related(
            "asset").prefetch_related("evidence", "repair_verifications", "retest_checks")}
        self.deployment = deployment

    def component(self, uuid: str) -> dict:
        asset = self.assets.get(uuid)
        return {"id": uuid, "name": None if asset is None else asset.name, "kind": None if asset is None else asset.kind}

    def weakness(self, uuid: str) -> dict:
        """One finding as a link: whether it stands open, why, and what showed it when."""
        finding = self.findings.get(uuid)
        link = {"kind": ep.WEAKNESS, "record": {"kind": "finding", "id": uuid}, "severity": None, "status": None,
                "repair": None, "component": None, "proven": {"by_test": False, "evidence": None, "at": None, "since": None}}
        if finding is None:
            return {**link, "standing": ep.NOT_CONFIRMED, "says": "a finding that is no longer on record",
                    "why": "it is not one of this system's findings now"}
        from assurance import repair_states

        repair = repair_states.repair_of(finding)
        held = finding.standing_evidence_class
        shown = [e.created_at for e in finding.evidence.all() if e.classification == held]
        tested = held == EvidenceClass.TECHNICALLY_VERIFIED
        seen = evidence_strength(held) <= evidence_strength(EvidenceClass.CONFIGURATION_VERIFIED)
        if finding.status == Finding.Status.FALSE_POSITIVE:
            standing, why = ep.NOT_CONFIRMED, "a person set it aside as a false positive"
        elif finding.status == Finding.Status.INVALIDATED:
            standing, why = ep.NOT_CONFIRMED, "what it rested on changed: it has to be looked at again"
        elif repair["verified"]:
            standing, why = ep.CLOSED, "a retest shows that its repair holds"
        elif finding.status == Finding.Status.CLOSED:
            standing, why = ep.NOT_CONFIRMED, "it is said to be closed, and no retest shows that it is"
        elif not seen:
            standing, why = ep.NOT_CONFIRMED, f"nobody confirmed it: its evidence is '{EvidenceClass(held).label.lower()}'"
        else:
            standing = ep.OPEN
            why = "a test showed it" if tested else "it was read from the configuration, not shown by a test"
            if repair["state"] == repair_states.REPAIRED_PENDING_VERIFICATION:
                why += "; a repair is said to be in, and no retest shows that it holds"
            elif finding.status == Finding.Status.ACCEPTED:
                why += "; a person accepted the risk, which does not take it away"
            elif repair["state"] == repair_states.CONTAINED:
                why += "; a control limits it, and the weakness is still there"
        return {**link, "standing": standing, "says": finding.title, "why": why, "severity": finding.severity,
                "status": finding.status, "repair": repair["state"], "retest": repair["retest"],
                "component": None if finding.asset is None else self.component(str(finding.asset.uuid)),
                "proven": {"by_test": tested, "evidence": held, "at": _when(max(shown)) if shown else None, "since": None}}

    def ways(self, uuid: str, goal: str, links: dict[str, dict]) -> tuple[list[tuple[ep.Link, ...]], bool]:
        """The finding and each way from its component to ``goal``, as links; each link's text is kept in ``links``."""
        first = f"weakness:{uuid}"
        links.setdefault(first, self.weakness(uuid))
        head = ep.Link(first, ep.WEAKNESS, links[first]["standing"])
        component = links[first]["component"]
        start = None if component is None else component["id"]
        found, cut = ([], False) if start is None else ep.ways(self.edges, start, goal)
        if not found:
            key = f"gap:{start or uuid}>{goal}"
            to = self.component(goal)
            links.setdefault(key, {
                "kind": ep.GAP, "standing": ep.NOT_CONFIRMED, "record": None, "from": component, "to": to,
                "says": f"from {(component or {}).get('name') or 'an unnamed component'} to {to['name'] or 'the place of the event'}",
                "why": "the finding names no component" if start is None else
                f"no way of at most {ep.MAX_HOPS} steps is on record" if cut else "the graph holds no way between them",
                "proven": {"by_test": False, "evidence": None, "at": None, "since": None}})
            return [(head, ep.Link(key, ep.GAP, ep.NOT_CONFIRMED))], cut
        out = []
        for way in found:
            hops = []
            for source, target in pairwise(way):
                key = f"authority:{source}>{target}"
                links.setdefault(key, self.hops[key])
                hops.append(ep.Link(key, ep.AUTHORITY, self.hops[key]["standing"]))
            out.append((head, *hops))
        return out, cut


# ------------------------------------------------------------ the paths


def _paths_to(event: LossEvent, record: _Record, links: dict[str, dict], effects: Sequence[tuple[CausalEffect, list[EffectFinding]]],
              ) -> tuple[list[tuple[ep.Path, CausalEffect]], bool, list[str]]:
    """Every known way to one loss event: over each of its effects, all prerequisites together,
    and each alternate path on its own."""
    found, cut, worse = [], False, []
    for effect, named in effects:
        roles: dict[str, list] = {PREREQUISITE: [], ALTERNATE: [], AMPLIFIER: []}
        for link in named:
            roles[link.role].append(link.finding)
        worse += roles[AMPLIFIER]
        held = []
        for uuid in roles[PREREQUISITE]:
            ways, short = record.ways(uuid, effect.asset, links)
            held.append(ways)
            cut |= short
        groups = [sorted(held, key=lambda w: -min(len(one) for one in w))] if held else []
        for uuid in roles[ALTERNATE]:
            ways, short = record.ways(uuid, effect.asset, links)
            groups.append([ways])
            cut |= short
        for choices in groups:
            made, short = ep.joined(event.event_key, choices)
            found += [(path, effect) for path in made]
            cut |= short
    kept = ep.least(path for path, _ in found)
    whose = {id(path): effect for path, effect in found}
    if len(kept) > ep.MAX_PATHS:
        kept, cut = kept[:ep.MAX_PATHS], True
    return [(path, whose[id(path)]) for path in kept], cut, sorted(set(worse))


def _beside(record: _Record, paths: Sequence[ep.Path], links: Mapping[str, dict], named: set[str]) -> dict:
    """Findings no scenario names, on a component a path passes or one that hands on to it: nobody
    said whether the event can come that way, so none is a step and none is counted."""
    on = {}
    for path in paths:
        for link in path.links:
            held = links[link.key]
            for one in (held.get("component"), held.get("from"), held.get("to")):
                if one is not None:
                    on[one["id"]] = "on the way"
    before = {source: "before the way" for source, targets in record.edges.items() if source not in on and set(targets) & set(on)}
    where = {**before, **on}
    rows = list(Finding.objects.filter(deployment=record.deployment, asset__uuid__in=list(where)).exclude(uuid__in=named).exclude(
        status__in=[Finding.Status.CLOSED, Finding.Status.FALSE_POSITIVE]).select_related("asset").order_by("-id")[:MOST_BESIDE + 1])
    return {"findings": [{"finding": str(f.uuid), "title": f.title, "severity": f.severity, "standing": ep.NOT_CONFIRMED,
                          "component": record.component(str(f.asset.uuid)), "where": where[str(f.asset.uuid)]}
                         for f in rows[:MOST_BESIDE]],
            "more": len(rows) > MOST_BESIDE,
            "says": "Not confirmed: no scenario says whether the event can come over these. None is counted. If one can, "
                    "name it in a new version of the scenario."}


# ------------------------------------------------------------ the money


class _Money:
    """What one scenario's loss comes to with events stopped, or with a recorded option at work."""

    def __init__(self, scenario: FinancialScenario, events: Sequence[LossEvent], named: Sequence[tuple[str, str, Mapping]],
                 check_time):
        from .engine import parameter_set as pset
        from .engine import repairs_draws as rd
        from .engine import scenario_simulation as ss

        result, document = repairs._ready(scenario)
        si, uuid = simulation_service.load_input(scenario), str(scenario.uuid)
        self.shown, self.result, self.grade = report._Shown(si.currency), result, document["grade"]
        self.currency = si.currency
        acts, self.bit, self.options = [], {}, {}
        for event in events:
            keys = LossComponent.objects.filter(loss_event=event).values_list("component_key", flat=True)
            whole, _ = engine_remediation._reduction(
                {"unit": "ratio", "low": "1", "base": "1", "high": "1", "source_type": "EXPERT_ESTIMATE",
                 "evidence_ref": "assumed: the event stopped altogether",
                 "effective_date": result.recorded_at.date().isoformat()},
                engine_remediation.FREQUENCY_REDUCTION, "stopped", pset.stated_distribution)
            self.bit[event.event_key] = 1 << len(acts)
            acts.append(rd.Act(len(acts), f"stopped:{event.event_key}", ss.Remediation(
                option_id=f"stopped:{event.event_key}", option_digest=engine_remediation.canonical_digest([uuid, event.event_key]),
                frequency_reduction=whole, components=tuple(sorted(f"{event.event_key}/{key}" for key in keys))), False))
        for finding, key, entry in named:
            option = next(o for target, o in er.options_of(entry) if target == uuid)
            measured = option.observed_by is not None and remediation_service.control_held(scenario, option.observed_by)[0]
            self.options.setdefault(finding, []).append(
                (1 << len(acts), key, entry["option"]["title"], repairs.MEASURED if measured else repairs.ASSUMED))
            acts.append(rd.Act(len(acts), key, ss.Remediation(
                option_id=key, option_digest=engine_remediation.option_digest(uuid, option.document),
                frequency_reduction=option.frequency_reduction, magnitude_reduction=option.magnitude_reduction,
                stated={n: ss.parse_stated(d, f"{n}.distribution") for n, d in option.distributions.items()},
                families=option.families, components=option.components), False))
        self.side = rd.Side(uuid, si, acts, seed=int(result.seed), draws=result.draws, alone=True, check_time=check_time)
        self.study = rd.Study([self.side], check_time=check_time)
        self.lines = repairs.LINES if self.side.insured else repairs.LINES[:1]
        self.now = self.study.exact(0)

    def both(self, figures) -> dict:
        return {line: self.shown(figures[at]) for at, line in enumerate(self.lines)}

    def today(self) -> dict:
        return {"expected_loss_a_year": self.both(self.now["mean"]), "bad_year": self.both(self.now["bad"])}

    def after(self, mask: int) -> dict:
        """The loss with ``mask`` at work, and what goes away."""
        then = self.study.exact(mask)

        def less(which: str) -> tuple[Decimal, ...]:
            return tuple(compute(lambda a=a, b=b: a - b) for a, b in zip(self.now[which], then[which], strict=True))

        return {"expected_loss_a_year": self.both(then["mean"]), "bad_year": self.both(then["bad"]),
                "goes_away": {"expected_loss_a_year": self.both(less("mean")), "bad_year": self.both(less("bad"))}}

    def event(self, key: str) -> dict:
        """The figure the scenario's own run holds for one event."""
        held = next(one for one in self.result.record["events"] if one["event_key"] == key)

        def mean(block) -> str | None:
            return None if block is None else self.shown(block["mean"])

        return {"expected_loss_a_year": {"before_insurance": mean(held["gross_cash"]), "after_insurance": mean(held["retained_cash"])},
                "whole_loss_known": held["complete"], "simulation": str(self.result.uuid), "why_not": None}


def _named_options(deployment: Deployment) -> tuple[RepairList | None, dict[str, list[tuple[str, str, Mapping]]]]:
    """From the newest list of repairs on record that verifies: by scenario, the options that repair a finding."""
    row = next((r for r in RepairList.objects.filter(deployment=deployment).order_by("-id")[:LISTS_TRIED] if r.holds()), None)
    out: dict[str, list[tuple[str, str, Mapping]]] = {}
    for entry in () if row is None else row.said["options"]:
        if entry["lowers_a_protection"] or entry["removes_a_human_approval"]:
            continue  # never proposed (section 48)
        for one in entry["repairs"]:
            if one["kind"] == "finding":
                for effect in entry["effects"]:
                    out.setdefault(effect["scenario"], []).append((one["id"], entry["key"], entry))
    return row, out


# ------------------------------------------------------------ the answer


def _step(path: ep.Path, links: Mapping[str, dict]) -> list[dict]:
    return [{"link": link.key, "kind": link.kind, "standing": link.standing, "says": links[link.key]["says"],
             "why": links[link.key]["why"], "proven": links[link.key]["proven"], "record": links[link.key]["record"]}
            for link in path.links]


def _drawn(path: ep.Path, links: Mapping[str, dict], end: str) -> str:
    marks = {ep.OPEN: "", ep.NOT_CONFIRMED: " (not confirmed)", ep.CLOSED: " (repaired)"}
    return " --> ".join([*(f"[{links[one.key]['says']}{marks[one.standing]}]" for one in path.links), end])


class _Scenario:
    """One scenario's ways, and its money where it can be worked out."""

    def __init__(self, scenario: FinancialScenario, record: _Record, links: dict[str, dict], effects, findings):
        self.scenario, self.uuid = scenario, str(scenario.uuid)
        self.events = []
        self.money: _Money | None = None
        self.no_money: str | None = None
        self.paths: list[ep.Path] = []
        for event in LossEvent.objects.filter(scenario=scenario).order_by("event_key", "id"):
            mine = [(e, findings.get(e.pk, [])) for e in effects if e.loss_event_id == event.pk]
            found, cut, worse = _paths_to(event, record, links, mine)
            for uuid in worse:
                links.setdefault(f"weakness:{uuid}", record.weakness(uuid))
            self.events.append((event, found, cut, worse))
            self.paths += [path for path, _ in found]

    def open(self, event: str | None = None) -> list[ep.Path]:
        return [p for p in self.paths if p.standing == ep.OPEN and event in (None, p.event)]

    def stopped_by(self, cut: set[str]) -> tuple[list[str], list[str]]:
        """The events whose every open way ``cut`` touches, and those that keep an open one."""
        stopped, left = [], []
        for event, *_ in self.events:
            ways = self.open(event.event_key)
            touched = [p for p in ways if p.keys & cut]
            if touched:
                (stopped if len(touched) == len(ways) else left).append(event.event_key)
        return stopped, left

    def taken_away(self, cut: set[str]) -> dict | None:
        """What goes away with ``cut`` repaired: ``None`` where it touches no open way here."""
        stopped, left = self.stopped_by(cut)
        if not stopped and not left:
            return None
        said = {"scenario": self.uuid, "events_with_no_known_way_left": stopped, "events_that_keep_a_known_way": left,
                "at_most": None, "effect": repairs.ASSUMED}
        if not stopped:
            return {**said, "says": "Another known way stays open, so how much of the loss goes away is not known."}
        if self.money is None:
            return {**said, "says": f"No figure can be worked out: {self.no_money}."}
        mask = sum(self.money.bit[key] for key in stopped)
        found = self.money.after(mask)
        line = self.money.lines[-1]
        amount = f"{found['goes_away']['expected_loss_a_year'][line]} {self.money.currency}"
        more = " For the events that keep a known way, how much goes away is not known." if left else ""
        return {**said, "at_most": found,
                "says": f"At most {amount} a year {line.replace('_', ' ')} goes away, if no way exists that nobody recorded.{more}"}

    def document(self, links: Mapping[str, dict]) -> dict:
        events = []
        for event, found, cut, worse in self.events:
            end = f"EVENT {event.event_key}"
            counts = {name: sum(p.standing == name for p, _ in found) for name in (ep.OPEN, ep.NOT_CONFIRMED, ep.CLOSED)}
            if counts[ep.OPEN]:
                says = f"{counts[ep.OPEN]} known way(s) stand open."
            elif found:
                says = "No known way stands open: each needs a link that is not confirmed or was repaired. A way nobody " \
                       "recorded stays possible."
            else:
                says = NO_PATH_KNOWN
            events.append({
                "event": event.event_key, "trigger": event.trigger, "business_process": event.business_process,
                "costs_today": self.money.event(event.event_key) if self.money else
                {"expected_loss_a_year": None, "whole_loss_known": None, "simulation": None, "why_not": self.no_money},
                "ways": counts, "some_ways_left_out": cut, "says": says,
                "made_worse_by": [f"weakness:{uuid}" for uuid in worse],
                "paths": [{
                    "path": f"{event.event_key}/{at}", "standing": path.standing, "counted": path.standing == ep.OPEN,
                    "effect": effect.effect_key, "event_was": effect.origin, "observed_at": _when(effect.occurred_at),
                    "drawn": _drawn(path, links, end), "steps": _step(path, links),
                    "missing": [{"link": one.key, "why": links[one.key]["why"]} for one in path.links if one.standing != ep.OPEN],
                } for at, (path, effect) in enumerate(found, start=1)],
            })
        return {"scenario": self.uuid, "title": self.scenario.title, "grade": self.money.grade if self.money else None,
                "currency": self.money.currency if self.money else None,
                "loss_today": self.money.today() if self.money else None, "no_figures_because": self.no_money, "events": events}


def _figures(ones: Sequence[_Scenario], named: Mapping[str, list], time_budget: float) -> None:
    """Each scenario's draws, once, on the seed and years of its own run. One that cannot be worked
    out keeps its ways and says why it has no figure."""
    from .engine import scenario_simulation as ss
    from .engine import simulation as sim
    from .engine.distributions import DistributionRefused

    deadline = time.monotonic() + time_budget

    def check_time(stage: str) -> None:
        if time.monotonic() > deadline:
            raise ss.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

    for one in ones:
        mine = [(finding, key, entry) for finding, key, entry in named.get(one.uuid, ())
                if any(f"weakness:{finding}" in path.keys for path in one.paths)][:MOST_NAMED]
        try:
            one.money = _Money(one.scenario, [event for event, *_ in one.events], mine, check_time)
        except (er.RepairsRefused, ss.ScenarioSimulationRefused, sim.SimulationRefused, DistributionRefused) as refused:
            if refused.code == "time_over_budget":
                raise
            one.no_money = f"{refused.code}: {refused.detail}" if refused.detail else refused.code


def _current(deployment: Deployment) -> list[FinancialScenario]:
    rows = FinancialScenario.objects.filter(deployment=deployment)
    replaced = set(rows.exclude(supersedes=None).values_list("supersedes_id", flat=True))
    return list(rows.exclude(pk__in=replaced).order_by("-id"))


def paths(deployment: Deployment, *, scenario: FinancialScenario | None = None, figures: bool, time_budget: float) -> dict:
    """The document. ``figures`` is false for a reader who may not start a draw: the ways are shown
    and every amount says why it is missing."""
    every = _current(deployment) if scenario is None else [scenario]
    taken = every[:MOST_SCENARIOS]
    effects = list(CausalEffect.objects.filter(scenario__in=taken).order_by("effect_key", "id"))
    findings: dict[int, list[EffectFinding]] = {}
    for row in EffectFinding.objects.filter(effect__in=effects).order_by("finding", "id"):
        findings.setdefault(row.effect_id, []).append(row)
    names = {row.finding for held in findings.values() for row in held}
    record, links = _Record(deployment, names), {}
    ones = [_Scenario(row, record, links, [e for e in effects if e.scenario_id == row.pk], findings) for row in taken]
    chosen, named = _named_options(deployment) if figures else (None, {})
    if figures:
        _figures(ones, named, time_budget)
    else:
        for one in ones:
            one.no_money = "working it out draws simulated years, which an admin or an analyst may start"

    known = [path for one in ones for path in one.open()]
    cuts = ep.fewest_cuts([path.keys for path in known],
                          {key: 0 if held["kind"] == ep.WEAKNESS else 1 for key, held in links.items()})
    served = []
    for key, held in links.items():
        ends = sum(key in path.keys for path in known)
        options = []
        if held["kind"] == ep.WEAKNESS and ends:
            for one in ones:
                for bit, name, title, effect in (one.money.options if one.money else {}).get(held["record"]["id"], ()):
                    options.append({"scenario": one.uuid, "option": name, "title": title, "effect": effect, **one.money.after(bit)})
        served.append({"link": key, **held, "open_ways_that_end_with_it": ends, "open_ways": len(known),
                       "if_repaired": [said for one in ones if (said := one.taken_away({key})) is not None] if ends else [],
                       "recorded_repairs": options})
    served.sort(key=lambda one: (-one["open_ways_that_end_with_it"], one["kind"] != ep.WEAKNESS, one["link"]))
    if not known:
        says = "No known way stands open, so there is nothing on record to cut. That does not say that there is none."
    elif cuts.exact:
        says = f"{len(cuts.chosen)} repair(s) cut all {len(known)} known open way(s), and no fewer can."
    else:
        says = f"{len(cuts.chosen)} repairs cut all {len(known)} known open ways. Not proven to be the fewest: at least " \
               f"{cuts.at_least} are needed."
    document = {
        "schema": ep.SCHEMA, "deployment": str(deployment.uuid),
        "scenarios": [one.document(links) for one in ones], "scenarios_not_looked_at": len(every) - len(taken),
        "links": served,
        "fewest_repairs": {
            "links": [{"link": key, "says": links[key]["says"], "kind": links[key]["kind"]} for key in cuts.chosen],
            "exact": cuts.exact, "at_least": cuts.at_least, "open_ways": len(known), "says": says,
            "takes_away": [said for one in ones if (said := one.taken_away(set(cuts.chosen))) is not None],
        },
        "beside_the_ways": _beside(record, [p for one in ones for p in one.paths], links, names),
        "list_of_repairs": None if chosen is None else {"uuid": str(chosen.uuid), "digest": chosen.content_digest},
        "bounds": {"steps_of_one_way": ep.MAX_HOPS, "ways_between_two_components": ep.MAX_WAYS, "ways_to_one_event": ep.MAX_PATHS,
                   "scenarios": MOST_SCENARIOS},
        "limitations": list(NOT_THIS), "recorded": False,
    }
    document["digest"] = report.digest_of(document)
    return document


__all__ = ["NO_PATH_KNOWN", "paths"]
