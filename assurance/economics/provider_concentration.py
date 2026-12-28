"""Everything of one customer that falls together when one provider falls
(``docs/economics/spec-v1.md``, section 46).

**What depends on it** (:func:`view`). For each provider the records name (an asset's own, or
the one a declared component names): the customer's systems, the scenarios that price its
outage, the controls recorded at the same provider, which fall in the same hour, and whether
a second provider of the same kind is recorded. No record of this product holds a change-over
to a second provider, so whether one was ever tried reads ``not_known``.

**One outage of N hours.** Every loss that depends on the provider is taken at N hours from
the scenario's own stored figures (:func:`.engine.concentration.with_hours`) and counted in
the same event. Which of them are one loss is decided by the portfolio's own rule for shared
events (section 33: :func:`~.engine.portfolio.shared_events`), so each is there once. N and
how often a year come from the request, in the customer's words, or from the provider's own
recorded outages; without them they are ``not_known`` and no figure is made up. Beside it
stands what the same losses cost in a bad year if they came apart.

**What is not known stays so.** A system, or a scenario, whose provider nobody declared is
listed as such, and every total says that it is at least this much. Currencies are never added.

**One customer.** The systems of the same owner as the one asked for; where that owner is a
member of staff, who may hold systems of several customers, only those under the same
permission to test. Nothing here says that anybody else uses a provider.

It writes nothing, draws nothing, changes no scenario's figure, and no stop reads it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from decimal import ROUND_HALF_EVEN, Decimal, localcontext

from assurance.models import Asset, DeclaredComponent, Deployment, Provider

from . import outside_evidence as outside
from .engine import concentration as engine
from .engine.frequency_evidence import DAYS_A_YEAR
from .engine.loss import cash_total
from .engine.money import Money, compute_context, decimal_text
from .engine.parameters import POINTS
from .models import (
    CausalEffect,
    EngineRefused,
    FinancialScenario,
    LossEvent,
    RemediationOption,
)

SEVERE = Decimal(95)
MAX_SYSTEMS = 200
NOT_KNOWN = outside.NOT_KNOWN
#: What an asset's ``role`` says when it is there to hold something back or to watch.
CONTROL_ROLES = frozenset({"guard", "guardrail", "control", "filter", "monitor", "logs", "logging", "observability"})
_CONTROL_KINDS = frozenset({Provider.Kind.GATEWAY, Provider.Kind.OBSERVABILITY})
SAME_HOUR = "it runs at the same provider, so it stops working in the same hour"
NOT_TRIED = (
    "no record of this product shows a change to the second provider that was carried out: ask for one, and until then do "
    "not count on it"
)
AT_LEAST = "at least this much"
RULES = (
    "each loss is the scenario's own, read at this many hours; its other figures are unchanged",
    "a change to a second provider that a scenario's hours already count on is not taken off, as none is on record as tried",
    "losses the portfolio's rule for shared events makes one are counted once, at the largest",
    "how uncertain one loss is by itself is not in the figures of a year: each stands at its base",
    "controls are the ones the records name as such: one that nobody recorded is not listed",
)


@dataclass
class _Provider:
    """One provider as this customer's records name it."""

    names: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    components: dict[int, list[dict]] = field(default_factory=lambda: defaultdict(list))
    assets: set[str] = field(default_factory=set)
    controls: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class _Loss:
    """One stored loss event that a provider's outage brings."""

    system: Deployment
    scenario: FinancialScenario
    event: LossEvent
    effects: tuple[CausalEffect, ...]
    by: str


def _refused(code: str, detail: str = "") -> EngineRefused:
    return EngineRefused(code, engine.REFUSALS[code], detail)


def held_by_staff(owner) -> bool:
    """Whether the owner is a member of staff, who may hold systems of several customers."""
    return bool(owner.is_superuser or owner.is_admin or owner.is_analyst)


def systems_of_the_customer(deployment: Deployment, visible) -> tuple[list[Deployment], str]:
    """The systems of the customer ``deployment`` belongs to, out of those the caller may
    read (``visible``), and in words how that was decided."""
    owner = deployment.owner
    mine = visible.filter(owner=owner) if owner is not None else visible.none()
    if owner is None:
        rows, by = [deployment], "this system has no owner on record, so it is read alone"
    elif not held_by_staff(owner):
        rows, by = list(mine.order_by("id")[: MAX_SYSTEMS + 1]), "every system of the same owner"
    elif deployment.engagement_id is None:
        rows, by = [deployment], (
            "its owner is a member of staff and it is under no permission to test, so nothing says which other "
            "systems are the same customer's: it is read alone")
    else:
        rows = list(mine.filter(engagement_id=deployment.engagement_id).order_by("id")[: MAX_SYSTEMS + 1])
        by = "every system of the same owner under the same permission to test"
    if len(rows) > MAX_SYSTEMS:
        raise _refused("concentration_over_limit", f"more than {MAX_SYSTEMS} systems")
    return rows, by


# --------------------------------------------------------------- what depends on whom


def _named(systems: list[Deployment]) -> dict[str, _Provider]:
    found: dict[str, _Provider] = defaultdict(_Provider)
    for asset in Asset.objects.filter(deployment__in=systems, provider__isnull=False).select_related("provider").order_by("id"):
        one = found[outside._name(asset.provider.name)]
        one.names.add(asset.provider.name)
        one.kinds.add(asset.provider.kind)
        one.assets.add(str(asset.uuid))
        one.components[asset.deployment_id].append({
            "name": asset.name, "kind": asset.kind, "said_by": "the asset",
            "tested_on": asset.assessed_at.date().isoformat() if asset.assessed_at else None})
        role = str((asset.metadata if isinstance(asset.metadata, dict) else {}).get("role") or "").strip().lower()
        if asset.kind == Asset.Kind.GATEWAY or role in CONTROL_ROLES or asset.provider.kind in _CONTROL_KINDS:
            one.controls.append({"system": asset.deployment_id, "control": asset.name, "is": role or asset.kind, "says": SAME_HOUR})
    for said in DeclaredComponent.objects.filter(deployment__in=systems).exclude(provider_name="").order_by("id"):
        if not said.provider_name.strip():
            continue
        one = found[outside._name(said.provider_name)]
        one.names.add(said.provider_name)
        if any(held["name"] == said.name and held["kind"] == said.kind for held in one.components[said.deployment_id]):
            continue
        one.components[said.deployment_id].append(
            {"name": said.name, "kind": said.kind, "said_by": "the customer's declaration", "tested_on": None})
        if said.kind == Asset.Kind.GATEWAY:
            one.controls.append({"system": said.deployment_id, "control": said.name, "is": said.kind, "says": SAME_HOUR})
    return dict(found)


def _planned_controls(systems: list[Deployment], found: dict[str, _Provider]) -> None:
    """The remediation options that say themselves that they rest on a provider."""
    for option in RemediationOption.objects.filter(deployment__in=systems, scenario__superseded_by__isnull=True).order_by("id"):
        for needs in option.document.get("dependencies") or []:
            words = str(needs.get("text") or "")
            for key, one in found.items():
                if needs.get("id") in one.assets or (words and f"-{key}-" in f"-{outside._name(words)}-"):
                    one.controls.append({"system": option.deployment_id, "control": option.title, "is": "remediation option",
                                         "says": f"it says that it depends on this provider: {SAME_HOUR}"})
                    break


def _losses(systems: list[Deployment], found: dict[str, _Provider]) -> tuple[dict[str, list[_Loss]], dict[int, set], list[_Loss]]:
    """Each outage loss of a current scenario version by its provider, the scenarios that
    stand on a provider's component without pricing its outage, and the outage losses whose
    provider is not known."""
    of_asset = {uuid: key for key, one in found.items() for uuid in one.assets}
    only = {system.pk: [key for key, one in found.items() if system.pk in one.components] for system in systems}
    by_pk = {system.pk: system for system in systems}
    effects: dict[int, list[CausalEffect]] = defaultdict(list)
    rows = CausalEffect.objects.filter(scenario__deployment__in=systems, scenario__superseded_by__isnull=True)
    for effect in rows.select_related("scenario", "loss_event").order_by("id"):
        effects[effect.loss_event_id].append(effect)
    priced: dict[str, list[_Loss]] = defaultdict(list)
    others: dict[str, set] = defaultdict(set)
    unknown: list[_Loss] = []
    for held in effects.values():
        first = held[0]
        system = by_pk[first.scenario.deployment_id]
        outage = [effect for effect in held if effect.effect_type in engine.HOURS_OF]
        for effect in held:
            if not outage and effect.asset in of_asset:
                others[of_asset[effect.asset]].add((system, first.scenario))
        if not outage:
            continue
        keys, by = {of_asset[effect.asset] for effect in outage if effect.asset in of_asset}, "the component the scenario names"
        if not keys and len(only[system.pk]) == 1:
            (key,) = only[system.pk]
            wrong_kind = found[key].kinds and found[key].kinds <= {Provider.Kind.CLOUD, Provider.Kind.OBSERVABILITY}
            if not (wrong_kind and any(effect.effect_type in engine.OF_AN_AI for effect in outage)):
                keys, by = {key}, "the only provider this system's records name"
        for key in sorted(keys):
            priced[key].append(_Loss(system, first.scenario, first.loss_event, tuple(held), by))
        if not keys:
            unknown.append(_Loss(system, first.scenario, first.loss_event, tuple(held), ""))
    return priced, others, unknown


def _second(key: str, found: dict[str, _Provider], system: Deployment) -> dict:
    """Whether ``system`` has another provider of the same kind on record, and what is
    known of a change to it."""
    others = [one for name, one in found.items()
              if name != key and system.pk in one.components and one.kinds & found[key].kinds]
    if not others:
        return {"recorded": [], "tried": None, "why": "no second provider of the same kind is on record for this system"}
    return {
        "recorded": sorted(min(one.names) for one in others), "tried": NOT_KNOWN, "why": NOT_TRIED,
        "component_tested_on": max((part["tested_on"] for one in others for part in one.components[system.pk] if part["tested_on"]),
                                   default=None),
    }


# ----------------------------------------------------------------------- one outage


def _length(name: str, hours: Decimal | None, a_year: Decimal | None, source: str | None) -> dict:
    """How long the outage lasts and how often one comes, each with where it is from."""
    said = {"from": "you, in this request", "source": source or "no source named"}
    held = outside._of_provider(name, None, None, "provider-outage")
    lengths = held["how_long_hours"]["as_they_were"] if held["state"] == "read" else []
    why = held["why"]
    if held["state"] == "read" and not lengths:
        why = "its history names no outage with a known end"
    reference = held["how_long_hours"]["source"] if lengths else None
    if hours is not None:
        long = {"hours": decimal_text(hours), **said}
    elif lengths:
        hours = Decimal(lengths[len(lengths) // 2])
        long = {"hours": decimal_text(hours), "from": "the provider's own recorded outages: the middle one by length",
                "source": reference}
    else:
        long = {"hours": None, "from": NOT_KNOWN, "why": f"{why}; say how many hours, and where that is from"}
    if a_year is not None:
        often = {"a_year": decimal_text(a_year), **said}
    elif lengths and hours is not None:
        count = sum(1 for one in lengths if Decimal(one) >= hours)
        a_year = Decimal(count) * DAYS_A_YEAR / Decimal(str(held["window"]["days"]))
        often = {"a_year": decimal_text(a_year.quantize(Decimal("0.0001"))), "source": reference,
                 "from": f"the provider's own recorded outages: {count} of {len(lengths)} lasted at least this long in "
                 f"{held['window']['days']} days"}
        if not count:
            a_year, often = None, {"a_year": None, "from": NOT_KNOWN, "why": "no recorded outage lasted this long"}
    else:
        often = {"a_year": None, "from": NOT_KNOWN, "why": f"{why}; say how many a year, and where that is from"}
    return {"hours": hours, "a_year": a_year, "how_long": long, "how_often": often}


def _refs(losses: Iterable[_Loss], hours: Decimal, ep) -> tuple[list, dict, list[dict]]:
    """Each loss at ``hours`` as the portfolio's rule for shared events reads one."""
    refs, held, left = [], {}, []
    for loss in losses:
        where = {"system": str(loss.system.uuid), "scenario": str(loss.scenario.uuid), "event": loss.event.event_key}
        event, read = engine.with_hours(loss.event.as_engine(), hours)
        total = cash_total(event.cash_components, event.currency)
        if not event.cash_components or len(total.unknown) == len(event.cash_components):
            left.append({**where, "why": "none of its costs is known"})
            continue
        keys = {(e.template_id, e.template_version, e.asset, e.business_process) for e in loss.effects}
        ref = ep.EventRef(
            scenario=str(loss.scenario.uuid), event_key=loss.event.event_key, key=next(iter(keys)) if len(keys) == 1 else None,
            spine_effects=frozenset(e.spine_effect for e in loss.effects if e.spine_effect),
            observed_at=tuple(sorted(e.occurred_at for e in loss.effects if e.occurred_at is not None)),
            hypothetical=all(e.origin == "hypothetical" for e in loss.effects),
            gross=tuple(total.at(point).amount for point in POINTS))
        refs.append(ref)
        held[ref.order] = (loss, event.currency, total, read, where)
    return refs, held, left


def _once_each(refs: list, ep) -> tuple[list, dict]:
    """The events one outage counts, no two of them one loss, and for each left out the one
    counted in its place."""
    dropped: dict[tuple, str] = {}
    for one in ep.shared_events(refs):
        sets = ep.counted_sets(one)
        if sets is None:
            raise _refused("concentration_over_limit", "one loss shared by too many scenarios")
        best = max(sets, key=lambda chosen: (sum(one.events[i].gross[1] for i in chosen), [-i for i in chosen]))
        for at, event in enumerate(one.events):
            if at not in best:
                dropped[event.order] = f"{one.events[best[0]].scenario}/{one.events[best[0]].event_key}"
    return [ref for ref in refs if ref.order not in dropped], dropped


def _outage(name: str, losses: list[_Loss], hours, a_year, source) -> dict:
    from .engine import portfolio as ep  # numpy: only when a figure is asked for

    long = _length(name, hours, a_year, source)
    answer = {"how_long": long["how_long"], "how_often": long["how_often"], "losses": [], "not_counted": [], "totals": []}
    if long["hours"] is None:
        return {**answer, "state": NOT_KNOWN, "why": long["how_long"]["why"]}
    if not losses:
        return {**answer, "state": NOT_KNOWN, "why": "no current scenario prices an outage of this provider"}
    with localcontext(compute_context()):
        refs, held, left = _refs(losses, long["hours"], ep)
        answer["not_counted"] = left
        chosen, dropped = _once_each(refs, ep)
        by_currency: dict[str, list] = defaultdict(list)
        for ref in chosen:
            by_currency[held[ref.order][1]].append(ref)
        for ref in refs:
            loss, currency, total, read, where = held[ref.order]
            answer["losses"].append({
                **where, "system_name": loss.system.name, "title": loss.scenario.title, "depends_by": loss.by, "currency": currency,
                "gross_cash": dict(zip(("low", "base", "high"), (Money(a, currency).display() for a in ref.gross), strict=True)),
                "reads_the_hours": read, "unknown_costs": list(total.unknown),
                "counted": ref.order not in dropped, "counted_as": dropped.get(ref.order),
            })
        answer["totals"] = [_total(rows, currency, long["a_year"]) for currency, rows in sorted(by_currency.items())]
    answer["perhaps_twice"] = _perhaps_twice([held[ref.order][0] for ref in chosen])
    return {**answer, "state": "read", "why": None}


def _perhaps_twice(losses: list[_Loss]) -> list[dict]:
    """Systems in which several scenarios price this outage and no rule makes them one."""
    scenarios: dict[Deployment, set[str]] = defaultdict(set)
    for loss in losses:
        scenarios[loss.system].add(str(loss.scenario.uuid))
    return [{"system": str(system.uuid), "scenarios": sorted(held),
             "says": "each of these prices this outage: if two of them price the same work, the total holds it twice"}
            for system, held in scenarios.items() if len(held) > 1]


def _total(rows: list, currency: str, a_year: Decimal | None) -> dict:
    def shown(amount: Decimal) -> str:
        return Money(amount, currency).display()

    ends = [sum((ref.gross[at] for ref in rows), Decimal(0)) for at in range(3)]
    largest = max(ref.gross[1] for ref in rows)
    total = {
        "currency": currency, "reads_as": AT_LEAST, "losses": len(rows),
        "one_outage": dict(zip(("low", "base", "high"), map(shown, ends), strict=True)),
        "largest_single_loss": shown(largest), "a_year": None,
    }
    if a_year is None:
        return {**total, "why": "how often an outage comes is not known, so nothing is said of a year"}
    years = engine.years([ref.gross[1] for ref in rows], a_year, SEVERE)
    if years is None:
        return {**total, "why": "no loss above nought, or too many a year to compute"}
    together, apart = years["bad_year_together"], years["bad_year_apart"]
    worst = f"the worst {decimal_text(100 - SEVERE)} of 100 years, on average"
    if shown(together) == shown(apart):
        means = f"In a bad year ({worst}) it makes no difference here: {shown(together)} either way."
    else:
        means = (f"In a bad year ({worst}) the losses cost {shown(together)} when they fall together, and {shown(apart)} if each "
                 f"came at its own time: {shown(together - apart)} more, while the average year stays {shown(years['average_year'])}.")
    return {**total, "a_year": {
        "chance_of_one_or_more": decimal_text(years["chance_of_a_year_with_one"].quantize(Decimal("0.0001"), ROUND_HALF_EVEN)),
        "average_year": shown(years["average_year"]), "bad_year_is": worst,
        "bad_year_together": shown(together), "bad_year_if_they_came_apart": shown(apart), "difference": shown(together - apart),
        "exact": years["exact"], "read_to": None if years["exact"] else shown(years["step"]),
    }, "means": means}


# ---------------------------------------------------------------------- the document


def view(deployment: Deployment, visible, *, provider: str | None = None, hours: Decimal | None = None,
         a_year: Decimal | None = None, source: str | None = None) -> dict:
    """Every provider of the customer ``deployment`` belongs to, what falls with it, and one
    outage of it. ``visible`` is what the caller may read; nothing outside it is looked at."""
    systems, by = systems_of_the_customer(deployment, visible)
    found = _named(systems)
    if provider is not None and outside._name(provider) not in found:
        raise _refused("provider_not_declared")
    _planned_controls(systems, found)
    priced, others, unknown = _losses(systems, found)
    names = {system.pk: system for system in systems}
    providers = []
    for key, one in sorted(found.items(), key=lambda item: (-len(item[1].components), item[0])):
        if provider is not None and key != outside._name(provider):
            continue
        on_it = [names[pk] for pk in sorted(one.components)]
        losses = priced.get(key, [])
        with_price = {loss.system.pk for loss in losses}
        providers.append({
            "provider": min(one.names), "also_written": sorted(one.names)[1:], "kinds": sorted(one.kinds) or [NOT_KNOWN],
            "systems": [{
                "system": str(system.uuid), "name": system.name, "components": one.components[system.pk],
                "second_provider": _second(key, found, system),
                "outage_is_priced": system.pk in with_price,
            } for system in on_it],
            "controls_that_fall_with_it": [{**control, "system": str(names[control["system"]].uuid)} for control in one.controls],
            "scenarios": sorted({(str(loss.scenario.uuid), loss.scenario.title) for loss in losses}),
            "other_scenarios_on_it": [{"system": str(system.uuid), "scenario": str(scenario.uuid), "title": scenario.title}
                                      for system, scenario in sorted(others.get(key, ()), key=lambda two: two[1].pk)],
            "outage": _outage(min(one.names), losses, hours, a_year, source),
            "not_priced": [str(system.uuid) for system in on_it if system.pk not in with_price],
        })
    declared = {pk for one in found.values() for pk in one.components}
    lost = [{"system": str(system.uuid), "name": system.name, "why": "no record names a provider of this system"}
            for system in systems if system.pk not in declared]
    return {
        "schema": engine.SCHEMA, "deployment": str(deployment.uuid),
        "customer": {"systems": len(systems), "by": by},
        "providers": providers,
        "not_known_what_it_depends_on": {
            "systems": lost,
            "scenarios": [{"system": str(loss.system.uuid), "scenario": str(loss.scenario.uuid), "title": loss.scenario.title,
                           "why": "it prices an outage, and no record says of which provider"} for loss in unknown],
        },
        "every_total_is": AT_LEAST,
        "because": "it holds only what the records name and price" + (
            f"; {len(lost)} of {len(systems)} systems name no provider" if lost else ""),
        "rules": list(RULES), "changes_a_figure": False,
    }


__all__ = ["AT_LEAST", "held_by_staff", "systems_of_the_customer", "view"]
