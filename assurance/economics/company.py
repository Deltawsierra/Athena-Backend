"""Several systems of one customer in one figure (``docs/economics/spec-v1.md``, section 59).

A person names the scenarios, which of them one shared cause brings, which policies are one, and
the line accepted for the whole. :func:`state` reads that, picks each scenario's figures as the
portfolio does (its latest exposure run, whose report may be totalled and whose stored rows still
give its inputs), draws them together (:mod:`.engine.company`) and gives the row to record.

**One customer.** The systems are those of :func:`.provider_concentration.systems_of_the_customer`:
the same owner, and where that owner is a member of staff only those under the same permission to
test; and of these only the ones the asking person may read. A scenario of any other system is
refused in the words of one that does not exist. **A stored total is shown only to somebody who
may read every system in it.** To anybody else it says that and names nothing.

**What is not in the figure is said** (:func:`left_out`): a system without a scenario in it by
name; one of the same customer that the reader may not read by number alone, and only where the
owner is that customer. Where the owner is staff nothing is counted: the others may be somebody
else's. A scenario whose figure cannot be used, or is in another currency, is listed with why.
**Nothing is converted.**

**Policies.** Where two scenarios state the very same policies, they are taken as one policy, whose
yearly maximum is there once: that keeps more with the customer. A person may say that they are
separate, or that policies stated by different systems are one.

It changes no scenario, and no stop, claim or release reads it. It draws, so its caller holds a run
slot.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from decimal import Decimal

from assurance.models import Deployment

from . import portfolio, report
from .engine.money import Money, MoneyRefused, check_reporting_currency
from .engine.stated import StatedRefused, text, tolerance
from .models import (
    CompanyConfirmation,
    CompanyTotal,
    FinancialScenario,
    ScenarioBuild,
    SimulationResult,
    canonical_digest,
)
from .provider_concentration import systems_of_the_customer

KINDS = {"provider": "one provider", "supplier": "one supplier", "identity_service": "one identity service", "other": "another shared cause"}
MOST_SCENARIOS, MOST_CAUSES = 50, 20
OTHER_CURRENCY = "its figures are in {}, and nothing is converted here"
NOT_SHOWN = "this total holds a system that you may not read, or that is no longer this customer's: none of it is shown"
ONE_PERSON = "One person stated this line. It counts once a second person confirmed it."
TAKEN_AS_ONE = "they state the very same policies, so they are taken as one: that keeps more with you. Say so if they are separate"
DOES_NOT_SAY = (
    "a scenario nobody wrote is in no figure, so the whole is at least this much",
    "two scenarios that share a cause nobody named are drawn as if they had nothing to do with each other, and a bad year can then look better than it is",
    "a cost that two systems state for the very same work is in it twice: leave it out of one of them",
    "one shared event is taken as one loss to the insurer; whether yours reads it so stands in the policy",
)


def _refused(code: str, detail: str = ""):
    from .engine import company as engine

    return engine.CompanyRefused(code, detail)


def _object(value, path: str, required: set, optional: set = frozenset()) -> dict:
    if not isinstance(value, dict) or set(value) - required - optional or required - set(value):
        raise _refused("company_malformed", f"{path} holds {sorted(required)} and may hold {sorted(optional)}")
    return value


def _list(value, path: str, most: int, least: int = 0) -> list:
    if not isinstance(value, list) or not least <= len(value) <= most:
        raise _refused("company_malformed", f"{path} is a list of {least} to {most}")
    return value


def _named(value, path: str, among: set[str]) -> list[str]:
    found = _list(value, path, MOST_SCENARIOS, 2)
    if not all(isinstance(one, str) for one in found) or len(set(found)) != len(found) or not set(found) <= among:
        raise _refused("company_malformed", f"{path} names two or more of the scenarios above, each once")
    return sorted(found)


def read(body) -> dict:
    """The one document a person states of a company total."""
    body = _object(body, "the request", {"scenarios", "why", "currency"}, {"causes", "one_policy", "separate_policies", "line"})
    scenarios = _list(body["scenarios"], "scenarios", MOST_SCENARIOS, 1)
    if not all(isinstance(one, str) for one in scenarios) or len(set(scenarios)) != len(scenarios):
        raise _refused("company_malformed", "scenarios names each scenario once, by its uuid")
    among = set(scenarios)
    try:
        check_reporting_currency(body["currency"])
    except (MoneyRefused, TypeError):
        raise _refused("company_malformed", "currency is a currency's code") from None
    try:
        causes = []
        for at, one in enumerate(_list(body.get("causes") or [], "causes", MOST_CAUSES)):
            path = f"causes[{at}]"
            one = _object(one, path, {"name", "kind", "because", "scenarios"})
            if one["kind"] not in KINDS:
                raise _refused("company_malformed", f"{path}.kind is one of {sorted(KINDS)}")
            causes.append({"name": text(one["name"], f"{path}.name"), "kind": one["kind"], "because": text(one["because"], f"{path}.because"),
                           "scenarios": _named(one["scenarios"], f"{path}.scenarios", among)})
        policies = {}
        for name in ("one_policy", "separate_policies"):
            policies[name] = []
            for at, one in enumerate(_list(body.get(name) or [], name, MOST_CAUSES)):
                one = _object(one, f"{name}[{at}]", {"because", "scenarios"})
                policies[name].append({"because": text(one["because"], f"{name}[{at}].because"),
                                       "scenarios": _named(one["scenarios"], f"{name}[{at}].scenarios", among)})
        line = None if body.get("line") is None else tolerance(body["line"])
        why = text(body["why"], "why")
    except StatedRefused as refused:
        raise _refused("company_malformed", refused.detail or str(refused)) from None
    if line is not None and line["currency"] != body["currency"]:
        raise _refused("company_malformed", "the line is in the currency of the figure")
    brought = [sid for one in causes for sid in one["scenarios"]]
    if len(set(brought)) != len(brought):
        raise _refused("company_cause_twice")
    if len({one["name"].casefold() for one in causes}) != len(causes):
        raise _refused("company_malformed", "each cause has a name of its own")
    spoken_of = [sid for held in policies.values() for one in held for sid in one["scenarios"]]
    if len(set(spoken_of)) != len(spoken_of):
        raise _refused("company_policy_twice")
    return {"scenarios": sorted(among), "why": why, "currency": body["currency"], "causes": causes, **policies, "line": line}


# --------------------------------------------------------------- which figures may be used


def _admitted(scenario: FinancialScenario, currency: str):
    """``(the scenario's input, its result, None)``, or ``(None, None, why it is left out)``: the
    portfolio's own rules, but for a scenario whose events or policies are stated on their own,
    which this figure can hold."""
    from .engine import distributions as dist
    from .engine import scenario_simulation as ss
    from .engine import simulation as sim
    from .engine.parameters import ParameterRefused
    from .models import EconomicsRefused
    from .simulation_service import load_input

    result = SimulationResult.objects.exposure_runs().filter(scenario=scenario).order_by("-id").first()
    if result is None:
        return None, None, portfolio.EXCLUSIONS["no_result"]
    document = report.build_report(result)
    if not report.may_be_totalled(document):
        return None, None, document.get("banner_reason") or portfolio.EXCLUSIONS[portfolio._report_exclusion(document)]
    if (document.get("simulation") or {}).get("basis") != ss.ANNUAL_BASIS:
        return None, None, portfolio.EXCLUSIONS["no_annual_loss"]
    try:
        si = load_input(scenario)
        again = ss.digest_of(ss.canonical_inputs(si, severe_percentile=Decimal(result.severe_percentile)))
    except (EconomicsRefused, ParameterRefused, MoneyRefused, ss.ScenarioSimulationRefused, sim.SimulationRefused,
            dist.DistributionRefused):
        again = None
    if again != result.input_digest:
        return None, None, portfolio.EXCLUSIONS["inputs_changed"]
    if si.currency != currency:
        return None, None, OTHER_CURRENCY.format(si.currency)
    return si, result, None


def _one_policy(said: Mapping, inputs: Mapping[str, object], engine) -> list[dict]:
    """Which scenarios' policies are one: those a person said, and those stated alike."""
    groups, settled = [], set()
    for one in said["separate_policies"]:
        settled.update(one["scenarios"])
    for one in said["one_policy"]:
        here = [sid for sid in one["scenarios"] if sid in inputs]
        for sid in here:
            if inputs[sid].insurance is None:
                raise _refused("company_policy_missing", sid)
            if not engine.same_terms(inputs[here[0]].insurance, inputs[sid].insurance):
                raise _refused("company_policies_differ", f"{here[0]} and {sid}")
        settled.update(here)
        if len(here) > 1:
            groups.append({"scenarios": here, "because": one["because"], "said_by": "a person"})
    rest = [sid for sid, si in inputs.items() if si.insurance is not None and sid not in settled]
    while rest:
        alike = [sid for sid in rest if engine.same_terms(inputs[rest[0]].insurance, inputs[sid].insurance)]
        rest = [sid for sid in rest if sid not in alike]
        if len(alike) > 1:
            groups.append({"scenarios": sorted(alike), "because": TAKEN_AS_ONE, "said_by": "their terms"})
    return groups


def state(deployment: Deployment, visible, body, author, *, seed: int, policy: str, draws: int, severe_percentile: Decimal,
          time_budget: float) -> tuple[CompanyTotal, bool]:
    """The recorded total for what ``body`` states, drawn now, or the one recorded for the very
    same statement and figures (``False``). Everything is checked before anything is drawn."""
    from .engine import company as engine
    from .engine import portfolio as ep
    from .engine import scenario_simulation as ss

    deadline = time.monotonic() + time_budget

    def check_time(stage: str) -> None:
        if time.monotonic() > deadline:
            raise ss.ScenarioSimulationRefused("time_over_budget", f"past {time_budget:g} s at {stage}")

    said = read(body)
    systems, by = systems_of_the_customer(deployment, visible)
    names = {str(system.uuid): system.name for system in systems}
    rows = {str(row.uuid): row for row in FinancialScenario.objects.filter(deployment__in=systems).select_related("deployment")}
    replaced = set(FinancialScenario.objects.filter(deployment__in=systems, supersedes__isnull=False).values_list("supersedes_id", flat=True))
    for sid in said["scenarios"]:
        if sid not in rows:
            raise _refused("company_scenario_unknown", sid[:60])
        if rows[sid].pk in replaced:
            raise _refused("company_scenario_superseded", sid)
    inputs, listed, left = {}, [], []
    for sid in said["scenarios"]:
        row = rows[sid]
        where = {"scenario": sid, "title": row.title, "system": str(row.deployment.uuid)}
        si, result, why = _admitted(row, said["currency"])
        check_time(f"scenario {sid}")
        if si is None:
            left.append({**where, "why": why})
            continue
        inputs[sid] = si
        listed.append({**where, "result": str(result.uuid), "input_digest": result.input_digest})
    if not inputs:
        raise _refused("company_nothing_to_total", "; ".join(f"{one['scenario']}: {one['why']}" for one in left)[:1500])
    causes, applied = [], []
    for number, one in enumerate(said["causes"]):
        here = [sid for sid in one["scenarios"] if sid in inputs]
        for sid in here:
            if engine.timed(inputs[sid]):
                raise _refused("company_cause_timed", sid)
        applied.append({**one, "key": str(number), "applies_to": here if len(here) > 1 else [],
                        "says": None if len(here) > 1 else "fewer than two of its scenarios are in the figure, so it joins nothing"})
        if len(here) > 1:
            causes.append(engine.Cause(str(number), tuple(here)))
    groups = _one_policy(said, inputs, engine)
    joined = []
    for system in {rows[sid].deployment_id for sid in inputs}:
        refs = []
        for sid in inputs:
            if rows[sid].deployment_id == system:
                refs += portfolio._event_refs(rows[sid], ScenarioBuild.objects.filter(scenario=rows[sid]).first(), Decimal(1), ep)
        joined += ep.shared_events(refs)
    asked = {"said": said, "included": listed, "seed": str(seed), "policy": policy, "version": engine.VERSION}
    digest = canonical_digest(asked)
    for row in CompanyTotal.objects.filter(deployment=deployment).order_by("-id"):
        if row.holds() and row.figures["asked_digest"] == digest:
            return row, False
    drawn = engine.run(
        [engine.Member(sid, str(rows[sid].deployment.uuid), si) for sid, si in inputs.items()], causes,
        [tuple(one["scenarios"]) for one in groups], joined, seed=seed, draws=draws, severe_percentile=severe_percentile,
        currency=said["currency"], line=said["line"], check_time=check_time)
    figures = {
        "asked_digest": digest, "policy": policy, "drawn": drawn, "included": listed, "left_out": left, "causes": applied, "one_policy": groups,
        "systems": {system: names[system] for system in sorted({one["system"] for one in listed})}, "customer": by,
    }
    row = CompanyTotal(deployment=deployment, said=said, figures=figures, author=author)
    row.save()
    return row, True


# ------------------------------------------------------------------------------ shown


def left_out(deployment: Deployment, visible, inside: set[str]) -> dict:
    """The systems of the customer that are not in the figure, as this reader may know them."""
    systems, by = systems_of_the_customer(deployment, visible)
    named = [{"system": str(one.uuid), "name": one.name, "why": "no scenario of it is in the figure"}
             for one in systems if str(one.uuid) not in inside]
    owner, unread = deployment.owner, 0
    staff = owner is None or any(getattr(owner, role, False) for role in ("is_superuser", "is_admin", "is_analyst"))
    if not staff:
        unread = Deployment.objects.filter(owner=owner).exclude(pk__in=[one.pk for one in systems]).count()
    count = len(named) + unread
    return {
        "systems": named, "more_you_may_not_read": unread, "count": count, "how_the_customer_is_known": by,
        "says": "every system of this customer is in this figure" if not count else
        f"not in this figure: {count} {'system' if count == 1 else 'systems'} of this customer"
        + (f", {unread} of them not readable for you" if unread else ""),
        "others_not_looked_at": None if not staff else "this system has no owner on record: no other is counted or named" if owner is None else
        "the owner of this system is a member of staff, so other systems of theirs may be another customer's: none is counted or named",
    }


def _shown(record: Mapping, names: Mapping[str, str]) -> dict:
    """The figures at the currency's minor unit, each system with its name."""
    currency = record["currency"]

    def money(value):
        return None if value is None else f"{Money(Decimal(value), currency).display_amount():f}"

    plain = {"mean_undefined", "worst_years", "of_years", "systems"}
    lines = {}
    for name, line in record["lines"].items():
        lines[name] = {key: value if key in plain else money(value) for key, value in line.items()}
        lines[name]["systems"] = [{
            "system": part["system"], "name": names[part["system"]], "scenarios": part["scenarios"],
            "alone": {key: money(value) for key, value in part["alone"].items()},
            **{key: money(part[key]) for key in ("adds_to_the_average", "adds_to_the_worst_years", "bad_year_of_the_others")},
        } for part in line["systems"]]
    policies = [{**one, "paid_on_average": money(one["paid_on_average"]),
                 "paid_on_average_if_each_had_it_to_itself": money(one["paid_on_average_if_each_had_it_to_itself"]),
                 "policies": [{**each, "paid_on_average": money(each["paid_on_average"])} for each in one["policies"]]}
                for one in record["policies"]]
    return {**record, "lines": lines, "policies": policies}


def _says(record: Mapping, shown: Mapping) -> list[str]:
    """What the figure says in plain sentences, the headline line."""
    line, raw, currency = shown["lines"][record["headline"]], record["lines"][record["headline"]], record["currency"]
    where = "after insurance" if record["headline"] == "after_insurance" else "before insurance"
    rest = 100 - Decimal(record["severe_percentile"])
    first = f"In a bad year ({rest.normalize():f} of 100 years are worse) all systems together cost {line['severe_plausible']} {currency} {where}"
    first += f"; the average year costs {line['mean']} {currency}." if line["mean"] is not None else "; the average does not exist, because a stated range has none."
    off = Decimal(raw["that_sum_is_off_by"])
    second = f"Adding up each system's own bad year would say {line['sum_of_the_single_bad_years']} {currency}"
    if abs(off) <= abs(Decimal(raw["severe_plausible"])) / 1000:
        return [first, second + ", which is the same here."]
    size = f"{Money(abs(off), currency).display_amount():f}"
    return [first, second + (f": {size} {currency} too much, because the bad years do not all fall together." if off > 0 else
                             f": {size} {currency} too little, because it counts what is there once for each system again.")]


def served(row: CompanyTotal, deployment: Deployment, visible) -> dict:
    """One total as this reader may see it."""
    about = {"uuid": str(row.uuid), "at": row.recorded_at.isoformat()}
    if not row.holds():
        return {**about, "shown": False, "why": "the stored total does not verify, so what it says is not shown"}
    figures, readable = row.figures, {str(one.uuid) for one in systems_of_the_customer(deployment, visible)[0]}
    if not {one["system"] for one in [*figures["included"], *figures["left_out"]]} <= readable:
        return {"uuid": str(row.uuid), "shown": False, "why": NOT_SHOWN}
    second = CompanyConfirmation.objects.filter(total=row).first()
    confirmed = second is not None and second.holds()
    record = figures["drawn"]
    shown = _shown(record, figures["systems"])
    line = None
    if row.said["line"] is not None:
        held = record["line"]
        line = {**row.said["line"], **held, "amount": f"{Money(Decimal(row.said['line']['amount']), record['currency']).display_amount():f}",
                "set_by": row.author_username, "confirmed_by": second.confirmer_username if confirmed else None, "counts": confirmed,
                "says": f"{held['years_above']} of {held['of_years']} simulated years cost more than the line; accepted is a chance of "
                        f"{held['accepted']}. " + ("" if confirmed else ONE_PERSON)}
        line["says"] = line["says"].strip()
    named = [one["scenario"] for one in figures["included"]]
    replaced = [str(one) for one in FinancialScenario.objects.filter(
        uuid__in=named, superseded_by__isnull=False).order_by("id").values_list("uuid", flat=True)]
    return {
        **about, "shown": True, "digest": row.content_digest, "by": row.author_username, "asked_through": str(row.deployment.uuid),
        "said": row.said, "says": _says(record, shown), "figures": shown, "line": line, "included": figures["included"],
        "left_out": figures["left_out"], "causes": figures["causes"], "one_policy": figures["one_policy"], "systems": figures["systems"],
        "not_in_this_figure": left_out(deployment, visible, set(figures["systems"])),
        "replaced_since": {"scenarios": replaced, "says": "a newer version of these is in force: draw the figure anew"} if replaced else None,
        "does_not_say": list(DOES_NOT_SAY), "changes_a_figure": False,
    }


def totals(deployment: Deployment, visible) -> list[CompanyTotal]:
    """The totals asked through any system of this customer that the reader may read."""
    return list(CompanyTotal.objects.filter(deployment__in=systems_of_the_customer(deployment, visible)[0])
                .select_related("deployment").order_by("-id")[:50])


__all__ = ["KINDS", "left_out", "read", "served", "state", "totals"]
