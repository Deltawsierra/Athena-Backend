"""The ledger of real incidents: what they cost, what came back, and what is left out.

:func:`ledger` gives a deployment's entries and their sums, for each year, kind of loss and
currency. A sum holds only what a second person confirmed and what is final, and of an entry
and its corrections only the newest confirmed one. What is not in a sum is counted beside it,
with why. Amounts of two currencies are never added. A range stays a range: a sum says the
least and the most, and how many of its amounts are estimates. What came back is not known
where one entry does not know it, and it is never read as nought. The year is the year it
happened in, not the year it was paid.

What a plan says will be spent on an incident is the core's own kind of money
(``mythos_core.measures.PLANNED_EXPENSE``) and enters no sum of what was spent. It stands in rows
of its own (:func:`_beside`), with what was spent beside it, and with the difference over those
entries alone where both are known in one currency. A plan is no evidence that anything was paid,
and what was not paid yet is not known, never nought.

:func:`in_force_on` finds the result that stood on the day of a loss: the newest version of its
scenario that was approved on that day and had a completed run by then. Its id and digest are
kept with the loss, so that forecasts can be held against what happened later
(:mod:`.forecasts`, which reads the entries through :func:`walk`). Nothing is compared here.
No release, claim or stop reads this ledger.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal

from mythos_core.measures import PLANNED_EXPENSE

from .engine.money import Money
from .engine.stated import ESTIMATE, FINAL, UNKNOWN, ends
from .engine.taxonomy import FAMILIES, LossFamily
from .models import (
    SIMULATION_COMPLETED,
    FinancialScenario,
    LossEntry,
    ReviewVerdict,
    ScenarioReview,
    SimulationResult,
    StatedConfirmation,
)

ENTRIES_LIMIT = 500
#: Why a standing entry is in no sum.
NOT_VERIFIED, NOT_CONFIRMED = "the stored entry does not verify", "not confirmed by a second person"
STILL_OPEN, COST_UNKNOWN = "still open", "its cost is not known"
RULE = (
    "Only entries that a second person confirmed and that are final are summed, by the year it happened in. "
    "Currencies are never added together. What is only planned is in no sum of what was spent."
)
PLANNED_RULE = (
    "Planned is what a budget, an offer, an order or an estimate says will be spent. It stands beside what was spent and "
    "is never added to it. The difference is what was spent less what was planned, over the entries for which both are known."
)


def in_force_on(scenario_id, happened_on: str) -> dict:
    """The result in force for the scenario on that day: its id and digest, or why there is none."""
    if scenario_id is None:
        return {"simulation": None, "result_digest": None, "why": "no scenario is named"}
    from .tolerance import whole_scenario

    end = datetime.combine(date.fromisoformat(happened_on) + timedelta(days=1), time.min, tzinfo=UTC)
    versions = FinancialScenario._base_manager.filter(pk__in=whole_scenario(scenario_id), recorded_at__lt=end)
    for version in versions.order_by("-id").values_list("pk", flat=True):
        review = (ScenarioReview._base_manager.filter(scenario_id=version, reviewed_at__lt=end)
                  .order_by("-reviewed_at", "-id").first())
        if review is None or review.verdict != ReviewVerdict.APPROVED:
            continue
        run = (SimulationResult._base_manager
               .filter(scenario_id=version, remediation__isnull=True, status=SIMULATION_COMPLETED, recorded_at__lt=end)
               .order_by("-id").first())
        if run is not None:
            return {"simulation": str(run.uuid), "result_digest": run.result_digest, "why": None}
    return {"simulation": None, "result_digest": None, "why": "no approved version had a completed run by that day"}


def _shown(value: Decimal, currency: str) -> str:
    return format(Money(value, currency).display_amount(), "f")


def _both(low: Decimal, high: Decimal, currency: str) -> dict:
    return {"least": _shown(low, currency), "most": _shown(high, currency), "exact": low == high}


def entry(row: LossEntry, second: StatedConfirmation | None, corrected_by: str | None, verified: bool) -> dict:
    served = {
        "uuid": str(row.uuid), "verified": verified, "entered_by": row.author_username,
        "entered_at": row.recorded_at.isoformat(),
        "confirmed_by": second.confirmer_username if second else None,
        "scenario": str(row.scenario.uuid) if row.scenario_id else None,
        "corrects": str(row.corrects.uuid) if row.corrects_id else None, "corrected_by": corrected_by,
    }
    if not verified:
        return {**served, "not_reported": "the stored entry does not verify, so what it says is not shown"}
    said = dict(row.said)
    if said["near_miss"]:
        said = {**said, "loss": "0", "word": "near miss"}
    if "planned" in said:
        said = {**said, "planned_is": PLANNED_EXPENSE}
    return {**served, **said, "kind_label": FAMILIES[LossFamily(said["kind"])].label,
            "result_in_force": row.result_in_force}


def walk(deployment) -> tuple[dict, dict, list[tuple[LossEntry, str | None]]]:
    """``(every entry by its key, each one's confirmation, what stands)``. What stands, newest
    first: of an entry and its corrections the newest confirmed one with ``None``, or with why
    it is in no sum; and every newer one that nobody confirmed, or that does not verify."""
    rows = {row.pk: row for row in LossEntry.objects.filter(deployment=deployment)
            .select_related("scenario", "corrects").order_by("id")}
    second = {row.loss_id: row for row in StatedConfirmation.objects.filter(deployment=deployment, loss__isnull=False)}
    settled: set = set()
    stands = []
    for pk in sorted(rows, reverse=True):
        row, why = rows[pk], None
        if pk in settled:
            settled.add(row.corrects_id)  # an older entry of an incident whose newer one is confirmed
            continue
        if not (row.holds() and (pk not in second or second[pk].holds())):
            why = NOT_VERIFIED
        elif pk not in second:
            why = NOT_CONFIRMED
        else:
            settled.add(row.corrects_id)
            if row.said["state"] != FINAL:
                why = STILL_OPEN
            elif row.said["costs"] == UNKNOWN:
                why = COST_UNKNOWN
        stands.append((row, why))
    return rows, second, stands


def _add(sums: dict, said: dict) -> None:
    year, kind = said["happened_on"][:4], said["kind"]
    recovered = said["recovered"] if isinstance(said["recovered"], list) else []
    # What came back in a currency that nothing was paid in stands in a row of its own.
    for currency in sorted({a["currency"] for a in [*said["costs"], *recovered]}):
        held = sums.setdefault((year, kind, currency), {
            "entries": 0, "elsewhere": 0, "estimates": 0, "cost": [Decimal(0)] * 2, "back": [Decimal(0)] * 2, "back_unknown": 0})
        held["entries"] += 1
        held["back_unknown"] += said["recovered"] == UNKNOWN
        held["elsewhere"] += any(a["currency"] != currency for a in recovered)
        for name, amounts in (("cost", said["costs"]), ("back", recovered)):
            for amount in amounts:
                if amount["currency"] == currency:
                    held[name] = [a + b for a, b in zip(held[name], ends(amount), strict=True)]
                    held["estimates"] += amount["source"]["kind"] == ESTIMATE


def _in(amounts: list[dict], currency: str) -> list[Decimal]:
    held = [ends(one) for one in amounts if one["currency"] == currency]
    return [sum((one[end] for one in held), Decimal(0)) for end in (0, 1)]


def _beside(stands) -> list[dict]:
    """What was planned for each year, kind of loss and currency, and what was spent beside it.
    A confirmed entry counts here while it is open too: its plan is known, its cost is not yet."""
    rows: dict = {}
    for row, why in stands:
        said = row.said if why not in (NOT_VERIFIED, NOT_CONFIRMED) else {}
        for currency in sorted({one["currency"] for one in said.get("planned") or []}):
            held = rows.setdefault((said["happened_on"][:4], said["kind"], currency), {
                "entries": 0, "both": 0, "planned": [Decimal(0)] * 2, "of_both": [Decimal(0)] * 2, "spent": [Decimal(0)] * 2})
            planned = _in(said["planned"], currency)
            held["entries"] += 1
            held["planned"] = [a + b for a, b in zip(held["planned"], planned, strict=True)]
            if why is None and any(one["currency"] == currency for one in said["costs"]):
                held["both"] += 1
                held["of_both"] = [a + b for a, b in zip(held["of_both"], planned, strict=True)]
                held["spent"] = [a + b for a, b in zip(held["spent"], _in(said["costs"], currency), strict=True)]
    served = []
    for (year, kind, currency), held in sorted(rows.items()):
        both, planned, spent = held["both"], held["of_both"], held["spent"]
        missing = held["entries"] - both
        served.append({
            "year": year, "kind": kind, "kind_label": FAMILIES[LossFamily(kind)].label, "currency": currency,
            "entries": held["entries"], "planned_is": PLANNED_EXPENSE, "planned": _both(*held["planned"], currency),
            "both_known": {
                "entries": both, "planned": _both(*planned, currency), "spent": _both(*spent, currency),
                "difference": _both(spent[0] - planned[1], spent[1] - planned[0], currency),
            } if both else None,
            "not_known": f"what was spent is not known, or not final, in {currency} for {missing} of {held['entries']} "
            "entries" if missing else None,
        })
    return served


def ledger(deployment) -> dict:
    """The deployment's newest entries, the sums, and what is not in them."""
    rows, second, stands = walk(deployment)
    corrected_by = {row.corrects_id: str(row.uuid) for row in rows.values() if row.corrects_id}
    verified = {pk: row.holds() and (pk not in second or second[pk].holds()) for pk, row in rows.items()}
    sums: dict = {}
    near: Counter = Counter()
    left: Counter = Counter()
    for row, why in stands:
        if why is not None:
            left[("not known" if why == NOT_VERIFIED else row.said["happened_on"][:4], why)] += 1
        elif row.said["near_miss"]:
            near[(row.said["happened_on"][:4], row.said["kind"])] += 1
        else:
            _add(sums, row.said)
    served = []
    for (year, kind, currency), held in sorted(sums.items()):
        cost, back = held["cost"], held["back"]
        unknown = held["back_unknown"]
        served.append({
            "year": year, "kind": kind, "kind_label": FAMILIES[LossFamily(kind)].label, "currency": currency,
            "entries": held["entries"], "amounts_that_are_estimates": held["estimates"],
            "cost": _both(*cost, currency),
            "recovered": None if unknown else _both(*back, currency),
            "after_recovery": None if unknown else _both(cost[0] - back[1], cost[1] - back[0], currency),
            "not_known": f"what came back is not known for {unknown} of {held['entries']} entries" if unknown else None,
            "in_other_currencies": f"{held['elsewhere']} of the entries also got something back in another currency, "
            "which is not in this row" if held["elsewhere"] else None,
        })
    entries = [entry(rows[pk], second.get(pk), corrected_by.get(pk), verified[pk]) for pk in sorted(rows, reverse=True)]
    return {
        "rule": RULE,
        "sums": served,
        "planned_rule": PLANNED_RULE,
        "planned": _beside(stands),
        "near_misses": [{"year": y, "kind": k, "entries": n} for (y, k), n in sorted(near.items())],
        "left_out": [{"year": y, "why": why, "entries": n} for (y, why), n in sorted(left.items())],
        "entries": entries[:ENTRIES_LIMIT],
        "entries_not_listed": max(0, len(entries) - ENTRIES_LIMIT),
    }


__all__ = [
    "COST_UNKNOWN", "NOT_CONFIRMED", "NOT_VERIFIED", "PLANNED_RULE", "RULE", "STILL_OPEN", "entry", "in_force_on", "ledger", "walk",
]
