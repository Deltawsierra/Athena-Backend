"""The AI insurance check: what each stated policy says of AI, by the wording a person typed
in, for every scenario of one deployment (``docs/economics/spec-v1.md``, section 47).

:func:`check` holds, for each current scenario version and each policy its parameter set
states, one answer for each kind of cost the scenario holds (:mod:`.engine.insurance_check`),
with the words and their place. Where the answer is unclear, the loss is shown both ways, from
the scenario's latest run on record and never from a new one:

- where the run itself settled the unclear exclusion both ways (section 17.1), its two sides;
- else what stayed with the customer in the run, and the same with what this policy, and any
  policy above it, paid in the run added. That is the most that can hang on the point, and it
  reads ``at most`` where only part of the policy's kinds of cost is unclear.

The most expensive point stands first; one without a figure stands last and says why. Each
point is one question for the broker or the insurer, with the records of this deployment that
may help to answer it, named only where there are some.

An entry keeps the digest of the policy's terms as they were that day: a policy whose terms
moved since is marked. The policy's renewal is the day to look again.

Published changes of policies a person accepted (section 49) add questions of their own at the
end, through :func:`.outside_evidence.published_questions`, and move nothing else here.

It says of nothing that an insurer pays: every answer is by the wording entered. It writes
nothing, draws nothing, changes no figure, and no stop reads it.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from datetime import date
from decimal import Decimal

from assurance import watched
from assurance.models import ApprovalVersion, Deployment
from assurance.records.models import MeasuredRun
from pentest.models import EngagementStop

from . import report
from .engine import insurance_check as engine
from .engine import insurance_terms as it
from .engine.formulas import CASH_FAMILIES
from .engine.taxonomy import LossFamily
from .models import (
    CustomerParameterSet,
    EngineRefused,
    FinancialScenario,
    LossComponent,
    LossEvent,
    PolicyWording,
    ScenarioBuild,
    SimulationResult,
    canonical_digest,
)

#: Which records may help to answer an insurer, by what they are of.
_TESTS = frozenset({"site_scan", "assistant_test", "retest"})
_GATE = "gate_decision"


def _policies(version: CustomerParameterSet) -> dict[str, dict]:
    """Each policy a parameter-set version states: what it lists, excludes and marks as
    unclear, the policy it sits above, and the digest of its terms."""
    content = version.content()
    if content.policies is not None:
        by_key = {policy.key: policy for policy in content.policies.policies}
        documents = {document["key"]: document for document in content.policies.document}
        return {key: {
            "covers": it._root(policy, by_key).covers, "excludes": policy.excludes, "above": policy.above,
            "unclear": policy.unclear, "clause": (documents[key].get(it.AI_EXCLUSION) or {}).get("words"),
            "digest": canonical_digest(documents[key]),
        } for key, policy in by_key.items()}
    policy = content.insurance_policy()
    if policy is None:
        return {}
    excludes = frozenset(policy.exclusions)
    return {engine.ONE_POLICY: {
        "covers": frozenset(CASH_FAMILIES) - excludes - {LossFamily.INSURANCE.value}, "excludes": excludes, "above": None,
        "unclear": frozenset(), "clause": None, "digest": canonical_digest(policy.as_dict()),
    }}


def _newest(deployment_id: int, set_key: str) -> CustomerParameterSet | None:
    return CustomerParameterSet.objects.filter(deployment_id=deployment_id, set_key=set_key).order_by("-version").first()


def terms_digest_now(deployment_id: int, set_key: str, policy: str) -> str:
    """The digest of ``policy``'s terms in the newest version of the set, or a refusal."""
    version = _newest(deployment_id, set_key)
    held = {} if version is None else _policies(version)
    if policy not in held:
        raise EngineRefused("policy_not_stated", engine.REFUSALS["policy_not_stated"], f"{set_key}/{policy}")
    return held[policy]["digest"]


def _entries(deployment: Deployment) -> tuple[dict[tuple[str, str], PolicyWording], list[dict]]:
    """The newest entry for each policy, and the entries that no longer verify."""
    newest, broken = {}, []
    for row in PolicyWording.objects.filter(deployment=deployment).order_by("id"):
        if row.holds():
            newest[row.said["parameter_set"], row.said["policy"]] = row
        else:
            broken.append({"entry": str(row.uuid), "code": "wording_not_verified",
                           "why": engine.REFUSALS["wording_not_verified"]})
    return newest, broken


def _words(kinds) -> str:
    return ", ".join(sorted(str(kind).replace("_", " ") for kind in kinds))


# ------------------------------------------------------------------------- the money


def _money(scenario: FinancialScenario, key: str, stated: Mapping[str, dict], unclear: set[str], held: set[str]) -> dict:
    """What hangs on the point, from the latest run on record: a year on average if the
    policy pays these costs and if it does not, and the difference."""

    def nothing(why: str) -> dict:
        return {"known": False, "why": why}

    result = (SimulationResult.objects.exposure_runs().filter(scenario=scenario, deployment_id=scenario.deployment_id)
              .order_by("-id").first())
    if result is None:
        return nothing("no run of this scenario is on record")
    document = report.build_report(result)
    lines = (document["summary"] or {}).get("lines")
    if lines is None:
        return nothing(f"its latest run gives no figure: {document['summary'].get('not_reported')}")
    currency, terms = document["currency"]["code"], document.get("insurance")
    mean = {line: lines[line].get("mean") for line in ("gross_cash", "retained_cash")}
    paid, not_paid, bad, bad_is, at_most = mean["retained_cash"], None, None, None, False
    if terms is None:
        if key == engine.ONE_POLICY:
            not_paid, at_most = mean["gross_cash"], bool((held & stated[key]["covers"]) - unclear)
            basis = "the run after insurance, and the same run before insurance"
    else:
        asked = [one for one in terms["open_questions"] if one["policy"] == key and one["question"] == it.AI_EXCLUSION]
        if asked:
            paid = asked[0]["otherwise_figures"]["mean"]
        if asked and unclear <= stated[key]["unclear"]:
            not_paid, bad = asked[0]["counted_figures"]["mean"], asked[0]["difference"]["severe_plausible"]
            basis, bad_is = "the run settled every year both ways", "the level that the worst years are above"
        else:
            tower = {key}
            while more := {name for name, one in stated.items() if one["above"] in tower} - tower:
                tower |= more
            rows = [one["paid"] for one in terms["policies"] if one["key"] in tower]
            if rows and mean["retained_cash"] is not None and all(None not in row.values() for row in rows):
                not_paid = str(Decimal(mean["retained_cash"]) + sum(Decimal(row["on_average"]) for row in rows))
                bad = str(sum(Decimal(row["in_a_bad_year"]) for row in rows))
            bad_is = "the average of the worst years by the loss before insurance"
            at_most = bool((held & stated[key]["covers"]) - unclear)
            basis = "what stayed with you in the run, and the same with what this policy and any above it paid added"
    if paid is None or not_paid is None:
        return nothing("its latest run holds no figure for this policy on both sides")
    return {
        "known": True, "currency": currency, "run": str(result.uuid), "is_a": document["summary"]["basis"],
        "stays_with_you_if_it_pays": paid, "stays_with_you_if_it_does_not": not_paid,
        "at_stake": str(max(Decimal(not_paid) - Decimal(paid), Decimal(0))), "at_stake_in_a_bad_year": bad,
        "bad_year_is": bad_is,
        "reads_as": "at most" if at_most else "the difference", "basis": basis, "banner": document["banner"],
    }


# --------------------------------------------------------------------- the questions


def records_that_may_help(deployment: Deployment) -> list[dict]:
    """The records of this deployment an insurer may ask for, each only where there is one."""
    found = []

    def add(of: str, says: str, count: int | None) -> None:
        if count is None or count:
            found.append({"of": of, "says": says, "records": count})

    for kind, says, read in watched.KINDS:
        if kind in _TESTS or kind == _GATE:
            records, came, _about = read(deployment)
            if came is not None:
                add("tests" if kind in _TESTS else "approvals", says, records)
    add("tests", "attack tests with their counted attempts", MeasuredRun.objects.filter(deployment=deployment).count())
    add("approvals", "which workflows were approved, and since when", ApprovalVersion.objects.filter(deployment=deployment).count())
    if deployment.engagement_id is not None:
        add("stops", "stops that were asked for, and how each ended",
            EngagementStop.objects.filter(engagement_ref=str(deployment.engagement_id)).count())
    return found


def _question(point: dict, helps: list[dict]) -> dict:
    said = [one for kind in point["kinds"] if kind["answer"] == engine.UNCLEAR for one in kind["words"]]
    costs, money = _words(point["unclear_kinds"]), point["money"]
    words = "; ".join(dict.fromkeys(f"{one['place']}: \"{one['words']}\"" for one in said))
    asked = f"If AI is the cause of \"{point['title']}\", does the policy \"{point['policy']}\" pay for {costs}?"
    background = f"The wording entered says, at {words}." if words else "No passage on AI has been entered for this policy."
    stake = (f"{money['at_stake']} {money['currency']} a year on average hang on the answer"
             f"{' at most' if money['reads_as'] == 'at most' else ''}." if money["known"] and money["is_a"] == "annual_loss"
             else f"{money['at_stake']} {money['currency']} for one such event hang on the answer." if money["known"]
             else f"What hangs on the answer is not known: {money['why']}.")
    return {"question": asked, "background": background, "at_stake": stake, "scenario": point["scenario"],
            "policy": point["policy"], "records_that_may_help": helps, "until_answered": engine.ASK}


# ---------------------------------------------------------------------- the document


def _look_again(row: PolicyWording | None, today: date) -> dict:
    renews = None if row is None else row.said["renews_on"]
    if renews is None:
        return {"on": None, "due": None, "why": "nobody has entered when this policy renews"}
    due = date.fromisoformat(renews) <= today
    return {"on": renews, "due": due, "why": "the policy has renewed since: read its new wording" if due
            else "the policy renews on this day, and its wording may change"}


def _readings(deployment: Deployment, entries: Mapping) -> Iterator[tuple]:
    """Each current scenario version: how it is named, its parameter set, the policies that set
    states, its kinds of cost, and one answer for each policy with the entry it rests on."""
    for scenario in FinancialScenario.objects.filter(deployment=deployment, superseded_by__isnull=True).order_by("id"):
        named = {"scenario": str(scenario.uuid), "title": scenario.title}
        build = ScenarioBuild.objects.filter(scenario=scenario).select_related("parameter_set").first()
        stated = {} if build is None else _policies(build.parameter_set)
        set_key = None if build is None else build.parameter_set.set_key
        costs = set()
        if stated:
            costs = set(LossComponent.objects.filter(loss_event__in=LossEvent.objects.filter(scenario=scenario))
                        .values_list("family", flat=True)) & set(CASH_FAMILIES)
        answers = []
        for key, terms in stated.items():
            row = entries.get((set_key, key))
            kinds = [engine.reading(
                kind, listed=kind in terms["covers"], excluded=kind in terms["excludes"],
                clause=terms["clause"] if kind in terms["unclear"] else None,
                passages=None if row is None else row.said["passages"]) for kind in sorted(costs)]
            answer = {"policy": key, "answer": engine.overall(kinds), "kinds": kinds,
                      "terms_changed_since_the_check": None if row is None else row.terms_digest != terms["digest"]}
            answers.append(answer)
        yield named, scenario, set_key, stated, costs, answers


def what_rests_on(deployment: Deployment) -> dict[tuple[str, str], list[dict]]:
    """For each stated policy the current scenarios it answers for (covered or unclear), with
    what hangs on its paying all of those costs, the largest first within a currency."""
    entries, _broken = _entries(deployment)
    held: dict[tuple[str, str], list[dict]] = {}
    for named, scenario, set_key, stated, costs, answers in _readings(deployment, entries):
        for answer in answers:
            kinds = {one["kind"] for one in answer["kinds"] if one["answer"] in (engine.COVERED, engine.UNCLEAR)}
            if kinds:
                held.setdefault((set_key, answer["policy"]), []).append({
                    **named, "answer": answer["answer"], "kinds": sorted(kinds),
                    "money": _money(scenario, answer["policy"], stated, kinds, costs)})
    for rows in held.values():
        rows.sort(key=_largest_first)
    return held


def _largest_first(point: Mapping) -> tuple:
    """Across currencies amounts are not compared, so each currency stands together, and what
    has no figure is last."""
    money = point["money"]
    return not money["known"], money.get("currency", ""), -Decimal(money.get("at_stake", 0)), point["scenario"]


def check(deployment: Deployment, today: date) -> dict:
    """Every policy and every scenario of ``deployment``, the unclear points with the money
    that hangs on them, and the questions they make."""
    from . import outside_evidence

    entries, broken = _entries(deployment)
    newest: dict[str, dict[str, dict]] = {}
    scenarios, points, without = [], [], []
    for named, scenario, set_key, stated, costs, answers in _readings(deployment, entries):
        if set_key is not None and set_key not in newest:
            newest[set_key] = _policies(_newest(deployment.pk, set_key))
        if not stated:
            without.append({**named, "why": "its parameter set states no policy"})
            continue
        for answer in answers:
            key, kinds = answer["policy"], answer["kinds"]
            unclear = {one["kind"] for one in kinds if one["answer"] == engine.UNCLEAR}
            if unclear:
                points.append({**named, **answer, "unclear_kinds": sorted(unclear),
                               "money": _money(scenario, key, stated, unclear, costs)})
        scenarios.append({**named, "policies": answers})
    points.sort(key=lambda one: (*_largest_first(one), one["policy"]))
    helps = records_that_may_help(deployment) if points else []
    policies = []
    for set_key, held in sorted(newest.items()):
        for key, terms in held.items():
            row = entries.get((set_key, key))
            changed = row is not None and row.terms_digest != terms["digest"]
            policies.append({
                "parameter_set": set_key, "policy": key, "lists": sorted(terms["covers"]), "excludes": sorted(terms["excludes"]),
                "kind_of_policy": None if row is None else row.said.get("kind"),
                "entry": None if row is None else {"uuid": str(row.uuid), "by": row.author_username,
                                                   "on": row.recorded_at.date().isoformat(), "passages": row.said["passages"]},
                "terms_changed_since_the_check": changed if row is not None else None,
                "look_again": _look_again(row, today),
                "note": "its terms changed since the wording was entered: read the policy again" if changed else None,
            })
    return {
        "schema": engine.SCHEMA, "deployment": str(deployment.uuid), "policies": policies, "scenarios": scenarios,
        "without_a_policy": without, "unclear_points": points,
        "questions": [_question(point, helps) for point in points] + outside_evidence.published_questions(deployment, today),
        "entries_not_read": broken,
        "reads_as": f"every answer is {engine.BY_THE_WORDING}; {engine.ASK}",
        "changes_a_figure": False,
    }


__all__ = ["check", "records_that_may_help", "terms_digest_now"]
