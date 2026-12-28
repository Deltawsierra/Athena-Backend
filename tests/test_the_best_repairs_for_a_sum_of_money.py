"""Four options whose best set was worked out by hand and where adding the single effects gives
another; needs, excludes and what must be repaired first; where more money no longer helps; the
one option of a scenario keeps its digest and its figures; another customer sees nothing."""

from __future__ import annotations

import json
import uuid
from decimal import Decimal

import pytest

from assurance.economics import simulation_service, validity_service
from assurance.economics.models import (
    LossComponent,
    LossEvent,
    RepairList,
    SimulationResult,
)
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    _finding_of,
    _mitigate,
    _roi,
    _set_finding,
    _simulate,
    deployment,
    option_body,
    other_deployment,
    people,
    ratio,
)
from tests.test_economics_report import stored
from tests.test_economics_simulation_service import AS_OF, _parameter

pytestmark = pytest.mark.django_db


def priced(deployment, people, *, policy=False, **finding):  # noqa: F811
    """A scenario whose every event costs exactly 100,000 (wrong payments) and 60,000 (putting it right)."""
    scenario = stored(deployment, people["analyst"], policy=policy)
    event = LossEvent.objects.get(scenario=scenario)
    LossComponent._base_manager.filter(loss_event=event)._raw_delete("default")
    for key, family, amount in (("payments", "direct_financial", "100000"), ("repair", "incident_response", "60000")):
        row = _parameter(scenario, f"exposure.{key}", "money", amount, amount, amount, source="CUSTOMER_PROVIDED")
        LossComponent.objects.create(loss_event=event, component_key=key, family=family, formula_id="lump_sum",
                                     formula_version=1, as_of=AS_OF, cited_parameters={"amount": str(row.uuid)})
    _set_finding(scenario, **finding)
    ran = simulation_service.simulate_scenario(scenario, seed=7, draws=10_000)
    assert ran.completed, (ran.code, ran.detail)
    assert validity_service.issue_card(ran.result).card is not None
    return scenario


@pytest.fixture
def two_losses(deployment, people):  # noqa: F811
    return priced(deployment, people, severity="medium")


def option(scenario, key, cuts, once, *, on="payments", days=0, yearly="0", **more):
    said = option_body(None, ratio(cuts), implementation=once, recurring=yearly, time_to_implement_days=days,
                       acts_on={"components": [f"ev-exposure/{on}"]}, title=f"option {key}")
    return {"key": key, "scenario": str(scenario.uuid), "option": said, "lowers_a_protection": False,
            "removes_a_human_approval": False, **more}


def send(client, address, body):
    return client.post(address, data=json.dumps(body), content_type="application/json")


def ask(client, system, options, budget, **more):
    address = f"/api/assurance/deployments/{system.uuid}/economics/repairs/"
    kept = send(client, address, {"options": options})
    assert kept.status_code == 201, kept.content
    said = send(client, f"{address}{kept.json()['list']}/best/",
                {"budget": {"amount": budget, "currency": "USD"}, "years": 1, "seed": 7, **more})
    assert said.status_code == 200, said.content
    return said.json()


def answer(document, aim="expected_loss"):
    return next(one for one in document["answers"] if one["aim"] == aim and one["line"] == "before_insurance")


def money(text) -> Decimal:
    return Decimal(text)


def test_the_best_set_is_worked_out_together_and_not_added_up(two_losses, deployment, people):  # noqa: F811
    analyst = _client(people["analyst"])
    # Of each event's 160,000: a stops 60 % of the payments, b 55 %, c 50 % of the repair work, d 10 % of it.
    four = [option(two_losses, "a", "0.6", "50000"), option(two_losses, "b", "0.55", "40000"),
            option(two_losses, "c", "0.5", "40000", on="repair"), option(two_losses, "d", "0.1", "30000", on="repair")]
    document = ask(analyst, deployment, four, "90000")
    events = money(document["sets"]["a+c"]["expected_loss_a_year"]["now"]["before_insurance"]) / 160_000

    # By hand, an event: a and b together 100,000 x (1 - 0.4 x 0.45) = 82,000 and not 115,000; a and c 90,000.
    # Added up, a and b would look best with 115,000. Both cost 90,000.
    found = answer(document)
    assert found["set"] == "a+c" and found["how_good"]["proven_best"]
    best = document["sets"]["a+c"]
    assert abs(money(best["saves_over_the_years"]["before_insurance"]) - 90_000 * events) < 1
    assert best["cost"]["base"] == "90000.00" and best["within_the_budget"]
    assert best["chance_it_costs_more_than_the_budget"] == "0.000"
    alone = {one["key"]: money(one["alone_lowers_the_expected_loss_by"]["before_insurance"]) for one in document["options"]}
    assert alone["a"] + alone["b"] > alone["a"] + alone["c"] and {one["effect"] for one in document["options"]} == {"assumed"}
    # Nobody measured any effect: with measured ones only, nothing is bought.
    assert found["with_measured_effects_only"]["set"] == "nothing"

    # More money no longer helps, by hand: with E events a year, the steps are b, a+c, a+b+c and all four.
    # The last, d, lowers the 30,000 that c leaves by a tenth: 3,000 an event, for 30,000.
    curve = next(one for one in document["curves"] if one["aim"] == "expected_loss")
    last = curve["steps"][-1]
    assert last["set"] == "a+b+c+d" and last["step_costs"] == "30000.00" and last["step_costs_more_than_it_lowers"]
    assert abs(money(last["step_lowers_by"]) - 3_000 * events) < 1
    by_hand = {(): 0, ("b",): 55_000, ("a", "c"): 90_000, ("b", "c"): 85_000, ("a", "b", "c"): 112_000, ("a",): 60_000,
               ("c",): 30_000, ("a", "b"): 82_000}
    cost = {"a": 50_000, "b": 40_000, "c": 40_000}
    worth = max(by_hand, key=lambda held: by_hand[held] * events - sum(cost[k] for k in held))
    assert curve["more_money_no_longer_helps_after"]["set"] == "+".join(worth)

    # The same question gives the same bytes, and nothing is recorded by it.
    before = SimulationResult.objects.count()
    assert ask(analyst, deployment, four, "90000")["answers"] == document["answers"]
    assert SimulationResult.objects.count() == before


def test_what_must_be_repaired_comes_first_and_needs_and_excludes_hold(deployment, people):  # noqa: F811
    two_losses = priced(deployment, people, severity="critical")
    analyst, finding = _client(people["analyst"]), _finding_of(two_losses)
    options = [
        option(two_losses, "a", "0.6", "50000", excludes=["b"]), option(two_losses, "b", "0.55", "40000"),
        option(two_losses, "c", "0.5", "40000", on="repair", needs=["base"]), option(two_losses, "base", "0", "5000"),
        option(two_losses, "must", "0.01", "30000", repairs=[{"kind": "finding", "id": str(finding.uuid)}]),
        option(two_losses, "unwatched", "0.99", "1", removes_a_human_approval=True),
    ]
    document = ask(analyst, deployment, options, "90000")
    assert document["required"]["state"] == "covered_first" and document["required"]["least_set"] == "must"
    assert document["required"]["left_of_the_budget"] == "60000.00"
    # 60,000 are left: a alone (60 of 100), or c with what it needs (30 of 60 for 45,000), never a+c or b+c.
    assert answer(document)["set"] == "a+must"
    whole = ask(analyst, deployment, options, "1000000")
    assert answer(whole)["set"] == "a+base+c+must"
    for held in (*document["sets"].values(), *whole["sets"].values()):
        if held["options"] and held["within_the_budget"]:
            assert "must" in held["options"] and "unwatched" not in held["options"]
            assert not {"a", "b"} <= set(held["options"]) and ("c" not in held["options"] or "base" in held["options"])
    [aside] = [one for one in document["options"] if one["key"] == "unwatched"]
    assert aside["never_proposed"] and "human approval" in aside["set_aside"]
    short = ask(analyst, deployment, options, "20000")
    assert short["required"]["state"] == "budget_does_not_reach" and short["answers"] == []
    assert "10000.00 USD are missing" in short["required"]["says"]


def test_the_one_option_of_a_scenario_keeps_its_digest_and_its_figures(two_losses, deployment, people):  # noqa: F811
    analyst = _client(people["analyst"])
    body = option_body("0.5", ratio("0.1", "0.2", "0.4"), implementation="1000", recurring="500", time_to_implement_days=0)
    kept = _mitigate(analyst, deployment, two_losses, body).json()["option"]
    assert _simulate(analyst, deployment, two_losses, kept["uuid"], {"seed": 7, "policy": "quick_10k"}).status_code == 201
    roi = _roi(analyst, deployment, two_losses).json()
    document = ask(analyst, deployment, [
        {"key": "held", "recorded": kept["uuid"], "lowers_a_protection": False, "removes_a_human_approval": False}], "5000")
    alone = document["sets"]["held"]
    assert alone["expected_loss_a_year"]["with_the_set"]["before_insurance"] == roi["figures"]["residual_expected_annual_exposure"]
    assert alone["bad_year"]["with_the_set"]["before_insurance"] == roi["figures"]["tail_reduction"]["p95"]["residual"]
    assert _mitigate(analyst, deployment, two_losses, body).json()["option"] == kept
    assert _roi(analyst, deployment, two_losses).json()["digest"] == roi["digest"]


def test_another_customer_neither_reads_a_list_nor_names_its_scenarios(two_losses, deployment, other_deployment, people):  # noqa: F811
    analyst = _client(people["analyst"])
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/repairs/"
    kept = send(analyst, address, {"options": [option(two_losses, "a", "0.6", "50000")]}).json()["list"]
    foreign = address.replace(str(deployment.uuid), str(other_deployment.uuid))
    refused = send(analyst, foreign, {"options": [option(two_losses, "a", "0.6", "50000")]})
    assert refused.status_code == 400 and refused.json()["code"] == "repairs_scenario_unknown"
    question = {"budget": {"amount": "1", "currency": "USD"}, "years": 1, "seed": 7}
    assert send(analyst, f"{foreign}{kept}/best/", question).status_code == 404
    assert analyst.get(foreign).json()["lists"] == [] and RepairList.objects.count() == 1
    stranger = next(user for name, user in people.items() if user.role == "viewer" and user.pk != other_deployment.owner_id)
    assert _client(stranger).get(foreign).status_code == 404
    assert send(_client(), address, {"options": []}).status_code in (401, 403) and uuid.UUID(kept)


def test_a_cost_that_could_pass_the_sum_with_no_spread_stated_leaves_the_chance_unknown(two_losses, deployment, people):  # noqa: F811
    unsure = option(two_losses, "a", "0.6", "50000")
    unsure["option"]["implementation_cost"] |= {"low": "40000", "high": "90000"}
    for budget, chance in (("60000", None), ("95000", "0.000")):
        document = ask(_client(people["analyst"]), deployment, [unsure], budget)
        assert document["costs_held_at_their_base"] == ["a: once"]
        assert document["sets"]["a"]["chance_it_costs_more_than_the_budget"] == chance
