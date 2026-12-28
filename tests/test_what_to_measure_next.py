"""What knowing a figure is worth, where the answer is known by hand; a figure with nothing to say
makes no difference that can be told; a decision over an accepted line and one between repairs;
without either there is no decision, and it is said."""

from __future__ import annotations

from math import exp, pi, sqrt

import numpy as np
import pytest

from assurance.economics import simulation_service, validity_service
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine.information import worth
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    _set_finding,
    deployment,
    option_body,
    other_deployment,
    people,
    ratio,
)
from tests.test_economics_report import stored
from tests.test_the_best_repairs_for_a_sum_of_money import priced, send

YEARS = 10_000


def test_the_value_of_knowing_is_the_one_worked_out_by_hand():
    random = np.random.default_rng(5)

    def ask(x, gains):
        return worth(x, gains, random=np.random.default_rng(6))

    # Another choice is 10 better where the figure is 1 and 30 worse where it is 0, each half the time. On
    # average it is 10 worse, so today's choice stands. Known, one switches in half the cases and gains
    # 10 there: worth 5. A year's own chance, five times as large, lies over all of it.
    coin = (random.random(YEARS) < 0.5).astype(float)
    found = ask(coin, (np.where(coin == 1, 10.0, -30.0) + random.normal(0, 50, YEARS))[:, None])
    assert found.told and abs(found.value - 5) < 4 * found.error < 2
    assert abs(found.chance - 0.5) < 0.03 and abs(found.when_wrong - 10) < 3
    # A gain that is normal about -1 with spread 1 is worth, by the unit normal loss, 0.08332.
    normal = random.normal(-1, 1, YEARS)
    found = ask(normal, (normal + random.normal(0, 2, YEARS))[:, None])
    by_hand = exp(-0.5) / sqrt(2 * pi) - 0.15865525
    assert found.told and abs(found.value - by_hand) < 4 * found.error < 0.05
    # A figure that moves the outcome and never the choice is worth nothing, and so is one with no say.
    assert not ask(normal, (np.tanh(normal) - 5 + random.normal(0, 1, YEARS))[:, None]).told
    assert not ask(random.random(YEARS), random.lognormal(0, 1.5, (YEARS, 3)) - 3.2).told
    assert ask(np.ones(YEARS), np.zeros((YEARS, 1))) is None


@pytest.mark.django_db
def test_each_decision_names_the_input_to_measure_first_and_the_door(deployment, other_deployment, people):  # noqa: F811
    scenario = stored(deployment, people["analyst"])
    _set_finding(scenario, severity="medium")
    ran = simulation_service.simulate_scenario(scenario, seed=7, draws=YEARS)
    assert ran.completed and validity_service.issue_card(ran.result).card is not None
    analyst, base = _client(people["analyst"]), f"/api/assurance/deployments/{deployment.uuid}/economics/"
    question = {"seed": 7}

    # Neither a line nor a list: no decision, only what moves the figure most.
    said = send(analyst, f"{base}measure-next/", question)
    assert said.status_code == 200, said.content
    document = said.json()
    assert document["decisions"] == [] and document["says"].startswith("There is no decision to inform")
    assert document["moves_the_figure_most"][0]["inputs"][0]["importance"]

    # A line near the accepted chance, set by one person and confirmed by another.
    line = send(analyst, f"{base}tolerance/", {"chance": "0.45", "amount": "500000", "currency": "USD", "why": "made up",
                                             "measure": "before_insurance", "from": "2026-01-01"})
    assert line.status_code == 201, line.content
    waiting = analyst.get(f"{base}tolerance/").json()["waiting"][0]["uuid"]
    assert send(_client(people["admin"]), f"{base}tolerance/{waiting}/confirm/", {}).status_code == 201
    [over] = send(analyst, f"{base}measure-next/", question).json()["decisions"]
    assert over["decision"] == "over or under an accepted line" and over["unit_of_worth"] == "chance"
    assert {"exposure.affected_customers", "exposure.regulatory_response_cost"} == {one["name"] for one in over["inputs"]}
    first = over["measure_first"]
    assert first["name"] == "exposure.affected_customers" and "simulated years" in first["says"]
    assert first["how_to_measure"][0]["door"]["address"] == f"{base}losses/"
    # Beside it a scenario whose every event costs 100,000 (payments) and 60,000 (putting it right). Of two
    # repairs of one price, "sure" takes 54,000 of an event and "wide" 100,000 times an expert's guess
    # between 0 and 1, about a half: 50,000. So today "sure" is bought, and "wide" would be past a guess of 0.54.
    priced_one = priced(deployment, people, severity="medium")
    options = [{"key": key, "scenario": str(priced_one.uuid), "lowers_a_protection": False, "removes_a_human_approval": False,
                "option": option_body(None, cuts, implementation="60000", recurring="0", time_to_implement_days=0,
                                      acts_on={"components": [f"ev-exposure/{on}"]}, title=key)}
               for key, cuts, on in (("wide", ratio("0", "0.5", "1"), "payments"), ("sure", ratio("0.9"), "repair"))]
    kept = send(analyst, f"{base}repairs/", {"options": options}).json()["list"]
    question["repairs"] = {"list": kept, "budget": {"amount": "60000", "currency": "USD"}, "years": 1}
    said = send(analyst, f"{base}measure-next/", question)
    assert said.status_code == 200, said.content
    buy = said.json()["decisions"][-1]
    # The new parts made the first scenario's run stale: it is left out of the line's figure, and that is said.
    assert said.json()["scenarios_not_read"] and said.json()["decisions"][0]["careful"]
    # Which of the two to buy turns on that guess, and a retest can show it. By hand: the guess is a beta(3, 3),
    # so knowing it is worth 100,000 times its mean excess over 0.54, times the events a year.
    first = buy["measure_first"]
    assert buy["today"] == ["sure"] and (first["option"], first["name"]) == ("wide", "how much smaller it makes them")
    grid = (np.arange(200_000) + 0.5) / 200_000
    weight = 30 * grid**2 * (1 - grid) ** 2
    events = 2
    by_hand = 100_000 * events * float((np.maximum(grid - 0.54, 0) * weight).mean())
    [row] = [one for one in buy["inputs"] if one["makes_a_difference"]]
    assert abs(float(row["worth_on_average"]) - by_hand) < 4 * float(row["error"]) < 0.3 * by_hand
    assert abs(float(row["chance_it_changes_the_decision"]) - float(weight[grid > 0.54].sum() / 200_000)) < 0.03
    assert "retest" in first["how_to_measure"][0]["by"] and first["how_to_measure"][0]["door"]["address"] == f"{base}repairs/"
    # A yearly count is chance; its rate is stated as one number, so nothing can be said of it.
    alone = {one["name"] for one in said.json()["cannot_be_asked"]["stated_as_one_number"]}
    assert ss.FREQUENCY_PARAMETER in alone
    # The same question gives the same bytes; another customer's list is not found.
    assert send(analyst, f"{base}measure-next/", question).content == said.content
    foreign = f"{base}measure-next/".replace(str(deployment.uuid), str(other_deployment.uuid))
    assert send(analyst, foreign, question).status_code == 404
    assert send(_client(people["owner"]), f"{base}measure-next/", {"seed": 7}).status_code == 403
