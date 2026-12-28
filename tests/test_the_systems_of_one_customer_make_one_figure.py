"""Several systems of one customer in one figure: a shared outage happens once and each system bears
its own loss, one policy's yearly maximum is there once, by hand; and another customer's system is
neither in the figure nor hinted at."""

from __future__ import annotations

import math
from dataclasses import replace
from decimal import Decimal

import numpy as np
import pytest

from assurance.economics.engine import company as engine
from assurance.economics.engine import parameter_set as pset
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine.formulas import evaluate
from assurance.economics.engine.loss import LossEvent
from assurance.models import Deployment
from tests.test_economics_insurance_terms import _one
from tests.test_economics_known_answers import example_a
from tests.test_economics_portfolio import (  # noqa: F401
    _client,
    deployment,
    made_and_simulated,
    other_deployment,
    people,
)
from tests.test_economics_scenario_simulation import p, scenario, stated

pytestmark = pytest.mark.django_db
KIND = "incident_response"
DRAWS = 20_000


def _system(name, amount, rate="2", yearly_limit=None):
    """An outage of one exact cost, a Poisson count of ``rate`` a year, and a policy with a yearly maximum."""
    cost = evaluate("loss", KIND, "lump_sum", 1, {"amount": p("amount", "money", amount, amount, amount)}, as_of=example_a().components[0].as_of)
    si = scenario(LossEvent("ev-outage", "USD", (cost,)), frequency=p(ss.FREQUENCY_PARAMETER, "count", rate),
                  stated={ss.FREQUENCY_PARAMETER: stated("poisson", rate=rate)})
    if yearly_limit is not None:
        si = replace(si, insurance=pset.insurance_policies([_one(covers=[KIND], retention=0, yearly_limit=yearly_limit)]))
    return engine.Member(name, f"system-{name}", replace(si, scenario_id=name))


def _run(members, causes=(), policies=(), **more):
    return engine.run(members, causes, policies, (), seed=11, draws=DRAWS, severe_percentile=Decimal(95), currency="USD", **more)


def test_a_shared_outage_and_one_yearly_maximum_by_hand():
    members = [_system("a", "100000", yearly_limit=120000), _system("b", "50000", yearly_limit=120000)]
    line = {"measure": "after_insurance", "amount": "300000", "chance": "0.05"}
    found = _run(members, [engine.Cause("0", ("a", "b"))], [("a", "b")], line=line)
    before, after = found["lines"]["before_insurance"], found["lines"]["after_insurance"]
    # Every outage hits both: a year of N outages costs 150,000 N. The 95th of 100 years of a Poisson of 2 has 5.
    assert Decimal(before["severe_plausible"]) == 750_000
    # The policy pays 120,000 a year at most, once: 750,000 - 120,000.
    assert Decimal(after["severe_plausible"]) == 630_000
    # Each alone, with the maximum to itself: (500,000 - 120,000) + (250,000 - 120,000).
    assert Decimal(after["sum_of_the_single_bad_years"]) == 510_000 and Decimal(after["that_sum_is_off_by"]) == -120_000
    (cause,) = found["causes"]
    assert cause["takes_part"] == {"a": cause["happens"], "b": cause["happens"]}
    assert Decimal(before["mean"]) == pytest.approx(Decimal(150_000 * cause["happens"]) / DRAWS)
    # More than 300,000 kept: 150,000 N - 120,000 > 300,000, so N of 3 or more: 1 - 5 e^-2 = 0.3233.
    assert float(found["line"]["chance"]) == pytest.approx(1 - 5 * math.exp(-2), abs=0.015) and found["line"]["over_the_line"]
    for name in ("adds_to_the_average", "adds_to_the_worst_years"):
        whole = after["mean"] if name == "adds_to_the_average" else after["average_of_the_worst_years"]
        assert sum(float(part[name]) for part in after["systems"]) == pytest.approx(float(whole))
    # Two thirds of each outage's loss is a's, so of what the policy pays for it too.
    a, b = (float(part["adds_to_the_average"]) for part in after["systems"])
    assert a == pytest.approx(2 * b)

    apart = _run(members, (), [("a", "b")])["lines"]["before_insurance"]
    assert float(apart["mean"]) == pytest.approx(300_000, rel=0.02) and Decimal(apart["severe_plausible"]) < 750_000
    assert Decimal(apart["that_sum_is_off_by"]) > 0  # not together: adding up the bad years says too much

    # A system that names the same provider at half the rate takes part in half of the events, and keeps its own rate.
    (half,) = _run([_system("a", "100000"), _system("b", "50000", rate="1")], [engine.Cause("0", ("a", "b"))])["causes"]
    assert half["takes_part"]["a"] == half["happens"] and half["takes_part"]["b"] / DRAWS == pytest.approx(1, abs=0.03)
    assert np.isfinite(float(found["lines"]["before_insurance"]["standard_error_of_mean"]))


def test_another_customers_system_is_neither_in_the_figure_nor_hinted_at(deployment, other_deployment, people):  # noqa: F811
    second = Deployment.objects.create(name="ordering-agent", owner=people["owner"])
    silent = Deployment.objects.create(name="chat-agent", owner=people["owner"])
    mine, _ = made_and_simulated(deployment, people["analyst"], title="Outage of payments")
    also, _ = made_and_simulated(second, people["analyst"], title="Outage of ordering")
    euro, _ = made_and_simulated(second, people["analyst"], title="In euro", currency="EUR")
    theirs, _ = made_and_simulated(other_deployment, people["analyst"], title="Somebody else's")
    ann, ada = _client(people["analyst"]), _client(people["admin"])
    url = f"/api/assurance/deployments/{deployment.uuid}/economics/company/"
    body = {
        "scenarios": [str(mine.uuid), str(also.uuid), str(euro.uuid)], "why": "one figure for the board", "currency": "USD", "seed": 3,
        "policy": "quick_10k", "line": {"chance": "0.05", "amount": "1", "currency": "USD", "why": "agreed", "from": "2026-01-01"},
        "causes": [{"name": "the model provider", "kind": "provider", "because": "both call it", "scenarios": [str(mine.uuid), str(also.uuid)]}],
    }
    refused = ann.post(url, {**body, "scenarios": [*body["scenarios"], str(theirs.uuid)]}, format="json")
    nobody = "00000000-0000-4000-8000-000000000000"
    unknown = ann.post(url, {**body, "scenarios": [*body["scenarios"], nobody]}, format="json")
    assert refused.status_code == unknown.status_code == 400
    assert refused.content.decode().replace(str(theirs.uuid), nobody) == unknown.content.decode()

    made = ann.post(url, body, format="json")
    assert made.status_code == 201, made.json()
    served = made.json()
    assert set(served["systems"].values()) == {"payments-agent", "ordering-agent"}
    assert [one["why"] for one in served["left_out"]] == ["its figures are in EUR, and nothing is converted here"]
    assert [one["name"] for one in served["not_in_this_figure"]["systems"]] == [silent.name] and served["not_in_this_figure"]["count"] == 1
    assert ann.post(url, body, format="json").status_code == 200  # the very same: the one on record
    # The line counts only once a second person confirmed it.
    assert served["line"]["counts"] is False
    assert ann.post(f"{url}{served['uuid']}/confirm/", {}, format="json").status_code == 403
    assert ada.post(f"{url}{served['uuid']}/confirm/", {"digest": served["digest"]}, format="json").status_code == 201
    read = ann.get(url).json()
    assert read["totals"][0]["line"]["counts"] is True
    assert "someone-elses" not in str(read) + str(served) and str(other_deployment.uuid) not in str(read) + str(served)

    # The other customer sees nothing of it, and one who may no longer read a system in it sees that alone.
    assert _client(people["other"]).get(url).status_code == 404
    Deployment.objects.filter(pk=second.pk).update(owner=people["other"])
    (left,) = _client(people["owner"]).get(url).json()["totals"]
    assert left["shown"] is False and set(left) == {"uuid", "shown", "why"}
