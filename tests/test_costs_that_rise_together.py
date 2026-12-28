"""Costs a person states to rise together: every figure keeps its very values, the average stays
and the bad year grows; levels that contradict each other are refused; and a run without a
statement gives the digests that were recorded before the statement existed."""

from __future__ import annotations

import json
from dataclasses import replace
from decimal import Decimal
from itertools import pairwise

import numpy as np
import pytest

from assurance.economics import simulation_service
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine import sensitivity, tail_shapes
from assurance.economics.engine import together as tg
from assurance.economics.engine.formulas import evaluate
from assurance.economics.engine.loss import LossEvent
from assurance.economics.models import CostsTogether, SimulationResult
from tests.test_economics_known_answers import example_a
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    other_deployment,
    people,
)
from tests.test_economics_report import stored
from tests.test_economics_scenario_simulation import (
    _policy,
    p,
    scenario,
    stated,
)

COSTS = {"lost_sales": ("business_interruption", "20000", "60000", "250000"),
         "overtime": ("incident_response", "5000", "15000", "60000"),
         "penalties": ("contractual", "1000", "10000", "90000")}


def _outage(**frequency) -> ss.ScenarioInput:
    on = example_a().components[0].as_of
    event = LossEvent("ev-outage", "USD", tuple(
        evaluate(name, family, "lump_sum", 1, {"amount": p(name, "money", *range_, source="EXPERT_ESTIMATE")}, as_of=on)
        for name, (family, *range_) in COSTS.items()))
    return scenario(event, **frequency)


def _a_year() -> dict:
    return {"frequency": p(ss.FREQUENCY_PARAMETER, "count", "1", "2", "3", source="INDUSTRY_BENCHMARK"),
            "stated": {ss.FREQUENCY_PARAMETER: stated("poisson", rate="2")}}


def _link(how, *figures) -> dict:
    return {"figures": list(figures), "how": how, "because": "made up"}


def _with(si, *links) -> ss.ScenarioInput:
    return replace(si, together=tg.parse({"links": list(links)}))


#: Taken from the code as it was before costs could be stated to rise together, with this numpy.
BEFORE_NUMPY = "2.3.3"
BEFORE = ("sha256:82fb3aea287ecf9e51c040822c96d28c0f03b4827d8e05e12b8e0bc0c619da76",
          "sha256:15c36f8c376724df2f26e857390a8198c28cbc4dfb1149bb8300201dfdd2a9ce",
          "sha256:9511accd8f54d68f70bc1f948424c2c5159103a0730fe3eb50310d859ff45aea",
          "sha256:d89cfef6b83f6726fc1b759d47e262726b72c95b279df3347d2bfb6c8c345fb3")


def test_a_run_without_a_statement_gives_the_very_bytes_it_gave():
    if np.__version__ != BEFORE_NUMPY:
        pytest.skip(f"the digests before were taken with numpy {BEFORE_NUMPY}; numpy's version is in every one")
    si = _outage(policy=_policy("5000"), **_a_year())
    run = ss.run(si, seed=20261228, draws=10_000)
    same = {"seed": 20261228, "draws": 10_000, "severe_percentile": Decimal(95), "input_digest": run.input_digest,
            "outcomes_sha256": run.record["outcomes_sha256"]}
    assert (run.input_digest, run.digest, ss.digest_of(sensitivity.analyse(si, **same)),
            ss.digest_of(tail_shapes.reading(si, **same))) == BEFORE


def test_the_average_stays_and_the_bad_year_grows_with_the_level():
    si, figures = _outage(), tuple(COSTS)
    apart = ss._sample(ss.plan(si), 7, 100_000, lambda stage: None)
    bad = [Decimal(ss.run(si, seed=7, draws=100_000).record["scenario"]["gross_cash"]["severe_plausible"])]
    for how in tg.LEVELS:
        linked = _with(si, _link(how, *figures))
        sample = ss._sample(ss.plan(linked), 7, 100_000, lambda stage: None)
        for index in range(len(figures)):  # each cost holds the very same values, in another order
            assert np.array_equal(np.sort(sample.components[index]), np.sort(apart.components[index]))
            assert not np.array_equal(sample.components[index], apart.components[index])
        run = ss.run(linked, seed=7, draws=100_000)
        said = run.record["together"]
        assert abs(Decimal(said["with_it"]["mean"]) - Decimal(said["without_it"]["mean"])) < Decimal("0.0001")
        assert said["without_it"]["severe_plausible"] == format(bad[0], "f")
        assert run.digest == ss.run(linked, seed=7, draws=100_000).digest
        bad.append(Decimal(said["with_it"]["severe_plausible"]))
    assert all(less < more for less, more in pairwise(bad))

    # The far end: of the costliest 1 in 200 draws of one, how many are so in the other too. A normal
    # copula of the same strength gives fewer, and ever fewer further out.
    sample = ss._sample(ss.plan(_with(si, _link("clearly", "lost_sales", "overtime"))), 7, 1_000_000, lambda stage: None)
    normal = np.random.default_rng(1).multivariate_normal([0, 0], [[1, 0.5], [0.5, 1]], 1_000_000).T

    def far(a, b, share):
        return np.mean(b[a >= np.quantile(a, 1 - share)] >= np.quantile(b, 1 - share))

    ours = [far(sample.components[0], sample.components[1], share) for share in (0.005, 0.0005)]
    theirs = [far(*normal, share) for share in (0.005, 0.0005)]
    assert ours[0] > 1.4 * theirs[0] and ours[1] > 2 * theirs[1]


def test_levels_that_contradict_and_links_that_would_move_an_average_are_refused():
    def code(*links):
        with pytest.raises(tg.TogetherRefused) as refused:
            tg.parse({"links": list(links)})
        return refused.value.code, refused.value.detail

    strongly = [_link("strongly", "a", other) for other in "bcd"]
    assert code(*strongly, _link("hardly", "b", "c", "d", "e"), _link("hardly", "a", "e")) == ("together_contradict", "a, b, c, d")
    assert code(*strongly[:2]) == ("together_pair_missing", "b and c")
    assert code(_link("hardly", "a", "b"), _link("strongly", "a", "b"))[0] == "together_pair_twice"
    # One cost multiplies its hours with its price of an hour: linked, its own average would move.
    standstill = evaluate("standstill", "business_interruption", "interruption", 1, {
        "interruption_hours": p("hours", "hours", "2", "6", "12", source="EXPERT_ESTIMATE"),
        "value_per_hour": p("per_hour", "money_per_hour", "100", "200", "900", source="EXPERT_ESTIMATE")},
        as_of=example_a().components[0].as_of)
    outage = scenario(LossEvent("ev-standstill", "USD", (standstill,)))
    assert [row["not_with"] for row in ss.linkable(outage)] == [["per_hour"], ["hours"]]
    with pytest.raises(tg.TogetherRefused) as refused:
        ss.plan(_with(outage, _link("clearly", "hours", "per_hour")))
    assert refused.value.code == "together_same_cost"
    with pytest.raises(tg.TogetherRefused) as refused:
        ss.plan(_with(_outage(**_a_year()), _link("clearly", "overtime", ss.FREQUENCY_PARAMETER)))
    assert refused.value.code == "together_figure_unknown"
    # A common cause: two figures that follow it alike stand as a link of the same word.
    cause = {"cause": "how long the outage lasts", "because": "made up",
             "follow": [{"figure": name, "how": "clearly"} for name in COSTS]}
    assert [pair.value for pair in tg.parse({"links": [cause]}).pairs] == [0.5] * 3


@pytest.mark.django_db
def test_a_person_states_it_once_and_the_report_shows_what_it_does(deployment, other_deployment, people):  # noqa: F811
    made, client = stored(deployment, people["analyst"]), _client(people["analyst"])
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/scenarios/{made.uuid}/together/"

    def send(body, to=address, by=client):
        return by.post(to, data=json.dumps(body), content_type="application/json")

    page = client.get(address).json()
    figures = [row["figure"] for row in page["figures"]]
    assert page["statement"] is None and len(figures) == 2 and "nothing to do with each other" in page["without_a_statement"]
    body = {"links": [_link("strongly", *figures)]}
    assert send(body, address.replace(str(deployment.uuid), str(other_deployment.uuid))).status_code == 404
    assert send(body, by=_client(people["owner"])).status_code == 403
    first = send(body)
    assert first.status_code == 201 and send(body).status_code == 200 and CostsTogether.objects.count() == 1
    other = send({"links": [_link("hardly", *figures)]})
    assert (other.status_code, other.json()["code"]) == (409, "together_held")

    ran = simulation_service.simulate_scenario(made, seed=7, draws=10_000)
    assert ran.completed, (ran.code, ran.detail)
    from assurance.economics import report

    shown = report.build_report(SimulationResult.objects.get(pk=ran.result.pk))
    said = shown["together"]
    assert shown["integrity"]["verified"] and said["stated"] and report.AS_STATED in shown["limitations"]
    assert Decimal(said["with_it"]["severe_plausible"]) > Decimal(said["without_it"]["severe_plausible"])

    apart = stored(deployment, people["analyst"], set_key="another")
    ran = simulation_service.simulate_scenario(apart, seed=7, draws=10_000)
    beside = report.build_report(ran.result)["together"]
    assert not beside["stated"] and "drawn as if they had nothing to do with each other" in beside["says"]
    late = send(body, address.replace(str(made.uuid), str(apart.uuid)))
    assert (late.status_code, late.json()["code"]) == (409, "together_after_run")
