"""The bad-year figure under a lighter and a heavier tail stands beside the run's own figure
and never in its place; where it was not computed, that is what is said."""

from decimal import Decimal

import pytest
from django.contrib.auth import get_user_model

from assurance.economics import report, simulation_service, tail_service
from assurance.economics.engine import distributions as dist
from assurance.economics.engine.tail_shapes import _Retailed, _tail
from assurance.models import Deployment
from tests.test_economics_report import stored


@pytest.mark.django_db
def test_the_figure_stays_and_the_two_shapes_stand_beside_it():
    ann = get_user_model().objects.create_user(username="ann", password="p", role="analyst")
    scenario = stored(Deployment.objects.create(name="made up", owner=ann), ann)
    result = simulation_service.simulate_scenario(scenario, seed=7, draws=10_000).result
    before = report.build_report(result)
    assert before["tail_shapes"] == {"not_reported": tail_service.NOT_COMPUTED}
    late = tail_service.issue_reading(result, time_budget=-1)
    assert late.charts is None and late.code == "time_over_budget"

    first = tail_service.issue_reading(result)
    assert first.created and tail_service.issue_reading(result).charts == first.charts
    after = report.build_report(result)
    line = after["tail_shapes"]["lines"]["gross_cash"]
    assert after["summary"] == before["summary"]
    assert line["figure"] == after["summary"]["lines"]["gross_cash"]["severe_plausible"]
    assert Decimal(line["lighter"]) < Decimal(line["figure"]) < Decimal(line["heavier"])
    assert "rests on the shape we chose and not on what you stated" in line["sentence"]
    assert after["tail_shapes"]["changed"] == ["exposure.affected_customers", "exposure.regulatory_response_cost"]


def test_a_new_tail_leaves_every_draw_up_to_the_stated_high_as_it_was():
    import numpy as np

    today, high = dist.Lognormal(11.0, 1.0), 200_000.0
    draws = [_Retailed(today, _tail(today, high, step)).sample(np.random.Generator(np.random.PCG64(3)), 50_000)
             for step in (-0.25, 0.25)]
    own = today.sample(np.random.Generator(np.random.PCG64(3)), 50_000)
    for other in draws:
        assert np.array_equal(other[own <= high], own[own <= high]) and (other[own > high] > high).all()
    lighter, heavier = (np.quantile(d, 0.999) for d in draws)
    assert lighter < np.quantile(own, 0.999) < heavier


def test_what_says_how_often_an_event_comes_keeps_its_shape():
    from assurance.economics.engine import occurrence as oc
    from assurance.economics.engine import scenario_simulation as ss
    from assurance.economics.engine import tail_shapes
    from tests.test_economics_event_frequencies import _loss, _rate, _with
    from tests.test_economics_oversight_level import _level
    from tests.test_economics_scenario_simulation import scenario

    body = {"events": [
        {"event_key": "ev-mishap", "frequency": _rate("6", "8", "10", "8")},
        {"event_key": "ev-disaster", "frequency": _rate("0.1", "0.2", "0.4", "0.2")},
    ], **_level(oc.CAN_STOP)}
    si = _with(scenario(_loss("ev-mishap", "10"), _loss("ev-disaster", "50000")), body)
    run = ss.run(si, seed=4, draws=10_000)
    reading = tail_shapes.reading(si, seed=4, draws=10_000, severe_percentile=Decimal(95),
                                  input_digest=run.input_digest, outcomes_sha256=run.record["outcomes_sha256"])
    line = reading["lines"]["gross_cash"]
    assert reading["basis"] == ss.ANNUAL_BASIS and reading["changed"] == []
    assert line["lighter"] == line["figure"] == line["heavier"]  # two known amounts have no shape
    assert reading["kept"][oc.FACTOR] == "it says how often an event comes, not how much it costs"
