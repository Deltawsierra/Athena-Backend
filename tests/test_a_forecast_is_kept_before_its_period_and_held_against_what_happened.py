"""A forecast is fixed before its period begins, waits for the ledger to be complete, and is
held against the confirmed losses of its own scenario; made-up periods never mix with real ones."""

from datetime import UTC, datetime
from decimal import Decimal
from unittest import mock

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.economics import forecasts, report, simulation_service
from assurance.economics.engine import forecast_check
from assurance.economics.models import (
    EconomicsRewriteRefused,
    LossForecast,
    ScenarioReview,
    SimulationResult,
)
from assurance.models import Deployment
from tests.test_economics_report import stored

pytestmark = pytest.mark.django_db


def _on(day):
    return mock.patch.object(timezone, "now", lambda: datetime.fromisoformat(f"{day}T12:00:00").replace(tzinfo=UTC))


@pytest.fixture
def world():
    """Two analysts, and a scenario version of theirs that is approved and simulated."""
    users = get_user_model().objects
    # They held their role before anything here is asked for, whatever today is: a second person has to.
    with _on("2026-05-01"):
        ann, ben, amy = (users.create_user(username=name, password="p", role="analyst") for name in ("ann", "ben", "amy"))
    apis = []
    for person in (ann, ben):
        apis.append(APIClient())
        apis[-1].force_authenticate(person)
    system = Deployment.objects.create(name="made up", owner=ann)
    with _on("2026-06-01"):
        scenario = stored(system, amy)
        assert simulation_service.simulate_scenario(scenario, seed=7, draws=10_000).result is not None
        ScenarioReview.objects.create(scenario=scenario, reviewer=ben, verdict="approved")
    return (*apis, system, scenario, f"/api/assurance/deployments/{system.uuid}/economics/")


def _fix(api, url, scenario, first, length="year", **more):
    return api.post(f"{url}forecasts/", {
        "scenario": str(scenario.uuid), "period": {"from": first, "length": length}, **more}, format="json")


def _complete(ann, ben, url, forecast, **said):
    made = ann.post(f"{url}forecasts/{forecast}/complete/", {"why": "the accounts are closed", **said}, format="json")
    assert made.status_code == 201, made.json()
    confirm = f"{url}forecasts/complete/{made.json()['uuid']}/confirm/"
    assert ann.post(confirm, {}, format="json").status_code == 403
    assert ben.post(confirm, {}, format="json").status_code == 201


def test_a_forecast_is_fixed_before_its_period_and_waits_for_the_ledger(world):
    ann, ben, _, scenario, url = world
    with _on("2026-12-31"):
        for begun in ("2026-12-01", "2026-01-01"):
            refused = _fix(ann, url, scenario, begun)
            assert (refused.status_code, refused.json()["code"]) == (400, "forecast_period_has_begun")
        first = _fix(ann, url, scenario, "2027-01-01")
        assert first.status_code == 201, first.json()
        second = _fix(ann, url, scenario, "2027-01-01").json()
        quarter = _fix(ann, url, scenario, "2028-01-01", "quarter").json()
        first = first.json()
    run = SimulationResult.objects.get()
    assert first["forecast"]["result_digest"] == run.result_digest and first["period"]["to"] == "2027-12-31"
    with pytest.raises(EconomicsRewriteRefused):
        LossForecast.objects.first().save()
    # A quarter holds a quarter of the year's events and of its loss, and is far more often empty.
    whole, part = first["forecast"], quarter["forecast"]
    assert abs(Decimal(part["expected_events"]) / Decimal(whole["expected_events"]) - Decimal("0.25")) < Decimal("0.02")
    assert abs(Decimal(part["expected_loss"]) / Decimal(whole["expected_loss"]) - Decimal("0.25")) < Decimal("0.02")
    assert Decimal(part["chance_of_no_loss"]) > Decimal(whole["chance_of_no_loss"])

    def state(uuid):
        real = ann.get(f"{url}forecasts/").json()["real"]
        assert real["over_all_periods"]["statement"].startswith("too few to say anything about accuracy")
        return next(one for one in real["forecasts"] if one["uuid"] == uuid)

    loss = {"kind": "notification", "what": "letters", "happened_on": "2027-03-04", "state": "open", "recovered": "none",
            "costs": [{"for": "letters", "currency": "USD", "exact": "150000",
                       "source": {"kind": "invoice", "said": "17"}}], "scenario": str(scenario.uuid)}
    with _on("2027-06-01"):
        assert "not over" in state(first["uuid"])["check"]["missing"][0]
        early = ann.post(f"{url}forecasts/{first['uuid']}/complete/", {"why": "x"}, format="json")
        assert early.json()["code"] == "forecast_period_not_over"
        entered = ann.post(f"{url}losses/", loss, format="json").json()["uuid"]
    with _on("2028-02-01"):
        assert "nobody has stated that the period is complete" in state(first["uuid"])["check"]["missing"][0]
        _complete(ann, ben, url, first["uuid"])
        assert state(first["uuid"])["check"]["missing"] == ["1 entry: not confirmed by a second person"]
        ben.post(f"{url}losses/{entered}/confirm/", {}, format="json")
        assert state(first["uuid"])["check"]["missing"] == ["1 entry: still open"]
        final = ann.post(f"{url}losses/", {**loss, "state": "final", "corrects": entered}, format="json").json()["uuid"]
        assert state(first["uuid"])["check"]["state"] == "not yet"
        ben.post(f"{url}losses/{final}/confirm/", {}, format="json")
        held = state(first["uuid"])
        assert held["check"]["state"] == "checked" and held["counts"]
        assert (held["check"]["events"], held["check"]["cost"]["least"]) == (1, "150000.00")
        beside = state(second["uuid"])
        assert beside["check"]["state"] == "checked" and not beside["counts"]
        part = report.build_report(run)["earlier_forecasts"]
        assert (part["real"]["fixed"], part["real"]["checked"], part["made_up"]) == (3, 2, None)
    assert LossForecast.objects.get(uuid=first["uuid"]).holds()


def test_a_score_and_an_interval_made_by_hand():
    # Ten simulated periods: 100, 90, 60, 50, 40, 20 and four of nought.
    spread = [[str(loss), above, above + 1] for above, loss in enumerate((100, 90, 60, 50, 40, 20))] + [["0", 6, 10]]
    marks = [(level, *forecast_check.mark(spread, 10, level)) for level in forecast_check.LEVELS]
    assert [(int(amount), above) for _, amount, above in marks] == [(20, 5), (60, 2), (90, 1), (100, 0)]
    # A real loss of 70: 0.5 x 50 + 0.8 x 10 + 0.1 x 20 + 0.05 x 30 = 36.5, over four marks.
    stated = [(level, amount) for level, amount, _ in marks]
    assert forecast_check.quantile_score(stated, Decimal(70), Decimal(70)) == (Decimal("9.125"),) * 2
    assert forecast_check.beyond(spread, 10, Decimal(70)) == (2, 2)
    # None of 20: the upper end is where (1 - p) to the 20th is 0.025.
    low, high = forecast_check.exact_interval(0, 20)
    assert low == 0 and abs((1 - high) ** 20 - Decimal("0.025")) < Decimal("1e-12")
    # Five of ten: the published interval is 0.1871 to 0.8129.
    assert [round(edge, 4) for edge in forecast_check.exact_interval(5, 10)] == [Decimal("0.1871"), Decimal("0.8129")]


def test_made_up_periods_are_counted_apart_and_say_so(world):
    ann, ben, _, scenario, url = world
    for year in range(2000, 2020):
        made = _fix(ann, url, scenario, f"{year}-01-01", origin="made_up").json()
        assert made["statement"] == forecasts.MADE_UP_SAYS
        cost = {} if year % 4 else {"cost": {"exact": "90000000"}}
        _complete(ann, ben, url, made["uuid"], events=0 if year % 4 else 2, **cost)
    answer = ann.get(f"{url}forecasts/").json()
    assert answer["real"]["forecasts"] == [] and answer["real"]["over_all_periods"]["finished_periods"] == 0
    block = answer["made_up"]
    whole = block["over_all_periods"]
    assert block["statement"] == forecasts.MADE_UP_SAYS and whole["finished_periods"] == 20
    assert [mark["fell_above"] for mark in whole["marks"]] == [[5, 5]] * 4
    assert whole["marks"][3]["should_have"] == "1" and not whole["marks"][3]["inside_the_interval"]
    assert whole["score"]["by_currency"][0]["comparison"]["periods"] == 17
    part = report.build_report(SimulationResult.objects.get())["earlier_forecasts"]
    assert part["real"] is None and part["made_up"]["statement"] == forecasts.MADE_UP_SAYS


def test_another_customers_forecast_is_not_found_and_their_losses_do_not_count(world):
    ann, _, system, scenario, url = world
    viewer = get_user_model().objects.create_user(username="cy", password="p", role="viewer")
    theirs = Deployment.objects.create(name="another", owner=viewer)
    other = f"/api/assurance/deployments/{theirs.uuid}/economics/"
    with _on("2026-12-31"):
        made = _fix(ann, url, scenario, "2027-01-01").json()["uuid"]
        assert _fix(ann, other, scenario, "2027-01-01").status_code == 404
    assert ann.post(f"{other}forecasts/{made}/complete/", {"why": "x"}, format="json").status_code == 404
    api = APIClient()
    api.force_authenticate(viewer)
    assert api.get(f"{url}forecasts/").status_code == 404
    assert api.get(f"{other}forecasts/").json()["real"]["forecasts"] == []
    assert LossForecast.objects.get().deployment_id == system.pk
