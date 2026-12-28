"""An accepted line ("a chance of P that a year costs more than X") counts once a second person
confirmed it, and a stored result is over it, under it, or cannot be said."""

from decimal import Decimal

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.economics import report, simulation_service, tail_service, tolerance
from assurance.economics.models import FinancialScenario
from assurance.models import Deployment
from tests import test_economics_run_normalization as normalized
from tests.test_economics_report import stored

pytestmark = pytest.mark.django_db


def _people():
    users = get_user_model().objects
    return [users.create_user(username=name, password="p", role="analyst") for name in ("ann", "ben")]


def _api(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def _line(api, url, amount, chance="0.05", **more):
    body = {"chance": chance, "amount": amount, "currency": "USD", "why": "the board's limit", "from": "2026-01-01"}
    return api.post(url, {**body, **more}, format="json")


def test_a_line_waits_for_its_second_person_and_then_the_result_is_over_under_or_cannot_be_said():
    ann, ben = _people()
    system = Deployment.objects.create(name="made up", owner=ann)
    scenario = stored(system, ann)
    result = simulation_service.simulate_scenario(scenario, seed=7, draws=10_000).result
    assert tail_service.issue_reading(result).charts is not None
    at_the_line = report.build_report(result)["tail_shapes"]["lines"]["gross_cash"]["figure"]
    percentile = Decimal(result.severe_percentile)
    url = f"/api/assurance/deployments/{system.uuid}/economics/tolerance/"
    chance = str((100 - percentile) / 100)
    made = [_line(_api(ann), url, amount, chance, scenario=str(scenario.uuid)).json()
            for amount in ("1000", "900000000", at_the_line)]
    assert _api(ann).get(url).json()["in_force"] == []
    own = _api(ann).post(f"{url}{made[0]['uuid']}/confirm/", {}, format="json")
    assert own.status_code == 403 and own.json()["code"] == "stated_second_person_required"
    for line in made:
        assert _api(ben).post(f"{url}{line['uuid']}/confirm/", {}, format="json").status_code == 201

    lines = _api(ann).get(url).json()["results"][0]["held"]["lines"]
    assert [line["verdict"] for line in lines] == ["over", "under", "cannot be said"]
    near = lines[2]
    low, high = (Decimal(edge) for edge in near["interval"])
    assert low <= Decimal(chance) <= high and abs(Decimal(near["chance_found"][0]) - Decimal(chance)) < Decimal("0.001")
    assert lines == report.build_report(result)["tolerance"]["lines"]

    newer = _line(_api(ann), url, "2000", chance, scenario=str(scenario.uuid), replaces=made[0]["uuid"]).json()
    assert made[0]["uuid"] in [line["uuid"] for line in _api(ann).get(url).json()["in_force"]]
    _api(ben).post(f"{url}{newer['uuid']}/confirm/", {}, format="json")
    in_force = [line["uuid"] for line in _api(ann).get(url).json()["in_force"]]
    assert newer["uuid"] in in_force and made[0]["uuid"] not in in_force


def test_a_line_in_another_currency_goes_by_the_results_own_rate_or_is_not_compared():
    ann, ben = _people()
    system = Deployment.objects.create(name="made up", owner=ann)
    result = simulation_service.simulate_scenario(stored(system, ann), seed=7, draws=10_000).result
    url = f"/api/assurance/deployments/{system.uuid}/economics/tolerance/"
    line = _line(_api(ann), url, "1000", currency="EUR").json()
    _api(ben).post(f"{url}{line['uuid']}/confirm/", {}, format="json")
    (held,) = tolerance.held(result, lambda text: text, "USD")["lines"]
    assert held["verdict"] == "cannot be said" and "converted nothing from EUR" in held["reason"]
    assert held["chance_found"] is None and FinancialScenario.objects.count() == 1

    normalized.books()
    admin = get_user_model().objects.create_user(username="ada", password="p", role="admin")
    system = Deployment.objects.create(name="made up too", owner=ann, environment="staging")
    run = normalized.simulated(normalized.built(system, {"analyst": ann, "admin": admin}, policy=normalized.POLICY))
    steps = [step for record in run.inputs["normalizations"] for step in record["points"]["base"]["chain"]
             if step.get("from") == "EUR"]
    amount, shown, why = tolerance._converted(run, {"currency": "EUR", "amount": "1000"}, "USD")
    assert why is None and amount == 1000 * Decimal(steps[0]["factor"]) and shown["rate"] == steps[0]["factor"]
    assert tolerance._converted(run, {"currency": "SEK", "amount": "1000"}, "USD")[0] is None
