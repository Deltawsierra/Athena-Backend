"""What waits for a second person is read by whoever is to confirm it, counts for nothing until
then, and is confirmed only as the row that was read."""

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.models import Deployment
from tests.on_a_day import on_a_day
from tests.test_a_forecast_is_kept_before_its_period_and_held_against_what_happened import (  # noqa: F401
    _fix,
    world,
)

pytestmark = pytest.mark.django_db


def test_a_waiting_entry_is_shown_counts_for_nothing_and_is_confirmed_as_read():
    users = get_user_model().objects
    people = [users.create_user(username=name, password="p", role="analyst") for name in ("ann", "ben")]
    stranger = users.create_user(username="cy", password="p", role="viewer")
    ann, ben, cy = [APIClient() for _ in range(3)]
    for api, person in ((ann, people[0]), (ben, people[1]), (cy, stranger)):
        api.force_authenticate(person)
    system = Deployment.objects.create(name="made up", owner=people[0])
    root = f"/api/assurance/deployments/{system.uuid}/economics/"
    said = {"kind": "incident_response", "what": "a wrong answer went to customers", "happened_on": "2026-03-04",
            "state": "final", "recovered": "none",
            "costs": [{"for": "outside help", "currency": "EUR", "exact": "1200.50",
                       "source": {"kind": "invoice", "said": "invoice 17"}}]}
    assert ann.post(root + "losses/", said, format="json").status_code == 201
    line = {"measure": "before_insurance", "chance": "0.05", "amount": "1000", "currency": "EUR",
            "why": "what we can carry", "from": "2026-01-01"}
    made = ann.post(root + "tolerance/", line, format="json")
    assert made.status_code == 201, made.json()

    held = ben.get(root + "losses/").json()
    (waits,) = held["waiting"]
    assert waits["stated"]["what"] == said["what"] and waits["by"] == "ann" and waits["at"]
    assert waits["counts"] is False and waits["yours"] is False and held["sums"] == []
    assert ann.get(root + "losses/").json()["waiting"][0]["says"].startswith("You entered this: somebody else")
    tolerance = ben.get(root + "tolerance/").json()
    assert tolerance["waiting"][0]["stated"]["amount"] == "1000" and tolerance["in_force"] == []
    assert cy.get(root + "losses/").status_code == cy.get(root + "tolerance/").status_code == 404

    confirm = f"{root}losses/{waits['uuid']}/confirm/"
    other = ben.post(confirm, {"digest": tolerance["waiting"][0]["digest"]}, format="json")
    assert other.status_code == 409 and other.json()["code"] == "stated_read_differs"
    assert ben.get(root + "losses/").json()["sums"] == []
    assert ben.post(confirm, {"digest": waits["digest"]}, format="json").status_code == 201
    held = ben.get(root + "losses/").json()
    assert held["waiting"] == [] and held["sums"][0]["cost"]["least"] == "1200.50"


def test_a_statement_about_a_period_waits_in_the_forecasts_read(world):  # noqa: F811
    ann, ben, _, scenario, url = world
    with on_a_day("2026-12-31"):
        forecast = _fix(ann, url, scenario, "2027-01-01", origin="made_up").json()
        assert ann.post(f"{url}forecasts/{forecast['uuid']}/complete/", {
            "why": "made up for the check", "events": 0}, format="json").status_code == 201
    (waits,) = ben.get(f"{url}forecasts/").json()["waiting"]
    assert waits["forecast"] == forecast["uuid"] and waits["stated"]["events"] == 0 and waits["counts"] is False
    confirm = f"{url}forecasts/complete/{waits['uuid']}/confirm/"
    assert ben.post(confirm, {"digest": "sha256:other"}, format="json").status_code == 409
    assert ben.post(confirm, {"digest": waits["digest"]}, format="json").status_code == 201
    assert ben.get(f"{url}forecasts/").json()["waiting"] == []
