"""The ledger of real losses: sums over confirmed and final entries alone, corrected by a new
entry, and never another customer's."""

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.economics import simulation_service
from assurance.economics.models import EconomicsRewriteRefused, LossEntry
from assurance.models import Deployment
from tests.test_economics_report import stored

pytestmark = pytest.mark.django_db

INVOICE = {"kind": "invoice", "said": "invoice 17"}
GUESS = {"kind": "estimate", "said": "hours times rate"}


def _loss(**more):
    return {
        "kind": "incident_response", "what": "a wrong answer went to customers", "happened_on": "2026-03-04",
        "state": "final", "costs": [{"for": "outside help", "currency": "EUR", "exact": "1200.50", "source": INVOICE}],
        "recovered": "none", **more,
    }


@pytest.fixture
def world():
    users = get_user_model().objects
    people = [users.create_user(username=name, password="p", role="analyst") for name in ("ann", "ben")]
    apis = [APIClient() for _ in people]
    for api, person in zip(apis, people, strict=True):
        api.force_authenticate(person)
    system = Deployment.objects.create(name="made up", owner=people[0])
    return (*apis, system, f"/api/assurance/deployments/{system.uuid}/economics/losses/")


def test_the_sums_hold_confirmed_and_final_entries_and_say_what_is_left_out(world):
    ann, ben, _, url = world

    def enter(confirm=True, **more):
        made = ann.post(url, _loss(**more), format="json")
        assert made.status_code == 201, made.json()
        if confirm:
            assert ben.post(f"{url}{made.json()['uuid']}/confirm/", {}, format="json").status_code == 201
        return made.json()["uuid"]

    first = enter()
    enter(costs=[{"for": "own hours", "currency": "EUR", "low": "100", "high": "300.10", "source": GUESS}],
          recovered=[{"from": "insurer", "currency": "EUR", "exact": "50", "source": INVOICE}])
    enter(confirm=False)
    enter(state="open")
    enter(costs="unknown")
    near = _loss(near_miss=True)
    del near["costs"], near["recovered"]
    near = ann.post(url, near, format="json").json()
    assert (near["loss"], near["word"]) == ("0", "near miss")
    ben.post(f"{url}{near['uuid']}/confirm/", {}, format="json")

    held = ann.get(url).json()
    (row,) = held["sums"]
    assert (row["year"], row["currency"], row["entries"], row["amounts_that_are_estimates"]) == ("2026", "EUR", 2, 1)
    assert row["cost"] == {"least": "1300.50", "most": "1500.60", "exact": False}
    assert row["after_recovery"] == {"least": "1250.50", "most": "1450.60", "exact": False}
    assert held["near_misses"] == [{"year": "2026", "kind": "incident_response", "entries": 1}]
    assert {e["why"] for e in held["left_out"]} == {
        "not confirmed by a second person", "still open", "its cost is not known"}

    enter(corrects=first, recovered="unknown")
    (row,) = ann.get(url).json()["sums"]
    assert row["entries"] == 2 and row["cost"]["least"] == "1300.50"
    assert row["recovered"] is None and "not known for 1 of 2" in row["not_known"]
    with pytest.raises(EconomicsRewriteRefused):
        LossEntry.objects.get(uuid=first).save()


def test_nobody_confirms_their_own_entry_and_an_address_is_refused(world):
    ann, _, _, url = world
    made = ann.post(url, _loss(), format="json").json()
    assert ann.post(f"{url}{made['uuid']}/confirm/", {}, format="json").status_code == 403
    for body, code in (
        (_loss(what="ask jo@example.org"), "stated_text_is_an_address"),
        (_loss(costs=[{"for": "x", "currency": "EUR", "exact": "5", "source": GUESS}]), "stated_estimate_is_exact"),
        (_loss(costs=[{"for": "x", "currency": "EUR", "exact": "0", "source": INVOICE}]), "stated_nought_is_a_near_miss"),
    ):
        assert ann.post(url, body, format="json").json()["code"] == code
    assert LossEntry.objects.count() == 1


def test_another_customers_ledger_and_scenario_are_not_found(world):
    ann, _, _, url = world
    viewer = get_user_model().objects.create_user(username="cy", password="p", role="viewer")
    theirs = Deployment.objects.create(name="another", owner=viewer)
    scenario = stored(theirs, viewer)
    assert simulation_service.simulate_scenario(scenario, seed=7, draws=10_000).result is not None
    assert ann.post(url, _loss(scenario=str(scenario.uuid)), format="json").status_code == 404
    api = APIClient()
    api.force_authenticate(viewer)
    assert api.get(url).status_code == 404
    entered = ann.post(url, _loss(), format="json").json()["uuid"]
    other = f"/api/assurance/deployments/{theirs.uuid}/economics/losses/"
    assert ann.post(f"{other}{entered}/confirm/", {}, format="json").status_code == 404
