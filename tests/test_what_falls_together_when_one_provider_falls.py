"""One provider away: two systems of one customer lose in the same event, each once; the bad
year by hand; a system that names no provider is listed; another customer stays unseen."""

from __future__ import annotations

import math
from decimal import Decimal

import pytest
from django.contrib.auth import get_user_model

from assurance.economics.engine import pack_ai as ai
from assurance.models import Asset, Deployment, Provider
from tests.test_economics_ai_loss_pack import INPUTS, _figures
from tests.test_economics_pack_builds import (  # noqa: F401 - fixtures
    _asset,
    _client,
    _finding,
    build,
    build_body,
    deployment,
    effect,
    people,
    record_set,
    set_document,
)

#: A day away costs 1,200 x 0.25 x 6 = 1,800 of work and 8,200 to put things back: 10,000.
STATED = {
    "hours_without_ai": ("2", "8", "30"), "work_lost_share": ("0.25",), "work_by_hand_share": ("0",),
    "recovery_fixed_cost": ("8200",), "recovery_hours": ("0",), "sla_credit_per_hour": ("0",), "sla_credit_cap": ("0",),
}


def outage_scenario(system, analyst, provider, *, stated=STATED):
    """A system with a component at ``provider`` and a scenario that prices its outage."""
    asset = _asset(system, f"agent-{system.pk}")
    Asset.objects.filter(pk=asset.pk).update(provider=provider)
    assert record_set(analyst, system, set_document(ai.PACK_ID, inputs=INPUTS)).status_code == 201
    figures = {name: _figures(held, ai.PACK.attributes[name].unit.value, "EXPERT_ESTIMATE") for name, held in stated.items()}
    built = build(analyst, system, build_body(
        [effect("e", asset, "ai_provider_failed", "operations", figures)], _finding(system), pack=ai.PACK_ID))
    assert built.status_code == 201, built.content
    return built.json()


def beyond(count: int, rate: float) -> float:
    """The chance that a Poisson count is at least ``count``."""
    return 1 - sum(math.exp(-rate) * rate ** k / math.factorial(k) for k in range(count))


@pytest.mark.django_db
def test_two_systems_on_one_provider_lose_in_the_same_event(deployment, people):  # noqa: F811
    analyst, owner = _client(people["analyst"]), people["viewer"]
    other = get_user_model().objects.create_user(username="oto", password="x", role="viewer")
    Deployment.objects.filter(pk=deployment.pk).update(owner=owner)
    provider = Provider.objects.create(name="Example AI", kind=Provider.Kind.MODEL_PROVIDER)
    second = Deployment.objects.create(name="claims", owner=owner)
    nameless = Deployment.objects.create(name="archive", owner=owner)
    stranger = Deployment.objects.create(name="a stranger's", owner=other)
    built = [outage_scenario(system, analyst, provider) for system in (deployment, second, stranger)]
    Asset.objects.create(deployment=second, kind="other", name="answer filter", identifier="guard", provider=provider,
                         metadata={"role": "guard"})
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/provider-concentration/"

    # Nobody said how long or how often: no figure is made up.
    silent = analyst.get(address)
    assert silent.status_code == 200, silent.content
    assert silent.json()["providers"][0]["outage"]["state"] == "not_known"

    answer = analyst.get(address, {"hours": "24", "a_year": "0.1", "source": "our continuity plan"}).json()
    [one] = answer["providers"]
    assert {held["system"] for held in one["systems"]} == {str(deployment.uuid), str(second.uuid)}
    [control] = one["controls_that_fall_with_it"]
    assert control["control"] == "answer filter" and "same hour" in control["says"]
    assert one["systems"][0]["second_provider"]["recorded"] == []

    # Each loss once, in one event, at 24 hours and not at the scenario's own 8.
    outage = one["outage"]
    assert outage["how_long"]["source"] == "our continuity plan"
    assert [(loss["gross_cash"]["base"], loss["counted"]) for loss in outage["losses"]] == [("10000.00 USD", True)] * 2
    [total] = outage["totals"]
    assert total["one_outage"]["base"] == "20000.00 USD" and total["reads_as"] == "at least this much"

    # The worst twentieth of all years, by hand: every outage past the first adds its own chance.
    together = 20_000 * (1 + sum(beyond(k, 0.1) for k in range(2, 12)) / 0.05)
    apart = 10_000 * (1 + sum(beyond(k, 0.2) for k in range(2, 12)) / 0.05)
    year = total["a_year"]
    for shown, by_hand in (("bad_year_together", together), ("bad_year_if_they_came_apart", apart),
                           ("difference", together - apart), ("average_year", 2_000)):
        assert abs(Decimal(year[shown].split()[0]) - Decimal(by_hand)) < Decimal("0.011"), shown
    assert year["exact"] and year["difference"] in total["means"]

    [lost] = answer["not_known_what_it_depends_on"]["systems"]
    assert lost["system"] == str(nameless.uuid) and "1 of 3 systems" in answer["because"]

    # Another customer: not in the answer, not counted, and not readable by this one.
    said = str(answer)
    assert str(stranger.uuid) not in said and built[2]["scenario"]["uuid"] not in said and "stranger" not in said
    assert _client(other).get(address).status_code == 404
    [own] = _client(other).get(address.replace(str(deployment.uuid), str(stranger.uuid))).json()["providers"]
    assert [held["system"] for held in own["systems"]] == [str(stranger.uuid)]

    # A member of staff may hold systems of several customers: without a permission to test that
    # names them together, each is read alone.
    Deployment.objects.filter(pk__in=[second.pk, stranger.pk]).update(owner=people["analyst"])
    held = analyst.get(address.replace(str(deployment.uuid), str(second.uuid))).json()
    assert held["customer"]["systems"] == 1 and str(stranger.uuid) not in str(held)
