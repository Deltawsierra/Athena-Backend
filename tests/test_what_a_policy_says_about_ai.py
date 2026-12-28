"""The AI insurance check: a policy nobody read for AI is unclear, shows the loss both ways and
becomes a question; the wording a person enters answers it; changed terms are marked; nothing
says that anything is insured."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest
from django.contrib.auth import get_user_model

from assurance.economics import report, simulation_service, validity_service
from assurance.economics.engine import pack_ai as ai
from assurance.economics.models import FinancialScenario, SimulationResult
from assurance.models import Deployment
from tests import test_economics_packs as packs
from tests.test_economics_ai_loss_pack import INPUTS, _figures
from tests.test_economics_insurance_terms import _hours, _one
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
from tests.test_what_falls_together_when_one_provider_falls import STATED

DOWNTIME, RECOVERY = "business_interruption", "recovery"


def policies(retention=100):
    return [
        _one("cyber", covers=[DOWNTIME], retention=retention, limit=1_000_000, order=["retention", "limit"],
             waiting_period=_hours(0)),
        _one("service", covers=[RECOVERY], retention=1_000, limit=1_000_000, order=["retention", "limit"]),
    ]


def world(system, analyst):
    """A scenario that prices an AI outage under two policies, and its run."""
    points = {name: (unit, held[len(held) // 2]) for name, (unit, *held) in packs.VARIABLES.items()}
    document = {**set_document(ai.PACK_ID, variables=points, inputs=INPUTS, frequency=True),
                "insurance_policies": policies()}
    made = record_set(analyst, system, document)
    assert made.status_code == 201, made.content
    figures = {name: _figures(held, ai.PACK.attributes[name].unit.value, "EXPERT_ESTIMATE") for name, held in STATED.items()}
    built = build(analyst, system, build_body([effect("e", _asset(system), "ai_provider_failed", "operations", figures)],
                                              _finding(system), pack=ai.PACK_ID))
    assert built.status_code == 201, built.content
    scenario = FinancialScenario.objects.get(uuid=built.json()["scenario"]["uuid"])
    result = simulation_service.simulate_scenario(scenario, seed=7, draws=10_000).result
    assert result.status == "completed", (result.refusal_code, result.refusal_detail)
    assert validity_service.issue_card(result).card is not None
    return document, result


@pytest.mark.django_db
def test_an_unclear_policy_shows_both_figures_and_becomes_a_question(deployment, people):  # noqa: F811
    analyst = _client(people["analyst"])
    document, result = world(deployment, analyst)
    before = (SimulationResult.objects.count(), result.result_digest)
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/insurance-check/"

    def read():
        answer = analyst.get(address)
        assert answer.status_code == 200, answer.content
        assert "insured" not in answer.content.decode().lower()
        return answer.json()

    first = read()
    points = first["unclear_points"]
    assert {(one["policy"], one["answer"]) for one in points} == {("cyber", "unclear"), ("service", "unclear")}
    stakes = [Decimal(one["money"]["at_stake"]) for one in points]
    assert stakes == sorted(stakes, reverse=True) and stakes[-1] > 0, "the most expensive point stands first"
    shown = report.build_report(result)["insurance"]
    paid = {one["key"]: Decimal(one["paid"]["on_average"]) for one in shown["policies"]}
    for one in points:
        both = Decimal(one["money"]["stays_with_you_if_it_does_not"]) - Decimal(one["money"]["stays_with_you_if_it_pays"])
        assert both == paid[one["policy"]] == Decimal(one["money"]["at_stake"])
    assert len(first["questions"]) == 2 and first["questions"][0]["policy"] == points[0]["policy"]
    assert first["questions"][0]["question"].endswith("?") and str(stakes[0]) in first["questions"][0]["at_stake"]
    assert first["questions"][0]["records_that_may_help"] == [], "none exists, so none is named"

    # A person types in what the policy says: the answer is by that wording, and no question is left.
    entry = {"parameter_set": "pack_set", "policy": "cyber", "renews_on": "2026-01-31", "passages": [
        {"place": "Section 4.2, page 11", "words": "Failure of an artificial intelligence service is covered.",
         "kinds": [DOWNTIME], "says": "covered"}]}
    assert _client(people["viewer"]).post(address, entry, format="json").status_code in (403, 404)
    kept = analyst.post(address, data=json.dumps(entry), content_type="application/json")
    assert kept.status_code == 201, kept.content
    second = read()
    [cyber, _service] = second["scenarios"][0]["policies"]
    downtime = next(one for one in cyber["kinds"] if one["kind"] == DOWNTIME)
    assert downtime["answer"] == "covered" and downtime["words"][0]["place"] == "Section 4.2, page 11"
    assert "by the wording you entered" in downtime["why"] and "ask before you rely on it" in downtime["why"]
    assert [one["policy"] for one in second["questions"]] == ["service"]
    held = next(one for one in second["policies"] if one["policy"] == "cyber")
    assert held["look_again"]["due"] is True and held["terms_changed_since_the_check"] is False

    # The terms move: the entry is marked, and no figure moved with any of it.
    assert record_set(analyst, deployment, {**document, "insurance_policies": policies(200)}).status_code == 201
    held = next(one for one in read()["policies"] if one["policy"] == "cyber")
    assert held["terms_changed_since_the_check"] is True and "changed" in held["note"]
    result.refresh_from_db()
    assert (SimulationResult.objects.count(), result.result_digest) == before

    # An entry is for a policy that is stated, and another customer sees none of it.
    unknown = analyst.post(address, data=json.dumps({**entry, "policy": "other"}), content_type="application/json")
    assert (unknown.status_code, unknown.json()["code"]) == (400, "policy_not_stated")
    other = get_user_model().objects.create_user(username="oto", password="x", role="viewer")
    theirs = Deployment.objects.create(name="theirs", owner=other)
    assert _client(other).get(address).status_code == 404
    empty = _client(other).get(address.replace(str(deployment.uuid), str(theirs.uuid))).json()
    assert empty["policies"] == empty["scenarios"] == empty["questions"] == []
