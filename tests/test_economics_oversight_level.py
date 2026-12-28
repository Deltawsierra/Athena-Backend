"""How much the AI may do alone: without a level nothing changes, with one the levels are
ordered; a statement is recorded once, before the run, and the report shows every level."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest
from django.contrib.auth import get_user_model

from assurance.economics import (
    charts_service,
    receipt_service,
    report,
    simulation_service,
    validity_service,
)
from assurance.economics.engine import occurrence as oc
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.models import ScenarioOccurrence
from tests.economics_review import approve_for_receipt
from tests.test_economics_event_frequencies import _loss, _with
from tests.test_economics_exposure_report import _page, stored
from tests.test_economics_read_routes import _signing
from tests.test_economics_report import _base, _client
from tests.test_economics_scenario_simulation import p, scenario, stated
from tests.test_economics_simulation_service import (  # noqa: F401 - fixtures
    deployment,
    people,
)


def _level(level, stated_at=oc.APPROVES_EACH):
    return {"oversight": {"level": level, "stated_at": stated_at, "source_type": "CUSTOMER_PROVIDED",
                          "evidence_ref": "SYNTHETIC: the approval settings", "effective_date": "2026-09-01"}}


@pytest.mark.parametrize("stated_at", (oc.APPROVES_EACH, oc.CAN_STOP))
def test_the_levels_are_ordered_and_the_stated_one_changes_nothing(stated_at):
    frequency = p(ss.FREQUENCY_PARAMETER, "count", "1", "2", "3", source="INDUSTRY_BENCHMARK")
    si = scenario(_loss("ev-payment", "100"), frequency=frequency,
                  stated={ss.FREQUENCY_PARAMETER: stated("negative_binomial", size="4", probability="0.6666666666666667")})
    before = ss.run(si, seed=3, draws=20_000)
    run = ss.run(_with(si, _level(stated_at, stated_at)), seed=3, draws=20_000)
    # At the level the frequency is stated for, the figure is the one there was.
    assert run.record["scenario"]["gross_cash"] == before.record["scenario"]["gross_cash"]
    assert not run.record["oversight"]["moves_the_figure"]
    levels = run.record["oversight"]["levels"]
    assert [level["level"] for level in levels] == list(oc.ORDER)
    means = [Decimal(level["figures"]["expected_annual_exposure"]) for level in levels]
    assert means == sorted(means) and len(set(means)) == 4
    # Each level as often as its drawn factor says: the whole step between the ends.
    factor = Decimal("5.49")  # the mean of PERT(1.53, 5.76, 8.37)
    if stated_at == oc.APPROVES_EACH:
        assert abs(means[-1] / means[0] - factor) < Decimal("0.2")


@pytest.mark.django_db
def test_a_level_is_recorded_once_runs_and_is_shown_beside_the_others(deployment, people, monkeypatch):  # noqa: F811
    get_user_model().objects.create_user(username="rev", password="x", role="analyst")  # reviews it below
    made = stored(deployment, people["analyst"])
    client, address = _client(people["analyst"]), _base(deployment, made) + "occurrence/"

    def post(body):
        return client.post(address, data=json.dumps(body), content_type="application/json")

    no_source = _level(oc.CAN_STOP)
    no_source["oversight"]["evidence_ref"] = " "
    assert post(no_source).status_code == 400 and not ScenarioOccurrence.objects.exists()
    unknown = {"events": [{"event_key": "ev-other", "comes_with": "ev-exposure"}]}
    assert post(unknown).json()["code"] == "occurrence_event_unknown"
    assert post(_level(oc.CAN_STOP)).status_code == 201 and post(_level(oc.CAN_STOP)).status_code == 200
    assert post(_level(oc.NOBODY)).status_code == 409
    result = simulation_service.simulate_scenario(made, seed=7, draws=10_000).result
    assert result.status == "completed", (result.refusal_code, result.refusal_detail)
    card = validity_service.issue_card(result)
    assert card.card is not None, (card.code, card.detail)
    approve_for_receipt(made)
    _signing(monkeypatch)
    assert charts_service.issue_charts(result).charts is not None
    issued = receipt_service.issue_receipt(result, keyring=receipt_service.engine_keyring())
    assert issued.receipt is not None, (issued.code, issued.detail)
    built = report.build_report(result)
    assert built["banner"] is None, built["banner_reason"]  # what it rests on reads as unchanged
    assert built["integrity"]["verified"] and report.verifies(built)
    assert built["parameters"][oc.FACTOR]["source_type"] == "EXPERT_ESTIMATE"
    weighed = {entry["name"] for entry in card.card.sensitivity["level"]["gross_cash"]["parameters"]}
    assert oc.FACTOR in weighed  # so it lowers the grade as any guess does
    page = _page(_client(people["owner"]), deployment)
    for words in oc.LEVELS.values():
        assert words in page
    assert oc.IF in page and oc.STUDY["address"] in page and "an assumption, not a finding" in page
    assert "a failure turned into harm 5.76 times as often" in page and "a share cannot exceed one" in page
