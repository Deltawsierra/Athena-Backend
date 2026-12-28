"""Stated insurance policies in a run and in the report: one retention and one limit give
the figures they always gave, a set that lists no policies keeps its digest, and the report
shows what each policy paid, what stayed and why, and both sides of an open question."""

from __future__ import annotations

from dataclasses import replace
from datetime import date
from decimal import Decimal

import numpy as np
import pytest
from django.contrib.auth import get_user_model

from assurance.economics import portfolio, report, simulation_service, validity_service
from assurance.economics.engine import insurance_terms as it
from assurance.economics.engine import parameter_set as pset
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine.loss import InsurancePolicy
from assurance.economics.models import CustomerParameterSet, EconomicsRefused
from tests.economics_review import approve_for_receipt
from tests.test_economics_exposure_report import _page, stored
from tests.test_economics_insurance_terms import THEFT, _one, _share
from tests.test_economics_report import _client
from tests.test_economics_scenario_simulation import _gamma_event, p, scenario, stated
from tests.test_economics_scenarios import _entry
from tests.test_economics_simulation_service import (  # noqa: F401 - fixtures
    deployment,
    people,
)

#: Taken from the code as it was before a set could list policies.
OLD_SET = "sha256:a264420a4d73fd0fb8d4c0765688438a4144c05dad62d3db4b52423ec46f5fba"


def _old_document():
    return {"variables": {"insurance_deductible": _entry("money", "100000"), "insurance_limit": _entry("money", "1000000")},
            "insurance_exclusions": ["legal"]}


def test_one_retention_and_one_limit_are_what_they_were_and_an_old_set_keeps_its_digest():
    assert pset.parse_document(_old_document()).digest() == OLD_SET
    frequency = p(ss.FREQUENCY_PARAMETER, "count", "2", "3", "4", source="INDUSTRY_BENCHMARK")
    event, drawn = _gamma_event()
    si = scenario(event, stated={**drawn, ss.FREQUENCY_PARAMETER: stated("poisson", rate="3")}, frequency=frequency)
    old = ss.run(replace(si, policy=InsurancePolicy(p("d", "money", "1000"), p("l", "money", "1500"))), seed=5, draws=10_000)
    listed = pset.insurance_policies([_one(covers=[THEFT], retention=1000, limit=1500, order=["retention", "limit"])])
    new = ss.run(replace(si, insurance=listed), seed=5, draws=10_000)
    assert np.allclose(old.vectors["annual/retained_cash"], new.vectors["annual/retained_cash"], rtol=1e-12)
    assert "insurance" not in old.record and "insurance" not in old.inputs


@pytest.mark.django_db
def test_the_report_shows_what_each_policy_paid_and_why_the_rest_stayed(deployment, people, monkeypatch):  # noqa: F811
    get_user_model().objects.create_user(username="rev", password="x", role="analyst")  # reviews it below
    policies = [_one(covers=["notification"], retention=50_000, shared_cost=_share("0.1"), limit=100_000,
                     yearly_limit=150_000, order="not_known"),
                _one("second", above="cyber", limit=200_000)]
    record = CustomerParameterSet.record.__func__
    with pytest.raises(EconomicsRefused) as twice:
        record(CustomerParameterSet, deployment, "twice", {**_old_document(), "insurance_policies": policies})
    assert twice.value.code == "insurance_stated_twice"
    monkeypatch.setattr(CustomerParameterSet, "record", classmethod(
        lambda cls, at, key, document, author=None: record(cls, at, key, {**document, "insurance_policies": policies}, author=author)))
    made = stored(deployment, people["analyst"])
    held = CustomerParameterSet.objects.get(deployment=deployment)
    assert held.intact() and held.as_dict()["insurance_policies"][1]["above"] == "cyber"
    result = simulation_service.simulate_scenario(made, seed=7, draws=10_000).result
    assert result.status == "completed", (result.refusal_code, result.refusal_detail)
    card = validity_service.issue_card(result)
    assert card.card is not None, (card.code, card.detail)
    level = card.card.sensitivity["level"]["retained_cash"]
    assert level["defined"] and {"insurance_policy:cyber:retention"} <= {e["name"] for e in level["parameters"] if Decimal(e["share"])}
    approve_for_receipt(made)
    built = report.build_report(result)
    assert built["banner"] is None and report.verifies(built), built["banner_reason"]
    shown = built["insurance"]
    assert [policy["key"] for policy in shown["policies"]] == ["cyber", "second"]
    figures = [Decimal(one["on_average"]) for one in shown["kept"]]
    retained = Decimal(result.record["scenario"]["retained_cash"]["mean"])
    assert abs(sum(figures) - retained) < Decimal("0.1")  # every unit kept has its reason
    assert {"not_covered", "retention", "shared_cost"} <= {one["why"] for one in shown["kept"]}
    (open_question,) = shown["open_questions"]
    assert open_question["question"] == "order" and Decimal(open_question["difference"]["mean"]) > 0
    assert 0 < Decimal(shown["policies"][0]["yearly_maximum_used_up"]["share_of_years"]) < 1
    page = _page(_client(people["owner"]), deployment)
    for words in ("by the terms you stated", "whether an insurer would pay is not claimed", "Policy second, above cyber",
                  "The other way: the order", it.WHY[it.NO_POLICY]):
        assert words in page, words
    # One policy is not counted once for each scenario of a total: the total leaves such a scenario out, by name.
    outcome = portfolio.simulate_portfolio(deployment, portfolio.PortfolioRequest(
        seed=7, policy="screening", draws=10_000, severe_percentile=Decimal(95), reporting_currency="USD",
        valuation_date=date(2026, 12, 1), normalization=None, groups=()))
    assert outcome.code == "nothing_to_total"
    assert [entry["code"] for entry in outcome.result.inputs["excluded"]] == ["yearly_policy_terms"]
