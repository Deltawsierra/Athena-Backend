"""The AI loss pack (spec, section 37.17): every template builds, runs with a frequency
of its own and is in the report; the runaway bill with and without a cap and the slow
decline are the sums worked by hand; the older packs keep their digests. Every figure
is made up."""

from __future__ import annotations

import json
from decimal import Decimal

import numpy as np
import pytest

from assurance.economics.engine import pack_ai as ai
from assurance.economics.engine import pack_registry, twins
from assurance.economics.engine import templates as tpl
from assurance.economics.engine.formulas import evaluate, formula
from assurance.economics.engine.money import Money
from assurance.economics.models import FinancialScenario
from tests import test_economics_packs as packs
from tests.economics_review import approve_for_receipt
from tests.test_economics_pack_builds import (  # noqa: F401 - fixtures
    _asset,
    _client,
    _figures,
    _finding,
    build,
    build_body,
    deployment,
    effect,
    people,
    record_set,
    set_document,
)
from tests.test_economics_scenarios import _entry

#: The customer's own figures: a point each, as its books give them.
INPUTS = {
    "ai_price_per_unit": ("0.01",),
    "ai_spending_cap": ("20000",),
    "work_items_per_day": ("1200",),
    "margin_per_work_item": ("6",),
    "by_hand_extra_cost_per_item": ("5",),
    "ai_decisions_per_month": ("10000",),
}
ATTRIBUTES = {
    "success_rate": ("0.02", "0.05", "0.10"),
    "incident_response_cost": ("2000", "5000", "12000"),
    "rework_cost": ("1000", "3000", "8000"),
    "recovery_fixed_cost": ("1000", "4000", "10000"),
    "recovery_hours": ("8", "24", "80"),
    "regulatory_response_cost": ("0", "30000", "200000"),
    "sla_credit_per_hour": ("100", "300", "800"),
    "sla_credit_cap": ("5000", "8000", "10000"),
    "hours_until_noticed": ("6", "14", "60"),
    "talk_attempts_per_day": ("24", "48", "120"),
    "paid_out_per_case": ("80", "150", "400"),
    "handling_cost_per_case": ("15", "30", "60"),
    "mistakes_before_noticed": ("3", "12", "60"),
    "wrong_amount_per_mistake": ("50", "200", "900"),
    "found_and_recovered_share": ("0.4", "0.6", "0.8"),
    "extra_units_per_day": ("5760000",),  # 240,000 an hour
    "billed_use_share": ("1",),
    "provider_credit_share": ("0", "0", "0.25"),
    "standstill_hours": ("1", "3", "8"),
    "standstill_cost_per_hour": ("500", "1000", "2000"),
    "hours_without_ai": ("2", "8", "30"),
    "work_lost_share": ("0.1", "0.2", "0.4"),
    "work_by_hand_share": ("0.2", "0.4", "0.5"),
    "loans_wrongly_granted": ("10", "40", "120"),
    "lent_per_loan": ("5000", "9000", "15000"),
    "unpaid_loan_share": ("0.1", "0.2", "0.35"),
    "lost_share_of_unpaid_loan": ("0.4", "0.6", "0.8"),
    "applications_wrongly_refused": ("20", "80", "300"),
    "gone_elsewhere_share": ("0.5", "0.7", "0.9"),
    "amount_applied_for": ("5000", "9000", "15000"),
    "margin_share_of_loan": ("0.05", "0.08", "0.12"),
    "correction_cost_per_case": ("20", "50", "120"),
    "compensation_per_case": ("0", "100", "400"),
    "reviewed_cases": ("200", "800", "3000"),
    "review_cost_per_case": ("5", "12", "25"),
    "worsening_per_month": ("0.002", "0.005", "0.01"),
    "months_unnoticed": ("2", "5", "12.5"),
    "cost_per_wrong_decision": ("30", "50", "80"),
}
#: Gross cash of the two bills and of the decline, by hand.
#: An hour of the bill is 5,760,000 / 24 x 0.01 = 2,400.
#: No cap: 6 h x 2,400 x 0.75 + 2,000; 14 h x 2,400 + 5,000; 60 h x 2,400 + 12,000.
#: Cap 20,000: 14,400 x 0.75 + 1 x 500 + 2,000; 20,000 + 3 x 1,000 + 5,000; 20,000 + 8 x 2,000 + 12,000.
#: Decline, wrong decisions: 10,000 x 0.002 x (1 + 2) x 30; 10,000 x 0.005 x 15 x 50;
#: 10,000 x (0.01 x 78 + half of the thirteenth month's 0.13) x 80.
BY_HAND = {
    "ai_runaway_bill": ("12800", "38600", "156000"),
    "ai_runaway_bill_capped": ("13300", "28000", "48000"),
}
DECLINE = ("1800", "37500", "676000")
OLD_DIGESTS = {
    "banking": "fcdd2f17987866c66d1d4f3597adb7518443cdf35d7fead689540c20a39afd1d",
    "insurance": "4e1700e81775337c1c21474d582daad8a8730a87805def937ea7ee481c7ba19a",
    "healthcare": "9ebc335e1c902db504afa4cbcad4c45c9a3c64584fcf02804156ea55054667d9",
    "saas": "a7e9242a22206623f3bce6b7b567998544109985a5c70c80e8303c8956b6d6eb",
    "regulated-enterprise": "c0b35e526d26a9f9c04e9e34d7f6297f797570d5316e18e7dbe08096e35d4903",
    "government": "8b6247641ce46caf8c4d8922ce7543d83b902017c5f5a5addc07f4a26f957915",
    "manufacturing": "64530894de42cbcfe75119c38ae600840638f7e6deae290b616a1adcd8aa533f",
    "mobility": "ef790093d9d98c778496b2813fee1fc7605e3223f9c737a843edf00405e61198",
}


def components(template_id):
    chosen = ai.PACK.catalogue[(template_id, 1)]
    variables = {name: packs._param(name, *figures) for name, figures in packs.VARIABLES.items()}
    inputs = {n: packs._param("pack_input:" + n, e.unit.value, *INPUTS[n]) for n, e in ai.PACK.inputs.items()}
    stated = {n: packs._param("effect." + n, a.unit.value, *ATTRIBUTES[n]) for n, a in ai.PACK.attributes.items()}
    return {
        p.spec.component_key: evaluate(p.spec.component_key, p.spec.family, p.spec.formula_id, p.spec.formula_version,
                                       p.bindings(), as_of=packs.AS_OF)
        for p in tpl.plan(chosen, variables, stated, inputs)
    }


def _amounts(*found):
    return tuple(sum(getattr(c, point).amount for c in found) for point in ("low", "base", "high"))


def test_the_older_packs_are_the_bytes_they_were():
    held = {p.vertical: p.digest.removeprefix("sha256:") for p in pack_registry.PACKS.values()}
    assert held.pop("ai") == pack_registry.RELEASED[ai.PACK_ID].removeprefix("sha256:")
    assert held == OLD_DIGESTS


@pytest.mark.parametrize("template_id", sorted(BY_HAND))
def test_a_runaway_bill_with_and_without_a_cap_is_the_sum_by_hand(template_id):
    assert _amounts(*components(template_id).values()) == tuple(Decimal(v) for v in BY_HAND[template_id])


def test_a_slow_decline_is_the_sum_over_the_months_by_hand():
    assert _amounts(components("ai_model_slowly_worse")["wrong-decisions"]) == tuple(Decimal(v) for v in DECLINE)
    # One decision a month at a cost of one: the sum itself. 0.3 + 0.6 + 0.9 + 1 + 1;
    # nothing gets worse; all wrong from the first month; three months in full.
    cases = (("0.3", "5", "3.8"), ("0", "9", "0"), ("1", "2.5", "2.5"), ("0.25", "3", "1.5"), ("0.1", "0.5", "0.05"))
    for worsening, months, total in cases:
        inputs = {"decisions_per_month": Decimal(1), "worsening_per_month": Decimal(worsening),
                  "months_unnoticed": Decimal(months), "cost_per_wrong_decision": Money(Decimal(1), "USD")}
        assert formula("growing_error", 1).calculate(inputs).amount == Decimal(total)
        drawn = {name: np.array([float(getattr(v, "amount", v))]) for name, v in inputs.items()}
        assert twins.twin("growing_error", 1)(drawn)[0] == pytest.approx(float(total), rel=1e-13, abs=0)


def test_every_figure_has_a_question_and_every_template_says_what_it_leaves_out():
    read = {s.name for t in ai.PACK.templates for c in t.components for s in c.sources.values()}
    assert set(ai.GUIDE["questions"]) == read
    assert set(ai.GUIDE["templates"]) == {t.template_id for t in ai.PACK.templates}
    assert all(all(held.values()) and len(held) == 5 for held in ai.GUIDE["templates"].values())


def run_template(template_id, deployment, people, policy="quick_10k"):  # noqa: F811
    """One template, through the routes: built, given a frequency of its own, simulated;
    the results and the exposure report as they are served."""
    chosen = ai.PACK.catalogue[(template_id, 1)]
    analyst = _client(people["analyst"])
    variables = {name: (unit, held[len(held) // 2]) for name, (unit, *held) in packs.VARIABLES.items()}
    document = set_document(ai.PACK_ID, variables=variables, inputs=INPUTS, frequency=True)
    made = record_set(analyst, deployment, document)
    assert made.status_code == 201, made.content
    names = {s.name for c in chosen.components for s in c.sources.values() if s.kind is tpl.SourceKind.EFFECT_ATTRIBUTE}
    stated = {n: _figures(ATTRIBUTES[n], ai.PACK.attributes[n].unit.value, "EXPERT_ESTIMATE") for n in sorted(names)}
    kind = chosen.scope[0].effect_type.value
    body = build_body([effect("e", _asset(deployment), kind, "operations", stated)], _finding(deployment), pack=ai.PACK_ID)
    built = build(analyst, deployment, body)
    assert built.status_code == 201, built.content
    base = f"/api/assurance/deployments/{deployment.uuid}/economics/scenarios/{built.json()['scenario']['uuid']}/"
    (event,) = built.json()["events"]
    assert event["template"]["template_id"] == template_id and not event["unknown_components"], event

    def post(path, sent):
        answer = analyst.post(base + path, data=json.dumps(sent), content_type="application/json")
        assert answer.status_code == 201, answer.content
        return answer.json()

    frequency = _entry("count", "0.2", "0.5", "1", source_type="EXPERT_ESTIMATE", evidence_ref="SYNTHETIC / ILLUSTRATIVE",
                       distribution={"id": "poisson", "version": 1, "params": {"rate": "0.5"}})
    post("occurrence/", {"events": [{"event_key": event["event_key"], "frequency": frequency}]})
    post("simulate/", {"seed": 7, "policy": policy})
    approve_for_receipt(FinancialScenario.objects.get(uuid=built.json()["scenario"]["uuid"]))
    served = analyst.get(base + "results/")
    report = analyst.get(f"/api/assurance/deployments/{deployment.uuid}/economics/exposure-report/?output=json")
    assert (served.status_code, report.status_code) == (200, 200), (served.content, report.content)
    return event, served.json(), report.json()


@pytest.mark.django_db
@pytest.mark.parametrize("template_id", [t.template_id for t in ai.PACK.templates])
def test_every_template_builds_runs_at_its_own_frequency_and_is_reported(template_id, deployment, people):  # noqa: F811
    event, served, report = run_template(template_id, deployment, people)
    assert served["build"]["pack"] == ai.PACK_ID and ai.DATA_SHOWN in served["limitations"]
    if template_id in BY_HAND:
        assert [Decimal(event["gross_cash"][p]) for p in ("low", "base", "high")] == [Decimal(v) for v in BY_HAND[template_id]]
    (reported,) = report["occurrence"]["events"]
    assert (reported["event_key"], reported["comes"]) == (event["event_key"], "own_frequency")
    assert Decimal(report["measures"][0]["measure"]["amount"]) > 0
