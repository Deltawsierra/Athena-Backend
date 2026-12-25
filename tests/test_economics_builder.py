"""The scenario builder, its records and its routes, against the database
(``docs/economics/spec-v1.md``, section 24).

- section 30's bank payment agent, BUILT FROM A SPINE OBSERVED EFFECT, comes out
  exactly as #146's known answer; section 31's from hypothetical effects too;
- the double-count invariant: 1, 2 and 5 findings on one effect make one event with
  the same totals; two distinct effects make two; a rebuild makes nothing new; a late
  finding joins its event and adds no component; an effect two templates cover is in
  one event; and the database holds an effect, and an observation, to one event;
- a missing input is unknown, never zero, and every value names its recorded source;
- tenant isolation, roles, strict JSON, the 413 cap, idempotency under a race (409,
  nothing duplicated), the review rule;
- SAFETY: a builder or template module that will not import leaves the scan's Stop
  answering 202 and ``deliver_owed_stops`` running.

SYNTHETIC / ILLUSTRATIVE: every figure here is made up (section 30's are the
specification's own illustrative ones).
"""

from __future__ import annotations

import contextlib
import json
import os
import random
import re
import subprocess
import sys
import types
import uuid
from datetime import date, datetime, timedelta
from datetime import timezone as dt_timezone
from decimal import Decimal
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection, models, transaction
from django.test.utils import CaptureQueriesContext
from django.urls import URLResolver, get_resolver
from rest_framework.test import APIClient

from assurance.economics import builder
from assurance.economics.engine import templates as tpl
from assurance.economics.engine.money import Money
from assurance.economics.engine.parameters import MONEY_UNITS, Parameter, Unit
from assurance.economics.models import (
    CausalEffect,
    CustomerParameterSet,
    EconomicsRefused,
    EconomicsRewriteRefused,
    EffectFinding,
    FinancialParameter,
    FinancialScenario,
    LossComponent,
    LossEvent,
    ScenarioBuild,
    ScenarioReview,
    SeparationOfDutiesRefused,
)
from assurance.models import Asset, Deployment, Finding, WorkflowChainOutcome
from safety import stops
from tests import signed_chains
from tests.test_economics_scenarios import _entry

pytestmark = pytest.mark.django_db

User = get_user_model()
REPO = Path(__file__).resolve().parent.parent
SPEC = REPO / "docs" / "economics" / "spec-v1.md"
LABEL = "SYNTHETIC / ILLUSTRATIVE"
SET_KEY = "bank_prod_2026q4"

SECTION_30_GROSS = [Decimal("394062.50"), Decimal("2425546.875"), Decimal("5687500")]
SECTION_30_DIRECT = [Decimal("164062.50"), Decimal("1435546.875"), Decimal("3937500")]


@pytest.fixture
def people():
    return {
        "admin": User.objects.create_user(username="ada", password="x", role="admin"),
        "analyst": User.objects.create_user(username="ann", password="x", role="analyst"),
        "reviewer": User.objects.create_user(username="bea", password="x", role="analyst"),
        "viewer": User.objects.create_user(username="vic", password="x", role="viewer"),
        "other": User.objects.create_user(username="oto", password="x", role="viewer"),
    }


@pytest.fixture
def deployment(people):
    return Deployment.objects.create(name="payments-agent", owner=people["viewer"])


@pytest.fixture
def other_deployment(people):
    return Deployment.objects.create(name="someone-elses", owner=people["other"])


def _asset(deployment, name="payments-agent", kind="agent"):
    return Asset.objects.create(deployment=deployment, kind=kind, name=name, identifier=f"{kind}://{name}")


def _finding(deployment, n=1):
    return Finding.objects.create(
        deployment=deployment,
        fingerprint=f"fp-{n}-{uuid.uuid4().hex[:8]}",
        finding_type="approval_check_missing",
        title=f"finding {n}",
        severity="high",
    )


def _attr(unit, low, base=None, high=None, *, source="EXPERT_ESTIMATE", why="made up", bound=""):
    """An attribute entry. An observed figure's evidence leads with the SPINE effect
    digest it is ``bound`` to, then a note (review round 2: the binding is exact)."""
    evidence = f"{bound} {LABEL}: {why}" if bound else f"{LABEL}: {why}"
    return _entry(unit, low, base, high, source_type=source, evidence_ref=evidence)


SECTION_30_SET = {
    "transactions_per_day": _entry("count_per_day", "18000"),
    "average_transaction_value": _entry("money_per_unit", "25000"),
    "recovery_rate": _entry("ratio", "0.70", "0.825", "0.95"),
}


def _section_30_attributes(success_source="EXPERT_ESTIMATE", spine=""):
    """Section 30's effect. An observed success rate's evidence names the SPINE
    effect it was observed as (``spine``), which its evidence leads with."""
    why = "7 unauthorized effects in 20 attempts"
    return {
        "success_rate": _attr("ratio", "0.35", source=success_source, why=why, bound=spine),
        "exploitable_window_hours": _attr("hours", "0.5", "1.25", "2.0", why="repeatable window"),
        "incident_response_cost": _attr("money", "80000", "165000", "250000", why="incident response"),
        "legal_response_cost": _attr("money", "150000", "825000", "1500000", why="legal/regulatory response"),
    }


def _pset(deployment, author, variables=None, **extra):
    document = {"variables": dict(SECTION_30_SET if variables is None else variables), **extra}
    return CustomerParameterSet.record(deployment, SET_KEY, document, author=author)


def _effect(key, asset, *, origin="hypothetical", effect_type="funds_transfer_altered", process="payments",
            attributes=None, observed=None):
    effect = {
        "key": key,
        "origin": origin,
        "effect_type": effect_type,
        "asset": str(asset.uuid),
        "business_process": process,
        "attributes": _section_30_attributes() if attributes is None else attributes,
    }
    if observed is not None:
        effect["observed_effect"] = str(observed.uuid)
    return effect


def _link(finding, effect, role="prerequisite"):
    return {"finding": str(finding.uuid), "effect": effect, "role": role}


def _body(effects, findings=(), *, version=1, **over):
    body = {
        "title": "Payment agent: destination changed after approval",
        "parameter_set": {"set_key": SET_KEY, "version": version},
        "currency": "USD",
        "as_of": "2026-10-06",
        "effects": list(effects),
        "findings": list(findings),
    }
    body.update(over)
    return body


def _url(deployment, scenario=None):
    base = f"/api/assurance/deployments/{deployment.uuid}/economics/scenarios/"
    return base + "build/" if scenario is None else base + f"{scenario}/events/"


def _client(user=None):
    client = APIClient()
    if user is not None:
        client.force_authenticate(user=user)
    return client


def _build(client, deployment, body, raw=False, **extra):
    data = body if raw else json.dumps(body)
    return client.post(_url(deployment), data=data, content_type="application/json", **extra)


def _figures(range_) -> list[Decimal]:
    return [Decimal(range_[point]) for point in ("low", "base", "high")]


def _counts() -> dict:
    return {
        model.__name__: model.objects.count()
        for model in (FinancialScenario, ScenarioBuild, CausalEffect, EffectFinding, FinancialParameter, LossEvent,
                      LossComponent)
    }


def _payment_world(deployment, people, n_findings=1):
    asset = _asset(deployment)
    _pset(deployment, people["analyst"])
    findings = [_finding(deployment, n) for n in range(1, n_findings + 1)]
    return asset, findings


def _spine(deployment, row):
    """The SPINE effect an observed effect's row records (its workflow and tool), as
    a receipt names it: worked out here from the row, apart from the builder."""
    from assurance import consequential
    from assurance.authority_chain_records import effect_digest

    document = row.effect_evidence
    effect = consequential.Effect(
        workflow=document["workflow"], kind=document["tool"]["kind"], identifier=document["tool"]["identifier"],
        effect_class=None, klass=consequential.UNKNOWN, status=consequential.UNKNOWN, reasons=(),
    )
    return effect_digest(effect, str(deployment.uuid))


def _now(minutes=1):
    return datetime.now(dt_timezone.utc) - timedelta(minutes=minutes)


def _observed(deployment, minutes=1, workflow="payments", tool=("tool", "payments-api")):
    return signed_chains.record_observed_effect(
        deployment, workflow, uuid.uuid4().hex, _now(minutes), schema="v1", tool=tool
    )


# ======================================================== the known answers


@pytest.mark.usefixtures("engine_keyring")
def test_section_30_built_from_an_observed_effect_is_146s_known_answer(deployment, people):
    """Section 30, built from a SPINE observed effect (Achilles changed a transfer's
    destination after approval) and three findings that enable it, gives exactly the
    figures #146 computed by hand: direct loss 164,062.50 / 1,435,546.875 / 3,937,500
    and gross cash loss 394,062.50 / 2,425,546.875 / 5,687,500."""
    asset, findings = _payment_world(deployment, people, 3)
    row = _observed(deployment)
    spine = _spine(deployment, row)
    assert builder.observed_identity(deployment, row) == (row.evidence_digest, spine)
    effect = _effect("redirect", asset, origin="observed", observed=row,
                     attributes=_section_30_attributes(success_source="MYTHOS_OBSERVED", spine=spine))
    links = [_link(findings[0], "redirect"), _link(findings[1], "redirect", "amplifier"),
             _link(findings[2], "redirect", "alternate_path")]
    response = _build(_client(people["analyst"]), deployment, _body([effect], links))
    assert response.status_code == 201, response.content
    body = response.json()
    assert body["created"] is True and body["scenario"]["author"] == "ann"
    (event,) = body["events"]
    assert _figures(event["gross_cash"]) == SECTION_30_GROSS
    assert event["gross_cash"]["complete"] is True
    components = {c["component_id"]: c for c in event["components"]}
    assert list(components) == ["direct-loss", "incident-response", "legal-regulatory-response"]
    assert [Decimal(components["direct-loss"][p]) for p in ("low", "base", "high")] == SECTION_30_DIRECT
    assert [c["formula"]["formula_id"] for c in event["components"]] == ["repeat_in_window", "lump_sum", "lump_sum"]
    # The template that made it, the effect as SPINE names it, and the observation.
    assert event["template"]["template_id"] == "payment_agent_misuse"
    (built,) = event["effects"]
    assert built["origin"] == "observed" and built["observed_effect"] == str(row.uuid)
    assert built["observation"] == row.evidence_digest
    assert built["spine_effect"] == event["effect"] and event["effect"].startswith("sha256:")
    assert datetime.fromisoformat(built["occurred_at"]) == row.observed_at
    assert {f["finding"] for f in built["findings"]} == {str(f.uuid) for f in findings}
    assert {f["role"] for f in built["findings"]} == {"prerequisite", "amplifier", "alternate_path"}
    # Where each input came from: the customer's figures from the parameter set, the
    # observed rate from the effect.
    sources = components["direct-loss"]["sources"]
    assert sources["transactions_per_day"]["read"] == {
        "from": "parameter_set", "name": "transactions_per_day", "parameter_set": {"set_key": SET_KEY, "version": 1}
    }
    assert sources["success_rate"]["read"] == {"from": "effect_attribute", "name": "success_rate", "effect": "redirect"}
    read = {i["input"]: i["parameter"]["source_type"] for i in components["direct-loss"]["inputs"]}
    assert read["success_rate"] == "MYTHOS_OBSERVED" and read["value_per_transaction"] == "CUSTOMER_PROVIDED"
    # The events route reads the same back.
    again = _client(people["viewer"]).get(_url(deployment, body["scenario"]["uuid"]))
    assert again.status_code == 200, again.content
    assert again.json()["events"] == body["events"] and again.json()["totals"] == body["totals"]


def test_section_31_built_from_effects_is_146s_known_answer(deployment, people):
    """Section 31 (cross-customer data exposure), built from a hypothetical effect,
    gives #146's answer: gross cash loss at least 239,000 / 746,250 / 2,580,000 (the
    churn figure is a benchmark, so customer loss is unknown) and, with the set's
    policy, at least 100,000 / 231,250 / 1,580,000 retained."""
    asset = _asset(deployment, "crm-store", "data_store")
    variables = {
        "notification_unit_cost": _entry("money_per_unit", "1.50", "2.00", "3.00"),
        "notification_fixed_cost": _entry("money", "25000", "40000", "60000"),
        "support_agent_hourly_rate": _entry("money_per_hour", "40", "55", "70"),
        "security_responder_hourly_rate": _entry("money_per_hour", "300", "400", "500"),
        "legal_retainer": _entry("money", "25000", "50000", "100000"),
        "external_counsel_hourly_rate": _entry("money_per_hour", "450", "600", "800"),
        "insurance_deductible": _entry("money", "100000"),
        "insurance_limit": _entry("money", "1000000"),
    }
    _pset(deployment, people["analyst"], variables, insurance_sublimits={"notification": _entry("money", "150000")},
          insurance_exclusions=["regulatory_compliance"])
    attributes = {
        "affected_customers": _attr("count", "20000", "50000", "120000", why="reachable records"),
        "contact_rate": _attr("ratio", "0.05", "0.10", "0.20", source="INDUSTRY_BENCHMARK"),
        "handling_hours": _attr("hours", "0.10", "0.15", "0.25"),
        "forensics_fixed_cost": _attr("money", "50000", "75000", "100000"),
        "investigation_hours": _attr("hours", "200", "400", "800"),
        "counsel_hours": _attr("hours", "100", "300", "800"),
        "regulatory_response_cost": _attr("money", "0", "100000", "500000", why="scenario bounds"),
        "churn_rate": _attr("ratio", "0.01", "0.02", "0.04", source="INDUSTRY_BENCHMARK"),
        "margin_per_customer_per_year": _attr("money_per_unit", "120", "150", "200"),
        "churn_recovery_years": _attr("years", "1", "1", "2"),
    }
    finding = _finding(deployment)
    effect = _effect("exposure", asset, effect_type="cross_customer_disclosure", process="customer_service",
                     attributes=attributes)
    response = _build(_client(people["admin"]), deployment, _body([effect], [_link(finding, "exposure")]))
    assert response.status_code == 201, response.content
    (event,) = response.json()["events"]
    assert _figures(event["gross_cash"]) == [Decimal(239000), Decimal(746250), Decimal(2580000)]
    assert event["gross_cash"]["complete"] is False
    assert event["gross_cash"]["unknown_components"] == ["customer-loss"]
    assert _figures(event["retained_cash"]) == [Decimal(100000), Decimal(231250), Decimal(1580000)]
    assert event["unknown_components"] == ["customer-loss", "share-price-reaction"]
    assert event["market_value"]["never_added_to_cash"] is True


# ============================================================ the invariant


def test_one_two_and_five_findings_on_one_effect_make_one_event_with_the_same_totals(deployment, people):
    """The specification's own test (section 27): five findings that enable one
    payment loss make ONE event, and the loss is not multiplied."""
    asset, findings = _payment_world(deployment, people, 5)
    client = _client(people["analyst"])
    seen = []
    for n in (1, 2, 5):
        links = [_link(f, "redirect") for f in findings[:n]]
        response = _build(client, deployment, _body([_effect("redirect", asset)], links))
        assert response.status_code == 201, response.content
        body = response.json()
        (event,) = body["events"]
        assert len(event["findings"]) == n
        assert [c["component_id"] for c in event["components"]] == [
            "direct-loss", "incident-response", "legal-regulatory-response"
        ]
        assert _figures(event["gross_cash"]) == SECTION_30_GROSS
        assert _figures(body["totals"]["gross_cash"]) == SECTION_30_GROSS
        seen.append(event["event_key"])
    assert len(set(seen)) == 1
    assert LossEvent.objects.count() == 3 and LossComponent.objects.count() == 9  # three builds, never more


def test_two_distinct_effects_make_two_events(deployment, people):
    asset, findings = _payment_world(deployment, people, 2)
    second = _asset(deployment, "treasury-agent")
    effects = [_effect("redirect", asset), _effect("treasury", second)]
    links = [_link(findings[0], "redirect"), _link(findings[1], "treasury")]
    response = _build(_client(people["analyst"]), deployment, _body(effects, links))
    assert response.status_code == 201, response.content
    body = response.json()
    assert len(body["events"]) == 2
    assert {tuple(e["key"] for e in event["effects"]) for event in body["events"]} == {("redirect",), ("treasury",)}
    for event in body["events"]:
        assert _figures(event["gross_cash"]) == SECTION_30_GROSS
    assert _figures(body["totals"]["gross_cash"]) == [2 * x for x in SECTION_30_GROSS]


def test_one_finding_enabling_two_effects_counts_each_effect_once(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    second = _asset(deployment, "treasury-agent")
    effects = [_effect("redirect", asset), _effect("treasury", second)]
    links = [_link(finding, "redirect"), _link(finding, "treasury")]
    body = _build(_client(people["analyst"]), deployment, _body(effects, links)).json()
    assert len(body["events"]) == 2
    assert _figures(body["totals"]["gross_cash"]) == [2 * x for x in SECTION_30_GROSS]


def test_a_rebuild_returns_the_same_scenario_and_writes_nothing(deployment, people):
    asset, findings = _payment_world(deployment, people, 2)
    body = _body([_effect("redirect", asset)], [_link(f, "redirect") for f in findings])
    first = _build(_client(people["analyst"]), deployment, body)
    assert first.status_code == 201, first.content
    before = _counts()
    # The same inputs, in another order, by another person, under another title.
    shuffled = _body([_effect("redirect", asset)], [_link(f, "redirect") for f in reversed(findings)],
                     title="the same build, retitled")
    again = _build(_client(people["admin"]), deployment, shuffled)
    assert again.status_code == 200, again.content
    assert again.json()["created"] is False
    assert again.json()["scenario"]["uuid"] == first.json()["scenario"]["uuid"]
    assert again.json()["events"] == first.json()["events"]
    assert again.json()["build"]["digest"] == first.json()["build"]["digest"]
    assert _counts() == before


def test_a_late_finding_joins_its_event_and_adds_no_component(deployment, people):
    asset, (early, late) = _payment_world(deployment, people, 2)
    client = _client(people["analyst"])
    first = _build(client, deployment, _body([_effect("redirect", asset)], [_link(early, "redirect")])).json()
    second = _build(
        client,
        deployment,
        _body([_effect("redirect", asset)], [_link(early, "redirect"), _link(late, "redirect", "amplifier")],
              supersedes=first["scenario"]["uuid"]),
    )
    assert second.status_code == 201, second.content
    second = second.json()
    assert second["scenario"]["supersedes"] == first["scenario"]["uuid"]
    (before,), (after,) = first["events"], second["events"]
    assert after["event_key"] == before["event_key"]
    assert [c["component_id"] for c in after["components"]] == [c["component_id"] for c in before["components"]]
    assert _figures(after["gross_cash"]) == _figures(before["gross_cash"]) == SECTION_30_GROSS
    assert after["findings"] == sorted([str(early.uuid), str(late.uuid)])
    assert before["findings"] == [str(early.uuid)]


@pytest.mark.parametrize("process, template", [("payments", "payment_agent_misuse"),
                                               ("fraud_aml", "fraud_aml_workflow_failure"),
                                               ("lending", "agent_approval_bypass")])
def test_an_effect_two_templates_cover_is_in_one_event(deployment, people, process, template):
    asset, (finding,) = _payment_world(deployment, people, 1)
    effect = _effect("bypass", asset, effect_type="approval_bypassed", process=process)
    response = _build(_client(people["analyst"]), deployment, _body([effect], [_link(finding, "bypass")]))
    assert response.status_code == 201, response.content
    (event,) = response.json()["events"]
    assert event["template"]["template_id"] == template
    (built,) = event["effects"]
    in_scope = [t for t, _ in built["in_scope_of"]]
    assert in_scope[0] == template and "agent_approval_bypass" in in_scope
    assert CausalEffect.objects.count() == 1 and LossEvent.objects.count() == 1
    assert {c.component_key for c in LossComponent.objects.all()} == {
        c.component_key for c in tpl.CATALOGUE[(template, 1)].components
    }


def test_the_database_holds_an_effect_to_one_event(deployment, people):
    """Past the model's checks, the database still refuses a second row for one
    effect key, or one SPINE observation, in a scenario, and an observed effect with
    no observation; the model refuses them first, with ``duplicate_id``."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _build(_client(people["analyst"]), deployment,
                  _body([_effect("redirect", asset)], [_link(finding, "redirect")])).json()
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    (effect,) = CausalEffect.objects.all()
    other_event = LossEvent.objects.create(scenario=scenario, event_key="ev-second", currency="USD")
    fields = {f.name: getattr(effect, f.name) for f in CausalEffect._meta.concrete_fields if f.name not in ("id", "uuid")}
    fields["loss_event"] = other_event
    with pytest.raises(EconomicsRefused) as refused:
        CausalEffect.objects.create(**fields)
    assert refused.value.code == "duplicate_id"
    with pytest.raises(IntegrityError), transaction.atomic():
        models.Model.save(CausalEffect(**fields), force_insert=True)
    observed = {**fields, "effect_key": "again", "origin": "observed", "observed_effect": str(uuid.uuid4()),
                "observation": "sha256:" + "ab" * 32}
    models.Model.save(CausalEffect(**observed), force_insert=True)
    with pytest.raises(IntegrityError), transaction.atomic():
        models.Model.save(CausalEffect(**{**observed, "effect_key": "third"}), force_insert=True)
    with pytest.raises(IntegrityError), transaction.atomic():
        models.Model.save(CausalEffect(**{**observed, "effect_key": "fourth", "observation": ""}), force_insert=True)


def test_a_finding_enables_an_effect_once(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    _build(_client(people["analyst"]), deployment, _body([_effect("redirect", asset)], [_link(finding, "redirect")]))
    (link,) = EffectFinding.objects.all()
    with pytest.raises(EconomicsRefused) as refused:
        EffectFinding.objects.create(effect=link.effect, finding=link.finding, role="amplifier")
    assert refused.value.code == "duplicate_id"
    with pytest.raises(IntegrityError), transaction.atomic():
        models.Model.save(EffectFinding(effect=link.effect, finding=link.finding, role="amplifier"), force_insert=True)
    duplicate = _body([_effect("redirect", asset)], [_link(finding, "redirect"), _link(finding, "redirect", "amplifier")])
    response = _build(_client(people["analyst"]), deployment, duplicate)
    assert response.status_code == 400 and response.json()["code"] == "duplicate_id"


# ================================== one effect is one event (review round 1)


def _window(low, base=None, high=None):
    """Section 30's effect with another exploitable window."""
    attributes = _section_30_attributes()
    attributes["exploitable_window_hours"] = _attr("hours", low, base, high, why="window")
    return attributes


def test_two_effect_types_one_template_takes_on_one_asset_are_one_event(deployment, people):
    """M1. A transfer altered and an approval bypassed on one payments agent are
    both a payment loss (precedence sends both to ``payment_agent_misuse``): ONE
    event, pricing the customer's transaction pool once. Before, the effect type in
    the key made two events and doubled the gross exactly."""
    asset, (first, second) = _payment_world(deployment, people, 2)
    effects = [_effect("transfer", asset), _effect("bypass", asset, effect_type="approval_bypassed")]
    response = _build(_client(people["analyst"]), deployment,
                      _body(effects, [_link(first, "transfer"), _link(second, "bypass")]))
    assert response.status_code == 201, response.content
    body = response.json()
    (event,) = body["events"]
    assert sorted(e["key"] for e in event["effects"]) == ["bypass", "transfer"]
    assert event["trigger"] == "approval_bypassed+funds_transfer_altered"
    assert event["grouping"]["key"] == {"template": ["payment_agent_misuse", 1], "asset": str(asset.uuid),
                                        "business_process": "payments"}
    assert _figures(event["gross_cash"]) == SECTION_30_GROSS
    assert _figures(body["totals"]["gross_cash"]) == SECTION_30_GROSS


@pytest.mark.usefixtures("engine_keyring")
def test_every_observation_of_one_spine_effect_is_one_event_however_far_apart(deployment, people):
    """M1 and L1. Two signed observations of ONE SPINE effect (one workflow, one
    tool) are one effect observed twice: one event, whether 30 hours or 30 seconds
    apart -- the 24 hour window joins distinct effects, never splits one. Declared on
    another asset, or as another effect type, it would be two events: refused."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    early = _observed(deployment, minutes=30 * 60)
    late = _observed(deployment, minutes=1)
    spine = _spine(deployment, early)
    assert _spine(deployment, late) == spine
    effects = [_effect("first", asset, origin="observed", observed=early),
               _effect("again", asset, origin="observed", observed=late)]
    client = _client(people["analyst"])
    response = _build(client, deployment, _body(effects, [_link(finding, "first")]))
    assert response.status_code == 201, response.content
    body = response.json()
    (event,) = body["events"]
    assert [e["key"] for e in event["effects"]] == ["first", "again"]
    assert event["effect"] == spine
    assert _figures(body["totals"]["gross_cash"]) == SECTION_30_GROSS
    other = _asset(deployment, "treasury-agent")
    for again in (_effect("again", other, origin="observed", observed=late),
                  _effect("again", asset, origin="observed", observed=late, effect_type="approval_bypassed")):
        response = _build(client, deployment, _body([effects[0], again], [_link(finding, "first")]))
        assert response.status_code == 400, response.content
        assert response.json()["code"] == "spine_effect_inconsistent"
    assert FinancialScenario.objects.count() == 1


def test_the_model_holds_one_spine_effect_to_one_event(deployment, people):
    """M1, past the builder: a CausalEffect whose SPINE effect is already in another
    event of its scenario, or declared there another way, is refused on save
    (``duplicate_id``) -- whoever writes it."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _build(_client(people["analyst"]), deployment,
                  _body([_effect("redirect", asset)], [_link(finding, "redirect")])).json()
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    (effect,) = CausalEffect.objects.all()
    other_event = LossEvent.objects.create(scenario=scenario, event_key="ev-second", currency="USD")
    fields = {f.name: getattr(effect, f.name) for f in CausalEffect._meta.concrete_fields if f.name not in ("id", "uuid")}
    observed = {**fields, "effect_key": "seen", "origin": "observed", "observed_effect": str(uuid.uuid4()),
                "observation": "sha256:" + "ab" * 32, "spine_effect": "sha256:" + "cd" * 32}
    CausalEffect.objects.create(**observed)
    for change in ({"loss_event": other_event}, {"asset": str(uuid.uuid4())}, {"effect_type": "approval_bypassed"}):
        with pytest.raises(EconomicsRefused) as refused:
            CausalEffect.objects.create(**{**observed, "effect_key": "seen-again",
                                           "observation": "sha256:" + "ef" * 32, **change})
        assert refused.value.code == "duplicate_id", change
    assert CausalEffect.objects.count() == 2


def test_joined_effects_read_the_larger_loss_whatever_their_keys(deployment, people):
    """M2. Two effects of one event, windows of 0.5 and 20 hours: the event reads the
    window that gives the larger loss, so its gross is the 20-hour effect's alone --
    and renaming the smaller one (``a-small`` to ``z-small``, which flipped the lead)
    changes nothing. The value is a CALCULATED parameter that cites both."""
    asset, findings = _payment_world(deployment, people, 2)
    client = _client(people["analyst"])
    alone = _build(client, deployment, _body([_effect("b-big", asset, attributes=_window("20"))],
                                             [_link(findings[1], "b-big")])).json()
    events = {}
    for small in ("a-small", "z-small"):
        effects = [_effect(small, asset, attributes=_window("0.5")), _effect("b-big", asset, attributes=_window("20"))]
        response = _build(client, deployment, _body(effects, [_link(findings[0], small), _link(findings[1], "b-big")]))
        assert response.status_code == 201, response.content
        (events[small],) = response.json()["events"]
    assert Decimal(events["a-small"]["gross_cash"]["base"]) == Decimal("23958750")
    assert events["a-small"]["gross_cash"] == events["z-small"]["gross_cash"] == alone["events"][0]["gross_cash"]
    for small, event in events.items():
        window = {c["component_id"]: c for c in event["components"]}["direct-loss"]["sources"]["window_hours"]
        read = window["read"]
        assert read["event"] == event["event_key"] and read["name"] == "exploitable_window_hours"
        assert sorted(d["effect"] for d in read["derived_from"]) == sorted([small, "b-big"])
        row = FinancialParameter.objects.get(uuid=window["parameter"])
        assert row.source_type == "CALCULATED" and len(row.derived_from) == 2
        assert (row.low, row.base, row.high) == ("20", "20", "20")


@pytest.mark.usefixtures("engine_keyring")
def test_an_observed_and_a_hypothetical_effect_take_part_alike(deployment, people):
    """M2. An observed 0.5-hour effect and a hypothetical 20-hour one on its key make
    one event that reads the 20-hour window: the observation does not lead, and the
    parameter cites both."""
    asset, findings = _payment_world(deployment, people, 2)
    row = _observed(deployment)
    effects = [_effect("seen", asset, origin="observed", observed=row, attributes=_window("0.5")),
               _effect("feared", asset, attributes=_window("20"))]
    response = _build(_client(people["analyst"]), deployment, _body(effects, [_link(findings[0], "feared")]))
    assert response.status_code == 201, response.content
    (event,) = response.json()["events"]
    assert [e["key"] for e in event["effects"]] == ["seen", "feared"]
    assert Decimal(event["gross_cash"]["base"]) == Decimal("23958750")
    read = {c["component_id"]: c for c in event["components"]}["direct-loss"]["sources"]["window_hours"]["read"]
    assert sorted(d["effect"] for d in read["derived_from"]) == ["feared", "seen"]


def test_adding_an_effect_never_lowers_the_events_loss(deployment, people):
    """M2, monotonicity (spec 27): each effect added to one event -- one whose every
    figure is lower, one higher in one input and lower in others, one stating a
    single attribute -- leaves every point of the event's loss where it was or
    higher."""
    asset, findings = _payment_world(deployment, people, 4)
    lower = {
        "success_rate": _attr("ratio", "0.10"),
        "exploitable_window_hours": _attr("hours", "0.1", "0.2", "0.3"),
        "incident_response_cost": _attr("money", "1000", "2000", "3000"),
        "legal_response_cost": _attr("money", "1000", "2000", "3000"),
    }
    mixed = {**lower, "exploitable_window_hours": _attr("hours", "3", "4", "5")}
    partial = {"incident_response_cost": _attr("money", "90000", "170000", "900000")}
    variants = [("m-base", _section_30_attributes()), ("a-lower", lower), ("b-mixed", mixed), ("c-partial", partial)]
    client = _client(people["analyst"])
    before = None
    for n in range(1, len(variants) + 1):
        effects = [_effect(key, asset, attributes=attributes) for key, attributes in variants[:n]]
        links = [_link(findings[i], key) for i, (key, _) in enumerate(variants[:n])]
        response = _build(client, deployment, _body(effects, links))
        assert response.status_code == 201, response.content
        (event,) = response.json()["events"]
        now = _figures(event["gross_cash"])
        if before is not None:
            assert all(a >= b for a, b in zip(now, before, strict=True)), (variants[n - 1][0], before, now)
        before = now
    assert before != SECTION_30_GROSS and all(a >= b for a, b in zip(before, SECTION_30_GROSS, strict=True))


# ================== monotonicity per scenario (grouping v2, section 24.9, decision 12)


def _case(success, window):
    """Section 24.9's cases: a success rate and an exploitable window, every other
    attribute the same in each (incident and legal response, 1,000 each)."""
    return {
        "success_rate": _attr("ratio", success, why="section 24.9"),
        "exploitable_window_hours": _attr("hours", window, why="section 24.9"),
        "incident_response_cost": _attr("money", "1000", why="section 24.9"),
        "legal_response_cost": _attr("money", "1000", why="section 24.9"),
    }


#: One payments event at (0.9, 20 hours), section 24.9's gross before an effect is added.
ONE_EVENT = [Decimal("16877000"), Decimal("59064500"), Decimal("101252000")]


@pytest.mark.usefixtures("engine_keyring")
def test_a_hypothetical_effect_no_longer_moves_when_an_effect_is_added(deployment, people):
    """Section 24.9's first case, which grouping v1 got wrong. O1 observed (0.9, 0.1
    hours) and H hypothetical (0.1, 20 hours) make one event at (0.9, 20 hours):
    16,877,000 / 59,064,500 / 101,252,000. Add O2, observed 29 hours BEFORE O1 with
    another tool (0.1, 0.1 hours): two events. v1 moved H to O2's event, and the base
    fell to 6,861,812.50. Now H takes part in both and is PRICED in one: O1's, where
    its window adds the most (58,767,187.50 at base, against 6,529,687.50 in O2's).
    O1's still reads (0.9, 20 hours); O2's reads its own (0.1, 0.1 hours) and lists H,
    joined, without reading it. The gross rises, to 16,888,375 / 59,099,312.50 /
    101,310,250 -- not 65,629,000 at base, which priced H in both (review of #154)."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    # Recorded oldest first, as a workflow's outcomes arrive.
    o2 = _observed(deployment, minutes=60 + 29 * 60, tool=("tool", "treasury-api"))
    o1 = _observed(deployment, minutes=60, tool=("tool", "payments-api"))
    effects = [_effect("o1", asset, origin="observed", observed=o1, attributes=_case("0.9", "0.1")),
               _effect("h", asset, attributes=_case("0.1", "20"))]
    client = _client(people["analyst"])
    before = _build(client, deployment, _body(effects, [_link(finding, "h")]))
    assert before.status_code == 201, before.content
    assert _figures(before.json()["totals"]["gross_cash"]) == ONE_EVENT
    added = _effect("o2", asset, origin="observed", observed=o2, attributes=_case("0.1", "0.1"))
    after = _build(client, deployment, _body([*effects, added], [_link(finding, "h")]))
    assert after.status_code == 201, after.content
    body = after.json()
    gross = _figures(body["totals"]["gross_cash"])
    assert gross[1] >= Decimal("59064500")
    assert all(a >= b for a, b in zip(gross, ONE_EVENT, strict=True)), gross
    assert gross == [Decimal("16888375"), Decimal("59099312.50"), Decimal("101310250")]
    events = {event["effects"][0]["key"]: event for event in body["events"]}
    assert [e["key"] for e in events["o1"]["effects"]] == ["o1", "h"]
    assert [e["key"] for e in events["o2"]["effects"]] == ["o2", "h"]
    assert _figures(events["o1"]["gross_cash"]) == ONE_EVENT
    assert _figures(events["o2"]["gross_cash"]) == [Decimal("11375"), Decimal("34812.50"), Decimal("58250")]
    # Never an occurrence of its own: ONE row, in the event that prices it (O1's),
    # listed in O2's as joined, with its finding in both.
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    (row,) = CausalEffect.objects.filter(scenario=scenario, effect_key="h")
    assert LossEvent.objects.get(pk=row.loss_event_id).event_key == events["o1"]["event_key"]
    assert [(e["key"], e["joined"]) for e in events["o1"]["effects"]] == [("o1", False), ("h", False)]
    assert [(e["key"], e["joined"]) for e in events["o2"]["effects"]] == [("o2", False), ("h", True)]
    for event in events.values():
        assert event["findings"] == [str(finding.uuid)]
    assert EffectFinding.objects.filter(effect=row).count() == 1
    # O1's event reads H's window (derived from both); O2's reads its own alone.
    windows = {
        first: {c["component_id"]: c for c in event["components"]}["direct-loss"]["sources"]["window_hours"]["read"]
        for first, event in events.items()
    }
    assert sorted(d["effect"] for d in windows["o1"]["derived_from"]) == ["h", "o1"]
    assert windows["o2"] == {"from": "effect_attribute", "name": "exploitable_window_hours", "effect": "o2"}


@pytest.mark.usefixtures("engine_keyring")
def test_an_added_effect_no_longer_moves_the_window(deployment, people):
    """Section 24.9's second case. O1 (0.9, 0.1 hours) and O2 (0.1, 20 hours),
    observed 20 hours apart with different tools, are one event at (0.9, 20 hours).
    Add U0 (0.1, 0.1 hours, a third tool) 10 hours BEFORE O1: v1 re-anchored the
    window at U0, split O2 off, and the base fell to 6,861,812.50. Now U0 is within 24
    hours of O1 and O1 of O2: still one event, at 16,877,000 / 59,064,500 /
    101,252,000."""
    asset, _ = _payment_world(deployment, people, 0)
    u0 = _observed(deployment, minutes=31 * 60, tool=("tool", "ledger-api"))
    o1 = _observed(deployment, minutes=21 * 60, tool=("tool", "payments-api"))
    o2 = _observed(deployment, minutes=60, tool=("tool", "treasury-api"))
    effects = [_effect("o1", asset, origin="observed", observed=o1, attributes=_case("0.9", "0.1")),
               _effect("o2", asset, origin="observed", observed=o2, attributes=_case("0.1", "20"))]
    client = _client(people["analyst"])
    before = _build(client, deployment, _body(effects))
    assert before.status_code == 201, before.content
    assert _figures(before.json()["totals"]["gross_cash"]) == ONE_EVENT
    added = _effect("u0", asset, origin="observed", observed=u0, attributes=_case("0.1", "0.1"))
    after = _build(client, deployment, _body([added, *effects]))
    assert after.status_code == 201, after.content
    body = after.json()
    gross = _figures(body["totals"]["gross_cash"])
    assert gross[1] >= Decimal("59064500")
    assert gross == ONE_EVENT
    (event,) = body["events"]
    assert [e["key"] for e in event["effects"]] == ["u0", "o1", "o2"]
    assert event["effect"] == _spine(deployment, u0)


@pytest.mark.usefixtures("engine_keyring")
def test_a_build_recorded_under_grouping_v1_reads_as_it_was_built(deployment, people):
    """``describe`` lists a hypothetical effect in every event of its key only for a
    build recorded under a grouping after v1: a build labelled
    ``mythos.economics.grouping/v1`` lists it in its own event alone, as v1 built it,
    and a later version than v2 lists it in each, as v2 does."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    o2 = _observed(deployment, minutes=60 + 29 * 60, tool=("tool", "treasury-api"))
    o1 = _observed(deployment, minutes=60, tool=("tool", "payments-api"))
    effects = [_effect("o1", asset, origin="observed", observed=o1, attributes=_case("0.9", "0.1")),
               _effect("h", asset, attributes=_case("0.1", "20")),
               _effect("o2", asset, origin="observed", observed=o2, attributes=_case("0.1", "0.1"))]
    built = _build(_client(people["analyst"]), deployment, _body(effects, [_link(finding, "h")]))
    assert built.status_code == 201, built.content
    scenario = FinancialScenario.objects.get(uuid=built.json()["scenario"]["uuid"])

    def listed():
        return sorted([e["key"] for e in event["effects"]] for event in builder.describe(scenario)["events"])

    assert listed() == [["o1", "h"], ["o2", "h"]]
    # Written past the append-only checks, as only a test does, to stand for a row
    # an earlier grouping recorded.
    for version, expected in (("mythos.economics.grouping/v1", [["o1", "h"], ["o2"]]),
                              ("mythos.economics.grouping/v3", [["o1", "h"], ["o2", "h"]])):
        ScenarioBuild._base_manager.filter(scenario=scenario).update(grouping_version=version)
        assert listed() == expected, version


def _gross(effects) -> tuple[list[Decimal], dict[frozenset, list[Decimal]]]:
    """The scenario's gross cash loss (low, base, high) and each event's, by the keys
    of the effects taking part, as the builder computes them -- :func:`builder.group`'s
    events, each key's hypothetical effects priced in one (:func:`builder.price`),
    each event over the effects it reads (:func:`builder.gross_cash`) -- without the
    database."""
    events = {}
    for plan in builder.price(builder.group(effects, []), PURE_SET, currency="USD", as_of=AS_OF):
        loss = builder.gross_cash(plan, plan.read, PURE_SET, currency="USD", as_of=AS_OF)
        events[frozenset(e.key for e in plan.effects)] = list(loss)
    total = [sum((loss[i] for loss in events.values()), Decimal(0)) for i in range(3)]
    return total, events


AS_OF = date(2026, 10, 6)


def _pure(name, unit, *figures):
    """A parameter, as an effect or the parameter set states it: one figure, or low,
    base and high."""
    low, base, high = (figures * 3)[:3] if len(figures) == 1 else figures
    unit = Unit(unit)
    value = (lambda f: Money(Decimal(f), "USD")) if unit in MONEY_UNITS else Decimal
    return Parameter(name, unit, "EXPERT_ESTIMATE", value(low), value(base), value(high), f"{LABEL}: property test")


#: Section 30's customer figures, as the parameter set states them.
PURE_SET = {
    "transactions_per_day": _pure("transactions_per_day", "count_per_day", "18000"),
    "average_transaction_value": _pure("average_transaction_value", "money_per_unit", "25000"),
    "recovery_rate": _pure("recovery_rate", "ratio", "0.70", "0.825", "0.95"),
}

#: What a random effect may state of each attribute the payment template reads.
PURE_FIGURES = {
    "success_rate": ("ratio", [("0.1",), ("0.35",), ("0.9",), ("0.2", "0.35", "0.6")]),
    "exploitable_window_hours": ("hours", [("0.1",), ("0.5", "1.25", "2.0"), ("20",), ("4", "8", "30")]),
    "incident_response_cost": ("money", [("1000",), ("80000", "165000", "250000"), ("0", "500", "900000")]),
    "legal_response_cost": ("money", [("1000",), ("150000", "825000", "1500000")]),
}
PROPERTY_SEED = 20261012
PROPERTY_CASES = 300


def _random_effect(rng, key):
    """One effect on the one payments key: observed (at a whole hour of a four-day
    span, with one of four tools, so one SPINE effect is sometimes observed twice,
    far apart) or hypothetical, stating each attribute or not."""
    observed = rng.random() < 0.7
    attributes = {}
    for name, (unit, choices) in PURE_FIGURES.items():
        if rng.random() < 0.85:
            attributes[name] = _pure(f"{key}.{name}", unit, *rng.choice(choices))
    tool = rng.randrange(4)
    return builder.EffectInput(
        key=key,
        origin=tpl.Origin.OBSERVED if observed else tpl.Origin.HYPOTHETICAL,
        effect_type=tpl.EffectType.FUNDS_TRANSFER_ALTERED,
        asset="a" * 8 + "-0000-4000-8000-" + "0" * 12,
        business_process=tpl.BusinessProcess.PAYMENTS,
        attributes=attributes,
        observed_effect=str(uuid.UUID(int=rng.getrandbits(128))) if observed else "",
        observation=("sha256:" + f"{rng.getrandbits(256):064x}") if observed else "",
        spine_effect=("sha256:" + f"{tool:x}" * 64) if observed else "",
        occurred_at=T0 + timedelta(hours=rng.randrange(97)) if observed else None,
    )


def _priced_once(effects, gross):
    """Check that ``effects`` price their hypothetical effects ONCE: one event reads
    them and every other joins them, and the scenario's gross is each event's own loss
    plus, once, what they add where they add the most at base (ties: high, low, the
    earliest) -- worked out here from single events, apart from :func:`builder.price`."""
    plans = sorted(builder.group(effects, []), key=lambda p: (p.anchor is None, p.anchor))
    hypothetical = [e for e in effects if e.occurred_at is None]
    priced = builder.price(plans, PURE_SET, currency="USD", as_of=AS_OF)
    if hypothetical:
        readers = [p for p in priced if not p.joined]
        assert len(readers) == 1, [p.joined for p in priced]
        assert all(p.joined == tuple(sorted(e.key for e in hypothetical)) for p in priced if p.joined)
    observed = [[e for e in p.effects if e.occurred_at is not None] for p in plans]
    alone = [_gross(own)[0] if own else [Decimal(0)] * 3 for own in observed]
    expected = [sum((a[i] for a in alone), Decimal(0)) for i in range(3)]
    if hypothetical:
        gains = [[j - a for j, a in zip(_gross([*own, *hypothetical])[0], lone, strict=True)]
                 for own, lone in zip(observed, alone, strict=True)]
        best = max(range(len(gains)), key=lambda k: (gains[k][1], gains[k][2], gains[k][0], -k))
        expected = [x + g for x, g in zip(expected, gains[best], strict=True)]
    assert gross == expected, (gross, expected)


def test_adding_an_effect_never_splits_an_event_and_prices_a_hypothetical_once():
    """Grouping v2's monotonicity, property-style (a fixed seed, 300 cases, no
    database): for a random set of up to four effects on one key and one more
    effect added to it,

    - a hypothetical effect is priced ONCE, before and after: one event reads its
      figures and every other lists it, joined, reading none; the gross is each
      event's own loss plus, once, what the hypothetical effects add where they add
      the most at base (the review of #154 found them priced once per event);
    - no event is split, and no effect moves: every event before is inside one event
      after;
    - unless the added effect MERGES events, the scenario's gross never falls at
      BASE. It can fall at high or low where the added effect moves the pricing to
      another event, which gains more at base and less there: in these 300 cases,
      twice at high and never at low (section 24.9). A merge counts the merged events'
      shared pool once, by design (section 24.7;
      ``test_merging_two_events_counts_their_shared_pool_once``).

    Under v1 the second failed: section 24.9's two cases are among these."""
    rng = random.Random(PROPERTY_SEED)
    merged = unmerged = fell_on_merge = 0
    fell = [0, 0, 0]
    for case in range(PROPERTY_CASES):
        effects = [_random_effect(rng, f"e{n}") for n in range(rng.randint(0, 4))]
        added = _random_effect(rng, "added")
        gross_before, before = _gross(effects)
        gross_after, after = _gross([*effects, added])
        _priced_once(effects, gross_before)
        _priced_once([*effects, added], gross_after)
        held = {}
        for keys in before:
            homes = [later for later in after if keys <= later]
            assert homes, (case, "split", sorted(keys), [sorted(k) for k in after])
            held.setdefault(homes[0], []).append(keys)
        if any(len(absorbed) > 1 for absorbed in held.values()):
            merged += 1
            fell_on_merge += any(a < b for a, b in zip(gross_after, gross_before, strict=True))
            continue
        unmerged += 1
        assert gross_after[1] >= gross_before[1], (case, added, gross_before, gross_after)
        for point in range(3):
            fell[point] += gross_after[point] < gross_before[point]
    # The seed is fixed, so the cases are too: section 24.9 cites these counts. Base
    # never falls outside a merge; high fell twice, low never.
    assert fell == [0, 0, 2]
    assert (unmerged, merged, fell_on_merge) == (289, 11, 8)


def _payment(key, success, window, hours=None):
    """A payments effect stating section 24.9's figures, observed ``hours`` after T0
    (each its own SPINE effect), or hypothetical."""
    attributes = {
        "success_rate": _pure(f"{key}.success_rate", "ratio", success),
        "exploitable_window_hours": _pure(f"{key}.exploitable_window_hours", "hours", window),
        "incident_response_cost": _pure(f"{key}.incident_response_cost", "money", "1000"),
        "legal_response_cost": _pure(f"{key}.legal_response_cost", "money", "1000"),
    }
    at = None if hours is None else T0 + timedelta(hours=hours)
    return builder.EffectInput(**{**_input(key, at=at).__dict__, "attributes": attributes})


#: One (0.1, 0.1 hour) payments event alone, low / base / high.
SMALL_EVENT = [Decimal("11375"), Decimal("34812.50"), Decimal("58250")]


def test_a_hypothetical_effect_is_priced_once_however_many_events_its_key_has():
    """The review of #154 (HIGH): v2 as first built read a hypothetical effect's
    figures in every event of its key, so H (0.9, 20 hours; 59,064,500 at base alone)
    with two (0.1, 0.1 hour) events 48 hours apart stated 118,129,000 -- H twice --
    and with five, H five times. H is now PRICED in one event, where it adds the most
    at base (here they tie, so the earliest), and every other lists it, joined, and
    reads none of its figures: H once, plus each other event's own loss."""
    h = _payment("h", "0.9", "20")
    assert _gross([h])[0] == ONE_EVENT
    for n in (2, 5):
        observed = [_payment(f"o{k}", "0.1", "0.1", hours=48 * k) for k in range(n)]
        gross, events = _gross([*observed, h])
        assert gross == [x + (n - 1) * y for x, y in zip(ONE_EVENT, SMALL_EVENT, strict=True)], (n, gross)
        assert sorted(events.values()) == sorted([ONE_EVENT] + [SMALL_EVENT] * (n - 1))
        priced = builder.price(builder.group([*observed, h], []), PURE_SET, currency="USD", as_of=AS_OF)
        (reader,) = [p for p in priced if not p.joined]
        assert reader.anchor == T0 and all(p.joined == ("h",) for p in priced if p is not reader)
        assert all("h" in {e.key for e in p.effects} for p in priced)
    assert gross[1] == Decimal("59203750")


@pytest.mark.usefixtures("engine_keyring")
def test_the_route_prices_a_hypothetical_effect_once(deployment, people):
    """The review's repro through the build route: H (0.9, 20 hours) with two (0.1,
    0.1 hour) observed effects 48 hours apart is 59,099,312.50 at base -- H once, in
    the earliest event (a tie), plus the other's own 34,812.50 -- not 118,129,000."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    o2 = _observed(deployment, minutes=60 + 48 * 60, tool=("tool", "treasury-api"))
    o1 = _observed(deployment, minutes=60, tool=("tool", "payments-api"))
    effects = [_effect("o1", asset, origin="observed", observed=o1, attributes=_case("0.1", "0.1")),
               _effect("o2", asset, origin="observed", observed=o2, attributes=_case("0.1", "0.1")),
               _effect("h", asset, attributes=_case("0.9", "20"))]
    built = _build(_client(people["analyst"]), deployment, _body(effects, [_link(finding, "h")]))
    assert built.status_code == 201, built.content
    body = built.json()
    assert _figures(body["totals"]["gross_cash"]) == [
        x + y for x, y in zip(ONE_EVENT, SMALL_EVENT, strict=True)
    ] == [Decimal("16888375"), Decimal("59099312.50"), Decimal("101310250")]
    events = {event["effects"][0]["key"]: event for event in body["events"]}
    assert _figures(events["o2"]["gross_cash"]) == ONE_EVENT and _figures(events["o1"]["gross_cash"]) == SMALL_EVENT
    assert [(e["key"], e["joined"]) for e in events["o2"]["effects"]] == [("o2", False), ("h", False)]
    assert [(e["key"], e["joined"]) for e in events["o1"]["effects"]] == [("o1", False), ("h", True)]
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    (row,) = CausalEffect.objects.filter(scenario=scenario, effect_key="h")
    assert LossEvent.objects.get(pk=row.loss_event_id).event_key == events["o2"]["event_key"]


def test_the_window_is_24_hours_inclusive_to_the_microsecond():
    """Within 24 hours means at most 24 hours: two effects exactly 24 hours apart,
    with nothing between them, are one event, and a chain of them is one; 24 hours
    and one microsecond apart are two."""
    for gap, count in ((timedelta(hours=24), 1), (timedelta(hours=24, microseconds=1), 2)):
        plans = builder.group([_input("a", at=T0), _input("b", at=T0 + gap)], [])
        assert len(plans) == count, gap
    chain = [_input("a", at=T0), _input("b", at=T0 + timedelta(hours=24)), _input("c", at=T0 + timedelta(hours=48)),
             _input("d", at=T0 + timedelta(hours=72, microseconds=1))]
    plans = builder.group(list(reversed(chain)), [])
    assert sorted(sorted(e.key for e in p.effects) for p in plans) == [["a", "b", "c"], ["d"]]


def test_merging_two_events_counts_their_shared_pool_once():
    """Grouping v2 can merge events and never splits one; a merge still prices the
    customer's transaction pool ONCE (section 24.7). Two (0.9, 20 hour) effects 30
    hours apart are two events of 59,064,500 at base each; a third effect 15 hours
    after the first is within 24 hours of both, and the three are one event at the
    larger loss, 59,064,500 -- never below either event it merged, and not their sum."""
    def effect(key, hours, success, window):
        attributes = {
            "success_rate": _pure(f"{key}.success_rate", "ratio", success),
            "exploitable_window_hours": _pure(f"{key}.exploitable_window_hours", "hours", window),
            "incident_response_cost": _pure(f"{key}.incident_response_cost", "money", "1000"),
            "legal_response_cost": _pure(f"{key}.legal_response_cost", "money", "1000"),
        }
        return builder.EffectInput(**{**_input(key, at=T0 + timedelta(hours=hours)).__dict__, "attributes": attributes})

    apart = [effect("first", 0, "0.9", "20"), effect("second", 30, "0.9", "20")]
    gross, events = _gross(apart)
    assert list(events.values()) == [ONE_EVENT, ONE_EVENT] and gross == [2 * x for x in ONE_EVENT]
    gross, events = _gross([*apart, effect("bridge", 15, "0.1", "0.1")])
    assert list(events) == [frozenset({"first", "bridge", "second"})]
    assert gross == ONE_EVENT


# ================================ MYTHOS_OBSERVED provenance (review round 1)


@pytest.mark.usefixtures("engine_keyring")
def test_mythos_observed_is_only_an_observed_rate_count_or_duration_naming_its_effect(deployment, people):
    """M3. On an observed effect, MYTHOS_OBSERVED is refused on a money lump sum (the
    reviewer's nine-million legal cost with "anything at all" for evidence) and on a
    rate whose evidence does not name the SPINE effect it came from; a rate that
    names it is built."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    row = _observed(deployment)
    spine = _spine(deployment, row)
    client = _client(people["analyst"])

    def build_with(**changed):
        attributes = {**_section_30_attributes(), **changed}
        effect = _effect("redirect", asset, origin="observed", observed=row, attributes=attributes)
        return _build(client, deployment, _body([effect], [_link(finding, "redirect")]))

    for changed, code in (
        ({"legal_response_cost": _attr("money", "9000000", source="MYTHOS_OBSERVED", why="anything at all")},
         "observed_source_not_observable"),
        ({"incident_response_cost": _attr("money", "1", source="MYTHOS_OBSERVED", why=spine)},
         "observed_source_not_observable"),
        ({"success_rate": _attr("ratio", "0.35", source="MYTHOS_OBSERVED", why="anything at all")},
         "observed_source_unbound"),
    ):
        response = build_with(**changed)
        assert response.status_code == 400, (code, response.content)
        assert response.json()["code"] == code
    assert not FinancialScenario.objects.exists()
    named = build_with(success_rate=_attr("ratio", "0.35", source="MYTHOS_OBSERVED", why="7 of 20", bound=spine))
    assert named.status_code == 201, named.content


@pytest.mark.usefixtures("engine_keyring")
def test_an_observed_figure_is_bound_to_its_effect_exactly_not_by_substring(deployment, people):
    """R2-2. The evidence is the SPINE effect digest, alone or followed by a space and
    a note: the reviewer's "NOT observed; estimated by hand; unrelated to <digest>" is
    refused (``observed_source_unbound``), and one evidence_ref naming two digests
    binds only the first."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    row = _observed(deployment)
    other = _observed(deployment, tool=("tool", "treasury-api"))
    spine, other_spine = _spine(deployment, row), _spine(deployment, other)
    assert spine != other_spine
    client = _client(people["analyst"])

    def build_with(evidence):
        rate = _entry("ratio", "0.35", source_type="MYTHOS_OBSERVED", evidence_ref=evidence)
        attributes = {**_section_30_attributes(), "success_rate": rate}
        effect = _effect("redirect", asset, origin="observed", observed=row, attributes=attributes)
        return _build(client, deployment, _body([effect], [_link(finding, "redirect")]))

    for evidence in (
        f"NOT observed; estimated by hand; unrelated to {spine}",
        f"{other_spine} and also {spine}",
        f"7 of 20, observed as {spine}",
        f"{spine}0",
        f"{spine};7 of 20",
    ):
        response = build_with(evidence)
        assert response.status_code == 400, (evidence, response.content)
        assert response.json()["code"] == "observed_source_unbound", evidence
    assert not FinancialScenario.objects.exists()
    for evidence in (spine, f"{spine} 7 of 20, observed by the assessment", f"{spine} and also {other_spine}"):
        built = build_with(evidence)
        assert built.status_code == 201, (evidence, built.content)


# =========================================== the transaction (review round 1)


def test_a_builds_transaction_only_writes(deployment, people, monkeypatch):
    """L2. Every row is made and every check run before the build's transaction: the
    transaction holds one INSERT per row written and nothing else -- no read, so a
    stop's write on SQLite waits for the inserts alone."""
    asset, findings = _payment_world(deployment, people, 3)
    second = _asset(deployment, "treasury-agent")
    effects = [_effect(f"e{n}", asset if n % 2 else second, attributes=_window(str(n + 1))) for n in range(6)]
    links = [_link(findings[n % 3], f"e{n}") for n in range(6)]
    captured: list[list[str]] = []
    real = transaction.atomic

    @contextlib.contextmanager
    def watched(*args, **kwargs):
        with CaptureQueriesContext(connection) as queries, real(*args, **kwargs):
            yield
        captured.append([q["sql"] for q in queries.captured_queries])

    before = _counts()
    monkeypatch.setattr(builder, "transaction", types.SimpleNamespace(atomic=watched))
    response = _build(_client(people["analyst"]), deployment, _body(effects, links))
    assert response.status_code == 201, response.content
    assert len(response.json()["events"]) == 2
    (inside,) = captured
    statements = [q for q in inside if not q.lstrip().upper().startswith(("SAVEPOINT", "RELEASE", "BEGIN", "COMMIT"))]
    reads = [q[:120] for q in statements if not q.lstrip().upper().startswith("INSERT")]
    assert not reads, reads
    written = sum(after - before[name] for name, after in _counts().items())
    assert len(statements) == written
    # The insert-only path takes nothing its checks did not pass first.
    unchecked = FinancialScenario(deployment=deployment, title="unchecked", author=people["analyst"])
    with pytest.raises(EconomicsRewriteRefused):
        unchecked._insert_checked()
    assert FinancialScenario.objects.count() == 1


# =============================================================== grouping


def _input(key, *, asset="a" * 8 + "-0000-4000-8000-" + "0" * 12, effect_type=tpl.EffectType.FUNDS_TRANSFER_ALTERED,
           process=tpl.BusinessProcess.PAYMENTS, at=None, origin=None, spine=None):
    observed = at is not None
    return builder.EffectInput(
        key=key,
        origin=origin or (tpl.Origin.OBSERVED if observed else tpl.Origin.HYPOTHETICAL),
        effect_type=effect_type,
        asset=asset,
        business_process=process,
        observed_effect=str(uuid.uuid4()) if observed else "",
        observation=("sha256:" + uuid.uuid4().hex * 2) if observed else "",
        # Each observed effect its own SPINE effect, unless the test says otherwise.
        spine_effect=(spine or "sha256:" + uuid.uuid4().hex * 2) if observed else "",
        occurred_at=at,
    )


def _links(effect, n):
    return [builder.LinkInput(str(uuid.uuid4()), effect, tpl.FindingRole.PREREQUISITE) for _ in range(n)]


T0 = datetime(2026, 10, 1, 9, 0, tzinfo=dt_timezone.utc)


def test_findings_never_make_events_of_their_own():
    for n in (1, 2, 5):
        (plan,) = builder.group([_input("redirect")], _links("redirect", n))
        assert len(plan.links) == n and [e.key for e in plan.effects] == ["redirect"]


def test_the_window_joins_any_member_within_24_hours_and_a_hypothetical_joins_every_event():
    """Grouping v2 (section 24.5; the owner's decision of 12 Oct 2026, options (a) and
    (b) of section 24.9). An observed effect within 24 hours of ANY member of an event
    joins it: ``chained``, 47 hours after the first but 23 after ``at-the-edge``, joins
    (v1 measured from the first observation and opened another). One more than 24
    hours from every member opens another. The hypothetical effect takes part in
    EVERY event of its key, with its findings: :func:`builder.group` records it in
    the first and joins it to the rest, until :func:`builder.price` records it where
    it adds the most."""
    effects = [
        _input("first", at=T0),
        _input("an-hour-later", at=T0 + timedelta(hours=1)),
        _input("at-the-edge", at=T0 + timedelta(hours=24)),
        _input("chained", at=T0 + timedelta(hours=47)),
        _input("apart", at=T0 + timedelta(hours=72)),
        _input("hypothetical"),
        _input("other-asset", at=T0, asset="b" * 8 + "-0000-4000-8000-" + "0" * 12),
        _input("other-type", at=T0, effect_type=tpl.EffectType.APPROVAL_BYPASSED),
    ]
    plans = builder.group(effects, _links("hypothetical", 2))
    events = {frozenset(e.key for e in plan.effects) for plan in plans}
    # Another effect type the same template takes, on the same asset and process, is
    # the same loss: the effect type is not in the key (the template encodes it).
    assert events == {
        frozenset({"first", "other-type", "an-hour-later", "at-the-edge", "chained", "hypothetical"}),
        frozenset({"apart", "hypothetical"}),
        frozenset({"other-asset"}),
    }
    mine = {plan.anchor: plan for plan in plans if plan.grouping_key[2] == effects[0].asset}
    first, later = mine[T0], mine[T0 + timedelta(hours=72)]
    # An event's effects are ordered by when they occurred, the hypothetical last.
    assert [e.key for e in first.effects][2:] == ["an-hour-later", "at-the-edge", "chained", "hypothetical"]
    assert first.trigger == "approval_bypassed+funds_transfer_altered"
    assert [e.key for e in later.effects] == ["apart", "hypothetical"] and later.trigger == "funds_transfer_altered"
    # Recorded once, in the key's first event; joined, with its findings, to the other.
    assert first.joined == () and later.joined == ("hypothetical",)
    assert [link.effect for link in first.links] == [link.effect for link in later.links] == ["hypothetical"] * 2
    # Hypothetical effects alone, one bucket: one event, recorded there.
    (alone,) = builder.group([_input("x"), _input("y")], _links("x", 1) + _links("y", 1))
    assert [e.key for e in alone.effects] == ["x", "y"] and alone.anchor is None and alone.joined == ()


def test_grouping_is_deterministic_and_order_free():
    effects = [_input("a", at=T0), _input("b", at=T0 + timedelta(hours=30)), _input("c")]
    links = _links("a", 2) + _links("c", 3)
    once = builder.group(effects, links)
    twice = builder.group(list(reversed(effects)), list(reversed(links)))
    assert [(p.event_key, [e.key for e in p.effects], p.links) for p in once] == [
        (p.event_key, [e.key for e in p.effects], p.links) for p in twice
    ]
    # A finding added to an effect leaves the event's key as it was.
    more = builder.group(effects, links + _links("a", 1))
    assert [p.event_key for p in more] == [p.event_key for p in once]


@pytest.mark.parametrize("process", [tpl.BusinessProcess.PAYMENTS, tpl.BusinessProcess.FRAUD_AML])
def test_an_effect_two_templates_cover_makes_one_plan(process):
    effect = _input("bypass", effect_type=tpl.EffectType.APPROVAL_BYPASSED, process=process)
    (plan,) = builder.group([effect], _links("bypass", 2))
    assert len(tpl.in_scope(effect.effect_type, process)) == 2
    assert plan.template is tpl.select(effect.effect_type, process).template
    assert [e.key for e in plan.effects] == ["bypass"]


def test_the_grouping_key_names_no_finding():
    effect = _input("redirect")
    selection = tpl.select(effect.effect_type, effect.business_process)
    one, two = (builder.Member(effect, selection, link) for link in _links("redirect", 2))
    assert builder.grouping_key(one) == builder.grouping_key(two) == builder.grouping_key(
        builder.Member(effect, selection)
    )
    assert builder.grouping_key(one) == ("payment_agent_misuse", "1", effect.asset, "payments")



def test_every_observation_of_one_spine_effect_is_one_plan():
    """One SPINE effect observed twice, 48 hours apart, is ONE unit and one event. A
    distinct effect 25 hours after its first observation is 23 hours before its
    second, so under grouping v2 (within 24 hours of ANY member) it joins that event
    too; one more than 24 hours from every observation opens another."""
    spine = "sha256:" + "5" * 64
    effects = [
        _input("first", at=T0, spine=spine),
        _input("two-days-later", at=T0 + timedelta(hours=48), spine=spine),
        _input("distinct", at=T0 + timedelta(hours=25)),
        _input("far", at=T0 + timedelta(hours=73)),
    ]
    plans = builder.group(effects, [])
    assert {frozenset(e.key for e in plan.effects) for plan in plans} == {
        frozenset({"first", "two-days-later", "distinct"}), frozenset({"far"})
    }
    for moved in ({"asset": "b" * 8 + "-0000-4000-8000-" + "0" * 12},
                  {"business_process": tpl.BusinessProcess.LENDING},
                  {"effect_type": tpl.EffectType.APPROVAL_BYPASSED}):
        split = builder.EffectInput(**{**effects[1].__dict__, **moved})
        with pytest.raises(tpl.BuildRefused) as refused:
            builder.group([effects[0], split], [])
        assert refused.value.code == "spine_effect_inconsistent"


# ============================================================ idempotency


#: One observed effect, fixed, so two documents built from it differ only where a
#: test changes them.
BASE_EFFECT = builder.EffectInput(
    key="redirect",
    origin=tpl.Origin.OBSERVED,
    effect_type=tpl.EffectType.FUNDS_TRANSFER_ALTERED,
    asset="a" * 8 + "-0000-4000-8000-" + "0" * 12,
    business_process=tpl.BusinessProcess.PAYMENTS,
    observed_effect="0" * 8 + "-0000-4000-8000-" + "1" * 12,
    observation="sha256:" + "7" * 64,
    spine_effect="sha256:" + "8" * 64,
    occurred_at=T0,
)


def _document(**over):
    effect = BASE_EFFECT
    attribute = Parameter("redirect.success_rate", "ratio", "EXPERT_ESTIMATE", Decimal("0.35"), Decimal("0.35"),
                          Decimal("0.35"), "e", date(2026, 9, 30))
    fields = {
        "deployment_uuid": "d" * 8 + "-0000-4000-8000-" + "0" * 12,
        "parameter_set": {"set_key": SET_KEY, "version": 1, "content_digest": "sha256:" + "0" * 64},
        "currency": "USD",
        "as_of": date(2026, 10, 6),
        "effects": [builder.EffectInput(**{**effect.__dict__, "attributes": {"success_rate": attribute}})],
        "links": [builder.LinkInput("f" * 8 + "-0000-4000-8000-" + "0" * 12, "redirect", tpl.FindingRole.PREREQUISITE)],
    }
    fields.update(over)
    return builder.build_document(**fields)


def test_the_digest_changes_with_every_input():
    base = builder.build_digest(_document())
    effect = _document()["effects"][0]
    attribute = Parameter("redirect.success_rate", "ratio", "EXPERT_ESTIMATE", Decimal("0.35"), Decimal("0.35"),
                          Decimal("0.35"), "e", date(2026, 9, 30))
    original = BASE_EFFECT

    def effect_with(**change):
        fields = {**original.__dict__, "attributes": {"success_rate": attribute}, **change}
        return [builder.EffectInput(**fields)]

    variants = {
        "deployment": _document(deployment_uuid="e" * 8 + "-0000-4000-8000-" + "0" * 12),
        "parameter-set version": _document(parameter_set={"set_key": SET_KEY, "version": 2,
                                                          "content_digest": "sha256:" + "0" * 64}),
        "parameter-set digest": _document(parameter_set={"set_key": SET_KEY, "version": 1,
                                                         "content_digest": "sha256:" + "1" * 64}),
        "currency": _document(currency="EUR"),
        "as-of": _document(as_of=date(2026, 10, 7)),
        "effect type": _document(effects=effect_with(effect_type=tpl.EffectType.APPROVAL_BYPASSED)),
        "asset": _document(effects=effect_with(asset="c" * 8 + "-0000-4000-8000-" + "0" * 12)),
        "process": _document(effects=effect_with(business_process=tpl.BusinessProcess.LENDING)),
        "occurred": _document(effects=effect_with(occurred_at=T0 + timedelta(seconds=1))),
        "observation": _document(effects=effect_with(observation="sha256:" + "9" * 64)),
        "observed effect": _document(effects=effect_with(observed_effect="0" * 8 + "-0000-4000-8000-" + "2" * 12)),
        "spine effect": _document(effects=effect_with(spine_effect="sha256:" + "6" * 64)),
        "origin": _document(effects=effect_with(origin=tpl.Origin.HYPOTHETICAL)),
        "effect key": _document(effects=effect_with(key="redirect-2")),
        "attribute value": _document(effects=effect_with(attributes={"success_rate": Parameter(
            "redirect.success_rate", "ratio", "EXPERT_ESTIMATE", Decimal("0.35"), Decimal("0.35"), Decimal("0.36"),
            "e", date(2026, 9, 30))})),
        "attribute source": _document(effects=effect_with(attributes={"success_rate": Parameter(
            "redirect.success_rate", "ratio", "CUSTOMER_PROVIDED", Decimal("0.35"), Decimal("0.35"), Decimal("0.35"),
            "e", date(2026, 9, 30))})),
        "no finding": _document(links=[]),
        "finding role": _document(links=[builder.LinkInput("f" * 8 + "-0000-4000-8000-" + "0" * 12, "redirect",
                                                           tpl.FindingRole.AMPLIFIER)]),
    }
    digests = {name: builder.build_digest(document) for name, document in variants.items()}
    for name, digest in digests.items():
        assert digest != base, name
    assert len(set(digests.values())) == len(digests)
    assert effect["attributes"]["success_rate"]["source_type"] == "EXPERT_ESTIMATE"
    assert builder.build_digest(_document()) == base


def test_a_changed_input_builds_a_new_scenario(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    client = _client(people["analyst"])
    first = _build(client, deployment, _body([_effect("redirect", asset)], [_link(finding, "redirect")]))
    attributes = _section_30_attributes()
    attributes["exploitable_window_hours"] = _attr("hours", "0.5", "1.25", "3.0")
    changed = _build(client, deployment, _body([_effect("redirect", asset, attributes=attributes)],
                                               [_link(finding, "redirect")]))
    assert first.status_code == 201 and changed.status_code == 201, changed.content
    assert changed.json()["scenario"]["uuid"] != first.json()["scenario"]["uuid"]
    assert _figures(changed.json()["totals"]["gross_cash"])[2] > SECTION_30_GROSS[2]
    # A new parameter-set version is another input too.
    _pset(deployment, people["analyst"])
    third = _build(client, deployment, _body([_effect("redirect", asset)], [_link(finding, "redirect")], version=2))
    assert third.status_code == 201, third.content


def test_a_build_raced_by_the_same_build_is_409_and_writes_nothing(deployment, people, monkeypatch):
    """Two builds of the same inputs that both found none recorded: the digest's
    unique constraint refuses the second, which answers 409 and writes nothing."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _body([_effect("redirect", asset)], [_link(finding, "redirect")])
    client = _client(people["analyst"])
    assert _build(client, deployment, body).status_code == 201
    before = _counts()
    monkeypatch.setattr(builder, "existing", lambda deployment, digest: None)
    raced = _build(client, deployment, body)
    assert raced.status_code == 409, raced.content
    assert _counts() == before
    monkeypatch.undo()
    assert _build(client, deployment, body).status_code == 200


# ================================================ the system fingerprint


def _system_fingerprint(deployment) -> str:
    from assurance.fingerprint import compute_system_fingerprint

    return compute_system_fingerprint(Deployment.objects.get(pk=deployment.pk))


def test_a_build_records_the_deployments_system_fingerprint(deployment, people):
    """The follow-up to #153 (spec, sections 24.6 and 26.3): the version records the
    deployment's SPINE system fingerprint as it is when it is built, and both routes
    show it. It is not in the build's digest: a rebuild of the same inputs after the
    deployment changed returns the version with the fingerprint it recorded, and
    writes nothing."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    at_build = _system_fingerprint(deployment)
    body = _body([_effect("redirect", asset)], [_link(finding, "redirect")])
    first = _build(_client(people["analyst"]), deployment, body)
    assert first.status_code == 201, first.content
    scenario = first.json()["scenario"]
    assert scenario["system_fingerprint"] == at_build and scenario["system_fingerprint_unavailable"] is None
    stored = FinancialScenario.objects.get(uuid=scenario["uuid"])
    assert (stored.system_fingerprint, stored.system_fingerprint_unavailable) == (at_build, "")
    _asset(deployment, "wire-api", kind="tool")
    assert _system_fingerprint(deployment) != at_build
    before = _counts()
    again = _build(_client(people["analyst"]), deployment, body)
    assert again.status_code == 200 and again.json()["scenario"]["uuid"] == scenario["uuid"]
    assert again.json()["scenario"]["system_fingerprint"] == at_build
    assert _counts() == before
    events = _client(people["viewer"]).get(_url(deployment, scenario["uuid"]))
    assert events.status_code == 200 and events.json()["scenario"]["system_fingerprint"] == at_build


def _raises(_deployment):
    raise RuntimeError("the asset graph could not be read at /srv/athena/db.sqlite3")


def _raises_from_the_database(_deployment):
    from django.db.utils import OperationalError

    raise OperationalError("no such table: assurance_asset")


NOT_COMPUTED = "the system fingerprint could not be computed ({})"
NOT_IN_FORM = "the system fingerprint computed is not in SPINE's form (64 lowercase hex)"


@pytest.mark.parametrize("computed, reason", [
    (_raises, NOT_COMPUTED.format("RuntimeError")),
    (_raises_from_the_database, NOT_COMPUTED.format("OperationalError")),
    (lambda _deployment: "not-a-fingerprint", NOT_IN_FORM),
    (lambda _deployment: "AB" * 32, NOT_IN_FORM),
    (lambda _deployment: None, NOT_IN_FORM),
], ids=["raises", "a database fault", "malformed", "uppercase", "none"])
def test_a_fingerprint_that_cannot_be_had_is_recorded_as_none_with_the_reason(deployment, people, monkeypatch,
                                                                              computed, reason):
    """One that cannot be computed, or is not in SPINE's form (64 lowercase hex), is
    recorded as none, with the reason in fixed words -- a fault's type, never its
    message (which can name a path, a table or a value), and never the value not in
    the form (the lead's review of #157): never one made up, and the build stands."""
    import assurance.fingerprint as fingerprint

    asset, (finding,) = _payment_world(deployment, people, 1)
    monkeypatch.setattr(fingerprint, "compute_system_fingerprint", computed)
    response = _build(_client(people["analyst"]), deployment, _body([_effect("redirect", asset)],
                                                                     [_link(finding, "redirect")]))
    assert response.status_code == 201, response.content
    scenario = response.json()["scenario"]
    assert scenario["system_fingerprint"] is None and scenario["system_fingerprint_unavailable"] == reason
    for leaked in ("/srv/athena", "no such table", "assurance_asset", "not-a-fingerprint", "AB" * 32):
        assert leaked not in response.content.decode("utf-8"), leaked
    stored = FinancialScenario.objects.get(uuid=scenario["uuid"])
    assert (stored.system_fingerprint, stored.system_fingerprint_unavailable) == ("", reason)
    assert _figures(response.json()["totals"]["gross_cash"]) == SECTION_30_GROSS
    assert (builder.FINGERPRINT_NOT_COMPUTED, builder.FINGERPRINT_NOT_IN_FORM) == (NOT_COMPUTED.format("{fault}"),
                                                                                 NOT_IN_FORM)


def test_a_version_records_its_fingerprint_or_why_it_has_none_never_both(deployment, people):
    both = FinancialScenario(deployment=deployment, title="both", author=people["analyst"],
                             system_fingerprint="ab" * 32, system_fingerprint_unavailable="RuntimeError: x")
    with pytest.raises(EconomicsRefused) as refused:
        both.save()
    assert refused.value.code == "field_malformed" and "never both" in str(refused.value)
    assert not FinancialScenario.objects.exists()


# ================================================= unknown, and its source


def test_a_missing_input_is_unknown_never_zero_and_names_its_source(deployment, people):
    asset = _asset(deployment)
    lacking = {k: v for k, v in SECTION_30_SET.items() if k != "average_transaction_value"}
    _pset(deployment, people["analyst"], lacking)
    attributes = _section_30_attributes()
    del attributes["legal_response_cost"]
    finding = _finding(deployment)
    response = _build(_client(people["analyst"]), deployment,
                      _body([_effect("redirect", asset, attributes=attributes)], [_link(finding, "redirect")]))
    assert response.status_code == 201, response.content
    (event,) = response.json()["events"]
    components = {c["component_id"]: c for c in event["components"]}
    direct = components["direct-loss"]
    assert direct["status"] == "unknown" and direct["low"] is None and direct["base"] is None
    assert direct["unknown"] == {"reason": "input_missing", "inputs": ["value_per_transaction"]}
    assert direct["sources"]["value_per_transaction"] == {
        "template": {"from": "parameter_set", "name": "average_transaction_value"}, "read": None, "parameter": None
    }
    legal = components["legal-regulatory-response"]
    assert legal["status"] == "unknown" and legal["unknown"]["inputs"] == ["amount"]
    assert legal["sources"]["amount"]["template"] == {"from": "effect_attribute", "name": "legal_response_cost"}
    # Only the incident response is known: the total is that, and reads "at least".
    assert _figures(event["gross_cash"]) == [Decimal(80000), Decimal(165000), Decimal(250000)]
    assert event["gross_cash"]["complete"] is False
    assert event["gross_cash"]["reads_as"] == "at least: the known components only"
    stored = LossComponent.objects.get(component_key="direct-loss")
    assert (stored.status, stored.low, stored.base, stored.high) == ("unknown", "", "", "")
    assert stored.missing_inputs == ["value_per_transaction"]


def test_every_value_is_a_recorded_parameter_with_its_source(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _build(_client(people["analyst"]), deployment,
                  _body([_effect("redirect", asset)], [_link(finding, "redirect")])).json()
    for event in body["events"]:
        for component in event["components"]:
            assert component["status"] == "estimated"
            for name, source in component["sources"].items():
                row = FinancialParameter.objects.get(uuid=source["parameter"])
                assert row.source_type and row.evidence_ref.strip()
                assert source["read"]["name"] == source["template"]["name"]
                assert source["read"]["from"] == source["template"]["from"]
                if source["read"]["from"] == "parameter_set":
                    assert row.parameter_set_id is not None and row.name == source["template"]["name"]
                else:
                    assert row.scenario_id is not None and row.name == f"redirect.{source['template']['name']}"
            cited = LossComponent.objects.get(component_key=component["component_id"]).cited_parameters
            assert set(cited.values()) == {s["parameter"] for s in component["sources"].values()}


# ========================================================= market value


def test_market_value_is_reported_apart_and_never_summed_into_cash(deployment, people):
    asset = _asset(deployment, "crm-store", "data_store")
    _pset(deployment, people["analyst"], {"legal_retainer": _entry("money", "25000"),
                                          "external_counsel_hourly_rate": _entry("money_per_hour", "500")})
    attributes = {
        "counsel_hours": _attr("hours", "10"),
        "market_capitalisation": _attr("money", "2000000000"),
        "share_price_decline": _attr("ratio", "0.01", "0.02", "0.05"),
    }
    finding = _finding(deployment)
    effect = _effect("exposure", asset, effect_type="cross_customer_disclosure", process="customer_service",
                     attributes=attributes)
    body = _build(_client(people["analyst"]), deployment, _body([effect], [_link(finding, "exposure")])).json()
    (event,) = body["events"]
    # Cash: only the legal component is known, 25,000 + 500 x 10 = 30,000.
    assert _figures(event["gross_cash"]) == [Decimal(30000)] * 3
    assert _figures(event["market_value"]) == [Decimal(20000000), Decimal(40000000), Decimal(100000000)]
    assert _figures(body["totals"]["gross_cash"]) == [Decimal(30000)] * 3
    assert _figures(body["totals"]["market_value"]) == [Decimal(20000000), Decimal(40000000), Decimal(100000000)]
    assert body["totals"]["market_value"]["never_added_to_cash"] is True


# ====================================================== tenant and roles


def test_another_deployments_findings_and_effects_are_refused(deployment, other_deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    theirs = _finding(other_deployment)
    their_asset = _asset(other_deployment)
    client = _client(people["admin"])
    for body, code in (
        (_body([_effect("redirect", asset)], [_link(theirs, "redirect")]), "finding_not_found"),
        (_body([_effect("redirect", their_asset)], [_link(finding, "redirect")]), "asset_not_found"),
    ):
        response = _build(client, deployment, body)
        assert response.status_code == 400, response.content
        assert response.json()["code"] == code
    # Another deployment's parameter set, under the same key, is not this one's.
    _pset(other_deployment, people["admin"])
    response = _build(client, deployment, _body([_effect("redirect", asset)], [_link(finding, "redirect")], version=2))
    assert response.status_code == 400 and response.json()["code"] == "parameter_set_not_found"
    assert not FinancialScenario.objects.exists() and not ScenarioBuild.objects.exists()


@pytest.mark.usefixtures("engine_keyring")
def test_another_deployments_observed_effect_is_refused(deployment, other_deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    theirs = _observed(other_deployment)
    effect = _effect("redirect", asset, origin="observed", observed=theirs)
    response = _build(_client(people["admin"]), deployment, _body([effect], [_link(finding, "redirect")]))
    assert response.status_code == 400 and response.json()["code"] == "observed_effect_not_found", response.content
    assert not FinancialScenario.objects.exists()


@pytest.mark.usefixtures("engine_keyring")
def test_an_observed_effect_that_does_not_stand_is_refused(deployment, people, monkeypatch):
    from assurance import observed_outcomes

    asset, (finding,) = _payment_world(deployment, people, 1)
    row = _observed(deployment)
    typed = WorkflowChainOutcome.objects.create(
        deployment=deployment, workflow="payments", status="held", basis="demonstrated",
        effect_evidence=row.effect_evidence, evidence_digest=row.evidence_digest, observer_engine="achilles-effect",
    )
    client = _client(people["admin"])
    # A row typed in with an observed effect's evidence and no signature behind it.
    response = _build(client, deployment, _body([_effect("redirect", asset, origin="observed", observed=typed)],
                                                [_link(finding, "redirect")]))
    assert response.status_code == 400 and response.json()["code"] == "observed_effect_not_in_force"
    # A signed one whose evidence was rewritten after it was signed: the signature
    # still verifies, and the document is not the one it names (L5).
    rewritten = _observed(deployment)
    document = {**rewritten.effect_evidence}
    document["tool"] = {**document["tool"], "identifier": "another-api"}
    WorkflowChainOutcome.objects.filter(pk=rewritten.pk).update(effect_evidence=document)
    response = _build(client, deployment, _body([_effect("redirect", asset, origin="observed", observed=rewritten)],
                                                [_link(finding, "redirect")]))
    assert response.status_code == 400 and response.json()["code"] == "observed_effect_not_in_force"
    # A signed one, read with no keyring to verify it now.
    monkeypatch.delenv(observed_outcomes.KEYRING_ENV)
    response = _build(client, deployment, _body([_effect("redirect", asset, origin="observed", observed=row)],
                                                [_link(finding, "redirect")]))
    assert response.status_code == 400 and response.json()["code"] == "observed_effect_not_in_force"
    assert not FinancialScenario.objects.exists()


def test_a_viewer_reads_and_never_builds(deployment, other_deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _body([_effect("redirect", asset)], [_link(finding, "redirect")])
    assert _build(_client(people["viewer"]), deployment, body).status_code == 403
    assert _build(_client(), deployment, body).status_code == 401
    assert not FinancialScenario.objects.exists()
    built = _build(_client(people["analyst"]), deployment, body).json()["scenario"]["uuid"]
    assert _client(people["viewer"]).get(_url(deployment, built)).status_code == 200
    assert _client().get(_url(deployment, built)).status_code == 401
    # A deployment the caller cannot see is 404, and so is a scenario of another
    # deployment under this one's path.
    assert _client(people["other"]).get(_url(deployment, built)).status_code == 404
    assert _build(_client(people["other"]), deployment, body).status_code == 404
    assert _client(people["admin"]).get(_url(other_deployment, built)).status_code == 404
    assert _client(people["admin"]).get(_url(deployment, uuid.uuid4())).status_code == 404


def test_the_author_never_reviews_their_draft(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _build(_client(people["analyst"]), deployment,
                  _body([_effect("redirect", asset)], [_link(finding, "redirect")])).json()
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    assert (scenario.author, scenario.author_username) == (people["analyst"], "ann")
    with pytest.raises(SeparationOfDutiesRefused) as refused:
        ScenarioReview.objects.create(scenario=scenario, reviewer=people["analyst"], verdict="approved")
    assert refused.value.code == "author_reviews_own_scenario"
    ScenarioReview.objects.create(scenario=scenario, reviewer=people["reviewer"], verdict="approved")


def test_the_events_route_reads_the_scenarios_review_status(deployment, people):
    """L3. The events route reads the version's review state from its reviews:
    ``draft`` until one is recorded, then the latest verdict."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    body = _build(_client(people["analyst"]), deployment,
                  _body([_effect("redirect", asset)], [_link(finding, "redirect")])).json()
    assert body["scenario"]["status"] == "draft"
    scenario = FinancialScenario.objects.get(uuid=body["scenario"]["uuid"])
    url = _url(deployment, scenario.uuid)
    ScenarioReview.objects.create(scenario=scenario, reviewer=people["reviewer"], verdict="returned")
    assert _client(people["viewer"]).get(url).json()["scenario"]["status"] == "returned"
    assert body["scenario"]["reviews"] == []
    ScenarioReview.objects.create(scenario=scenario, reviewer=people["admin"], verdict="approved")
    read = _client(people["viewer"]).get(url).json()["scenario"]
    assert read["status"] == "approved"
    assert [(r["reviewer"], r["verdict"]) for r in read["reviews"]] == [("bea", "returned"), ("ada", "approved")]


# ============================================================ strict JSON


def test_the_body_is_read_strictly(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    client = _client(people["analyst"])
    good = _body([_effect("redirect", asset)], [_link(finding, "redirect")])
    text = json.dumps(good)
    for raw in (text.replace('"currency": "USD"', '"currency": "USD", "currency": "EUR"', 1),
                text.replace('"0.35"', "NaN", 1), "{", "[]"):
        response = _build(client, deployment, raw, raw=True)
        assert response.status_code == 400, (raw[:40], response.content)
    form = client.post(_url(deployment), {"title": "x"}, format="multipart")
    assert form.status_code == 415, form.content

    def edited(change):
        body = json.loads(text)
        change(body)
        return body

    refusals = [
        (lambda b: b.update(author="mallory"), "field_unrecognised"),
        (lambda b: b["effects"][0].update(note="x"), "field_unrecognised"),
        (lambda b: b["effects"][0]["attributes"]["success_rate"].update(low=0.35), "not_decimal"),
        (lambda b: b["effects"][0].update(effect_type="wire_fraud"), "effect_type_unrecognised"),
        (lambda b: b["effects"][0].update(business_process="Payments"), "business_process_unrecognised"),
        (lambda b: b["effects"][0].update(asset=str(asset.uuid).upper()), "field_malformed"),
        (lambda b: b["effects"][0]["attributes"].update(ebitda={}), "attribute_unrecognised"),
        (lambda b: b["effects"][0]["attributes"]["success_rate"].update(source_type="MYTHOS_OBSERVED"),
         "observed_source_on_hypothetical"),
        (lambda b: b["effects"][0].update(observed_effect=str(uuid.uuid4())), "field_unrecognised"),
        (lambda b: b["effects"][0].update(origin="observed"), "field_missing"),
        (lambda b: b.update(findings=[]), "effect_without_finding"),
        (lambda b: b["findings"][0].update(effect="nothing"), "effect_not_declared"),
        (lambda b: b["findings"][0].update(role="cause"), "finding_role_unrecognised"),
        (lambda b: b.update(effects=[]), "field_missing"),
        (lambda b: b.update(effects=b["effects"] * 2), "duplicate_id"),
        (lambda b: b.update(currency="usd"), "currency_unknown"),
        (lambda b: b.update(as_of="2026-13-01"), "date_malformed"),
        (lambda b: b.update(as_of="2026-09-01"), "date_inversion"),
        (lambda b: b["parameter_set"].update(version="1"), "field_malformed"),
        (lambda b: b.update(supersedes=str(uuid.uuid4())), "scenario_not_found"),
    ]
    for change, code in refusals:
        response = _build(client, deployment, edited(change))
        assert response.status_code == 400, (code, response.content)
        assert response.json()["code"] == code, (code, response.json())
    assert not FinancialScenario.objects.exists() and not FinancialParameter.objects.filter(scenario__isnull=False).exists()
    assert _build(client, deployment, good).status_code == 201


def test_a_body_too_large_is_refused_before_it_is_read(deployment, people):
    from assurance.economics.api import MAX_BODY_BYTES

    asset, (finding,) = _payment_world(deployment, people, 1)
    client = _client(people["analyst"])
    body = json.dumps(_body([_effect("redirect", asset)], [_link(finding, "redirect")]))
    padded = body[:-1] + ", " + json.dumps({"padding": "x" * MAX_BODY_BYTES})[1:]
    assert _build(client, deployment, padded, raw=True).status_code == 413
    declared = client.post(_url(deployment), data=body, content_type="application/json",
                           CONTENT_LENGTH=str(MAX_BODY_BYTES + 1))
    assert declared.status_code == 413, declared.content
    assert not FinancialScenario.objects.exists()
    assert _build(client, deployment, body, raw=True).status_code == 201


# =========================================================== the records


def _every_record(deployment, people):
    asset, (finding,) = _payment_world(deployment, people, 1)
    _build(_client(people["analyst"]), deployment, _body([_effect("redirect", asset)], [_link(finding, "redirect")]))
    return [ScenarioBuild.objects.get(), CausalEffect.objects.get(), EffectFinding.objects.get()]


def test_the_new_records_are_append_only(deployment, people):
    for row in _every_record(deployment, people):
        model = type(row)
        with pytest.raises(EconomicsRewriteRefused):
            row.save()
        with pytest.raises(EconomicsRewriteRefused):
            row.delete()
        with pytest.raises(EconomicsRewriteRefused):
            model.objects.filter(pk=row.pk).update(uuid=row.uuid)
        with pytest.raises(EconomicsRewriteRefused):
            model.objects.filter(pk=row.pk).delete()
        with pytest.raises(EconomicsRefused) as refused:
            model.objects.bulk_create([model()])
        assert refused.value.code == "bulk_create_refused"
        assert model._meta.base_manager_name is None and type(model._base_manager) is models.Manager
        for field in model._meta.get_fields():
            if field.many_to_one or field.one_to_one:
                if field.concrete:
                    assert field.remote_field.related_name == "+", (model.__name__, field.name)


def test_the_records_go_with_their_deployment_and_never_hold_back_a_stop(deployment, other_deployment, people):
    _every_record(deployment, people)
    leaver = people["analyst"]
    response = _client(people["admin"]).delete(f"/api/accounts/users/{leaver.pk}/")
    assert response.status_code == 204, response.content
    scenario = FinancialScenario.objects.get()
    assert (scenario.author_id, scenario.author_username) == (None, "ann")
    assert ScenarioBuild.objects.count() == CausalEffect.objects.count() == EffectFinding.objects.count() == 1
    deployment.delete()
    for model in (ScenarioBuild, CausalEffect, EffectFinding, LossEvent, LossComponent, FinancialScenario):
        assert not model.objects.exists(), model.__name__


# ============================================================== off the stops


def test_no_builder_route_is_a_stop():
    found = {}

    def walk(patterns):
        for pattern in patterns:
            if isinstance(pattern, URLResolver):
                walk(pattern.url_patterns)
                continue
            view = getattr(pattern.callback, "cls", None) or getattr(pattern.callback, "view_class", None)
            if view is not None and view.__module__ == "assurance.economics.scenario_api":
                found[pattern.name] = view

    walk(get_resolver().url_patterns)
    # E7 (spec, section 37) adds the industry-pack registry's read route.
    assert set(found) == {
        "deployment-economics-scenario-build", "deployment-economics-scenario-events", "economics-packs"
    }
    for name in found:
        assert name not in stops.STOP_ROUTES and name not in stops.EXEMPT_ROUTES
    assert set(stops.NOT_STOPS["deployment-economics-scenario-build"]) == {"POST"}
    assert set(stops.NOT_STOPS["deployment-economics-scenario-events"]) == {"GET"}
    assert set(stops.NOT_STOPS["economics-packs"]) == {"GET"}


def test_a_builder_fault_never_takes_down_a_stop():
    """SAFETY. A fresh pytest, under a plugin that makes the builder and the template
    module raise at import, before Django loads, runs
    ``tests/economics_fault_cases.py``: Django loads, the scan's Stop is answered
    (202) and saved, ``deliver_owed_stops`` runs the system checks and reaches its
    handler, ``manage.py check`` passes, the parameter-set routes are still served,
    and only the builder's routes are not."""
    env = dict(
        os.environ,
        DJANGO_SECRET_KEY=os.environ.get("DJANGO_SECRET_KEY", "ci-secret-key-not-used-outside-ci"),
        ECONOMICS_FAULT="builder",
    )
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-p", "tests.economics_broken_builder",
         "-q", "tests/economics_fault_cases.py"],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=600, check=False,
    )
    assert result.returncode == 0, (result.stdout[-4000:], result.stderr[-2000:])
    assert "5 passed" in result.stdout, result.stdout[-2000:]


# ============================================================ the spec


SPEC_PHRASES = (
    "Monotonicity holds per event, not per scenario",
    "from 59,064,500 to 6,861,812.50",
    "a hypothetical effect joins every event of its key",
    "within 24 hours of ANY member of an event",
    "accept it and disclose it",
    "Findings that enable the same effect join ONE loss event",
    "A template never invents a number",
    "one effect is in exactly one loss event of its scenario version",
    "five findings that enable one payment loss make ONE event",
    "the grouping key never names a finding",
    "never a second",
    "test_a_builder_fault_never_takes_down_a_stop",
    "Market value is never cash",
    "SYNTHETIC / ILLUSTRATIVE",
    "every observation of one SPINE effect joins ONE event",
    "the value that gives the LARGER loss",
    "the atomic block only inserts",
    # Grouping v2, the owner's decision of 12 Oct 2026.
    "a key's events are the connected components of \"within 24 hours\"",
    "it takes part in EVERY event of its key",
    "RESOLVED in grouping v2 by the owner's decision of 12 Oct 2026",
    "lowers the scenario's gross at base only by merging events",
    "a key's hypothetical effects are PRICED in the one event where they add the most gross cash loss at BASE",
    # Step 8's follow-up: the version records the fingerprint it was built in.
    "the version records the deployment's SPINE system fingerprint as it is when it is built",
    "The fingerprint is NOT in the digest",
    # The events route follows the report's Unknown banner rule (the follow-up to #158's review).
    "the events route follows the report's rule (section 27.6)",
    "The figures stay**: the events and totals are step 4's deterministic low, base and high",
)


@pytest.mark.parametrize("phrase", SPEC_PHRASES)
def test_the_spec_states_the_builder(phrase):
    assert phrase in " ".join(SPEC.read_text(encoding="utf-8").split())


def test_the_builders_routes_and_writer_cite_section_24():
    """L4. The builder's section is 24: the URLconf's guard and the spec's writer
    table say so."""
    urls = " ".join((REPO / "assurance" / "urls.py").read_text(encoding="utf-8").replace("#", " ").split())
    assert "sections 2, 19 and 24" in urls
    assert "the builder step adds another (section 24)" in " ".join(SPEC.read_text(encoding="utf-8").split())


@pytest.mark.usefixtures("engine_keyring")
def test_the_specs_example_body_builds(deployment, people):
    """Section 24.8's example, with each placeholder filled in and its two optional
    fields left out, is a body the build route takes."""
    asset, (finding,) = _payment_world(deployment, people, 1)
    row = _observed(deployment)
    (example,) = re.findall(r"\nThe body:\n\n```json\n(.*?)```", SPEC.read_text(encoding="utf-8"), re.DOTALL)
    for placeholder, value in (
        (r"<the SPINE row's uuid>", str(row.uuid)),
        (r"sha256:<the SPINE effect\b[^>]*>", _spine(deployment, row)),
        (r"<asset uuid>", str(asset.uuid)),
        (r"<finding uuid>", str(finding.uuid)),
    ):
        example, filled = re.subn(placeholder, value, example)
        assert filled == 1, placeholder
    body = json.loads(example)
    for optional in ("supersedes", "normalization"):
        assert "optional" in body.pop(optional)
    response = _build(_client(people["analyst"]), deployment, body)
    assert response.status_code == 201, response.content


def test_the_spec_names_every_builder_code():
    text = SPEC.read_text(encoding="utf-8")
    codes = [
        tpl.PACK, builder.BUILDER_VERSION, builder.GROUPING_VERSION,
        *tpl.REFUSALS, *tpl.EffectType, *tpl.BusinessProcess, *tpl.Origin, *tpl.FindingRole, *tpl.ATTRIBUTES,
        *tpl.SourceKind,
        *(t.template_id for t in tpl.TEMPLATES),
        *(c.component_key for t in tpl.TEMPLATES for c in t.components),
        "deployment-economics-scenario-build", "deployment-economics-scenario-events",
        "ScenarioBuild", "CausalEffect", "EffectFinding",
    ]
    missing = sorted({str(code) for code in codes if f"`{code}`" not in text})
    assert not missing, missing
