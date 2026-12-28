"""Two runs of one scenario: the shares add up to the change, a cause that did not change has share
nought, chance in the draw is not told as a change, and nobody else can ask."""

from __future__ import annotations

import uuid
from decimal import Decimal

import pytest

from assurance.economics import simulation_service, tail_service
from assurance.economics import what_changed as service
from assurance.economics.engine import scenario_simulation as ss
from assurance.economics.engine import what_changed as wc
from assurance.economics.models import (
    CausalEffect,
    CustomerParameterSet,
    EffectFinding,
    FinancialScenario,
    LossComponent,
    LossEvent,
    ScenarioBuild,
)
from assurance.models import Asset, Finding
from tests.test_economics_remediation import (  # noqa: F401 - fixtures
    _client,
    deployment,
    other_deployment,
    people,
)
from tests.test_economics_report import FINGERPRINT, POISSON, _entry
from tests.test_economics_simulation_service import AS_OF, _parameter

pytestmark = pytest.mark.django_db


def version(
    deployment,
    author,
    *,
    before=None,
    unit="2",
    customers=("20000", "50000", "120000"),
    limit="1000000",  # noqa: F811
    events=("leak",),
    seed=7,
    draws=10_000,
):
    """One version of a scenario and its run. Each event is one hole and one effect: customers who are
    told of it, at a price each. All of it is made up."""
    variables = {
        "notification_unit_cost": _entry("money_per_unit", unit),
        "insurance_deductible": _entry("money", "50000"),
        "insurance_limit": _entry("money", limit),
        "insurance_waiting_period_hours": _entry("hours", "0"),
    }
    held = CustomerParameterSet.record(
        deployment, "made-up", {"variables": variables}, author=author
    )
    scenario = FinancialScenario.objects.create(
        deployment=deployment,
        title="Customers see each other's data",
        author=author,
        system_fingerprint=FINGERPRINT,
        supersedes=before,
    )
    unit_row = next(
        row for row in held.parameter_rows() if row.name == "notification_unit_cost"
    )
    _parameter(
        scenario,
        ss.FREQUENCY_PARAMETER,
        "count",
        "1",
        "2",
        "4",
        source="CUSTOMER_PROVIDED",
        distribution=POISSON,
    )
    asset = Asset.objects.create(
        deployment=deployment,
        kind="agent",
        name="desk",
        identifier=f"agent://{uuid.uuid4().hex[:8]}",
    )
    for key in events:
        population = _parameter(scenario, f"{key}.customers", "count", *customers)
        event = LossEvent.objects.create(
            scenario=scenario,
            event_key=key,
            currency="USD",
            trigger="cross_customer_disclosure",
            business_process="customer_service",
        )
        LossComponent.objects.create(
            loss_event=event,
            component_key="told",
            family="notification",
            formula_id="per_affected",
            formula_version=1,
            as_of=AS_OF,
            cited_parameters={
                "affected": str(population.uuid),
                "amount_per_affected": str(unit_row.uuid),
            },
        )
        finding, _ = Finding.objects.get_or_create(
            deployment=deployment,
            fingerprint=key,
            defaults={
                "finding_type": "tenant_isolation_missing",
                "title": f"hole {key} <b>",
                "severity": "high",
            },
        )
        effect = CausalEffect.objects.create(
            scenario=scenario,
            loss_event=event,
            effect_key=key,
            origin="hypothetical",
            effect_type="cross_customer_disclosure",
            asset=str(asset.uuid),
            business_process="customer_service",
            template_id="cross_customer_data_exposure",
            template_version=1,
            in_scope_of=[["cross_customer_data_exposure", 1]],
        )
        EffectFinding.objects.create(
            effect=effect, finding=str(finding.uuid), role="prerequisite"
        )
    inputs = {"fixture": str(scenario.uuid)}
    from assurance.economics import builder

    ScenarioBuild.objects.create(
        scenario=scenario,
        deployment=deployment,
        parameter_set=held,
        build_digest=builder.build_digest(inputs),
        builder_version="test-fixture",
        grouping_version="test-fixture",
        pack="test-fixture",
        currency="USD",
        as_of=AS_OF,
        inputs=inputs,
    )
    return scenario, run(scenario, seed=seed, draws=draws)


def run(scenario, *, seed=7, draws=10_000):
    ran = simulation_service.simulate_scenario(scenario, seed=seed, draws=draws)
    assert ran.completed, (ran.code, ran.detail)
    assert tail_service.issue_reading(ran.result).charts is not None
    return ran.result


def accept(deployment, people, amount="250000"):  # noqa: F811
    """One accepted line, confirmed by a second person."""
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/tolerance/"
    line = _client(people["analyst"]).post(
        address,
        {
            "chance": "0.05",
            "amount": amount,
            "currency": "USD",
            "measure": "after_insurance",
            "why": "made up",
            "from": "2026-01-01",
        },
        format="json",
    )
    assert line.status_code == 201, line.content
    held = _client(people["admin"]).post(
        f"{address}{line.json()['uuid']}/confirm/", {}, format="json"
    )
    assert held.status_code == 201, held.content


def shares_of(document, figure="average_year"):
    return {
        row["cause"]: Decimal(row["shares"][figure]["value"])
        for row in document["causes"]
    }


def test_the_shares_add_up_and_name_what_moved_the_loss(
    deployment, other_deployment, people, monkeypatch
):  # noqa: F811
    first, _ = version(deployment, people["analyst"])
    second, _ = version(
        deployment,
        people["analyst"],
        before=first,
        unit="3",
        customers=("30000", "60000", "120000"),
        limit="2000000",
        events=("leak", "export"),
        seed=11,
    )
    client = _client(people["analyst"])
    accept(deployment, people)
    address = f"/api/assurance/deployments/{deployment.uuid}/economics/scenarios/{second.uuid}/changes/"
    said = client.get(address)
    assert said.status_code == 200, said.content
    document = said.json()
    # A new hole, a new price, a new guess and another limit; nothing else changed, so nothing else is named.
    assert list(shares_of(document)) == [
        "new_holes",
        "prices_and_costs",
        "assumptions",
        "insurance",
    ]
    for figure, whole in document["figures"].items():
        total = sum(shares_of(document, figure).values()) + Decimal(
            document["rest"][figure]["value"]
        )
        assert whole["told"] and total == Decimal(whole["change"]) == Decimal(
            whole["newer"]
        ) - Decimal(whole["older"])
    assert shares_of(document)["new_holes"] > 0
    assert document["rest"]["average_year"]["why"].startswith("chance")

    page = client.get(address, {"output": "html"}).content.decode()
    assert (
        "New holes" in page
        and "hole export &lt;b&gt;" in page
        and "hole export <b>" not in page
    )

    # Every change by itself gives the same whole.
    single = client.get(address, {"by": "change"}).json()
    assert len(single["causes"]) == 4 and single["figures"] == document["figures"]

    # Somebody else's scenario is not there, and a reader who may not start a run starts none.
    assert [
        _client(people[who]).get(address).status_code for who in ("owner", "other")
    ] == [403, 404]
    elsewhere = address.replace(str(deployment.uuid), str(other_deployment.uuid))
    assert client.get(elsewhere).status_code == 404

    # The same inputs under an engine that gave another figure: that is the engine's, and stands first.
    with monkeypatch.context() as patched:
        patched.setattr(ss, "ENGINE_VERSION", 1)
        third, older = version(deployment, people["analyst"], before=second)
    newer = run(third)
    held = service.compared(older, newer, time_budget=60)
    assert [row["cause"] for row in held["causes"]] == ["engine"] and held["sentences"][
        0
    ].startswith("The average year: no diff")


def test_chance_in_the_draw_is_not_a_change(deployment, people):  # noqa: F811
    scenario, older = version(deployment, people["analyst"])
    held = service.compared(older, run(scenario, seed=8), time_budget=60)
    assert held["causes"] == [] and held["figures"]["average_year"]["told"] is False
    assert "no difference that can be told" in held["sentences"][0]
    assert (
        held["rest"]["average_year"]["value"]
        == held["figures"]["average_year"]["change"]
        != "0.00"
    )


def test_an_unmoved_cause_has_share_nought_and_many_causes_are_sampled_with_an_error():
    years = wc.np.random.default_rng(3).gamma(2.0, 100.0, (12, 4000))

    def value(count):
        def of(taken):
            total = (
                50.0
                + sum(years[i] for i in taken)
                + (years[0] if {1, 2} <= taken else 0.0)
            )
            held = wc.np.full((3, wc.PARTS + 1), wc.math.nan)
            held[0, 0] = wc.np.mean(total)
            held[0, 1:] = [
                wc.np.mean(wc.np.delete(total, slice(at * 200, at * 200 + 200)))
                if len(taken)
                else 50.0
                for at in range(wc.PARTS)
            ]
            held[1:] = 0.0
            return held if count not in taken else of(taken - {count})

        return of

    exact = wc.shares(5, value(4))
    assert (
        exact.each[4].value[0] == 0.0
        and exact.each[4].error[0] == 0.0
        and not exact.each[4].told(0)
    )
    assert abs(sum(one.value[0] for one in exact.each) - exact.whole.value[0]) < 1e-6
    assert abs(exact.each[1].value[0] - (years[1].mean() + years[0].mean() / 2)) < 1e-6
    many = wc.shares(12, value(99))
    assert (
        many.orders
        and abs(sum(one.value[0] for one in many.each) - many.whole.value[0]) < 1e-6
    )
    # The two that work together: in half of the orders one of them comes second, whichever order is drawn.
    assert abs(many.each[2].value[0] - (years[2].mean() + years[0].mean() / 2)) < 1e-6
