"""Starting values made from what happened to others. Every incident here is invented.

- under ten confirmed amounts there is no value, and each incident that fits and is not used says why;
- a customer's own ledger never moves one;
- a release never changes, needs a second person, and the next one names each change with its reason;
- a scenario keeps the release it used and is told of the newer one and what it would change; a
  starting value is never evidence.
"""

# ruff: noqa: F811 -- pytest passes a fixture by its name
from __future__ import annotations

import json
from datetime import date

import pytest
from django.contrib.auth import get_user_model
from django.db import transaction

from assurance.economics.engine.parameters import ParameterRefused
from assurance.economics.models import FinancialParameter, LossEntry
from assurance.economics.reading import starting_values
from assurance.economics.reading.models import ReadingRewriteRefused
from assurance.economics.reading.starting_models import StartingRelease
from tests import test_economics_portfolio as portfolio
from tests.test_economics_portfolio import (  # noqa: F401
    _client,
    deployment,
    made,
    other_deployment,
    people,
)
from tests.test_incidents_of_others_are_collected_with_their_standing import (
    _facts,
    _report,
)
from tests.test_new_evidence_moves_a_figure_only_through_a_person import (
    _loss as _own_loss,
)

pytestmark = pytest.mark.django_db
BASE = "/api/assurance/economics/"
PACK, QUESTION = "mythos.economics.ai-pack/v1", "incident_response_cost"


def _call(client, path, body=None, status=None):
    answer = (
        client.get(BASE + path)
        if body is None
        else client.post(BASE + path, body, format="json")
    )
    assert answer.status_code == (status or (200 if body is None else 201)), (
        answer.content
    )
    return json.loads(answer.content)


def _incident(admin, at, exact, currency="USD", published="2025-04-02", **loss):
    states = _facts(name=f"Example Company {at}")
    held = _call(
        admin, "incidents/", _report(f"C-{at}", published=published, states=states)
    )
    return _call(
        admin,
        f"incidents/{held['uuid']}/losses/",
        {
            "report": held["reports"][0]["uuid"],
            "standing": "confirmed",
            "said_by": "organisation_hit",
            "amount": {"currency": currency, "exact": exact},
            "holds": ["response"],
            "stage": "paid",
            "leaves_out": "nothing is said",
            **loss,
        },
    )


def _wish(**more):
    return {
        "values": [
            {
                "pack": PACK,
                "question": QUESTION,
                "why": "what looking into a leak cost",
                "incidents": {
                    "kinds": ["data_leak"],
                    "holds": "response",
                    "currency": "USD",
                    **more,
                },
            }
        ]
    }


def _publish(admin, second, wish, because="the first release", status=201):
    read = _call(admin, "starting-values/preview/", wish, 200)
    made_of = {
        **wish,
        "digest": read["digest"],
        "note": "made up",
        "because": {one["key"]: because for one in read["changes"]},
    }
    row = _call(admin, "starting-values/", made_of)
    _call(admin, f"starting-values/{row['uuid']}/confirm/", {"why": "my own"}, 403)
    return _call(
        second, f"starting-values/{row['uuid']}/confirm/", {"why": "read whole"}, status
    )


@pytest.fixture
def admin(people):
    return _client(people["admin"])


@pytest.fixture
def second():
    return _client(
        get_user_model().objects.create_user(username="bea", password="x", role="admin")
    )


def test_ten_cases_make_a_value_and_a_customers_ledger_never_does(
    admin, second, people, deployment
):
    for at in range(9):
        _incident(admin, at, str(1000 * (at + 1)))
    _incident(admin, "other sort", "5", holds=["response", "fine"])
    _incident(admin, "claimed", "5", standing="claimed")
    before = _call(admin, "starting-values/preview/", _wish(), 200)
    (none,) = before["values"]
    assert (
        none["range"] is None
        and none["cases"] == 9
        and none["no_value_because"] == "fewer than 10 confirmed amounts"
    )
    assert sum(left["incidents"] for left in none["left_out"]) == 2

    # A customer's own confirmed losses, eleven of the very same sort: the release does not move by a digit.
    ann, root = (
        _client(people["analyst"]),
        f"/api/assurance/deployments/{deployment.uuid}/economics/losses/",
    )
    for day in range(1, 12):
        entry = ann.post(root, _own_loss(f"2025-03-{day:02d}"), format="json")
        assert (
            entry.status_code == 201
            and admin.post(
                f"{root}{entry.json()['uuid']}/confirm/", {}, format="json"
            ).status_code
            == 201
        )
    assert (
        LossEntry.objects.count() == 11
        and _call(admin, "starting-values/preview/", _wish(), 200)["digest"]
        == before["digest"]
    )

    _incident(admin, "tenth", "50000")
    (value,) = _call(admin, "starting-values/preview/", _wish(), 200)["values"]
    # By hand: the least, the middle of 5,000 and 6,000, the most; the next case lies between them 9 times in 11.
    assert value["range"] == {"low": "1000.00", "base": "5500.00", "high": "50000.00"}
    # ln(50000 / 1000) / (2 x 1.3352), the normal's point for 10 in 11.
    assert value["shape"]["distribution"]["params"]["sigma"].startswith("1.46")
    assert (value["held_between"]["times"], value["held_between"]["of"]) == (9, 11)
    assert (
        value["grade"]["source_type"] == "INDUSTRY_BENCHMARK"
        and "Small losses are seldom reported" in value["known_missing"][0]
    )
    assert _client(people["owner"]).get(BASE + "starting-values/").status_code == 403


def test_a_release_never_changes_and_the_next_one_names_each_change(
    admin, second, people, deployment, monkeypatch
):
    assert (
        "No release of starting values is in force"
        in _call(admin, "starting-values/")["says"]
    )
    for at in range(10):
        _incident(admin, at, str(1000 * (at + 1)))
    first = _publish(admin, second, _wish())
    assert first["state"] == "in_force" and first["changes"][0]["what"] == ["new"]
    row = StartingRelease.objects.get()
    with pytest.raises(ReadingRewriteRefused), transaction.atomic():
        StartingRelease.objects.update(number=9)
    with pytest.raises(ReadingRewriteRefused):
        row.save()

    entry = first["values"][0]["entry"]
    assert entry["source_type"] == "INDUSTRY_BENCHMARK" and entry[
        "evidence_ref"
    ].startswith(f"starting-value:{first['uuid']}#")
    plain = portfolio._parameter

    def stated(scenario, name, unit, *points, **more):
        if name != "pay.loss":
            return plain(scenario, name, unit, *points, **more)
        return FinancialParameter.objects.create(
            scenario=scenario,
            name=name,
            unit="money",
            currency="USD",
            source_type=entry["source_type"],
            evidence_ref=entry["evidence_ref"],
            low=entry["low"],
            base=entry["base"],
            high=entry["high"],
            effective_date=date(2026, 9, 1),
            distribution=entry["distribution"],
        )

    monkeypatch.setattr(portfolio, "_parameter", stated)
    scenario = made(deployment, people["analyst"])
    with pytest.raises(ParameterRefused, match="starting_value_is_no_evidence"):
        starting_values_as_the_customers_own(scenario)

    _incident(admin, "new", "90000")
    read = _call(admin, "starting-values/preview/", _wish(), 200)
    body = {**_wish(), "digest": read["digest"], "note": "made up", "because": {}}
    assert (
        _call(admin, "starting-values/", body, 400)["code"]
        == "starting_change_without_reason"
    )
    assert (
        _call(admin, "starting-values/", {**body, "digest": first["digest"]}, 409)[
            "code"
        ]
        == "starting_differs"
    )
    newer = _publish(admin, second, _wish(), because="one more incident was confirmed")
    (change,) = newer["changes"]
    assert (
        change["what"] == ["the range moved", "the cases changed"]
        and len(change["cases_added"]) == 1
    )
    assert (change["before"]["high"], change["after"]["high"]) == (
        "10000.00",
        "90000.00",
    ) and change["because"].startswith("one more")
    old = _call(admin, f"starting-values/{first['uuid']}/")
    assert (
        old["state"] == "older"
        and old["values"] == first["values"]
        and old["release_digest"] == first["release_digest"]
    )

    page = f"/api/assurance/deployments/{deployment.uuid}/economics/scenarios/{scenario.uuid}/outside-values/"
    ann = _client(people["analyst"])
    (told,) = ann.get(page).json()["starting_values"]
    assert (
        told["uses"]["number"] == 1
        and told["newer"]["number"] == 2
        and told["differs"]
        and told["stated"]["high"] == "10000"
    )
    drawn = ann.post(page + "worth/", {"figure": "pay.loss", "seed": 7}, format="json")
    assert drawn.status_code == 200, drawn.json()
    assert (
        float(drawn.json()["average_year"]["then"])
        > float(drawn.json()["average_year"]["now"])
        and drawn.json()["average_year"]["can_be_told"]
    )
    assert (
        FinancialParameter.objects.get(scenario=scenario, name="pay.loss").high
        == "10000"
    )  # nothing moved by itself
    assert _client(people["other"]).get(page).status_code == 404

    gone = _call(
        admin,
        f"starting-values/{newer['uuid']}/withdraw/",
        {"why": "an amount was wrong"},
    )
    assert gone["state"] == "withdrawn" and starting_values.in_force().pk == row.pk


def starting_values_as_the_customers_own(scenario):
    held = FinancialParameter.objects.get(
        scenario=scenario, name="pay.loss"
    ).as_engine()
    type(held)(
        **{
            **{
                name: getattr(held, name)
                for name in ("name", "unit", "low", "base", "high", "evidence_ref")
            },
            "source_type": "CUSTOMER_PROVIDED",
        }
    )
