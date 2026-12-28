"""What else is taken over from outside: a study's range becomes a starting value only with ten cases behind it, a
rate shows an amount in the other currency and converts nothing, a share price stands apart from money lost, and a
bill test's own price list is held against the published price. All but the recorded rates is invented."""

# ruff: noqa: F811 -- pytest passes a fixture by its name
from __future__ import annotations

import json

import pytest

from assurance.economics.reading import desk, rounds
from assurance.economics.reading.models import OutsideRecord
from assurance.models import Deployment
from tests.test_a_money_test_gives_an_estimate_and_never_a_frequency import (
    SYSTEM,
    _file,
)
from tests.test_economics_portfolio import _client, people  # noqa: F401
from tests.test_the_reading_desk_reads_only_what_was_allowed import (  # noqa: F401
    ECB,
    Recorded,
    three,
)

pytestmark = pytest.mark.django_db
BASE = "/api/assurance/economics/"


def _send(client, path, body, status=201):
    answer = client.post(BASE + path, body, format="json")
    assert answer.status_code == status, answer.content
    return json.loads(answer.content)


def _typed(about, says, **more):
    return {
        "about": about,
        "says": says,
        "source": "Example Study",
        "address": "https://study.example.org/1",
        "publisher": "Example Institute",
        "published": {"on": "2026-06-01"},
        "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
        **more,
    }


def test_a_study_needs_ten_cases_and_a_share_price_stands_apart(people):
    ada = _client(people["admin"])
    question = {
        "pack": "mythos.economics.ai-pack/v1",
        "question": "incident_response_cost",
    }
    says = {
        **question,
        "currency": "EUR",
        "low": "10",
        "base": "40",
        "high": "90",
        "range_is": "nine of ten cases lay in it",
        "industries": ["retail"],
        "sizes": ["small"],
        "countries": ["DE"],
        "from_year": 2021,
        "to_year": 2024,
        "missing": "firms that did not answer",
    }
    few, many = (
        _send(ada, "outside-values/", _typed("study", {**says, "cases": cases}))["uuid"]
        for cases in (9, 40)
    )
    for study, held in ((few, None), (many, {"low": "10", "base": "40", "high": "90"})):
        (value,) = _send(
            ada,
            "starting-values/preview/",
            {"values": [{**question, "why": "it asked the same", "study": study}]},
            200,
        )["values"]
        assert value["range"] == held and (value["no_value_because"] is None) == (
            held is not None
        )

    from tests.test_incidents_of_others_are_collected_with_their_standing import _report

    incident = _send(ada, "incidents/", _report("C-1"))["uuid"]
    fell = _send(
        ada,
        "outside-values/",
        _typed(
            "share_price",
            {
                "incident": incident,
                "low": "-6",
                "high": "-1",
                "days": 5,
                "against": "the index of its exchange",
            },
        ),
    )
    assert "never added to an amount" in fell["says"]["stands_apart"]
    assert (
        json.loads(ada.get(f"{BASE}incidents/{incident}/").content)["as_known"]["cost"]
        == "not_known"
    )


def test_a_rate_is_a_reading(people, three):
    desk.record_review(
        people["admin"],
        ECB,
        {
            "state": "reviewed_allowed",
            "words": "free use",
            "extract_limit": 0,
            "reason": "read",
        },
    )
    desk.record_switch(people["admin"], ECB, {"on": True, "reason": "wanted"})
    rounds.run(Recorded())
    from assurance.economics.models import FXObservation

    row, ada = (
        FXObservation.objects.filter(quote_currency="USD")
        .order_by("effective_date")
        .last(),
        _client(people["admin"]),
    )
    taken = _send(
        ada,
        "outside-values/take/",
        {
            "record": str(OutsideRecord.objects.get().uuid),
            "which": {
                "base": "EUR",
                "quote": "USD",
                "on": row.effective_date.isoformat(),
            },
        },
    )
    assert (
        float(taken["says"]["rate"]) == float(row.rate)
        and taken["publisher"] == "European Central Bank"
    )
    both = json.loads(
        ada.get(
            BASE + "outside-values/beside/",
            {"amount": "100", "currency": "EUR", "rate": taken["uuid"]},
        ).content
    )
    assert both["as_stated"] == {"amount": "100.00", "currency": "EUR"}
    assert both["in_the_other_currency"] == {
        "amount": f"{100 * row.rate:.2f}",
        "currency": "USD",
    }


def test_a_bill_tests_own_price_list_is_held_against_the_published_one(people):
    system = Deployment.objects.create(
        name="shop-agent", owner=people["owner"], uuid=SYSTEM
    )
    ada, root, file = (
        _client(people["admin"]),
        f"/api/assurance/deployments/{system.uuid}/economics/",
        _file("bill"),
    )
    run = next(row["run"] for row in file["parameters"])
    took = ada.post(
        root + "measured-values/",
        {
            "file": file,
            "run": run,
            "because": "our cap",
            "cap": {"amount": file["budget"], "currency": "USD"},
            "normal_use": {"amount": "0", "currency": "USD"},
        },
        format="json",
    )
    assert took.status_code == 201 and took.json()["said"]["price_list"] == {
        "currency": "USD",
        "in": "3",
        "out": "15",
    }, took.json()
    _send(
        ada,
        "outside-values/",
        _typed(
            "ai_price",
            {
                "provider": "Example AI",
                "model": "large",
                "currency": "USD",
                "in": "2.50",
                "out": "15",
                "from": {"on": "2026-05-01"},
                "look_again_after_days": 1,
            },
        ),
    )
    held = ada.post(
        root + "ai-prices/",
        {
            "provider": "example ai",
            "model": "Large",
            "of": {"value_from_test": took.json()["value"]},
            "on": "2026-04-01",
            "because": "the test's own list",
        },
        format="json",
    )
    assert (
        held.status_code == 201
        and held.json()["differs"] is True
        and held.json()["price"]["in"] == "3"
    ), held.json()
