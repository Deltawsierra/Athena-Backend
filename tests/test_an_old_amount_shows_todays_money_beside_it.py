"""Values from outside: hand cases of the price index, the recorded answers of four publishers taken
over by a person, and a stated price of an AI model held against the published one.

The answers in ``fixtures/published_figures`` are what the publishers sent on 28 December 2026, cut to
a few lines. The incidents, the amounts and the customer are invented.
"""

# ruff: noqa: F811 -- pytest passes a fixture by its name
from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from assurance.economics.engine import starting
from assurance.economics.engine.feeds import FeedRefused
from assurance.economics.reading import desk, published_figures, rounds
from assurance.economics.reading import sources as listing
from assurance.economics.reading.models import OutsideRecord
from tests.test_economics_portfolio import (  # noqa: F401
    _client,
    deployment,
    made,
    other_deployment,
    people,
)

pytestmark = pytest.mark.django_db
BASE = "/api/assurance/economics/outside-values/"
RECORDED = Path(__file__).parent / "fixtures" / "published_figures"
ANSWERS = {
    "eurostat-hicp-euro-area": "hicp",
    "eurostat-hourly-labour-cost": "labour",
    "bls-cpi-u": "bls",
    "azure-openai-prices": "azure",
}


def test_an_old_amount_by_hand():
    values = {"2015": "80", "2020-01": "90", "2026-10": "99", "2026-11": "100"}
    assert starting.in_money_of(Decimal(1000), "2015", values)["today"] == Decimal(
        1250
    )  # 1000 x 100 / 80
    assert starting.in_money_of(Decimal(900), "2020-01", values)["today"] == Decimal(
        1000
    )
    assert starting.in_money_of(Decimal(995), "2026", values)["today"] == Decimal(
        1000
    )  # the mean of the months there are: 99.5
    for period in (
        None,
        "2020",
        "2014-05",
        "2027-06",
    ):  # no year, half a year of the index, before it, long after it
        held = starting.in_money_of(Decimal(900), period, values)
        assert held["today"] is None and held["because"]
    assert starting.in_money_of(Decimal(900), "2027-01", values)["today"] == Decimal(
        900
    )
    # Of 39 cases one in twenty is cut off at each end: the second from below and from above.
    held = starting.range_of([(Decimal(n), Decimal(n)) for n in range(1, 40)])
    assert (held["low"], held["base"], held["high"], held["holds"]) == (
        2,
        20,
        38,
        {"times": 36, "of": 40},
    )


class _Recorded:
    def send(self, request, key):
        source = next(one for one in listing.SOURCES if one.address == request.url)
        return (RECORDED / f"{ANSWERS[source.key]}.json").read_bytes()


@pytest.fixture
def read(people, settings):
    """The four sources read once, each after a person allowed it and switched it on."""
    held = {source["key"]: source for source in desk.sources_document()["sources"]}
    assert all(
        held[key]["licence"] == "not_reviewed" and not held[key]["switched_on"]
        for key in ANSWERS
    )
    for key in ANSWERS:
        desk.record_review(
            people["admin"],
            key,
            {
                "state": "reviewed_allowed",
                "words": "Reuse is allowed.",
                "extract_limit": 0,
                "reason": "read",
            },
        )
        desk.record_switch(people["admin"], key, {"on": True, "reason": "wanted"})
    settings.ECONOMICS_LIVE_FEEDS_ENABLED = True
    rounds.run(_Recorded())
    return {row.source_key: str(row.uuid) for row in OutsideRecord.objects.all()}


def _post(client, path, body, status=201):
    answer = client.post(path, body, format="json")
    assert answer.status_code == status, answer.content
    return json.loads(answer.content)


def test_a_person_takes_a_value_over_and_a_price_that_moved_is_said(
    read, people, deployment
):
    assert set(read) == set(ANSWERS)
    ada, ann = _client(people["admin"]), _client(people["analyst"])
    index = _post(ada, BASE + "take/", {"record": read["bls-cpi-u"], "which": {}})
    assert (
        index["says"]["values"]["2025"] == "321.943"
        and "2025-10" not in index["says"]["values"]
    )  # never published
    asked = {
        "amount": "1000",
        "currency": "USD",
        "when": "2024",
        "index": index["uuid"],
    }
    both = json.loads(ann.get(BASE + "beside/", asked).content)
    # 1000 x 336.040 / 313.689 = 1071.2521...
    assert both["as_stated"]["amount"] == "1000.00" and both["todays_money"] == {
        "amount": "1071.25",
        "currency": "USD",
        "of": "2026-11",
    }
    assert (
        both["index"]["from_value"] == "313.689"
        and both["index"]["publisher"] == "Bureau of Labor Statistics (US)"
    )
    assert (
        json.loads(ann.get(BASE + "beside/", {**asked, "when": "not_known"}).content)[
            "todays_money"
        ]
        is None
    )
    assert ann.get(BASE + "beside/", {**asked, "currency": "EUR"}).status_code == 400

    hour = _post(
        ada,
        BASE + "take/",
        {
            "record": read["eurostat-hourly-labour-cost"],
            "which": {"country": "DE", "year": "2025"},
        },
    )
    assert hour["says"]["an_hour"] == "45" and hour["a_day"]["cost"] == "360.00"
    _post(ann, BASE + "take/", {"record": read["bls-cpi-u"], "which": {}}, 403)

    which = {
        "model": "GPT-5.4 nano",
        "in": "5.4 nano Inp Gl 1M Tokens",
        "out": "5.4 nano Opt Gl 1M Tokens",
        "look_again_after_days": 30,
    }
    price = _post(
        ada, BASE + "take/", {"record": read["azure-openai-prices"], "which": which}
    )
    assert (
        price["says"]["in"],
        price["says"]["out"],
        price["look_again"]["is_due"],
    ) == ("0.2", "1.25", False)

    scenario = made(deployment, people["analyst"])
    root = f"/api/assurance/deployments/{deployment.uuid}/economics/"
    stated = _post(
        ann,
        root + "ai-prices/",
        {
            "provider": "microsoft azure",
            "model": "gpt-5.4 nano",
            "of": {"scenario": str(scenario.uuid)},
            "on": "2026-02-01",
            "because": "our bill",
            "price": {"currency": "USD", "in": "0.10", "out": "1.25"},
            "unit": {"tokens_in": 1000, "tokens_out": 200},
        },
    )
    assert stated["says"] == "The price you stated is not the published one any more."
    assert stated["price_of_a_unit"] == {
        "stated": "0.00035",
        "published": "0.00045",
    }  # by hand
    (shown,) = ann.get(f"{root}scenarios/{scenario.uuid}/outside-values/").json()[
        "prices"
    ]
    assert shown["differs"] and shown["published"]["from"] == {"on": "2026-03-01"}
    assert _client(people["other"]).get(root + "ai-prices/").status_code == 404


def test_half_a_list_is_refused():
    whole = json.loads((RECORDED / "azure.json").read_bytes())
    whole["NextPageLink"] = "https://prices.example.org/?skip=1000"
    with pytest.raises(FeedRefused, match="feed_partial"):
        published_figures.read(published_figures.AZURE, json.dumps(whole).encode())
