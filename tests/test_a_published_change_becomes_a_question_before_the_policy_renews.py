"""The watch over insurers' policies for AI (assurance.economics.ahead, .reading.watches): a
published change before a renewal becomes a question for the broker, with the scenario that
rests on the policy and the money from the check; nothing says that it applies; a customer
sees none of another's policies. Every entry is invented, every address under example.org."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from assurance.economics.models import SimulationResult
from tests.test_economics_pack_builds import (  # noqa: F401 - fixtures
    _client,
    deployment,
    people,
)
from tests.test_what_a_policy_says_about_ai import world

WATCHES = "/api/assurance/economics/watches/"


def _entry(in_short, starts, standing="filed", kinds=("cyber",), **other):
    return {
        "about": "insurance", "source": "Example Filings", "address": "https://filings.example.org/7",
        "publisher": "Example Office", "published": {"on": "2026-01-05"}, "extract": "",
        "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
        "says": {"who": "Example Mutual", "form": "EX 40 47", "what": "new_exclusion", "in_short": in_short,
                 "from": starts, "policy_kinds": list(kinds), "where": "not_known", "standing": standing},
        **other,
    }


@pytest.mark.django_db
def test_a_change_before_a_renewal_is_a_question_and_nothing_says_that_it_applies(deployment, people):  # noqa: F811
    analyst = _client(people["analyst"])
    admin = _client(get_user_model().objects.create_user(username="watch-admin", password="x", role="admin"))
    world(deployment, analyst)
    today = timezone.now().date()
    renews, later = today + timedelta(days=60), today + timedelta(days=400)
    root = f"/api/assurance/deployments/{deployment.uuid}/economics/"

    def post(client, address, body, status=201):
        answer = client.post(address, body, format="json")
        assert answer.status_code == status, answer.content
        return json.loads(answer.content)

    def read(path):
        answer = analyst.get(root + path)
        assert answer.status_code == 200, answer.content
        assert "applies to you" not in answer.content.decode().lower()
        return answer.json()

    post(admin, WATCHES, _entry("Losses from generative AI are left out", {"on": today.isoformat()}))
    announced = post(admin, WATCHES, _entry("AI agents need a named owner", "not_known", "announced"))
    post(admin, WATCHES, _entry("Starts after the renewal", {"on": later.isoformat()}))
    post(admin, WATCHES, _entry("Another kind of policy", "not_known", kinds=("crime",)))
    post(analyst, WATCHES, _entry("An analyst does not write", "not_known"), 403)
    assert [one["policy"] for one in read("insurance-watch/")["not_compared"]] == ["cyber", "service"]

    before = SimulationResult.objects.count()
    post(analyst, root + "insurance-check/", {
        "parameter_set": "pack_set", "policy": "cyber", "kind": "cyber", "renews_on": renews.isoformat(),
        "passages": [{"place": "2.1", "words": "Outages of any cause", "kinds": ["business_interruption"], "says": "covered"}]})
    held = read("insurance-watch/")["policies"][0]
    assert held["says"] == (f"Before your cyber policy renews on {renews.day} {renews:%B} {renews.year} there are 2 changes "
                            "you may be asked about.")
    assert [one["in_short"] for one in held["after_this_renewal"]] == ["Starts after the renewal"]
    money = held["rests_on_it"][0]["money"]
    assert money["known"] and float(money["at_stake"]) > 0

    asked = [one for one in read("insurance-check/")["questions"] if "published_change" in one]
    assert len(asked) == 2 and "Losses from generative AI are left out" in asked[0]["question"]
    assert money["at_stake"] in asked[0]["at_stake"]
    assert read("dates-ahead/")["dates"][0]["on"] == renews.isoformat()

    # Withdrawn, a change is asked about no more; the entry before it stays on record.
    post(admin, WATCHES, _entry("AI agents need a named owner", "not_known", "withdrawn", replaces=announced["uuid"]))
    assert "there is 1 change you may be asked about" in read("insurance-watch/")["policies"][0]["says"]
    assert json.loads(admin.get(f"{WATCHES}{announced['uuid']}/").content)["state"] == "replaced"
    assert SimulationResult.objects.count() == before

    stranger = _client(get_user_model().objects.create_user(username="watch-stranger", password="x", role="viewer"))
    for path in ("insurance-watch/", "about/", "duties/", "dates-ahead/"):
        assert stranger.get(root + path).status_code == 404
    assert stranger.get(WATCHES).status_code == 403
