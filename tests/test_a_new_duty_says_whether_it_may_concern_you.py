"""New duties to report and official amounts (assurance.economics.ahead, .reading.watches,
.reading.incidents): a duty whose fit is not known says so; a person records it at the route
that exists; what one customer states moves nothing for another; a rule the desk proposed
counts once a person read it; a fine that is demanded, under appeal or lifted is not a cost.
Every entry is invented, every address under example.org."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.economics.reading.models import (
    OutsideLicenceReview,
    OutsideRecord,
    OutsideRound,
)
from assurance.models import Deployment

pytestmark = pytest.mark.django_db
API = "/api/assurance/"
RULES = "federal-register-cyber-incident"


def _client(name, role):
    account = get_user_model().objects.create_user(username=name, password="x", role=role)
    client = APIClient()
    client.force_authenticate(account)
    return account, client


@pytest.fixture
def send():
    client = _client("duty-admin", "admin")[1]

    def call(path, body=None, status=None):
        answer = client.get(API + path) if body is None else client.post(API + path, body, format="json")
        assert answer.status_code == (status or (200 if body is None else 201)), answer.content
        return json.loads(answer.content)

    return call


def _says(starts, **other):
    return {
        "issuer": "Example Authority", "name": "Example Incident Rule", "version": "1", "jurisdiction": "EU",
        "tier": "regulation", "from": starts, "standing": "adopted",
        "concerns": {"as_published": "Banks that use AI", "industries": ["banking"], "where": ["EU"], "systems": "all"},
        "report": {"what": "a serious incident", "by_when": "72 hours after it is known", "to_whom": "Example Authority"},
        **other,
    }


def test_a_duty_with_an_unknown_fit_says_so_and_a_person_records_it(send):
    account, own = _client("duty-owner", "viewer")
    mine = Deployment.objects.create(name="Mine", owner=account)
    other = Deployment.objects.create(name="Other", owner=_client("duty-other", "viewer")[0])
    starts = (timezone.now().date() + timedelta(days=90)).isoformat()

    # The desk's proposal becomes a draft, and counts nowhere until a person says what it says.
    review = OutsideLicenceReview.objects.create(
        source_key=RULES, address="https://rules.example.org/feed", before="not_reviewed", state="reviewed_allowed",
        words="any person may republish", extract_limit=0, reason="invented", recorded_by_ref="user:0")
    now = datetime.now(UTC)
    record = OutsideRecord.objects.create(
        round=OutsideRound.objects.create(number=1, begun_at=now, lapses_at=now), source_key=RULES, lane="proposal",
        address="https://rules.example.org/feed", read_at=now, licence_state="reviewed_allowed", licence_review=review,
        answer_digest="sha256:0", content_digest="sha256:1", item_digest="sha256:2", link="https://rules.example.org/1",
        state="waiting")
    draft = send("economics/watches/drafts/", {"record": str(record.uuid)})
    where = f"deployments/{mine.uuid}/economics/"
    assert send(where + "duties/")["duties"] == []
    accept = f"economics/watches/drafts/{draft['uuid']}/accept/"
    send(accept, {"says": _says({"on": starts})})
    assert send(accept, {"says": _says({"on": starts})}, 409)["code"] == "watch_accepted_already"

    held = send(where + "duties/")
    assert held["duties"][0]["fit"]["says"] == "not known whether it concerns you" and "no legal advice" in held["reads_as"]
    assert "industry: it is published for banking, and yours is not recorded" in held["duties"][0]["fit"]["because"]
    send(where + "about/", {"industry": "banking", "countries": ["DE"], "systems": "not_known"})
    held = send(where + "duties/")["duties"][0]
    assert held["fit"]["answer"] == "may_concern_you"
    # Another customer's answer did not move, and neither sees the other's.
    theirs = send(f"deployments/{other.uuid}/economics/duties/")["duties"][0]
    assert theirs["fit"]["answer"] == "not_known"
    assert own.get(f"{API}deployments/{other.uuid}/economics/about/").status_code == 404
    assert own.get(f"{API}deployments/{other.uuid}/economics/dates-ahead/").status_code == 404

    dates = send(where + "dates-ahead/")["dates"]
    assert [(one["what"], one["on"]) for one in dates] == [("duty", starts)]
    assert held["recorded_as"] is None and mine.legal_obligations.count() == 0
    send(held["to_record"]["at"].removeprefix(API), held["to_record"]["body"])
    assert send(where + "duties/")["duties"][0]["recorded_as"] == str(mine.legal_obligations.get().uuid)
    assert [one["what"] for one in send(where + "dates-ahead/")["dates"]] == ["obligation"]


def test_a_fine_that_is_demanded_under_appeal_or_lifted_is_not_a_cost(send):
    entry = send("economics/incidents/", {
        "source": "Example News", "address": "https://news.example.org/1", "publisher": "Example News",
        "published": {"on": "2026-02-01"}, "extract": "", "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
        "states": {"who": {"name": "Example Bank", "is": "organisation"}, "happened": "not_known", "became_known": "not_known",
                   "kind": "rule_breach", "ai": {"part": "not_known"}, "industry": "banking", "size": "not_known",
                   "country": "DE"}})

    def amount(stage, status=201, **other):
        return send(f"economics/incidents/{entry['uuid']}/losses/", {
            "report": entry["reports"][0]["uuid"], "standing": "confirmed", "said_by": "authority", "holds": ["fine"],
            "amount": {"currency": "EUR", "exact": "1000000"}, "stage": stage, "leaves_out": "legal cost", **other}, status)

    assert amount("demanded", standing="reported")["as_known"]["cost"] == "not_known"
    assert amount("demanded", 400)["code"] == "incident_demand_is_not_a_loss"
    decided = amount("decided")
    assert decided["as_known"]["cost"]["stage"] == "decided"
    assert amount("under_appeal", 409)["code"] == "incident_names_no_amount"
    known = amount("under_appeal", corrects=decided["losses"][-1]["uuid"])["as_known"]
    assert known["cost"] == "not_known" and known["beside"][0]["stage"] == "under_appeal"
