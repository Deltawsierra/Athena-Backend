"""The collection of incidents that happened to others (assurance.economics.reading.incidents).
Every incident here is invented, and every address is under example.org.

- two reports with one reference number are one incident, and a likeness is only proposed;
- a claim never becomes confirmed by itself, and a correction replaces and keeps the older one;
- a draft made from a proposal needs a person, and a private person is refused;
- under ten confirmed amounts there is no range;
- an analyst reads and does not write, and a row that was changed is not used.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from rest_framework.test import APIClient

from assurance.economics.reading import desk, incident_words
from assurance.economics.reading.incident_models import (
    Incident,
    IncidentLoss,
    IncidentReport,
)
from assurance.economics.reading.models import (
    OutsideLicenceReview,
    OutsideRecord,
    OutsideRound,
    ReadingRewriteRefused,
)

pytestmark = pytest.mark.django_db

BASE = "/api/assurance/economics/incidents/"
OCC = "occ-enforcement-actions"


@pytest.fixture
def admin():
    return get_user_model().objects.create_user(username="incident-admin", password="x", role="admin")


@pytest.fixture
def send(admin):
    client = APIClient()
    client.force_authenticate(admin)

    def call(path="", body=None, status=None):
        answer = client.get(BASE + path) if body is None else client.post(BASE + path, body, format="json")
        assert answer.status_code == (status or (200 if body is None else 201)), answer.content
        return json.loads(answer.content)

    return call


def _facts(name="Example Parcel Company", **other):
    return {
        "who": {"name": name, "is": "organisation"}, "happened": {"about": "2025-03"}, "became_known": {"on": "2025-04-02"},
        "kind": "data_leak", "ai": {"part": "not_known"}, "industry": "retail", "size": "not_known", "country": "NL", **other,
    }


def _report(number=None, published="2025-04-02", **other):
    return {
        "source": "Example News", "address": "https://news.example.org/1", "publisher": "Example News",
        "published": {"on": published}, "extract": "", "states": _facts(),
        "licence": {"state": "not_reviewed", "extract_limit": 0, "words": ""},
        "marks": [{"issuer": "Example Authority", "number": number}] if number else [], **other,
    }


def _loss(report, exact, standing="confirmed", said_by="authority", **other):
    return {
        "report": report, "standing": standing, "said_by": said_by, "amount": {"currency": "EUR", "exact": exact},
        "holds": ["fine"], "stage": "decided", "leaves_out": "what the response cost", **other,
    }


def test_two_reports_of_one_incident_are_one_entry_and_a_likeness_is_only_proposed(send):
    first = send(body=_report("EX-1"))
    second = send(body=_report("EX-1", source="Example Gazette", marks=[{"issuer": "example  AUTHORITY", "number": "EX-1"}]))
    assert second["uuid"] == first["uuid"] and len(second["reports"]) == 2
    alike = send(body=_report())
    assert alike["uuid"] != first["uuid"] and [m["uuid"] for m in alike["may_be_the_same"]] == [first["uuid"]]
    assert len(send()["incidents"]) == 2
    joined = send(f"{alike['uuid']}/join/", {"into": first["uuid"], "why": "the same letter to customers"})
    assert joined["uuid"] == first["uuid"] and len(joined["reports"]) == 3 and joined["may_be_the_same"] == []
    assert len(send()["incidents"]) == 1
    assert send(f"{first['uuid']}/join/", {"into": alike["uuid"], "why": "again"}, 409)["code"] == "incident_same_entry"
    person = _report(states=_facts(who={"name": "A Person", "is": "private_person"}))
    assert send(body=person, status=400)["code"] == "incident_names_a_person"
    assert send(body=_report(extract="Too much"), status=400)["code"] == "incident_extract_over_limit"


def test_a_claim_is_never_confirmed_by_itself_and_a_correction_keeps_the_older_one(send):
    entry = send(body=_report())
    path, early = f"{entry['uuid']}/losses/", entry["reports"][0]["uuid"]
    boast = _loss(early, "9000000", "claimed", "attacker", holds=["ransom"], stage="demanded")
    claimed = send(path, boast)
    assert claimed["as_known"]["cost"] == "not_known"
    assert [loss["standing"] for loss in claimed["as_known"]["beside"]] == ["claimed"]
    claim = claimed["losses"][0]["uuid"]
    for body, code in (
        ({**boast, "standing": "confirmed"}, "incident_claim_stays_a_claim"),
        (_loss(early, "9000000", said_by="press"), "incident_not_theirs_to_confirm"),
        (_loss(early, "9000000", stage="demanded"), "incident_demand_is_not_a_loss"),
        (_loss(early, "10", corrects=claim), "incident_correction_changes_standing"),
    ):
        assert send(path, body, 400)["code"] == code
    with pytest.raises(IntegrityError), transaction.atomic():  # the database holds it too
        IncidentLoss(report=IncidentReport.objects.get(uuid=early), standing="confirmed", said_by="attacker", said={},
                     recorded_by_ref="user:1").save()

    fined = send(path, _loss(early, "120000"))["as_known"]["cost"]
    late = send(f"{entry['uuid']}/reports/", _report(published="2025-09-01"))["reports"][1]["uuid"]
    now = send(path, _loss(late, "12000", corrects=fined["uuid"]))
    assert now["as_known"]["cost"]["amount"] == {"currency": "EUR", "exact": "12000.00"}
    older = next(loss for loss in now["losses"] if loss["uuid"] == fined["uuid"])
    assert (older["standing"], older["stated_as"], older["amount"]["exact"]) == ("corrected", "confirmed", "120000.00")
    # On a day before the correction was published, the older amount was what was known.
    assert send(f"{entry['uuid']}/?on=2025-08-31")["as_known"]["cost"]["amount"]["exact"] == "120000.00"
    assert send(f"{entry['uuid']}/?on=2025-01-01")["as_known"] | {"rule": ""} == {
        "on": "2025-01-01", "cost": "not_known", "beside": [], "rule": ""}


def _proposal(admin, number, extract):
    review = OutsideLicenceReview.objects.filter(source_key=OCC).first() or desk.record_review(admin, OCC, {
        "state": "reviewed_allowed", "words": "Reuse is allowed.", "extract_limit": 200, "reason": "read whole"})
    now = datetime(2026, 9, 18, tzinfo=UTC)
    record = OutsideRecord(
        round=OutsideRound.objects.create(number=number, begun_at=now, lapses_at=now), source_key=OCC, lane="proposal",
        address=review.address, read_at=now, published_at=now, licence_state="reviewed_allowed", licence_review=review,
        answer_digest="sha256:0", content_digest=f"sha256:{number}", item_digest=f"sha256:{number}",
        link="https://authority.example.org/1.pdf", extract=extract, state="waiting",
    )
    record.save()
    return {"record": str(record.uuid)}


def test_a_draft_from_a_proposal_needs_a_person(send, admin):
    line = "Bank Name: Example National Bank; Docket Number: EX-7; Type of Action: Civil Money Penalty; Amount: $5"
    draft = send("drafts/", _proposal(admin, 1, line))
    (report,) = draft["reports"]
    assert (draft["state"], draft["facts"]["who"]["name"]) == ("draft", "Example National Bank")
    assert draft["losses"] == [] and report["licence"]["state"] == "reviewed_allowed" and report["extract"] == line
    assert send(f"{draft['uuid']}/losses/", _loss(report["uuid"], "5"), 409)["code"] == "incident_draft"
    assert send("use/")["groups"] == [] and send("use/")["left_out"]["drafts"] == 1

    accepted = send(f"reports/{report['uuid']}/accept/", {"why": "read the order", "facts": _facts(kind="rule_breach")})
    (act,) = accepted["acts"]
    assert (act["act"], act["by"], act["why"]) == ("accept", f"user:{admin.pk}", "read the order") and act["at"]
    assert accepted["state"] == "stands" and accepted["facts"]["country"] == "NL"
    assert send("use/")["groups"][0]["incidents"] == 1
    again = send(f"reports/{report['uuid']}/accept/", {"why": "twice"}, 409)
    assert again["code"] == "incident_accepted_already"
    # A second line under the same docket is a draft report of the same incident.
    assert send("drafts/", _proposal(admin, 2, line))["uuid"] == draft["uuid"]
    person = _proposal(admin, 3, "Individual Name: A Person; Docket Number: EX-8")
    assert send("drafts/", person, 400)["code"] == "incident_names_a_person"


def test_under_ten_confirmed_amounts_there_is_no_range(send):
    for n in range(1, 11):
        entry = send(body=_report(f"EX-{n}"))
        path, report = f"{entry['uuid']}/losses/", entry["reports"][0]["uuid"]
        send(path, _loss(report, "99999999", "claimed", "attacker"))
        if n == 10:
            (group,) = send("use/")["groups"]
            (amounts,) = group["amounts"]
            assert (group["incidents"], group["with_a_confirmed_amount"], amounts["range"]) == (10, 9, None)
        send(path, _loss(report, str(1000 * n)))
    use = send("use/")
    (amounts,) = use["groups"][0]["amounts"]
    assert amounts["range"] == {"least": "1000.00", "most": "10000.00", "years": {"from": 2025, "to": 2025, "not_known": 0}}
    assert "never what is typical" in use["statement"]


def test_only_an_admin_writes_and_a_changed_row_is_not_used(send, monkeypatch):
    monkeypatch.setenv("ATHENA_ECONOMICS_ROW_KEY", "k" * 40)
    entry = send(body=_report())
    client = APIClient()
    for role, reads in (("analyst", 200), ("viewer", 403)):
        client.force_authenticate(get_user_model().objects.create_user(username=role, password="x", role=role))
        assert (client.get(BASE).status_code, client.post(BASE, _report(), format="json").status_code) == (reads, 403)
    with pytest.raises(ReadingRewriteRefused):
        Incident.objects.all().delete()
    row = IncidentReport.objects.get()
    IncidentReport._base_manager.filter(pk=row.pk).update(said={**row.said, "states": _facts("Another Company")})
    changed = send(f"{entry['uuid']}/")
    assert set(changed) == {"uuid", "verified", "not_reported"} and changed["verified"] is False
    assert send("use/")["left_out"]["do_not_verify"] == 1


def test_every_refusal_has_its_meaning_in_the_spec():
    spec = (Path(__file__).resolve().parent.parent / "docs/economics/spec-v1.md").read_text(encoding="utf-8")
    for code, meaning in incident_words.REFUSALS.items():
        assert f"| `{code}` | {meaning} |" in spec, code
