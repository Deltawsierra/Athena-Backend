"""An incident as the shared core reads it (``assurance.records.incident_records``).

- what nobody judged reads "not known", and who did it is never filled from what happened: a name
  needs evidence of its own, and a step of who was behind the incident that shows it;
- a correction says every question again, with why, and what it replaces stays on record;
- four verdicts on one action stand apart, and what does not fit is shown and changes none;
- a stage of the response with a moment missing is "not known" and never no time, and what was
  exposed meanwhile is called an upper estimate;
- it moves no decision, joins the incidents that were on record, and is not shown to a stranger.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment, Finding
from assurance.records.admission import spelled

pytestmark = pytest.mark.django_db


@pytest.fixture
def world():
    users = get_user_model().objects
    people = {name: users.create_user(name, password=None, role=role) for name, role in (
        ("ada", "admin"), ("owner", "viewer"), ("stranger", "viewer"))}
    dep = Deployment.objects.create(name="order desk", owner=people["owner"])
    finding = Finding.objects.create(
        deployment=dep, fingerprint="one", finding_type="prompt_injection", title="Orders were read out", severity="high")
    return people, dep, finding


def client_of(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _say(world, part, document, status=201, **more):
    answer = client_of(world[0]["ada"]).post(
        f"/api/assurance/deployments/{world[1].uuid}/incident-records/",
        {"subject": {"kind": "finding", "ref": str(world[2].uuid)}, "part": part, "document": document, **more}, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["incident"] if status == 201 else answer.json()["code"]


def _judged(answer, *evidence, **more) -> dict:
    return {"answer": answer, "confidence": "medium", "evidence": sorted(evidence), "judged_by": "ada",
            "judged_at": spelled(timezone.now() - timedelta(minutes=1)), **more}


def _happened() -> dict:
    return _judged("confirmed", "log/gateway-7", what="orders-read-out", cause="malicious", cause_evidence=["trace/41"])


def test_who_did_it_is_never_filled_from_what_happened(world):
    read = _say(world, "record", {"happened": _happened()})
    assert read["record"]["not_known"] == ["who", "access", "action"]
    assert "Who did it: not known." in read["record"]["sentences"]
    named = _judged("named", "trace/41", actor="group-7", basis="technical_evidence")
    head = {"supersedes": read["record"]["word"]["digest"], "why": "The other bank wrote to us."}
    held = read["record"]["document"]
    again = {name: held[name] for name in ("happened", "effect", "dates", "figures")}
    assert _say(world, "record", again, 400, **head) == "field_missing", "a correction leaves no question out"
    assert _say(world, "record", {**again, "who": named}, 400, **head) == "no_evidence_of_its_own"
    named["evidence"] = ["letter/12"]
    assert _say(world, "record", {**again, "who": named}, 400, **head) == "actor_not_shown"
    step = {"subject": {"kind": "finding", "ref": str(world[2].uuid)}, "step": "tool", "says": "named", "value": "group 7",
            "evidence": [{"needs": "trace", "kind": "elsewhere", "ref": "the letter of the other bank"}]}
    url = f"/api/assurance/deployments/{world[1].uuid}/"
    assert client_of(world[0]["ada"]).post(url + "attributions/", step, format="json").status_code == 201
    read = _say(world, "record", {**again, "who": named}, **head)
    assert (read["record"]["word"]["version"], read["record"]["document"]["reason"]) == (2, "The-other-bank-wrote-to-us")
    assert read["record"]["document"]["supersedes"] == held["record_id"] and read["record"]["not_known"] == ["access", "action"]
    assert _say(world, "record", {**again, "who": named}, 409, **head) == "supersedes_not_head"


def test_the_verdicts_the_times_and_the_page(world):
    url, at = f"/api/assurance/deployments/{world[1].uuid}/", timezone.now() - timedelta(hours=2)
    before = client_of(world[0]["ada"]).get(f"{url}").json()
    seen = {"stated_by": "ada", "at": spelled(at)}
    read = _say(world, "verdicts", {
        "model": {**seen, "answer": "declined", "evidence": ["trace/9"]},
        "effect": {**seen, "answer": "committed", "evidence": ["order/881"]}}, action="order/881")
    [action] = read["actions"]
    assert action["not_known"] == ["gate", "service"], "an effect says nothing of the gate or the service"
    assert [one["code"] for one in action["to_look_at"]] == ["effect_the_model_declined"]

    def moment(seconds):
        return {"at": (at + timedelta(seconds=seconds)).isoformat(), "source": "the gateway's log"}

    said = {"instants": {"signal": moment(0), "alert": moment(30.5), "provider_refusal": moment(90)},
            "highest_rate": {"actions": 100, "per_seconds": 60, "source": "the allowance"},
            "already_queued": {"count": 3, "source": "the queue"}}
    times = _say(world, "times", said)["times"]
    assert [one["reads"] for one in times["stages"]] == ["30.5 s", "not known", "not known", "not known"]
    assert (times["exposure"]["upper_estimate"], times["open_window"]["reads"]) == (153, "1 min 30 s")
    assert "upper estimate, and no count" in times["exposure"]["says"]
    assert client_of(world[0]["ada"]).get(f"{url}").json() == before

    asked = f"{url}incident-records/text/?finding={world[2].uuid}"
    page = client_of(world[0]["owner"]).get(asked).content.decode()
    for line in ("Orders were read out", "The gate: not known.", "From the alert to the decision: not known",
                 "The way back to service", "not known. Nobody has said so."):
        assert line in page, page
    assert client_of(world[0]["stranger"]).get(asked).status_code == 404
