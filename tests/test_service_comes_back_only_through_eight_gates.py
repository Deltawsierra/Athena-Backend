"""An incident's way back to service (``assurance.records.recoveries``, ``.recovery_reads``).

- service is called back only while all eight gates are open, or accepted by somebody else for a
  reason and until an end, and a gate nobody knows is never open and never reads "recovered";
- a step done out of turn is shown, and a recovery is not closed past an access that is left;
- service can be back while remote control is not trusted; another customer's never appears.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import recovery_gates
from assurance.models import Deployment, Finding
from assurance.records import recovery_reads as rd
from tests.assurance_record_rows import AUTHORITY, EXPLANATION, PRESERVATION

pytestmark = pytest.mark.django_db
JUDGED = ("scope", "repair_plan", "validation", "execution", "restoration")
ELSEWHERE = [{"kind": "elsewhere", "ref": "the minutes of the incident call"}]


@pytest.fixture
def world():
    users = get_user_model().objects
    people = {name: users.create_user(name, password=None, role=role) for name, role in (
        ("ada", "admin"), ("bea", "admin"), ("owner", "viewer"), ("stranger", "viewer"))}
    deployment = Deployment.objects.create(name="plant-assistant", owner=people["owner"])
    finding = Finding.objects.create(
        deployment=deployment, fingerprint="fp", finding_type="x", title="Wrote to a pump", severity="high")
    return people, deployment, finding


@pytest.fixture
def shown(monkeypatch):
    """What the recovery record says of the five gates it can judge, set by the test."""
    says = dict.fromkeys(JUDGED, "met")

    def gates_of(finding, steps, read, revisions, words=None):
        return [{"name": name, "reading": says.get(name, "not_recorded"), "why": "as recorded", "open": [], "witnesses": []}
                for name, _condition in recovery_gates.GATES]

    monkeypatch.setattr(recovery_gates, "gates_of", gates_of)
    return says


def _client(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _post(world, body, by="ada", status=201, more=""):
    people, deployment, _finding = world
    answer = _client(people[by]).post(f"/api/assurance/deployments/{deployment.uuid}/recoveries/{more}", body, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["recovery"] if status == 201 else answer.json()


def _say(world, part, says, by="ada", status=201, **more):
    if status == 201 and "supersedes" not in more:
        head = rd.heads_of(list(rd.RecoveryEntry.objects.filter(finding_ref=str(world[2].uuid)).order_by("id"))).get(part)
        more["supersedes"] = None if head is None else head.content_digest
    return _post(world, {"finding": str(world[2].uuid), "part": part, "says": says, **more}, by, status)


def _act(world, by="ada", status=201, **body):
    return _post(world, body, by, status, f"{world[2].uuid}/acts/")


def _until(days=7):
    return (timezone.now() + timedelta(days=days)).isoformat()


def _all_open(world, skip=()):
    ada = f"user:{world[0]['ada'].pk}"
    for part, more in (
        ("authority", {"document": {**AUTHORITY, "in_charge": ada}, "rests_on": ELSEWHERE}),
        ("preservation", {"document": PRESERVATION, "rests_on": ELSEWHERE}), ("explanation", {"document": EXPLANATION}),
        *((name, {}) for name in JUDGED)):
        if part not in skip:
            _say(world, part, "open", **more)


def test_service_is_back_only_while_every_gate_is_open_or_accepted(world, shown):
    ada = f"user:{world[0]['ada'].pk}"
    _all_open(world, skip=("preservation", "validation"))
    # A person's word does not outweigh the record, and "not known" opens nothing.
    shown["validation"] = "not_met"
    assert _say(world, "validation", "open", status=409)["code"] == "record_does_not_show_it"
    _say(world, "validation", "not_open", why="The attack was not sent again.")
    read = _say(world, "preservation", "not_known", why="Nobody can say whether the disk was copied.")
    assert (read["open_count"], read["recovered"]) == (6, False)
    assert _say(world, "service", "back", owner=ada, status=409)["code"] == "gates_not_open"
    # Not by whoever said the word, and not without a reason and an end.
    ask = {"act": "accept_gate", "subject": "preservation", "why": "The logs are enough.", "until": _until()}
    assert _act(world, status=409, **ask)["code"] == "agreed_by_the_writer"
    assert _act(world, "bea", 400, act="accept_gate", subject="preservation")["code"] == "reason_missing"
    _act(world, "bea", **ask)
    _act(world, "bea", **{**ask, "subject": "validation"})
    read = _say(world, "service", "back", owner=ada)
    assert read["service"]["reads"] == "back" and read["accepted_count"] == 2
    assert not read["recovered"] and "ecovered" not in read["headline"], read["headline"]
    assert read["gates"][1]["reads"] == "not known"
    # The acceptance ends, and with it the word that called service back.
    [later] = rd.serve(world[1], [world[2]], at=timezone.now() + timedelta(days=8))
    assert later["service"]["reads"] == rd.NO_LONGER and "preservation" in later["service"]["because"]


def test_service_can_be_back_while_remote_control_is_not_trusted_and_a_word_replaced_says_why(world, shown):
    people, *_ = world
    _all_open(world)
    _say(world, "remote_control", "not_trusted", why="The jump host was not rebuilt.", owner=f"user:{people['bea'].pk}")
    read = _say(world, "service", "back", owner=f"user:{people['ada'].pk}")
    assert (read["service"]["reads"], read["remote_control"]["reads"]) == ("back", "not trusted yet")
    assert (read["service"]["owner"]["name"], read["remote_control"]["owner"]["name"]) == ("ada", "bea")
    assert not read["recovered"] and read["headline"].endswith("and remote control is not trusted yet.")
    assert _say(world, "remote_control", "trusted", rests_on=ELSEWHERE, status=409)["code"] == "supersedes_not_head"
    head = read["remote_control"]["word"]["digest"]
    assert _say(world, "remote_control", "trusted", rests_on=ELSEWHERE, supersedes=head, status=400)["code"] == "reason_missing"
    read = _say(world, "remote_control", "trusted", rests_on=ELSEWHERE, why="It was rebuilt and tested.")
    assert read["recovered"] and read["headline"].startswith("Recovered:")
    # A gate that falls later takes the word back by itself, and is said without a digest.
    read = _post(world, {"finding": str(world[2].uuid), "part": "authority", "says": "not_known", "why": "Ada has left."})
    assert (read["recovered"], read["service"]["reads"]) == (False, rd.NO_LONGER)


def test_a_step_out_of_turn_is_shown_and_a_closure_asks_for_what_is_left(world, shown):
    _all_open(world)
    steps = [{"what": what, "gate": None} for what in ("Stop the agent", "Change the keys", "Start the agent")]
    _say(world, "runbook", "in_order", document={"steps": steps})
    _act(world, act="step_done", subject="Stop the agent")
    read = _act(world, act="step_done", subject="Start the agent")
    assert read["runbook"]["steps"][2]["done"]["before_it"] == ["Change the keys"] and read["runbook"]["out_of_turn_count"] == 1
    _say(world, "service", "back", owner=f"user:{world[0]['ada'].pk}")
    left = {"what": "the vendor's account", "held_by": "the vendor", "state": "left", "carried": None}
    way = {"way": "the same write through the old gateway", "state": "not_looked_at", "carried": None}
    closing = {"access_looked_for": "every account on the plant network", "access": [left],
               "ways_looked_for": "every route to the pump", "ways": [way]}
    refused = _say(world, "closure", "closed", document=closing, status=409)
    assert refused["code"] == "closure_incomplete"
    assert all(said in refused["detail"] for said in ("Change the keys", "the vendor's account", "the old gateway"))
    read = _act(world, act="step_done", subject="Change the keys")
    assert read["runbook"]["out_of_turn_count"] == 1, "a step done late does not hide the one done early"
    carried = {"why": "The vendor leaves in a week.", "until": _until()}
    closing = {**closing, "access": [{**left, "carried": carried}], "ways": [{**way, "state": "closed"}]}
    assert _say(world, "closure", "closed", document=closing)["closure"]["reads"] == "closed"
    [later] = rd.serve(world[1], [world[2]], at=timezone.now() + timedelta(days=8))
    assert later["closure"]["reads"] == rd.NO_LONGER and "the vendor's account" in later["closure"]["missing"][0]


def test_a_fact_rests_on_a_record_of_this_customer_and_nobody_else_reads_it(world, shown):
    people, _deployment, finding = world
    other = Finding.objects.create(
        deployment=Deployment.objects.create(name="theirs", owner=people["stranger"]), fingerprint="o", finding_type="x",
        title="Theirs", severity="low")
    fact = {"text": "The write came from the agent.", "rests_on": [{"kind": "finding", "ref": str(other.uuid)}]}
    refused = _say(world, "explanation", "open", document={"facts": [fact], "guesses": []}, status=400)
    assert refused["code"] == "evidence_unknown"
    fact["rests_on"][0]["ref"] = str(finding.uuid)
    _say(world, "explanation", "open", document={"facts": [fact], "guesses": []})
    url = f"/api/assurance/deployments/{world[1].uuid}/recoveries/"
    assert _client(people["stranger"]).get(url).status_code == 404
    assert _client(people["owner"]).post(url, {}, format="json").status_code == 403
    [read] = _client(people["owner"]).get(url).json()["recoveries"]
    assert (read["open_count"], read["gates"][0]["because"]) == (1, "nobody has said so")
    page = _client(people["owner"]).get(f"{url}{finding.uuid}/text/").content.decode()
    assert "Fact: The write came from the agent." in page and "ecovered" not in page
