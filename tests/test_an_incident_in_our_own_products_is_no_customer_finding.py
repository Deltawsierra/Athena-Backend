"""An incident in our own products (``assurance.records.own_incidents``), and evidence that is
fresh and about this very act (``assurance.records.admission``).

- eight stages are kept apart: none follows from another, and what nobody said reads "not known";
- it is no finding, is counted in none, and moves no decision; another customer's is never shown;
- a stage that says something was put right, and remote control trusted again, take only evidence
  that is fresh and about that act, and a stage falls when something new is recorded of what happened.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance.models import Deployment, Evidence, Finding
from assurance.records.admission import spelled

pytestmark = pytest.mark.django_db
OPENED = {"part": "incident", "says": "opened", "document": {
    "title": "The gateway answered with another tenant's cache", "ours": "gateway", "name": "gateway 2"}}


@pytest.fixture
def world():
    users = get_user_model().objects
    people = {name: users.create_user(name, password=None, role=role) for name, role in (
        ("ada", "admin"), ("owner", "viewer"), ("stranger", "viewer"))}
    return people, Deployment.objects.create(name="plant-assistant", owner=people["owner"])


def client_of(user) -> APIClient:
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _url(world) -> str:
    return f"/api/assurance/deployments/{world[1].uuid}/own-incidents/"


def _say(world, body, status=201):
    answer = client_of(world[0]["ada"]).post(_url(world), body, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()["incident"] if status == 201 else answer.json()


def _stage(world, read, stage, *evidence, status=201, **more):
    head = next(one["word"] for one in read["stages"] if one["stage"] == stage)
    return _say(world, {
        "incident": read["incident"], "part": stage, "says": "reached",
        "document": {"what": f"{stage}, as the log shows", "at": None, "evidence": list(evidence)},
        "supersedes": head and head["digest"], "why": "Looked at again." if head else None, **more}, status)


def _witness(read, stage, **over) -> dict:
    asks = read["evidence_asks_for"]
    return {"what": "the process list of gateway 2", "operation": asks["operations"][stage], "generation": asks["generation"],
            "observed_at": spelled(timezone.now()), "from_cache": False, **over}


def _reads(read) -> dict:
    return {one["stage"]: one["reads"] for one in read["stages"]}


def test_no_stage_follows_from_another_and_silence_reads_not_known(world):
    read = _say(world, OPENED)
    assert set(_reads(read).values()) == {"not known"} and len(read["stages"]) == 8
    read = _stage(world, read, "done")
    assert [stage for stage, reads in _reads(read).items() if reads == "yes"] == ["done"], "done does not say it was seen"
    assert next(one["at"] for one in read["stages"] if one["stage"] == "done") is None
    assert (read["reports"]["reads"], read["jobs"]["reads"]) == ("not known", "not known")
    read = _say(world, {"incident": read["incident"], "part": "reports", "says": "listed", "document": {"expected": [
        {"who": "the gateway's own log", "what": "each cache hit", "came": "came", "at": None},
        {"who": "the watcher", "what": "a warning", "came": "did_not_come", "at": None},
        {"who": "the engine", "what": "its count", "came": "not_known", "at": None}]}})
    assert [read["reports"][name] for name in ("came", "did_not_come", "not_known")] == [1, 1, 1]
    read = _stage(world, read, "back_in_service", _witness(read, "back_in_service"))
    assert read["back_in_service_without"] == ["stopped", "contained", "checked"], "shown, and not held back"
    page = client_of(world[0]["owner"]).get(f"{_url(world)}{read['incident']}/text/").content.decode()
    assert "Which jobs were waiting: not known" in page and "It is no finding" in page


def test_it_is_no_finding_moves_no_decision_and_is_nobody_elses(world):
    people, deployment = world
    finding = Finding.objects.create(deployment=deployment, fingerprint="f", finding_type="x", title="Theirs", severity="high")
    owner, base = client_of(people["owner"]), f"/api/assurance/deployments/{deployment.uuid}/"

    def _served():
        findings = owner.get("/api/assurance/findings/").json()["results"]
        return owner.get(base).json(), [{name: one[name] for name in one if name != "receipt"} for one in findings]

    before = _served()  # but for a finding's receipt, which says when it was computed
    read = _say(world, OPENED)
    _stage(world, read, "done")
    assert _served() == before and Finding.objects.count() == 1
    # A finding's number is no number of an incident of ours, and no field takes one.
    assert _say(world, {**OPENED, "incident": str(finding.uuid)}, 400)["code"] == "subject_unknown"
    assert _say(world, {**OPENED, "finding": str(finding.uuid)}, 400)["code"] == "field_unrecognised"
    assert client_of(people["stranger"]).get(_url(world)).status_code == 404
    assert owner.post(_url(world), OPENED, format="json").status_code == 403


def test_a_stage_put_right_rests_on_fresh_evidence_about_that_stage_and_falls_with_what_is_new(world):
    read = _stage(world, _say(world, OPENED), "done")
    old = spelled(timezone.now() - timedelta(hours=25))
    for wrong in ({"operation": read["evidence_asks_for"]["operations"]["checked"]}, {"observed_at": old},
                  {"from_cache": True}, {"from_cache": None}, {"generation": 0},
                  {"observed_at": spelled(timezone.now() + timedelta(minutes=5))}):
        refused = _stage(world, read, "contained", _witness(read, "contained", **wrong), status=409)
        assert refused["code"] == "evidence_not_admitted", wrong
    assert _stage(world, read, "contained", status=409)["code"] == "evidence_not_admitted"
    # An older piece may stand beside a fresh one. It is said to be history.
    read = _stage(world, read, "contained", _witness(read, "contained"), _witness(read, "contained", observed_at=old))
    contained = next(one for one in read["stages"] if one["stage"] == "contained")
    assert contained["reads"] == "yes" and [one["answer"] for one in contained["evidence"]] == ["admitted", "historical_only"]
    read = _stage(world, read, "attempted")
    contained = next(one for one in read["stages"] if one["stage"] == "contained")
    assert contained["reads"] == "not known" and "since" in contained["because"]


def test_remote_control_is_trusted_again_only_on_a_fresh_record_of_this_incident(world):
    people, deployment = world
    finding, other = (Finding.objects.create(
        deployment=deployment, fingerprint=name, finding_type="x", title=name, severity="high") for name in ("this", "another"))
    ours, theirs, old = (Evidence.objects.create(finding=of, classification="technically_verified", source="engine_scan")
                         for of in (finding, other, finding))
    Evidence.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=2))

    def trust(piece, status):
        answer = client_of(people["ada"]).post(f"/api/assurance/deployments/{deployment.uuid}/recoveries/", {
            "finding": str(finding.uuid), "part": "remote_control", "says": "trusted", "owner": f"user:{people['ada'].pk}",
            "rests_on": [{"kind": "evidence", "ref": str(piece.uuid)}]}, format="json")
        assert answer.status_code == status, answer.content
        return answer.json()

    for piece, reason in ((theirs, "another operation"), (old, "longest age")):
        refused = trust(piece, 409)
        assert refused["code"] == "evidence_not_admitted" and reason in refused["detail"]
    assert trust(ours, 201)["recovery"]["remote_control"]["reads"] == "trusted"
