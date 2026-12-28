"""Who was behind an incident, in five steps, and what is handed to police or an insurer
(``assurance.records.attribution``, ``.handoffs``).

- each step needs evidence of its own, and none follows from the one before;
- no name of a person is stored, served or handed over without a named person's yes;
- a package says what is in it and what was left out, and is served only under somebody else's yes.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from django.utils import timezone

from assurance.models import Deployment, Evidence, Finding
from assurance.records import attribution
from assurance.records.models import AttributionEntry, AttributionYes, HandoffPackage
from tests.test_an_incident_in_our_own_products_is_no_customer_finding import client_of

pytestmark = pytest.mark.django_db
NAME = "Quentin Example"


@pytest.fixture
def world():
    users = get_user_model().objects
    people = {name: users.create_user(name, password=None, role=role) for name, role in (
        ("ada", "admin"), ("bea", "admin"), ("owner", "viewer"), ("stranger", "viewer"))}
    deployment = Deployment.objects.create(name="plant-assistant", owner=people["owner"])
    finding = Finding.objects.create(deployment=deployment, fingerprint="f", finding_type="x", title="Wrote to a pump", severity="high")
    return people, deployment, finding


def _send(world, path, body, by="ada", status=201):
    people, deployment, finding = world
    answer = client_of(people[by]).post(
        f"/api/assurance/deployments/{deployment.uuid}/{path}",
        {"subject": {"kind": "finding", "ref": str(finding.uuid)}, **body}, format="json")
    assert answer.status_code == status, answer.content
    return answer.json()


def _name(world, step, value, by="ada", status=201, needs=None, **more):
    evidence = [{"needs": one, "kind": "elsewhere", "ref": f"{one} of {step}"} for one in needs or attribution.NEEDS[step]]
    return _send(world, "attributions/", {"step": step, "says": "named", "value": value, "evidence": evidence, **more}, by, status)


def _yes(world, to, by="bea", status=201, days=7, **more):
    until = (timezone.now() + timedelta(days=days)).isoformat()
    return _send(world, "attributions/yes/", {"to": to, "why": "The police asked for it.", "until": until, **more}, by, status)


def _steps(answer) -> dict:
    return {one["step"]: one["reads"] for one in answer["steps"]}


def test_each_step_needs_its_own_evidence_and_none_follows(world):
    answer = _name(world, "address", "192.0.2.7")["attribution"]
    assert _steps(answer) == {"address": "named", "account": "not known", "tool": "not known", "group": "not known", "person": "not known"}
    same = {"evidence": [{"needs": "sign_in", "kind": "elsewhere", "ref": "LOG_ENTRY  of address"}]}
    assert _name(world, "account", "svc-pump", status=409, **same)["code"] == "evidence_of_another_step"
    missing = _name(world, "group", "a group", status=400, needs=["overlap"])
    assert missing["code"] == "evidence_missing" and "publication" in missing["detail"]
    # A step falls with the record it rests on, and by itself.
    piece = Evidence.objects.create(finding=world[2], classification="technically_verified", source="engine_scan")
    here = {"evidence": [{"needs": "trace", "kind": "evidence", "ref": str(piece.uuid)}]}
    assert _steps(_name(world, "tool", "a remote shell", **here)["attribution"])["tool"] == "named"
    piece.delete()
    subject = {"subject_kind": "finding", "subject_ref": str(world[2].uuid)}
    reads = _steps(attribution.read(world[1], subject, names=True))
    assert (reads["address"], reads["tool"]) == ("named", "not known")


def test_no_name_of_a_person_is_stored_without_a_named_persons_yes(world):
    people, deployment, _finding = world
    refused = _name(world, "person", NAME, status=409)
    assert refused["code"] == "yes_missing" and NAME not in str(refused)
    _yes(world, "name_a_person", by="ada")
    assert _name(world, "person", NAME, by="ada", status=409)["code"] == "yes_missing", "not by one's own yes"
    assert not AttributionEntry.objects.exists()
    with connection.cursor() as cursor:
        for table in (AttributionEntry, AttributionYes, HandoffPackage):
            cursor.execute(f'SELECT * FROM "{table._meta.db_table}"')
            assert NAME not in str(cursor.fetchall())
    _yes(world, "name_a_person")
    assert _name(world, "person", NAME)["attribution"]["steps"][4]["value"] == NAME
    url = f"/api/assurance/deployments/{deployment.uuid}/attributions/"
    assert NAME not in client_of(people["owner"]).get(url).content.decode(), "an admin alone is told the name"
    assert client_of(people["stranger"]).get(url).status_code == 404
    subject = {"subject_kind": "finding", "subject_ref": str(world[2].uuid)}
    later = attribution.read(deployment, subject, timezone.now() + timedelta(days=8), names=True)["steps"][4]
    assert (later["reads"], later["value"], later["because"]) == ("not known", None, attribution.NO_YES)


def test_a_package_says_what_is_left_out_and_waits_for_somebody_elses_yes(world):
    people, deployment, _finding = world
    _name(world, "address", "192.0.2.7")
    _yes(world, "name_a_person")
    _name(world, "person", NAME)
    ask = {"to": "police", "to_name": "the district's desk", "holds": ["incident", "address"], "left_out": {}}
    silent = _send(world, "handoffs/", ask, status=400)
    assert silent["code"] == "left_out_in_silence" and "person" in silent["detail"]
    assert _send(world, "handoffs/", {**ask, "holds": ["incident", "tool"]}, status=409)["code"] == "nothing_on_record"
    made = _send(world, "handoffs/", {**ask, "left_out": {"person": "It is not proven to us."}})["package"]
    left = {one["what"]: one["why"] for one in made["left_out"]}
    assert left["person"] == "It is not proven to us." and left["tool"].startswith("not known")
    url = f"/api/assurance/deployments/{deployment.uuid}/handoffs/{made['package']}/text/"
    ada = client_of(people["ada"])
    assert (ada.get(url).status_code, made["may_be_handed_over"]) == (409, False)
    assert _yes(world, "hand_over", by="ada", status=409, package=made["digest"])["code"] == "agreed_by_the_writer"
    _yes(world, "hand_over", package=made["digest"])
    page = ada.get(url).content.decode()
    assert "192.0.2.7" in page and "bea said yes" in page and "It is not proven to us." in page and NAME not in page
    assert client_of(people["owner"]).get(url).status_code == 403
