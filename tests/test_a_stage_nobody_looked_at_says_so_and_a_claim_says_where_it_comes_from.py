"""What was looked at, by running copy and stage (``assurance.records.stages``), and where the
evidence behind a claim comes from (``assurance.claim_place``): never more than the record gives."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from assurance import claim_place, observed_outcomes
from assurance.models import AssuranceClaim, Deployment
from assurance.records import collected, stages
from tests import assurance_record_rows as rows

OTHER = "sha256:" + "9" * 64


def _look(deployment, stage, copy="copy-1", answers=("held", "did_not_hold"), artifact=rows.NEW, minutes=-10.0) -> dict:
    return {
        "schema": stages.SCHEMA, "deployment": str(deployment.uuid), "software": "payments-api", "copy": copy, "stage": stage,
        "artifact": artifact, "seen_at": rows.at(minutes),
        "checks": [{"check": f"check-{n}", "answer": answer} for n, answer in enumerate(answers)]}


@pytest.mark.django_db
def test_each_stage_of_each_copy_reads_looked_at_or_not_with_why(monkeypatch):
    users = get_user_model().objects
    admin, owner = users.create_user("ada", role="admin"), users.create_user("owner", role="viewer")
    deployment = Deployment.objects.create(name="shop", owner=owner)
    theirs = Deployment.objects.create(name="theirs", owner=users.create_user("stranger", role="viewer"))
    monkeypatch.setattr(observed_outcomes, "load_keyring", rows.keys)
    monkeypatch.setattr(observed_outcomes, "trusted_keyring", rows.keys)
    client = APIClient()
    client.force_authenticate(user=admin)
    url = f"/api/assurance/deployments/{deployment.uuid}/"

    def send(document, workflow="stage-look", kind=collected.STAGE_LOOK, status=201):
        body = {"kind": kind, "document": document, "envelope": rows.signed(document, workflow=workflow)}
        answer = client.post(url + "collected-records/", body, format="json")
        assert answer.status_code == status, answer.content

    assert "nothing says what was looked at" in client.get(url + "stage-coverage/").json()["reads"]
    for copy, artifact in (("copy-1", rows.NEW), ("copy-2", OTHER), ("copy-3", None)):
        send(rows.sighting(deployment, copy=copy, artifact=artifact), workflow=collected.WORKFLOW, kind=collected.RUNNING_COPY)
    send(_look(deployment, "network"))
    send(_look(deployment, "host", answers=("not_run", "could_not_tell")))
    send(_look(deployment, "network", copy="copy-2"))  # made on other bytes than it runs now
    send(_look(deployment, "identity"), workflow=collected.WORKFLOW, status=400)  # signed as something else

    owner_client = APIClient()
    owner_client.force_authenticate(user=owner)
    read = owner_client.get(url + "stage-coverage/").json()
    first, second = read["copies"]  # the third was seen gone
    assert (read["copy_count"], read["gone"]) == (2, 1)
    assert (first["stages"]["network"]["reads"], first["stages"]["network"]["did_not_hold"]) == ("looked at", 1)
    assert first["stages"]["host"]["because"] == stages.NO_ANSWER
    assert first["stages"]["identity"] | {"because": stages.NOBODY} == first["stages"]["identity"]
    assert {one["reads"] for name, one in first["stages"].items() if name != "network"} == {"not looked at"}
    assert second["stages"]["network"]["because"] == stages.OTHER_BYTES
    assert read["by_stage"]["network"] == {"looked_at": 1, "of": 2} and read["looked_at_on_every_stage"] == 0
    assert owner_client.get(f"/api/assurance/deployments/{theirs.uuid}/stage-coverage/").status_code == 404

    # A key that is trusted no longer takes its looks away.
    monkeypatch.setattr(observed_outcomes, "trusted_keyring", lambda: None)
    assert client.get(url + "stage-coverage/").json()["by_stage"]["network"]["looked_at"] == 0


def _word(**said) -> str:
    audit = said.pop("audit", {})
    claim = AssuranceClaim(**{
        "status": "supported", "evidence_class": "technically_verified", "environment": "production",
        "last_seen": timezone.now(), "evidence_audit": audit, **said})
    return claim_place.of_claim(claim)["word"]


def test_a_claim_never_reads_a_higher_place_than_its_record_gives(monkeypatch):
    # Production is what a deployment is called when nobody says otherwise: the word alone is no test at the customer.
    assert _word() == claim_place.PRODUCT
    passed = {"admitted": [{"uuid": "x", "outcome": "pass"}]}
    assert _word(audit=passed) == claim_place.PRODUCT, "an audit that is not current counts for nothing"
    monkeypatch.setattr("assurance.evidence_audit.audit_is_current", lambda _claim: True)
    assert _word(audit=passed) == claim_place.CUSTOMER
    assert _word(audit={"admitted": [{"uuid": "x", "outcome": "fail"}]}) == claim_place.PRODUCT
    assert _word(audit=passed, environment="staging") == claim_place.PRODUCT
    assert _word(audit=passed, environment="dev") == claim_place.LAB
    for weaker in ("configuration_verified", "document_supported", "vendor_asserted", "unknown"):
        assert _word(audit=passed, evidence_class=weaker) == claim_place.NOT_SHOWN
    assert _word(audit=passed, vendor_asserted=True) == claim_place.NOT_SHOWN
    assert _word(audit=passed, status="revoked") == _word(audit=passed, status="unknown") == claim_place.NOT_SHOWN
    assert [claim_place.of_run(*run)["word"] for run in (
        ("lab", "simulated"), ("deployment", "reported"), ("deployment", "observed"), (None, None))] == [
        claim_place.LAB, claim_place.NOT_SHOWN, claim_place.PRODUCT, claim_place.NOT_SHOWN]
