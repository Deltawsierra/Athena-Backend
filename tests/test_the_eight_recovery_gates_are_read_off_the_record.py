"""The eight recovery gates, from incident to service, are read off the recovery record.

A reader of a recovery could see its state, its conditions and its gaps, and not which of
the eight gates of recovery practice it had passed. Both recovery reads now serve them
(:mod:`assurance.recovery_gates`): each worked out from what is on record, none posted,
none stored. Three have no record here, and read ``not_recorded`` by name; none of the
eight ever reads as passed on nothing.
"""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from django.utils import timezone
from mythos_core import status as st
from rest_framework.test import APIClient

from assurance import incident_scope
from assurance import recovery_record as rr
from assurance.models import ClaimEvidence, RecoveryRecord
from assurance.retest_closure import record_closure_evidence
from tests import incident_scopes as scopes
from tests.incident_scopes import declare as declare_scope
from tests.repair_contracts import agree, replay
from tests.signed_chains import record_reconciliation
from tests.test_a_recovery_record_is_derived_from_its_witnesses import (
    COMPLETE,
    COVERED,
    GAP,
    WF,
    _history,
    _incident,
    _permit,
    _recorder,
    _repaired_and_tested,
    _until,
)

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("engine_keyring")]

REPO = Path(__file__).resolve().parent.parent
NAMES = ["authority", "preservation", "scope", "explanation", "repair_plan", "validation", "execution", "restoration"]
#: What an asset looked at, and one that was not, are in a coverage manifest.
SPAN = {"start": COVERED["sources"][0]["start"], "end": COVERED["sources"][0]["end"]}


def _gates(finding) -> dict[str, dict]:
    read = rr.finding_record(finding)["gates"]
    assert [(gate["gate"], gate["name"]) for gate in read] == list(enumerate(NAMES, 1))
    return {gate["name"]: gate for gate in read}


def _readings(finding) -> dict[str, str]:
    return {name: gate["reading"] for name, gate in _gates(finding).items()}


def _looked_at(*records) -> dict:
    """A manifest that required ``edr`` and each asset of ``records``, and observed them."""
    named = ["edr", *(f"asset:{record.uuid}" for record in records)]
    return {
        "sources": [{"source": one, "kind": "log", **SPAN} for one in named],
        "observations": [{"source": one, "basis": "observed", **SPAN} for one in named],
    }


def _read_back(finding, answer="applied"):
    permit = _permit(finding.deployment)
    return permit, record_reconciliation(finding.deployment, WF, permit, answer).receipt_id


# ------------------------------------------------------ worked out, from what is there


def test_an_incident_with_nothing_on_record_reads_every_gate_as_not_recorded():
    gates = _gates(_incident())
    assert {gate["reading"] for gate in gates.values()} == {"not_recorded"}
    assert all(gate["why"] and gate["condition"] and gate["witnesses"] == [] for gate in gates.values())
    assert gates["scope"]["open"] == ["scope:not_declared"]


def test_an_accepted_recovery_meets_the_five_gates_the_record_holds_and_names_the_three_it_does_not():
    finding = _incident()
    asset = scopes.asset(finding.deployment)
    declare_scope(finding, asset)
    closure = _repaired_and_tested(finding)
    owner = finding.deployment.owner
    permit, receipt = _read_back(finding)
    steps = rr.record(
        finding, by=owner, accept_until=_until(),
        body={"coverage": _looked_at(asset), "permits": [permit], "receipts": [receipt]},
    )
    assert steps[-1].state == st.RECOVERY_ACCEPTED

    gates = _gates(finding)
    assert {name: gate["reading"] for name, gate in gates.items()} == {
        "authority": "not_recorded", "preservation": "not_recorded", "scope": "met", "explanation": "not_recorded",
        "repair_plan": "met", "validation": "met", "execution": "met", "restoration": "met",
    }
    assert all(gate["open"] == [] for gate in gates.values())
    contract = finding.repair_contracts.get()
    assert gates["scope"]["witnesses"] == [
        {"kind": "scope_revision", "ref": "1"}, {"kind": "coverage", "ref": f"finding:{finding.uuid}"}]
    assert gates["repair_plan"]["witnesses"] == [{"kind": "repair_contract", "ref": str(contract.uuid)}]
    assert gates["validation"]["witnesses"] == [{"kind": "closure_evidence", "ref": str(closure.uuid)}]
    assert gates["execution"]["witnesses"] == [{"kind": "receipt", "ref": receipt}]
    assert gates["restoration"]["witnesses"] == [{"kind": "owner", "ref": f"user:{owner.pk}"}]
    # Each of the three says what no record here holds.
    for name, missing in (("authority", "authority"), ("preservation", "preserved"), ("explanation", "explanation")):
        assert gates[name]["why"].startswith("no record here holds") and missing in gates[name]["why"]


# ------------------------------------------------------------------------ gate 3


def test_the_scope_gate_names_every_item_in_scope_that_nothing_looked_at():
    """The first declared items hold nothing back, so an asset nobody looked at was named
    nowhere. The gate names it, and is met because it is in plain sight."""
    finding = _incident()
    seen, unseen = scopes.asset(finding.deployment, "seen"), scopes.asset(finding.deployment, "unseen")
    declare_scope(finding, seen, unseen)
    rr.record(finding, by=_recorder(), body={"coverage": {**_looked_at(seen), "gaps": GAP["gaps"]}})
    gate = _gates(finding)["scope"]
    assert gate["reading"] == "met"
    assert gate["open"] == ["coverage:failed_collector:edr-west", f"asset:{unseen.uuid}"]
    assert gate["why"] == "what was not examined is named: 2"


def test_an_item_a_later_revision_adds_is_unexamined_until_something_since_names_it():
    finding = _incident()
    first, later = scopes.asset(finding.deployment, "first"), scopes.asset(finding.deployment, "later")
    declare_scope(finding, first)
    rr.record(finding, by=_recorder(), body={"coverage": _looked_at(first, later)})
    assert _gates(finding)["scope"]["open"] == []
    # The look was before the item was in scope: it does not count for it, as in the record.
    declare_scope(finding, first, later)
    assert _gates(finding)["scope"]["open"] == [f"asset:{later.uuid}"]
    # Evidence of a finding on it names it.
    agree(finding)
    rr.record(finding, by=_recorder(), body={"evidence": [str(scopes.evidence_naming(later).uuid)]})
    assert _gates(finding)["scope"]["open"] == []


def test_the_scope_gate_is_not_met_where_nothing_says_what_had_to_be_looked_at():
    finding = _incident()
    asset = scopes.asset(finding.deployment)
    declare_scope(finding, asset)
    assert _gates(finding)["scope"]["reading"] == "not_recorded", "a scope with no step says nothing was examined"
    rr.record(finding, by=_recorder())
    gate = _gates(finding)["scope"]
    assert gate["reading"] == "not_met" and gate["open"] == ["coverage:no_required_source", f"asset:{asset.uuid}"]


def test_a_scope_that_cannot_be_read_does_not_meet_the_gate(monkeypatch):
    finding = _incident()
    declare_scope(finding)
    rr.record(finding, by=_recorder(), body={"coverage": COVERED})
    monkeypatch.setattr(incident_scope, "since", lambda revisions, upto=None: None)
    gate = _gates(finding)["scope"]
    assert gate["reading"] == "not_met" and gate["open"] == ["scope:unreadable"]


# ------------------------------------------------------------------- gates 5 and 6


def test_a_repair_that_is_agreed_and_not_tested_meets_the_fifth_gate_only():
    finding = _incident()
    declare_scope(finding)
    agree(finding)
    rr.record(finding, by=_recorder(), body={"coverage": COVERED})
    readings = _readings(finding)
    assert (readings["repair_plan"], readings["validation"], readings["execution"], readings["restoration"]) == (
        "met", "not_recorded", "not_recorded", "not_met")


def test_a_retest_the_closure_gate_would_not_close_on_does_not_meet_the_sixth_gate():
    finding = _incident()
    agree(finding)
    fooled = copy.deepcopy(COMPLETE)
    fooled["repaired"]["outcome"] = "failed"
    closure = record_closure_evidence(
        finding, fixtures=fooled, origin=ClaimEvidence.Origin.INDEPENDENT, content_digest="sha256:ab12",
        document=replay(finding, fooled),
    )
    rr.record(finding, by=_recorder())
    gate = _gates(finding)["validation"]
    assert gate["reading"] == "not_met" and gate["open"] == [f"closure_evidence:{closure.uuid}"]


# ------------------------------------------------------------------------ gate 7


def test_the_execution_gate_is_met_only_when_every_permitted_action_is_read_back_as_applied():
    finding = _incident()
    agree(finding)
    first, second = _permit(finding.deployment), _permit(finding.deployment)
    rr.record(finding, by=_recorder(), body={"permits": [first, second]})
    gate = _gates(finding)["execution"]
    assert gate["reading"] == "not_met" and gate["open"] == [f"permit:{first}", f"permit:{second}"]

    applied = record_reconciliation(finding.deployment, WF, first, "applied").receipt_id
    _repaired_and_tested(finding)
    rr.record(finding, by=_recorder(), body={"receipts": [applied]})
    gate = _gates(finding)["execution"]
    assert gate["reading"] == "not_met" and gate["open"] == [f"permit:{second}"]
    assert gate["why"] == "1 of 2 permitted actions have no receipt that says they were applied"


def test_a_receipt_that_says_an_action_was_not_applied_does_not_meet_the_gate():
    finding = _incident()
    permit, failed = _read_back(finding, "not_applied")
    rr.record(finding, by=_recorder(), body={"permits": [permit], "receipts": [failed]})
    gate = _gates(finding)["execution"]
    assert gate["reading"] == "not_met"
    assert gate["open"] == [f"effect_not_applied:receipt:{failed}", f"permit:{permit}"]


# ------------------------------------------------------------------------ gate 8


def test_a_restore_with_its_restrictions_named_meets_the_last_gate():
    finding = _incident()
    declare_scope(finding)
    _repaired_and_tested(finding)
    permit, receipt = _read_back(finding)
    body = {"coverage": COVERED, "permits": [permit], "receipts": [receipt], "restrictions": ["refunds-manual-only"]}
    assert rr.record(finding, by=_recorder(), body=body)[-1].state == st.RESTORED_WITH_RESTRICTIONS
    gate = _gates(finding)["restoration"]
    assert gate["reading"] == "met" and "1 restriction(s) named" in gate["why"]


def test_an_accepted_recovery_with_a_gap_left_does_not_meet_the_last_gate():
    finding = _incident()
    declare_scope(finding)
    _repaired_and_tested(finding)
    accepted = rr.record(
        finding, by=finding.deployment.owner, body={"coverage": COVERED, "gaps": ["edr-west-offline"]}, accept_until=_until())
    assert accepted[-1].state == st.RECOVERY_ACCEPTED and accepted[-1].release == st.AUDIT_INCOMPLETE
    gate = _gates(finding)["restoration"]
    assert gate["reading"] == "not_met" and gate["open"] == ["edr-west-offline"]


def test_the_last_gate_is_read_at_the_readers_instant_and_under_the_current_scope():
    finding = _incident()
    asset = scopes.asset(finding.deployment)
    declare_scope(finding, asset)
    _repaired_and_tested(finding)
    rr.record(finding, by=finding.deployment.owner, body={"coverage": COVERED}, accept_until=_until())
    steps = rr._steps_of([finding.pk])[finding.pk]
    revisions = incident_scope.revisions_of([finding.pk])[finding.pk]

    def restoration(at):
        return rr._incident(finding, steps, revisions, at, {})["gates"][-1]["reading"]

    assert restoration(timezone.now()) == "met"
    assert restoration(timezone.now() + timedelta(days=31)) == "not_met", "an acceptance that has ended still opened the gate"
    declare_scope(finding, asset, scopes.asset(finding.deployment, "found-later"))
    assert _readings(finding)["restoration"] == "not_met", "a wider scope left the gate open"


# ----------------------------------------- nobody types one, and one moves nothing


def test_a_witness_nobody_vouches_for_meets_no_gate():
    """A step from before vouchers were recorded names nobody, and the record reads each
    of its witnesses as a gap: so do the gates."""
    finding = _incident()
    asset = scopes.asset(finding.deployment)
    declare_scope(finding, asset)
    _repaired_and_tested(finding)
    permit, receipt = _read_back(finding)
    rr.record(finding, by=_recorder(), body={"coverage": _looked_at(asset), "permits": [permit], "receipts": [receipt]})
    assert {_readings(finding)[name] for name in ("scope", "repair_plan", "validation", "execution")} == {"met"}
    RecoveryRecord._base_manager.filter(finding=finding).update(support=None)
    gates = _gates(finding)
    assert {gates[name]["reading"] for name in ("repair_plan", "validation", "execution")} == {"not_met"}
    assert gates["validation"]["open"][0].startswith("support:repair_tested:closure_evidence:")


def test_a_gate_cannot_be_posted_and_reading_them_records_and_moves_nothing(django_assert_num_queries):
    finding = _incident()
    owner = finding.deployment.owner
    declare_scope(finding)
    agree(finding)
    client = APIClient()
    client.force_authenticate(user=owner)
    url = f"/api/assurance/findings/{finding.uuid}/recovery-record/"
    refused = client.post(url, {"gates": [{"gate": 1, "reading": "met"}]}, format="json")
    assert refused.status_code == 400 and refused.json()["code"] == "not_posted"
    assert not RecoveryRecord.objects.filter(finding=finding).exists()

    rr.record(finding, by=owner, body={"coverage": COVERED})
    before = _history(finding)
    fresh = type(finding).objects.select_related("deployment").get(pk=finding.pk)
    # What the read took before it served any gate, one for the incident's follow-through lists, and
    # one for the words people recorded on the three gates that rest on one.
    with django_assert_num_queries(4):
        rr.finding_record(fresh)
    served = client.get(url).json()
    listed = client.get(f"/api/assurance/deployments/{finding.deployment.uuid}/recovery-records/").json()
    assert served["gates"] == listed["incidents"][0]["gates"] and len(served["gates"]) == 8
    assert _history(finding) == before
    assert served["current"]["state"] == st.REPAIR_PROPOSED


def test_only_a_read_of_a_recovery_loads_the_gates():
    """The URL conf loads on whatever request a worker serves first, a stop included. It
    does not load the gates, and nothing of the stop paths names them."""
    probe = (
        "import sys, django; django.setup(); import config.urls;"
        "sys.exit(3 if 'assurance.recovery_gates' in sys.modules else 0)"
    )
    ran = subprocess.run([sys.executable, "-c", probe], cwd=REPO, env=dict(os.environ), capture_output=True, timeout=120)
    assert ran.returncode == 0, ran.stderr.decode(errors="replace")[-600:]
    for package in ("safety", "failsafe", "pentest", "audit"):
        for path in sorted((REPO / package).rglob("*.py")):
            if "settings" not in path.name.lower():
                assert "recovery_gates" not in path.read_text(encoding="utf-8"), path
