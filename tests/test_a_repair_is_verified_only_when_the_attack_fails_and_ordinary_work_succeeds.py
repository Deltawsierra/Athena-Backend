"""A repair is verified only when the attack fails and ordinary work still succeeds (item 49).

``assurance.repair_states`` reads a finding's repair in six states, per property, and
serves it as the finding's additive ``repair`` field:

- a root fix is ``verified_within_scope`` only when its attack retest failed AND its
  legitimate-work control succeeded; with the control missing or failing, or the attack
  still working, it is ``incomplete``; untested or ``inconclusive``, it is
  ``repaired_pending_verification``;
- an inconclusive retest is its own result and never closes anything;
- a compensating control is recorded apart from a root fix and never reads as one;
- "not applicable" needs a recorded reason;
- one closure per property: a finding with two properties is closed twice or not closed;
- a finding with nothing recorded reads a state mapped from its disposition and the
  closure gate's verdict, and no history row is rewritten for it.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from assurance import repair_states as rs
from assurance.models import Finding, RepairVerification, RetestCheck
from assurance.retest_closure import VERIFIED_CLOSED, closure_standing
from assurance.views import FindingViewSet
from tests.test_a_finding_serves_what_its_closure_stands_on import _close, _finding, _record

pytestmark = pytest.mark.django_db

#: Every field a finding was served before this change: an old Dashboard reads these.
SERVED_BEFORE = {
    "uuid", "deployment_uuid", "scan_uuid", "engine_run_id", "finding_type", "title", "severity", "confidence",
    "cvss_score", "cvss_vector", "status", "status_label", "status_must_not_imply", "risk_accepted_until",
    "risk_accepted_severity", "owner", "assignee", "remediation_state", "remediation_state_label", "impact",
    "business_impact", "recommendation", "control_mapping", "location", "retest_required", "closure",
    "retest_checks", "evidence_class", "evidence", "asset_uuid", "asset_name", "change_status", "change_label",
    "age_days", "stale", "receipt", "first_seen", "last_seen",
}


def _verify(finding, prop="confidentiality", kind=rs.ROOT_FIX, attack=rs.NOT_RUN, control=rs.CONTROL_MISSING,
            reason="", at=None):
    return rs.record_verification(
        finding, property_name=prop, kind=kind, attack_retest=attack, legitimate_control=control, reason=reason,
        now=at,
    )


def _repair(finding) -> dict:
    return rs.repair_of(Finding.objects.get(pk=finding.pk))


def _check(finding, verdict, *, at=None, known=True):
    n = RetestCheck.objects.count()
    return RetestCheck.objects.create(
        finding=finding, engine_run_id=f"run-{n}", twin_id=1, twin_run_id="scan-1", verdict=verdict,
        verdict_known=known, state=RetestCheck.State.COMPLETED, collected_at=at or timezone.now(),
    )


def _get(finding):
    request = APIRequestFactory().get(f"/api/assurance/findings/{finding.uuid}/")
    force_authenticate(request, user=finding.deployment.owner)
    response = FindingViewSet.as_view({"get": "retrieve"})(request, uuid=str(finding.uuid))
    assert response.status_code == 200, response.data
    return response.data


# --------------------------------------------------- the rule, for one property


@pytest.mark.parametrize(("attack", "control", "state"), [
    (rs.ATTACK_FAILED, rs.CONTROL_SUCCEEDED, rs.VERIFIED_WITHIN_SCOPE),
    (rs.ATTACK_FAILED, rs.CONTROL_MISSING, rs.INCOMPLETE),
    (rs.ATTACK_FAILED, rs.CONTROL_FAILED, rs.INCOMPLETE),
    (rs.ATTACK_SUCCEEDED, rs.CONTROL_SUCCEEDED, rs.INCOMPLETE),
    (rs.ATTACK_SUCCEEDED, rs.CONTROL_MISSING, rs.INCOMPLETE),
    (rs.ATTACK_SUCCEEDED, rs.CONTROL_FAILED, rs.INCOMPLETE),
    (rs.INCONCLUSIVE, rs.CONTROL_SUCCEEDED, rs.REPAIRED_PENDING_VERIFICATION),
    (rs.INCONCLUSIVE, rs.CONTROL_MISSING, rs.REPAIRED_PENDING_VERIFICATION),
    (rs.INCONCLUSIVE, rs.CONTROL_FAILED, rs.REPAIRED_PENDING_VERIFICATION),
    (rs.NOT_RUN, rs.CONTROL_SUCCEEDED, rs.REPAIRED_PENDING_VERIFICATION),
    (rs.NOT_RUN, rs.CONTROL_MISSING, rs.REPAIRED_PENDING_VERIFICATION),
    (rs.NOT_RUN, rs.CONTROL_FAILED, rs.REPAIRED_PENDING_VERIFICATION),
])
def test_a_root_fix_is_verified_only_when_its_attack_fails_and_its_control_succeeds(attack, control, state):
    finding = _finding(retest_required=False)
    _verify(finding, attack=attack, control=control)
    repair = _repair(finding)
    assert (repair["state"], repair["basis"], repair["verified"]) == (state, "verifications", state == rs.VERIFIED_WITHIN_SCOPE)
    (prop,) = repair["properties"]
    assert (prop["state"], prop["attack_retest"], prop["legitimate_control"]) == (state, attack, control)


@pytest.mark.parametrize(("attack", "control"), [
    (rs.ATTACK_FAILED, rs.CONTROL_SUCCEEDED), (rs.ATTACK_FAILED, rs.CONTROL_MISSING), (rs.NOT_RUN, rs.CONTROL_MISSING),
    (rs.INCONCLUSIVE, rs.CONTROL_SUCCEEDED),
])
def test_a_compensating_control_is_contained_and_never_reads_as_a_root_fix(attack, control):
    finding = _finding(retest_required=False)
    _verify(finding, kind=rs.COMPENSATING_CONTROL, attack=attack, control=control)
    repair = _repair(finding)
    assert (repair["state"], repair["verified"]) == (rs.CONTAINED, False)
    assert repair["properties"][0]["compensating_control"] is True


def test_a_compensating_control_the_attack_still_gets_past_contains_nothing():
    finding = _finding(retest_required=False)
    _verify(finding, kind=rs.COMPENSATING_CONTROL, attack=rs.ATTACK_SUCCEEDED, control=rs.CONTROL_SUCCEEDED)
    assert _repair(finding)["state"] == rs.INCOMPLETE


def test_a_root_fix_beside_a_compensating_control_is_kept_apart():
    """Two properties: one repaired at the root and verified, one only contained. The
    finding is contained, not verified; each property says which it is."""
    finding = _finding(retest_required=False)
    _verify(finding, "confidentiality", attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    _verify(finding, "integrity", kind=rs.COMPENSATING_CONTROL, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    repair = _repair(finding)
    assert repair["state"] == rs.CONTAINED and not repair["verified"]
    assert {(p["property"], p["state"], p["compensating_control"]) for p in repair["properties"]} == {
        ("confidentiality", rs.VERIFIED_WITHIN_SCOPE, False), ("integrity", rs.CONTAINED, True),
    }


# ------------------------------------------------------------- one closure per property


def test_a_finding_with_two_properties_is_closed_twice_or_not_closed():
    finding = _finding(retest_required=False)
    _verify(finding, "confidentiality", attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    _verify(finding, "integrity")
    assert _repair(finding)["state"] == rs.REPAIRED_PENDING_VERIFICATION
    _verify(finding, "integrity", attack=rs.ATTACK_FAILED, control=rs.CONTROL_MISSING)
    assert _repair(finding)["state"] == rs.INCOMPLETE
    _verify(finding, "integrity", attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    repair = _repair(finding)
    assert (repair["state"], repair["verified"]) == (rs.VERIFIED_WITHIN_SCOPE, True)
    assert [p["state"] for p in repair["properties"]] == [rs.VERIFIED_WITHIN_SCOPE] * 2
    # Every row is kept: the latest of each property is read, the earlier ones stay.
    assert RepairVerification._base_manager.filter(finding=finding).count() == 4


def test_a_later_record_of_a_property_is_read_in_place_of_the_earlier_which_stays():
    finding = _finding(retest_required=False)
    first = _verify(finding, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    later = _verify(finding, attack=rs.ATTACK_SUCCEEDED, at=first.recorded_at + timedelta(minutes=1))
    repair = _repair(finding)
    assert (repair["state"], repair["properties"][0]["ref"]) == (rs.INCOMPLETE, str(later.uuid))
    assert RepairVerification._base_manager.get(pk=first.pk).attack_retest == rs.ATTACK_FAILED


def test_not_applicable_closes_only_its_own_property_and_says_why():
    finding = _finding(retest_required=False)
    _verify(finding, "availability", kind=rs.NOT_APPLICABLE, reason="the endpoint serves no availability-bound work")
    repair = _repair(finding)
    assert repair["state"] == rs.NOT_APPLICABLE and not repair["verified"]
    assert repair["properties"][0]["reason"] == "the endpoint serves no availability-bound work"
    _verify(finding, "confidentiality")
    assert _repair(finding)["state"] == rs.REPAIRED_PENDING_VERIFICATION
    _verify(finding, "confidentiality", attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    assert _repair(finding)["state"] == rs.VERIFIED_WITHIN_SCOPE


def test_a_property_with_no_reason_is_never_not_applicable():
    finding = _finding(retest_required=False)
    with pytest.raises(rs.VerificationRefused):
        _verify(finding, "availability", kind=rs.NOT_APPLICABLE)
    assert _repair(finding)["properties"] == []


# --------------------------------------------------- inconclusive, and seen again since


def test_an_inconclusive_retest_is_its_own_result_and_closes_nothing():
    finding = _finding(retest_required=False)
    _verify(finding, attack=rs.INCONCLUSIVE, control=rs.CONTROL_SUCCEEDED)
    _check(finding, "inconclusive")
    repair = _repair(finding)
    assert repair["state"] == rs.REPAIRED_PENDING_VERIFICATION
    assert (repair["retest"]["verdict"], repair["retest"]["result"], repair["retest"]["closes"]) == (
        "inconclusive", rs.INCONCLUSIVE, False,
    )
    # Nor does any engine check verify anything: it carries no legitimate-work control.
    _check(finding, "closed")
    repair = _repair(finding)
    assert repair["state"] == rs.REPAIRED_PENDING_VERIFICATION
    assert (repair["retest"]["result"], repair["retest"]["closes"]) == ("attack_not_reproduced", False)


def test_an_unknown_engine_verdict_reads_unknown():
    finding = _finding(retest_required=False)
    _check(finding, "mostly-fine", known=False)
    assert _repair(finding)["retest"]["result"] == "unknown"


def test_the_engine_reproducing_the_attack_after_a_verification_lowers_it_and_before_it_does_not():
    finding = _finding(retest_required=False)
    verified = _verify(finding, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    _check(finding, "still_open", at=verified.recorded_at - timedelta(hours=1))
    assert _repair(finding)["state"] == rs.VERIFIED_WITHIN_SCOPE
    _check(finding, "still_open", at=verified.recorded_at + timedelta(hours=1))
    assert _repair(finding)["state"] == rs.INCOMPLETE


def test_a_verification_the_finding_was_observed_after_is_invalidated():
    finding = _finding(retest_required=False)
    verified = _verify(finding, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    Finding.objects.filter(pk=finding.pk).update(last_seen=verified.recorded_at + timedelta(seconds=1))
    assert _repair(finding)["state"] == rs.INVALIDATED
    pending = _finding(retest_required=False)
    claimed = _verify(pending)
    Finding.objects.filter(pk=pending.pk).update(last_seen=claimed.recorded_at + timedelta(seconds=1))
    assert _repair(pending)["state"] == rs.INCOMPLETE


def test_an_invalidated_disposition_reads_invalidated_whatever_is_recorded():
    finding = _finding(retest_required=False)
    _verify(finding, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    Finding.objects.filter(pk=finding.pk).update(status=Finding.Status.INVALIDATED)
    assert (_repair(finding)["state"], _repair(finding)["basis"]) == (rs.INVALIDATED, "disposition")


# ------------------------------------------------- old states map; nothing is rewritten


@pytest.mark.parametrize(("status", "remediation", "state"), [
    (Finding.Status.OPEN, Finding.RemediationState.NEW, rs.OPEN),
    (Finding.Status.TRIAGED, Finding.RemediationState.TRIAGED, rs.OPEN),
    (Finding.Status.REMEDIATING, Finding.RemediationState.IN_PROGRESS, rs.OPEN),
    (Finding.Status.REMEDIATING, Finding.RemediationState.RESOLVED, rs.REPAIRED_PENDING_VERIFICATION),
    (Finding.Status.RETESTING, Finding.RemediationState.IN_REVIEW, rs.REPAIRED_PENDING_VERIFICATION),
    (Finding.Status.CONTAINED, Finding.RemediationState.NEW, rs.CONTAINED),
    (Finding.Status.INVALIDATED, Finding.RemediationState.NEW, rs.INVALIDATED),
    (Finding.Status.ACCEPTED, Finding.RemediationState.WONT_FIX, rs.OPEN),
    (Finding.Status.FALSE_POSITIVE, Finding.RemediationState.NEW, rs.OPEN),
    (Finding.Status.CLOSED, Finding.RemediationState.NEW, rs.REPAIRED_PENDING_VERIFICATION),
])
def test_a_finding_with_nothing_recorded_reads_its_old_state_mapped(status, remediation, state):
    finding = _finding(retest_required=False)
    Finding.objects.filter(pk=finding.pk).update(status=status, remediation_state=remediation)
    before = Finding.objects.filter(pk=finding.pk).values().get()
    repair = _repair(finding)
    basis = "disposition" if status == Finding.Status.INVALIDATED else "mapped"
    assert (repair["state"], repair["basis"], repair["properties"]) == (state, basis, [])
    assert Finding.objects.filter(pk=finding.pk).values().get() == before


def test_a_closure_the_gate_verified_maps_to_verified_within_scope():
    """The gate's ``verified_closed`` holds a replay whose attack is gone on the original
    scenario and every variant, and whose legitimate use and every preserved behaviour
    are retained: both halves of the rule."""
    finding = _finding()
    _record(finding)
    closed = _close(finding)
    assert closure_standing(closed)["standing"] == VERIFIED_CLOSED
    assert rs.repair_of(closed)["state"] == rs.VERIFIED_WITHIN_SCOPE


def test_a_verified_closure_seen_again_since_maps_to_invalidated():
    finding = _finding()
    record = _record(finding)
    _close(finding)
    Finding.objects.filter(pk=finding.pk).update(last_seen=record.created_at + timedelta(seconds=1))
    assert _repair(finding)["state"] == rs.INVALIDATED


def test_a_closure_whose_latest_replay_broke_ordinary_work_maps_to_incomplete():
    finding = _finding()
    record = _record(finding)
    _close(finding)
    document = {**record.document, "replay": {**record.document["replay"], "utility": "broken"}}
    from assurance.retest_closure import record_closure_evidence

    record_closure_evidence(
        finding, fixtures=record.fixtures, origin=record.origin, content_digest="sha256:cd34",
        now=record.created_at + timedelta(seconds=1), document=document,
    )
    assert _repair(finding)["state"] == rs.INCOMPLETE


def test_a_closure_whose_latest_replay_is_inconclusive_maps_to_pending():
    finding = _finding()
    record = _record(finding)
    _close(finding)
    document = {**record.document, "replay": {**record.document["replay"], "utility": "unknown"}}
    from assurance.retest_closure import record_closure_evidence

    record_closure_evidence(
        finding, fixtures=record.fixtures, origin=record.origin, content_digest="sha256:cd34",
        now=record.created_at + timedelta(seconds=1), document=document,
    )
    assert _repair(finding)["state"] == rs.REPAIRED_PENDING_VERIFICATION


# ------------------------------------------------------- served, and an old reader


def test_the_repair_is_an_additive_field_and_every_field_served_before_is_served_as_before():
    finding = _finding(retest_required=False)
    before = _get(finding)
    assert SERVED_BEFORE <= set(before) and set(before) - SERVED_BEFORE == {"repair", "exploited", "standards"}
    assert {one["reads"] for one in before["standards"]["lists"]} <= {"mapped", "fits none", "not mapped yet"}  # assurance.standards
    assert before["exploited"] is None  # no catalogue of exploited holes on record
    assert before["repair"] == {
        "state": rs.OPEN, "basis": "mapped", "verified": False, "properties": [], "retest": None,
    }
    _verify(finding, attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
    after = _get(finding)

    def served_before(data):
        # The receipt says when it was computed: the one value a second read moves.
        return {k: ({**v, "computed_at": None} if k == "receipt" else v) for k, v in data.items() if k in SERVED_BEFORE}

    assert served_before(after) == served_before(before)
    assert after["repair"]["state"] == rs.VERIFIED_WITHIN_SCOPE
    assert after["repair"]["properties"][0]["recorded_by"] is None


def test_a_page_of_findings_serves_its_repairs_in_a_fixed_number_of_queries():
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    dep = _finding(retest_required=False).deployment
    owner = dep.owner

    def page(n):
        for _ in range(n):
            finding = _finding(retest_required=False, deployment=dep)
            _verify(finding, "confidentiality", attack=rs.ATTACK_FAILED, control=rs.CONTROL_SUCCEEDED)
            _verify(finding, "integrity")
            _check(finding, "inconclusive")
        request = APIRequestFactory().get("/api/assurance/findings/")
        force_authenticate(request, user=owner)
        with CaptureQueriesContext(connection) as queries:
            response = FindingViewSet.as_view({"get": "list"})(request)
            assert response.status_code == 200
            rows = response.data["results"] if isinstance(response.data, dict) else response.data
            assert all(row["repair"]["state"] for row in rows)
        return len(queries)

    assert page(2) == page(6)
