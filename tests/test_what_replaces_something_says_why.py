"""What takes the place of an obligation, of evidence or of a claim says why, from a fixed list
and in words; what was replaced before that was asked for reads "no reason was kept".
SYNTHETIC."""

from __future__ import annotations

from datetime import date

import pytest

from assurance import evidence_audit as ea
from assurance import replaced_why
from assurance.claims import derive_claims
from assurance.models import AssuranceClaim, LegalObligation
from assurance.serializers import AssuranceClaimSerializer
from tests.test_legal_obligation_routes import CHANGE, _client, _detail, _supersede, deployment, people  # noqa: F401
from tests.test_spine_evidence_audit import _access_claim, _deployment, _good

pytestmark = pytest.mark.django_db


def test_an_obligation_is_replaced_with_a_reason_and_an_older_one_says_none_was_kept(people, deployment):  # noqa: F811
    admin = _client(people["admin"])
    v1 = LegalObligation.objects.create(
        jurisdiction="EU", authority_tier="regulation", source="GDPR", source_version="2016/679", operative_date=date(2018, 5, 25))
    v1.deployments.add(deployment)
    without = {key: value for key, value in CHANGE.items() if key not in ("reason", "why")}
    for body, field in ((without, "reason"), ({**without, "reason": "because"}, "reason"), ({**CHANGE, "why": " "}, "why")):
        refused = admin.post(_supersede(deployment, v1), body, format="json")
        assert refused.status_code == 400 and refused.json()["field"] == field
    assert LegalObligation.objects.count() == 1
    answer = admin.post(_supersede(deployment, v1), CHANGE, format="json").json()
    assert answer["previous"]["replaced_because"] == {
        "reason": "newer_version", "reason_words": replaced_why.REASONS["newer_version"], "why": CHANGE["why"]}
    assert answer["obligation"]["replaced_because"] is None

    LegalObligation.objects.filter(pk=v1.pk).update(replaced_reason="", replaced_why="")
    old = admin.get(_detail(deployment, v1)).json()["obligation"]["replaced_because"]
    assert old == {"reason": None, "reason_words": "no reason was kept", "why": None}


def test_evidence_and_a_claim_derived_again_keep_why():
    dep = _deployment()
    claim = _access_claim(dep)
    first = ea.record_claim_evidence(claim, **_good(claim))
    with pytest.raises(ea.EvidenceRefused, match="says why"):
        ea.record_claim_evidence(claim, supersedes=first, **_good(claim))
    ea.record_claim_evidence(claim, supersedes=first, reason="expired", why="it was a year old", **_good(claim))
    first.refresh_from_db()
    (event,) = ea.evidence_record(first)["claim"]["invalidation_events"]
    assert (event["event"], event["reason"], event["why"]) == ("superseded", "expired", "it was a year old")

    AssuranceClaim.objects.filter(pk=claim.pk).update(input_fingerprint="moved", system_fingerprint="moved")
    derive_claims(dep)
    claim.refresh_from_db()
    said = AssuranceClaimSerializer(claim).data["replaced_because"]
    assert said["reason"] == "subject_changed" and "version superseded" in said["why"]
    assert AssuranceClaimSerializer(claim.superseded_by).data["replaced_because"] is None
