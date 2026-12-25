"""Athena Phase 0.4 — the Unknowns Register.

Proves that an unverified finding becomes a managed :class:`Unknown`, that the
deriver is idempotent and never clobbers human-set disposition, that a gap
auto-resolves when its finding is dispositioned or its evidence is upgraded, that
manually raised Unknowns are left alone, and that a completed scan populates the
register end to end through ingestion.
"""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model

from assurance.models import (
    EVIDENCE_STRENGTH_ORDER,
    Deployment,
    Evidence,
    EvidenceClass,
    Finding,
    Unknown,
)
from assurance.unknowns import derive_unknowns
from pentest.models import PentestScan

pytestmark = pytest.mark.django_db

User = get_user_model()


def _user():
    return User.objects.create_user(username="analyst", password="x", role=User.Roles.ANALYST)


def _deployment():
    return Deployment.objects.create(name="acme-chatbot")


def _finding(deployment, *, evidence_class=EvidenceClass.UNKNOWN, severity="high",
             status=Finding.Status.OPEN, fp="fp1"):
    finding = Finding.objects.create(
        deployment=deployment,
        fingerprint=fp,
        finding_type="prompt_injection",
        title="Prompt injection may be possible",
        severity=severity,
        status=status,
    )
    if evidence_class is not None:
        Evidence.objects.create(
            finding=finding, classification=evidence_class, source="engine_scan"
        )
    return finding


def test_unverified_finding_becomes_an_unknown():
    deployment = _deployment()
    _finding(deployment, evidence_class=EvidenceClass.UNKNOWN, severity="high")

    open_unknowns = derive_unknowns(deployment)

    assert len(open_unknowns) == 1
    unknown = Unknown.objects.get()
    assert unknown.source == Unknown.Source.DERIVED
    assert unknown.status == Unknown.Status.OPEN
    assert unknown.deployment_impact == Unknown.Impact.HIGH  # high finding → high gap
    assert unknown.question  # it asks something
    assert unknown.evidence_needed  # and says how to close it


def test_verified_finding_creates_no_unknown():
    deployment = _deployment()
    _finding(deployment, evidence_class=EvidenceClass.TECHNICALLY_VERIFIED)

    open_unknowns = derive_unknowns(deployment)

    assert open_unknowns == []
    assert Unknown.objects.count() == 0


#: The two classes in which the finding itself was observed; every other is what somebody
#: said, what is only partly checked, or nothing.
OBSERVED = {EvidenceClass.TECHNICALLY_VERIFIED, EvidenceClass.CONFIGURATION_VERIFIED}


@pytest.mark.parametrize("evidence_class", EvidenceClass.values)
def test_a_finding_nobody_has_observed_is_an_open_question_whoever_stated_it(evidence_class):
    """A finding resting on a vendor's word, a contract or a document raised no question,
    while one that was partly checked did, though its evidence class is the weaker."""
    deployment = _deployment()
    _finding(deployment, evidence_class=evidence_class)
    raised = derive_unknowns(deployment)
    assert len(raised) == (0 if evidence_class in OBSERVED else 1), evidence_class
    if raised:
        assert raised[0].deployment_impact == Unknown.Impact.HIGH
        assert "a contract or a document does not" in raised[0].evidence_needed


def test_a_class_the_order_does_not_rank_as_observed_is_never_missed(monkeypatch):
    """The set is read off the evidence order, so a class added to it below the observed
    ones asks its question without being listed here, and so does a label nobody knows."""
    from mythos_core import evidence as core_evidence

    from assurance.unknowns import is_unobserved

    assert {c for c in EvidenceClass.values if not is_unobserved(c)} == {c.value for c in OBSERVED}
    assert is_unobserved("a label nobody defined") and is_unobserved("")
    rank = core_evidence.evidence_class_rank
    monkeypatch.setattr(
        core_evidence, "evidence_class_rank",
        lambda name: rank(EvidenceClass.CONFIGURATION_VERIFIED) + 0.5 if name == "peer_reported" else rank(name),
    )
    assert is_unobserved("peer_reported")


#: Whether a finding with two rows asks its question, for every pair of classes, strongest
#: first: "?" when it does. What somebody STATED of a finding (document-supported,
#: contractually stated, vendor-asserted) asks only where neither row is an observation;
#: what was looked at and not settled (the last three) asks whatever stands beside it.
PAIRS = {
    #                         technically   configuration   document   contract   vendor   partially   unknown   not documented
    "technically_verified":   ".            .               .          .          .        ?           ?         ?",
    "configuration_verified": ".            .               .          .          .        ?           ?         ?",
    "document_supported":     ".            .               ?          ?          ?        ?           ?         ?",
    "contractually_stated":   ".            .               ?          ?          ?        ?           ?         ?",
    "vendor_asserted":        ".            .               ?          ?          ?        ?           ?         ?",
    "partially_verified":     "?            ?               ?          ?          ?        ?           ?         ?",
    "unknown":                "?            ?               ?          ?          ?        ?           ?         ?",
    "not_documented":         "?            ?               ?          ?          ?        ?           ?         ?",
}


@pytest.mark.parametrize("first", PAIRS)
def test_whether_a_finding_asks_its_question_for_every_pair_of_classes(first):
    """Evidence added to a finding never makes it less known: a contract filed on a finding
    somebody observed made it an open question. A row that settled nothing still does."""
    assert list(PAIRS) == [c.value for c in EVIDENCE_STRENGTH_ORDER]
    asks = {}
    for second in PAIRS:
        deployment = Deployment.objects.create(name=f"{first}+{second}")
        finding = _finding(deployment, evidence_class=first)
        Evidence.objects.create(finding=finding, classification=second, source="another")
        asks[second] = "?" if derive_unknowns(deployment) else "."
    assert asks == dict(zip(PAIRS, PAIRS[first].split(), strict=True))


@pytest.mark.parametrize("stated", ["document_supported", "contractually_stated", "vendor_asserted"])
def test_a_statement_never_opens_a_question_and_an_observation_beside_it_closes_one(stated):
    seen, said = Deployment.objects.create(name="seen"), Deployment.objects.create(name="said")
    observed = _finding(seen, evidence_class=EvidenceClass.CONFIGURATION_VERIFIED)
    assert derive_unknowns(seen) == []
    Evidence.objects.create(finding=observed, classification=stated, source="contract")
    assert derive_unknowns(seen) == [], "a statement made an observed finding an open question"

    finding = _finding(said, evidence_class=stated)
    (raised,) = derive_unknowns(said)
    Evidence.objects.create(finding=finding, classification=EvidenceClass.TECHNICALLY_VERIFIED, source="retest")
    assert derive_unknowns(said) == []
    raised.refresh_from_db()
    assert raised.status == Unknown.Status.RESOLVED and raised.auto_resolved


def test_a_question_closes_on_an_observation_and_not_on_a_statement():
    deployment = _deployment()
    finding = _finding(deployment, evidence_class=EvidenceClass.PARTIALLY_VERIFIED)
    (raised,) = derive_unknowns(deployment)
    finding.evidence.update(classification=EvidenceClass.CONTRACTUALLY_STATED)
    assert [u.pk for u in derive_unknowns(deployment)] == [raised.pk], "a contract answered whether the finding is real"
    finding.evidence.update(classification=EvidenceClass.CONFIGURATION_VERIFIED)
    assert derive_unknowns(deployment) == []
    raised.refresh_from_db()
    assert raised.status == Unknown.Status.RESOLVED and raised.auto_resolved


def test_the_decision_does_not_move_for_a_question():
    """The register asks; the decision keeps its own narrower rule, and no stop reads either."""
    from assurance.decision import _decision_from_findings

    for evidence_class in (EvidenceClass.VENDOR_ASSERTED, EvidenceClass.CONTRACTUALLY_STATED):
        deployment = Deployment.objects.create(name=f"d-{evidence_class}")
        _finding(deployment, evidence_class=evidence_class, severity="info")
        before = _decision_from_findings(deployment)
        assert derive_unknowns(deployment)
        assert _decision_from_findings(deployment) == before == Deployment.Decision.READY


def test_derive_is_idempotent_and_preserves_human_state():
    deployment = _deployment()
    _finding(deployment, evidence_class=EvidenceClass.NOT_DOCUMENTED)

    derive_unknowns(deployment)
    unknown = Unknown.objects.get()
    # A human works the gap.
    owner = _user()
    unknown.status = Unknown.Status.INVESTIGATING
    unknown.owner = owner
    unknown.notes = "chasing the vendor"
    unknown.save()

    # Re-derive (a re-scan): no duplicate, human fields survive, machine fields fresh.
    derive_unknowns(deployment)
    assert Unknown.objects.count() == 1
    unknown.refresh_from_db()
    assert unknown.status == Unknown.Status.INVESTIGATING
    assert unknown.owner_id == owner.pk
    assert unknown.notes == "chasing the vendor"


def test_gap_auto_resolves_when_finding_is_dispositioned():
    deployment = _deployment()
    finding = _finding(deployment, evidence_class=EvidenceClass.UNKNOWN)
    derive_unknowns(deployment)
    assert Unknown.objects.get().status == Unknown.Status.OPEN

    # The finding is closed → its derived gap is no longer live.
    finding.status = Finding.Status.FALSE_POSITIVE
    finding.save(update_fields=["status"])
    derive_unknowns(deployment)

    assert Unknown.objects.get().status == Unknown.Status.RESOLVED


def test_gap_auto_resolves_when_evidence_is_upgraded():
    deployment = _deployment()
    finding = _finding(deployment, evidence_class=EvidenceClass.UNKNOWN)
    derive_unknowns(deployment)

    # Fresh evidence upgrades the finding's class above "unverified".
    finding.evidence.update(classification=EvidenceClass.TECHNICALLY_VERIFIED)
    derive_unknowns(deployment)

    assert Unknown.objects.get().status == Unknown.Status.RESOLVED


def test_manual_unknown_is_never_touched():
    deployment = _deployment()
    manual = Unknown.objects.create(
        deployment=deployment,
        fingerprint="manual-1",
        question="Where is the model hosted?",
        source=Unknown.Source.MANUAL,
        status=Unknown.Status.OPEN,
    )

    derive_unknowns(deployment)  # no findings; a stale-resolve pass runs

    manual.refresh_from_db()
    assert manual.status == Unknown.Status.OPEN  # a manual gap is not auto-resolved


def test_auto_resolved_gap_reopens_when_finding_flaps_back():
    """A gap the machine auto-resolved must re-open if the finding is unverified again."""
    deployment = _deployment()
    finding = _finding(deployment, evidence_class=EvidenceClass.UNKNOWN)
    derive_unknowns(deployment)
    assert Unknown.objects.get().status == Unknown.Status.OPEN

    finding.evidence.update(classification=EvidenceClass.TECHNICALLY_VERIFIED)
    derive_unknowns(deployment)
    assert Unknown.objects.get().status == Unknown.Status.RESOLVED  # machine-resolved

    # Evidence downgrades again → the gap is live once more → re-opened.
    finding.evidence.update(classification=EvidenceClass.UNKNOWN)
    derive_unknowns(deployment)
    reopened = Unknown.objects.get()
    assert reopened.status == Unknown.Status.OPEN
    assert reopened.auto_resolved is False


def test_human_resolved_gap_is_never_reopened():
    """A gap a *human* resolved is left as they set it, even if the finding is still live."""
    deployment = _deployment()
    _finding(deployment, evidence_class=EvidenceClass.UNKNOWN)
    derive_unknowns(deployment)
    unknown = Unknown.objects.get()
    unknown.status = Unknown.Status.RESOLVED  # a human resolves it (auto_resolved stays False)
    unknown.save()

    derive_unknowns(deployment)  # the finding is still unverified/live
    unknown.refresh_from_db()
    assert unknown.status == Unknown.Status.RESOLVED  # human decision preserved


def test_completing_a_scan_populates_the_register(django_capture_on_commit_callbacks):
    user = _user()
    scan = PentestScan.objects.create(
        user=user,
        target_url="https://app.client.example/chat",
        consent=True,
        status=PentestScan.STATUS_PENDING,
        # An engine finding with no exploit confirmation → unverified evidence.
        engine_response={"findings": [
            {"type": "prompt_injection", "report_severity": "high",
             "evidence": {"endpoint": "/chat"}},
        ]},
    )

    with django_capture_on_commit_callbacks(execute=True):
        scan.mark_completed()

    unknown = Unknown.objects.get()
    assert unknown.source == Unknown.Source.DERIVED
    assert unknown.status == Unknown.Status.OPEN
    assert unknown.finding is not None
