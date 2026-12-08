"""Observed-effect v6 is taken in and read beside v1 to v5, none rewritten (Mythos-Core#93).

v6 is v5 with: ``execution`` accepted, REPORTED (the provider acknowledged the action and
nobody observed the effect: owner decision 5, 1 Dec 2026); ``dispatch.fence`` and
``dispatch.permit_fence``, typed fence epochs; ``dispatch.verified.permit_binding``, the
binding the permit was checked against; and each approval's window a typed duration. Its
rules are the core's (``mythos_core.observed_effect``, "Version 6"), and its answer key,
``tests/vectors/observed-effect-v6.json``, is carried byte for byte
(``tests/test_the_observed_effect_is_mythos_cores.py`` holds the sha256). This file holds:

* every valid v6 document of the core's vectors goes through this backend's intake and is
  stored as signed; every invalid one is refused with the core's code;
* a stored v6 record is shown in the core's words -- accepted, reported, never observed and
  never committed -- with its fences and its permit binding, as signed;
* a v5 record's reading has none of the three v6 fields: an older record reads as it did.

On the earlier pin every test here fails: the core there knows no v6.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from mythos_core import observed_effect as core
from mythos_core import outcome as oc

from assurance import observed_effects
from assurance.models import Deployment, WorkflowChainOutcome
from tests.test_the_observed_effect_is_mythos_cores import (  # noqa: F401 - fixtures, used by name
    _code,
    _deployment,
    _instant,
    _post_effect,
    _refusal,
    _served,
    _taken_in,
    _wire,
    at,
    service,
    trust,
)

V6 = Path(__file__).resolve().parent / "vectors" / "observed-effect-v6.json"
V6_SHA256 = "f6547c0ab6276f46c8ef9086fe7d64e99388d526ff1dd5a1f872b7ddfc7c96dd"


def _v6() -> dict:
    return json.loads(V6.read_text(encoding="utf-8"))


def _document_itself() -> dict:
    (case,) = [c for c in _v6()["valid"] if c["why"] == "the document itself"]
    return case


def test_the_v6_vector_is_the_cores_and_v6_is_a_sixth_schema_beside_the_five():
    assert hashlib.sha256(V6.read_bytes()).hexdigest() == V6_SHA256
    v = _v6()
    assert v["schema"] == core.EVIDENCE_SCHEMA_V6 == observed_effects.EVIDENCE_SCHEMA_V6 == "mythos.observed-effect/v6"
    assert observed_effects.EVIDENCE_SCHEMAS == tuple(f"mythos.observed-effect/v{n}" for n in range(1, 7))
    assert v["max_evidence_bytes"] == core.MAX_EVIDENCE_BYTES_V6
    # The intake's bound is unchanged: one envelope and one v5 document at their bounds.
    assert observed_effects.MAX_BODY_BYTES == oc.MAX_PAYLOAD_B64 + core.MAX_EVIDENCE_BYTES


@pytest.mark.django_db
def test_every_v6_vector_goes_through_the_intake(service, trust, at):  # noqa: F811 - fixtures imported by name
    """Each invalid v6 document is refused with the core's code, and nothing of it is stored;
    each valid one is taken in and stored exactly as signed."""
    v = _v6()
    trust({v["effect_engine"]: v["effect_public_key_hex"], "achilles": v["gate_public_key_hex"]})
    itself = _document_itself()
    evidence = itself["evidence"]
    at(_instant(evidence["observed_at"]) + timedelta(minutes=1))
    dep = _deployment(evidence["deployment"])

    assert len(v["invalid"]) >= 24
    for case in v["invalid"]:
        try:
            core.validate_evidence(copy.deepcopy(case["evidence"]))
        except core.EvidenceRefused as exc:
            expected = exc.code
        else:
            raise AssertionError(f"the core accepts an invalid vector: {case['why']}")
        assert case["code"] == expected, case["why"]
        refused = _post_effect(service, dep, _wire(itself["envelope"]), case["evidence"])
        assert refused.status_code == 400, (case["why"], refused.content[:300])
        assert _code(_refusal(refused)) == expected, (case["why"], _refusal(refused)[:200])
    assert not WorkflowChainOutcome.objects.filter(deployment=dep).exists()

    taken = 0
    for case in v["valid"]:
        document = case["evidence"]
        assert len(oc.canonical_bytes(document)) == case["canonical_bytes"], case["why"]
        assert oc.evidence_digest_of(document) == case["evidence_digest"], case["why"]
        sent = _post_effect(service, dep, _wire(case["envelope"]), document)
        if document["deployment"] != str(dep.uuid):
            # The core's largest v6 document names a 200-character deployment, which no
            # deployment here can be (a uuid): authentic to the core's verifier, and refused
            # here only for the deployment it names -- not for its size.
            assert len(oc.canonical_bytes(document)) == core.MAX_EVIDENCE_BYTES_V6, case["why"]
            assert core.verify_observed_effect(_wire(case["envelope"]), document, _keyring()).authentic
            assert sent.status_code == 400 and "not this one" in _refusal(sent), sent.content[:300]
            continue
        assert sent.status_code == 201, (case["why"], sent.content[:300])
        row = WorkflowChainOutcome.objects.get(effect_dispatch_id=document["dispatch_id"])
        assert row.effect_evidence == document and row.evidence_digest == oc.evidence_digest_of(document)
        assert observed_effects.evidence_in_force(row, str(dep.uuid)) == document
        taken += 1
    assert taken == WorkflowChainOutcome.objects.filter(deployment=dep).count() == len(v["valid"]) - 1 == 2


def _keyring():
    from assurance import observed_outcomes

    return observed_outcomes.load_keyring()


@pytest.mark.django_db
def test_a_v6_record_is_shown_as_reported_with_its_fences_and_its_permit_binding(service, trust, at):  # noqa: F811 - fixtures imported by name
    v = _v6()
    itself = _document_itself()
    document = itself["evidence"]
    trust({v["effect_engine"]: v["effect_public_key_hex"]})
    at(_instant(document["observed_at"]) + timedelta(minutes=1))
    dep = _deployment(document["deployment"])
    sent = _post_effect(service, dep, _wire(itself["envelope"]), document)
    assert sent.status_code == 201, sent.content[:300]
    row = WorkflowChainOutcome.objects.get(effect_dispatch_id=document["dispatch_id"])
    reading = _served(dep, row)["effect_reading"]
    verified = document["dispatch"]["verified"]
    assert reading == {
        "schema": "mythos.observed-effect/v6",
        "digests": core.KEYED_NOT_CHECKABLE,
        "digests_served": core.KEYED_NOT_CHECKABLE,
        "action_reference": document["action_ref"],
        "response_reference": document["observed"]["response_ref"],
        "keyed_under": document["keyed_under"],
        "execution": {"state": "accepted", "basis": "reported", "words": core.ACCEPTED_AS_REPORTED},
        "tool_binding": verified["tool_binding"],
        "tool_binding_reading": core.tool_binding_reading(document),
        "findings": observed_effects.binding_findings(document),
        "fence": document["dispatch"]["fence"],
        "permit_fence": document["dispatch"]["permit_fence"],
        "permit_binding": verified["permit_binding"],
    }
    # The core's answer key says the same execution, in the same words.
    said = v["execution_reading"]
    assert reading["execution"] == {"state": said["state"], "basis": said["basis"], "words": said["words"]}
    assert reading["fence"] == {"fence": "achilles-01", "generation": 41} == reading["permit_fence"]
    assert reading["permit_binding"]["effect_class"] in core.EFFECT_CLASSES
    # Each approval's window as signed: a typed duration, never v5's bare seconds.
    for approval in reading["tool_binding"]["approvals"]:
        assert "window_s" not in approval and "window" in approval
    text = json.dumps(reading)
    assert "committed" not in text and '"observed"' not in text


@pytest.mark.django_db
def test_a_v6_permit_with_no_fence_and_no_binding_is_shown_with_both_null(service, trust, at):  # noqa: F811 - fixtures imported by name
    v = _v6()
    (case,) = [c for c in v["valid"] if c["why"].startswith("a permit that carried no fence")]
    document = case["evidence"]
    trust({v["effect_engine"]: v["effect_public_key_hex"]})
    at(_instant(document["observed_at"]) + timedelta(minutes=1))
    dep = Deployment.objects.filter(uuid=document["deployment"]).first() or _deployment(document["deployment"])
    sent = _post_effect(service, dep, _wire(case["envelope"]), document)
    assert sent.status_code == 201, sent.content[:300]
    row = WorkflowChainOutcome.objects.get(effect_dispatch_id=document["dispatch_id"])
    reading = _served(dep, row)["effect_reading"]
    assert (reading["permit_fence"], reading["permit_binding"]) == (None, None)
    assert reading["fence"] == document["dispatch"]["fence"] is not None
    assert reading["execution"]["basis"] == "reported"


@pytest.mark.django_db
def test_a_v5_record_beside_it_reads_as_it_did(service, trust, at):  # noqa: F811 - fixtures imported by name
    """None of the three v6 fields is added to an older record's reading, and its execution is
    still v5's own word: accepted, observed, as signed."""
    dep, row, document = _taken_in(service, trust, at, "observed-effect-v5.json")
    reading = _served(dep, row)["effect_reading"]
    assert not {"fence", "permit_fence", "permit_binding"} & set(reading)
    assert reading["execution"] == {"state": "accepted", "basis": "observed", "words": core.ACCEPTED_AS_SIGNED}
    row.refresh_from_db()
    assert row.effect_evidence == document
