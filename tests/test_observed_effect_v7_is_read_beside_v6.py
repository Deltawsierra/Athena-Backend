"""Observed-effect v7 is taken in and read beside v1 to v6, none rewritten (Mythos-Core#99).

v7 is v6 with ``dispatch.verified.principals``: what the gate established of who asked, who
carried the action out, who approved and whose resource it was, each in one word of the
core's (``bound``, ``asserted``, ``not_declared``, ``not_asked``) and by keyed reference,
never by name, or null for a permit that says nothing of them. Its rules are the core's
(``mythos_core.observed_effect``, "Version 7"), and its answer key,
``tests/vectors/observed-effect-v7.json``, is carried byte for byte. This file holds:

* every valid v7 document of the core's vectors goes through this backend's intake and is
  stored as signed, up to the core's own size for one; every invalid one is refused with the
  core's code;
* a stored v7 record is shown with its principals as signed, in the core's words: one on the
  caller's word reads ``asserted`` and never more, and one whose permit said nothing reads
  ``no principals recorded`` and never less than the rest of the record shows;
* nothing else reads a v7 record otherwise than the v6 record it holds: what its dispatch
  ran under, its approvals, its execution and the findings on it are the same;
* a v6 record's reading has no principals: an older record reads as it did.

The core at the earlier pin knows no v7.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from mythos_core import claims_file
from mythos_core import observed_effect as core
from mythos_core import outcome as oc

from assurance import authority_chain_records, observed_effects, recovery_collection
from assurance.models import Deployment, WorkflowChainOutcome
from claimsfile import recording
from tests.test_spine_authority_chain import _admin, _base
from tests.test_the_observed_effect_is_mythos_cores import (  # noqa: F401 - fixtures, used by name
    _code,
    _deployment,
    _instant,
    _key,
    _post_effect,
    _refusal,
    _served,
    _sign_effect,
    _wire,
    at,
    service,
    trust,
)

VECTORS = Path(__file__).resolve().parent / "vectors"
V7 = VECTORS / "observed-effect-v7.json"
V7_SHA256 = "89e38c30df7133d16e74726796defa028b1593480ee3db02d5b83a1df6b18951"


def _v7() -> dict:
    return json.loads(V7.read_text(encoding="utf-8"))


def _case(why: str) -> dict:
    (case,) = [c for c in _v7()["valid"] if c["why"].startswith(why)]
    return case


def _as_v6(document: dict) -> dict:
    """The v6 document a v7 one holds: the same, with nothing said of its principals."""
    held = copy.deepcopy(document)
    held["schema"] = core.EVIDENCE_SCHEMA_V6
    del held["dispatch"]["verified"]["principals"]
    return core.validate_evidence(held)


class _Row:
    """What a stored row gives its readers."""

    def __init__(self, document: dict):
        self.effect_evidence = document
        self.evidence_digest = oc.evidence_digest_of(document)
        self.workflow = document["workflow"]
        self.effect_dispatch_id = document["dispatch_id"]
        self.dispatch_route_fingerprint = ""


def test_the_v7_vector_is_the_cores_and_v7_is_a_seventh_schema_beside_the_six():
    assert hashlib.sha256(V7.read_bytes()).hexdigest() == V7_SHA256
    v = _v7()
    assert v["schema"] == core.EVIDENCE_SCHEMA_V7 == observed_effects.EVIDENCE_SCHEMA_V7 == "mythos.observed-effect/v7"
    assert observed_effects.EVIDENCE_SCHEMAS == tuple(f"mythos.observed-effect/v{n}" for n in range(1, 8))
    assert v["max_evidence_bytes"] == core.MAX_EVIDENCE_BYTES_V7 == 494_819


def test_the_intakes_bound_holds_a_document_of_every_version_at_its_own():
    """One envelope and one document, each at the core's bound for it, whatever its version."""
    sizes = {name: size for name, size in vars(core).items() if name.startswith("MAX_EVIDENCE_BYTES")}
    assert set(sizes) == {"MAX_EVIDENCE_BYTES", "MAX_EVIDENCE_BYTES_V6", "MAX_EVIDENCE_BYTES_V7"}
    assert observed_effects.MAX_BODY_BYTES == oc.MAX_PAYLOAD_B64 + max(sizes.values()) == 560_355


@pytest.mark.django_db
def test_every_v7_vector_goes_through_the_intake(service, trust, at):  # noqa: F811 - fixtures imported by name
    """Each invalid v7 document is refused with the core's code, and nothing of it is stored;
    each valid one is taken in and stored exactly as signed."""
    v = _v7()
    trust({v["effect_engine"]: v["effect_public_key_hex"], "achilles": v["gate_public_key_hex"]})
    itself = v["valid"][0]
    at(_instant(itself["evidence"]["observed_at"]) + timedelta(minutes=1))
    dep = _deployment(itself["evidence"]["deployment"])

    assert len(v["invalid"]) >= 26
    for case in v["invalid"]:
        with pytest.raises(core.EvidenceRefused) as refusal:
            core.validate_evidence(copy.deepcopy(case["evidence"]))
        assert case["code"] == refusal.value.code, case["why"]
        refused = _post_effect(service, dep, _wire(itself["envelope"]), case["evidence"])
        assert refused.status_code == 400, (case["why"], refused.content[:300])
        assert _code(_refusal(refused)) == case["code"], (case["why"], _refusal(refused)[:200])
    assert not WorkflowChainOutcome.objects.filter(deployment=dep).exists()

    taken = 0
    for case in v["valid"]:
        document = case["evidence"]
        assert len(oc.canonical_bytes(document)) == case["canonical_bytes"], case["why"]
        sent = _post_effect(service, dep, _wire(case["envelope"]), document)
        if document["deployment"] != str(dep.uuid):
            # The core's largest v7 document names a 200-character deployment, which no
            # deployment here can be (a uuid): refused here only for the deployment it names,
            # and not for its size.
            assert len(oc.canonical_bytes(document)) == core.MAX_EVIDENCE_BYTES_V7, case["why"]
            assert sent.status_code == 400 and "not this one" in _refusal(sent), sent.content[:300]
            continue
        assert sent.status_code == 201, (case["why"], sent.content[:300])
        row = WorkflowChainOutcome.objects.get(effect_dispatch_id=document["dispatch_id"])
        assert row.effect_evidence == document and row.evidence_digest == case["evidence_digest"]
        assert observed_effects.evidence_in_force(row, str(dep.uuid)) == document
        taken += 1
    assert taken == WorkflowChainOutcome.objects.filter(deployment=dep).count() == len(v["valid"]) - 1 == 5


@pytest.mark.django_db
def test_the_largest_v7_record_is_taken_in_and_a_byte_past_the_bound_is_not(service, trust, at):  # noqa: F811 - fixtures imported by name
    """The core's largest document, naming a deployment there is here, signed by a key of this
    test's own: over the bound this intake had before v7."""
    key = _key("observed-effect v7 at the bound, a test's key")
    trust({core.ENGINE: oc.raw_public_key(key).hex()})
    dep = Deployment.objects.create(name="v7-at-the-bound", owner=_admin())
    document = copy.deepcopy(_case("the largest document there is")["evidence"])
    document["deployment"] = document["dispatch"]["verified"]["workflow_approval"]["deployment"] = str(dep.uuid)
    at(_instant(document["observed_at"]) + timedelta(minutes=1))
    body = json.dumps(
        {"envelope": _sign_effect(document, key), "evidence": document}, separators=(",", ":"), ensure_ascii=False
    ).encode()
    bound, url = observed_effects.MAX_BODY_BYTES, _base(dep) + "observed-effects/"
    assert oc.MAX_PAYLOAD_B64 + core.MAX_EVIDENCE_BYTES < len(body) < bound

    over = service.post(url, body + b" " * (bound + 1 - len(body)), content_type="application/json")
    assert over.status_code == 413 and not WorkflowChainOutcome.objects.filter(deployment=dep).exists()
    sent = service.post(url, body, content_type="application/json")
    assert sent.status_code == 201, sent.content[:300]
    assert WorkflowChainOutcome.objects.get(deployment=dep).effect_evidence == document


@pytest.mark.django_db
@pytest.mark.parametrize("why", [
    "every axis bound", "a principal on the caller's word", "a customer's own stop: nothing asked",
    "a customer's own stop that names nobody", "a permit that says nothing of its principals",
])
def test_a_v7_record_is_shown_with_its_principals_as_signed_and_the_rest_as_v6(service, trust, at, why):  # noqa: F811 - fixtures imported by name
    v, case = _v7(), _case(why)
    document = case["evidence"]
    trust({v["effect_engine"]: v["effect_public_key_hex"]})
    at(_instant(document["observed_at"]) + timedelta(minutes=1))
    dep = _deployment(document["deployment"])
    sent = _post_effect(service, dep, _wire(case["envelope"]), document)
    assert sent.status_code == 201, sent.content[:300]
    row = WorkflowChainOutcome.objects.get(effect_dispatch_id=document["dispatch_id"])
    reading = _served(dep, row)["effect_reading"]

    signed = document["dispatch"]["verified"]["principals"]
    assert "principals" in reading, "what the gate established of the principals is not shown"
    assert reading.pop("principals") == signed
    assert reading.pop("principals_reading") == core.principals_reading(document) == (
        core.NO_PRINCIPALS_RECORDED if signed is None else core.PRINCIPALS_AS_SIGNED)
    # What is left is the reading of the v6 record it holds, but for the version's name.
    before = observed_effects.shown(_Row(_as_v6(document)), document["deployment"])
    assert reading == {**before, "schema": "mythos.observed-effect/v7"}
    assert reading["execution"] == {"state": "accepted", "basis": "reported", "words": core.ACCEPTED_AS_REPORTED}
    # No name of anybody is served: the vector gives the names beside its documents.
    served = json.dumps(_served(dep, row))
    assert v["names"]["principal"] not in served and v["names"]["executor"] not in served

    # The record a recovery collects says the same execution.
    (entry,) = recovery_collection._pending_provider_jobs(dep, "2026-12-25T00:00:00.000000Z")["entries"]
    assert entry["execution"] == reading["execution"]


@pytest.mark.parametrize("why", ["every axis bound", "a principal on the caller's word", "a permit that says nothing"])
def test_nothing_reads_a_v7_record_as_more_or_less_than_the_v6_record_it_holds(why):
    """Bound principals prove no hop of an authority chain, and asserted ones take none away:
    the state its dispatch ran under, its approvals and what is found in its binding are read
    as a v6 record's are."""
    document = _case(why)["evidence"]
    row, held = _Row(document), _Row(_as_v6(document))
    deployment = document["deployment"]
    assert observed_effects.evidence_in_force(row, deployment) == document
    assert authority_chain_records.dispatch_state(document, row) == authority_chain_records.dispatch_state(
        held.effect_evidence, held)
    assert observed_effects.approval_recipients(row, deployment) == observed_effects.approval_recipients(held, deployment)
    assert observed_effects.approval_recipients(row, deployment) is not None
    assert observed_effects.binding_findings(document) == observed_effects.binding_findings(held.effect_evidence)


def test_a_v6_record_beside_it_reads_as_it_did():
    v6 = json.loads((VECTORS / "observed-effect-v6.json").read_text(encoding="utf-8"))
    (itself,) = [c["evidence"] for c in v6["valid"] if c["why"] == "the document itself"]
    reading = observed_effects.shown(_Row(itself), itself["deployment"])
    assert reading["fence"] == itself["dispatch"]["fence"]
    assert not {"principals", "principals_reading"} & set(reading)


def test_a_claims_file_line_that_names_a_v7_record_is_answered_as_one_that_names_a_v6():
    """The core's reader knows the schema. This service hands it the keyring of signed outcomes
    alone, so of an effect record of any version it cannot tell: v7 is neither found where v6
    is not, nor refused where v6 is not."""
    assert set(core.EVIDENCE_SCHEMAS) <= set(claims_file.RECORD_SCHEMAS)

    class File:
        lines = ()

    answers = set()
    for name in ("observed-effect-v6.json", "observed-effect-v7.json"):
        case = json.loads((VECTORS / name).read_text(encoding="utf-8"))["valid"][0]
        record = claims_file.SignedRecord(_wire(case["envelope"]), case["evidence"])
        cited = f"record:{case['evidence']['schema']}:{case['evidence_digest']}"
        answer = recording._resolver(File(), {}, (), [record]).resolve("record", cited, line=None, previous_digest=None)
        answers.add((answer.answer, answer.cause))
    assert len(answers) == 1 and answers.pop()[0] == claims_file.CANNOT_TELL
