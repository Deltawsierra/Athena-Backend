"""Claims files for the tests: invented lines, signed by keys made for one run.

No key here is read from anywhere or written anywhere: each is generated when this module
loads and dropped with the process.
"""

from __future__ import annotations

import base64
import copy
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mythos_core import claims_file as cf
from mythos_core.outcome import raw_public_key

SIGNER, AUDITOR, OPERATOR, STRANGER = (Ed25519PrivateKey.generate() for _ in range(4))

PLAN = "plan:sample-plan#sample.retention"
CHANGE = "change:example-owner/example-repo@" + "4" * 40
CLAIM = "assurance-claim:{}"
TEST = "test:example-owner/example-repo@" + "5" * 40 + ":tests/test_x.py::test_y#7"
RECORD = "record:mythos.outcome/v1:sha256:" + "6" * 64


def published(signer=SIGNER, auditor=AUDITOR, status="active", **others) -> dict:
    """The setting's document: public keys by role, as the engine publishes its own."""

    def keys(private):
        return {"keys": {"k1": {"public_key": base64.b64encode(raw_public_key(private)).decode(), "status": status}}}

    held = {"claims-signer": signer, "claims-auditor": auditor, "operator": OPERATOR, **others}
    return {"roles": {role: keys(private) for role, private in held.items() if private is not None}}


def line(id="sample.retention", text="The sample service keeps each log line for thirty days.", **fields) -> dict:
    return {
        "id": id,
        "text": text,
        "variants": [],
        "scope": "product",
        "level": "planned",
        "evidence": [{"kind": "plan", "id": PLAN}],
        "moved": {"from": None, "by": "reviewer-one", "at": "2026-12-19T09:00:00.000000Z", "why": "entered-from-plan"},
        "never_read_as": [],
        "travels_with": [],
        "disclosure": "internal",
        "expires_at": None,
        **fields,
    }


def phrase(id="forbid.loses", text="never loses a request") -> dict:
    return {
        "id": id, "match": "phrase", "text": text, "pattern": None, "catches": [], "passes": [],
        "why": "overstated", "disclosure": "public",
    }


def pattern(id="forbid.loses-none", pattern="loses (no|any) request") -> dict:
    return {
        "id": id, "match": "pattern", "text": "a claim that nothing is lost", "pattern": pattern,
        "catches": ["it loses any request", "it loses no request"], "passes": ["it keeps a request", "it loses a key"],
        "why": "overstated", "disclosure": "public",
    }


def file(**fields) -> dict:
    """Version 1 of the product's file, or what ``fields`` make of it."""
    return {
        "schema": cf.SCHEMA,
        "subject": "product",
        "version": 1,
        "supersedes": None,
        "issued_at": "2026-12-20T10:00:00.000000Z",
        "product_file": None,
        "lines": [line()],
        "forbidden": [],
        **fields,
    }


def after(before: dict, **fields) -> dict:
    """The next version of ``before``."""
    return {**copy.deepcopy(before), "version": before["version"] + 1, "supersedes": cf.digest(before), **fields}


def for_deployment(uuid, product: dict, **fields) -> dict:
    """Version 1 of a deployment's file, beside ``product``."""
    return file(
        subject=f"deployment:{uuid}",
        product_file=cf.digest(product),
        lines=[line("site.retention", "This site keeps each log line for ninety days.", scope="deployment")],
        forbidden=copy.deepcopy(product["forbidden"]),
        **fields,
    )


def signed(document: dict, key=SIGNER) -> bytes:
    """The bytes a person posts: ``document`` in its envelope, signed by ``key``."""
    return json.dumps(cf.sign_claims_file(document, key)).encode()


def claim_ids(*claims) -> list[dict]:
    """A line's evidence: a plan, and each of ``claims`` (assurance claims) by its uuid."""
    named = [{"kind": "assurance-claim", "id": CLAIM.format(claim.uuid)} for claim in claims]
    return sorted([*named, {"kind": "plan", "id": PLAN}], key=lambda each: (each["kind"], each["id"]))


def put_on_record(document: dict, by, deployment=None):
    """``document`` signed and stored as a recorded version, past the checks that refuse it
    today: nothing here can resolve a ``change`` or a ``test``, so no line above ``planned``
    is admitted, and what a reader makes of one is tested on a row stored like this."""
    from claimsfile.models import ClaimsFileVersion
    from mythos_core.outcome import key_id_for

    row = ClaimsFileVersion(
        subject=document["subject"], deployment=deployment, version=document["version"], digest=cf.digest(document),
        supersedes=document["supersedes"], payload=cf.canonical(document), envelope=signed(document).decode(),
        key_id=key_id_for(raw_public_key(SIGNER)), recorded_by_pk=by.pk, recorded_by_username=by.get_username(),
    )
    row.save()
    return row
