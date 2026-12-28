"""Where the evidence behind a claim comes from, in one plain word beside it.

Evidence has a strength (:mod:`assurance.claim_confidence`) and a place. A reader who is told
"technically verified" still does not know whether that was a paper, a lab, a test of the
product or a test of their own system. The places, weakest first (:data:`PLACES`):

- :data:`PUBLISHED`: published research. No claim of a deployment rests on a paper by any
  record this service keeps, so no claim reads it today;
- :data:`LAB`: a lab test. The claim was tested in a development or another named place that
  is not the product as it is used;
- :data:`PRODUCT`: a test of the product itself;
- :data:`CUSTOMER`: a test at the customer, on the system in production.

**Never a higher word than the record gives.** ``production`` is what a deployment is called
when nobody says otherwise, so that word alone never makes a test one at the customer. It
takes an evidence audit that is current and admitted an item that says the claim holds: evidence of an independent
observer, checked against the state it speaks of, and naming this deployment
(:mod:`assurance.evidence_audit`). Without one the claim reads as a test of the product.

A claim that no test stands behind reads :data:`NOT_SHOWN` and says why: it was withdrawn or
is out of date, or it rests on a document, on what a supplier says, or on settings that were
read and not tried. The word is worked out at every read and stored nowhere. It moves no claim
and no decision.
"""

from __future__ import annotations

PUBLISHED = "published research"
LAB = "a lab test"
PRODUCT = "a test of the product itself"
CUSTOMER = "a test at the customer"
PLACES = (PUBLISHED, LAB, PRODUCT, CUSTOMER)
NOT_SHOWN = "not shown"

#: The classes a test stands behind. Every other class is something read or something said.
_TESTED = frozenset({"technically_verified", "partially_verified"})
_NOT_TESTED = {
    "configuration_verified": "it rests on settings that were read, and nothing was tried",
    "document_supported": "it rests on a document, and nothing was tried",
    "contractually_stated": "it rests on what a contract says, and nothing was tried",
    "vendor_asserted": "it rests on what the supplier says, and nothing was tried",
}


def _is(word: str, because: str) -> dict:
    return {"word": word, "because": because}


def of_claim(claim) -> dict:
    """The place of the evidence behind ``claim`` (:class:`~assurance.models.AssuranceClaim`),
    as ``{"word", "because"}``. Reads the row alone."""
    from .claim_confidence import SUPPORTING_STATUSES
    from .evidence_audit import audit_is_current

    if str(claim.status) not in SUPPORTING_STATUSES:
        return _is(NOT_SHOWN, "no current evidence supports the claim")
    if claim.is_stale:
        return _is(NOT_SHOWN, "the claim is past the day it holds until")
    kind = str(claim.evidence_class)
    if claim.vendor_asserted:
        return _is(NOT_SHOWN, _NOT_TESTED["vendor_asserted"])
    if kind not in _TESTED:
        return _is(NOT_SHOWN, _NOT_TESTED.get(kind, "the record does not say what it rests on"))
    if claim.environment in ("dev", "other"):
        return _is(LAB, "the system was tested in a place that is not production or its rehearsal")
    if claim.environment == "production" and audit_is_current(claim) and _admitted(claim.evidence_audit):
        return _is(CUSTOMER, "an independent observer's evidence of this system in production was checked and counts")
    return _is(PRODUCT, "a test of ours reached the system, and no independent check at the customer is on record")


def _admitted(audit: object) -> bool:
    """Whether an item that says the claim holds was admitted."""
    items = audit.get("admitted") if isinstance(audit, dict) else None
    return isinstance(items, list) and any(isinstance(one, dict) and one.get("outcome") == "pass" for one in items)


def of_run(setting: str | None, basis: str | None) -> dict:
    """The same for a measured run (:mod:`assurance.records.runs`): where it was made, and
    whether a measuring key's signature stands behind it now."""
    if setting is None:
        return _is(NOT_SHOWN, "the run cannot be read")
    if setting == "lab":
        return _is(LAB, "the run was made in a lab")
    if basis != "observed":
        return _is(NOT_SHOWN, "the run is somebody's word: no signature of a measuring key stands behind it now")
    return _is(PRODUCT, "a measuring key signed a run in the deployment, and nothing says that it was in production")
