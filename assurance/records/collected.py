"""What a collector saw, taken in as it was signed, and read.

:func:`record` is the only writer of :class:`CollectedRecord`. Two kinds are open: a running
copy, seen to run some bytes or to be gone (:mod:`assurance.records.copies`), and a look at
one stage of such a copy (:mod:`assurance.records.stages`). Nobody types one: a person's word
that a copy was updated is not a sighting of it.

THE SIGNATURE. A record is ``{"kind", "document", "envelope"}``: the envelope is a
``mythos_core.outcome``, the platform's one signature format, whose evidence digest is the
digest of the document beside it and whose instant is the one the document gives, signed by a
key the keyring (``ASSURANCE_OUTCOME_KEYRING``) files under one of :data:`SIGNERS`. That name
signs nothing else: the keyring refuses one key filed under two, and the chain-outcome route
refuses what it signed (:mod:`assurance.observed_outcomes`). No collector signs one yet, so
every record is refused until a key is filed.

A signature is read again on every read, so a record whose key is trusted no longer moves
nothing. Nothing here asks a copy anything, starts an update, or reads that one finished.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta

from django.db import IntegrityError
from django.utils import timezone
from mythos_core import outcome as oc
from mythos_core.status import OBSERVED

from assurance import observed_outcomes
from assurance.incident_scope import person_ref

from . import copies, stages
from .models import CollectedRecord
from .refusals import RecordRefused, only

RUNNING_COPY = "running_copy"
#: The kinds that can be recorded now.
STAGE_LOOK = "stage_look"
KINDS = (RUNNING_COPY, STAGE_LOOK)

#: The names a collector's key is filed under.
SIGNERS = observed_outcomes.COLLECTING_SIGNERS
#: The ``workflow`` the envelope of each kind carries: it is no workflow's chain.
WORKFLOW = "running-copy"
WORKFLOWS = {RUNNING_COPY: WORKFLOW, STAGE_LOOK: "stage-look"}

#: How far ahead of this service's clock a sighting may be: clocks drift.
MAX_SKEW = timedelta(minutes=5)


def digest(document: object) -> str:
    """The digest an envelope names a document by (``mythos_core.outcome``)."""
    return oc.evidence_digest_of(document)


def _seen_at(kind: str, document: object):
    try:
        return stages.check(document) if kind == STAGE_LOOK else copies.check(document)
    except copies.DocumentRefused as refused:
        raise RecordRefused("document_refused", str(refused)) from None


def check_row(row: CollectedRecord) -> None:
    """Refuse a row that says something else than its document, or that no key signed.
    ``CollectedRecord.save`` calls it before its insert opens a transaction."""
    if row.kind not in KINDS:
        raise RecordRefused("kind_unknown", f"a collected record is one of {', '.join(KINDS)}")
    seen_at, document = _seen_at(row.kind, row.document), row.document
    said = (
        document["deployment"], document["copy"], document["software"], _event(row.kind, document), digest(document), seen_at)
    if (str(row.deployment.uuid), row.subject, row.belongs_to, row.event, row.document_digest, row.observed_at) != said:
        raise RecordRefused("row_not_its_document", "a column says something else than the document")
    if row.basis != OBSERVED or row.signer not in SIGNERS or not row.key_id or not row.envelope:
        raise RecordRefused("row_not_its_document", "a sighting or a look is recorded only as a collector's key signed it")


CollectedRecord.check_row = check_row


# -------------------------------------------------------------------- recording


def _event(kind: str, document: dict) -> str:
    """What the row's column says beside the document: the event of a sighting, the stage of a look."""
    return document["stage"] if kind == STAGE_LOOK else document["event"]


def signed(envelope: object, document: dict, deployment, keyring, *, kind: str = RUNNING_COPY) -> tuple[str, str]:
    """Whose collector's key signed ``document`` for ``deployment``, and the key's id."""
    verdict = oc.verify_outcome(envelope, keyring)
    if not verdict.authentic:
        raise RecordRefused("signature_refused", f"the envelope is not one this service trusts ({verdict.verdict})")
    outcome = verdict.outcome
    signer = outcome["observer"]["engine"]
    if signer not in SIGNERS:
        raise RecordRefused("wrong_signer", f"a running copy is signed by a collector's key, filed as {', '.join(SIGNERS)}")
    if outcome["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the record is signed for another deployment")
    if outcome["evidence_digest"] != digest(document):
        raise RecordRefused("not_what_was_signed", "the document is not the one the signature names")
    if (outcome["workflow"], outcome["status"], outcome["observed_at"]) != (
            WORKFLOWS[kind], oc.HELD, document["seen_at"]):
        raise RecordRefused(
            "signature_refused", f"a {kind} is signed as {WORKFLOWS[kind]}, held, at the moment its document gives")
    return signer, verdict.key_id


def record(deployment, body: object, *, by) -> CollectedRecord:
    """Record one signed document about ``deployment``, posted by ``by``."""
    fields = frozenset({"kind", "document", "envelope"})
    body = only(body, fields, fields, "a collected record")
    if not isinstance(body["kind"], str) or body["kind"] not in KINDS:
        raise RecordRefused("kind_unknown", f"a collected record is one of {', '.join(KINDS)}")
    document = body["document"]
    seen_at = _seen_at(body["kind"], document)
    if document["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the document names another deployment")
    if seen_at > timezone.now() + MAX_SKEW:
        raise RecordRefused("document_refused", "the copy was seen at a moment that has not come yet")
    try:
        keyring = observed_outcomes.load_keyring()
    except observed_outcomes.KeyringUnavailable:
        raise RecordRefused(
            "keyring_unavailable", "no signature can be checked now: the keys this service trusts cannot be read"
        ) from None
    signer, key_id = signed(body["envelope"], document, deployment, keyring, kind=body["kind"])
    row = CollectedRecord(
        deployment=deployment, kind=body["kind"], subject=document["copy"], belongs_to=document["software"],
        event=_event(body["kind"], document), document=document, document_digest=digest(document), basis=OBSERVED,
        envelope=body["envelope"], signer=signer, key_id=key_id, observed_at=seen_at, recorded_by_ref=person_ref(by.pk),
    )
    known = CollectedRecord.objects.filter(
        deployment_id=deployment.pk, kind=row.kind, document_digest=row.document_digest)
    if known.exists():
        raise RecordRefused("already_recorded", "this is recorded already")
    try:
        row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this was recorded at the same moment") from None
    return row


# ---------------------------------------------------------------------- reading


def stands(row: CollectedRecord, deployment, keyring) -> bool:
    """Whether ``row`` is as it was recorded and its signature verifies now."""
    try:
        check_row(row)
        signer, key_id = signed(row.envelope, row.document, deployment, keyring or {}, kind=row.kind)
    except (RecordRefused, TypeError, ValueError):
        return False
    return (signer, key_id) == (row.signer, row.key_id)


def served(row: CollectedRecord, *, verifies: bool) -> dict:
    return {
        "uuid": str(row.uuid), "kind": row.kind, "subject": row.subject, "belongs_to": row.belongs_to or None,
        "event": row.event, "basis": row.basis if verifies else None,
        "signature": "verifies" if verifies else "does_not_verify",
        "signed_by": row.signer or None, "key_id": row.key_id or None, "occurred_at": row.occurred_at,
        "observed_at": row.observed_at, "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
        "document_digest": row.document_digest, "document": row.document if verifies else None,
    }


def serve(deployment, rows: Iterable[CollectedRecord]) -> list[dict]:
    keyring = observed_outcomes.trusted_keyring()
    for row in (rows := list(rows)):
        row.deployment = deployment
    return [served(row, verifies=stands(row, deployment, keyring)) for row in rows]


def page(deployment, *, belongs_to: str | None, subject: str | None, offset: int, page_size: int) -> dict:
    """One page of what was collected about ``deployment``, the last recorded first."""
    rows = CollectedRecord.objects.filter(deployment_id=deployment.pk)
    if belongs_to is not None:
        rows = rows.filter(belongs_to=belongs_to)
    if subject is not None:
        rows = rows.filter(subject=subject)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "kinds": list(KINDS), "collected_records": serve(deployment, shown),
        "collected_record_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }
