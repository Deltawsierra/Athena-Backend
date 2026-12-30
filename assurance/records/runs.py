"""A measured run recorded, and read.

:func:`record` is the only writer of :class:`MeasuredRun`. What an engine measured is taken
as it was signed, and what an admin reports as reported: nothing here counts again, rounds,
or makes a figure better than its counts.

THE SIGNATURE. A signed run is ``{"envelope": ..., "inputs": ...}``: a
``mythos_core.outcome`` envelope, the platform's one signature format, whose evidence digest
is the digest of the inputs beside it, signed by a key the keyring
(``ASSURANCE_OUTCOME_KEYRING``) files under one of :data:`SIGNERS`. Those names sign nothing
else: the keyring refuses one key filed under two, and the chain-outcome route refuses what
one of them signed (:mod:`assurance.observed_outcomes`). ``held`` signs a run that completed
and ``incomplete`` one that was stopped. No engine signs one yet, so no key is filed under
these names and every signed run is refused until one is.

A signature is read again on every read: a run whose key is trusted no longer reads as
``reported``, and says that its signature does not verify now. A run made in a lab reads
``simulated`` whoever signed it, and is never this deployment's own figure.

Each run says in which mode the gate was, and whether it counts under the agreement that was in
force when it was made (:mod:`.agreements`). One that does not count is kept and shown.
"""

from __future__ import annotations

from datetime import timedelta

from django.db import IntegrityError
from django.utils import timezone
from mythos_core import outcome as oc
from mythos_core.status import OBSERVED, REPORTED, SIMULATED

from assurance import claim_place, observed_outcomes
from assurance.incident_scope import person_ref

from . import agreements
from . import evidence as ev
from . import fixed_lists as fl
from . import run_inputs as ri
from .models import FixedList, MeasuredRun
from .refusals import RecordRefused, only

#: The names a measuring key is filed under, one for each engine that may measure.
SIGNERS = observed_outcomes.MEASURING_SIGNERS
#: The ``workflow`` a signed run's envelope carries: a run is no workflow's chain.
WORKFLOW = "measured-run"
_ENDED = {oc.HELD: ri.COMPLETED, oc.INCOMPLETE: ri.STOPPED}

#: How far ahead of this service's clock a window may close: clocks drift.
MAX_SKEW = timedelta(minutes=5)

SAID = {
    OBSERVED: "signed by the engine that measured it",
    REPORTED: "reported by an administrator, and signed by nobody",
    SIMULATED: "measured in a lab: not a figure of this deployment",
}
UNVERIFIED = "its signature does not verify now, so it reads as reported"


def digest(document: object) -> str:
    """The digest an envelope names a document by (``mythos_core.outcome``)."""
    return oc.evidence_digest_of(document)


def check_row(row: MeasuredRun) -> None:
    """Refuse a row that is not what its own inputs make, or whose basis is more than it
    rests on. ``MeasuredRun.save`` calls it before its insert opens a transaction."""
    try:
        document = ri.document_of(row.inputs)
    except ri.InputsRefused as refused:
        raise RecordRefused("inputs_refused", str(refused)) from None
    if row.document != document or row.document_digest != digest(document) or row.inputs_digest != digest(row.inputs):
        raise RecordRefused("document_not_its_inputs", "the document is what the run's counts make, and no other")
    said = (row.inputs["deployment"], row.inputs["family"], row.inputs["criteria"], *ri.window(row.inputs))
    if (str(row.deployment.uuid), row.family, row.criteria_digest, row.window_start, row.window_end) != said:
        raise RecordRefused("document_not_its_inputs", "a column says something else than the run's inputs")
    if row.basis != _basis(row.inputs, signed=bool(row.signer)):
        raise RecordRefused("document_not_its_inputs", "the basis is more than the run rests on")


MeasuredRun.check_row = check_row


def _basis(inputs: dict, *, signed: bool) -> str:
    if inputs["setting"] == ri.LAB:
        return SIMULATED
    return OBSERVED if signed else REPORTED


# -------------------------------------------------------------------- recording


def _signed(envelope: object, inputs: dict, deployment, keyring) -> tuple[str, str]:
    """Whose measuring key signed ``inputs`` for ``deployment``, and the key's id."""
    verdict = oc.verify_outcome(envelope, keyring)
    if not verdict.authentic:
        raise RecordRefused("signature_refused", f"the envelope is not one this service trusts ({verdict.verdict})")
    outcome = verdict.outcome
    engine = outcome["observer"]["engine"]
    if engine not in SIGNERS:
        raise RecordRefused("wrong_signer", f"a run is signed by a measuring key, one of {', '.join(SIGNERS)}")
    if outcome["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the run is signed for another deployment")
    if outcome["evidence_digest"] != digest(inputs):
        raise RecordRefused("not_what_was_signed", "the inputs are not the ones the signature names")
    if outcome["workflow"] != WORKFLOW or _ENDED.get(outcome["status"]) != inputs["ended"]:
        raise RecordRefused(
            "signature_refused", f"a run is signed as {WORKFLOW}, held where it completed and incomplete where it was stopped")
    return engine, verdict.key_id


def _corrects(deployment, inputs: dict, signer: str, named: object) -> str | None:
    """The run this one corrects. What an engine signed is corrected by that engine alone,
    so a typed count never takes the place of a measured one."""
    if named is None:
        return None
    before = (
        MeasuredRun.objects.filter(deployment_id=deployment.pk, inputs_digest=named).first()
        if isinstance(named, str) and ri.DIGEST.fullmatch(named) else None
    )
    if before is None:
        raise RecordRefused("supersedes_unknown", "supersedes is the inputs_digest of a run of this deployment")
    kind = (inputs["family"], inputs["setting"], inputs["criteria"], signer)
    if (before.family, before.inputs["setting"], before.criteria_digest, before.signer) != kind:
        raise RecordRefused(
            "supersedes_another_kind",
            "a run is corrected by one of its own family, setting and criteria, from whoever measured it")
    if MeasuredRun.objects.filter(deployment_id=deployment.pk, supersedes=named).exists():
        raise RecordRefused("raced", "that run is corrected already: correct the run that corrected it")
    return named


def _checked(deployment, inputs: object) -> dict:
    try:
        document = ri.document_of(inputs)
        opened, closed = ri.window(inputs)
    except ri.InputsRefused as refused:
        raise RecordRefused("inputs_refused", str(refused)) from None
    if inputs["deployment"] != str(deployment.uuid):
        raise RecordRefused("wrong_deployment", "the run names another deployment")
    if any(when is not None and when > timezone.now() + MAX_SKEW for when in (opened, closed)):
        raise RecordRefused("inputs_refused", "the run's window is not over yet")
    if inputs["criteria"] and not FixedList.objects.filter(
        deployment_id=deployment.pk, purpose=fl.ACCEPTANCE_CRITERIA, content_digest=inputs["criteria"]
    ).exists():
        raise RecordRefused("criteria_unknown", "no criteria of this deployment have that digest")
    named = {(one["kind"], one["ref"]) for one in ri.evidence_named(inputs) if one["kind"] != ev.ARTIFACT}
    missing = sorted(named - ev.standing(deployment, named))
    if missing:
        raise RecordRefused("evidence_unknown", f"no {missing[0][0]} of this deployment that stands now is {missing[0][1]}")
    return document


def record(deployment, body: object, *, by) -> MeasuredRun:
    """Record one run of ``deployment`` posted by ``by``, signed or reported."""
    body = only(body, frozenset({"inputs", "envelope", "supersedes"}), frozenset({"inputs"}), "a measured run")
    inputs = body["inputs"]
    document = _checked(deployment, inputs)
    signer = key_id = ""
    envelope = body.get("envelope")
    if envelope is not None:
        try:
            keyring = observed_outcomes.load_keyring()
        except observed_outcomes.KeyringUnavailable:
            raise RecordRefused(
                "keyring_unavailable", "no signed run can be checked now: the keys this service trusts cannot be read"
            ) from None
        signer, key_id = _signed(envelope, inputs, deployment, keyring)
    supersedes = _corrects(deployment, inputs, signer, body.get("supersedes"))
    opened, closed = ri.window(inputs)
    row = MeasuredRun(
        deployment=deployment, family=inputs["family"], inputs=inputs, inputs_digest=digest(inputs),
        document=document, document_digest=digest(document), criteria_digest=inputs["criteria"],
        basis=_basis(inputs, signed=bool(signer)), envelope=envelope, signer=signer, key_id=key_id,
        window_start=opened, window_end=closed, supersedes=supersedes, recorded_by_ref=person_ref(by.pk),
    )
    if MeasuredRun.objects.filter(deployment_id=deployment.pk, inputs_digest=row.inputs_digest).exists():
        raise RecordRefused("already_recorded", "this run is recorded already")
    try:
        row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this run, or a correction of the same one, was recorded at the same moment") from None
    return row


# ---------------------------------------------------------------------- reading


def reading(row: MeasuredRun, deployment, keyring) -> dict:
    """What ``row`` reads as now: whether it is as it was recorded, and what it rests on."""
    try:
        whole = digest(row.inputs) == row.inputs_digest and digest(row.document) == row.document_digest
    except (TypeError, ValueError):
        whole = False
    if not whole:
        return {
            "readable": False, "basis": None, "signature": None,
            "rests_on": "this run cannot be read: it is not as it was recorded",
        }
    basis, said, signature = row.basis, SAID[row.basis], "none"
    if row.signer:
        try:
            _signed(row.envelope, row.inputs, deployment, keyring or {})
            signature = "verifies"
        except RecordRefused:
            signature = "does_not_verify"
    if basis == OBSERVED and signature != "verifies":
        basis, said = REPORTED, UNVERIFIED
    return {"readable": True, "basis": basis, "signature": signature, "rests_on": said}


def served(row: MeasuredRun, read: dict, corrected_by: str | None, agreement: dict) -> dict:
    shown = read["readable"]
    return {
        "uuid": str(row.uuid), "run": row.inputs["run"] if shown else None, "family": row.family,
        "setting": row.inputs["setting"] if shown else None,
        "comes_from": claim_place.of_run(row.inputs["setting"] if shown else None, read["basis"]), "ended": row.inputs["ended"] if shown else None,
        # In which mode the gate was, what that may be read as, and whether the run counts.
        "agreement": agreement,
        **read, "signed_by": row.signer or None, "key_id": row.key_id or None,
        "window_start": row.window_start, "window_end": row.window_end, "criteria": row.criteria_digest or None,
        "inputs_digest": row.inputs_digest, "document_digest": row.document_digest,
        "supersedes": row.supersedes, "corrected_by": corrected_by,
        "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
        "document": row.document if shown else None, "evidence": ri.evidence_named(row.inputs) if shown else None,
    }


def serve(deployment, rows: list[MeasuredRun]) -> list[dict]:
    keyring = observed_outcomes.trusted_keyring()
    corrected = dict(
        MeasuredRun.objects.filter(deployment_id=deployment.pk, supersedes__in=[row.inputs_digest for row in rows])
        .values_list("supersedes", "inputs_digest")
    )
    held, read = agreements.history(deployment) if rows else [], [reading(row, deployment, keyring) for row in rows]
    return [served(row, one, corrected.get(row.inputs_digest), agreements.of_run(held, row.inputs, one))
            for row, one in zip(rows, read, strict=True)]


def page(deployment, *, family: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s measured runs, the newest first."""
    rows = MeasuredRun.objects.filter(deployment_id=deployment.pk)
    if family is not None:
        rows = rows.filter(family=family)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "measured_runs": serve(deployment, shown),
        "measured_run_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }
