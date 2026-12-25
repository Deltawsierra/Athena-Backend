"""Recording one signed version of a claims file: every check first, then one insert.

:func:`record` is the only writer. Its checks read what they need with no transaction
open: the bytes, the signature, the place of the version in its subject's history, every
line that moved, and for a deployment's file the product's file it stands beside. Any one
that fails refuses the version by its own code and records nothing. What is left for the
write is one insert of a bounded row in a transaction of its own, so the database's one
write lock, which a stop needs too, is held for that insert and nothing else
(``tests/test_no_stop_waits_on_a_claims_file.py``).

Two versions checked at the same moment cannot both be recorded: the second insert breaks
the one-row-per-version rule and is refused as ``head_moved``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import uuid
from collections.abc import Iterable

from django.db import IntegrityError, transaction
from mythos_core import strict
from mythos_core.outcome import OUTCOME_SCHEMA

from assurance import observed_outcomes
from assurance.models import Deployment

from .keyring import KeyringUnreadable, configured_keyring
from .models import ClaimsFileVersion
from .resolvers import KIND, assurance_claim_resolver

logger = logging.getLogger(__name__)

PRODUCT = "product"
_DEPLOYMENT = re.compile(r"deployment:([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\Z")

#: This service's own codes, beside the core's, and the HTTP status each is answered with.
#: A code of the core's is a 400: the file itself is at fault.
CODES = {
    "envelope_too_large": 413,
    "subject_unknown": 404,
    "version_not_recorded": 404,
    "deployment_unknown": 404,
    "subject_mismatch": 400,
    "format_unavailable": 503,
    "keyring_unreadable": 503,
    "already_recorded": 409,
    "version_not_next": 409,
    "supersedes_not_head": 409,
    "head_moved": 409,
    "previous_not_readable": 409,
    "removed_id_reused": 409,
    "product_file_required": 400,
    "product_file_not_recorded": 409,
    "product_file_not_current": 409,
    "product_file_not_verified": 409,
}


class ClaimsFileRefused(Exception):
    """A version was refused and nothing was recorded. ``code`` says why, and
    ``refusals`` holds each reason as its code, its field and a sentence."""

    def __init__(self, code: str, reason: str, *, field: str = strict.DOCUMENT, refusals=None):
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.status = CODES.get(code, 400)
        self.refusals = refusals or [{"code": code, "field": field, "reason": reason}]


def require_format() -> None:
    """Refuse when the core's format cannot be loaded now. It loads when it is first used
    and never with the URL configuration, which every stop is served from, so a fault in
    it is met here."""
    try:
        from mythos_core import claims_file  # noqa: F401 - loaded, and used by what follows
    except Exception:
        logger.exception("the claims-file format could not be loaded")
        raise ClaimsFileRefused(
            "format_unavailable", "the record cannot be read now: the claims-file format could not be loaded"
        ) from None


def deployment_of(subject: str) -> Deployment | None:
    """The deployment ``subject`` names, or None for the product. Refuses a subject of
    neither form, and one that names no deployment here."""
    if subject == PRODUCT:
        return None
    named = _DEPLOYMENT.match(subject) if isinstance(subject, str) else None
    if named is None:
        raise ClaimsFileRefused("subject_unknown", "a subject is product, or deployment: and a deployment's uuid")
    found = Deployment.objects.filter(uuid=uuid.UUID(named.group(1))).first()
    if found is None:
        raise ClaimsFileRefused("deployment_unknown", "no deployment here has that uuid")
    return found


def head_of(subject: str) -> ClaimsFileVersion | None:
    """The newest recorded version of ``subject``'s file."""
    return ClaimsFileVersion.objects.filter(subject=subject).order_by("-version").first()


def _envelope_of(row: ClaimsFileVersion):
    """``row``'s envelope. One that cannot be parsed is read as no envelope at all."""
    try:
        return strict.loads(row.envelope)
    except strict.StrictRefused:
        return None


def verdict_of(row: ClaimsFileVersion, keyring):
    """The core's ``ClaimsFileVerdict`` on ``row``'s envelope now."""
    from mythos_core import claims_file as cf

    return cf.verify_claims_file(_envelope_of(row), keyring)


def stored_as_recorded(row: ClaimsFileVersion, digest: str | None) -> bool:
    """Whether ``row`` still holds what was recorded: its payload has its digest and is
    the payload its envelope carries, whose verified digest is ``digest``."""
    payload = bytes(row.payload)
    try:
        carried = base64.b64decode(strict.loads(row.envelope)["payload"], validate=True)
        document = strict.loads(payload)
    except (ValueError, TypeError, KeyError):
        return False
    return (
        row.digest == digest == "sha256:" + hashlib.sha256(payload).hexdigest()
        and carried == payload
        and isinstance(document, dict)
        and (document.get("subject"), document.get("version")) == (row.subject, row.version)
        and document.get("supersedes") == row.supersedes
    )


def _opened(raw: bytes, keyring):
    """The envelope in ``raw`` and its verdict, once it is authentic."""
    from mythos_core import claims_file as cf

    if len(raw) > cf.MAX_ENVELOPE_BYTES:
        raise ClaimsFileRefused("envelope_too_large", f"an envelope is at most {cf.MAX_ENVELOPE_BYTES} bytes")
    try:
        envelope = strict.loads(raw)
    except strict.StrictRefused as exc:
        raise ClaimsFileRefused(exc.code, "the envelope is not strict JSON") from None
    verdict = cf.verify_claims_file(envelope, keyring)
    if not verdict.authentic:
        raise ClaimsFileRefused(verdict.code, verdict.reason)
    return envelope, verdict


def _previous(head: ClaimsFileVersion, keyring) -> dict:
    """The version before, as :func:`check_moves` reads it. Its signature must still hold
    and its row must be as recorded. A rule about wording, patterns or the work of matching
    that was made stricter since it was signed does not hold back the version that puts it
    right (``claims_file.WAYS_OUT``)."""
    from mythos_core import claims_file as cf

    verdict = cf.verify_previous_version(_envelope_of(head), keyring)
    if not verdict.authentic:
        raise ClaimsFileRefused(
            "previous_not_readable", f"version {head.version} on record does not verify now ({verdict.code})"
        )
    if not stored_as_recorded(head, verdict.digest):
        raise ClaimsFileRefused("previous_not_readable", f"version {head.version} on record is not as it was signed")
    return strict.loads(bytes(head.payload))


def _in_its_place(file, digest: str, head: ClaimsFileVersion | None) -> None:
    if ClaimsFileVersion.objects.filter(digest=digest).exists():
        raise ClaimsFileRefused("already_recorded", "this version is already recorded")
    following = 1 if head is None else head.version + 1
    if file.version != following:
        raise ClaimsFileRefused("version_not_next", f"the next version is {following}", field="version")
    if head is not None and file.supersedes != head.digest:
        raise ClaimsFileRefused(
            "supersedes_not_head", f"supersedes is the digest of version {head.version}", field="supersedes"
        )


def _no_id_returns(file, head: ClaimsFileVersion, previous: dict) -> None:
    """A line's id, once taken out of a file, never comes back to mean another line."""
    entering = {line.id: index for index, line in enumerate(file.lines)}
    for line in previous["lines"]:
        entering.pop(line["id"], None)
    if not entering:
        return
    refusals = []
    earlier = ClaimsFileVersion.objects.filter(subject=head.subject, version__lt=head.version)
    for payload in earlier.order_by("-version").values_list("payload", flat=True).iterator(chunk_size=1):
        for line in strict.loads(bytes(payload))["lines"]:
            index = entering.pop(line["id"], None)
            if index is not None:
                refusals.append(
                    {"code": "removed_id_reused", "field": f"lines[{index}].id",
                     "reason": "names a line an earlier version held and a later one took out"}
                )
    if refusals:
        raise ClaimsFileRefused("removed_id_reused", refusals[0]["reason"], refusals=refusals)


def _resolver(file, keyring, audits: Iterable, records: Iterable):
    """What this service can say of an evidence id. An ``audit`` and a ``record`` are
    signed, so the core reads them from what was handed in. An ``assurance-claim`` is this
    service's own, and is read here, before the check begins. This service has no checkout
    and no test report, so of a ``change`` and a ``test`` it cannot tell, and the core
    refuses a version that brings a new one."""
    from mythos_core import claims_file as cf

    outcomes = observed_outcomes.trusted_keyring()
    return cf.resolver_by_kind(
        {
            "audit": cf.audit_resolver(keyring, audits),
            KIND: assurance_claim_resolver(file),
            "record": cf.record_resolver({} if outcomes is None else {OUTCOME_SCHEMA: outcomes}, records),
        }
    )


def _refused_by_core(problems) -> None:
    if problems:
        first = problems[0]
        raise ClaimsFileRefused(
            first.code,
            first.message,
            refusals=[{"code": each.code, "field": each.field, "reason": each.message} for each in problems],
        )


def _beside_the_product(file, keyring) -> None:
    from mythos_core import claims_file as cf

    if file.product_file is None:
        raise ClaimsFileRefused(
            "product_file_required", "a deployment's file names the product's by digest", field="product_file"
        )
    product = head_of(PRODUCT)
    if product is None:
        raise ClaimsFileRefused("product_file_not_recorded", "no version of the product's file is recorded")
    if file.product_file != product.digest:
        raise ClaimsFileRefused(
            "product_file_not_current", f"the product's file is at version {product.version}", field="product_file"
        )
    verdict = verdict_of(product, keyring)
    if not verdict.authentic or not stored_as_recorded(product, verdict.digest):
        raise ClaimsFileRefused("product_file_not_verified", "the product's file on record does not verify now")
    _refused_by_core(cf.refusals_against_product(file, verdict.file))


def record(subject: str | None, raw: bytes, *, by, audits: Iterable = (), records: Iterable = ()):
    """Record the signed version in ``raw`` and return its row, or raise
    :class:`ClaimsFileRefused` with nothing written.

    ``subject`` is the one the caller named, or None to take the file's own. ``by`` is the
    signed-in admin. ``audits`` and ``records`` are signed evidence the caller holds, for
    the ids the file names. Never called inside a transaction: the insert refuses one
    (``RuntimeError``), since the caller's would hold the write lock past it."""
    require_format()
    from mythos_core import claims_file as cf

    if subject is not None:
        deployment_of(subject)
    try:
        keyring = configured_keyring()
    except KeyringUnreadable as exc:
        raise ClaimsFileRefused("keyring_unreadable", str(exc)) from None
    envelope, verdict = _opened(raw, keyring)
    file = verdict.file
    if subject is not None and file.subject != subject:
        raise ClaimsFileRefused("subject_mismatch", "the file is about another subject", field="subject")
    deployment = deployment_of(file.subject)

    head = head_of(file.subject)
    _in_its_place(file, verdict.digest, head)
    previous = None if head is None else _previous(head, keyring)
    if previous is not None:
        _no_id_returns(file, head, previous)
    _refused_by_core(cf.check_moves(previous, file, _resolver(file, keyring, audits, records)).refusals)
    if deployment is not None:
        _beside_the_product(file, keyring)

    row = ClaimsFileVersion(
        subject=file.subject,
        deployment=deployment,
        version=file.version,
        digest=verdict.digest,
        supersedes=file.supersedes,
        payload=cf.canonical(file),
        envelope=json.dumps(envelope, sort_keys=True, separators=(",", ":")),
        key_id=verdict.key_id,
        recorded_by_pk=by.pk,
        recorded_by_username=by.get_username()[:150],
    )
    try:
        with transaction.atomic(durable=True):
            row.save()
    except IntegrityError:
        raise ClaimsFileRefused("head_moved", "another version was recorded at the same moment") from None
    return row
