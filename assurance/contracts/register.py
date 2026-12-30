"""What the register takes in: a signed record, once, and whatever a customer takes back.

**A record** (:func:`enter`) is the envelope two of our people signed. It is verified by the core under the keys
an operator enrolled (``CONTRACT_KEYS``) and kept as it came; one that does not verify is refused with the reason,
and nothing is stored. Nobody at the customer signs anything here.

**A taking back** (:func:`take_back`) needs no key, no signature, no contract on record and no reason. It is in
force with its one insert, against every record of the customer there is or will be, until a later record, so two
of our people, gives it back by its digest. A signed one can be entered as a record as well.

``CONTRACT_KEYS`` is JSON: ``{"readers": {"<person>": ["<public key, hex>"]}, "checkers": {...}, "recorders": {...},
"customers": {"<customer>": [...]}}``. A person's key stays enrolled after they leave, or what they signed no
longer verifies and covers nothing.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from functools import lru_cache

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import words
from .models import ContractRecord

#: The parts of ``CONTRACT_KEYS``.
PARTS = ("readers", "checkers", "recorders", "customers")
MOST_NAMED = 200
NO_KEYS = "Nobody is enrolled to sign records of contracts yet. An operator sets it up once"
KEYS_REFUSED = "The keys enrolled for records of contracts cannot be used. An operator has to look at them"

_NOT_TAKEN = {
    "wrong_type": "This is not a record of a contract",
    "unknown_key": "It is signed with a key nobody here is enrolled with",
    "wrong_role": "It needs two signatures: of the person who read the contract, and of another who checked the record",
    "forged": "A signature does not fit the record. It was changed after it was signed, or signed for something else",
    "malformed": "It cannot be read as a record of a contract",
}


class Refused(ValueError):
    """Nothing was stored, and why."""

    def __init__(self, status: int, code: str, reason: str) -> None:
        super().__init__(reason)
        self.status, self.code, self.reason = status, code, reason


class NoKeys(Exception):
    """No record can be verified. The text is for the page."""


def _raw(keys: object) -> list[bytes]:
    if not isinstance(keys, list):
        raise ValueError("keys are a list")
    return [bytes.fromhex(str(one)) for one in keys]


@lru_cache(maxsize=4)
def _ring(held: str, others: tuple[str, ...]):
    from mythos_core import standing_authorization as core

    read = json.loads(held)
    if not isinstance(read, dict) or set(read) - set(PARTS):
        raise ValueError("CONTRACT_KEYS has a part it does not know")
    filed = {part: {who: _raw(keys) for who, keys in (read.get(part) or {}).items()} for part in PARTS}
    return core.standing_keyring(
        readers=filed["readers"], checkers=filed["checkers"], recorders=filed["recorders"], customer_keys=filed["customers"],
        issuer_keys=(), lab_issuer_keys=(), other_roles={"failsafe-operator": [bytes.fromhex(one) for one in others]},
    )


def keyring():
    """The enrolled keys, or :class:`NoKeys`. A key that signs stop orders signs no contract."""
    held = getattr(settings, "CONTRACT_KEYS", "") or ""
    held = json.dumps(held) if isinstance(held, Mapping) else str(held).strip()
    if held in ("", "{}"):
        raise NoKeys(NO_KEYS)
    operators = getattr(settings, "FAILSAFE_OPERATOR_KEYS", None) or {}
    try:
        return _ring(held, tuple(sorted({str(one).strip().lower() for one in operators.values()})))
    except (ValueError, TypeError, AttributeError):
        raise NoKeys(KEYS_REFUSED) from None


def why_no_record() -> str | None:
    """Why no record can be taken in here, or None."""
    try:
        keyring()
    except NoKeys as none:
        return str(none)
    return None


def _schemas() -> dict[str, tuple[str, str]]:
    from mythos_core import standing_authorization as core

    kinds = {
        core.AUTHORIZATION_SCHEMA: ContractRecord.AGREED,
        core.ADDITION_SCHEMA: ContractRecord.ADDED,
        core.TAKING_BACK_SCHEMA: ContractRecord.TAKEN_BACK,
    }
    return {core.PAYLOAD_TYPES[schema]: (schema, kind) for schema, kind in kinds.items()}


def verified(row: ContractRecord):
    """The core's verdict on a kept row, asked again each time it is used; None for one nobody signed."""
    from mythos_core import standing_authorization as core

    if row.envelope is None:
        return None
    schema = next((schema for schema, kind in _schemas().values() if kind == row.kind), "")
    return core.verify_standing(row.envelope, keyring(), schema=schema)


def _insert(row: ContractRecord) -> ContractRecord:
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise Refused(409, "on_record", "This is on record already. Nothing was stored twice.") from None
    return row


def enter(user, envelope: object) -> ContractRecord:
    """Verify and keep one signed document of a contract."""
    from mythos_core import standing_authorization as core

    try:
        ring = keyring()
    except NoKeys as none:
        raise Refused(409, "no_keys", f"Not recorded. {none}.") from None
    declared = envelope.get("payloadType") if isinstance(envelope, dict) else None
    schema, kind = _schemas().get(declared, ("", "")) if isinstance(declared, str) else ("", "")
    if not schema:
        raise Refused(400, "wrong_type", f"Not recorded. {_NOT_TAKEN['wrong_type']}.")
    verdict = core.verify_standing(envelope, ring, schema=schema)
    if not verdict.authentic:
        said = _NOT_TAKEN.get(verdict.verdict, _NOT_TAKEN["malformed"])
        raise Refused(400, verdict.code, f"Not recorded. {said} ({verdict.code}).")
    document = verdict.document
    if kind == ContractRecord.ADDED:
        to = ContractRecord.objects.filter(
            kind=ContractRecord.AGREED, digest=document["authorization"], customer=document["tenant"])
        if not to.exists():
            raise Refused(409, "adds_to_nothing", "Not recorded. The contract these systems are added to is not on record here.")
    return _insert(ContractRecord(
        kind=kind, customer=document["tenant"], digest=verdict.digest, document=document, envelope=envelope,
        recorded_by_ref=person_ref(user.pk),
    ))


def _named(value: object, what: str) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, list) or len(value) > MOST_NAMED or not all(isinstance(one, str) and 0 < len(one.strip()) <= 253 for one in value):
        raise Refused(400, "malformed", f"Nothing was stored: {what} is a list of up to {MOST_NAMED} names.")
    return sorted({one.strip() for one in value})


def take_back(user, body: dict) -> ContractRecord:
    """Keep what a customer takes back. In force at once. Only what cannot be understood is refused."""
    from mythos_core.outcome import canonical_bytes

    customer = body.get("customer")
    if not isinstance(customer, str) or not 0 < len(customer.strip()) <= 200:
        raise Refused(400, "malformed", "Nothing was stored: say which customer.")
    customer = customer.strip()
    # As the records spell it, however it was typed.
    known = ContractRecord.objects.filter(customer__iexact=customer).values_list("customer", flat=True).first()
    boxes, operations = _named(body.get("boxes"), "boxes"), _named(body.get("operations"), "operations")
    hosts = [one.lower().rstrip(".") for one in _named(body.get("hosts"), "hosts")]
    unknown = [one for one in boxes if one not in words.BOXES]
    if unknown:
        raise Refused(400, "malformed", f"Nothing was stored: there is no permission called {unknown[0][:60]}.")
    everything = body.get("everything") is True
    if not (everything or boxes or operations or hosts):
        raise Refused(400, "malformed", "Nothing was stored: say what is taken back, or everything.")
    way, said, now = body.get("way"), body.get("words"), timezone.now()
    document = {
        "schema": "athena.taking-back/1", "taking_back_id": uuid.uuid4().hex, "tenant": known or customer.casefold(),
        "recorded_at": now.isoformat(), "everything": everything, "boxes": boxes, "operations": operations, "hosts": hosts,
        "way": way if isinstance(way, str) and way in words.WAYS else "not_said", "recorded_by": person_ref(user.pk),
    }
    return _insert(ContractRecord(
        kind=ContractRecord.TAKEN_BACK, customer=document["tenant"], document=document, envelope=None,
        digest="sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest(),
        words=said.strip()[:500] if isinstance(said, str) else "", recorded_at=now, recorded_by_ref=person_ref(user.pk),
    ))
