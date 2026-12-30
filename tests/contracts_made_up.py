"""A made-up customer's contract, signed by two made-up people: for tests."""

from __future__ import annotations

import json
from datetime import timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.utils import timezone
from mythos_core import standing_authorization as core
from mythos_core.outcome import key_id_for, raw_public_key

READER, CHECKER, STRANGER = (Ed25519PrivateKey.generate() for _ in range(3))
CUSTOMER = "northwind"


def _hex(key):
    return raw_public_key(key).hex()


KEYS = json.dumps({"readers": {"reader-1": [_hex(READER)]}, "checkers": {"checker-1": [_hex(CHECKER)]}})


def _id(key):
    return key_id_for(raw_public_key(key))


def contract(*, hosts, customer=CUSTOMER, signers=(READER, CHECKER), from_now=(-1, 300), epoch=0, given_back=(), **boxes):
    """The signed envelope of one record. Every box not named is no."""
    now = timezone.now().replace(microsecond=0)
    held = {box: False for box in core.SWITCHES} | {"whole_texts_hours": 0, "learning": "learn_nothing"} | boxes
    begins, ends = (now + timedelta(days=day) for day in from_now)
    budget = {"requests": 5000, "turns": 100, "concurrency": 4, "wall_s": 7200}
    document = core.build_standing_document(core.AUTHORIZATION_SCHEMA, {
        "tenant": customer, "issued_at": now, "hosts": list(hosts), "operations": {"athena": ["pentest"]}, "boxes": held,
        "contract": {"digest": "sha256:" + "ab" * 32, "signed_on": min(begins, now).date(), "signed_by": "managing_director"},
        "orders": {"longest_s": 86400, "budget": budget, "requests_in_30_days": 100000},
        "term": {"not_before": begins, "not_after": ends}, "urgent_contact": "security desk",
        "read_by": _id(READER), "checked_by": _id(CHECKER), "customer_key": None, "revocation_epoch": epoch,
        "given_back": [{"taking_back": one, "notice": {"digest": "sha256:" + "cd" * 32, "day": now.date()}} for one in given_back],
    })
    return core.standing_envelope_of(document, [core.standing_signature_of(document, key) for key in signers])
