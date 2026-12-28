"""The record that turns the gateway's blocking on: what it says, and what it takes to count.
PURE: plain data in, a mode and its reason out, with no database, clock, network or file.

``mythos.gateway-enforcement/v1`` names one engine deployment (``audience``), one customer
(``tenant``), one gateway, the attack types it may refuse (``blocks``), the rules it was
watched under (``rules_digest``) and what was seen meanwhile (``watched``), when it starts and
when it ends. Every field is present, and an unknown one is refused.

It counts when TWO people have each signed it, with a key of their own, by the platform's one
signed approval (``mythos.approval/v1``, ``mythos_core.approval_statement``). Each signs an
ordinary statement whose ``resource`` is this document's digest and whose ``scope`` is its
list in words, so a signer sees what they sign. Two keys, two names, each enrolled for this
customer and holding the obligation ``gateway-enforcement``, neither running the gateway.

Everything else is watching, and :func:`standing` says why, in a word of :data:`WHY`. Nothing
here turns blocking on by itself, and nothing here is on a stop's path.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from mythos_core import approval_statement as signed
from mythos_core.outcome import evidence_digest_of

#: The core's two words for a gateway (``mythos_core.action_assurance.gate``; a test holds them
#: together). Written here and not imported: that package loads the core's currency table, and
#: this module is loaded as the service starts, which a fault in that table must not keep from
#: serving a stop.
SHADOW, ENFORCING = "SHADOW", "ENFORCING"
SCHEMA = "mythos.gateway-enforcement/v1"
#: The one gateway a record may name: this service's own, which never asks about a stop.
GATEWAY = "athena-backend"
PRINCIPAL = f"gateway:{GATEWAY}"
OBLIGATION = "gateway-enforcement"
ACTION = "gateway.block"
EFFECT_CLASS = "authority_change"

#: What a record may list. Nothing that is not listed is ever refused.
REQUEST_RATE = "request_rate"
TYPES = ("command_injection", "path_traversal", REQUEST_RATE, "sql_injection", "xss")

SIGNERS_NEEDED = 2
#: First version, each a choice and not a measurement: the longest a record stands, and how
#: many days a listed type is watched before anybody may sign for it.
MAX_DAYS = 90
WATCHED_DAYS = 14

FIELDS = (
    "schema", "audience", "tenant", "gateway", "blocks", "rules_digest", "watched", "starts_at", "ends_at", "drafted_by",
    "nonce",
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")

#: Why a gateway stands as it does, as a closed list, each in the words it is said in.
WHY: Mapping[str, str] = {
    "in_force": "two people signed for it",
    "by_a_setting": "a setting turned it on, and no named person approved it",
    "setting_says_watch": "this service's own setting says to watch",
    "no_record": "nobody has signed a record that turns blocking on",
    "one_signature": "the record needs a second person's signature",
    "not_yet": "the record has not started",
    "expired": "the record has ended",
    "turned_off": "a person turned blocking off",
    "rules_changed": "the engine's rules are not the ones the record was signed for",
    "engine_stopped": "the engine was stopped after the record was signed: two people sign again",
    "approvers_unreadable": "the file of approvers cannot be read, so no signature can be checked",
    "unreadable": "the record cannot be read",
    "not_read_yet": "this process has not read the record yet",
    "clock_unsure": "this machine's clock reads earlier than what is on record",
    "stale": "this process has not been able to read the record for some seconds",
}


class RecordUnreadable(ValueError):
    """A document that is not one whole record of this format, with the plain reason."""


def _instant(value: object, what: str) -> datetime:
    if type(value) is str and _INSTANT.fullmatch(value):
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            pass
    raise RecordUnreadable(f"{what} is an instant, YYYY-MM-DDTHH:MM:SS.ffffffZ")


def check(document: object) -> dict:
    """``document`` where it is one whole record, or :class:`RecordUnreadable`."""
    if not isinstance(document, dict) or set(document) != set(FIELDS):
        raise RecordUnreadable(f"a record is an object of exactly {', '.join(FIELDS)}")
    if document["schema"] != SCHEMA or document["gateway"] != GATEWAY:
        raise RecordUnreadable(f"a record is {SCHEMA}, for the gateway {GATEWAY}")
    for name in ("audience", "tenant", "drafted_by", "nonce"):
        value = document[name]
        if type(value) is not str or not 1 <= len(value) <= signed.MAX_TEXT or not value.isprintable():
            raise RecordUnreadable(f"{name} is one printable line")
    blocks = document["blocks"]
    if (
        not isinstance(blocks, list) or not blocks or any(type(one) is not str or one not in TYPES for one in blocks)
        or blocks != sorted(set(blocks))
    ):
        raise RecordUnreadable(f"blocks is a sorted list, each once, of {', '.join(TYPES)}, and never empty")
    if type(document["rules_digest"]) is not str or _DIGEST.fullmatch(document["rules_digest"]) is None:
        raise RecordUnreadable("rules_digest is sha256: and 64 of 0-9 and a-f")
    if not isinstance(document["watched"], dict):
        raise RecordUnreadable("watched is what was seen while the gateway watched")
    starts, ends = _instant(document["starts_at"], "starts_at"), _instant(document["ends_at"], "ends_at")
    if not starts < ends <= starts + timedelta(days=MAX_DAYS):
        raise RecordUnreadable(f"a record ends after it starts, and at most {MAX_DAYS} days after")
    return document


def digest(document: Mapping) -> str:
    return evidence_digest_of(document)


def scope(document: Mapping) -> str:
    """The list in words, as each signer signs it."""
    return "refuse: " + ", ".join(document["blocks"])


def draft(document: Mapping, approver: str) -> dict:
    """What ``approver`` signs for ``document``: the draft the core's own command takes
    (``python -m mythos_core.approval_statement sign --decision approve --draft ...``)."""
    return {
        "audience": document["audience"], "tenant": document["tenant"], "obligation": OBLIGATION, "approver": approver,
        "principal": PRINCIPAL, "executor": document["audience"], "scope": scope(document), "action": ACTION,
        "resource": digest(document), "destination": document["gateway"], "policy_version": document["rules_digest"],
        "effect_class": EFFECT_CLASS, "max_amount": None, "population": None, "procedure": None, "state": None,
        "action_digest": None, "nonce": document["nonce"], "single_use": False, "expires_at": document["ends_at"],
    }


#: What a signed statement must say, word for word, to be about a document.
_BOUND = (
    "audience", "tenant", "obligation", "principal", "executor", "scope", "action", "resource", "destination",
    "policy_version", "effect_class", "max_amount", "population", "procedure", "state", "single_use", "expires_at",
)


def why_not_counted(envelope: object, document: Mapping, keyring, *, at: datetime) -> str | None:
    """Why ``envelope`` is not one person's yes to ``document`` now, or None where it is."""
    verdict = signed.verify_statement(envelope, keyring)
    if not verdict.authentic:
        return verdict.code
    if not verdict.approves:
        return verdict.not_counted[0] if verdict.not_counted else "a_refusal"
    expected = draft(document, verdict.statement["approver"])
    if any(verdict.statement[name] != expected[name] for name in _BOUND):
        return "signed_for_another_record"
    standing_now = signed.statement_standing(verdict, at=at)
    return None if standing_now == signed.IN_FORCE else standing_now


@dataclass(frozen=True)
class Standing:
    """Whether a gateway refuses, and why. ``blocks`` is the list it may refuse by, or None
    where a setting alone turned it on and there is no list. True only while it refuses."""

    mode: str
    why: str
    blocks: tuple[str, ...] | None = ()
    record: str = ""
    signers: tuple[str, ...] = ()
    starts_at: datetime | None = None
    ends_at: datetime | None = None

    def __bool__(self) -> bool:
        return self.mode == ENFORCING


def watching(why: str, **more) -> Standing:
    return Standing(SHADOW, why, **more)


#: An installation that blocked before records were kept: no list, and nobody by name.
BY_A_SETTING = Standing(ENFORCING, "by_a_setting", blocks=None)


def standing(
    document: object, envelopes: Sequence, keyring, *, at: datetime, off_at: datetime | None = None,
    stopped_at: datetime | None = None, rules_digest: str | None = None,
) -> Standing:
    """How a gateway stands under one record. ``off_at`` is when a person last turned blocking
    off and ``stopped_at`` when the engine was last stopped: a signature made at or before
    either no longer counts. ``rules_digest`` is what the engine last said its rules are, None
    where it has not said since this process started."""
    if document is None:
        return watching("turned_off" if off_at is not None else "no_record")
    try:
        record = check(document)
        starts, ends = _instant(record["starts_at"], "starts_at"), _instant(record["ends_at"], "ends_at")
        named = digest(record)
    except (RecordUnreadable, TypeError, ValueError):
        return watching("unreadable")
    said = {"record": named, "blocks": tuple(record["blocks"]), "starts_at": starts, "ends_at": ends}
    if keyring is None:
        return watching("approvers_unreadable", **said)
    if at >= ends:
        return watching("expired", **said)
    yes: dict[str, tuple[str, datetime]] = {}
    for envelope in envelopes:
        if why_not_counted(envelope, record, keyring, at=at) is None:
            verdict = signed.verify_statement(envelope, keyring)
            yes[verdict.key_id] = (verdict.statement["approver"], _instant(verdict.statement["issued_at"], "issued_at"))
    # Whoever signed before a person turned it off, or before the engine was stopped, signed
    # for something that has ended.
    for ended, why in ((off_at, "turned_off"), (stopped_at, "engine_stopped")):
        if ended is not None and sum(issued > ended for _name, issued in yes.values()) < SIGNERS_NEEDED <= len(yes):
            return watching(why, **said)
    signers = tuple(sorted({name for name, _issued in yes.values()}))
    if len(signers) < SIGNERS_NEEDED:
        if off_at is not None and not signers:
            return watching("turned_off", **said)
        return watching("one_signature" if signers else "no_record", signers=signers, **said)
    if at < starts:
        return watching("not_yet", signers=signers, **said)
    if rules_digest is not None and rules_digest != record["rules_digest"]:
        return watching("rules_changed", signers=signers, **said)
    return Standing(ENFORCING, "in_force", signers=signers, **said)
