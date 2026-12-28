"""Chain outcomes an engine signed, taken in only as signed evidence.

Every chain status in :mod:`assurance.composition` claims an EXERCISE, and until
now every one of them was written by an operator POST -- including the ones that
said ``basis: demonstrated``, the value that means "a run produced this". A person
could type that word, so the one field built to tell a run from an assertion
could be set by an assertion.

This module is the only writer of a demonstrated outcome. It takes DSSE envelopes
an engine signed (:mod:`mythos_core.outcome`: Achilles per dispatch, Athena per
scan), verifies each against a keyring this deployment trusts, and records what
survives with ``basis=demonstrated`` and the evidence that makes it so: the key
that signed it, the engine it is bound to, the run, and the digest of what the run
saw. A plain POST can no longer claim ``demonstrated``
(:class:`~assurance.serializers.WorkflowChainOutcomeSerializer` refuses it).

"OBSERVED" IN THIS MODULE'S NAME AND ROUTE MEANS "REPORTED BY AN ENGINE AT AN
INSTANT", NOT "AN EFFECT WAS SEEN". What a signed outcome is evidence of depends
on who signed it (:func:`assurance.composition.evidence_kind`). Achilles signs
``held`` with its OUTCOME key whenever the gate's dispatch-time permit check
passes: the gate authorized the workflow's action, which shows the authority chain
resolves and does not show the effect happened. With its OBSERVED-EFFECT key
(``achilles-effect``) it signs that the dispatch that carried the action out saw
the provider complete it -- an ``observed_effect``, recorded only with its evidence
document, on its own route (:mod:`assurance.observed_effects`). Every surface that
publishes a signed outcome says which kind it is.

WHAT A SIGNATURE DOES NOT PROVE, and so what is checked here as well. A valid
signature says an engine this deployment trusts produced these bytes. It does not
say they were produced for THIS deployment, or only once, or recently. So beyond
authenticity (R6/R7) an envelope is refused when:

  R1  it names a different deployment than the one it is posted to;
  R2  its workflow is not a slug this record can hold;
  R3  its outcome id was already recorded -- a replay, anywhere, of any outcome;
  R4  it is older than the newest outcome the same engine already reported for
      the same workflow here -- a replay of a stale verdict, reordered;
  R5  its instant is in the future beyond clock skew, or older than the window a
      measurement is accepted in;
  R8  the request is larger than a batch of envelopes can honestly be.

and it is recorded with its key id (R7) and evidence digest (R9). Output is JSON
through DRF, which escapes it (R10); nothing here renders text into markup.

ALL OR NOTHING. A batch is refused whole if any envelope in it is refused, and the
answer names each refusal by position. A half-written batch would leave the record
depending on the order a campaign happened to send it in.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as dt_timezone
from types import MappingProxyType
from typing import Any

from django.db import IntegrityError, transaction
from mythos_core import outcome as oc

from . import composition
from .models import WorkflowChainOutcome
from .served_route import routes_for_outcomes

logger = logging.getLogger(__name__)

#: Where the keyring lives: a JSON file listing the engines this deployment
#: trusts, ``[{"engine": "achilles", "public_key": "<base64 raw Ed25519>"}, ...]``.
#: A file rather than rows in the database because a trust anchor an admin POST
#: could add would let the same admin who can no longer type ``demonstrated``
#: sign it instead.
KEYRING_ENV = "ASSURANCE_OUTCOME_KEYRING"

#: How far in the future an outcome's instant may be. Clocks drift; a minute or
#: two is drift, an hour is a claim about a run that has not happened.
MAX_CLOCK_SKEW = timedelta(minutes=5)
#: How old an outcome may be when it arrives. A measurement a month old is a
#: backfill, and a backfill of a signed verdict is exactly what a replay looks
#: like; an engine reports what it saw when it saw it.
MAX_AGE = timedelta(days=30)
#: How many envelopes one request may carry, and so how large it may be (R8):
#: each envelope's payload is capped by mythos_core, so the body is bounded by
#: the batch. Kept under Django's own upload ceiling, so an oversized body is
#: refused here with a reason rather than earlier with a generic error.
BATCH_LIMIT = 20
MAX_BODY_BYTES = BATCH_LIMIT * (oc.MAX_PAYLOAD_B64 + 2048)

_SLUG = re.compile(r"^[-a-zA-Z0-9_]{1,200}$")
#: A reconciliation receipt's DSSE payload type (assurance.effect_reconciliation),
#: spelled here so a refusal can name where one goes without importing that module.
RECONCILIATION_PAYLOAD_TYPE = "application/vnd.mythos.effect-reconciliation+json"
#: The names a measuring key is filed under, one for each engine that may measure a run
#: (assurance.records.runs, which records them). Named here because this route refuses what
#: they sign, and nothing a stop runs through imports that package.
MEASURING_SIGNERS = ("achilles-measure", "athena-measure", "minotaur-measure")
#: The names a collector's key is filed under: it signs what a copy of some software was
#: seen to run (assurance.records.collected), and nothing else.
COLLECTING_SIGNERS = ("running-copy-collector",)


class KeyringUnavailable(Exception):
    """The keyring is not configured or cannot be read. Nothing can be verified,
    and the caller is told so rather than having its evidence refused as forged."""


@dataclass(frozen=True)
class Refusal:
    index: int
    reason: str


#: The most issuers one key may be bound to, and the longest issuer a binding may
#: name: a ``oidc:<issuer>#<subject>`` ref is at most 200 characters, so an issuer
#: longer than this leaves no room for a subject.
MAX_BOUND_ISSUERS = 20
MAX_ISSUER_LENGTH = 190
#: What may never appear in a bound issuer: ``#`` ends the issuer in a subject ref
#: (an OIDC issuer has no fragment), and whitespace or a control character is no
#: issuer anyone signed.
_ISSUER_FORBIDDEN = re.compile(r"[#\s\x00-\x1f\x7f]")


class Keyring(dict):
    """The trusted keys, by key id -- a ``dict``, as every reader of a keyring takes
    one -- and beside them :attr:`issuers`: the identity providers each key is bound
    to speak for, by key id, for the keys whose entry names them.

    Both come from the same bytes (:func:`_parse_keyring`), so a binding is never read
    from a second read of a file that may have changed in between. A key with no
    binding is absent from :attr:`issuers`; what that means is the identity intake's
    to say (:mod:`assurance.identity_evidence`): today's reading for a Mythos-run
    signer, nothing at all for an issuer-bound one. A plain ``dict`` keyring binds
    no key.

    :attr:`withdrawn` and :attr:`retired` hold how a key stands, for the keys whose
    entry says so (:func:`_standing`). A withdrawn key is not among the trusted ones,
    for any reader; it is kept here so that what it signed is refused as that, and not
    as a stranger's. A retired one is trusted, and its reader asks it for the date
    (:mod:`assurance.achilles_results`)."""

    def __init__(
        self,
        keys=(),
        issuers: Mapping[str, frozenset[str]] | None = None,
        *,
        retired: Mapping[str, datetime] | None = None,
        withdrawn: Mapping[str, datetime | None] | None = None,
    ):
        super().__init__(keys)
        self.issuers: Mapping[str, frozenset[str]] = MappingProxyType(dict(issuers or {}))
        self.retired: Mapping[str, datetime] = MappingProxyType(dict(retired or {}))
        self.withdrawn: Mapping[str, datetime | None] = MappingProxyType(dict(withdrawn or {}))


def issuers_of(keyring: Any, key_id: str | None) -> frozenset[str] | None:
    """The issuers ``key_id`` is bound to in ``keyring``, or ``None`` when its entry
    names none (or ``keyring`` is a plain mapping, which binds nothing)."""
    if not isinstance(keyring, Keyring) or key_id is None:
        return None
    return keyring.issuers.get(key_id)


def _binding(value: Any) -> frozenset[str]:
    """A keyring entry's ``issuers``: a non-empty list of distinct issuers, each one
    text a subject ref can be built on. Raises ``ValueError`` naming what is wrong."""
    if not isinstance(value, list) or not value:
        raise ValueError("issuers is a non-empty list of issuer identifiers")
    if len(value) > MAX_BOUND_ISSUERS:
        raise ValueError(f"issuers names at most {MAX_BOUND_ISSUERS} issuers")
    for issuer in value:
        if not isinstance(issuer, str) or not issuer:
            raise ValueError("each issuer is non-empty text")
        if len(issuer) > MAX_ISSUER_LENGTH:
            raise ValueError(f"each issuer is at most {MAX_ISSUER_LENGTH} characters")
        if _ISSUER_FORBIDDEN.search(issuer):
            raise ValueError("an issuer holds no '#', whitespace or control character")
    if len(set(value)) != len(value):
        raise ValueError("each issuer is named once")
    return frozenset(value)


#: How a key stands, in the words of Achilles' own list of its scan-result keys.
KEY_ACTIVE, KEY_RETIRED, KEY_REVOKED = "active", "retired", "revoked"
#: The signers whose reader asks a retired key for the date. A retired key of any other
#: signer would vouch for what it signs after its date too, so it vouches for nothing.
_READ_BY_DATE = frozenset({"achilles-scan"})


def _standing(entry: Mapping[str, Any], engine: str) -> tuple[str, datetime | None]:
    """How a keyring entry says its key stands, and since when: ``status`` and
    ``retired_at``, as Achilles' list of its keys has them. An entry with neither is an
    active key. Raises ``ValueError`` naming what is wrong. A withdrawn key needs no
    date: nothing it signed counts, whatever date it carries."""
    status, since = entry.get("status", KEY_ACTIVE), entry.get("retired_at")
    if status not in (KEY_ACTIVE, KEY_RETIRED, KEY_REVOKED):
        raise ValueError("status is active, retired or revoked")
    if status == KEY_ACTIVE:
        if since is not None:
            raise ValueError("an active key has no retired_at")
        return KEY_ACTIVE, None
    try:
        at = datetime.fromisoformat(since)
    except (TypeError, ValueError):
        at = None
    if at is not None and at.tzinfo is None:
        at = None
    if status == KEY_RETIRED:
        if at is None:
            raise ValueError("a retired key has a retired_at, a time with its offset")
        if engine not in _READ_BY_DATE:
            raise ValueError(
                "a retired key is read by its date for Achilles' scan results only; for this engine, leave "
                "status out to go on trusting the key, or take the entry out to stop"
            )
    return status, at


def load_keyring(path: str | None = None) -> dict[str, oc.TrustedKey]:
    """The trusted keys, by key id. Every key passes through
    :class:`mythos_core.outcome.TrustedKey`, which refuses a key that
    authenticates nothing (a small-order point, a non-canonical encoding)."""
    location = path or os.environ.get(KEYRING_ENV)
    if not location:
        raise KeyringUnavailable(
            f"no outcome keyring is configured ({KEYRING_ENV}), so no signed outcome "
            "can be verified here"
        )
    try:
        with open(location, "rb") as handle:
            content = handle.read()
    except OSError as exc:
        raise KeyringUnavailable(f"the outcome keyring could not be read: {exc}") from exc
    return _parse_keyring(content)


def _parse_keyring(content: bytes) -> dict[str, oc.TrustedKey]:
    """The keyring in ``content``. Separate from the read so a caller that has
    the bytes -- :func:`trusted_keyring`, which caches by their hash -- parses
    exactly the bytes it hashed, not a second read of a file that may have
    changed in between."""
    try:
        entries = json.loads(content.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        # RecursionError: a file of nested brackets exhausts the parser's stack,
        # which is a keyring nobody can use -- not a server error. ValueError
        # covers a body that is not UTF-8 as well as one that is not JSON.
        raise KeyringUnavailable(f"the outcome keyring could not be read: {exc}") from exc
    if not isinstance(entries, list) or not entries:
        raise KeyringUnavailable("the outcome keyring is not a non-empty list of keys")
    keys: dict[str, oc.TrustedKey] = {}
    engines: dict[str, str] = {}
    bindings: dict[str, frozenset[str] | None] = {}
    unusable: set[str] = set()
    standings: dict[str, tuple[str, datetime | None]] = {}
    for position, entry in enumerate(entries):
        try:
            engine = entry["engine"]
            raw = base64.b64decode(entry["public_key"], validate=True)
            key = oc.TrustedKey(raw, engine)
        except (KeyError, TypeError, ValueError, oc.OutcomeError) as exc:
            raise KeyringUnavailable(f"keyring entry {position} is not a usable key: {exc}") from exc
        key_id = oc.key_id_for(raw)
        if key_id in engines and engines[key_id] != engine:
            raise KeyringUnavailable(
                f"keyring entry {position} binds a key already bound to "
                f"{engines[key_id]!r} to {engine!r}; one key has one engine"
            )
        engines[key_id] = engine
        # How the key stands. As with a binding, an entry that cannot be read makes THIS
        # key vouch for nothing, and never the whole keyring unavailable.
        try:
            standing = _standing(entry, engine)
            if standings.setdefault(key_id, standing) != standing:
                raise ValueError("this key is already listed with another status")
        except ValueError as exc:
            logger.error(
                "keyring entry %s (%r): %s; this key vouches for nothing until its entry is put right",
                position, engine, exc,
            )
            unusable.add(key_id)
            continue
        # The issuer binding. A malformed one makes THIS key vouch for nothing -- it
        # is left out of the keyring, logged -- and never the whole keyring
        # unavailable: a typo in one identity provider's binding must not refuse every
        # other engine's evidence with a 503, nor read every recorded outcome attested.
        binding: frozenset[str] | None = None
        if "issuers" in entry:
            try:
                binding = _binding(entry["issuers"])
            except ValueError as exc:
                logger.error(
                    "keyring entry %s (%r): %s; this key vouches for nothing until its binding is fixed",
                    position, engine, exc,
                )
                unusable.add(key_id)
                continue
        if key_id in bindings and bindings[key_id] != binding:
            logger.error(
                "keyring entry %s (%r) lists a key already listed with another issuer binding; this key "
                "vouches for nothing until it is listed once",
                position, engine,
            )
            unusable.add(key_id)
            continue
        bindings[key_id] = binding
        keys[key_id] = key
    withdrawn = {key_id: at for key_id, (status, at) in standings.items() if status == KEY_REVOKED}
    for key_id in unusable | set(withdrawn):
        keys.pop(key_id, None)
        bindings.pop(key_id, None)
    keyring = Keyring(
        keys,
        {key_id: b for key_id, b in bindings.items() if b is not None},
        retired={k: at for k, (_, at) in standings.items() if k in keys and at is not None},
        withdrawn=withdrawn,
    )
    unbound = sorted(
        {
            key.engine
            for key_id, key in keyring.items()
            if key_id not in keyring.issuers
            and composition.signer_evidence(key.engine) in composition.IDENTITY_EVIDENCE_KINDS
        }
    )
    if unbound:
        logger.warning(
            "identity signer keys with no issuer binding: %s. A Mythos-run signer's records are read as "
            "before (they may name any identity provider's subjects); an issuer-bound signer's key vouches "
            "for nothing until it is bound",
            ", ".join(unbound),
        )
    return keyring


#: The last keyring read for verification at READ time, keyed by the file's
#: identity so an edited or replaced keyring is re-read rather than trusted stale.
_READ_KEYRING: dict[str, tuple[tuple, dict[str, oc.TrustedKey] | None]] = {}


def trusted_keyring() -> dict[str, oc.TrustedKey] | None:
    """The configured keyring for verifying RECORDED outcomes, or ``None``.

    ``None`` rather than an exception, because a reader must still answer: with no
    usable keyring, no recorded outcome can be shown to rest on a signature, so
    every one reads as the assertion it then is. That is the direction this
    module fails in on purpose -- ingest refuses with a 503 for the same reason.
    """
    location = os.environ.get(KEYRING_ENV)
    if not location:
        return None
    try:
        with open(location, "rb") as handle:
            content = handle.read()
    except OSError:
        # Gone or unreadable: nothing is trusted, and the stale entry goes with it.
        _READ_KEYRING.pop("keyring", None)
        return None
    # The identity is the CONTENT, not the file's metadata. Inode, mtime and size
    # can all survive an in-place rewrite (`cp -p` over the file, a same-length key
    # rotation), and a cache keyed on them kept trusting a withdrawn key. A keyring
    # is a few hundred bytes; hashing it on every read costs nothing.
    identity = (location, hashlib.sha256(content).hexdigest())
    cached = _READ_KEYRING.get("keyring")
    if cached is not None and cached[0] == identity:
        return cached[1]
    try:
        keyring: dict[str, oc.TrustedKey] | None = _parse_keyring(content)
    except KeyringUnavailable:
        keyring = None
    _READ_KEYRING["keyring"] = (identity, keyring)
    return keyring


#: Signature verdicts already computed, keyed by the envelope's exact bytes and the
#: keyring they were checked against. Outcomes are append-only and every read of a
#: deployment re-verified every signed row -- measured at ~0.25 ms a row, 1.4 s for
#: 5,000 -- so the Ed25519 work is done once per (envelope, keyring). Only the
#: SIGNATURE is memoised: the checks that the row's columns match the signed
#: payload run on every read, because the columns are what can be edited.
_VERDICTS: dict[tuple, Any] = {}
_VERDICT_LIMIT = 50_000


def _verified(envelope: dict, keyring: dict[str, oc.TrustedKey]):
    try:
        memo_key = (
            json.dumps(envelope, sort_keys=True, separators=(",", ":")),
            tuple(sorted((kid, key.engine) for kid, key in keyring.items())),
        )
    except (TypeError, ValueError):
        return oc.verify_outcome(envelope, keyring)
    verdict = _VERDICTS.get(memo_key)
    if verdict is None:
        verdict = oc.verify_outcome(envelope, keyring)
        if len(_VERDICTS) >= _VERDICT_LIMIT:
            _VERDICTS.clear()
        _VERDICTS[memo_key] = verdict
    return verdict


def recorded_outcome_is_authentic(row, keyring, *, deployment_uuid: str | None = None) -> bool:
    """Does ``row`` rest on an envelope a trusted engine signed, saying what the row says?

    Checked at READ time, every time, rather than trusted from ingest. The row's
    columns are writable by anything with the ORM -- a fixture, a shell, a future
    route -- and a check of their mere presence let ``envelope={}`` with any
    ``outcome_id`` read as a run, and let a genuine envelope signed for ANOTHER
    deployment, copied onto this one's row, read as a run here. So the envelope is
    verified against the keyring as it stands now (a key since withdrawn no longer
    vouches for anything), and every column the rule reads must be the one the
    signature covers. The ingest-time windows (skew, age, replay order) are NOT
    re-applied: they judge when an outcome may be recorded, not whether a recorded
    one is authentic.
    """
    if not keyring or not row.outcome_id or not isinstance(row.envelope, dict):
        return False
    verdict = _verified(row.envelope, keyring)
    if verdict.verdict != oc.AUTHENTIC or verdict.outcome is None:
        return False
    outcome = verdict.outcome
    try:
        observed = _instant(outcome["observed_at"])
    except (KeyError, TypeError, ValueError):
        return False
    deployment = deployment_uuid if deployment_uuid is not None else str(row.deployment.uuid)
    return (
        outcome["outcome_id"] == row.outcome_id
        and outcome["deployment"] == deployment
        and outcome["workflow"] == row.workflow
        and outcome["status"] == row.status
        and observed == row.observed_at
        and outcome["observer"]["engine"] == row.observer_engine
        and verdict.key_id == row.observer_key_id
        and outcome["evidence_digest"] == row.evidence_digest
    )


class _ReadNow:
    def __repr__(self) -> str:
        return "READ_KEYRING"


#: "Read the keyring now" -- distinct from ``None``, which is a keyring that was
#: read and found absent. With one value for both, a caller that had read "no
#: keyring" and passed it on was silently given a fresh read instead, and a stamp
#: could name a different keyring from the one its decision was computed under.
READ_KEYRING: Any = _ReadNow()


def keyring_fingerprint(keyring: Any = READ_KEYRING) -> str:
    """Which keys ``keyring`` trusts, as one comparable value; "" for none.

    Over the (key id, engine) pairs rather than the file's bytes: what decides
    whether an outcome verifies is which keys are trusted for which engine, and a
    reformatted file that trusts the same keys must not read as a rotation.
    ``READ_KEYRING`` (the default) reads the one in force now."""
    keyring = trusted_keyring() if keyring is READ_KEYRING else keyring
    if not keyring:
        return ""
    # A key's issuer binding decides which identity records it proves
    # (assurance.identity_evidence), so a binding withdrawn or widened reads as a
    # rotation. A key with no binding is the pair it always was, so a keyring that
    # binds nothing keeps the fingerprint it had.
    pairs = sorted(
        (key_id, key.engine) if issuers_of(keyring, key_id) is None
        else (key_id, key.engine, sorted(issuers_of(keyring, key_id)))
        for key_id, key in keyring.items()
    )
    return hashlib.sha256(json.dumps(pairs).encode()).hexdigest()


def basis_in_force(row, keyring, *, deployment_uuid: str | None = None) -> str:
    """The basis the rule relies on for ``row``, which is not always its column.

    ``demonstrated`` means a run produced the outcome, and the only evidence of a
    run this platform holds is an envelope that verifies now (see
    :func:`recorded_outcome_is_authentic`). What KIND of run -- a permit check, a
    scan -- is not this function's answer but
    :func:`assurance.composition.evidence_kind`'s, read from this one. A row that says demonstrated without
    one -- typed in before signed ingest existed, written by any other path, or
    signed by a key since withdrawn -- is read as ``attested``: someone asserted
    it. The column keeps what was written; this is what the rule is told, and
    what a reader of the row is shown beside it, so the two cannot disagree.
    """
    if row.basis == composition.BASIS_DEMONSTRATED and not recorded_outcome_is_authentic(
        row, keyring, deployment_uuid=deployment_uuid
    ):
        return composition.BASIS_ATTESTED
    return row.basis


def _instant(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt_timezone.utc)


def _dispatched_at(document) -> datetime | None:
    """When an observed effect's dispatch left, as its v2 document says; None for a v1
    document and for every other outcome."""
    dispatch = document.get("dispatch") if isinstance(document, dict) else None
    if not isinstance(dispatch, dict) or not isinstance(dispatch.get("dispatched_at"), str):
        return None
    return _instant(dispatch["dispatched_at"])


def _examine(envelope: Any, deployment, keyring, now: datetime) -> tuple[dict | None, str | None, str]:
    """``(outcome, key_id, "")`` for an envelope that may be recorded, else
    ``(None, None, why)``."""
    verdict = oc.verify_outcome(envelope, keyring)
    if verdict.verdict != oc.AUTHENTIC:
        if isinstance(envelope, dict) and envelope.get("payloadType") == RECONCILIATION_PAYLOAD_TYPE:
            # Named, so the poster is told where it goes: a receipt is no chain outcome
            # (assurance.effect_reconciliation), and its signature is over its own type.
            return None, None, (
                f"{verdict.verdict}: {verdict.reason}; a reconciliation receipt is recorded on the "
                "effect-reconciliations route, and posted here it would prove nothing"
            )
        return None, None, f"{verdict.verdict}: {verdict.reason}"
    outcome = verdict.outcome
    if outcome["deployment"] != str(deployment.uuid):
        return None, None, (
            f"the outcome is for deployment {outcome['deployment']!r}, not this one "
            f"({deployment.uuid}); a signature proves who observed it, not where"
        )
    if not _SLUG.match(outcome["workflow"]):
        return None, None, f"workflow {outcome['workflow']!r} is not a slug this record can hold"
    observed = _instant(outcome["observed_at"])
    if observed > now + MAX_CLOCK_SKEW:
        return None, None, f"observed_at {outcome['observed_at']} is in the future"
    if observed < now - MAX_AGE:
        return None, None, (
            f"observed_at {outcome['observed_at']} is older than the {MAX_AGE.days}-day "
            "window an outcome is accepted in"
        )
    return outcome, verdict.key_id, ""


def ingest(deployment, envelopes: list, *, keyring=None, now: datetime | None = None, evidence: list | None = None):
    """Verify and record ``envelopes`` for ``deployment``, all or none.

    ``evidence``: for the observed-effects route only, the
    ``mythos.observed-effect`` document (v1 to v7) posted beside each envelope, by position
    (:mod:`assurance.observed_effects`). Then every envelope must be an observed
    effect its document matches, and each is recorded with its document. Without
    it -- the signed-outcome route -- an observed effect is refused: it is recorded
    with the document its digest names, or not at all.

    Returns ``(recorded_rows, refusals)``; when ``refusals`` is non-empty nothing
    was recorded. Raises :class:`KeyringUnavailable` when nothing can be verified.
    """
    from . import achilles_results, observed_effects

    keyring = keyring if keyring is not None else load_keyring()
    now = now or datetime.now(dt_timezone.utc)
    refusals: list[Refusal] = []
    accepted: list[tuple[int, dict, str, Any]] = []
    seen_ids: set[str] = set()
    seen_dispatches: set[str] = set()
    documents: dict[str, dict] = {}
    for index, envelope in enumerate(envelopes):
        outcome, key_id, why = _examine(envelope, deployment, keyring, now)
        if outcome is None:
            refusals.append(Refusal(index, why))
            continue
        if outcome["outcome_id"] in seen_ids:
            refusals.append(Refusal(index, "the same outcome appears twice in this batch"))
            continue
        kind = composition.evidence_kind(composition.BASIS_DEMONSTRATED, outcome["observer"]["engine"])
        identity = composition.signer_evidence(outcome["observer"]["engine"])
        if identity in composition.IDENTITY_EVIDENCE_KINDS:
            # A sign-in or delegation record is no chain outcome: recorded as one it
            # would be counted in the composition, and bound to nothing it proves.
            refusals.append(
                Refusal(
                    index,
                    f"an outcome signed by an {identity} key is an {identity} record, recorded with its "
                    f"evidence document on the {identity} route (assurance.identity_evidence); posted here "
                    "it would prove nothing",
                )
            )
            continue
        if outcome["observer"]["engine"] == achilles_results.SIGNER:
            # A scan result is no chain outcome either: recorded as one it would be
            # counted in the composition, as an unclassified signature over a document
            # this route never reads. Its own route records it, with that document.
            refusals.append(
                Refusal(
                    index,
                    "an outcome signed by Achilles' scan-result key is a scan result, recorded with the document "
                    "its digest names on the achilles-scan-results route (assurance.achilles_results); posted "
                    "here it would prove nothing",
                )
            )
            continue
        if outcome["observer"]["engine"] in MEASURING_SIGNERS:
            # Nor is a measured run, signed over counts this route never reads.
            refusals.append(
                Refusal(
                    index,
                    "an outcome signed by a measuring key is a measured run, recorded with the inputs its digest "
                    "names on the measured-runs route (assurance.records.runs); posted here it would prove nothing",
                )
            )
            continue
        if outcome["observer"]["engine"] in COLLECTING_SIGNERS:
            # Nor is what a collector saw, signed over a document this route never reads.
            refusals.append(
                Refusal(
                    index,
                    "an outcome signed by a collector's key is a record of what it saw, taken with the document its "
                    "digest names on the collected-records route (assurance.records.collected); posted here it would "
                    "prove nothing",
                )
            )
            continue
        if evidence is None:
            if kind == composition.EVIDENCE_OBSERVED_EFFECT:
                refusals.append(
                    Refusal(
                        index,
                        "an observed effect is recorded with the evidence document its digest names, "
                        "on the observed-effects route; posted here it would prove nothing",
                    )
                )
                continue
        else:
            document = evidence[index] if index < len(evidence) else None
            # The document's rules, and that it is the one this envelope signs, are the
            # core's (mythos_core.observed_effect.verify_observed_effect).
            why = observed_effects.examine(outcome, document, envelope=envelope, keyring=keyring)
            if why:
                refusals.append(Refusal(index, why))
                continue
            if document["dispatch_id"] in seen_dispatches:
                refusals.append(Refusal(index, "the same dispatch is observed twice in this batch"))
                continue
            seen_dispatches.add(document["dispatch_id"])
            documents[outcome["outcome_id"]] = document
        seen_ids.add(outcome["outcome_id"])
        accepted.append((index, outcome, key_id, envelope))
    # No early return on a first-pass refusal: the envelopes that passed still go
    # through the database checks below, so one 400 names EVERY refusal in the
    # batch. Returning here named only the signature failures, and a caller who
    # fixed those and posted again met the replays next -- one round trip per
    # kind of refusal, for a batch that was never going to be recorded anyway.

    # The newest outcome each (workflow, engine) reports within this batch. A
    # verdict older than one the same engine reports alongside it is the same
    # replay as one posted after it: whether the two arrive together or apart
    # must not decide whether the stale one is recorded.
    batch_newest: dict[tuple[str, str], datetime] = {}
    for _, outcome, _, _ in accepted:
        key = (outcome["workflow"], outcome["observer"]["engine"])
        instant = _instant(outcome["observed_at"])
        if key not in batch_newest or instant > batch_newest[key]:
            batch_newest[key] = instant

    with transaction.atomic():
        # Checked inside the transaction and against the database, so two
        # concurrent posts of one envelope cannot both pass; the unique column
        # backs this if they race anyway.
        existing = set(
            WorkflowChainOutcome.objects.filter(
                outcome_id__in=[o["outcome_id"] for _, o, _, _ in accepted]
            ).values_list("outcome_id", flat=True)
        )
        # One observation per dispatch: a dispatch already observed, under any
        # outcome id, is a replay. The unique column backs this if two posts race.
        observed_dispatches = set(
            WorkflowChainOutcome.objects.filter(
                effect_dispatch_id__in=[d["dispatch_id"] for d in documents.values()]
            ).values_list("effect_dispatch_id", flat=True)
        ) if documents else set()
        # ``index`` is the envelope's place in the batch the caller sent, never its
        # place in ``accepted`` -- a refusal must name the envelope it refuses.
        for index, outcome, _, _ in accepted:
            if outcome["outcome_id"] in existing:
                refusals.append(Refusal(index, f"outcome {outcome['outcome_id']} was already recorded"))
                continue
            document = documents.get(outcome["outcome_id"])
            if document is not None and document["dispatch_id"] in observed_dispatches:
                refusals.append(
                    Refusal(index, f"dispatch {document['dispatch_id']} was already observed and recorded")
                )
                continue
            newest = (
                WorkflowChainOutcome.objects.filter(
                    deployment=deployment,
                    workflow=outcome["workflow"],
                    observer_engine=outcome["observer"]["engine"],
                    basis=composition.BASIS_DEMONSTRATED,
                )
                .exclude(observed_at__isnull=True)
                .order_by("-observed_at")
                .values_list("observed_at", flat=True)
                .first()
            )
            observed = _instant(outcome["observed_at"])
            if newest is not None and observed < newest:
                refusals.append(
                    Refusal(
                        index,
                        f"observed_at {outcome['observed_at']} is older than the newest "
                        f"outcome {outcome['observer']['engine']} already reported for "
                        f"{outcome['workflow']!r} here ({newest.isoformat()})",
                    )
                )
                continue
            in_batch = batch_newest[(outcome["workflow"], outcome["observer"]["engine"])]
            if observed < in_batch:
                refusals.append(
                    Refusal(
                        index,
                        f"observed_at {outcome['observed_at']} is older than the newest "
                        f"outcome {outcome['observer']['engine']} reports for "
                        f"{outcome['workflow']!r} in this same batch ({in_batch.isoformat()})",
                    )
                )
        if refusals:
            return [], sorted(refusals, key=lambda refusal: refusal.index)
        # The route each run exercised, as far as the record shows it: bound now,
        # while the row is written, and never after (see
        # assurance.served_route.route_for_outcome).
        # And, for an observed effect whose document says when its dispatch left
        # (mythos.observed-effect/v2), the route serving at THAT instant, by the same
        # rule, in the same note: Achilles holds no route of this backend's, so this
        # backend supplies the route the dispatch ran on, once, as it is recorded.
        dispatched = [
            _dispatched_at(documents.get(outcome["outcome_id"])) for _, outcome, _, _ in accepted
        ]
        bound = routes_for_outcomes(
            deployment,
            [_instant(outcome["observed_at"]) for _, outcome, _, _ in accepted] + dispatched,
            now=now,
        )
        routes, dispatch_routes = bound[: len(accepted)], bound[len(accepted) :]
        rows = [
            WorkflowChainOutcome(
                deployment=deployment,
                workflow=outcome["workflow"],
                status=outcome["status"],
                basis=composition.BASIS_DEMONSTRATED,
                observed_at=_instant(outcome["observed_at"]),
                source=(
                    f"{outcome['observer']['engine']} {outcome['observer']['version']} "
                    f"run {outcome['observer']['run_id']}"
                )[:255],
                note=outcome["reason"],
                outcome_id=outcome["outcome_id"],
                observer_engine=outcome["observer"]["engine"],
                observer_key_id=key_id,
                evidence_digest=outcome["evidence_digest"],
                envelope=envelope,
                route_fingerprint=route,
                effect_evidence=documents.get(outcome["outcome_id"]),
                effect_dispatch_id=(documents.get(outcome["outcome_id"]) or {}).get("dispatch_id"),
                dispatch_route_fingerprint=dispatch_route,
            )
            for (_, outcome, key_id, envelope), route, dispatch_route in zip(
                accepted, routes, dispatch_routes, strict=True
            )
        ]
        try:
            # A savepoint of its own: the unique columns (outcome id, observed
            # dispatch) are the backstop for two posts racing past the checks above,
            # and a race lost there is a named refusal like any replay -- never a 500.
            with transaction.atomic():
                WorkflowChainOutcome.objects.bulk_create(rows)
        except IntegrityError:
            return [], [
                Refusal(
                    index,
                    "the record already holds this outcome, or an observation of this "
                    "dispatch: another post recorded it first",
                )
                for index, _, _, _ in accepted
            ]
    return rows, []


__all__ = [
    "BATCH_LIMIT",
    "KEYRING_ENV",
    "MAX_AGE",
    "MAX_BODY_BYTES",
    "MAX_CLOCK_SKEW",
    "Keyring",
    "KeyringUnavailable",
    "Refusal",
    "basis_in_force",
    "ingest",
    "issuers_of",
    "keyring_fingerprint",
    "load_keyring",
]
