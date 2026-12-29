"""The operator's file of pairs: which system of ours is held in common with the other side.

The setting ``HANDOVER_PAIRS_FILE`` names it (the variable of the same name). It is JSON::

    {
      "schema": "athena-backend.pairs/1",
      "our_key": "/run/keys/handover.key",
      "pairs": {
        "5f0c1f0e-...": {
          "title": "claims helper",
          "deployment": "<the uuid of our deployment>",
          "tenant": "northwind-test",
          "key": "/run/keys/claims-helper.pair-key",
          "their_key": "<64 hex digits, the other side's PUBLIC handover key>",
          "address": "https://trying.example"
        }
      }
    }

``python -m mythos_core.handover`` makes the pair's number, its key and our key, each key a file of 64
hex digits, named here by its whole path. A person carries the pair's two to the other side, once and
outside the wire. ``our_key`` signs handovers and nothing else. ``tenant`` is the name the other
side's engine signs this customer's scan results under: a result is held to THAT name, and to no
other (:mod:`assurance.handovers.results`).

May be left out: ``hosts``, the plain hosts of the system, needed when one deployment has two pairs
(without it the plain hosts of its engagement's scope count); ``people``, the usernames of the
analysts who are given this system beside its owner; ``console``, where the other side's own page
is; ``their_earlier_keys`` and, beside ``our_key``, ``our_earlier_keys``: public keys that still count
for what they signed (one that was withdrawn is taken out, and what it signed no longer verifies);
``"plain_http": true``, where the address has no TLS and that is meant.

It is read again for every request. What is wrong with one pair closes that pair alone, with the
reason. What is wrong with the file as a whole, or with our own key, closes all (:class:`PairsNotRead`)."""

from __future__ import annotations

import os
import re
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from mythos_core import handover as ho
from mythos_core import strict
from mythos_core.outcome import raw_public_key

SCHEMA = "athena-backend.pairs/1"
LARGEST = 1024 * 1024
_REQUIRED = {"title", "deployment", "tenant", "key", "their_key", "address"}
_ALLOWED = _REQUIRED | {"hosts", "people", "console", "their_earlier_keys", "plain_http"}
_KEY = re.compile(r"[0-9a-fA-F]{64}")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class PairsNotRead(Exception):
    """No pair can be used. The text is for an administrator and names no key."""


class NoPairs(PairsNotRead):
    """The operator has named no file: nothing here is held in common with anybody."""


class _Closed(Exception):
    """Why this one pair is not used."""


@dataclass(frozen=True)
class Pair:
    number: str
    #: The uuid of our deployment, as the file spells it.
    deployment: str = ""
    title: str = ""
    #: The name the other side's engine signs this customer's results under.
    tenant: str = ""
    address: str = ""
    console: str | None = None
    hosts: tuple[str, ...] = ()
    people: frozenset[str] = frozenset()
    line: ho.Line | None = None
    #: Every key whose handovers still count, for reading back.
    keyring: Mapping | None = field(default=None, repr=False)
    #: Why it is closed, for an administrator. Empty when it is open.
    closed: str = ""


@dataclass(frozen=True)
class Pairs:
    our_key: Ed25519PrivateKey = field(repr=False)
    by_number: Mapping[str, Pair] = field(default_factory=dict)

    def of(self, deployment: object) -> list[Pair]:
        return [pair for pair in self.by_number.values() if pair.deployment == str(deployment)]

    def open_of(self, deployment: object) -> list[Pair]:
        return [pair for pair in self.of(deployment) if not pair.closed]


def _secret(path: object, what: str) -> bytes:
    """A key of 64 hex digits from a file. Never said, only why there is none."""
    if not isinstance(path, str) or not os.path.isabs(path):
        raise _Closed(f"{what} is the whole path of a file")
    try:
        with open(path, encoding="ascii") as file:
            value = file.read(1024).strip()
    except (OSError, ValueError) as exc:
        raise _Closed(f"{what} could not be read ({type(exc).__name__})") from None
    if not _KEY.fullmatch(value):
        raise _Closed(f"{what} is no key of 64 hex digits")
    return bytes.fromhex(value)


def _public(said: object, what: str) -> list[bytes]:
    if not isinstance(said, list) or not all(isinstance(one, str) and _KEY.fullmatch(one) for one in said):
        raise _Closed(f"{what} is made of public keys of 64 hex digits")
    return [bytes.fromhex(one) for one in said]


def _address(said: object, what: str, plain_http: object) -> str:
    try:
        parts = urlsplit(said if isinstance(said, str) else "")
        host, _ = parts.hostname, parts.port
    except ValueError:
        host = None
    if not host or parts.scheme not in ("http", "https") or re.search(r"[\s\\?#@]", said):
        raise _Closed(f"{what} is no plain http or https address")
    if parts.scheme == "http" and host not in _LOOPBACK and plain_http is not True:
        raise _Closed(f"{what} has no TLS, and plain_http does not say that this is meant")
    return said.rstrip("/")


def _names(said: object, what: str) -> tuple[str, ...]:
    if not isinstance(said, list) or not all(isinstance(one, str) and one for one in said):
        raise _Closed(f"{what} is a list of names")
    return tuple(said)


def _is_uuid(said: object) -> bool:
    try:
        return isinstance(said, str) and str(uuid.UUID(said)) == said
    except ValueError:
        return False


def _pair(number: str, said: object, ours: list[bytes], others: dict) -> Pair:
    named = Pair(number)
    try:
        if not _is_uuid(number):
            raise _Closed("its number is no uuid in small letters")
        if not isinstance(said, dict):
            raise _Closed("it has no fields")
        if _is_uuid(said.get("deployment")) and isinstance(said.get("title"), str):
            named = replace(named, deployment=said["deployment"], title=said["title"].strip())
        if not named.deployment or not named.title:
            raise _Closed("deployment is no uuid in small letters, or title is empty")
        if not _REQUIRED <= set(said) <= _ALLOWED:
            raise _Closed(f"a pair has {', '.join(sorted(_REQUIRED))}, and no field nobody knows")
        tenant = said["tenant"]
        if not isinstance(tenant, str) or not re.fullmatch(r"[-a-zA-Z0-9_.:+]{1,200}", tenant):
            raise _Closed("tenant is no name an engine signs results under")
        plain, console = said.get("plain_http"), said.get("console")
        theirs = _public([said["their_key"]], "their_key")
        earlier = _public(said.get("their_earlier_keys", []), "their_earlier_keys")
        return replace(
            named, tenant=tenant, address=_address(said["address"], "address", plain),
            console=None if console is None else _address(console, "console", plain),
            hosts=_names(said.get("hosts", []), "hosts"), people=frozenset(_names(said.get("people", []), "people")),
            line=ho.Line(number, _secret(said["key"], "the pair's key"), ho.CHECKING, ours[0], theirs[0]),
            keyring=ho.handover_keyring(ours, [*theirs, *earlier], other_roles=others),
        )
    except _Closed as exc:
        return replace(named, closed=str(exc))
    except ho.HandoverError as exc:
        return replace(named, closed=f"it cannot be used: {exc}")


def _other_keys() -> dict[str, list[bytes]]:
    """Every other public key this service was told of. A handover key is none of them."""
    from assurance import observed_outcomes

    try:
        keyring = observed_outcomes.load_keyring()
    except observed_outcomes.KeyringUnavailable:
        keyring = {}  # no signed result is taken then, and nothing closes
    operators = getattr(settings, "FAILSAFE_OPERATOR_KEYS", None) or {}
    return {
        "signed outcomes": [key.public_key for key in keyring.values()],
        "signed orders": [bytes.fromhex(key) for key in operators.values() if _KEY.fullmatch(str(key))],
    }


def load() -> Pairs:
    where = settings.HANDOVER_PAIRS_FILE
    if not where:
        raise NoPairs("no pairs file is named (HANDOVER_PAIRS_FILE)")
    try:
        with open(where, "rb") as file:
            raw = file.read(LARGEST + 1)
        if len(raw) > LARGEST:
            raise PairsNotRead("the pairs file is too large")
        said = strict.loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise PairsNotRead(f"the pairs file could not be read ({type(exc).__name__})") from None
    needed = {"schema", "our_key", "pairs"}
    if (
        not isinstance(said, dict) or not needed <= set(said) <= needed | {"our_earlier_keys"}
        or said["schema"] != SCHEMA or not isinstance(said["pairs"], dict)
    ):
        raise PairsNotRead(f"the pairs file is not of schema {SCHEMA}")
    others = _other_keys()
    try:
        our_key = Ed25519PrivateKey.from_private_bytes(_secret(said["our_key"], "our_key"))
        ours = [raw_public_key(our_key), *_public(said.get("our_earlier_keys", []), "our_earlier_keys")]
        ho.handover_keyring(ours, [], other_roles=others)
    except (_Closed, ho.HandoverError) as exc:
        raise PairsNotRead(f"our own key cannot be used: {exc}") from None
    found = {number: _pair(number, one, ours, others) for number, one in said["pairs"].items()}
    # One key for two pairs would open one customer's handovers to the other.
    keys = Counter(pair.line.pair_key for pair in found.values() if pair.line)
    systems = Counter(pair.deployment for pair in found.values())
    for number, pair in found.items():
        if pair.line and keys[pair.line.pair_key] > 1:
            found[number] = replace(pair, line=None, closed="another pair has the same key")
        elif pair.line and systems[pair.deployment] > 1 and not pair.hosts:
            why = "its deployment has another pair too, so it needs hosts to be told apart"
            found[number] = replace(pair, line=None, closed=why)
    return Pairs(our_key, found)


def hosts_of(pair: Pair, deployment) -> tuple[str, ...]:
    """The plain hosts this side holds for the pair's system: the pair's own, or else those of the
    scope of the deployment's engagement. A wildcard names no one system and is not among them."""
    if pair.hosts:
        return pair.hosts
    scope = deployment.engagement.scope_hosts if deployment.engagement_id else []
    return tuple(
        one.strip().lower() for one in scope if isinstance(one, str) and one.strip() and not set(one) & set("*/: ")
    ) if isinstance(scope, list) else ()
