"""What the engine is told a launch may do: the signed set of each scan and each retest.

A set names the engine's four permissions (:data:`~.rule.SHIPS`), as :mod:`.asking` answers them at that moment,
for one launch, one host and one customer of the engine. To an engine that says it understands it, the set also says
whether the scan's results may be learned from (:data:`LEARNING`), by the recorded contracts
(:mod:`assurance.contracts.learning`); an older one is not told, and the page says so. The core makes and signs it
(:mod:`mythos_core.scan_permissions`), with a key made for this alone (``SCAN_PERMISSIONS_SIGNING_KEY``;
``manage.py scan_permissions_key`` makes one). Each set is kept as it was signed.

**Only to an engine that says it understands** (:func:`why_not`). To another no set is sent, and nothing that
needs one of the four is started; the reason is on the page.

**While a run goes on** the engine asks for the newest set of its launch (:mod:`.for_the_engine`).
:func:`renewed` compares what holds now with the set it was given, and signs the next where something was turned
off. A later set only ever takes away: what was turned on counts from the next launch.

The core's format is loaded when a set is made, and by nothing at the start of this service. It signs nothing it
could not read: that raises, and the caller says so. No stop comes here, and a set is
signed whether or not one was asked: a stop goes out by itself. The one write is one added row.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.db import DatabaseError, IntegrityError
from django.utils import timezone
from mythos_core.authority.context import normalise_host
from mythos_core.outcome import raw_public_key

from safety.limit import waiting_at_most

from . import rule
from .asking import read, reading
from .models import ScanPermissionSet

if TYPE_CHECKING:
    from mythos_core.scan_permissions import Decision

logger = logging.getLogger(__name__)

PRODUCT = "athena"
UNDERSTOOD, UNDERSTOOD_LEARNING = "permissions", "permissions.learning"
#: The name beside the four. It is no permission of the page's: the customer's contract alone says it.
LEARNING = "learning"
_KEY = re.compile(r"[0-9a-fA-F]{64}")
#: How long the page takes the engine's last answer. A launch asks anew.
ANSWER_HOLDS_SECONDS = 30.0
#: How long the one write waits for another. The engine asks again five seconds later.
WRITE_WITHIN = 0.5

NO_KEY = "This installation has no key to tell the engine what a scan may do. An operator sets it up once"
KEY_REFUSED = "The key this installation signs with cannot be used. An operator has to look at it"
NOT_UNDERSTOOD = "The engine does not take signed permissions yet. It needs its current version, set up with this installation's key"
NOT_NAMED = "A signed set cannot name the address of this target (an IPv6 address, or a name with an underscore)"
NOT_ANSWERED = "The engine did not say whether it takes signed permissions"
NO_LEARNING = "It needs a newer version, that takes this with a launch"


class Told(NamedTuple):
    """What the engine can be told: ``why`` nothing, or None; and whether it takes :data:`LEARNING`."""

    why: str | None
    learning: bool = False


class NoKey(Exception):
    """No set can be signed. The text is for the page and names no key."""


def _key() -> Ed25519PrivateKey:
    held = str(getattr(settings, "SCAN_PERMISSIONS_SIGNING_KEY", "") or "").strip()
    if not held:
        raise NoKey(NO_KEY)
    if not _KEY.fullmatch(held):
        raise NoKey(KEY_REFUSED)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(held))
    operators = getattr(settings, "FAILSAFE_OPERATOR_KEYS", None) or {}
    if raw_public_key(key).hex() in {str(one).strip().lower() for one in operators.values()}:
        raise NoKey(KEY_REFUSED)  # it signs stop orders already, and a key has one role
    return key


def customer() -> str | None:
    """The customer the engine binds this service's operator key to, None for a key bound to none."""
    return str(getattr(settings, "SCAN_PERMISSIONS_CUSTOMER", "") or "").strip() or None


def host_of(url: str) -> str:
    """The host of ``url`` as the engine dials it, which is how a set names it."""
    return normalise_host(urlsplit(url).hostname or "")


def not_named(url: str) -> str | None:
    """Why no set can be signed for ``url``, or None: a set names a host by a DNS name or an IPv4 address."""
    from mythos_core import scan_permissions as core

    try:
        core.build_set(
            product=PRODUCT, customer=None, launch_id="0" * 16, target_host=host_of(url), revision=1,
            issued_at=timezone.now(), permissions={rule.RETEST: rule.Decision(False, rule.DEFAULT)},
        )
    except ValueError:
        return NOT_NAMED
    return None


_said: tuple[float, Told] | None = None
_asking = threading.Lock()


def why_not(client=None) -> str | None:
    """Why the engine cannot be told what a scan may do, or None where it can (:func:`engine_says`)."""
    return engine_says(client).why


def engine_says(client=None) -> Told:
    """What the engine can be told. ``client`` asks it now; without one an answer up to
    :data:`ANSWER_HOLDS_SECONDS` old will do. Never raises."""
    global _said
    try:
        _key()
    except NoKey as none:
        return Told(str(none))
    if client is not None:
        return _asked(client)
    held = _said
    if held is not None and time.monotonic() < held[0]:
        return held[1]
    if not _asking.acquire(blocking=False):  # one page asks for all; the others say what was known
        return held[1] if held is not None else Told(NOT_ANSWERED)
    try:
        from ai_engine.services.cyberengine_client import CyberEngineClient

        try:
            told = _asked(CyberEngineClient.from_settings())
        except RuntimeError:
            told = Told("No engine is set up")
        _said = (time.monotonic() + ANSWER_HOLDS_SECONDS, told)
        return told
    finally:
        _asking.release()


def _asked(client) -> Told:
    from ai_engine.services.cyberengine_client import EngineError

    try:
        understood = client.understands()
    except EngineError as exc:
        logger.warning("the engine did not say what it understands (%s)", exc.kind)
        return Told(NOT_ANSWERED)
    return Told(None, UNDERSTOOD_LEARNING in understood) if UNDERSTOOD in understood else Told(NOT_UNDERSTOOD)


def _learned_from(host) -> Decision:
    """Whether the results of a scan of ``host`` may be learned from: the contract's yes or no, and as shipped where no
    contract is recorded here."""
    from assurance.contracts import learning

    answer = learning.of_a_scan(host)
    if not answer.on:
        return rule.Decision(False, rule.ORDER)
    return rule.Decision(True, rule.DEFAULT if answer.says == learning.NO_CONTRACT else rule.CUSTOMER)


def what_holds(scan, *, own=None, host=None, learning: bool = False) -> dict[str, Decision]:
    """The four as they stand now, for ``host`` or the scan's own. ``own``: a yes given for this one retest, by
    permission. With ``learning`` also whether the results may be learned from. Raises where one cannot be read."""
    with reading():
        also = {LEARNING: _learned_from(host or host_of(scan.target_url))} if learning else {}
        return also | {name: read(name, scan=scan if own is None or name == rule.RETEST else None, own=(own or {}).get(name), host=host)
                for name in rule.SHIPS}


def _signed(permissions: dict[str, Decision], *, launch_id: str, revision: int, host: str, **kept) -> ScanPermissionSet:
    from mythos_core import scan_permissions as core

    key, now = _key(), timezone.now()
    document = core.build_set(
        product=PRODUCT, customer=customer(), launch_id=launch_id, target_host=host, revision=revision,
        issued_at=now, permissions=permissions,
    )
    envelope = core.sign_set(document, key)
    row = ScanPermissionSet(
        launch_id=launch_id, revision=revision, target_host=host, permissions=document["permissions"],
        envelope=envelope, signed_at=now, **kept,
    )
    # Signed before, so that the write is one statement and holds nothing while it works.
    with waiting_at_most(WRITE_WITHIN):
        row.save()
    return row


def first(launch_id: str, host: str, permissions: dict[str, Decision], **kept) -> ScanPermissionSet:
    """The first set of a launch, signed and kept."""
    return _signed(permissions, launch_id=launch_id, revision=1, host=host, **kept)


def newest(launch_id: str) -> ScanPermissionSet | None:
    return ScanPermissionSet.objects.filter(launch_id=launch_id).order_by("-revision").first()


def newest_of(scan) -> ScanPermissionSet | None:
    """The newest set of ``scan``'s own launch."""
    return newest(scan.launch_key)


def first_of(scan) -> ScanPermissionSet | None:
    """The set ``scan``'s launch was sent with."""
    return ScanPermissionSet.objects.filter(launch_id=scan.launch_key, revision=1).first()


def turned_off(row: ScanPermissionSet) -> dict[str, Decision]:
    """What ``row`` has on and is off now, with what turned it off."""
    from pentest.models import PentestScan

    scan = PentestScan.objects.defer("engine_response").filter(uuid=row.scan_ref).first() if row.scan_ref else None
    own = None
    if row.retest:
        own = {name: True for name, one in row.permissions.items() if one["level"] == rule.SCAN and one["on"]}
        own.pop(rule.RETEST, None)
    now = what_holds(scan, own=own, host=row.target_host, learning=LEARNING in row.permissions)
    return {name: now[name] for name, was in row.permissions.items() if was["on"] and not now[name].on}


def renewed(row: ScanPermissionSet) -> ScanPermissionSet:
    """``row``, or the next one where something it has on was turned off since."""
    off = turned_off(row)
    if not off:
        return row
    permissions = {name: off.get(name) or rule.Decision(one["on"], one["level"]) for name, one in row.permissions.items()}
    try:
        return _signed(
            permissions, launch_id=row.launch_id, revision=row.revision + 1, host=row.target_host,
            scan_ref=row.scan_ref, retest=row.retest, signs_in=row.signs_in,
        )
    except IntegrityError:
        # Signed by another request meanwhile: that one has it, or the next question brings the rest.
        return newest(row.launch_id) or row


def renew_of(scan) -> None:
    """Sign the next set of a running scan at once, after a change of its own settings. Never raises: the
    engine's next question does the same."""
    try:
        row = newest_of(scan)
        if row is not None:
            renewed(row)
    except (DatabaseError, NoKey, ValueError, LookupError, TypeError):
        logger.exception("the next set of scan %s is signed when the engine asks for it", scan.uuid)
