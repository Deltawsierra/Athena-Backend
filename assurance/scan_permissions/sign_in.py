"""The sign-in a scan uses at the tested system: read, handed to the engine, and kept only where it must be.

Whoever may turn on "Sign in to the tested system" for a scan types it at the start; it is part of the launch
and of nothing else. It goes to the engine with that launch. It is in no answer, no record of the scan, no log,
report or export; the scan says that it signed in and never as whom.

**Kept only while an answer is missing.** Where the launch was sent and no answer came, sending it again has to
say the same, so the sign-in is kept then, encrypted as a connector's credential is (:mod:`assurance.crypto`).
It is removed with the first answer, and at the latest once the scan is over or its testing window has ended
(:func:`end_those_over`). Without the key for that (``ASSURANCE_CREDENTIAL_KEY``) no scan signs in.

It is held to the tested system's own address: the engine takes a sign-in nowhere else. A refusal here never
says what was typed. Nothing here is on a stop's path.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from django.db import DatabaseError
from django.utils import timezone

from assurance.crypto import EncryptionUnavailable, decrypt_secret, encrypt_secret, encryption_available

from .changing import ChangeRefused
from .models import ScanSignIn

logger = logging.getLogger(__name__)

NOT_KEPT = "This installation has no key to keep a sign-in with (ASSURANCE_CREDENTIAL_KEY). An operator sets it up once"
MOST_ACCOUNTS, MOST_FIELDS, LONGEST = 8, 32, 4096
_BLOCK = {"enabled", "login_url", "login_method", "authenticated_marker", "identities"}
_KINDS = ("login_fields", "cookies", "headers")


def why_not() -> str | None:
    """Why no scan can sign in here, or None."""
    return None if encryption_available() else NOT_KEPT


@dataclass(frozen=True)
class SignIn:
    """What the engine takes as the launch's ``auth``."""

    block: dict = field(repr=False)

    def secrets(self) -> tuple[str, ...]:
        """Every value typed, for whoever has to leave them out of a text."""
        return tuple(value for one in self.block["identities"] for kind in _KINDS for value in one.get(kind, {}).values())


def _refuse(why: str) -> ChangeRefused:
    return ChangeRefused(400, "sign_in_malformed", f"Not started. The sign-in: {why}.")


def _text(value: object, what: str, longest: int = LONGEST) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > longest:
        raise _refuse(f"{what} is a text of up to {longest} characters")
    return value


def _account(one: object) -> dict:
    if not isinstance(one, dict) or set(one) - {"name", *_KINDS}:
        raise _refuse("an account is a name with its fields, cookies or headers")
    account = {"name": _text(one.get("name"), "the name of an account", 100)}
    for kind in _KINDS:
        given = one.get(kind) or {}
        if not isinstance(given, dict) or len(given) > MOST_FIELDS:
            raise _refuse(f"an account has up to {MOST_FIELDS} fields of a kind")
        if given:
            account[kind] = {_text(name, "a field's name", 200): _text(value, "a field's value") for name, value in given.items()}
    if len(account) == 1:
        raise _refuse("an account has nothing to sign in with")
    return account


def _place(url: str) -> tuple:
    at = urlsplit(url)
    return at.scheme.lower(), (at.hostname or "").lower(), at.port or {"http": 80, "https": 443}.get(at.scheme.lower())


def read(raw: object, target: str) -> SignIn | None:
    """The sign-in of a launch at ``target``, or None where it has none. Raises :class:`ChangeRefused`."""
    if raw in (None, "") or (isinstance(raw, dict) and raw.get("enabled") is False):
        return None
    if not isinstance(raw, dict) or set(raw) - _BLOCK or raw.get("enabled") is not True:
        raise _refuse("it is one object, as the start form sends it")
    accounts = raw.get("identities")
    if not isinstance(accounts, list) or not 0 < len(accounts) <= MOST_ACCOUNTS:
        raise _refuse(f"it has one to {MOST_ACCOUNTS} accounts")
    block: dict = {"enabled": True, "identities": [_account(one) for one in accounts]}
    method = raw.get("login_method") or "POST"
    if method not in ("GET", "POST"):
        raise _refuse("it is sent by GET or POST")
    block["login_method"] = method
    if raw.get("authenticated_marker"):
        block["authenticated_marker"] = _text(raw["authenticated_marker"], "the text shown once signed in", 500)
    if raw.get("login_url"):
        url = _text(raw["login_url"], "the address of the sign-in page", 2000)
        try:
            same = _place(url) == _place(target)
        except ValueError:
            same = False
        if not same:
            raise _refuse("its page is at the address that is tested, and nowhere else")
        block["login_url"] = url
    elif any("login_fields" in one for one in block["identities"]):
        raise _refuse("the address of the sign-in page is missing")
    return SignIn(block)


def keep(scan, sign_in: SignIn) -> None:
    """Keep it for the launch that is sent again. Where it cannot be kept, that launch is not."""
    try:
        ScanSignIn.objects.update_or_create(
            scan_ref=scan.uuid, defaults={"secret_ciphertext": encrypt_secret(json.dumps(sign_in.block)), "kept_at": timezone.now()}
        )
    except (DatabaseError, EncryptionUnavailable) as exc:
        logger.error("the sign-in of scan %s could not be kept: %s", scan.uuid, type(exc).__name__)


def kept(scan) -> SignIn | None:
    """The one kept for ``scan``, None where there is none to be read."""
    row = ScanSignIn.objects.filter(scan_ref=scan.uuid).first()
    held = decrypt_secret(row.secret_ciphertext) if row is not None else None
    return SignIn(json.loads(held)) if held else None


def end_those_over() -> None:
    """Remove the sign-in of every scan whose launch was answered, that is over, or whose testing window has
    ended. Never raises: what is left is removed at the next launch, or when the engine next asks."""
    from pentest.models import PentestScan

    try:
        held = list(ScanSignIn.objects.values_list("scan_ref", flat=True))
        if not held:
            return
        waiting = PentestScan.objects.filter(
            uuid__in=held, status=PentestScan.STATUS_UNKNOWN, testing_window_ends_at__gt=timezone.now()
        ).values_list("uuid", flat=True)
        ScanSignIn.objects.filter(scan_ref__in=set(held) - set(waiting)).delete()
    except DatabaseError:
        logger.exception("the sign-ins of scans that are over could not be removed")
