"""Signing in by an identity provider's own statement, in place of a password.

This is the OpenID Connect provider, and what both kinds share: a SAML one is
:mod:`safety.saml_sign_in`.

The console signs people in through the operator's identity provider (OpenID Connect),
and has no password of theirs to send to ``/api/token/``. It sends what the provider
gave it instead: the ID token, once, server to server, and is answered the same pair a
password sign-in is (``POST /api/accounts/provider-sign-in/``). Off until it is
configured.

This backend takes the provider's word and nobody else's. The console's own word for who
somebody is counts for nothing here: the statement is checked against the keys the
provider publishes, so a console that somebody has taken over can name nobody who has not
just signed in. Checked, by PyJWT, on every statement:

* its signature, by a published key, with RS256, PS256 or ES256 (:data:`ALGORITHMS`):
  never a shared secret, and never none;
* its issuer and its audience, each exactly the one configured (an issuer without a path
  may end in a slash or not, as the console has it), the audience alone in it;
* that it has not expired, and was issued no more than :data:`FRESH_SECONDS` ago, a
  difference between clocks of :data:`LEEWAY_SECONDS` allowed;

and, here, that it has not been used before (:class:`safety.models.UsedStatement`).

WHO SOMEBODY IS. An issuer and a subject, which an administrator of this backend has
linked to one account (``manage.py provider_identity``; :class:`accounts.models.ProviderIdentity`).
Never an email address or a username, which a provider may give to somebody else. A
person nobody has linked is answered 403 and gets nothing. The role is the account's own:
no claim of the statement is read as one.

THE PROVIDER'S KEYS are read from it when they are needed: its published description,
then the keys that names, over https (http only on this machine itself), each read
bounded in time and in size (:mod:`safety.outbound`). They are kept for
:data:`KEYS_KEPT_SECONDS`. A statement naming a key that is not among them has them read
again, at most once in :data:`KEYS_READ_AGAIN_SECONDS`, so statements naming keys nobody
has do not make this service ask the provider for each.

WHAT IS NEVER KEPT OR SAID: the statement. It is not logged, recorded, answered or sent
to the gateway (``audit.middleware.SENSITIVE_PATHS``); what is kept of it is its SHA-256.

SAFETY. A sign-in is no stop, and no stop waits for one: a stop client presents the
failsafe service token on the stop itself (:mod:`safety.service_token`). The provider is
asked on this route alone. It is counted against the budget a password sign-in from the
address is (:class:`safety.sign_in.AttemptWindow`), so it is no way round that one.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from rest_framework import serializers, status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import BaseThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from . import outbound
from .sign_in import AttemptWindow, _refused, emit_sign_in_record

logger = logging.getLogger(__name__)

ISSUER_ENV = "ATHENA_OIDC_ISSUER"
AUDIENCE_ENV = "ATHENA_OIDC_CLIENT_ID"

ALGORITHMS = ("RS256", "PS256", "ES256")
#: How long ago a statement may have been issued: the console sends it at once.
FRESH_SECONDS = 5 * 60
LEEWAY_SECONDS = 30
KEYS_KEPT_SECONDS = 24 * 60 * 60
KEYS_READ_AGAIN_SECONDS = 60
#: One read of the provider: the seconds it may take in all, and the bytes it may be.
READ_SECONDS = 5
READ_BYTES = 256 * 1024
#: The longest statement that is read at all.
STATEMENT_LIMIT = 16 * 1024

#: The words a refusal is answered with, and no more of why: the log has the rest.
NOT_ACCEPTED = "not_accepted"
NO_ACCOUNT = "no_account"
UNREACHABLE = "provider_unreachable"
OFF = "provider_sign_in_off"


class Refused(Exception):
    """A statement that signs nobody in: its ``code``, and why in words that quote nothing of it."""

    def __init__(self, code: str, why: str):
        super().__init__(why)
        self.code = code


@dataclass(frozen=True)
class Person:
    """Who the provider says signed in, and by which of the two protocols it said so."""

    issuer: str
    subject: str
    protocol: str = "oidc"

    @property
    def linked_issuer(self) -> str:
        """The issuer as a link names it. A SAML provider and an OpenID Connect one may have
        one name and mean different people by one subject, so the first is told apart by a
        beginning that no address has (``manage.py provider_identity link --saml``)."""
        return self.issuer if self.protocol == "oidc" else f"{self.protocol}:{self.issuer}"


def _own_machine(host: str | None) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def _address(value: str) -> bool:
    """Whether ``value`` is an address the provider may be read at: https, or this machine's own."""
    parts = urlsplit(value)
    return bool(parts.hostname) and not parts.username and not parts.fragment and (
        parts.scheme == "https" or (parts.scheme == "http" and _own_machine(parts.hostname))
    )


def configured() -> tuple[str, str] | None:
    """The issuer and the audience, or None while signing in this way is off."""
    issuer = (os.environ.get("ATHENA_OIDC_ISSUER") or "").strip()
    audience = (os.environ.get("ATHENA_OIDC_CLIENT_ID") or "").strip()
    if not issuer and not audience:
        return None
    if not issuer or not audience or not _address(issuer):
        logger.error("signing in by a provider's statement is off: %s must be an https address and %s set", ISSUER_ENV, AUDIENCE_ENV)
        return None
    return issuer, audience


def _forms(issuer: str) -> tuple[str, ...]:
    """``issuer`` as it may be written in a statement: exactly as configured, or, where it
    has no path, with its last slash or without. The console reads those two as one address,
    and people type either; a provider uses one of them."""
    bare = issuer.rstrip("/")
    return (bare, bare + "/") if urlsplit(issuer).path in ("", "/") else (issuer,)


class ProviderKeys:
    """The provider's published keys, by their ids, as last read."""

    def __init__(self):
        self._lock = threading.Lock()
        self._keys: dict[tuple[str, str], jwt.PyJWK] = {}
        self._read_at: dict[str, float] = {}

    def _read(self, url: str) -> dict:
        response = outbound.get(url, timeout=(READ_SECONDS, READ_SECONDS), total=READ_SECONDS, limit=READ_BYTES,
                                headers={"Accept": "application/json"})
        if response.status_code != 200:
            raise Refused(UNREACHABLE, f"the provider answered {response.status_code} to a read of what it publishes")
        body = response.json()
        if not isinstance(body, dict):
            raise Refused(UNREACHABLE, "the provider published something that is not a description")
        return body

    def _learn(self, issuer: str) -> None:
        described = self._read(issuer.rstrip("/") + "/.well-known/openid-configuration")
        if described.get("issuer") not in _forms(issuer):
            raise Refused(NOT_ACCEPTED, "the provider describes itself as another issuer")
        where = described.get("jwks_uri")
        if not isinstance(where, str) or not _address(where):
            raise Refused(NOT_ACCEPTED, "the provider names no address for its keys that may be read")
        read = {}
        for one in self._read(where).get("keys") or []:
            if not isinstance(one, dict) or one.get("use", "sig") != "sig" or one.get("kty") not in ("RSA", "EC"):
                continue
            try:
                key = jwt.PyJWK(one, algorithm=one.get("alg") or ("ES256" if one["kty"] == "EC" else None))
            except (jwt.PyJWTError, ValueError, KeyError, TypeError):
                continue  # one key it cannot read leaves the others
            read[(issuer, str(one.get("kid") or ""))] = key
        self._keys = read

    def key(self, issuer: str, kid: str) -> jwt.PyJWK:
        """The key ``kid``. One read at a time, and none a minute after the last one."""
        with self._lock:
            now = time.monotonic()
            last = self._read_at.get(issuer)
            known = self._keys.get((issuer, kid))
            if known is not None and last is not None and now - last < KEYS_KEPT_SECONDS:
                return known
            if last is None or now - last >= KEYS_READ_AGAIN_SECONDS:
                self._read_at[issuer] = now
                try:
                    self._learn(issuer)
                except Refused:
                    raise
                except Exception as exc:  # noqa: BLE001 - whatever stopped the read, nobody is signed in on it
                    raise Refused(UNREACHABLE, f"the provider's keys could not be read ({type(exc).__name__})") from None
                known = self._keys.get((issuer, kid))
        if known is None:
            raise Refused(NOT_ACCEPTED, "the statement is signed with a key the provider does not publish")
        return known

    def forget(self) -> None:
        with self._lock:
            self._keys, self._read_at = {}, {}


keys = ProviderKeys()


def read_statement(statement: str, issuer: str, audience: str) -> Person:
    """Who ``statement`` says signed in, once everything about it holds; :class:`Refused` otherwise."""
    try:
        header = jwt.get_unverified_header(statement)
    except jwt.PyJWTError:
        raise Refused(NOT_ACCEPTED, "it is not a signed statement") from None
    algorithm = header.get("alg")
    if algorithm not in ALGORITHMS:
        raise Refused(NOT_ACCEPTED, "it is signed in a way that is not taken here")
    key = keys.key(issuer, str(header.get("kid") or ""))
    try:
        claims = jwt.decode(
            statement, key.key, algorithms=[algorithm], audience=audience, issuer=_forms(issuer), leeway=LEEWAY_SECONDS,
            options={"require": ["iss", "aud", "exp", "iat", "sub"], "strict_aud": False},
        )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise Refused(NOT_ACCEPTED, f"it does not hold ({type(exc).__name__})") from None
    if claims["aud"] not in (audience, [audience]):
        raise Refused(NOT_ACCEPTED, "it is for others beside this console")
    if time.time() - claims["iat"] > FRESH_SECONDS + LEEWAY_SECONDS:
        raise Refused(NOT_ACCEPTED, "it was issued too long ago")
    subject = claims["sub"]
    if not isinstance(subject, str) or not 0 < len(subject) <= 255:
        raise Refused(NOT_ACCEPTED, "it names nobody")
    # As the provider writes itself, which is how the console shows it to who links them.
    return Person(claims["iss"], subject)


def use_once(statement: str, kept: int = FRESH_SECONDS + 2 * LEEWAY_SECONDS) -> None:
    """Take ``statement`` as used, or refuse it as used before. The database decides, so it
    is once for every worker. ``kept``: the seconds after which it is refused for its age."""
    from .models import UsedStatement

    now = int(time.time())
    digest = hashlib.sha256(statement.encode("utf-8")).hexdigest()
    try:
        with transaction.atomic():
            UsedStatement.objects.create(digest=digest, until=now + kept)
    except IntegrityError:
        raise Refused(NOT_ACCEPTED, "it was used before") from None
    UsedStatement.objects.filter(until__lt=now).delete()


def account_of(person: Person):
    """The active account ``person`` is linked to; :class:`Refused` where there is none."""
    from accounts.models import ProviderIdentity

    link = ProviderIdentity.objects.filter(issuer=person.linked_issuer, subject=person.subject).first()
    account = link and get_user_model()._default_manager.filter(pk=link.account_pk, is_active=True).first()
    if not account:
        raise Refused(NO_ACCOUNT, "the provider knows them, and no active account here is linked to them")
    return account


class StatementSerializer(serializers.Serializer):
    id_token = serializers.CharField(max_length=STATEMENT_LIMIT, trim_whitespace=False)


#: What each refusal is answered with. 401 is for a statement that does not hold; somebody
#: known to the provider and to nobody here is 403: another statement would not help.
_STATUS = {
    NOT_ACCEPTED: status.HTTP_401_UNAUTHORIZED,
    NO_ACCOUNT: status.HTTP_403_FORBIDDEN,
    UNREACHABLE: status.HTTP_503_SERVICE_UNAVAILABLE,
    OFF: status.HTTP_404_NOT_FOUND,
}
_SAID = {
    NOT_ACCEPTED: "The identity provider's statement was not accepted.",
    NO_ACCOUNT: "No account here is linked to this person. An administrator links one with the provider_identity command.",
    UNREACHABLE: "The identity provider's keys could not be read, so its statement could not be checked. Try again shortly.",
    OFF: "Signing in by an identity provider's statement is not set up here.",
}


class StatementSignInView(APIView):
    """A token pair for whoever a provider's statement says signed in. Which statement, and
    what must hold of it, is the kind of provider's: this counts, answers and records."""

    permission_classes = (AllowAny,)
    authentication_classes = ()
    # As a password sign-in: its own budget, below, and not the shared anonymous one.
    throttle_classes = ()
    serializer_class: type[serializers.Serializer]

    def configured(self):
        """What the statement is held against, or None while this way in is off."""
        raise NotImplementedError

    def signed_in(self, sent: dict, where) -> tuple[Person, dict]:
        """Who ``sent`` says signed in, taken as used, and what the answer says beside the
        pair; :class:`Refused` where anything about it does not hold."""
        raise NotImplementedError

    def post(self, request):
        where = self.configured()
        if where is None:
            return self._answer(OFF)
        sent = self.serializer_class(data=request.data)
        sent.is_valid(raise_exception=True)
        address = AttemptWindow("sign_in_address", BaseThrottle().get_ident(request))
        try:
            wait = address.take()
        except Exception:  # noqa: BLE001 - no attempt is checked uncounted: refuse it instead
            logger.exception("a sign-in attempt could not be counted; it is refused unchecked")
            return _refused("Sign-in is unavailable: the attempt could not be counted. Try again.", 1,
                            code=status.HTTP_503_SERVICE_UNAVAILABLE)
        if wait is not None:
            return _refused("Too many failed sign-ins from this address.", wait)
        beside: dict = {}
        try:
            person, beside = self.signed_in(sent.validated_data, where)
            account = account_of(person)
        except Refused as refused:
            logger.warning("a provider's statement signed nobody in (%s): %s", refused.code, refused)
            if refused.code == UNREACHABLE:
                address.give_back()
            return self._answer(refused.code, beside)
        pair = RefreshToken.for_user(account)
        response = Response({"refresh": str(pair), "access": str(pair.access_token), "username": account.get_username(), **beside})
        try:
            address.give_back()
        except Exception:  # noqa: BLE001 - the sign-in succeeded; a count left over only expires
            logger.exception("a successful sign-in's attempt could not be given back")
        emit_sign_in_record(response, person=person)
        return response

    @staticmethod
    def _answer(code: str, beside: dict | None = None) -> Response:
        response = Response({"detail": _SAID[code], "code": code, **(beside or {})}, status=_STATUS[code])
        if code == UNREACHABLE:
            response["Retry-After"] = "5"
        return response


class ProviderSignInView(StatementSignInView):
    """``/api/accounts/provider-sign-in/``: by an ID token of an OpenID Connect provider."""

    serializer_class = StatementSerializer

    def configured(self):
        return configured()

    def signed_in(self, sent, where):
        person = read_statement(sent["id_token"], *where)
        account_of(person)  # somebody nobody has linked spends nothing: the same statement holds once they are
        use_once(sent["id_token"])
        return person, {}
