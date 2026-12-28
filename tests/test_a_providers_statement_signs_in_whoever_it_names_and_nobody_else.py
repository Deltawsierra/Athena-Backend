"""Signing in by an identity provider's own statement (safety.provider_sign_in).

The console has no password to send for somebody who signed in through a provider. It
sends the provider's statement, and this backend checks it itself, against the keys the
provider publishes: so what a forged, borrowed, old or second-hand one comes to is pinned
here, one by one, and so is that the person gets the role of the account an administrator
linked, and nothing where nobody has.

The provider is the test's own: its keys are made here, and what this backend reads of it
is answered where the read is made (``safety.outbound.get``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import time
from io import StringIO

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from accounts.models import ProviderIdentity
from audit import middleware
from safety import outbound, provider_sign_in, stops
from safety.models import UsedStatement

pytestmark = pytest.mark.django_db
User = get_user_model()

URL = "/api/accounts/provider-sign-in/"
ISSUER = "https://idp.example/realms/one"
AUDIENCE = "console"
PUBLISHED = rsa.generate_private_key(public_exponent=65537, key_size=2048)
CURVE = ec.generate_private_key(ec.SECP256R1())
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(private, kid):
    made = jwt.algorithms.RSAAlgorithm if isinstance(private, rsa.RSAPrivateKey) else jwt.algorithms.ECAlgorithm
    return {**json.loads(made.to_jwk(private.public_key())), "kid": kid, "use": "sig"}


class Provider:
    """What the provider publishes, and every read of it."""

    def __init__(self):
        self.read = []
        self.description = {"issuer": ISSUER, "jwks_uri": f"{ISSUER}/keys"}
        self.keys = [_jwk(PUBLISHED, "k1"), _jwk(CURVE, "k2"), {"kty": "RSA", "kid": "broken"}, "not a key"]
        self.fails = None

    def get(self, url, **kwargs):
        self.read.append(url)
        assert kwargs["total"] == provider_sign_in.READ_SECONDS and kwargs["limit"] == provider_sign_in.READ_BYTES
        if self.fails:
            raise self.fails
        body = {f"{ISSUER}/.well-known/openid-configuration": self.description, f"{ISSUER}/keys": {"keys": self.keys}}[url]
        return type("Answer", (), {"status_code": 200, "json": lambda _self: body})()


@pytest.fixture
def provider(monkeypatch):
    one = Provider()
    monkeypatch.setenv("ATHENA_OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("ATHENA_OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setattr(outbound, "get", one.get)
    provider_sign_in.keys.forget()
    yield one
    provider_sign_in.keys.forget()


def _claims(**over):
    now = int(time.time())
    return {"iss": ISSUER, "aud": AUDIENCE, "sub": "person-1", "iat": now, "exp": now + 300, "jti": str(time.monotonic_ns()), **over}


def _statement(private=PUBLISHED, kid="k1", algorithm="RS256", **over):
    return jwt.encode({k: v for k, v in _claims(**over).items() if v is not None}, private, algorithm=algorithm, headers={"kid": kid})


@pytest.fixture
def ann():
    account = User.objects.create_user(username="ann", password=None, role="analyst")
    call_command("provider_identity", "link", username="ann", issuer=ISSUER, subject="person-1", by="the test", stdout=StringIO())
    return account


def _send(statement):
    return APIClient().post(URL, {"id_token": statement}, format="json")


@pytest.mark.parametrize("private, kid, algorithm", [(PUBLISHED, "k1", "RS256"), (PUBLISHED, "k1", "PS256"), (CURVE, "k2", "ES256")])
def test_it_signs_in_the_account_the_person_is_linked_to_with_that_accounts_role(provider, ann, private, kid, algorithm):
    answer = _send(_statement(private, kid, algorithm, role="admin", groups=["admin"], email="root@example.test"))
    assert answer.status_code == 200, answer.data
    assert answer.data["username"] == "ann"
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {answer.data['access']}")
    assert client.get("/api/accounts/users/me/").data["role"] == "analyst"
    assert APIClient().post("/api/token/refresh/", {"refresh": answer.data["refresh"]}, format="json").status_code == 200


def _unsigned(**over):
    part = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{part({'alg': 'none', 'kid': 'k1'})}.{part(_claims(**over))}."


def _signed_with_the_public_key():
    """HS256 with the published key's own text as the secret: what an algorithm taken from the statement would accept."""
    pem = PUBLISHED.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    part = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode()  # noqa: E731
    body = f"{part(json.dumps({'alg': 'HS256', 'kid': 'k1'}).encode())}.{part(json.dumps(_claims()).encode())}"
    return f"{body}.{part(hmac.new(pem, body.encode(), hashlib.sha256).digest())}"


NOT_TAKEN = {
    "another key under a published id": lambda: _statement(OTHER),
    "a key nobody published": lambda: _statement(OTHER, "k9"),
    "no signature": _unsigned,
    "the public key as a shared secret": _signed_with_the_public_key,
    "another issuer": lambda: _statement(iss="https://idp.example/realms/on"),
    "another audience": lambda: _statement(aud="another-console"),
    "an audience beside this console": lambda: _statement(aud=[AUDIENCE, "another-console"], azp=AUDIENCE),
    "no audience": lambda: _statement(aud=None),
    "expired": lambda: _statement(iat=int(time.time()) - 200, exp=int(time.time()) - 60),
    "issued too long ago": lambda: _statement(iat=int(time.time()) - 400, exp=int(time.time()) + 3600),
    "not issued yet": lambda: _statement(iat=int(time.time()) + 600, exp=int(time.time()) + 900),
    "no subject": lambda: _statement(sub=None),
    "no expiry": lambda: _statement(exp=None),
    "not a statement at all": lambda: "a.b.c",
}


@pytest.mark.parametrize("what", NOT_TAKEN)
def test_a_statement_that_does_not_hold_signs_nobody_in(provider, ann, what):
    answer = _send(NOT_TAKEN[what]())
    assert answer.status_code == 401, (what, answer.data)
    assert answer.data["code"] == "not_accepted"
    assert "access" not in answer.data


def test_it_signs_in_once(provider, ann):
    statement = _statement()
    assert _send(statement).status_code == 200
    assert _send(statement).status_code == 401
    # What is kept of it is a digest, and that goes when the statement is too old to be taken at all.
    assert [one.digest for one in UsedStatement.objects.all()] == [hashlib.sha256(statement.encode()).hexdigest()]
    UsedStatement.objects.update(until=int(time.time()) - 1)
    assert _send(_statement()).status_code == 200
    assert UsedStatement.objects.count() == 1


def test_a_person_nobody_linked_gets_nothing_whatever_name_or_address_they_come_with(provider, ann):
    User.objects.create_user(username="ben", email="ben@example.test", password=None, role="admin")
    answer = _send(_statement(sub="person-2", email="ben@example.test", preferred_username="ben"))
    assert answer.status_code == 403 and answer.data["code"] == "no_account"
    User.objects.filter(pk=ann.pk).update(is_active=False)
    assert _send(_statement()).data["code"] == "no_account"
    User.objects.filter(pk=ann.pk).delete()
    assert _send(_statement()).data["code"] == "no_account"


def test_the_keys_are_read_once_and_a_new_key_is_found_within_a_minute(provider, ann, monkeypatch):
    for _ in range(3):
        assert _send(_statement()).status_code == 200
    assert len(provider.read) == 2
    # Statements naming keys nobody has: the provider is not asked for each.
    for _ in range(5):
        assert _send(_statement(OTHER, "k9")).status_code == 401
    assert len(provider.read) == 2
    provider.keys = [_jwk(OTHER, "k9")]
    clock = time.monotonic
    monkeypatch.setattr(provider_sign_in.time, "monotonic", lambda: clock() + 61)
    assert _send(_statement(OTHER, "k9")).status_code == 200
    # The key it withdrew signs nobody in any more.
    assert _send(_statement()).status_code == 401


def test_a_provider_that_cannot_be_read_is_said_as_that_and_is_no_failed_sign_in(provider, ann):
    provider.fails = ConnectionError("no route to idp.example")
    answer = _send(_statement())
    assert answer.status_code == 503 and answer.data["code"] == "provider_unreachable" and answer["Retry-After"]
    provider_sign_in.keys.forget()
    provider.fails = None
    provider.description = {"issuer": "https://elsewhere.example", "jwks_uri": f"{ISSUER}/keys"}
    assert _send(_statement()).data["code"] == "not_accepted"
    provider_sign_in.keys.forget()
    provider.description = {"issuer": ISSUER, "jwks_uri": "http://idp.example/keys"}
    assert _send(_statement()).data["code"] == "not_accepted"
    assert "http://idp.example/keys" not in provider.read


def test_an_issuer_without_a_path_may_be_written_with_its_last_slash_or_without(monkeypatch):
    """As the console takes it. The person is named as the provider writes itself, and a path is compared as it is."""
    monkeypatch.setattr(provider_sign_in.keys, "key", lambda issuer, kid: jwt.PyJWK(_jwk(PUBLISHED, "k1"), algorithm="RS256"))
    who = provider_sign_in.read_statement(_statement(iss="https://idp.example/"), "https://idp.example", AUDIENCE)
    assert who == provider_sign_in.Person("https://idp.example/", "person-1")
    with pytest.raises(provider_sign_in.Refused):
        provider_sign_in.read_statement(_statement(iss=f"{ISSUER}/"), ISSUER, AUDIENCE)


@pytest.mark.parametrize("issuer, audience", [("", ""), ("http://idp.example", AUDIENCE), (ISSUER, ""), ("https://someone@idp.example", AUDIENCE)])
def test_it_is_off_until_it_is_configured_right(provider, ann, monkeypatch, issuer, audience):
    monkeypatch.setenv("ATHENA_OIDC_ISSUER", issuer)
    monkeypatch.setenv("ATHENA_OIDC_CLIENT_ID", audience)
    answer = _send(_statement())
    assert answer.status_code == 404 and answer.data["code"] == "provider_sign_in_off"
    assert provider.read == []


def test_the_statement_and_the_tokens_are_in_no_log_and_never_go_to_the_gateway(provider, ann, caplog):
    caplog.set_level(logging.DEBUG)
    good, bad = _statement(), _statement(OTHER)
    answer = _send(good)
    _send(bad)
    said = "\n".join(record.getMessage() for record in caplog.records)
    for secret in (good, bad, answer.data["access"], answer.data["refresh"]):
        assert secret not in said and secret.split(".")[2] not in said
    assert any("signed nobody in" in record.getMessage() for record in caplog.records)
    assert URL.startswith(middleware.SENSITIVE_PATHS)


def test_a_sign_in_is_no_stop_and_the_service_token_opens_nothing_here():
    from safety import degraded, service_token

    assert "accounts:provider-sign-in" in stops.NOT_STOPS and "accounts:provider-sign-in" not in stops.STOP_ROUTES
    assert "accounts:provider-sign-in" in degraded.ROUTES
    assert "accounts:provider-sign-in" not in service_token.SERVICE_ROUTES


def test_the_record_of_it_names_the_person_as_the_provider_does_and_the_account_as_this_backend_does():
    from datetime import datetime, timedelta, timezone

    from assurance import identity_emitter, identity_evidence

    now = datetime.now(timezone.utc)
    document = identity_emitter.authentication_document(
        "11111111-1111-4111-8111-111111111111", "ann", "sha256:" + "0" * 64, now, now + timedelta(hours=1), now,
        provider_sign_in.Person(ISSUER, "person-1"),
    )
    assert document["person"] == f"oidc:{ISSUER}#person-1"
    assert document["principal"] == "athena-backend:ann"
    assert document["identity_provider"] == {"issuer": ISSUER, "protocol": "oidc"}
    identity_evidence.validate_authentication(document)


def test_an_administrator_links_one_person_to_one_account_and_ends_it(provider, ann, settings):
    def run(*args, **options):
        out = StringIO()
        call_command("provider_identity", *args, stdout=out, **options)
        return out.getvalue()

    ben = User.objects.create_user(username="ben", password="x", role="viewer")
    assert f"ann: person-1 at {ISSUER}" in run("list")
    # One person is one account, and one account one person.
    with pytest.raises(CommandError, match="linked already"):
        run("link", username="ben", issuer=ISSUER, subject="person-1")
    with pytest.raises(CommandError, match="linked already"):
        run("link", username="ann", issuer=ISSUER, subject="person-2")
    settings.FAILSAFE_SERVICE_USER = "ben"
    with pytest.raises(CommandError, match="nobody's to sign in to"):
        run("link", username="ben", issuer=ISSUER, subject="person-2")
    settings.FAILSAFE_SERVICE_USER = None
    run("link", username="ben", issuer=ISSUER, subject="person-2", remove_password=True)
    ben.refresh_from_db()
    assert not ben.has_usable_password()
    pair = _send(_statement()).data
    run("unlink", username="ann")
    assert not ProviderIdentity.objects.filter(account_username="ann").exists()
    assert APIClient().post("/api/token/refresh/", {"refresh": pair["refresh"]}, format="json").status_code == 401
    assert _send(_statement()).data["code"] == "no_account"
    with pytest.raises(CommandError, match="no person is linked"):
        run("unlink", username="ann")
    assert RefreshToken.for_user(ben)
