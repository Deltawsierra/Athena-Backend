"""What this service itself decides about a token: that it is spent and revoked by its id, and that
one shared key and one algorithm check every one."""

from __future__ import annotations

import base64
import json
import string

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient
from rest_framework_simplejwt.state import token_backend
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

pytestmark = pytest.mark.django_db
READ, REFRESH, SIGN_OUT = "/api/failsafe/audit/", "/api/token/refresh/", "/api/token/revoke/"


@pytest.fixture
def person():
    return get_user_model().objects.create_user(
        username="token-reader", password="pw", role="admin"  # pragma: allowlist secret
    )


@pytest.mark.parametrize("taken", [REFRESH, SIGN_OUT], ids=["spent", "signed out"])
def test_a_token_that_is_spent_or_revoked_is_so_in_every_spelling(person, taken):
    """One token can be written in more than one way: padded, or with the bits of its last
    character that no byte uses turned over. It is known by its id, so each is the same token."""
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    refresh = str(RefreshToken.for_user(person))
    assert APIClient().post(taken, {"refresh": refresh}, format="json").status_code in (200, 204, 205)
    for again in (refresh, f"{refresh}=", refresh[:-1] + alphabet[alphabet.index(refresh[-1]) ^ 1]):
        assert APIClient().post(REFRESH, {"refresh": again}, format="json").status_code == 401, again[-6:]


def test_one_shared_key_and_one_algorithm_check_every_token(person):
    """No key set is fetched, no key is made from a JWK, and no second kind of key stands beside
    the one there is."""
    assert token_backend.algorithm in ("HS256", "HS384", "HS512")
    assert token_backend.jwks_client is None
    assert type(token_backend.signing_key) in (str, bytes) and len(token_backend.signing_key) >= 32
    assert not token_backend.verifying_key
    access = str(AccessToken.for_user(person))
    assert APIClient(HTTP_AUTHORIZATION=f"Bearer {access}").get(READ).status_code == 200
    for algorithm in ("none", "RS256", "ES256", "HS384" if token_backend.algorithm != "HS384" else "HS256"):
        header = base64.urlsafe_b64encode(json.dumps({"alg": algorithm, "typ": "JWT"}).encode()).rstrip(b"=").decode()
        assert APIClient(HTTP_AUTHORIZATION=f"Bearer {header}.{access.split('.', 1)[1]}").get(READ).status_code == 401
