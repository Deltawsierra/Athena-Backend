"""The setting up of a SAML provider (safety.saml_sign_in), and what stays when it is wrong or away.

Off until five things are set; described to the provider at an address; its certificate changed
while people sign in; and nothing of it before a stop, or before a sign-in with a password.
"""

from __future__ import annotations

import builtins
import logging
import sys

import pytest
from django.contrib.auth import get_user_model
from lxml import etree
from rest_framework.test import APIClient

from audit import middleware, unanswered
from safety import degraded, outbound, saml_sign_in, service_token, stops
from tests.test_a_saml_statement_signs_in_whoever_it_names_and_nobody_else import (  # noqa: F401 - ann and provider are fixtures
    CALLBACK,
    ENTITY_ID,
    ISSUER,
    OTHER,
    PINNED,
    SAML,
    SAMLP,
    SIGN_IN,
    SIGN_IN_URL,
    START,
    ann,
    around,
    assertion,
    make_key,
    plain,
    provider,
    send,
    sent,
    signed,
    start,
)

pytestmark = pytest.mark.django_db
METADATA = "/api/accounts/saml/metadata/"
OLD, WEAK_FILE = make_key(days=-1), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


def test_the_request_names_this_service_and_the_answer_s_address_and_asks_for_a_lasting_name(provider):  # noqa: F811
    begun = APIClient().post(START, {}, format="json")
    assert begun.data["url"].startswith(f"{SIGN_IN_URL}&SAMLRequest=") and begun["Cache-Control"] == "no-store"
    assert "RelayState" not in begun.data["url"]
    _, request = start()
    assert request.tag == f"{{{SAMLP}}}AuthnRequest" and request.get("Destination") == SIGN_IN_URL
    assert request.get("AssertionConsumerServiceURL") == CALLBACK and request.findtext(f"{{{SAML}}}Issuer") == ENTITY_ID
    assert request.find(f"{{{SAMLP}}}NameIDPolicy").get("Format") == saml_sign_in.PERSISTENT
    assert request.get("ID") != start()[1].get("ID")


def test_this_service_is_described_at_an_address_before_the_provider_is_known(monkeypatch):
    assert APIClient().get(METADATA).status_code == 404
    monkeypatch.setenv("ATHENA_SAML_ENTITY_ID", ENTITY_ID)
    monkeypatch.setenv("ATHENA_SAML_CALLBACK_URL", CALLBACK)
    answer = APIClient().get(METADATA)
    assert answer.status_code == 200 and answer["Content-Type"] == "application/samlmetadata+xml"
    described = etree.fromstring(answer.content)
    assert described.get("entityID") == ENTITY_ID
    where = described.find(f".//{{{saml_sign_in.METADATA}}}AssertionConsumerService")
    assert where.get("Location") == CALLBACK and where.get("Binding") == saml_sign_in.POST_BINDING
    assert APIClient().post(START, {}, format="json").status_code == 404


def test_the_providers_certificate_changes_while_people_sign_in(provider, ann, caplog):  # noqa: F811
    def by(key):
        return sent(lambda request: around(request, signed(assertion(request), by=key))).status_code

    assert (by(PINNED), by(OTHER)) == (200, 401)
    provider.write_text(PINNED[1] + OTHER[1])
    assert (by(PINNED), by(OTHER)) == (200, 200)
    provider.write_text(OTHER[1])
    assert (by(PINNED), by(OTHER)) == (401, 200)
    # One that has expired vouches for nobody, and the log says that it is that.
    provider.write_text(OLD[1])
    assert by(OLD) == 401 and "has expired" in caplog.text


WRONG = {
    "no issuer": {"ISSUER": ""},
    "an issuer that ends a name in a record": {"ISSUER": f"{ISSUER}#x"},
    "a sign-in address without https": {"SIGN_IN_URL": "http://idp.example/saml"},
    "a callback that is no address": {"CALLBACK_URL": "console"},
    "no name of its own": {"ENTITY_ID": ""},
    "no file": {"CERTIFICATE_FILE": "/nowhere/provider.pem"},
}


@pytest.mark.parametrize("what", [*WRONG, "nothing set", "a file that is no certificate", "three certificates", "an empty file"])
def test_it_is_off_until_it_is_set_up_right_and_a_password_signs_in_all_the_same(provider, monkeypatch, caplog, what):  # noqa: F811
    for name, value in WRONG.get(what, {}).items():
        monkeypatch.setenv(f"ATHENA_SAML_{name}", value)
    if what == "nothing set":
        for name in ("ISSUER", "SIGN_IN_URL", "CERTIFICATE_FILE", "ENTITY_ID", "CALLBACK_URL"):
            monkeypatch.delenv(f"ATHENA_SAML_{name}")
    provider.write_text({"a file that is no certificate": WEAK_FILE, "three certificates": PINNED[1] * 3, "an empty file": ""}.get(what, PINNED[1]))
    for path, body in ((START, {}), (SIGN_IN, {"saml_response": "x", "attempt": "x"})):
        answer = APIClient().post(path, body, format="json")
        assert answer.status_code == 404 and answer.data["code"] == "provider_sign_in_off"
    # Nothing set is no mistake, and is not said as one.
    assert ("by a SAML statement is off" in caplog.text) == (what != "nothing set")
    get_user_model().objects.create_user(username="cleo", password="a-long-pass-phrase", role="analyst")  # pragma: allowlist secret
    assert APIClient().post("/api/token/", {"username": "cleo", "password": "a-long-pass-phrase"}, format="json").status_code == 200  # pragma: allowlist secret


def test_without_the_libraries_this_way_in_is_off_and_the_rest_runs(ann, monkeypatch, caplog):  # noqa: F811
    attempt, request = start()
    message = plain(request.get("ID"))
    real = builtins.__import__

    def without(name, *args, **kwargs):
        if name.split(".")[0] in ("lxml", "signxml"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without)
    answer = send(attempt, message)
    monkeypatch.undo()
    assert answer.status_code == 404 and "needs signxml and lxml" in caplog.text


def test_the_service_starts_without_loading_them():
    """In a process of its own: this one has them loaded already."""
    import subprocess

    code = ("import django, sys; django.setup(); from django.urls import reverse; reverse('accounts:saml-start'); "
            "print(sorted({'lxml', 'signxml'} & set(sys.modules)))")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, check=True)
    assert done.stdout.strip().splitlines()[-1] == "[]"


def test_no_stop_waits_for_it_and_the_provider_is_never_asked(ann, monkeypatch, caplog):  # noqa: F811
    monkeypatch.setattr(outbound, "get", lambda *a, **k: pytest.fail("the provider was asked"))
    caplog.set_level(logging.DEBUG)
    answer = sent(plain)
    assert answer.status_code == 200
    said = "\n".join(record.getMessage() for record in caplog.records)
    assert "person-1" not in said and answer.data["access"] not in said and answer.data["refresh"] not in said
    # A person reaches a stop through both, so the gateway lets both by, and neither is one.
    for name in ("accounts:saml-start", "accounts:saml-sign-in"):
        assert name in stops.WAYS_TO_A_STOP and name in stops.NOT_STOPS and name in degraded.ROUTES and name in unanswered.NEVER_WAITS
        assert name not in stops.STOP_ROUTES and name not in service_token.SERVICE_ROUTES
    assert START.startswith(middleware.SENSITIVE_PATHS) and SIGN_IN.startswith(middleware.SENSITIVE_PATHS)
