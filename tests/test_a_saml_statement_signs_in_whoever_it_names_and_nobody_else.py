"""Signing in by a SAML provider's statement (safety.saml_sign_in).

Statements are made and signed here, by keys made here, as a provider makes them, and sent
the way the console sends them. What a forged, borrowed, old, second-hand or rearranged one
comes to is pinned one by one, each beside the same statement left alone, which signs in.
"""

from __future__ import annotations

import base64
import logging
import re
import secrets
import time
import zlib
from datetime import datetime, timedelta, timezone
from io import StringIO
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from django.contrib.auth import get_user_model
from django.core.management import call_command
from lxml import etree
from rest_framework.test import APIClient
from signxml import CanonicalizationMethod, XMLSigner, methods

from safety import saml_sign_in
from safety.models import UsedStatement
from safety.provider_sign_in import Person, Refused

pytestmark = pytest.mark.django_db
User = get_user_model()

ISSUER = "https://sts.example/one/"
SIGN_IN_URL = "https://idp.example/saml?app=7"
ENTITY_ID = "https://console.example/saml"
CALLBACK = "https://console.example/api/auth/saml/callback"
SAML, SAMLP, DS = saml_sign_in.SAML, saml_sign_in.SAMLP, saml_sign_in.DS
START, SIGN_IN = "/api/accounts/saml/start/", "/api/accounts/saml/sign-in/"


def make_key(kind="rsa", days=1):
    """A key and a certificate of it that ends in ``days`` days."""
    key = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name, now = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp")]), datetime.now(timezone.utc)
    made = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
    made = made.not_valid_before(now - timedelta(days=9)).not_valid_after(now + timedelta(days=days))
    return key, made.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


PINNED, OTHER = make_key(), make_key()


class OldSigner(XMLSigner):
    """SignXML signs nothing with SHA-1 unless it is made to."""

    def check_deprecated_methods(self):
        """Let it."""


def signed(element, by=PINNED, algorithm="rsa-sha256", digest="sha256", signer=XMLSigner):
    make = signer(method=methods.enveloped, signature_algorithm=algorithm, digest_algorithm=digest,
                  c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0)
    return make.sign(element, key=by[0], cert=by[1], reference_uri=f"#{element.get('ID')}", id_attribute="ID")


def at(seconds=0):
    return datetime.fromtimestamp(time.time() + seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def assertion(request, **over):
    """An assertion as a provider writes one. What ``over`` names is written otherwise."""
    said = {
        "id": f"_{secrets.token_hex(8)}", "issuer": ISSUER, "name": "person-1", "format": f' Format="{saml_sign_in.PERSISTENT}"', "request": request,
        "recipient": CALLBACK, "confirmed": at(300), "issued": at(), "before": at(-1), "after": at(3600), "extra": "",
        "audience": f"<saml:AudienceRestriction><saml:Audience>{ENTITY_ID}</saml:Audience></saml:AudienceRestriction>",
        "method": saml_sign_in.BEARER, "signed_in": f'<saml:AuthnStatement AuthnInstant="{at(-5)}"/>', **over}
    return etree.fromstring("""<saml:Assertion xmlns:saml="{ns}" ID="{id}" Version="2.0" IssueInstant="{issued}"><saml:Issuer>{issuer}</saml:Issuer>
      <saml:Subject><saml:NameID{format}>{name}</saml:NameID><saml:SubjectConfirmation Method="{method}"><saml:SubjectConfirmationData
        InResponseTo="{request}" Recipient="{recipient}" NotOnOrAfter="{confirmed}"/></saml:SubjectConfirmation></saml:Subject>
      <saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}">{audience}{extra}</saml:Conditions>{signed_in}<saml:AttributeStatement>
        <saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>""".format(ns=SAML, **said))


def around(request, *inside, status=saml_sign_in.SUCCESS, destination=CALLBACK):
    answers = "" if request is None else f' InResponseTo="{request}"'
    root = etree.fromstring(
        f'<samlp:Response xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="_{secrets.token_hex(8)}" Version="2.0" IssueInstant="{at()}" '
        f'Destination="{destination}"{answers}><saml:Issuer>{ISSUER}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status></samlp:Response>')
    root.extend(inside)
    return root


@pytest.fixture
def provider(monkeypatch, tmp_path):
    """The five settings, and the file of certificates, which a test may write anew."""
    file = tmp_path / "provider.pem"
    file.write_text(PINNED[1])
    for name, value in (("ISSUER", ISSUER), ("SIGN_IN_URL", SIGN_IN_URL), ("CERTIFICATE_FILE", str(file)), ("ENTITY_ID", ENTITY_ID), ("CALLBACK_URL", CALLBACK)):
        monkeypatch.setenv(f"ATHENA_SAML_{name}", value)
    return file


def link(username, subject, role="analyst"):
    account = User.objects.create_user(username=username, password=None, role=role)
    call_command("provider_identity", "link", username=username, issuer=ISSUER, subject=subject, saml=True, by="the test", stdout=StringIO())
    return account


@pytest.fixture
def ann(provider):
    return link("ann", "person-1")


def start(path="/runs"):
    """Begin a sign-in: the attempt the browser keeps, and the id of the request the provider is sent."""
    begun = APIClient().post(START, {"next": path}, format="json")
    assert begun.status_code == 200, begun.data
    packed = parse_qs(urlsplit(begun.data["url"]).query)["SAMLRequest"][0]
    return begun.data["attempt"], etree.fromstring(zlib.decompress(base64.b64decode(packed), -15))


def send(attempt, message, **more):
    raw = message if isinstance(message, bytes) else etree.tostring(message)
    return APIClient().post(SIGN_IN, {"saml_response": base64.b64encode(raw).decode(), "attempt": attempt, **more}, format="json")


def sent(make):
    """Begin a sign-in and send what ``make`` answers it with."""
    attempt, request = start()
    return send(attempt, make(request.get("ID")))


def plain(request, **over):
    return around(request, signed(assertion(request, **over)))


# --- What signs in ---------------------------------------------------------------

EC = make_key("ec")
TAKEN = {
    "the assertion signed": plain,
    "the response signed": lambda r: signed(around(r, assertion(r))),
    "both signed": lambda r: signed(plain(r)),
    "another strong algorithm": lambda r: around(r, signed(assertion(r), algorithm="sha256-rsa-MGF1", digest="sha512")),
    "no format named": lambda r: plain(r, format=""),
    "by a curve": lambda r: around(r, signed(assertion(r), by=EC, algorithm="ecdsa-sha256")),
}


@pytest.mark.parametrize("what", TAKEN)
def test_it_signs_in_the_account_the_person_is_linked_to_with_that_accounts_role(provider, ann, what):
    provider.write_text(PINNED[1] + EC[1])
    answer = sent(TAKEN[what])
    assert answer.status_code == 200, answer.data
    assert answer.data["username"] == "ann" and answer.data["next"] == "/runs"
    assert answer.data["person"] == {"issuer": ISSUER, "subject": "person-1", "protocol": "saml"}
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {answer.data['access']}")
    # The statement says "admin". The account says otherwise.
    assert client.get("/api/accounts/users/me/").data["role"] == "analyst"
    # Signing out ends it here, as it does a password's.
    assert client.post("/api/token/revoke/", {"refresh": answer.data["refresh"]}, format="json").status_code < 300
    assert APIClient().post("/api/token/refresh/", {"refresh": answer.data["refresh"]}, format="json").status_code == 401


# --- What does not, and the rule the log names ------------------------------------


def beside(request, first):
    """A forged assertion beside the signed one."""
    forged, true = assertion(request, name="person-2"), signed(assertion(request))
    return around(request, *((forged, true) if first else (true, forged)))


def wrapped(request):
    """The signed assertion moved inside a forged one's signature, where it still verifies."""
    true, forged = signed(assertion(request)), assertion(request, name="person-2")
    signature = etree.fromstring(etree.tostring(true.find(f"{{{DS}}}Signature")))
    etree.SubElement(signature, f"{{{DS}}}Object").append(true)
    forged.append(signature)
    return around(request, forged)


def by_a_shared_secret(request):
    """HMAC with the pinned certificate's own text as the secret: what an algorithm taken from the message would accept."""
    make = XMLSigner(method=methods.enveloped, signature_algorithm="hmac-sha256", digest_algorithm="sha256")
    one = assertion(request)
    return around(request, make.sign(one, key=PINNED[1].encode(), reference_uri=f"#{one.get('ID')}", id_attribute="ID"))


def borrowed(request):
    """A forged assertion with the signature of a true one in it, and the true one gone."""
    true, forged = signed(assertion(request)), assertion(request, name="person-2")
    forged.set("ID", true.get("ID"))
    forged.append(true.find(f"{{{DS}}}Signature"))
    return around(request, forged)


def pointed_elsewhere(request):
    """A forged assertion with a signature that holds, over something else the provider signed."""
    whole, forged = around(request), assertion(request, name="person-2")
    other = signed(etree.fromstring(f'<saml:Advice xmlns:saml="{SAML}" ID="_harmless"/>'))
    forged.append(other.find(f"{{{DS}}}Signature"))
    etree.SubElement(whole, f"{{{SAMLP}}}Extensions").append(other)
    whole.append(forged)
    return whole


def changed(request):
    whole = plain(request)
    whole.find(f".//{{{SAML}}}NameID").text = "person-2"
    return whole


def encrypted(request):
    whole = around(request)
    etree.SubElement(etree.SubElement(whole, f"{{{SAML}}}EncryptedAssertion"), f"{{{saml_sign_in.XENC}}}EncryptedData")
    return whole


def deep(request):
    whole = plain(request)
    inner = whole.find(f"{{{SAMLP}}}Status")
    for _ in range(saml_sign_in.DEPTH_LIMIT):
        inner = etree.SubElement(inner, f"{{{SAMLP}}}StatusDetail")
    return whole


def typed(request, declaration, encoding="utf-8"):
    text = etree.tostring(plain(request)).decode()
    return f'<?xml version="1.0" encoding="{encoding}"?>{declaration}{text}'.encode(encoding)


AUDIENCES = "<saml:AudienceRestriction>{}</saml:AudienceRestriction>".format
AUDIENCE = "<saml:Audience>{}</saml:Audience>".format
NOT_TAKEN = {
    # The signature.
    "no signature": (lambda r: around(r, assertion(r)), "not signed"),
    "another key, whose certificate comes along": (lambda r: around(r, signed(assertion(r), by=OTHER)), "does not hold by a certificate configured"),
    "changed after it was signed": (changed, "InvalidDigest"),
    "SHA-1": (lambda r: around(r, signed(assertion(r), algorithm="rsa-sha1", signer=OldSigner)), "in a way that is not taken"),
    "a SHA-1 digest": (lambda r: around(r, signed(assertion(r), digest="sha1", signer=OldSigner)), "in a way that is not taken"),
    "the certificate as a shared secret": (by_a_shared_secret, "in a way that is not taken"),
    # The element.
    "a forged assertion before the signed one": (lambda r: beside(r, True), "more than one assertion"),
    "a forged assertion after the signed one": (lambda r: beside(r, False), "more than one assertion"),
    "the signed one wrapped in a forged one": (wrapped, "more than one assertion"),
    "the signature of another one": (borrowed, "InvalidDigest"),
    "a signature that holds over something else": (pointed_elsewhere, "covers something else"),
    "a true response around a changed signed assertion": (lambda r: signed(changed(r)), "InvalidDigest"),
    "encrypted": (encrypted, "turn assertion encryption off"),
    # How it is read.
    "a document type": (lambda r: typed(r, '<!DOCTYPE x [<!ENTITY e "person-2">]>'), "document type"),
    "another encoding": (lambda r: typed(r, "<!DOCTYPE x>", "utf-16"), "not a SAML response"),
    "too deep": (deep, "larger or deeper"),
    "not XML": (lambda r: b"<samlp:Response", "not XML"),
    # Whom it is from, and for.
    "another issuer": (lambda r: plain(r, issuer="https://sts.example/two/"), "another issuer"),
    "another audience": (lambda r: plain(r, audience=AUDIENCES(AUDIENCE("https://other.example"))), "another audience"),
    "an audience beside this one": (lambda r: plain(r, audience=AUDIENCES(AUDIENCE(ENTITY_ID) + AUDIENCE("https://other.example"))), "another audience"),
    "no audience": (lambda r: plain(r, audience=""), "another audience"),
    "another recipient": (lambda r: plain(r, recipient=f"{CALLBACK}/x"), "another recipient"),
    "another destination": (lambda r: around(r, signed(assertion(r)), destination="https://other.example/"), "another destination"),
    "a condition nobody here knows": (lambda r: plain(r, extra="<saml:Condition/>"), "does not know"),
    "no bearer": (lambda r: plain(r, method="urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"), "confirms the person"),
    "nobody signed in": (lambda r: plain(r, signed_in=""), "anybody signed in"),
    "the provider says no": (lambda r: around(r, status="urn:oasis:names:tc:SAML:2.0:status:Responder"), "did not succeed"),
    # The request.
    "the provider began it": (lambda r: around(None, signed(assertion(""))), "began it by itself"),
    "another request": (lambda r: plain("_another"), "does not answer this browser's request"),
    "another request under this one's response": (lambda r: around(r, signed(assertion("_another"))), "does not answer this browser's request"),
    # The times.
    "expired": (lambda r: plain(r, before=at(-90), after=at(-40)), "expired"),
    "its confirmation expired": (lambda r: plain(r, confirmed=at(-40)), "expired"),
    "not yet": (lambda r: plain(r, before=at(60)), "does not hold yet"),
    "issued too long ago": (lambda r: plain(r, issued=at(-400)), "too long ago"),
    "issued in time to come": (lambda r: plain(r, issued=at(60)), "too long ago, or not yet"),
    # The name.
    "an email address": (lambda r: plain(r, format=' Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"'), "not a persistent one"),
    "a name for once": (lambda r: plain(r, format=' Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"'), "not a persistent one"),
    "an address with no format": (lambda r: plain(r, format="", name="ann@example.test"), "not a persistent one"),
    "a name of another provider's": (lambda r: plain(r, format=f' Format="{saml_sign_in.PERSISTENT}" NameQualifier="https://other.example"'), "another provider or service"),
    "white space at the end of the name": (lambda r: plain(r, name="person-1 "), "not plain text"),
    "an element inside the name": (lambda r: plain(r, name="person-1<x/>2"), "not plain text"),
}


@pytest.mark.parametrize("what", NOT_TAKEN)
def test_a_statement_that_does_not_hold_signs_nobody_in_and_only_the_log_says_why(ann, caplog, what):
    link("ben", "person-2", "admin")
    make, rule = NOT_TAKEN[what]
    caplog.set_level(logging.DEBUG)
    answer = sent(make)
    assert answer.status_code == 401, (what, answer.data)
    assert answer.data == {"detail": "The identity provider's statement was not accepted.", "code": "not_accepted"}
    said = "\n".join(record.getMessage() for record in caplog.records)
    assert rule in said, said
    assert "person-1" not in said and "person-2" not in said


def test_a_comment_cuts_no_name_short(ann):
    """Signed as "person-10", with a comment put inside afterwards: it stays that name, and is nobody's here."""
    def commented(request):
        return etree.tostring(plain(request, name="person-10")).replace(b">person-10<", b">person-1<!-- -->0<")

    answer = sent(commented)
    assert answer.status_code == 403 and answer.data["person"]["subject"] == "person-10"


# --- Once, and by the browser that asked -------------------------------------------


def test_a_statement_is_taken_once_and_so_is_the_request_it_answers(ann, provider):
    attempt, request = start()
    first = plain(request.get("ID"))
    assert send(attempt, first).status_code == 200
    assert send(attempt, first).status_code == 401
    assert send(attempt, plain(request.get("ID"))).status_code == 401, "a second statement for one request"
    # Two workers that both read it before either took it: the database lets one of them have it.
    where = saml_sign_in.configured()
    attempt, request = start()
    raw = base64.b64encode(etree.tostring(plain(request.get("ID"), id="_same"))).decode()
    assert saml_sign_in.read_response(raw, request.get("ID"), where) == saml_sign_in.read_response(raw, request.get("ID"), where)
    view = saml_sign_in.SamlSignInView()
    assert view.signed_in({"saml_response": raw, "attempt": attempt}, where)[0] == Person(ISSUER, "person-1", "saml")
    with pytest.raises(Refused, match="used before"):
        view.signed_in({"saml_response": raw, "attempt": attempt}, where)
    # The provider's own id is taken once too, whatever request it is brought for.
    attempt, request = start()
    assert send(attempt, plain(request.get("ID"), id="_same")).status_code == 401
    assert all(re.fullmatch("[0-9a-f]{64}", one.digest) for one in UsedStatement.objects.all())


def test_it_holds_only_beside_the_attempt_of_the_browser_that_asked(ann, monkeypatch):
    mine, request = start()
    theirs, _ = start()
    message = plain(request.get("ID"))
    for attempt in (theirs, "made-up", mine[:-2] + ("aa" if mine[-2:] != "aa" else "bb")):
        assert send(attempt, message).status_code == 401
    clock = time.time
    monkeypatch.setattr("django.core.signing.time.time", lambda: clock() + saml_sign_in.ATTEMPT_SECONDS + 2)
    assert send(mine, message).status_code == 401
    monkeypatch.undo()


def test_the_page_afterwards_is_the_consoles_own_whatever_comes_back(ann):
    attempt, request = start("/incidents?open=1")
    answer = send(attempt, plain(request.get("ID")), relay_state="https://evil.example/", RelayState="//evil.example")
    assert answer.data["next"] == "/incidents?open=1"
    for path in ("https://evil.example/", "//evil.example", "/\\evil.example", "/a\nb", "javascript:x", "runs", "", None, ["/x"]):
        assert saml_sign_in.page_of_the_console(path) == "/", path


# --- Who somebody is -------------------------------------------------------------


def test_a_person_nobody_linked_gets_nothing_and_the_other_kind_of_provider_links_nobody_here(ann):
    ben = User.objects.create_user(username="ben", email="ben@example.test", password=None, role="admin")
    call_command("provider_identity", "link", username="ben", issuer=ISSUER, subject="person-2", stdout=StringIO())
    answer = sent(lambda r: plain(r, name="person-2"))
    assert answer.status_code == 403 and answer.data["code"] == "no_account" and "access" not in answer.data
    # The console can show an administrator whom to link.
    assert answer.data["person"]["subject"] == "person-2"
    call_command("provider_identity", "unlink", username="ben", stdout=StringIO())
    call_command("provider_identity", "link", username="ben", issuer=ISSUER, subject="person-2", saml=True, stdout=StringIO())
    assert sent(lambda r: plain(r, name="person-2")).data["username"] == "ben"
    User.objects.filter(pk=ben.pk).update(is_active=False)
    assert sent(lambda r: plain(r, name="person-2")).status_code == 403


def test_the_record_of_it_says_saml():
    from assurance import identity_emitter, identity_evidence

    now = datetime.now(timezone.utc)
    document = identity_emitter.authentication_document(
        "11111111-1111-4111-8111-111111111111", "ann", "sha256:" + "0" * 64, now, now + timedelta(hours=1), now, Person(ISSUER, "person-1", "saml"))
    assert document["person"] == f"saml:{ISSUER}#person-1" and document["principal"] == "athena-backend:ann"
    assert document["identity_provider"] == {"issuer": ISSUER, "protocol": "saml"}
    identity_evidence.validate_authentication(document)
