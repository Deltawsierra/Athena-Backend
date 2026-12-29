"""Signing in by a SAML 2.0 provider's statement: the second kind of provider, beside the
OpenID Connect one (:mod:`safety.provider_sign_in`), under the same rules.

The console stands between the browser and this service and is believed in nothing:

1. ``POST /api/accounts/saml/start/`` gives it the address at the provider the browser goes
   to, and an ``attempt``, which it keeps for that browser alone (a cookie no script reads);
2. the provider sends the browser back to the console with its statement;
3. ``POST /api/accounts/saml/sign-in/`` takes the statement and that browser's attempt, and
   answers the token pair a password sign-in does.

``GET /api/accounts/saml/metadata/`` describes this service to the provider. Off until it is
configured (:func:`configured`).

WHO CHECKS THE SIGNATURE. SignXML, over lxml and cryptography: none of it is done here. It is
given the certificates the operator pinned (one, or two while the provider changes its own)
and never one that came in the message. What is read afterwards is what SignXML hands back as
signed, parsed again from the very bytes the signature covers, and nothing beside it.

WHAT IS TAKEN. One response with one assertion, and no second element of that name anywhere
in it. The assertion is signed, or the response around it is; where both are, both hold. Of
the assertion: its issuer, its audience (this service alone), its times, a bearer
confirmation for the console's address, and the request it answers. Of the response:
its destination, the same request, and that the provider calls the sign-in a success.

THE REQUEST. An ``attempt`` is the request's id and the page to go to afterwards, signed by
this service's own key and good for :data:`ATTEMPT_SECONDS`. So nothing is written when a
sign-in begins, every worker knows every request, and a statement holds only beside the
attempt of the browser that asked for it. The request and the assertion are each taken once,
by the database (:class:`safety.models.UsedStatement`).

THE PAGE AFTERWARDS travels in the attempt and never through the provider. What a provider
sends back as relay state is not read.

WHO SOMEBODY IS. The provider's name and the persistent name it has for the person, exactly
as written, which an administrator has linked to an account (``manage.py provider_identity
link --saml``). An email address, a user name and a name for one sign-in are refused. A name
is never trimmed, cut or folded into another one: with white space at its ends, or anything
but text in it, it is refused. No attribute of the statement is read, so none gives a role.

REFUSED: a sign-in the provider begins by itself; an encrypted assertion (this service holds
no key to open one); a document type; SHA-1; a certificate that has expired.

NOT DONE: this service does not sign its requests, and does not take part in single logout.
Signing out ends the session here, as it does for a password, and the provider's own stays.

SAFETY. A sign-in is no stop and no stop waits for one. This service never asks the provider
anything, so a provider that is away can hold nothing here. The two libraries are loaded when
a statement comes and not when the service starts: without them this way in is off, and the
rest, the stops among it, runs. The budget is the one of a password sign-in.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import secrets
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from django.core import signing
from django.http import HttpResponse
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework import serializers
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .provider_sign_in import FRESH_SECONDS, LEEWAY_SECONDS, NOT_ACCEPTED, OFF, Person, Refused, StatementSignInView, _address, use_once

logger = logging.getLogger(__name__)
# SignXML writes what it reads to its log at the level DEBUG. Of a statement that is who somebody is.
logging.getLogger("signxml").setLevel(logging.INFO)

ISSUER_ENV = "ATHENA_SAML_ISSUER"
SIGN_IN_URL_ENV = "ATHENA_SAML_SIGN_IN_URL"
CERTIFICATE_FILE_ENV = "ATHENA_SAML_CERTIFICATE_FILE"
ENTITY_ID_ENV = "ATHENA_SAML_ENTITY_ID"
CALLBACK_URL_ENV = "ATHENA_SAML_CALLBACK_URL"

#: How long somebody has to sign in at the provider.
ATTEMPT_SECONDS = 10 * 60
ATTEMPT_SALT = "athena.saml.attempt"
#: The longest response that is read, as it is sent (base64), and what may be in it.
RESPONSE_LIMIT = 128 * 1024
ELEMENTS_LIMIT = 5000
DEPTH_LIMIT = 32
NAME_LIMIT = 200
CERTIFICATES_LIMIT = 2
CERTIFICATE_FILE_LIMIT = 64 * 1024
RSA_BITS = 2048

SIGNED_BY = frozenset({"RSA_SHA256", "RSA_SHA384", "RSA_SHA512", "SHA256_RSA_MGF1", "SHA384_RSA_MGF1", "SHA512_RSA_MGF1",
                       "ECDSA_SHA256", "ECDSA_SHA384", "ECDSA_SHA512"})
DIGESTED_BY = frozenset({"SHA256", "SHA384", "SHA512"})

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
METADATA = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
XENC = "http://www.w3.org/2001/04/xmlenc#"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
#: The conditions whose meaning is known here. An assertion with another one does not hold (SAML Core 2.5.1.1).
CONDITIONS = frozenset(f"{{{SAML}}}{name}" for name in ("AudienceRestriction", "OneTimeUse", "ProxyRestriction"))

for _prefix, _space in (("samlp", SAMLP), ("saml", SAML), ("md", METADATA)):
    ElementTree.register_namespace(_prefix, _space)

_INSTANT = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?Z", re.ASCII)
_ID = re.compile(r"[A-Za-z_][\w.\-]{0,199}", re.ASCII)
_XML_SPACE = " \t\r\n"


# --- What the operator set up ---------------------------------------------------


@dataclass(frozen=True)
class Own:
    """This service, as the provider knows it."""

    entity_id: str
    callback: str


@dataclass(frozen=True)
class Provider:
    """The provider people come from, and what it knows this service as."""

    issuer: str
    sign_in_url: str
    certificates: tuple[x509.Certificate, ...]
    own: Own


def _name(value: str) -> bool:
    """Whether ``value`` can be the name of a provider or of a service: a record ends it with ``#``."""
    return 0 < len(value) <= NAME_LIMIT and value.isprintable() and not re.search(r"[#\s]", value)


def _own() -> Own | str | None:
    """This service's own two, None while neither is set, or why they cannot be used."""
    entity_id = (os.environ.get("ATHENA_SAML_ENTITY_ID") or "").strip()
    callback = (os.environ.get("ATHENA_SAML_CALLBACK_URL") or "").strip()
    if not entity_id and not callback:
        return None
    if not _name(entity_id):
        return f"{ENTITY_ID_ENV} must be the name this service has at the provider"
    if not _address(callback):
        return f"{CALLBACK_URL_ENV} must be the console's https address for what the provider sends"
    return Own(entity_id, callback)


def _certificates(location: str) -> tuple[x509.Certificate, ...] | str:
    """The certificates in the file at ``location``, or why they cannot be used. Read at every
    sign-in, so that one is added or taken away while the service runs."""
    try:
        with Path(location).open("rb") as file:
            found = x509.load_pem_x509_certificates(file.read(CERTIFICATE_FILE_LIMIT))
        public = [one.public_key() for one in found]
    except (OSError, ValueError, TypeError) as exc:
        return f"the certificates {CERTIFICATE_FILE_ENV} names could not be read ({type(exc).__name__})"
    if not 1 <= len(found) <= CERTIFICATES_LIMIT:
        return f"{CERTIFICATE_FILE_ENV} names a file with {len(found)} certificates: it holds one, or two while the provider changes its own"
    if not all((isinstance(key, rsa.RSAPublicKey) and key.key_size >= RSA_BITS)
               or (isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= 256) for key in public):
        return f"a certificate {CERTIFICATE_FILE_ENV} names has a key that is too weak, or of a kind that is not taken"
    return tuple(found)


def _provider() -> Provider | str | None:
    issuer = (os.environ.get("ATHENA_SAML_ISSUER") or "").strip()
    sign_in_url = (os.environ.get("ATHENA_SAML_SIGN_IN_URL") or "").strip()
    location = (os.environ.get("ATHENA_SAML_CERTIFICATE_FILE") or "").strip()
    if not issuer and not sign_in_url and not location:
        return None
    own = _own()
    if not isinstance(own, Own):
        return own or f"{ENTITY_ID_ENV} and {CALLBACK_URL_ENV} are not set"
    if not _name(issuer):
        return f"{ISSUER_ENV} must be the provider's own name for itself (its entity id)"
    if not _address(sign_in_url):
        return f"{SIGN_IN_URL_ENV} must be the provider's https address for signing in"
    if not location:
        return f"{CERTIFICATE_FILE_ENV} is not set"
    certificates = _certificates(location)
    return certificates if isinstance(certificates, str) else Provider(issuer, sign_in_url, certificates, own)


def _or_off(read):
    """``read``, or None and a line in the log where it is why this cannot be used."""
    if isinstance(read, str):
        logger.error("signing in by a SAML statement is off: %s", read)
        return None
    return read


def configured() -> Provider | None:
    """The provider, or None while signing in this way is off."""
    return _or_off(_provider())


# --- The request ----------------------------------------------------------------


def _instant_text(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def page_of_the_console(path: object) -> str:
    """``path`` if it is a path of the console and nothing else, or its first page."""
    if (isinstance(path, str) and len(path) <= 500 and path.startswith("/") and path.isprintable() and " " not in path
            and url_has_allowed_host_and_scheme(path, allowed_hosts=None)):
        return path
    return "/"


def begin(provider: Provider, path: object = "/") -> tuple[str, str]:
    """Where the browser goes to sign in, and the attempt the console keeps for it."""
    request_id = f"_{secrets.token_hex(20)}"
    request = ElementTree.Element(f"{{{SAMLP}}}AuthnRequest", {
        "ID": request_id, "Version": "2.0", "IssueInstant": _instant_text(time.time()), "Destination": provider.sign_in_url,
        "AssertionConsumerServiceURL": provider.own.callback, "ProtocolBinding": POST_BINDING,
    })
    ElementTree.SubElement(request, f"{{{SAML}}}Issuer").text = provider.own.entity_id
    ElementTree.SubElement(request, f"{{{SAMLP}}}NameIDPolicy", {"Format": PERSISTENT, "AllowCreate": "true"})
    packer = zlib.compressobj(wbits=-15)
    packed = packer.compress(ElementTree.tostring(request, encoding="utf-8")) + packer.flush()
    query = urlencode({"SAMLRequest": base64.b64encode(packed).decode("ascii")})
    url = f"{provider.sign_in_url}{'&' if urlsplit(provider.sign_in_url).query else '?'}{query}"
    return url, signing.dumps([request_id, page_of_the_console(path)], salt=ATTEMPT_SALT)


def _attempt(attempt: str) -> tuple[str, str]:
    """The request ``attempt`` stands for, and the page to go to afterwards."""
    try:
        request_id, path = signing.loads(attempt, salt=ATTEMPT_SALT, max_age=ATTEMPT_SECONDS)
    except signing.SignatureExpired:
        raise Refused(NOT_ACCEPTED, "the sign-in was begun too long ago") from None
    except (signing.BadSignature, ValueError, TypeError):
        raise Refused(NOT_ACCEPTED, "the browser holds no sign-in this service began") from None
    return request_id, path


# --- The statement --------------------------------------------------------------


def _parser():
    from lxml import etree

    # The encoding is said here, so that a message cannot name another one and be read differently.
    return etree.XMLParser(encoding="utf-8", resolve_entities=False, load_dtd=False, dtd_validation=False, no_network=True, huge_tree=False)


def _parsed(response: str) -> tuple[bytes, object]:
    """The bytes of ``response`` and what they say, within bounds; nothing of it is believed yet."""
    from lxml import etree

    try:
        raw = base64.b64decode("".join(response.split()), validate=True)
        text = raw.decode("utf-8")
    except ValueError:
        raise Refused(NOT_ACCEPTED, "it is not a SAML response") from None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Refused(NOT_ACCEPTED, "it carries a document type, which is not read")
    try:
        root = etree.fromstring(raw, parser=_parser())
    except (etree.LxmlError, ValueError):
        raise Refused(NOT_ACCEPTED, "it is not XML that is read here") from None
    stack, seen = [(root, 1)], 0
    while stack:
        element, depth = stack.pop()
        seen += 1
        if seen > ELEMENTS_LIMIT or depth > DEPTH_LIMIT:
            raise Refused(NOT_ACCEPTED, "it is larger or deeper than is read")
        stack.extend((child, depth + 1) for child in element)
    if root.tag != f"{{{SAMLP}}}Response":
        raise Refused(NOT_ACCEPTED, "it is not a SAML response")
    return raw, root


def _only(parent, tag: str, what: str):
    """The one child of ``parent`` named ``tag``."""
    found = parent.findall(tag)
    if len(found) != 1:
        raise Refused(NOT_ACCEPTED, f"it has {'no' if not found else 'more than one'} {what}")
    return found[0]


def _text(element) -> str:
    return "" if len(element) else (element.text or "")


def _signature_of(element):
    found = element.findall(f"{{{DS}}}Signature")
    if len(found) > 1:
        raise Refused(NOT_ACCEPTED, "it has more than one signature in one place")
    return found[0] if found else None


def _taken_algorithms(signature) -> None:
    """Refuse one that is not taken, in words of its own. SignXML is told the same list."""
    from signxml import DigestAlgorithm, SignatureMethod

    for tag, taken in (("SignatureMethod", {SignatureMethod[name].value for name in SIGNED_BY}),
                       ("DigestMethod", {DigestAlgorithm[name].value for name in DIGESTED_BY})):
        if any(one.get("Algorithm") not in taken for one in signature.iter(f"{{{DS}}}{tag}")):
            raise Refused(NOT_ACCEPTED, "it is signed in a way that is not taken here")


def _held(raw: bytes, element, where: str, certificates):
    """``element`` as the signature at ``where`` covers it: SignXML's reading of the signed bytes,
    and never ``element`` itself."""
    from signxml import DigestAlgorithm, SignatureConfiguration, SignatureMethod, XMLVerifier

    config = SignatureConfiguration(
        location=where, expect_references=1, signature_methods=frozenset(SignatureMethod[name] for name in SIGNED_BY),
        digest_algorithms=frozenset(DigestAlgorithm[name] for name in DIGESTED_BY),
    )
    why = []
    for certificate in certificates:
        try:
            signed = XMLVerifier().verify(raw, x509_cert=certificate, parser=_parser(), id_attribute="ID", expect_config=config).signed_xml
        except Exception as exc:  # noqa: BLE001 - whatever it is, this certificate does not vouch for it. Its words may quote the statement
            why.append(type(exc).__name__)
            continue
        if signed is None or signed.tag != element.tag or not element.get("ID") or signed.get("ID") != element.get("ID"):
            raise Refused(NOT_ACCEPTED, "its signature covers something else than the element it is in")
        return signed
    if set(why) == {"InvalidCertificate"}:
        raise Refused(NOT_ACCEPTED, "every certificate configured for the provider has expired, or is not valid yet")
    raise Refused(NOT_ACCEPTED, f"its signature does not hold by a certificate configured for the provider ({', '.join(why)})")


def _signed_parts(raw: bytes, root, certificates):
    """The response as far as it can be believed, and the one assertion, as signed."""
    assertion_tag = f"{{{SAML}}}Assertion"
    if next(root.iter(f"{{{SAML}}}EncryptedAssertion", f"{{{SAML}}}EncryptedID", f"{{{XENC}}}EncryptedData"), None) is not None:
        raise Refused(NOT_ACCEPTED, "it is encrypted, and this service opens no encrypted statement: turn assertion encryption off for it at the provider")
    assertion = _only(root, assertion_tag, "assertion")
    if sum(1 for _ in root.iter(assertion_tag)) != 1:
        raise Refused(NOT_ACCEPTED, "it has more than one assertion")
    around, own = _signature_of(root), _signature_of(assertion)
    there = [one for one in (around, own) if one is not None]
    if not there:
        raise Refused(NOT_ACCEPTED, "it is not signed")
    if sum(1 for _ in root.iter(f"{{{DS}}}Signature")) != len(there):
        raise Refused(NOT_ACCEPTED, "it has a signature where none belongs")
    for signature in there:
        _taken_algorithms(signature)
    response, held = root, None
    if around is not None:
        response = _held(raw, root, "./", certificates)
        held = _only(response, assertion_tag, "assertion")
    if own is not None:
        held = _held(raw, assertion, f"./{assertion_tag}/", certificates)
    return response, held


def _at(element, name: str, what: str) -> float:
    found = _INSTANT.fullmatch(element.get(name) or "")
    try:
        return datetime.fromisoformat(f"{found[1]}+00:00").timestamp() if found else float("nan")
    except ValueError:
        raise Refused(NOT_ACCEPTED, f"{what} is no time") from None


def _within(element, now: float, what: str, ends: bool) -> None:
    """Refuse ``element`` outside its own two times. ``ends``: whether it must have an end."""
    if element.get("NotBefore") is not None and not now + LEEWAY_SECONDS >= _at(element, "NotBefore", what):
        raise Refused(NOT_ACCEPTED, f"{what} does not hold yet")
    if (ends or element.get("NotOnOrAfter") is not None) and not now - LEEWAY_SECONDS < _at(element, "NotOnOrAfter", what):
        raise Refused(NOT_ACCEPTED, f"{what} has expired, or has no end")


def _from_provider(element, provider: Provider, what: str) -> None:
    if _text(_only(element, f"{{{SAML}}}Issuer", "issuer")).strip(_XML_SPACE) != provider.issuer:
        raise Refused(NOT_ACCEPTED, f"{what} is from another issuer")


def _confirmed(subject, provider: Provider, request_id: str, now: float) -> None:
    """Refuse unless one bearer confirmation holds: for the console's address, this request, and now."""
    found = [one for one in subject.findall(f"{{{SAML}}}SubjectConfirmation") if one.get("Method") == BEARER]
    if not found:
        raise Refused(NOT_ACCEPTED, "nothing in it confirms the person who brings it")
    refused = None
    for one in found:
        try:
            data = _only(one, f"{{{SAML}}}SubjectConfirmationData", "confirmation data")
            if data.get("Recipient") != provider.own.callback:
                raise Refused(NOT_ACCEPTED, "it is for another recipient")
            if data.get("InResponseTo") != request_id:
                raise Refused(NOT_ACCEPTED, "its confirmation does not answer this browser's request")
            _within(data, now, "its confirmation", ends=True)
        except Refused as why:
            refused = why
        else:
            return
    raise refused


def _person(subject, provider: Provider) -> Person:
    """Who the assertion is about, exactly as the provider writes them."""
    name = _only(subject, f"{{{SAML}}}NameID", "name for the person")
    text, kind = name.text or "", name.get("Format")
    # No format is what a provider that was asked for a persistent name may leave unsaid. An address it does not vouch for.
    if kind != PERSISTENT and not (kind is None and "@" not in text):
        raise Refused(NOT_ACCEPTED, "its name for the person is not a persistent one: set the name id format to persistent for it at the provider")
    if name.get("NameQualifier", provider.issuer) != provider.issuer or name.get("SPNameQualifier", provider.own.entity_id) != provider.own.entity_id:
        raise Refused(NOT_ACCEPTED, "its name for the person belongs to another provider or service")
    if len(name) or not 0 < len(text) <= 255 or text != text.strip() or not text.isprintable():
        raise Refused(NOT_ACCEPTED, "its name for the person is empty, too long, or not plain text")
    return Person(provider.issuer, text, "saml")


def read_response(response: str, request_id: str, provider: Provider) -> tuple[Person, str]:
    """Who ``response`` says signed in, and its assertion's id, once everything about it holds
    as an answer to ``request_id``; :class:`Refused` otherwise."""
    raw, root = _parsed(response)
    # What the response says of itself. Where only its assertion is signed nobody vouches for this, so it can
    # refuse a statement and never carry one: the same is asked of the signed assertion below.
    if root.get("Version") != "2.0" or root.get("Destination") != provider.own.callback:
        raise Refused(NOT_ACCEPTED, "it is for another destination, or names none")
    if root.get("InResponseTo") is None:
        raise Refused(NOT_ACCEPTED, "it answers no request: the provider began it by itself, which is not taken here")
    if root.get("InResponseTo") != request_id:
        raise Refused(NOT_ACCEPTED, "it does not answer this browser's request")
    if _only(_only(root, f"{{{SAMLP}}}Status", "status"), f"{{{SAMLP}}}StatusCode", "status code").get("Value") != SUCCESS:
        raise Refused(NOT_ACCEPTED, "the provider says that the sign-in did not succeed")
    around, assertion = _signed_parts(raw, root, provider.certificates)

    if around.find(f"{{{SAML}}}Issuer") is not None:
        _from_provider(around, provider, "the response")
    _from_provider(assertion, provider, "the assertion")
    assertion_id, now = assertion.get("ID") or "", time.time()
    if assertion.get("Version") != "2.0" or not _ID.fullmatch(assertion_id):
        raise Refused(NOT_ACCEPTED, "its assertion has no id, or is of another version")
    issued = _at(assertion, "IssueInstant", "the instant it was issued")
    if not -LEEWAY_SECONDS <= now - issued <= FRESH_SECONDS + LEEWAY_SECONDS:
        raise Refused(NOT_ACCEPTED, "it was issued too long ago, or not yet")

    conditions = _only(assertion, f"{{{SAML}}}Conditions", "conditions")
    _within(conditions, now, "the assertion", ends=True)
    if any(one.tag not in CONDITIONS for one in conditions):
        raise Refused(NOT_ACCEPTED, "it has a condition this service does not know")
    audiences = [[_text(one).strip(_XML_SPACE) for one in each.findall(f"{{{SAML}}}Audience")]
                 for each in conditions.findall(f"{{{SAML}}}AudienceRestriction")]
    if not audiences or any(each != [provider.own.entity_id] for each in audiences):
        raise Refused(NOT_ACCEPTED, "it is for another audience, or for others beside this service")
    if not assertion.findall(f"{{{SAML}}}AuthnStatement"):
        raise Refused(NOT_ACCEPTED, "it does not say that anybody signed in")

    subject = _only(assertion, f"{{{SAML}}}Subject", "subject")
    _confirmed(subject, provider, request_id, now)
    return _person(subject, provider), assertion_id


# --- The routes -----------------------------------------------------------------


class ResponseSerializer(serializers.Serializer):
    saml_response = serializers.CharField(max_length=RESPONSE_LIMIT, trim_whitespace=False)
    attempt = serializers.CharField(max_length=2048)


class SamlSignInView(StatementSignInView):
    """``/api/accounts/saml/sign-in/``: a token pair for whoever the provider says signed in."""

    serializer_class = ResponseSerializer

    def configured(self):
        return configured()

    def signed_in(self, sent, where):
        request_id, path = _attempt(sent["attempt"])
        try:
            person, assertion_id = read_response(sent["saml_response"], request_id, where)
        except ImportError:
            logger.exception("signing in by a SAML statement needs signxml and lxml, as requirements.txt pins them")
            raise Refused(OFF, "the libraries that check a SAML statement are not installed") from None
        # Each once, for every worker: the request by its id, and the assertion by the provider's.
        use_once(f"saml-request\n{request_id}", ATTEMPT_SECONDS + LEEWAY_SECONDS)
        use_once(f"saml-assertion\n{where.issuer}\n{assertion_id}")
        # The console has no other way to know whom it signs in: it reads no statement itself.
        return person, {"person": {"issuer": person.issuer, "subject": person.subject, "protocol": person.protocol}, "next": path}


class SamlStartView(APIView):
    """``/api/accounts/saml/start/``: where the browser goes to sign in, and the attempt to keep for it.

    It writes nothing and asks nobody, so it has no budget: beginning a sign-in is on the way of a
    person to a stop."""

    permission_classes = (AllowAny,)
    authentication_classes = ()
    throttle_classes = ()

    def post(self, request):
        provider = configured()
        if provider is None:
            return StatementSignInView._answer(OFF)
        asked = request.data.get("next") if isinstance(request.data, dict) else None
        url, attempt = begin(provider, asked)
        response = Response({"url": url, "attempt": attempt, "expires_in": ATTEMPT_SECONDS})
        response["Cache-Control"] = "no-store"
        return response


class SamlMetadataView(APIView):
    """``/api/accounts/saml/metadata/``: this service, as a provider reads it. Served as soon as its own
    name and address are set, because the provider may need it before it has anything to give back."""

    permission_classes = (AllowAny,)
    authentication_classes = ()

    def get(self, request):
        own = _or_off(_own())
        if own is None:
            return StatementSignInView._answer(OFF)
        root = ElementTree.Element(f"{{{METADATA}}}EntityDescriptor", {"entityID": own.entity_id})
        service = ElementTree.SubElement(root, f"{{{METADATA}}}SPSSODescriptor", {
            "AuthnRequestsSigned": "false", "WantAssertionsSigned": "true", "protocolSupportEnumeration": SAMLP})
        ElementTree.SubElement(service, f"{{{METADATA}}}NameIDFormat").text = PERSISTENT
        ElementTree.SubElement(service, f"{{{METADATA}}}AssertionConsumerService", {
            "Binding": POST_BINDING, "Location": own.callback, "index": "0", "isDefault": "true"})
        return HttpResponse(ElementTree.tostring(root, encoding="utf-8", xml_declaration=True), content_type="application/samlmetadata+xml")
