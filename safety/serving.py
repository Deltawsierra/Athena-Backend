"""How this service is served, and whose turn each request is while it is.

``serve.sh`` starts gunicorn over :data:`application`. A stop is answered on a thread, so the
server sees to it that there is one: ``mythos_core.served_connections`` gives a thread a whole
request and never a caller that is still sending, keeps two threads of each process for stops,
and hands out the others in an order this module tells it (:func:`lane_of`). No view, throttle
or permission can do that: they run on a thread already.

**It is an order and no permission.** Which request is a stop is judged by ``safety.stops``, as
the gateway and the throttles judge it, and they judge it again, as before. What is told here
decides only who has a thread first when there are not enough.

**From memory.** It is asked on the server's event loop, on which every stop is accepted, so it
reads no database and calls nobody. Three stops are judged by a row
(:data:`JUDGED_BY_THE_STORE`): with a known key they go first by their route alone, so the
signature on a resume may go in front with the signature on a pause. A sign-out and a refresh
carry their key in their body, so they are asked about again once that is here.

**A known key** is an access token that verifies (signature, expiry, type), or one of the
service's own pre-shared tokens. Whether its account is still active, or may do what it asks, is
the view's to say, in the database. A browser session of the admin site is a row too, so it is
not known here: it waits behind the known keys, and a body of more than 64 KiB is not read from
it.

Imported by the server alone. ``manage.py`` and the tests' clients do not go through it.
"""

from __future__ import annotations

from django.http import HttpRequest
from mythos_core import request_lanes, served_output
from mythos_core.request_lanes import KNOWN, PROBE, SIGN_IN, STOP, STRANGER, Asked

from config.wsgi import application

from . import service_token, stops

#: Stop routes whose judgement reads a row: the command a signature or a cancel is on, the role
#: an account has now. A test holds that no other does.
JUDGED_BY_THE_STORE = frozenset({
    "failsafe:submit-signature", "failsafe:cancel-command", "accounts:user-set-role",
})
#: Stop routes whose only key is the refresh token in their body.
KEY_IN_THE_BODY = frozenset({"token_revoke", "token_refresh"})
#: What whoever watches the service asks, with no key.
PROBES = frozenset({"health", "readiness"})
#: What a person asks before they have a key to stop with.
SIGN_INS = frozenset({"token_obtain_pair"}) | KEY_IN_THE_BODY


def _token_matches(request) -> bool:
    """Whether ``request`` carries one of the pre-shared tokens this service is configured
    with: a stop client's, an engine's poll token, or a collector's."""
    from assurance import closure_evidence, gate_approval, observed_effects
    from failsafe.views import poll_token_ok

    return (
        service_token.token_matches(request)
        or poll_token_ok(request)
        or closure_evidence.token_matches(request)
        or gate_approval.token_matches(request)
        or observed_effects.token_matches(request)
    )


def _bearer_verifies(request) -> bool:
    """Whether ``request`` carries an access token whose signature, expiry and type verify."""
    from rest_framework_simplejwt.authentication import JWTAuthentication

    bearer = JWTAuthentication()
    try:
        header = bearer.get_header(request)
        raw = None if header is None else bearer.get_raw_token(header)
        return raw is not None and bearer.get_validated_token(raw) is not None
    except Exception:  # noqa: BLE001 - a token that does not verify, for any reason, is not known
        return False


def _as_django_reads_it(sent: Asked) -> HttpRequest:
    """``sent`` as ``safety.stops`` and the credentials' own checks read a request."""
    request = HttpRequest()
    request.method, request.path, request.path_info = sent.method, sent.path, sent.path
    for name in (
        "Content-Type", "Content-Length", "Authorization", service_token.HEADER, *_TOKEN_HEADERS,
    ):
        value = sent.header(name)
        if value is not None:
            key = name.upper().replace("-", "_")
            request.META[key if key.startswith("CONTENT_") else f"HTTP_{key}"] = value
    request._body = sent.body
    return request


_TOKEN_HEADERS = (
    "X-Failsafe-Poll-Token", "X-Closure-Evidence-Token", "X-Gate-Approval-Token",
    "X-Observed-Effect-Token",
)


def lane_of(request: bytes) -> str:
    """Whose turn a request is, from as much of it as has come (``mythos_core.request_lanes``)."""
    sent = request_lanes.asked(request)
    if sent is None:
        return STRANGER
    asked = _as_django_reads_it(sent)
    name = stops.view_name(asked)
    methods = stops.EXEMPT_ROUTES.get(name) or {}
    may_stop = ("GET" if sent.method == "HEAD" else sent.method) in methods
    if name in KEY_IN_THE_BODY:
        # Both are judged as a sign-out is: a refresh token that verifies, and nothing read.
        verifies = may_stop and stops._valid_revoke(asked, lambda: stops._body(asked))
        return STOP if verifies else SIGN_IN
    if _bearer_verifies(asked) or _token_matches(asked):
        if not may_stop:
            return KNOWN
        if name in JUDGED_BY_THE_STORE:
            return STOP
        # Its head alone is here, and says it has a body: the route is all there is to go by.
        waits = not sent.body and asked.META.get("CONTENT_LENGTH", "0").strip("0") != ""
        if not waits and name == "pentest:engagement_detail":
            # Whether a scope is smaller is known to the store alone, and nothing is read here.
            return STOP if stops.may_withdraw_authority(asked) else KNOWN
        return STOP if waits or stops.is_stop(asked) else KNOWN
    if name in PROBES:
        return PROBE
    return SIGN_IN if name in SIGN_INS else STRANGER


# Nothing this process writes is waited for by its stops: gunicorn and Django have set their
# loggers up by now, and each worker process imports this for itself.
served_output.install()
request_lanes.tells(application, lane_of)
