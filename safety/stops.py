"""The stop set: every request that stops, pauses, stands down, terminates or revokes.

The rule this module serves is absolute. No control, read failure, stale read,
failed write, flood or kill switch may ever block or delay a stop. And the
exemption is exactly the stop set: nothing that is not stop-direction rides it.

This is the ONE place a request is judged to be a stop. Everything in front of a
view that could hold a request back reads it from here:

* ``audit.middleware.DefenderMiddleware`` never sends a stop to the engine's
  ``/defend`` and never refuses one. It asked about every request, so an engine
  that trickled its answer delayed every stop by 20 s, and in enforce mode its
  block or throttle answer refused them with 403 or 429. The engine therefore
  no longer sees stops at all, including a stop that will fail authentication
  (an anonymous or forged-token request): the view still answers that one 401
  or 403, so no stop is made by it.
* ``safety.throttling``, the project's default throttles, never refuses a stop
  and never counts one. A user past the per-user rate got 429 on a pause (#310),
  and the engines' poll, which is anonymous, hit the anonymous rate at exactly
  its own polling interval.
* ``safety.service_token`` accepts the failsafe service token -- a stop client's
  credential that needs no password sign-in -- only on a request judged a stop
  here, so what the token can do is exactly the stop set.

A route is named by its URL name (``ResolverMatch.view_name``), so a format
suffix such as ``.json`` is the same route. Each stop route maps its methods to
a predicate that says whether one request is a stop.

A stop is recognised only in its canonical form, and judging it is cheap and
bounded, because it runs before authentication: a body of at most
:data:`STOP_BODY_LIMIT` bytes, JSON or a URL-encoded form, in UTF-8 or ASCII,
parsed strictly (no duplicate keys, no NaN), under a Content-Type of at most
:data:`CONTENT_TYPE_LIMIT` characters read here and not by the framework, saying the
stop its predicate names.
A field the view never reads changes nothing the request does, so a stop that
carries one is still that stop, and so is one whose ``note`` or ``reason`` is
long. A field the view does read, and that is more than the stop, makes it
something else (:data:`ALSO_READ`). A body that cannot be read as either, too
long or malformed, is NOT a stop, nor is anything else on a stop route: it goes
through the gateway and the throttles like any other request, which bound it (the
gateway by its deadline, failing open). Every client sends a body that is read.
The test module replays each one's exact request shape.

A predicate reads only what a request says. A field a stop route learns later
that also stops something (say ``{"halt": true}`` on the recompute) is not a
stop until a predicate here names it, and one that starts something has to be in
:data:`ALSO_READ`: a test holds both tables to what the views read.

``tests/test_no_control_holds_back_a_stop.py`` walks the URLconf, the admin
site included, and fails on a route or a method that is in neither
:data:`STOP_ROUTES` nor :data:`NOT_STOPS`, so a new route or method cannot be
added without somebody deciding whether it stops something.
"""

from __future__ import annotations

import codecs
import functools
import json

from django.conf import settings
from django.http import QueryDict
from django.urls import Resolver404, resolve

#: The largest body a stop is recognised in. Every stop body is a few hundred
#: bytes; judging runs before authentication, so it reads no more than this.
STOP_BODY_LIMIT = 64 * 1024

#: The body is not in the canonical form a stop is recognised in.
NOT_CANONICAL = object()

_CANONICAL_TYPES = frozenset({"application/json", "application/x-www-form-urlencoded"})
#: Linear codecs only. The gateway refuses punycode and idna for being slower
#: than linear (audit.middleware._SLOW_CHARSETS); here nothing but these two is
#: decoded at all.
CANONICAL_CODECS = frozenset({"utf-8", "ascii"})

#: The longest Content-Type a stop is recognised with. Clients send some thirty characters.
CONTENT_TYPE_LIMIT = 256

#: The fields of a body that a stop is recognised by, by route. A ``note`` or a ``reason``
#: is a remark on any of them, and no part of what the request does.
STOP_FIELDS = {
    "deployment-recompute": frozenset({"paused"}),
    "claim-transition": frozenset({"to_status"}),
    "failsafe:commands": frozenset({"action", "engine_id"}),
    "deployment-dispatch-policy": frozenset({"enabled"}),
    # What a scan's authority is re-read from (pentest.views.still_authorised:
    # running, inside its window, host in scope).
    "pentest:engagement_detail": frozenset({"status", "scope_hosts", "testing_window_end"}),
    "accounts:user-set-role": frozenset({"role"}),
}
#: What the same views read of a body beside those. A request with one of these does more
#: than stop, so it is no stop. A field in neither table is read by nobody.
ALSO_READ = {
    "deployment-dispatch-policy": frozenset({"min_severity", "on_blocking_decision"}),
    "pentest:engagement_detail": frozenset({"name", "client_name", "scope_summary", "testing_window_start"}),
}

#: What the views parse as a boolean (assurance.views._parse_bool_field).
_TRUE_STRINGS = frozenset({"true", "1", "yes", "on"})
_FALSE_STRINGS = frozenset({"false", "0", "no", "off", ""})


def _as_bool(value):
    """``value`` as the views read a boolean field, or None if they refuse it."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE_STRINGS:
            return True
        if token in _FALSE_STRINGS:
            return False
    return None


def _fields(data, route):
    """``data`` if it is an object carrying at least one of the fields a stop on ``route``
    is recognised by, and nothing else its view reads; otherwise None. A field the view
    does not read is left out of account: a stop is not held back for carrying one."""
    if not isinstance(data, dict):
        return None
    if not any(name in data for name in STOP_FIELDS[route]):
        return None
    if any(name in data for name in ALSO_READ.get(route, ())):
        return None
    return data


def always(request, read):
    """Every request on this route and method is a stop. The body is not read."""
    return True


def _pause(request, read):
    # `paused` true pauses. False lifts a pause: that puts a deployment back to
    # work, as a resume does, so it is start-direction and not a stop. Absent is
    # a routine recompute, which keeps the paused state and is not a stop.
    data = _fields(read(), "deployment-recompute")
    return data is not None and _as_bool(data["paused"]) is True


#: The claim moves an operator makes to take a claim down.
_TAKE_DOWN = frozenset({"revoked", "contradicted"})


def _revoke_or_contradict(request, read):
    data = _fields(read(), "claim-transition")
    return data is not None and isinstance(data.get("to_status"), str) and data["to_status"] in _TAKE_DOWN


#: The failsafe commands that stop an engine. Resume and release put one back
#: to work: drafting them is not a stop.
_STOP_ACTIONS = frozenset({"pause", "stand_down", "terminate"})
#: The failsafe commands that put an engine back to work.
_START_ACTIONS = frozenset({"resume", "release"})


def _stop_draft(request, read):
    data = _fields(read(), "failsafe:commands")
    return data is not None and isinstance(data.get("action"), str) and data["action"] in _STOP_ACTIONS


def _command_action(request):
    """The action of the failsafe command the URL names, or None when there is
    no such command. One read of one indexed row (the command's unique uuid).
    Raises when the row cannot be read: each caller decides which way a failed
    read falls."""
    from failsafe.models import FailsafeCommand

    cmd_uuid = _match(request).kwargs.get("cmd_uuid")
    return FailsafeCommand.objects.filter(uuid=cmd_uuid).values_list("action", flat=True).first()


def _cancel(request, read):
    """Cancelling a resume or release keeps an engine stopped: a stop.
    Cancelling a pause, stand-down or terminate WITHDRAWS a stop, so it is not
    one: it needs an operator's own session (only the command's initiator or an
    admin may cancel), and it goes through the gateway and the throttles. The
    body is not read. A read of the command that fails is not a stop either --
    the cancel may be withdrawing one -- and goes through the gateway, bounded
    by its deadline, and on to the view, which reads the command again."""
    try:
        action = _command_action(request)
    except Exception:  # noqa: BLE001 - a failed read must not exempt what may withdraw a stop
        return False
    return action in _START_ACTIONS


def canonical_body(request):
    """The body of ``request`` (a Django ``HttpRequest``) as a stop is judged in: a
    dict, or :data:`NOT_CANONICAL`. Reads at most :data:`STOP_BODY_LIMIT` bytes and
    never raises. A stop view that reads a remark at most reads it through this
    rather than a parser, so it reads the body as a stop is judged in and refuses none."""
    try:
        return _body(request)
    except Exception:  # noqa: BLE001 - a body that cannot be read is no remark, never a refusal
        return NOT_CANONICAL


def _signature(request, read):
    """A signature on a pause, stand-down or terminate brings the stop nearer:
    a stop. A signature on a resume or release is start-direction, and is not.
    The body is not read. A read of the command that fails is a stop, because a
    failed read must never hold back a stop's signature; the view reads the
    command again and answers 404 or 409 for anything it cannot sign."""
    try:
        action = _command_action(request)
    except Exception:  # noqa: BLE001 - a failed read must not hold back a stop's signature
        return True
    return action in _STOP_ACTIONS


def _dispatch_off(request, read):
    # The per-deployment kill switch for automated dispatch, switched OFF.
    # Switching it on, or changing what it dispatches, is not a stop.
    data = _fields(read(), "deployment-dispatch-policy")
    return data is not None and "enabled" in data and _as_bool(data["enabled"]) is False


def _demotion(request, read):
    """A role that takes access away or keeps it: never a promotion.

    `viewer` is the lowest role, so a move to it never grants anything. A move
    to `analyst` is a demotion from admin and a promotion from viewer, so the
    target's current role is read (one indexed row); a read that fails is a
    stop, because a failed read must never hold back a demotion. A move to
    `admin` is never a stop."""
    data = _fields(read(), "accounts:user-set-role")
    if data is None or not isinstance(data.get("role"), str):
        return False
    from django.contrib.auth import get_user_model

    roles = get_user_model().Roles
    if data["role"] == roles.VIEWER:
        return True
    if data["role"] != roles.ANALYST:
        return False
    pk = str(_match(request).kwargs.get("pk", ""))
    if not pk.isdigit():
        return False
    try:
        current = get_user_model().objects.filter(pk=int(pk)).values_list("role", flat=True).first()
    except Exception:  # noqa: BLE001 - a read that fails must not hold back a demotion
        return True
    return current != roles.VIEWER


def _authority_withdrawn(request, read, smaller=None):
    """An edit that only withdraws a scan's authority: the status moved off
    running, the scope emptied or made smaller, the window closed now or earlier.
    A widening, or any other field, is not a stop. Each stops the scans it no
    longer authorises (:mod:`pentest.withdrawn`). Whether a scope is smaller is asked of
    ``smaller``, and of the store (:func:`_smaller_scope`) where none is handed in."""
    data = _fields(read(), "pentest:engagement_detail")
    if data is None:
        return False
    if "status" in data:
        from pentest.models import Engagement

        choices = {value for value, _label in Engagement.STATUS_CHOICES}
        status = data["status"]
        if not isinstance(status, str) or status not in choices or status == "running":
            return False
    if "scope_hosts" in data and data["scope_hosts"] != [] and not (smaller or _smaller_scope)(
        request, data["scope_hosts"]
    ):
        return False
    if "testing_window_end" in data and not _closed_by(data["testing_window_end"]):
        return False
    return True


def may_withdraw_authority(request):
    """Whether an edit of an engagement is a withdrawal as far as its words alone tell, with
    nothing read: one that names a scope may make it smaller. For whose turn a request is
    (:mod:`safety.serving`), never for what it may do."""
    return _authority_withdrawn(request, lambda: _body(request), smaller=lambda _request, _hosts: True)


def _smaller_scope(request, hosts):
    """Whether ``hosts`` leaves out some of the engagement's scope as it stands and names
    nothing new. One indexed row is read; a read that fails is a stop, as for a demotion."""
    if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
        return False
    pk = str(_match(request).kwargs.get("engagement_id", ""))
    if not pk.isdigit():
        return False
    from pentest.models import Engagement

    try:
        now = Engagement.objects.filter(pk=int(pk)).values_list("scope_hosts", flat=True).first()
    except Exception:  # noqa: BLE001 - a read that fails must not hold back a withdrawal
        return True
    return isinstance(now, list) and set(hosts) < {host for host in now if isinstance(host, str)}


def _closed_by(value):
    """Whether ``value``, as the serializer reads a testing window's end, is
    now or earlier (or none, which closes the window too)."""
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    from django.utils import timezone
    from rest_framework import serializers

    try:
        end = serializers.DateTimeField().to_internal_value(value)
    except Exception:  # noqa: BLE001 - a value the serializer refuses is not a stop; the view answers 400
        return False
    return end <= timezone.now()


def _engine_poll(request, read):
    # Only a poll that carries the poll token is how a command reaches an engine.
    # One that does not is answered 401, and stays throttled so the token cannot
    # be guessed at speed. The view asks the same function.
    from failsafe.views import poll_token_ok

    return poll_token_ok(request)


@functools.cache
def _refresh_without_blacklist():
    """SimpleJWT's RefreshToken, minus its own blacklist read (one query of
    its own), which :func:`_valid_refresh` makes in the same statement as the
    account's."""
    from rest_framework_simplejwt.tokens import RefreshToken

    class Verified(RefreshToken):
        def check_blacklist(self):
            pass

    return Verified


def _verified_refresh(raw):
    """The refresh token ``raw`` with its signature, expiry, type and jti
    verified, or None. The blacklist is not read here."""
    try:
        return _refresh_without_blacklist()(raw)
    except Exception:  # noqa: BLE001 - a token that does not verify, for any reason, is not exempt
        return None


def _valid_refresh(request, read):
    # A refresh token that verifies (signature, expiry, type), for an account
    # that exists and is active, and that no refresh has spent yet. The account
    # and the blacklist are read in ONE statement: the account by its primary
    # key, the blacklist by the token's unique jti. An invalid, expired or spent
    # token, one for a removed or deactivated account, and one whose read fails
    # are none of them exempt: each stays under the gateway and the anonymous
    # throttle like any other guess. The view spends the token atomically
    # (safety.refresh), so of two refreshes racing with one token only one is
    # answered with a new one.
    data = read()
    if not isinstance(data, dict) or set(data) != {"refresh"} or not isinstance(data["refresh"], str):
        return False
    token = _verified_refresh(data["refresh"])
    if token is None:
        return False
    from django.contrib.auth import get_user_model
    from django.db.models import Exists
    from rest_framework_simplejwt.settings import api_settings
    from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken

    user_id = token.payload.get(api_settings.USER_ID_CLAIM)
    jti = token.payload.get(api_settings.JTI_CLAIM)
    if user_id is None or not isinstance(jti, str):
        return False
    spent = BlacklistedToken.objects.filter(token__jti=jti)
    try:
        return (
            get_user_model()
            ._default_manager.filter(~Exists(spent), **{api_settings.USER_ID_FIELD: user_id}, is_active=True)
            .exists()
        )
    except Exception:  # noqa: BLE001 - a read that fails is not exempt; the view reads again
        return False


def _valid_revoke(request, read):
    # A sign-out (safety.revoke): exactly a refresh token, and one that verifies
    # (signature, expiry, type). Nothing is read: a revoke only takes access away,
    # and revoking a token already spent or revoked changes nothing, so neither
    # the account nor the blacklist decides it. A token that does not verify is
    # not exempt: it stays under the gateway and the anonymous throttle like any
    # other guess, and the view writes nothing for it.
    data = read()
    if not isinstance(data, dict) or set(data) != {"refresh"} or not isinstance(data["refresh"], str):
        return False
    return _verified_refresh(data["refresh"]) is not None


#: URL name -> {method: predicate}. A method not listed is not a stop.
STOP_ROUTES = {
    # Pause (`paused` true) of a deployment. A lift is not a stop.
    "deployment-recompute": {"POST": _pause},
    # Revoke or contradict a claim.
    "claim-transition": {"POST": _revoke_or_contradict},
    # The failsafe control plane. A pause, stand-down or terminate is drafted,
    # found and read for its signing bytes, and signed here; a resume or
    # release is cancelled here. The three reads are the stop lane:
    # failsafe:state is where the dashboard's second operator finds the command
    # awaiting their signature, the list is where a client finds it by engine
    # and status, and the detail carries the bytes to sign. Each is bounded --
    # its work does not grow with the number of commands, and the list and
    # state return at most FAILSAFE_STOP_LANE_READ_BYTES, saying what they left
    # out -- and changes no running work (failsafe.views).
    "failsafe:state": {"GET": always},
    "failsafe:commands": {"GET": always, "POST": _stop_draft},
    "failsafe:command-detail": {"GET": always},
    "failsafe:submit-signature": {"POST": _signature},
    "failsafe:cancel-command": {"POST": _cancel},
    # The engine's poll: the only way a signed command reaches an engine.
    "failsafe:pending": {"GET": _engine_poll},
    # The automated-dispatch kill switch of one deployment, switched off.
    "deployment-dispatch-policy": {"PUT": _dispatch_off},
    # A scan's authority withdrawn: paused, cancelled or completed, its scope
    # emptied or made smaller, or its window closed. Its open scans get their Stop
    # (pentest.withdrawn). Deleting the engagement is not a stop: it destroys the
    # record of what was authorised, is refused while a scan of it is open, and a
    # PATCH to a status that is not running withdraws the same authority and keeps
    # the record.
    "pentest:engagement_detail": {"PATCH": _authority_withdrawn},
    # A scan's Stop: its run on the engine aborted, or owed until the run is named.
    # Every request on it is a stop; it never sends a launch.
    "pentest:stop_pentest_scan": {"POST": always},
    # An operator's access taken away: demoted, or removed.
    "accounts:user-set-role": {"PATCH": _demotion},
    "accounts:user-detail": {"DELETE": always},
    # A sensitive override of an Economic Exposure input revoked (assurance.economics.
    # revoke_api; docs/economics/spec-v1.md, section 35.5): the approval a receipt would
    # be signed on taken away, as a claim's revoke takes a claim down. It only ever
    # takes authority away. The view refuses no body, records the revocation as one
    # insert, and reads only the override it names. So every request on it revokes,
    # whatever its body carries, and every one is a stop: the body is not read here. Judged by its
    # body, a revoke carrying another field still revoked, but the gateway in enforce
    # mode refused it, the throttles refused it past an operator's rate and the
    # failsafe service token was refused on it. Nothing rides this: the view keeps a
    # text reason or note of a canonical body and reads nothing else of any body
    # (tests/test_an_override_revoke_is_a_stop_whatever_its_body.py).
    "deployment-economics-override-revoke": {"POST": always},
    # Sign-out (safety.revoke): a person's refresh token revoked, which only takes
    # access away -- as an operator removed or demoted does. The dashboard sends it
    # when a person's session ends (T6: it signs each person in as themselves).
    "token_revoke": {"POST": _valid_revoke},
    # The gateway's blocking turned off, by one person (audit.gateway_api). It only takes a
    # power to refuse away, and it must never be put to the gateway it turns off: one that
    # wrongly refuses an office would refuse the request to stop it. The body is not read.
    "gateway-watch": {"POST": always},
}

#: Not stops, but what an operator needs in order to make one, exempt the same
#: way. An access token lives an hour; the refresh is how an operator signed in
#: to this project's own frontend keeps the session they press stop from. A
#: refresh token is spent by its refresh, exactly once even when two arrive
#: together (safety.refresh), so a used one is not exempt; nor is one for an
#: account that is removed or deactivated. A stop client that presents the
#: failsafe service token on the stop itself (safety.service_token) needs
#: neither.
STOP_ACCESS_ROUTES = {
    "token_refresh": {"POST": _valid_refresh},
}

#: The reads (GET) that show a person what each stop stops: the list it is picked from and
#: its own page. ``()`` where none is needed: the failsafe's reads are in the stop set
#: themselves, the poll is an engine's, and a sign-out names its own token. Every stop is
#: named here, so one added without saying how a person comes to it fails
#: tests/test_a_held_address_can_still_reach_a_stop.py.
SHOWN_BY = {
    "deployment-recompute": ("deployment-list", "deployment-detail"),
    "claim-transition": ("claim-list", "claim-detail"),
    "failsafe:state": (),
    "failsafe:commands": (),
    "failsafe:command-detail": (),
    "failsafe:submit-signature": (),
    "failsafe:cancel-command": (),
    "failsafe:pending": (),
    "deployment-dispatch-policy": ("deployment-list", "deployment-detail", "deployment-dispatch-policy"),
    "pentest:engagement_detail": ("pentest:engagements", "pentest:engagement_detail"),
    "pentest:stop_pentest_scan": (
        "pentest:list_pentest_scans", "pentest:detail_pentest_scan", "pentest:pentest_scan_status",
    ),
    "accounts:user-set-role": ("accounts:user-list", "accounts:user-detail"),
    "accounts:user-detail": ("accounts:user-list", "accounts:user-detail"),
    "deployment-economics-override-revoke": (
        "deployment-list", "deployment-economics-scenarios", "deployment-economics-scenario-overrides",
    ),
    "token_revoke": (),
    "gateway-watch": ("gateway-mode",),
}

#: URL name -> methods: what a person goes through to reach a stop. Signing in, being told
#: who they are, and the reads above. None is a stop, so each is still put to the engine and
#: counted, and each keeps its own sign-in, permission and throttle. But the gateway never
#: refuses one, throttles one or makes one wait: a stop that is free is no use to a person
#: who is signed out at an address the engine holds.
WAYS_TO_A_STOP = {
    "token_obtain_pair": frozenset({"POST"}),
    # The one way in for a person whose account has no password.
    "accounts:provider-sign-in": frozenset({"POST"}),
    # The same by a SAML provider, which takes two: beginning it, and coming back.
    "accounts:saml-start": frozenset({"POST"}),
    "accounts:saml-sign-in": frozenset({"POST"}),
    "accounts:user-me": frozenset({"GET"}),
    **{read: frozenset({"GET"}) for reads in SHOWN_BY.values() for read in reads},
}

#: The sign-ins among them.
SIGN_IN_ROUTES = frozenset({"token_obtain_pair", "accounts:provider-sign-in", "accounts:saml-start", "accounts:saml-sign-in"})

_READ = "a read: it returns data and changes no running work and no authority"
_CONFIG = "configures a deployment's settings: it starts and stops nothing"
_EVIDENCE = "records evidence or a derived state: it starts and stops nothing"
_REFRESH = "re-derives state from what is stored: a refresh that starts and stops nothing"


def _get(reason=_READ):
    return {"GET": reason}


#: URL name -> {method: why it is not a stop}. Every method a route serves is
#: here or in STOP_ROUTES (a route can be in both, with different methods).
#: "ANY" is a plain Django view, which serves every method.
NOT_STOPS = {
    "health": {"GET": "the liveness probe: it answers at once and is already unthrottled"},
    "readiness": {
        "GET": (
            "the readiness probe (config.readiness): a read of whether each dependency answers, "
            "bounded; it starts, stops and changes nothing, and nothing reads what it answers"
        )
    },
    "token_obtain_pair": {
        "POST": (
            "signs in with a password: it issues a token and stops nothing. A person who is signed "
            "out needs it to reach a stop, so the gateway counts it and never refuses it "
            "(WAYS_TO_A_STOP); failed attempts are limited per address and username and per address "
            "(safety.sign_in)"
        )
    },
    "api-root": _get(),
    "accounts:api-root": _get(),
    "accounts:user-list": {
        "GET": _READ,
        "POST": "creates an operator account: it grants access and withdraws none",
    },
    "accounts:user-me": _get(),
    "accounts:provider-sign-in": {
        "POST": (
            "signs in by an identity provider's statement: it issues a token and stops nothing. A person "
            "whose account has no password needs it to reach a stop, so the gateway counts it and never "
            "refuses it (WAYS_TO_A_STOP); refused statements are limited per address "
            "(safety.provider_sign_in)"
        )
    },
    "accounts:saml-start": {
        "POST": (
            "begins a sign-in through a SAML provider: it answers an address and a signed note of the request, "
            "writes nothing and stops nothing. On the way of a person to a stop, as the sign-in itself is "
            "(safety.saml_sign_in)"
        )
    },
    "accounts:saml-sign-in": {
        "POST": (
            "signs in by a SAML provider's statement: it issues a token and stops nothing. Counted and never "
            "refused by the gateway, and limited per address, as the other provider's is (safety.saml_sign_in)"
        )
    },
    "accounts:saml-metadata": _get("describes this service to a SAML provider: it reads two configured values"),
    "accounts:user-detail": {
        "GET": _READ,
        "PUT": "edits an account, but every field of its serializer is read-only, so it changes nothing",
        "PATCH": "edits an account, but every field of its serializer is read-only, so it changes nothing",
    },
    "audit_log_list": _get(),
    "gateway-mode": _get("reads whether the gateway blocks or watches, and who turned it on: it changes nothing"),
    "gateway-records": {
        "POST": "draws up a record that two people may sign: it turns nothing on, and stops nothing"
    },
    "gateway-signatures": {
        "POST": "takes one person's signature on a record: two turn the gateway's blocking on, which is start-direction "
        "and no stop"
    },
    "gateway-routes": {
        "GET": "reads what each route does with a request the gateway got no decision for, and the delay it adds: it "
        "changes nothing",
        "POST": "chooses what one route does without a decision, by one insert. No choice is taken for a route with a stop "
        "on it or for a way to one, and the press that turns blocking off ends every wait and reads none of this",
    },
    "export_pdf": _get("renders a page of the stop trail as a PDF: a read that changes nothing"),
    "gateway_no_answer": _get(),
    "asset-detail": _get(),
    "asset-list": _get(),
    "claim-list": _get(),
    "claim-detail": _get(),
    "claim-events": _get(),
    "claim-evidence": _get(),
    "claim-declare-latent-condition": {
        "POST": (
            "declares a watch that may mark the claim stale later; it adds a check "
            "and stops nothing now"
        )
    },
    "claim-withdraw-latent-condition": {
        "POST": "withdraws a watch, which can only relax the decision: the opposite of a stop"
    },
    "deployment-list": _get(),
    "deployment-detail": _get(),
    "deployment-check": {"POST": "returns every assurance stream in one consistent read; it writes nothing"},
    "deployment-latency": _get(),
    "deployment-receipt": _get(),
    "deployment-assurance-receipt": _get(),
    "deployment-signed-assurance-receipt": _get(),
    "deployment-vendor-packet-candidates": _get(),
    "deployment-chain-birth": {"GET": _READ, "POST": _EVIDENCE},
    "deployment-connectors": _get(),
    "deployment-connector-push": {
        "POST": "pushes findings to a ticket system by hand: outbound work, which a stop would stop"
    },
    "deployment-connector-config": {
        "GET": _READ,
        "PUT": (
            "configures a ticket connector's credentials; switching automated dispatch off "
            "is the dispatch policy, which is a stop"
        ),
        "DELETE": (
            "removes a ticket connector's credentials; switching automated dispatch off "
            "is the dispatch policy, which is a stop"
        ),
    },
    "deployment-posture-config": {"GET": _READ, "PUT": _CONFIG, "DELETE": _CONFIG},
    "deployment-dispatch-attempts": _get(),
    "deployment-dispatch-policy": {"GET": _READ},
    "deployment-data-boundary": {"GET": _READ, "PUT": _CONFIG, "PATCH": _CONFIG},
    "deployment-capabilities": _get(),
    "deployment-route-map": _get(),
    "deployment-effective-access": _get(),
    "deployment-ripple-effect": _get(),
    "deployment-personal-context": _get(),
    "deployment-data-lifecycle": _get(),
    "deployment-training-reuse": _get(),
    "deployment-metadata-logging": _get(),
    "deployment-posture": _get(),
    "deployment-cloud-posture": _get(),
    "deployment-secrets-posture": _get(),
    "deployment-repo-posture": _get(),
    "deployment-approved-workflows": {"GET": _READ, "PUT": _CONFIG},
    "deployment-chain-outcomes": {"GET": _READ, "POST": _EVIDENCE},
    "deployment-observed-chain-outcomes": {"POST": _EVIDENCE},
    "deployment-authority-chains": {"GET": _READ, "POST": _EVIDENCE},
    "deployment-observed-effects": {
        "POST": "the observed-effect service records a signed observed effect: evidence, and it stops nothing"
    },
    # A reconciliation receipt (assurance.effect_reconciliation): what a provider's
    # readback said became of a dispatch whose effect was unknown. Evidence for a
    # chain's produces hop; nothing a stop reads or writes reads it.
    "deployment-effect-reconciliations": {
        "POST": "the observed-effect service records a signed reconciliation receipt: evidence, and it starts and "
        "stops nothing"
    },
    "deployment-achilles-scan-results": {
        "GET": _READ,
        "POST": "records a signed Achilles scan result as findings (assurance.achilles_results): evidence, and it "
        "starts and stops nothing",
    },
    "deployment-approval-in-force": {
        "GET": "the Action Gate reads a workflow's approval in force (assurance.gate_approval): a read, and it "
        "starts and stops nothing"
    },
    "deployment-authentications": {
        "POST": "the sign-in collector records a signed sign-in as evidence for an authority chain; it starts "
        "and stops nothing"
    },
    # A revocation recorded here is evidence that a delegation was revoked at the
    # identity provider, where the revoke happens; this route records it, never
    # refuses one for its age or order (assurance.identity_evidence), and holds no
    # stop back.
    "deployment-delegations": {
        "POST": "the grant collector records a signed delegation grant or revocation as evidence for an "
        "authority chain; it starts and stops nothing"
    },
    # Economic Exposure (assurance.economics.api): a customer's financial figures,
    # read and versioned. Nothing a stop or the decision reads.
    "deployment-economics-parameter-set": _get(),
    "deployment-economics-parameter-set-versions": {
        "GET": _READ,
        "POST": "records a new version of a customer's financial parameter set: economics inputs, append-only; "
        "it starts and stops nothing",
    },
    # The scenario builder (assurance.economics.scenario_api): a scenario draft built
    # from effects and findings, and its events read. Economics records only.
    "deployment-economics-scenario-build": {
        "POST": "builds a scenario draft from SPINE effects, findings and a customer parameter set: economics "
        "records, append-only; it starts and stops nothing",
    },
    "deployment-economics-scenario-events": _get(),
    # The industry-pack registry (assurance.economics.scenario_api, E7, spec section
    # 37): static economics data, the same for every caller. It reads no row.
    "economics-packs": _get(),
    # Raising a financial source's trust tier (assurance.economics.api; the owner's
    # decision of 12 Oct 2026): economics records, admin only. Nothing a stop or the
    # decision reads. Withdrawing a pending raise withdraws a request for more trust
    # in a data source; it is not a revoke of any running work or authority.
    "economics-source-trust-raises": {
        "GET": _READ,
        "POST": "records a raise of a financial source's trust tier, or requests one: economics records, "
        "append-only; it starts and stops nothing",
    },
    "economics-trust-raise-approve": {
        "POST": "approves a pending raise of a financial source's trust tier: economics records, append-only; "
        "it starts and stops nothing",
    },
    "economics-trust-raise-withdraw": {
        "POST": "withdraws a pending raise of a financial source's trust tier: economics records; it starts and "
        "stops nothing",
    },
    # The scenario endpoints and the report (assurance.economics.report_api, step 6):
    # a scenario read, simulated and reported. Economics records only.
    "deployment-economics-scenario": _get(),
    "deployment-economics-scenario-simulate": {
        "POST": "runs or returns a simulation of an Economic Exposure scenario version and issues its Validity "
        "Card, chart series and, where asked, its receipt: economics records, append-only; it starts and stops "
        "nothing. It runs only in a free economics run slot, taken without waiting (assurance.economics."
        "capacity), and is answered 503 economics_capacity at once when none is free; no stop takes a slot",
    },
    "deployment-economics-scenario-results": _get(),
    # The read routes the dashboard needs (assurance.economics.report_api, spec section
    # 30): a deployment's scenario versions listed, and a Financial Exposure
    # Receipt's signed bytes served as stored. Reads of economics rows only, holding no
    # lock and no transaction; nothing a stop or the decision reads.
    "deployment-economics-scenarios": _get(),
    "deployment-economics-receipt": _get(),
    # The deployment's economic-exposure report (spec section 38): a read of economics
    # rows rendered as HTML or PDF; it records, signs and verifies nothing.
    "deployment-economics-exposure-report": _get(),
    # Continuous financial assurance (assurance.economics.report_api, E6, spec section
    # 34): a run's freshness read, the deployment's stale exposure checked, and a stale
    # scenario refreshed. Economics records only; SPINE's rows are read, never written.
    "deployment-economics-scenario-freshness": _get(),
    "deployment-economics-assurance": {
        "GET": _READ,
        "POST": "records each stale Economic Exposure run of the deployment with the refresh it owes: economics "
        "records, append-only; it runs no Monte Carlo, reads SPINE's rows without a transaction and writes none of "
        "them; it starts and stops nothing",
    },
    "deployment-economics-scenario-refresh": {
        "POST": "rebuilds a stale Economic Exposure scenario version, runs it and issues its Validity Card, chart "
        "series and, where asked, its receipt, and closes its refresh obligations once the new run stands: "
        "economics records, append-only; it starts and stops nothing. It runs only in a free economics run slot, "
        "taken without waiting (assurance.economics.capacity), and is answered 503 economics_capacity at once when "
        "none is free; no stop takes a slot",
    },
    # The review and override routes a signed receipt needs (assurance.economics.
    # report_api, spec section 35): economics records, append-only. A receipt is
    # refused until a person other than the scenario's authors approves it, and until
    # every material change of its inputs is approved by an override in force. None
    # starts or stops work, an engine or an authority to act; nothing a stop or the
    # decision reads.
    "deployment-economics-scenario-reviews": {
        "GET": _READ,
        "POST": "records a person's review of an Economic Exposure scenario version: economics records, "
        "append-only; it starts and stops nothing",
    },
    "deployment-economics-scenario-overrides": {
        "GET": _READ,
        "POST": "requests a sensitive override of a scenario version's input: economics records, append-only; it "
        "starts and stops nothing",
    },
    "deployment-economics-override-approve": {
        "POST": "approves a sensitive override: economics records, append-only; it starts and stops nothing",
    },
    # Revoking an override (deployment-economics-override-revoke) is a STOP: see
    # STOP_ROUTES.
    # The remediation option and its ROI (assurance.economics.remediation_api, step
    # 13): one option recorded, its current and residual runs simulated, its
    # economics read. Economics records only.
    "deployment-economics-scenario-mitigations": {
        "POST": "records a scenario version's one remediation option: economics records, append-only; it starts "
        "and stops nothing",
    },
    "deployment-economics-mitigation-simulate": {
        "POST": "runs or returns a scenario version's current run and a remediation option's residual run and "
        "issues their Validity Cards: economics records, append-only; it starts and stops nothing. It runs only "
        "in a free economics run slot, taken without waiting (assurance.economics.capacity), and is answered 503 "
        "economics_capacity at once when none is free; no stop takes a slot",
    },
    "deployment-economics-scenario-roi": _get(),
    # Several repair options side by side, and the best of them for a given sum
    # (assurance.economics.repairs_api, spec section 48). Economics records only.
    "deployment-economics-repairs": {
        "GET": _READ,
        "POST": "records a list of repair options that a person typed in: an economics record, append-only; it changes "
        "no figure, and starts and stops nothing",
    },
    "deployment-economics-repairs-best": {
        "POST": "works out which repair options lower a loss most for a given sum, and records nothing; it starts and "
        "stops nothing. It runs only in a free economics run slot, taken without waiting "
        "(assurance.economics.capacity), and is answered 503 economics_capacity at once when none is free; no stop "
        "takes a slot",
    },
    # A first answer without an expert (assurance.economics.first_answer_api, spec section 54): where
    # money moves by what is recorded, and guided questions. Economics records only.
    "deployment-economics-money-places": {
        "GET": _READ,
        "POST": "records that a person took or dropped a place where money moves: an economics record, append-only; it "
        "changes no figure, and starts and stops nothing",
    },
    "deployment-economics-guided": {
        "GET": _READ,
        "POST": "records that a round of questions was begun: an economics record, append-only; it starts and stops nothing",
    },
    "deployment-economics-guided-round": _get(),
    "deployment-economics-guided-answers": {
        "POST": "records one answer of a person: an economics record, append-only; it starts and stops nothing",
    },
    "deployment-economics-guided-confirm": {
        "POST": "records a customer parameter set and builds a scenario from a person's answers: economics records, "
        "append-only, in short transactions of their own; it starts no run and stops nothing",
    },
    "economics-range-practice": {
        "GET": _READ,
        "POST": "records a person's own practice in giving ranges, for that person alone; it starts and stops nothing",
    },
    # What changed between two runs, and the ready-made reports (assurance.economics.ready_reports_api,
    # spec section 50). They record nothing.
    "deployment-economics-scenario-changes": {
        "GET": "works out what moved a loss between two recorded runs, and records nothing; it starts and stops nothing. "
        "It runs only in a free economics run slot, taken without waiting (assurance.economics.capacity), and is answered "
        "503 economics_capacity at once when none is free; no stop takes a slot",
    },
    "deployment-economics-report-board": {
        "GET": "makes the board's page from what is recorded, with that comparison in it, and records nothing; it starts and "
        "stops nothing. It runs only in a free economics run slot, taken without waiting, as above",
    },
    "deployment-economics-report-ready": _get(),
    # Which recorded weaknesses lead to a costly event, and what to measure next
    # (assurance.economics.paths_api and measure_next_api, spec sections 55 and 56).
    "deployment-economics-paths": {
        "GET": "shows which recorded weaknesses lead to a costly event and which repairs cut the ways, and records nothing; it "
        "starts and stops nothing. It runs only in a free economics run slot, taken without waiting "
        "(assurance.economics.capacity), and is answered 503 economics_capacity at once when none is free; no stop "
        "takes a slot",
    },
    "deployment-economics-measure-next": {
        "POST": "works out which unknown would most change a decision once it is known, and records nothing; it starts and "
        "stops nothing. It runs only in a free economics run slot, taken without waiting, as above",
    },
    # How often each event of a scenario comes, and how much the AI may do alone
    # (assurance.economics.occurrence_api): a statement recorded, or read.
    "deployment-economics-scenario-occurrence": {
        **_get(),
        "POST": "records a scenario version's one statement of how often its events come and the level of oversight its "
        "owner chose: an economics record, append-only; it changes no approval and starts and stops nothing",
    },
    # An event's yearly frequency counted from the deployment's own records
    # (assurance.economics.frequency_evidence_api): a statement recorded, or read.
    "deployment-economics-scenario-frequency-evidence": {
        **_get(),
        "POST": "records a scenario version's one statement of how often an event comes, counted from the deployment's own "
        "records: an economics record, append-only; it reads those records, changes none, and starts and stops nothing",
    },
    # What was read from outside beside one deployment (assurance.economics.outside_evidence_api):
    # exploited holes and providers' outages. Three reads; they write nothing and send nothing.
    "deployment-economics-exploited-holes": _get(),
    "deployment-economics-provider-outages": _get(),
    "deployment-economics-scenario-exploited-holes": _get(),
    # What falls together when one provider falls (assurance.economics.provider_concentration_api,
    # spec section 46). One read; it writes nothing and draws nothing.
    "deployment-economics-provider-concentration": _get(),
    # What an insurance policy says of AI (assurance.economics.insurance_check_api, spec section 47).
    "deployment-economics-insurance-check": {
        "GET": _READ,
        "POST": "records the wording of a policy that a person typed in, with its place and its renewal: an economics "
        "record, append-only; it changes no figure, and starts and stops nothing",
    },
    # The data-health route (assurance.economics.health_api, step 10): feed sources'
    # freshness read. Economics records only, and it writes nothing.
    "deployment-economics-data-health": _get(),
    # Step 11's context routes (assurance.economics.health_api): a prefill suggestion
    # and a scenario's enforcement precedents. Economics reads only; they write nothing.
    "deployment-economics-suggestions": _get(),
    "deployment-economics-scenario-precedents": _get(),
    # The normalization route (assurance.economics.health_api, step 12): one amount
    # normalized for a deployment over the source versions a run of it may use. Reads
    # economics rows only, holds no lock and no transaction, and writes nothing.
    "deployment-economics-normalization": _get(),
    # The portfolio (assurance.economics.portfolio_api, E5): a deployment's scenarios
    # totalled from their draws, its report, and its authored correlation groups.
    # Economics records only.
    "deployment-economics-portfolio": _get(),
    "deployment-economics-portfolio-simulate": {
        "POST": "totals an Economic Exposure portfolio of a deployment's scenarios from their draws, or returns the "
        "one recorded for the same inputs: economics records, append-only; it starts and stops nothing",
    },
    "deployment-economics-portfolio-groups": {
        "GET": _READ,
        "POST": "records an authored version of a deployment's correlation group, or returns the one recorded the "
        "same: economics records, append-only; it starts and stops nothing",
    },
    # What abuse costs, in four columns (assurance.economics.abuse_costs_api, spec section
    # 39): a POST because the customer's figures come in its body. It writes no row.
    "deployment-economics-abuse-costs": {
        "POST": "returns the figures a customer states for a period beside an approved scenario version's own run, "
        "in four columns that are never added; it writes nothing, and starts and stops nothing",
    },
    # What people state by hand (assurance.economics.stated_api): the lines an owner accepts
    # and the ledger of real losses. Economics records only; no stop, claim or release reads them.
    "deployment-economics-tolerance": {
        "GET": _READ,
        "POST": "records a line an owner accepts, which counts only once a second person confirms it: economics "
        "records, append-only; nothing decides by it, and it starts and stops nothing",
    },
    "deployment-economics-tolerance-confirm": {
        "POST": "records the second person of an accepted line: economics records, append-only; it starts and stops "
        "nothing",
    },
    "deployment-economics-losses": {
        "GET": _READ,
        "POST": "records what a real incident cost, or a correction of it: economics records, append-only; it "
        "starts and stops nothing",
    },
    "deployment-economics-loss-confirm": {
        "POST": "records the second person of a loss entry: economics records, append-only; it starts and stops "
        "nothing",
    },
    # Forecasts kept before their period begins (assurance.economics.forecast_api) and held
    # against the ledger after it. Economics records only; no stop, claim or release reads them.
    "deployment-economics-forecasts": {
        "GET": _READ,
        "POST": "keeps the result in force as the forecast of a period that has not begun: economics records, "
        "append-only; for a quarter it draws a stored run once more, within a run slot, and it starts and stops nothing",
    },
    "deployment-economics-forecast-complete": {
        "POST": "records that every loss of a forecast's period is in the ledger, which counts only once a second "
        "person confirms it: economics records, append-only; it starts and stops nothing",
    },
    "deployment-economics-forecast-complete-confirm": {
        "POST": "records the second person of such a statement: economics records, append-only; it starts and stops "
        "nothing",
    },
    # The reading desk (assurance.economics.reading.api): what is read from outside for the
    # economics part. No route starts a round, and nothing a stop runs through reads a row.
    "economics-reading-sources": _get(),
    "economics-reading-rounds": _get(),
    "economics-reading-records": _get(),
    "economics-reading-licence-reviews": {
        "POST": "records what an admin found in the licence of a published source: an append-only record, checked "
        "first and written by one insert; it sends nothing, and starts and stops nothing",
    },
    "economics-reading-switch": {
        "POST": "records whether an admin lets a published source be read by the next round: an append-only record, "
        "checked first and written by one insert; it sends nothing, and starts and stops no engine and no scan",
    },
    # The collection of incidents that happened to others (assurance.economics.reading.incident_api).
    # It holds nothing of a deployment, and nothing a stop runs through reads a row.
    "economics-incidents": {
        "GET": _READ,
        "POST": "records a report about an incident that happened to somebody else: append-only records; it sends "
        "nothing, and starts and stops nothing",
    },
    "economics-incidents-use": _get(),
    "economics-incident": _get(),
    "economics-incident-drafts": {
        "POST": "records a draft made from a penalty that was read before: append-only records; it sends nothing, and "
        "starts and stops nothing",
    },
    "economics-incident-accept": {
        "POST": "records that a person read and accepted such a draft: an append-only record; it starts and stops nothing",
    },
    "economics-incident-reports": {
        "POST": "records a further report of an incident that happened to somebody else: append-only records; it sends "
        "nothing, and starts and stops nothing",
    },
    "economics-incident-losses": {
        "POST": "records an amount such a report states, or its correction: an append-only record; it starts and stops "
        "nothing",
    },
    "economics-incident-facts": {
        "POST": "records what is known of such an incident: an append-only record; it starts and stops nothing",
    },
    "economics-incident-join": {
        "POST": "records that two such entries are one incident: an append-only record; it starts and stops nothing",
    },
    # The two watches over what changes outside (assurance.economics.reading.watch_api), and what
    # they mean beside one deployment's own records (assurance.economics.reading.ahead_api). Spec section
    # 49. Nothing a stop runs through reads a row of them.
    "economics-watches": {
        "GET": _READ,
        "POST": "records a published change of insurance or a new duty to report, as an admin read it: an append-only "
        "record; it sends nothing, and starts and stops nothing",
    },
    "economics-watch": _get(),
    "economics-watch-drafts": {
        "POST": "records a draft made from a filing or a rule that was read before: an append-only record; it sends "
        "nothing, and starts and stops nothing",
    },
    "economics-watch-accept": {
        "POST": "records what a person read in such a draft: an append-only record; it starts and stops nothing",
    },
    "deployment-economics-insurance-watch": _get(),
    "deployment-economics-about": {
        "GET": _READ,
        "POST": "records the industry, countries and kinds of system a person states of a deployment: an append-only "
        "record; it changes no figure, and starts and stops nothing",
    },
    "deployment-economics-duties": _get(),
    "deployment-economics-dates-ahead": _get(),
    # Which costs rise together, a value from a money test, and what the news from outside means for
    # one deployment (assurance.economics.together_api, .money_tests_api, .reading.concerns_api). Spec
    # sections 51 to 52. Nothing a stop runs through reads a row of them.
    "deployment-economics-scenario-together": {
        "GET": _READ,
        "POST": "records a scenario version's one statement of which costs rise together: an economics record, "
        "append-only; it starts and stops nothing",
    },
    "deployment-economics-measured-values": {
        "GET": _READ,
        "POST": "records one value of a money test that a person chose for a deployment: an economics record, "
        "append-only; it changes no figure, and starts and stops nothing",
    },
    "deployment-economics-concerns": _get(),
    "deployment-economics-other-names": {
        "GET": _READ,
        "POST": "records the other names a person states for a deployment's suppliers: an append-only record; it changes "
        "no figure, and starts and stops nothing",
    },
    # What new evidence says of a figure, measured times, and several systems in one figure
    # (assurance.economics.learning_api, .company_api). Spec sections 57 to 59. A drill's time is
    # written down afterwards; nothing a stop runs through reads a row of them.
    "deployment-economics-scenario-learning": {
        "GET": _READ,
        "POST": "records what a person decided about new evidence for a figure: an economics record, append-only; it "
        "changes no figure, and starts and stops nothing",
    },
    "deployment-economics-scenario-hour-less": {
        "POST": "draws what one hour less is worth, in an economics run slot; it records nothing, and starts and stops nothing",
    },
    "deployment-economics-speeds": {
        "GET": _READ,
        "POST": "records one time that a person measured in a drill or an exercise, after it: an append-only record; it "
        "starts and stops nothing, and no stop waits for it",
    },
    "deployment-economics-company": {
        "GET": _READ,
        "POST": "draws several systems of one customer into one figure, in an economics run slot, and records it; it starts "
        "and stops nothing",
    },
    "deployment-economics-company-confirm": {
        "POST": "records the second person of an accepted line: an economics record; it starts and stops nothing",
    },
    # Published values a person took over, the releases of starting values, and what one scenario took
    # from them (assurance.economics.reading.starting_api, assurance.economics.reading.used_api). Spec
    # sections 61 and 62. The first two hold nothing of a deployment. Nothing a stop runs through reads a row.
    "economics-outside-values": {
        "GET": _READ,
        "POST": "records a published value an admin typed in with its page: an append-only record; it sends nothing, and "
        "starts and stops nothing",
    },
    "economics-outside-value-take": {
        "POST": "records a value taken over from what was read before: an append-only record; it sends nothing, and starts "
        "and stops nothing",
    },
    "economics-outside-value-beside": _get(),
    "economics-outside-value": _get(),
    "economics-starting-values": {
        "GET": _READ,
        "POST": "records a release of starting values, made from what happened to others: an append-only record; it changes "
        "no scenario, and starts and stops nothing",
    },
    "economics-starting-preview": {
        "POST": "says what such a release would hold; it records nothing, and starts and stops nothing",
    },
    "economics-starting-release": _get(),
    "economics-starting-confirm": {
        "POST": "records the second person of such a release: an append-only record; it starts and stops nothing",
    },
    "economics-starting-withdraw": {
        "POST": "records that such a release was withdrawn, and why: an append-only record; it changes no scenario, and "
        "starts and stops nothing",
    },
    "deployment-economics-scenario-outside-values": _get(),
    "deployment-economics-scenario-outside-worth": {
        "POST": "draws what a newer outside value would change, in an economics run slot; it records nothing, and starts and "
        "stops nothing",
    },
    "deployment-economics-ai-prices": {
        "GET": _READ,
        "POST": "records which price of an AI model a scenario was reckoned with: an append-only record; it changes no "
        "figure, and starts and stops nothing",
    },
    # A deployment's legal obligations (assurance.legal_api; the owner's freeze exception
    # 22, 14 Oct): read by any role, recorded and superseded by an admin. A change flags
    # the bound deployments' current claims for a materiality review through
    # assurance.legal and judges none; a review merely pending caps no decision. Nothing
    # a stop reads, and a recorder is a nullable link, so removing an operator is never
    # held back by one.
    "deployment-legal-obligations": {
        "GET": _READ,
        "POST": "records a legal obligation binding the deployment and flags its current claims for a materiality "
        "review, judging none: legal records, append-only; it starts and stops nothing",
    },
    "deployment-legal-obligation": _get(),
    "deployment-legal-obligation-supersede": {
        "POST": "records the next version of a legal obligation, which supersedes it, and once it commits flags "
        "every bound deployment's current claims for a materiality review, one deployment per short transaction, "
        "judging none: legal records, append-only; it starts and stops nothing",
    },
    # The rule map (assurance.rule_map_api): a file a person put here, read by an admin. No
    # stop reads it, and it reads no table.
    "rule-map": _get("reads the rule map kept in memory and the state of each rule today: a read that changes nothing"),
    "rule-map-export": _get("renders the rule map as a PDF or JSON document: a read that changes nothing"),
    # The assurance records (assurance.records.api): lists fixed before they are answered,
    # their answers, and what a run measured. Read by any role, written by an admin. No stop reads, writes or
    # waits for one (tests/test_no_stop_waits_on_an_assurance_record.py).
    "deployment-fixed-lists": {
        "GET": _READ,
        "POST": "fixes the next version of one of a deployment's lists: an append-only record, checked first and "
        "written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-fixed-list-answers": {
        "GET": _READ,
        "POST": "records an answer to one item of a fixed list: an append-only record, checked first and written by "
        "one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-measured-runs": {
        "GET": _READ,
        "POST": "records what a run measured, as its counts: an append-only record, checked first and written by one "
        "insert; it starts and stops no run, and the release decision does not read it",
    },
    "deployment-people-counts": {
        "GET": _READ,
        "POST": "records how many people an incident affects, as counts: an append-only record, checked first and "
        "written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-outcome-measures": _get(
        "reads time to find, time to answer and wrong alarms from what is recorded: it writes nothing, and starts and "
        "stops nothing"
    ),
    "deployment-defense-numbers": _get(
        "reads how well the defenses worked, in counts of what is recorded: it writes nothing, and starts and stops nothing"
    ),
    "deployment-finding-beginnings": {
        "GET": _READ,
        "POST": "records when a person says a finding's weakness began, or who found it first: an append-only record, "
        "checked first and written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-paired-runs": {
        "GET": _READ,
        "POST": "records a list of cases run on two versions: an append-only record, checked first and written by one "
        "insert; it starts and stops no run, and the release decision does not read it",
    },
    "deployment-supplier-sheets": {
        "GET": _READ,
        "POST": "records what one supplier holds of a customer's data: an append-only record, checked first and written "
        "by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-supplier-sheet-text": {"GET": _READ},
    "deployment-supplier-fields": {"GET": _READ},
    "deployment-collected-records": {
        "GET": _READ,
        "POST": "records what a collector saw a copy of some software run, as it was signed: an append-only record, "
        "checked first and written by one insert; it starts and stops nothing, and the release decision does not "
        "read it",
    },
    "deployment-remediation-receipt": _get(),
    "deployment-copy-tables": {
        "GET": _READ,
        "POST": "records which copies of a planted value were read and what each holds: an append-only record, checked "
        "first and written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-copy-table": {"GET": _READ},
    "deployment-failure-cards": {
        "GET": _READ,
        "POST": "records who mends a failure and who looks after the customer: an append-only record, checked first and "
        "written by one insert; it moves no finding, starts and stops nothing, and the release decision does not read it",
    },
    "deployment-devices": {
        "GET": _READ,
        "POST": "records what a device should be set to: an append-only record, checked first and written by one insert; "
        "nothing is sent to a device, and it starts and stops nothing",
    },
    "deployment-device-reports": {
        "GET": _READ,
        "POST": "records what somebody read at a device, or a test of its alarm: an append-only record, checked first and "
        "written by one insert; nothing is asked of a device, and it starts and stops nothing",
    },
    "deployment-outside-reports": {
        "GET": _READ,
        "POST": "records what a tool of the customer's own said, as its lines: an append-only record, read within "
        "bounds and written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-outside-report": {
        "GET": _READ,
        "POST": "records which test of ours has something to say of one line of such a report: an append-only record "
        "written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-repair-plans": {
        "GET": _READ,
        "POST": "records a version of the plan of a repair: an append-only record written by one insert; it starts, "
        "stops and changes nothing, and no stop waits for a plan",
    },
    "deployment-repair-plan-text": {"GET": _READ},
    "deployment-repair-plan-acts": {
        "POST": "records that a named person said yes to a plan, that a thing is so, or that an access was taken back "
        "already: it takes no access back itself, and no revoke waits for it",
    },
    "deployment-repair-tries": {"GET": _READ},
    "deployment-stage-coverage": {"GET": _READ},
    "deployment-recoveries": {
        "GET": _READ,
        "POST": "records a person's word on one part of an incident's way back to service: an append-only record written "
        "by one insert; it brings nothing back, takes nothing down, and no stop or revoke waits for it",
    },
    "deployment-recovery-acts": {
        "POST": "records that a named person accepted a gate that is not open, or that a step of a runbook was done: an "
        "append-only record written by one insert; it does no step itself",
    },
    "deployment-recovery-text": {"GET": _READ},
    "deployment-own-incidents": {
        "GET": _READ,
        "POST": "records a person's word on one part of an incident in our own products: an append-only record written "
        "by one insert; saying that something was stopped or contained stops and contains nothing",
    },
    "deployment-own-incident-text": {"GET": _READ},
    "deployment-attributions": {
        "GET": _READ,
        "POST": "records a person's word on one step of who was behind an incident: an append-only record written by one "
        "insert; it accuses, blocks and reports nobody",
    },
    "deployment-attribution-yes": {
        "POST": "records a named person's yes to naming a person or to handing a package over, until an end: an "
        "append-only record written by one insert; it sends nothing",
    },
    "deployment-handover-packages": {
        "GET": _READ,
        "POST": "puts together what would be handed to police or an insurer: an append-only record written by one insert; "
        "it is sent to nobody",
    },
    "deployment-handover-text": {"GET": _READ},
    "deployment-connections": {
        "GET": _READ,
        "POST": "records which connections lead into a deployment: an append-only record written by one insert; it opens "
        "and closes no connection",
    },
    "deployment-connection-looks": {
        "POST": "records that somebody looked at one connection, or could not: an append-only record written by one insert",
    },
    "deployment-incident-records": {
        "GET": _READ,
        "POST": "records one checked document about an incident after the event: an append-only record written by one "
        "insert; the times of a response in it are what people read off, and it restricts nothing",
    },
    "deployment-incident-record-text": {"GET": _READ},
    "deployment-dependents": {
        "GET": _READ,
        "POST": "records a person's word on what uses a key or a name, on how far its change has come, or on what its issuer "
        "answered: an append-only "
        "record written by one insert; it turns no key off, and a revoke neither reads it nor waits for it",
    },
    "deployment-dependents-text": {"GET": _READ},
    "deployment-incident-keys": {"GET": _READ},
    "deployment-money-ways": {
        "GET": _READ,
        "POST": "records one way software can send money, and who approves on it: an append-only record written by one "
        "insert; it sends, holds and approves no payment, and no stop reads it",
    },
    "deployment-repair-objects": {
        "GET": _READ,
        "POST": "records which exact objects a repair is of: an append-only record written by one insert; it changes none",
    },
    "deployment-data-destinations": {
        "GET": _READ,
        "POST": "records which outside systems a system's records may be sent to: an append-only record written by one "
        "insert; no stop asks it, and the notice a pause sends out goes whether or not it can be read",
    },
    "deployment-outages": {
        "GET": _READ,
        "POST": "records how much work a customer got done while a system of theirs was out: an append-only record written "
        "by one insert; it brings nothing back",
    },
    "deployment-outage-orders": {
        "GET": _READ,
        "POST": "records the orders a customer counted hour by hour around an outage: an append-only record, read within "
        "bounds and written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-trace-stores": {
        "GET": _READ,
        "POST": "records who can read what one AI was asked, as a customer read it out of the store that keeps it: an "
        "append-only record written by one insert; it takes nobody's access away, and the release decision does not read it",
    },
    "deployment-trace-store-rows": {"GET": _READ},
    "deployment-agreement": {
        "GET": _READ,
        "POST": "records under which agreement a system is tested: an append-only record written by one insert; it permits "
        "nothing, turns no gate's mode, and a customer may stop at any time whatever it says",
    },
    "deployment-crossovers": {
        "GET": _READ,
        "POST": "records the same cases run while a gate only watched and while it held back: an append-only record written "
        "by one insert; it runs no case and turns no gate's mode",
    },
    "deployment-crossover": {"GET": _READ},
    "systems-without-an-agreement": {"GET": _READ},
    "deployment-trace-store-findings": {
        "POST": "makes findings of what the recorded lists of who can read a store show, and refreshes the decision with "
        "them; it takes nobody's access away and pauses nothing",
    },
    "deployment-workflow-packages": {
        "GET": _READ,
        "POST": "puts together what is on record of one workflow for somebody outside: read within a bound "
        "of time, from one snapshot only where no stop waits for one, and written by one insert; it starts and stops nothing, and no stop reads it",
    },
    "deployment-workflow-package": {"GET": _READ},
    "deployment-workflow-package-file": {"GET": _READ},
    "deployment-workflow-package-page": {"GET": _READ},
    "deployment-workflow-package-decisions": {
        "POST": "records what a person of the customer decided on one package: an append-only record written by one insert; "
        "it moves no release decision and lets nothing run",
    },
    "deployment-advisory-updates": {"GET": _READ},
    "sector-words": _get(),
    "scan-permissions": _get(),
    "scan-permissions-history": _get(),
    "scan-permissions-default": {
        "PUT": "sets what holds for every scan: one added row. Off keeps a new scan from starting and ends none that "
        "runs; no stop reads it or waits for it",
    },
    "scan-permissions-scan": _get(),
    "scan-permissions-scan-setting": {
        "PUT": "sets what one scan may do: one added row. It ends no scan, and no stop reads it or waits for it",
    },
    "scan-permissions-system-setting": {
        "PUT": "sets whether one system opens tickets by itself: records one added row and writes its switch; switching them "
        "off at once is deployment-dispatch-policy PUT, which is a stop",
    },
    "scan-permissions-customer-setting": {
        "PUT": "sets whether the chat assistant may read one customer's alerts: one added row. It ends no scan, and no "
        "stop reads it or waits for it",
    },
    "contracts": {
        "GET": _READ,
        "POST": "records a customer's signed contract: one added row. It starts nothing, and no stop reads it",
    },
    "contracts-take-back": {
        "POST": "records what a customer takes back: one added row, in force with it. It ends no scan (Stop does), and "
        "no stop reads it or waits for it",
    },
    "contracts-engagements": _get(),
    "weakened-guards": {
        "GET": _READ,
        "POST": "notes a change of a guard after it was made: one added row. It undoes nothing, and no stop reads it",
    },
    "weakened-guards-seen": {
        "POST": "notes that a second person looked at such a change: one added row. It undoes nothing, and no stop reads it",
    },
    "deployment-result-parts": {
        "GET": _READ,
        "POST": "records which version of a part is in use: an append-only record written by one insert; it changes no part",
    },
    "deployment-result-footings": {
        "POST": "records which parts a test's result rests on: an append-only record written by one insert; it runs no test",
    },
    "deployment-retest-owners": {
        "POST": "records who does a retest that is owed, and by when: an append-only record written by one insert",
    },
    # The claims files (claimsfile.api): signed records of what may be said outward, read
    # and recorded by an admin. Nothing a stop runs through reads one or waits for one
    # (tests/test_no_stop_waits_on_a_claims_file.py).
    "claims-file-versions": {
        "POST": "records the next signed version of a claims file, which says what may be said outward: "
        "an append-only record, checked first and written by one insert; it starts and stops nothing",
    },
    # The handovers (assurance.handovers): what this service and the other side of a pair hand
    # each other, signed. They ask the stops before anything goes out or is taken on. No stop
    # reads, waits for or knows of them (tests/test_a_handover_obeys_the_stop.py).
    "handovers-out": {"GET": "reads out to the other side of a pair what a person said yes to, and records that it was fetched; "
                      "stopped or not known, it gives nothing"},
    "handovers": _get(),
    "handover": _get(),
    "handover-words": _get(),
    "handover-offers": _get(),
    "handover-drafts": {"POST": "writes a draft for a person to read: it leaves nothing and starts nothing"},
    "handover-answer": {"POST": "writes a draft of an answer for a person to read: it leaves nothing and starts nothing"},
    "handover-yes": {"POST": "records a person's yes to one signed document, which the other side may then fetch: it "
                     "authorizes no work, and a stop ends it"},
    "handover-take-back": {"POST": "records that a yes was taken back before anything was fetched; it stops no work"},
    "handover-take-on": {"POST": "records that a person took a thread on: it starts no scan and changes no finding"},
    "handover-not-for-us": {"POST": "records that a person declined a thread, and drafts the no: it stops no work"},
    # What several customers' tries showed together: it orders a proposal, and no stop reads it.
    "lessons": _get(),
    "lessons-hold": {"POST": "records that a lesson is held, so that a proposal has its shipped order again: it holds no work"},
    "lessons-count-again": {"POST": "records that a held lesson counts again for the order of a proposal; it starts nothing"},
    "handover-proposed": _get(),
    "handover-learned": _get(),
    "handover-learned-allow": {"POST": "records whether a customer's contract lets its tries count for others"},
    "handover-learned-back": {"POST": "records that such a yes was taken back; it stops no work"},
    # What is on record of a deployment's AI parts and of the secrets found in what was
    # handed in; reads.
    "deployment-ai-stack": _get(),
    # Promised fixes, watched to their day (assurance.advisories.watch). No stop reads,
    # writes or waits for one.
    "deployment-fix-promises": {
        "GET": _READ,
        "POST": "records what somebody said of when a fix will be out: an append-only record, checked first and "
        "written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "deployment-fix-promise-looks": {
        "GET": _READ,
        "POST": "records what a person saw when they looked for a promised fix: an append-only record, checked first "
        "and written by one insert; it starts and stops nothing, and the release decision does not read it",
    },
    "claims-file-version": _get(),
    "claims-file-current": _get(),
    "deployment-ai-bom": _get(),
    "deployment-declared-architecture": {"GET": _READ, "PUT": _CONFIG},
    "deployment-bom-drift": _get(),
    "deployment-record-bom-drift": {"POST": _EVIDENCE},
    "deployment-compliance": _get(),
    "deployment-business-impact": _get(),
    "deployment-vendor-assurance": _get(),
    "deployment-executive-summary": _get(),
    "deployment-operational-assurance": _get(),
    "deployment-operational-risk": _get(),
    "deployment-assurance-packs": _get(),
    "deployment-assurance-pack": _get(),
    "deployment-assurance-claims": _get(),
    "deployment-recompute-claims": {"POST": _REFRESH},
    "deployment-retest-requirements": _get(),
    "deployment-decision-support": _get(),
    # The histories behind the approved-workflows, authority-chains and decision-support
    # reads (assurance.history_reads, field guide G10): approval versions, tool contracts
    # and their bindings, and the decision's transitions, each read as recorded. GET only;
    # they write, recompute and repair nothing.
    "deployment-approval-history": _get(),
    "deployment-tool-contracts": _get(),
    "deployment-tool-contract-bindings": _get(),
    "deployment-decision-history": _get(),
    # The graph's edge history and one recorded chain with what its hops were read
    # against (assurance.edge_history_reads, assurance.authority_chain_records): the
    # edges in force at an instant, every change of one edge, and one chain. GET only;
    # they write, lock, recompute and repair nothing.
    "deployment-edge-history": _get(),
    "deployment-edge-history-changes": _get(),
    "deployment-authority-chain": _get(),
    # The recorded chains that cite one observed effect (assurance.authority_chain_records):
    # GET only; it writes, locks, recomputes and repairs nothing.
    "deployment-citing-chains": _get(),
    # A deployment's recovery records (assurance.recovery_record, SPINE SP-1): each
    # incident's steps as recorded. GET only; it records, derives and repairs nothing.
    "deployment-recovery-records": _get(),
    "deployment-coverage-manifest-view": _get(),
    # Until when each kind of record arrived (assurance.watched). GET only; it writes nothing.
    "deployment-watched": _get(),
    # Who was watching (assurance.watching). Silence stops nothing here, and a beat moves no decision.
    "deployment-expected-watchers": {
        "GET": _READ,
        "POST": "records which watchers a person says should be heard, and how often: it starts and stops nothing",
    },
    "deployment-beats": {
        "POST": "records that a watcher was running, by this service's clock: it starts and stops nothing"
    },
    "deployment-last-hours": _get(),
    "deployment-all-last-hours": _get(),
    "deployment-revalidation-plan": _get(),
    "deployment-check-invalidations": {
        "POST": (
            "re-runs the invalidation engine: a refresh; the operator's own take-down "
            "of a claim is the claim transition"
        )
    },
    "deployment-latent-conditions": _get(),
    "retest-requirement-list": _get(),
    "retest-requirement-detail": _get(),
    "finding-list": _get(),
    "finding-detail": {
        "GET": _READ,
        "PUT": "edits a finding's tracked fields: tracking work, not stopping it",
        "PATCH": "edits a finding's tracked fields: tracking work, not stopping it",
    },
    "finding-remediation": _get(),
    "finding-incident-pack": _get(),
    "finding-vendor-packet": _get(),
    "finding-remediation-transition": {
        "POST": "moves a finding's remediation state: tracking work, not stopping it"
    },
    "finding-remediation-assign": {"POST": "assigns a finding's owner: tracking work, not a stop"},
    "finding-closure-evidence": {
        "POST": "the engine service records a retest run's evidence: it closes nothing and stops nothing"
    },
    # A retest check (assurance.retest_checks): the engine's retest verdict, pulled by
    # this backend and recorded against the finding it was retested for. Not closure
    # evidence; it closes nothing. The engine is read before and outside any transaction,
    # and the write is one row of its own table.
    "finding-retest-checks": _get(),
    "finding-status-changes": _get(),
    "finding-retest-checks-collect": {
        "POST": (
            "collects a finished retest run's verdict from the engine and records it: a read of the engine "
            "and a write of this record; it starts and stops nothing"
        )
    },
    "finding-assignable": _get(),
    "finding-repair-contracts": {
        "GET": _READ,
        "POST": "records a new version of a finding's repair contract: tracking work, not stopping it",
    },
    # Receipt v3's data, collected from what this backend records
    # (assurance.recovery_collection): a read.
    "finding-recovery-collection": _get(),
    # A property of a finding's repair, recorded by the engine's retest evidence or an
    # admin (assurance.repair_states): one append-only row; it moves no decision, finding
    # or engine, and starts or stops nothing.
    "finding-repair-verifications": {
        "POST": "records one property of a finding's repair: a record of a retest, not a stop",
    },
    # A finding's recovery record (assurance.recovery_record, SPINE SP-1): its steps read,
    # and the next ones recorded, with the owner's acceptance. Its own append-only table;
    # it reads signed permits and receipts and moves no decision, finding or engine.
    "finding-recovery-record": {
        "GET": _READ,
        "POST": "records the next steps of a finding's recovery and the owner's acceptance: recovery records, "
        "append-only; it starts and stops nothing",
    },
    # A finding's scope revisions (assurance.incident_scope, SPINE SP-3): every revision
    # read, and the next one recorded. Its own append-only table; a recovery record reads
    # it, and it moves no decision, finding or engine.
    "finding-scope-revisions": {
        "GET": _READ,
        "POST": "records the next revision of an incident's scope: scope revisions, append-only; it starts and "
        "stops nothing",
    },
    # A finding's signed recovery receipts (assurance.recovery_receipts, SPINE SP-4, part
    # 2b): every receipt read and verified again, and the next one issued. Its own
    # append-only table; the engine is asked to sign a document and nothing else, and no
    # decision, finding, record or engine run moves.
    "finding-recovery-receipts": {
        "GET": _READ,
        "POST": "issues a signed recovery receipt: its own append-only table; it starts and stops nothing",
    },
    "finding-recovery-receipts-head": _get(),
    "provider-list": {"GET": _READ, "POST": "creates a provider record: configuration that starts and stops nothing"},
    "provider-detail": {
        "GET": _READ,
        "PUT": "edits a provider record: configuration that starts and stops nothing",
        "PATCH": "edits a provider record: configuration that starts and stops nothing",
    },
    "provider-assertion-list": {"GET": _READ, "POST": _EVIDENCE},
    "provider-assertion-detail": {
        "GET": _READ,
        "PUT": _EVIDENCE,
        "PATCH": _EVIDENCE,
        "DELETE": "deletes a provider's assertion: evidence, which starts and stops nothing",
    },
    "unknown-list": _get(),
    "unknown-detail": {
        "GET": _READ,
        "PUT": "records how an unknown asset was resolved: evidence that stops nothing",
        "PATCH": "records how an unknown asset was resolved: evidence that stops nothing",
    },
    "detection:defender-text-scan": {"POST": "submits text an analyst wants inspected: log analysis, not a stop"},
    "detection:defender-file-scan": {"POST": "submits a file an analyst wants inspected: log analysis, not a stop"},
    "detection:defender-list": _get(),
    "detection:defender-detail": _get(),
    "detection:cve-classify": {"POST": "asks the engine to classify a CVE: analysis that stops nothing"},
    "detection:cve-list": _get(),
    "detection:cve-detail": _get(),
    "detection:cve-pdf": _get("renders a CVE report as a PDF: a read that changes nothing"),
    "detection:cve-email": {"POST": "emails a CVE report to its recipients: it stops nothing"},
    "failsafe:audit": _get(),
    "pentest:run_pentest_scan": {"POST": "launches a scan: the work a stop would stop"},
    "pentest:run_llm_pentest_scan": {"POST": "launches a scan: the work a stop would stop"},
    "pentest:list_pentest_scans": _get(),
    "pentest:detail_pentest_scan": _get(),
    "pentest:reconcile_pentest_scan": {
        "POST": (
            "sends a launch whose answer was lost again, with the scan's own key: when the engine "
            "never saw the first send it starts the scan, so it is launch-direction. While a Stop is "
            "owed it only looks the launch up and delivers that Stop, as deliver_owed_stops does"
        )
    },
    "pentest:collect_pentest_scan": {
        "POST": (
            "collects a finished run's record from the engine: a read of the engine and a write "
            "of this record; it starts and stops nothing"
        )
    },
    "pentest:permit_a_retest": {
        "POST": "signs what one retest may do: one added row. It starts nothing and stops nothing",
    },
    "pentest:engine_scan_permissions": _get(
        "tells the engine the newest signed set of a launch. Turning a permission off is not a stop; a stop goes to the "
        "engine by itself and waits for none of this"
    ),
    "pentest:download_scan_pdf": _get("renders a scan report as a PDF: a read that changes nothing"),
    "pentest:download_scan_sarif": _get("writes a scan's findings as a SARIF log: a read that changes nothing"),
    "pentest:resend_scan_email": {"POST": "sends a scan report again by email: it stops nothing"},
    "pentest:pentest_scan_status": _get(),
    "pentest:allowed_pentest_checks": _get(),
    "pentest:engagements": {
        "GET": _READ,
        "POST": "creates an engagement: it grants a scan's authority and withdraws none",
    },
    "pentest:engagement_detail": {
        "GET": _READ,
        "DELETE": (
            "deletes an engagement and with it the record of what was authorised, and is refused while a scan of it "
            "is open; withdrawing a scan's authority is a PATCH to a status that is not running, which is a stop"
        ),
    },
    "pentest:engagement_plan": {"POST": "returns a suggested plan for an engagement; it writes nothing"},
}

#: The admin site's own routes: every one serves any method.
_ADMIN_SITE = {
    "index": "shows the admin's home page: a read",
    "app_list": "lists one app's models in the admin: a read",
    "login": "signs a staff member in to the admin: it issues a session and stops nothing",
    "logout": "signs a staff member out of the admin: it ends a session and stops nothing",
    "password_change": "changes the signed-in staff member's own password: it stops nothing",
    "password_change_done": "shows that a password was changed: a read",
    "jsi18n": "returns the admin's translated JavaScript strings: a read",
    "autocomplete": "returns autocomplete choices for an admin form: a read",
    "view_on_site": "redirects to an object's public page: a read",
    "<catch-all>": "redirects a URL missing its slash, or answers 404: it changes nothing",
    "<redirect>": "redirects an old admin object URL to the object's edit form: it changes nothing",
}

#: Every model registered in the admin, and what its forms change. Each gets
#: the admin's five routes. A stop made here would go through the gateway: the
#: admin is not where stops are made, and the reason names the route that is.
_ADMIN_MODELS = {
    "accounts.customuser": (
        "operator accounts; demoting or removing one is accounts:user-set-role or "
        "accounts:user-detail DELETE, which are stops"
    ),
    "assurance.asset": "a deployment's inventoried assets: records that start and stop nothing",
    "assurance.connectorbinding": "ticket connector credentials: configuration that starts and stops nothing",
    "assurance.databoundary": "a deployment's data boundary: configuration that starts and stops nothing",
    "assurance.decisiondispatchdue": "the owed dispatch record: bookkeeping that starts and stops nothing",
    "assurance.deployment": (
        "deployments; pausing one is deployment-recompute with paused true, which is a stop"
    ),
    "assurance.dispatchattempt": "the dispatch attempt log: records that start and stop nothing",
    "assurance.dispatchpolicy": (
        "dispatch policies; switching automated dispatch off is deployment-dispatch-policy "
        "PUT, which is a stop"
    ),
    "assurance.finding": "findings: tracking records that start and stop nothing",
    "assurance.posturebinding": "posture connector credentials: configuration that starts and stops nothing",
    "assurance.provider": "providers: configuration that starts and stops nothing",
    "assurance.providerassertion": "provider assertions: evidence that starts and stops nothing",
    "assurance.remediationevent": "remediation history: records that start and stop nothing",
    "assurance.repaircontract": "agreed repair contracts, read-only here: records that start and stop nothing",
    "assurance.unknown": "unknown assets: records that start and stop nothing",
    "audit.auditlog": "the audit log: records that start and stop nothing",
    "auth.group": "permission groups: configuration that starts and stops nothing",
    "pentest.engagement": (
        "engagements; withdrawing a scan's authority is pentest:engagement_detail, which is a stop"
    ),
    "pentest.pentestscan": "scan records: results that start and stop nothing",
    "token_blacklist.blacklistedtoken": (
        "spent or revoked refresh tokens, which the refresh writes itself; taking an operator's "
        "access away is accounts:user-set-role or accounts:user-detail DELETE, which are stops"
    ),
    "token_blacklist.outstandingtoken": "issued refresh tokens: records that start and stop nothing",
}

#: A model admin's routes, and what each does.
_ADMIN_MODEL_ROUTES = {
    "changelist": "lists, filters or bulk-edits the admin's",
    "add": "creates one of the admin's",
    "change": "edits one of the admin's",
    "delete": "deletes one of the admin's",
    "history": "shows the change history of one of the admin's",
}


def _admin_routes():
    routes = {f"admin:{name}": {"ANY": reason} for name, reason in _ADMIN_SITE.items()}
    for label, what in _ADMIN_MODELS.items():
        app, model = label.split(".")
        for route, effect in _ADMIN_MODEL_ROUTES.items():
            routes[f"admin:{app}_{model}_{route}"] = {"ANY": f"{effect} {what}"}
    # The custom user admin's password form for another account.
    routes["admin:auth_user_password_change"] = {
        "ANY": "changes another account's password from the admin: it stops nothing",
    }
    return routes


NOT_STOPS.update(_admin_routes())


def _match(request):
    """The route the handler will send ``request`` to, or None for no route."""
    match = getattr(request, "resolver_match", None)
    if match is None:
        try:
            match = resolve(request.path_info, getattr(request, "urlconf", None))
        except Resolver404:
            return None
    return match


def view_name(request):
    """The URL name the handler will route ``request`` to, or None for no route."""
    match = _match(request)
    return None if match is None else match.view_name


def _codec(name):
    try:
        return codecs.lookup(name).name
    except LookupError:
        return None


def _no_duplicates(pairs):
    body = {}
    for key, value in pairs:
        if key in body:
            raise ValueError(f"duplicate key {key!r}")
        body[key] = value
    return body


def _no_constants(name):
    raise ValueError(f"{name} is not JSON")


def _declared(content_type):
    """The type a Content-Type names and the charset it gives, or None for either; both None
    for one longer than :data:`CONTENT_TYPE_LIMIT`, or that could be read two ways.

    It is read here and not by the library's reader of headers. This runs before anybody is
    signed in, on a header anybody can send, so what that reader costs, or raises, for some
    header would be cost or an error in judging a stop. Every header read here is one the view
    reads the same way."""
    if len(content_type) > CONTENT_TYPE_LIMIT:
        return None, None
    kind, *params = content_type.split(";")
    charset = None
    for param in params:
        name, equals, value = param.partition("=")
        name, value = name.strip().lower(), value.strip()
        if not name and not equals:
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        # A quote left over holds a separator or an escape; a starred name is a value in parts.
        if not equals or "*" in name or '"' in value or "\\" in value:
            return None, None
        if name == "charset":
            if charset is not None:
                return None, None
            charset = value
    return kind.strip().lower(), charset


def _body(request):
    """The body in canonical form, or NOT_CANONICAL.

    It reads the raw body, never ``request.data`` (a parse failure there empties
    DRF's data for the view), and at most STOP_BODY_LIMIT bytes of it. A body
    declared longer is not read at all."""
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        # Django reads no body for a length it cannot parse, so the view gets none.
        length = 0
    if length <= 0:
        return {}
    if length > STOP_BODY_LIMIT:
        return NOT_CANONICAL
    content_type, charset = _declared(request.META.get("CONTENT_TYPE") or "")
    if content_type not in _CANONICAL_TYPES:
        return NOT_CANONICAL
    codec = _codec(charset or settings.DEFAULT_CHARSET)
    if codec not in CANONICAL_CODECS:
        return NOT_CANONICAL
    try:
        raw = request.body
    except Exception:  # noqa: BLE001 - a body that cannot be read is not canonical, so not a stop
        return NOT_CANONICAL
    if len(raw) > STOP_BODY_LIMIT:
        return NOT_CANONICAL
    try:
        text = raw.decode(codec)
    except UnicodeError:
        return NOT_CANONICAL
    if content_type == "application/json":
        try:
            data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
        except (ValueError, RecursionError):
            return NOT_CANONICAL
        return data if isinstance(data, dict) else NOT_CANONICAL
    try:
        form = QueryDict(text, encoding=codec)
    except Exception:  # noqa: BLE001 - TooManyFieldsSent and the like: not canonical, so not a stop
        return NOT_CANONICAL
    fields = dict(form.lists())
    if any(len(values) != 1 for values in fields.values()):
        return NOT_CANONICAL
    return {key: values[0] for key, values in fields.items()}


#: Every exempt route: the stops and what keeps an operator able to make one.
EXEMPT_ROUTES = {**STOP_ROUTES, **STOP_ACCESS_ROUTES}

_JUDGED = "_safety_is_stop"


def is_stop(request):
    """Whether ``request`` (a Django ``HttpRequest``) is a stop, or the refresh
    an operator needs to make one; either way exempt from the gateway and the
    throttles.

    A request on no exempt route is not one. The answer is kept on the request,
    so the gateway and the throttles judge it once. A predicate that raises
    makes the request a stop: the predicates never raise on any body (the tests
    feed them every JSON type), so only a defect here can, and a defect here
    must not be what holds a stop back."""
    judged = getattr(request, _JUDGED, None)
    if judged is not None:
        return judged
    verdict = _judge(request)
    try:
        setattr(request, _JUDGED, verdict)
    except AttributeError:
        pass
    return verdict


def is_way_to_a_stop(request):
    """Whether ``request`` is what a person goes through to reach a stop
    (:data:`WAYS_TO_A_STOP`): judged by its route and method alone, whatever it carries."""
    method = (request.method or "").upper()
    return ("GET" if method == "HEAD" else method) in WAYS_TO_A_STOP.get(view_name(request), ())


def stands_before(request):
    """What a way to a stop stands before, in the word the engine is told: ``sign_in``, or
    ``what_to_stop`` for being told who one is and for the reads that show what to stop.
    None for any other request. (``stop`` is the engine's third word. No stop is put to it.)"""
    if not is_way_to_a_stop(request):
        return None
    return "sign_in" if view_name(request) in SIGN_IN_ROUTES else "what_to_stop"


def answer_in_json(request):
    """Have ``request``, a stop, answered in JSON whatever it says it accepts.

    The framework reads that header before the view runs, and answers 406 where nothing it
    writes is in it: a stop with ``Accept: text/plain`` stopped nothing."""
    request.META["HTTP_ACCEPT"] = "application/json"
    request.__dict__.pop("headers", None)  # what was read of the headers before


def _judge(request):
    methods = EXEMPT_ROUTES.get(view_name(request))
    if not methods:
        return False
    method = (request.method or "").upper()
    predicate = methods.get("GET" if method == "HEAD" else method)
    if predicate is None:
        return False
    cache = []

    def read():
        if not cache:
            cache.append(_body(request))
        return cache[0]

    try:
        return bool(predicate(request, read))
    except Exception:  # noqa: BLE001 - a defect in judging must not hold back a stop
        return True

