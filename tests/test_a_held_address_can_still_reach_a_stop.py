"""Nothing the gateway does stands between a person and a stop, whatever address they are at.

A stop never went to the engine, so no answer of its held one back. What comes before a stop
did. With blocking on, the engine refuses every request from an address it holds, and every
request with no address (a server behind a Unix socket passes none). A person who was signed
out there could not sign in, and one who was signed in could not open the list the stop is
pressed on. The stop was free and nobody could reach it.

So the sign-in, and the reads that show a person what to stop (``safety.stops.SHOWN_BY``), are
put to the engine, counted and logged, and never refused, throttled or made to wait. The
sign-in is bounded by its own limits (``safety.sign_in``). Everything else is judged as before:
a promotion, a lift or a launch from a held address is still refused.
"""

from __future__ import annotations

import io
import json
import logging
import threading
import time
import types

import pytest
import requests
import urllib3
from django.http import HttpResponse
from rest_framework.test import APIClient

from audit.middleware import DefenderMiddleware
from safety import stops
from tests.test_no_control_holds_back_a_stop import (  # noqa: F401 - four of them are fixtures
    EVERY_STOP,
    NOT_STOP_REQUESTS,
    POLL_TOKEN,
    SERVED,
    STOP_REQUESTS,
    U,
    _admin,
    _every_stop,
    _request,
    _user,
    configure,
    operator_key,
    rates,
    walk,
)

HELD = "198.51.100.66"
FREE = "203.0.113.9"
ADDRESSES = [pytest.param(HELD, id="a held address"), pytest.param("", id="no address")]
MODES = [pytest.param(True, id="blocking on"), pytest.param(False, id="blocking off")]
PASSWORD = "a-long-passphrase-of-words"  # noqa: S105  # pragma: allowlist secret


@pytest.fixture()
def engine(monkeypatch):
    """The engine as it answers for an address it holds and for a request with none: refused,
    whatever is asked. Any other address is allowed. ``answers`` is what it says instead."""
    said = types.SimpleNamespace(asked=[], answers=None, wait=None)

    def post(_url, json=None, **_kwargs):  # noqa: A002 - requests' own name for it
        said.asked.append(json)
        if said.wait is not None:
            said.wait()
        address = (json.get("ip") or "").strip()
        answer = said.answers or (
            {"allow": True, "action": "allow", "reason": "ok"} if address not in ("", HELD)
            else {"allow": False, "action": "block", "block_seconds": 300,
                  "reason": "ip_temporarily_blocked" if address else "missing_ip"}
        )
        response = requests.Response()
        response.status_code = 200
        response.raw = urllib3.HTTPResponse(
            body=io.BytesIO(json_bytes(answer)), status=200, preload_content=False)
        return response

    monkeypatch.setattr("audit.middleware.outbound.post", post)
    return said


def json_bytes(value) -> bytes:
    return json.dumps(value).encode()


def _until(condition, seconds=5.0) -> bool:
    """Whether ``condition`` came true: the engine is asked about a way to a stop on a thread
    of its own, which the request does not wait for."""
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        threading.Event().wait(0.01)
    return True


def _gateway(configure, blocking):  # noqa: F811 - the fixture, handed on
    configure(DEFENDER_MONITOR_ONLY=not blocking, FAILSAFE_POLL_TOKEN=POLL_TOKEN,
              CYBERENGINE_OPERATOR_KEY="k", DEFENDER_TIMEOUT_SECONDS=2.0)
    return DefenderMiddleware(lambda request: HttpResponse("the view ran"))


def _at(address, user=None):
    client = APIClient(REMOTE_ADDR=address)
    if user is not None:
        client.force_authenticate(user=user)
    return client


# --- Every stop, and the way to it, one route at a time ---------------------------

#: What each read is asked at, for the ways that need a row named in their path.
READS = {
    "accounts:user-me": "/api/accounts/users/me/",
    "gateway-mode": "/api/audit/gateway/",
    "accounts:user-list": "/api/accounts/users/",
    "accounts:user-detail": "/api/accounts/users/7/",
    "claim-list": "/api/assurance/claims/",
    "claim-detail": f"/api/assurance/claims/{U}/",
    "deployment-list": "/api/assurance/deployments/",
    "deployment-detail": f"/api/assurance/deployments/{U}/",
    "deployment-dispatch-policy": f"/api/assurance/deployments/{U}/dispatch-policy/",
    "deployment-economics-scenarios": f"/api/assurance/deployments/{U}/economics/scenarios/",
    "deployment-economics-scenario-overrides":
        f"/api/assurance/deployments/{U}/economics/scenarios/{U}/overrides/",
    "pentest:engagements": "/api/pentest/engagements/",
    "pentest:engagement_detail": "/api/pentest/engagements/7/",
    "pentest:list_pentest_scans": "/api/pentest/scans/",
    "pentest:detail_pentest_scan": f"/api/pentest/scans/{U}/",
    "pentest:pentest_scan_status": f"/api/pentest/scans/{U}/status/",
}
SIGN_IN = ("token_obtain_pair", "POST", "/api/token/", {"username": "op", "password": "x"}, {})
BY_STATEMENT = ("accounts:provider-sign-in", "POST", "/api/accounts/provider-sign-in/", {"id_token": "x"}, {})
SAML = [("accounts:saml-start", "POST", "/api/accounts/saml/start/", {}, {}),
        ("accounts:saml-sign-in", "POST", "/api/accounts/saml/sign-in/", {"saml_response": "x", "attempt": "x"}, {})]
WAYS = [SIGN_IN, BY_STATEMENT, *SAML, *((name, "GET", path, None, {}) for name, path in READS.items())]
NAMED = {"ids": [f"{name}-{method}-{i}" for i, (name, method, *_) in enumerate([*STOP_REQUESTS, *WAYS])]}


@pytest.mark.django_db
@pytest.mark.parametrize("blocking", MODES)
@pytest.mark.parametrize("address", ADDRESSES)
@pytest.mark.parametrize("sample", [*STOP_REQUESTS, *WAYS], **NAMED)
def test_the_gateway_stands_before_no_stop_and_no_way_to_one(configure, engine, sample, address, blocking):  # noqa: F811
    _name, method, path, body, extra = sample
    app = _gateway(configure, blocking)
    answer = app(_request(method, path, body, {**extra, "REMOTE_ADDR": address}))
    assert (answer.status_code, answer.content) == (200, b"the view ran")


@pytest.mark.parametrize("sample", WAYS, ids=[name for name, *_ in WAYS])
def test_the_path_of_each_way_is_the_route_it_is_named_for(sample):
    name, method, path, body, extra = sample
    request = _request(method, path, body, extra)
    assert stops.view_name(request) == name
    assert stops.is_way_to_a_stop(request) and not stops.is_stop(request)


def test_every_way_to_a_stop_is_asked_for_above():
    assert {(name, method) for name, method, *_ in WAYS} == {
        (name, method) for name, methods in stops.WAYS_TO_A_STOP.items() for method in methods}


# --- A new stop is held to it -----------------------------------------------------


def unreachable_stops(stop_routes, shown_by, not_stops, served):
    """Every way the table of stops and the table of what shows them disagree."""
    problems = [f"{name}: a stop, and nothing says which reads show a person what it stops; name them "
                "in safety.stops.SHOWN_BY, or () where none is needed"
                for name in sorted(set(stop_routes) - set(shown_by))]
    problems += [f"{name}: shown, and no stop" for name in sorted(set(shown_by) - set(stop_routes))]
    for name, reads in shown_by.items():
        for read in reads:
            if "GET" not in served.get(read, ()):
                problems.append(f"{name}: shown by {read}, which serves no GET")
            elif "GET" not in not_stops.get(read, {}):
                problems.append(f"{name}: shown by {read}, which is no plain read")
    return problems


def test_every_stop_says_what_shows_it_and_a_new_one_that_does_not_is_refused():
    served = {name: entry["methods"] for name, entry in walk().items()}
    held = (stops.SHOWN_BY, stops.NOT_STOPS, served)
    assert unreachable_stops(stops.STOP_ROUTES, *held) == []
    newer = {**stops.STOP_ROUTES, "deployment-halt": {"POST": stops.always}}
    [problem] = unreachable_stops(newer, *held)
    assert problem.startswith("deployment-halt: a stop, and nothing says")
    # A read named for it that is itself no read, or no route, is refused too.
    for read in ("pentest:run_pentest_scan", "no-such-route"):
        shown = {**stops.SHOWN_BY, "deployment-halt": (read,)}
        assert unreachable_stops(newer, shown, *held[1:]), read


@pytest.mark.django_db
def test_a_stop_route_the_gateway_stands_before_is_seen(configure, engine, monkeypatch):  # noqa: F811
    """The first test above can fail: with one stop out of the exempt set, its own request is
    refused at a held address, and no other one is."""
    left_out = "pentest:stop_pentest_scan"
    monkeypatch.setattr(stops, "EXEMPT_ROUTES", {k: v for k, v in stops.EXEMPT_ROUTES.items() if k != left_out})
    app = _gateway(configure, True)
    refused = {
        name for name, method, path, body, extra in STOP_REQUESTS
        if app(_request(method, path, body, {**extra, "REMOTE_ADDR": HELD})).status_code != 200
    }
    assert refused == {left_out}


# --- What is no way to a stop is held as before -----------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("address", ADDRESSES)
def test_everything_else_from_a_held_address_is_still_refused(configure, engine, address):  # noqa: F811
    app = _gateway(configure, True)
    ways = {(name, method) for name, method, *_ in WAYS}
    refused = 0
    for label, method, path, body, content_type, extra in NOT_STOP_REQUESTS:
        request = _request(method, path, body, {**extra, "REMOTE_ADDR": address}, content_type)
        if (stops.view_name(request), method) in ways:
            continue
        assert app(request).status_code == 403, label
        refused += 1
    assert refused > 25
    for method, path in (("POST", "/api/accounts/users/"), ("GET", "/api/audit/logs/"), ("GET", "/no/such/route/")):
        assert app(_request(method, path, None, {"REMOTE_ADDR": address})).status_code == 403, path


def test_a_way_is_a_way_by_its_method_alone():
    assert not stops.is_way_to_a_stop(_request("POST", "/api/accounts/users/", {}, {}))
    assert not stops.is_way_to_a_stop(_request("DELETE", "/api/pentest/engagements/7/", None, {}))
    assert not stops.is_way_to_a_stop(_request("GET", "/api/token/", None, {}))
    assert not stops.is_way_to_a_stop(_request("GET", "/no/such/route/", None, {}))
    assert stops.is_way_to_a_stop(_request("HEAD", "/api/pentest/scans/", None, {}))


# --- A stop is told by what it does -----------------------------------------------

LONG = "a" * 60_000
#: Stops as somebody might really send one: with nothing in the body where nothing is needed,
#: with a field no view reads, and with far more to say than a reason is stored with.
ODD_STOPS = [
    ("a scan's Stop with an empty body", "POST", f"/api/pentest/scans/{U}/stop/", None),
    ("a scan's Stop with a field nothing reads", "POST", f"/api/pentest/scans/{U}/stop/", {"now": True}),
    ("an operator removed, with a body", "DELETE", "/api/accounts/users/7/", {"why": "left"}),
    ("a pause with a field nothing reads", "POST", f"/api/assurance/deployments/{U}/recompute/",
     {"paused": True, "operator": "me"}),
    ("a pause with a long reason", "POST", f"/api/assurance/deployments/{U}/recompute/",
     {"paused": True, "reason": LONG}),
    ("a revoke with a field nothing reads", "POST", f"/api/assurance/claims/{U}/transition/",
     {"to_status": "revoked", "ticket": 7}),
    ("a revoke with a long note", "POST", f"/api/assurance/claims/{U}/transition/",
     {"to_status": "revoked", "note": LONG}),
    ("a terminate with a field nothing reads", "POST", "/api/failsafe/commands/",
     {"action": "terminate", "engine_id": "e", "urgent": True}),
    ("a stand-down with a long reason", "POST", "/api/failsafe/commands/",
     {"action": "stand_down", "engine_id": "e", "reason": LONG}),
    ("dispatch off, with a field nothing reads", "PUT", f"/api/assurance/deployments/{U}/dispatch-policy/",
     {"enabled": False, "by": "me"}),
    ("an engagement paused, with a field nothing reads", "PATCH", "/api/pentest/engagements/7/",
     {"status": "paused", "ticket": 7}),
    ("a demotion with a field nothing reads", "PATCH", "/api/accounts/users/7/set_role/",
     {"role": "viewer", "ticket": 7}),
]


@pytest.mark.django_db
@pytest.mark.parametrize(("label", "method", "path", "body"), ODD_STOPS, ids=[row[0] for row in ODD_STOPS])
def test_a_stop_with_an_odd_body_is_still_a_stop(configure, engine, label, method, path, body):  # noqa: F811
    app = _gateway(configure, True)
    assert app(_request(method, path, body, {"REMOTE_ADDR": HELD})).status_code == 200, label
    assert engine.asked == [], "a stop was put to the engine"


@pytest.mark.django_db
def test_the_views_make_those_stops(rates, configure, operator_key, engine):  # noqa: F811
    """Passing the gateway is no use if the view then refuses it."""
    from tests.test_no_control_holds_back_a_stop import _claim, _deployment

    configure(DEFENDER_MONITOR_ONLY=False)
    operator = _admin()
    client = _at(HELD, operator)
    dep, base = _deployment(), "/api/assurance"
    for extra in ({"operator": "me"}, {"reason": LONG}, {"note": 5}):
        answer = client.post(f"{base}/deployments/{dep.uuid}/recompute/", {"paused": True, **extra}, format="json")
        assert answer.status_code == 200, (extra, answer.content[:200])
    for extra in ({"ticket": 7}, {"note": LONG}, {"note": 5}, {"note": {"a": 1}}, {"note": None}):
        answer = client.post(
            f"{base}/claims/{_claim(_deployment()).uuid}/transition/", {"to_status": "revoked", **extra}, format="json")
        assert answer.status_code == 200, (str(extra)[:40], answer.content[:200])
        assert answer.data["status"] == "revoked"
    for extra in ({"urgent": True}, {"reason": LONG}):
        answer = client.post(
            "/api/failsafe/commands/", {"action": "terminate", "engine_id": "e-odd", **extra}, format="json")
        assert answer.status_code in (200, 201), (str(extra)[:40], answer.content[:200])


@pytest.mark.django_db
@pytest.mark.parametrize(("content_type", "body"), [
    ("application/json", b'{"paused": true, "reason": "' + b"a" * 70_000 + b'"}'),
    ("application/json", b'{"paused": tru'),
    ("application/json", b'{"paused": true, "paused": false}'),
    ("multipart/form-data; boundary=zz", b"--zz--"),
], ids=["over 64 KiB", "broken", "said twice", "multipart"])
def test_a_body_that_says_neither_is_judged_as_any_other_request(configure, engine, content_type, body):  # noqa: F811
    """As it always was: it is no stop. It waits for the engine's answer, within its deadline,
    and with blocking on it is refused from a held address. A stop never needs such a body."""
    path = f"/api/assurance/deployments/{U}/recompute/"
    request = _request("POST", path, body, {"REMOTE_ADDR": HELD}, content_type)
    assert _gateway(configure, True)(request).status_code == 403
    request = _request("POST", path, body, {"REMOTE_ADDR": HELD}, content_type)
    assert _gateway(configure, False)(request).status_code == 200
    assert len(engine.asked) == 2


# --- It is counted, and never waited for ------------------------------------------


@pytest.mark.parametrize(("answers", "word"), [
    (None, "blocked"),
    ({"allow": True, "action": "throttle", "block_seconds": 30}, "throttled"),
])
def test_what_the_engine_would_have_done_to_a_way_is_logged(configure, engine, caplog, answers, word):  # noqa: F811
    engine.answers = answers
    app = _gateway(configure, True)
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert app(_request(*SIGN_IN[1:4], {"REMOTE_ADDR": HELD})).status_code == 200
        assert _until(lambda: any(f"would have {word}" in row.getMessage() for row in caplog.records))
    [row] = [row.getMessage() for row in caplog.records if "would have" in row.getMessage()]
    assert "POST /api/token/" in row and HELD in row and "way to a stop" in row
    assert [asked["path"] for asked in engine.asked] == ["/api/token/"]


# --- What the engine is told, and what it answers while the gateway only watches ---


def _asked(engine, count=1):
    assert _until(lambda: len(engine.asked) >= count), "the engine was not asked"
    return engine.asked


def test_the_words_sent_are_the_core_s():
    from mythos_core.action_assurance import gate

    from audit import middleware

    assert (middleware.SHADOW, middleware.ENFORCING) == (gate.SHADOW, gate.ENFORCING)


@pytest.mark.parametrize(("blocking", "mode"), [(True, "ENFORCING"), (False, "SHADOW")])
def test_the_engine_is_told_with_every_request_whether_the_gateway_blocks(configure, engine, blocking, mode):  # noqa: F811
    """An engine that is not told takes a gateway as watching, and then holds no address."""
    app = _gateway(configure, blocking)
    app(_request("GET", "/api/audit/logs/", None, {"REMOTE_ADDR": FREE}))
    app(_request(*SIGN_IN[1:4], {"REMOTE_ADDR": FREE}))
    assert [asked["mode"] for asked in _asked(engine, 2)] == [mode, mode]


@pytest.mark.django_db
def test_the_engine_is_told_what_a_request_stands_before(configure, engine):  # noqa: F811
    """``sign_in`` or ``what_to_stop`` for a way to a stop, and null for any other request, so
    that the engine takes this gateway's word. A stop is not put to it at all."""
    app = _gateway(configure, True)
    for sample in WAYS:
        app(_request(*sample[1:4], {"REMOTE_ADDR": FREE}))
    told = {(asked["path"], asked["stands_before"]) for asked in _asked(engine, len(WAYS))}
    assert told == {(path, "sign_in" if name in stops.SIGN_IN_ROUTES else "what_to_stop") for name, _m, path, *_ in WAYS}
    engine.asked.clear()
    app(_request("POST", "/api/pentest/scan/", {"url": "https://x.test"}, {"REMOTE_ADDR": FREE}))
    app(_request("GET", "/no/such/route/", None, {"REMOTE_ADDR": FREE}))
    assert [asked["stands_before"] for asked in engine.asked] == [None, None]
    engine.asked.clear()
    app(_request("POST", f"/api/pentest/scans/{U}/stop/", {}, {"REMOTE_ADDR": FREE}))
    assert engine.asked == []


WOULD = {"allow": True, "action": "allow", "reason": "ok", "mode": "SHADOW", "would_block": True,
         "prevents_dispatch": False, "would_be_held_until": "2027-01-04T10:05:00+00:00"}


@pytest.mark.parametrize("path", ["/api/audit/logs/", "/api/pentest/scans/"], ids=["any request", "a way to a stop"])
def test_what_an_engine_would_have_refused_is_logged_as_that(configure, engine, caplog, path):  # noqa: F811
    """While it is only watched the engine answers ``allow`` and says beside it that a gateway
    that blocks would have refused. That is what the log says, never "allowed" alone."""
    engine.answers = WOULD
    app = _gateway(configure, False)
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert app(_request("GET", path, None, {"REMOTE_ADDR": HELD})).status_code == 200
        assert _until(lambda: any("would have blocked" in row.getMessage() for row in caplog.records))
    [row] = [row.getMessage() for row in caplog.records]
    assert HELD in row and path in row and "held until 2027-01-04T10:05:00+00:00" in row


@pytest.mark.parametrize("odd", ["yes", 1, None, [True]])
def test_a_would_block_that_is_no_boolean_is_not_taken_as_one(configure, engine, caplog, odd):  # noqa: F811
    engine.answers = {**WOULD, "would_block": odd}
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        app = _gateway(configure, True)
        assert app(_request("GET", "/api/audit/logs/", None, {"REMOTE_ADDR": FREE})).status_code == 200
    assert not caplog.records


def test_with_blocking_on_it_is_still_the_answer_that_refuses_and_not_would_block(configure, engine):  # noqa: F811
    """``would_block`` alone refuses nothing: the engine says ``allow`` beside it for a request
    it lets through."""
    engine.answers = WOULD
    app = _gateway(configure, True)
    assert app(_request("GET", "/api/audit/logs/", None, {"REMOTE_ADDR": FREE})).status_code == 200
    engine.answers = {**WOULD, "allow": False, "action": "block", "mode": "ENFORCING"}
    assert app(_request("GET", "/api/audit/logs/", None, {"REMOTE_ADDR": FREE})).status_code == 403


def test_a_way_does_not_wait_for_an_engine_that_does_not_answer(configure, engine):  # noqa: F811
    release = threading.Event()
    engine.wait = lambda: release.wait(10)
    app = _gateway(configure, True)
    try:
        started = time.monotonic()
        for sample in WAYS:
            assert app(_request(*sample[1:4], {"REMOTE_ADDR": HELD})).status_code == 200
        took = time.monotonic() - started
    finally:
        release.set()
    assert took < 1.5, f"{len(WAYS)} requests took {took:.2f}s; one answer is waited for 2 s at most"


def test_a_fault_in_the_gateway_s_own_judging_does_not_hold_a_way_back(configure, engine, monkeypatch, caplog):  # noqa: F811
    app = _gateway(configure, True)
    monkeypatch.setattr(app, "_read_body", lambda *_a, **_k: 1 / 0)
    with caplog.at_level(logging.WARNING, logger="audit.middleware"):
        assert app(_request(*SIGN_IN[1:4], {"REMOTE_ADDR": FREE})).status_code == 200
    assert any("ZeroDivisionError" in row.getMessage() for row in caplog.records)
    with pytest.raises(ZeroDivisionError):  # any other request: a fault is a fault, as before
        app(_request("GET", "/api/audit/logs/", None, {"REMOTE_ADDR": FREE}))


def test_no_more_calls_are_left_running_for_the_ways_than_for_the_rest(configure, engine):  # noqa: F811
    release = threading.Event()
    engine.wait = lambda: release.wait(10)
    configure(DEFENDER_MAX_IN_FLIGHT=2)
    app = _gateway(configure, True)
    try:
        for _ in range(6):
            assert app(_request(*SIGN_IN[1:4], {"REMOTE_ADDR": HELD})).status_code == 200
        assert _until(lambda: len(engine.asked) == 2)
        assert len(engine.asked) == 2
    finally:
        release.set()
    assert _until(lambda: app._slots._value == 2), "a slot was not given back"


# --- Through the whole stack ------------------------------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("blocking", MODES)
@pytest.mark.parametrize("address", ADDRESSES)
def test_every_stop_is_made_from_there(rates, configure, operator_key, engine, address, blocking):  # noqa: F811
    configure(DEFENDER_MONITOR_ONLY=not blocking)
    operator = _admin()
    client = _at(address, operator)
    assert _every_stop(client, operator, operator_key, anonymous=lambda: _at(address)) == SERVED
    assert set(SERVED) == set(EVERY_STOP)
    assert client.get("/api/failsafe/audit/").status_code == (403 if blocking else 200)


@pytest.mark.django_db
@pytest.mark.parametrize("blocking", MODES)
@pytest.mark.parametrize("address", ADDRESSES)
def test_a_person_signed_out_there_signs_in_opens_the_scan_and_stops_it(rates, configure, engine, address, blocking):  # noqa: F811
    from pentest.models import PentestScan

    configure(DEFENDER_MONITOR_ONLY=not blocking)
    operator = _user("analyst")
    operator.set_password(PASSWORD)
    operator.save()
    # A scan whose launch's answer was lost: its Stop is owed (202) and sends nothing.
    scan = PentestScan.objects.create(
        user=operator, target_url="https://client.example/", consent=True, status=PentestScan.STATUS_UNKNOWN)
    client = _at(address)
    signed_in = client.post("/api/token/", {"username": operator.username, "password": PASSWORD}, format="json")
    assert signed_in.status_code == 200, signed_in.content
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {signed_in.data['access']}")
    assert client.get("/api/accounts/users/me/").status_code == 200
    listed = client.get("/api/pentest/scans/")
    assert listed.status_code == 200 and str(scan.uuid) in listed.content.decode()
    assert client.get(f"/api/pentest/scans/{scan.uuid}/").status_code == 200
    assert client.post(f"/api/pentest/scans/{scan.uuid}/stop/", {}, format="json").status_code == 202


def _person():
    person = _user("analyst")
    person.set_password(PASSWORD)
    person.save()
    return person


def _attempt(address, name, password):
    return _at(address).post("/api/token/", {"username": name, "password": password}, format="json").status_code


@pytest.mark.django_db
@pytest.mark.parametrize("address", ADDRESSES)
def test_the_sign_in_is_bounded_by_its_own_limits_and_not_by_a_hold(rates, configure, engine, address):  # noqa: F811
    configure(DEFENDER_MONITOR_ONLY=False)
    rates(sign_in="3/min", sign_in_address="60/min")
    guessed, colleague = _person(), _person()
    assert [_attempt(address, guessed.username, "wrong") for _ in range(4)] == [401, 401, 401, 429]
    assert _attempt(address, colleague.username, PASSWORD) == 200


@pytest.mark.django_db
def test_fifty_wrong_passwords_from_one_address_keep_nobody_else_there_out(rates, configure, engine):  # noqa: F811
    """At the limits the service ships with: ten a minute for one name at one address, sixty
    for the address."""
    configure(DEFENDER_MONITOR_ONLY=False)
    rates()
    guessed, first, second = _person(), _person(), _person()
    at_one_name = [_attempt(HELD, guessed.username, "wrong") for _ in range(50)]
    assert at_one_name == [401] * 10 + [429] * 40
    assert _attempt(HELD, first.username, PASSWORD) == 200
    assert _attempt(FREE, guessed.username, PASSWORD) == 200, "the guessed name was held somewhere else"
    at_other_names = [_attempt(HELD, f"nobody-{i}", "wrong") for i in range(49)]
    assert set(at_other_names) == {401}
    assert _attempt(HELD, second.username, PASSWORD) == 200


@pytest.mark.django_db
def test_a_flooded_address_still_lets_in_the_people_who_sign_in_there(rates, configure, engine):  # noqa: F811
    """Past the address's own limit everybody behind it was refused, for as long as somebody
    there went on guessing. A name that has signed in from there keeps its own budget."""
    configure(DEFENDER_MONITOR_ONLY=False)
    rates(sign_in="3/min", sign_in_address="5/min")
    regular, stranger = _person(), _person()
    assert _attempt(HELD, regular.username, PASSWORD) == 200
    flood = [_attempt(HELD, f"nobody-{i}", "wrong") for i in range(8)]
    assert flood == [401] * 5 + [429] * 3
    assert _attempt(HELD, regular.username, PASSWORD) == 200
    assert _attempt(HELD, f" {regular.username} ", PASSWORD) == 200, "another spelling of the name"
    # It is no free lane: the name's own limit holds, and the flood gains nothing by it.
    assert [_attempt(HELD, regular.username, "wrong") for _ in range(5)] == [401] * 3 + [429] * 2
    assert _attempt(HELD, stranger.username, PASSWORD) == 429
    assert _attempt(HELD, "nobody-9", "wrong") == 429
    assert _attempt(FREE, stranger.username, PASSWORD) == 200


@pytest.mark.django_db
def test_what_is_remembered_of_a_sign_in_is_a_digest_that_ends(rates, configure, engine):  # noqa: F811
    from safety import sign_in
    from safety.models import SignInCount

    configure(DEFENDER_MONITOR_ONLY=False)
    rates(sign_in="3/min", sign_in_address="5/min")
    regular = _person()
    assert _attempt(HELD, regular.username, PASSWORD) == 200
    [row] = SignInCount.objects.filter(window=0)
    assert regular.username not in str(row.__dict__) and HELD not in str(row.__dict__)
    assert 0 < row.until - time.time() <= sign_in.REMEMBERED_FOR
    held = row.until
    assert _attempt(HELD, regular.username, PASSWORD) == 200
    assert SignInCount.objects.get(window=0).until == held, "a second sign-in the same day wrote it again"
    SignInCount.objects.filter(window=0).update(until=int(time.time()) - 1)
    assert set(_attempt(HELD, f"nobody-{i}", "wrong") for i in range(5)) == {401}
    assert _attempt(HELD, regular.username, PASSWORD) == 429, "an old sign-in still counted"
