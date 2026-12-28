"""What a route does when the gateway gets no answer (``audit.gateway_routes``).

- every route goes on until an admin chose that it waits, and a held one did nothing;
- every stop route passes with the engine hanging, slow and gone, whatever is on record;
- a press that turns blocking off ends every wait; the delay is measured, and not known before.
"""

from __future__ import annotations

import time
from unittest import mock

import pytest
import requests
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from rest_framework.test import APIClient

from audit import gateway_routes as gr
from audit import unanswered
from audit.middleware import DefenderMiddleware
from audit.models import GatewayRouteChoice
from safety import gateway, stops
from tests.test_defender_middleware import engine_says
from tests.test_no_control_holds_back_a_stop import POLL_TOKEN, STOP_LATENCY_BOUND, STOP_REQUESTS, _request, walk

URL = "/api/audit/gateway/routes/"
MAIL = ("POST", "/api/detection/cve/1/email/", {}, {})
READ = ("GET", "/api/assurance/findings/", None, {})


def _hangs(*_args, **_kwargs):
    time.sleep(2)
    raise requests.ReadTimeout("too late")


def _slow(*_args, **_kwargs):
    time.sleep(0.6)
    return engine_says()()


ENGINES = {"hanging": _hangs, "slow": _slow, "gone": engine_says(raises=requests.ConnectionError("refused"))}


@pytest.fixture(autouse=True)
def fresh(monkeypatch, settings):
    settings.DEFENDER_TIMEOUT_SECONDS = 0.1
    monkeypatch.setattr(unanswered, "LEDGER", unanswered.Ledger())
    monkeypatch.setattr(gr, "_KEPT", [None])
    monkeypatch.setattr(gateway, "_PRESSES", [0])
    monkeypatch.setattr(gateway, "_OWED", [])


def _name(sample) -> str:
    return stops.view_name(_request(*sample))


def _through(sample, engine):
    with mock.patch("audit.middleware.outbound.post", engine):
        return DefenderMiddleware(lambda request: HttpResponse("done"))(_request(*sample))


def _choose(route, method="POST", choice="wait"):
    GatewayRouteChoice(route=route, method=method, choice=choice, why="x", by_ref="user:1", by_name="ada").save()


@pytest.mark.django_db
@pytest.mark.parametrize("engine", ENGINES)
def test_every_stop_passes_whatever_was_chosen_and_whatever_the_engine_does(engine, settings):
    settings.FAILSAFE_POLL_TOKEN = POLL_TOKEN  # the engines' poll is a stop with it, and with nothing else
    settings.DEFENDER_TIMEOUT_SECONDS = 5  # a stop that waited for the engine would be seen to
    asked = mock.Mock(side_effect=ENGINES[engine])
    for name, served in walk().items():
        for method in served["methods"]:
            _choose(name, method[:8])
    gr.load()
    samples = [(method, path, body, extra) for method, path, body, extra in (one[-4:] for one in STOP_REQUESTS)]
    assert {_name(one) for one in samples} >= set(stops.STOP_ROUTES)
    for sample in samples:
        with mock.patch("audit.middleware.outbound.post", asked):
            app, request = DefenderMiddleware(lambda request: HttpResponse("done")), _request(*sample)
            began = time.monotonic()
            assert app(request).status_code == 200, sample
            assert time.monotonic() - began < STOP_LATENCY_BOUND, sample
    assert not asked.called, "a stop was put to the engine"
    # Beside them, on the same record: what a choice may hold is held.
    assert _through(MAIL, ENGINES["gone"]).status_code == 503


@pytest.mark.django_db
def test_no_choice_is_read_for_a_route_of_a_stop_or_a_way_to_one():
    outside = set(stops.EXEMPT_ROUTES) | set(stops.WAYS_TO_A_STOP) | unanswered.NEVER_WAITS
    assert outside and not outside & {name for name, _method in gr.choosable()}
    for name in outside:
        _choose(name)
    gr.load()
    assert gr._KEPT[0].waiting == frozenset()


@pytest.mark.django_db
def test_a_route_goes_on_until_it_is_chosen_to_wait_and_a_press_ends_that():
    name, gone = _name(MAIL), ENGINES["gone"]
    assert _through(MAIL, gone).status_code == 200, "nothing was chosen yet"
    _choose(name)
    gr.load()
    held = _through(MAIL, gone)
    assert (held.status_code, held["Retry-After"]) == (503, "5") and b"gateway" not in held.content.lower()
    assert _through(READ, gone).status_code == 200, "another route goes on"
    assert _through(MAIL, engine_says()).status_code == 200, "an engine that answers holds nothing"
    said = unanswered.LEDGER.read()
    assert (said["held"], said["went_on_without_a_decision"]) == (1, 2)
    person = get_user_model().objects.create_user("bea", password=None, role="admin")
    change = gateway.watch_now(person)
    assert _through(MAIL, gone).status_code == 200, "the press ends it at once, before it is recorded"
    gateway.record(change)
    gr.load()
    assert _through(MAIL, gone).status_code == 200, "and it stays ended"
    _choose(name)
    gr.load()
    assert _through(MAIL, gone).status_code == 503, "a choice made after the press holds again"


@pytest.mark.django_db
def test_an_admin_chooses_and_the_page_shows_the_delay_that_was_measured():
    users = get_user_model().objects
    clients = {}
    for role in ("admin", "analyst", "viewer"):
        clients[role] = APIClient()
        clients[role].force_authenticate(users.create_user(role, password=None, role=role))
    body = {"route": _name(MAIL), "method": "POST", "choice": "wait", "why": "No mail leaves unjudged."}
    assert clients["analyst"].post(URL, body, format="json").status_code == 403
    assert clients["viewer"].get(URL).status_code == 403
    refused = clients["admin"].post(URL, {**body, "route": "deployment-recompute"}, format="json")
    assert refused.status_code == 400 and "a stop always passes" in str(refused.json())
    unanswered.LEDGER = unanswered.Ledger()
    first = clients["analyst"].get(URL).json()
    assert first["added_delay_last_hour"]["requests"] == 1, "the delay of the request that asks is measured too"
    nothing = unanswered.Ledger().last_hour()
    assert nothing["middle_ms"] is None and "not known" in nothing["reads"]
    assert {row["does"] for row in first["routes"]} == {"go_on"}
    for seconds in (0.01, 0.02, 0.5):
        unanswered.LEDGER.asked(seconds)
    page = clients["admin"].post(URL, body, format="json").json()
    assert [row["route"] for row in page["routes"] if row["does"] == "wait"] == [body["route"]]
    delay = page["added_delay_last_hour"]
    assert delay["requests"] >= 3 and delay["worst_ms"] >= 500 > delay["middle_ms"] > 0
