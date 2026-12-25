"""A stop is told from any other request, and answered, without the framework's reader of headers.

That reader runs before anybody is signed in, on headers anybody can send. What it costs for
some header, and what it raises or refuses, would be cost, an error or a refusal in making a
stop. So the type of a stop's body is read by this service (safety.stops), within a bound, and
what a stop says it accepts is not read at all.
"""

from __future__ import annotations

import json

import pytest
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from assurance.models import Deployment
from safety import stops
from tests.test_no_control_holds_back_a_stop import RECOMPUTE, _raw

SAID = b'{"paused": true}'
LONG = "application/json; title=" + "a" * 300


@pytest.mark.parametrize("content_type", [
    "application/json", "Application/JSON", " application/json ", "application/json;", "application/json; charset=utf-8",
    'application/json; charset="UTF-8"', "application/json;charset=us-ascii", "application/json; version=1; charset=utf8",
    "application/json; charset=", 'application/json; charset=utf-8; title="a stop"',
])
def test_every_way_a_client_writes_the_type_of_a_stop_is_read(content_type):
    assert stops.is_stop(_raw("POST", RECOMPUTE, SAID, content_type))


@pytest.mark.parametrize("content_type", [
    "", "text/plain", "application/json, text/plain", "application/jsonx", "application/json; charset=utf-16",
    "application/json; charset=nosuch", "application/json; charset=utf-8; charset=utf-16",
    "application/json; charset*0=utf-; charset*1=16", 'application/json; charset="utf-\\8"', "application/json; charset",
    'application/json; a="; charset=utf-8', "application/json" + "; a=b" * 100,
])
def test_a_type_that_could_be_read_two_ways_is_no_stops(content_type):
    """The view reads the body by the library's word for it. Where that and this reading could
    differ, the request is judged like any other: nothing is refused for it."""
    assert not stops.is_stop(_raw("POST", RECOMPUTE, SAID, content_type))


def test_a_stop_is_judged_without_the_frameworks_reader(monkeypatch):
    from django.utils import http

    def reader(*_said):
        raise AssertionError("the framework's reader was asked")

    pause, lift = _raw("POST", RECOMPUTE, SAID, "application/json; charset=utf-8"), _raw("POST", RECOMPUTE, b'{"paused": false}')
    monkeypatch.setattr(http, "parse_header_parameters", reader)
    assert not hasattr(stops, "parse_header_parameters")
    assert stops.is_stop(pause) and not stops.is_stop(lift)


@pytest.mark.parametrize("over", [0, 1])
def test_a_type_is_read_up_to_its_bound_and_no_further(over):
    said = "application/json; title="
    request = _raw("POST", RECOMPUTE, SAID)
    request.META["CONTENT_TYPE"] = said + "a" * (stops.CONTENT_TYPE_LIMIT - len(said) + over)
    assert stops.is_stop(request) is not bool(over)


@pytest.mark.parametrize("content_type", ["application/json; charset*=nosuch''utf-8", "application/json; a*=nosuch''b"])
def test_a_type_the_library_cannot_read_makes_no_request_a_stop(content_type):
    """Judging a stop answers yes when it raises. A reader that raises on a header would let any
    request to a route with a stop on it by the gateway."""
    request = _raw("POST", RECOMPUTE, b'{"paused": false}')
    request.META["CONTENT_TYPE"] = content_type
    assert stops.is_stop(request) is False


@pytest.mark.django_db
@pytest.mark.parametrize("accept", ["text/plain", "", "application/xml, image/png", "text/html", LONG])
def test_a_stop_is_made_whatever_it_says_it_accepts(monkeypatch, accept):
    """406 is the framework's answer where it writes nothing the request accepts, given before
    the view runs. For a stop it would mean that nothing was stopped."""
    from rest_framework import negotiation

    owner = get_user_model().objects.create_user(username="accepts", password="pw", role="admin")
    deployment = Deployment.objects.create(name="accepts", owner=owner, environment="development")
    seen = []
    real = negotiation._MediaType.__init__
    monkeypatch.setattr(negotiation._MediaType, "__init__", lambda self, said: seen.append(said) or real(self, said))
    client = APIClient()
    client.force_authenticate(owner)
    answer = client.post(f"/api/assurance/deployments/{deployment.uuid}/recompute/", json.loads(SAID), format="json", HTTP_ACCEPT=accept)
    assert answer.status_code == 200, answer.content[:200]
    assert answer["Content-Type"] == "application/json"
    deployment.refresh_from_db()
    assert deployment.decision == Deployment.Decision.PAUSED
    assert max(map(len, seen), default=0) < 100, "the long header reached the library"


@pytest.mark.django_db
def test_any_other_request_is_still_told_that_nothing_it_accepts_is_written_here():
    assert APIClient().post("/api/token/", {}, format="json", HTTP_ACCEPT="image/png").status_code == 406
