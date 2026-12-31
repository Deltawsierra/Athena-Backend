"""
A scan the engine could not run says what KIND of failure it was, in this service's words,
wherever it is said: the launch's answer, the scan's record, its read, a collect, and the
report of the gate that held it.

An ``EngineError`` message carries the engine's host and port, and up to 500 characters of
whatever body it answered with. The scan and model launches answered 502 with that message
and stored it on the scan, a launch still running and a collect quoted it, and the 409 of a
launch the preflight held carried it in the gate's report. The analysis routes name the
kind instead; these now do too. Kept: the engine's HTTP status and the kind of failure, and
that a paused, stood-down or terminated engine refused for being so.

What the engine wrote in a run's own record is another matter: why a run was STOPPED is the
words of whoever stopped it, and is still said. Why one FAILED is the engine's exception,
and only its type is said.

The engine is a stubbed transport under the real client.
"""

import json
import uuid
from datetime import timedelta

import pytest
import requests
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from ai_engine.services import cyberengine_client as cec
from ai_engine.services import preflight
from pentest.models import Engagement, PentestScan
from safety import outbound

pytestmark = pytest.mark.django_db

HOST = "engine-7.internal.example"
BASE = f"http://{HOST}:8443"
BODY = "Traceback: /srv/engine/private/keys.py line 40, upstream 10.9.8.7"
#: The port as an address or a library writes it: its bare digits stand in one random id of a few thousand.
LEAKED = (HOST, ":8443", "=8443", "Traceback", "/srv/engine", "10.9.8.7")
RUN = "run-5150"


def _answer(status, body, **headers):
    answer = requests.Response()
    answer.status_code = status
    answer._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    answer.headers.update(headers)
    answer.url = f"{BASE}/api/scan"
    return answer


def _never_connected(*args, **kwargs):
    from urllib3.exceptions import MaxRetryError, NewConnectionError

    raise requests.ConnectionError(
        MaxRetryError(None, f"http://{HOST}:8443/api/scan", NewConnectionError(None, f"Failed to reach {HOST}"))
    )


def _timed_out(*args, **kwargs):
    raise requests.ReadTimeout(f"HTTPConnectionPool(host='{HOST}', port=8443): Read timed out.")


class _Transport:
    """``safety.outbound`` as the engine client sees it, its GET and POST replaced."""

    def __init__(self, post=None, get=None):
        self.post = post or _never_connected
        self.get = get or _never_connected

    def __getattr__(self, name):
        return getattr(outbound, name)


@pytest.fixture
def world(monkeypatch):
    """(an analyst's client, their engagement, say(post, get): what the engine answers)."""
    monkeypatch.setattr(
        cec.CyberEngineClient, "from_settings",
        classmethod(lambda cls: cls(base_url=BASE, api_key="test-only")),
    )
    monkeypatch.setattr(cec, "SCAN_COLLECT_SECONDS", 0)
    monkeypatch.setattr("pentest.views.target_is_out_of_bounds", lambda url: None)
    monkeypatch.setattr("pentest.views.preflight.check", lambda client, tenant_id=None: {"verdict": "unchanged"})
    # An engine that has the route: what it answers a launch is this file's subject.
    monkeypatch.setattr(cec.CyberEngineClient, "serves_llm_scans", lambda self: True)
    preflight.clear_cache()
    user = get_user_model().objects.create_user(username=f"u-{uuid.uuid4().hex[:8]}", password=None, role="analyst")
    now = timezone.now()
    engagement = Engagement.objects.create(
        created_by=user, name="Q3", status="running", scope_hosts=["offline.invalid"],
        testing_window_start=now - timedelta(hours=1), testing_window_end=now + timedelta(hours=1),
    )
    client = APIClient()
    client.force_authenticate(user=user)
    yield client, engagement, lambda post=None, get=None: monkeypatch.setattr(cec, "outbound", _Transport(post, get))
    preflight.clear_cache()


def _scan(client, engagement):
    return client.post(
        "/api/pentest/scan/",
        {"url": "https://offline.invalid/", "consent": True, "engagement_id": engagement.pk}, format="json",
    )


def _llm(client, engagement):
    return client.post("/api/pentest/llm-scan/", {
        "target_name": "a model", "adapter": "openai_style", "base_url": "https://offline.invalid/v1/chat",
        "consent": True, "engagement_id": engagement.pk,
    }, format="json")


def _quotes_nothing(client, answer, caplog):
    """The scan the answer names; nothing of the engine's in the answer, its read or the log."""
    scan = PentestScan.objects.get()
    read = client.get(f"/api/pentest/scans/{scan.uuid}/")
    assert read.status_code == 200
    shown = {"the answer": answer.content.decode(), "the scan's read": read.content.decode(),
             "the stored reason": scan.error_message or "", "the log": caplog.text}
    assert {where: leaked for where, text in shown.items() for leaked in LEAKED if leaked in text} == {}, shown
    return scan


#: name -> (what the launch's POST is answered, the kind, the engine's status, words said)
FAILURES = {
    "never connected": (_never_connected, cec.ENGINE_UNREACHABLE, None, "did not answer"),
    "refused": (lambda *a, **k: _answer(403, {"detail": BODY}), cec.ENGINE_REFUSED, 403, "refused"),
    "a 500 the engine wrote": (lambda *a, **k: _answer(500, {"detail": BODY}), cec.ENGINE_REFUSED, 500, "refused"),
    "unreadable": (lambda *a, **k: _answer(200, f"<html>{BODY}</html>"), cec.ENGINE_UNREADABLE, 200, "could not read"),
}


@pytest.mark.parametrize("launch", [_scan, _llm], ids=["scan", "llm"])
@pytest.mark.parametrize("name", FAILURES)
def test_a_launch_that_failed_is_told_by_its_kind(world, caplog, name, launch):
    client, engagement, say = world
    post, kind, engine_status, said = FAILURES[name]
    say(post)
    with caplog.at_level("DEBUG"):
        answer = launch(client, engagement)
    assert answer.status_code == 502, answer.content
    scan = _quotes_nothing(client, answer, caplog)
    body = answer.json()
    assert (body["kind"], body["engine_status"]) == (kind, engine_status), body
    assert scan.status == PentestScan.STATUS_FAILED
    if launch is _scan and name == "never connected":
        said = "nothing was sent"  # certain only for a launch that tells the two apart
    assert said in body["error"] and said in scan.error_message, (body, scan.error_message)
    # The operator's log says which scan, and the kind.
    assert any(str(scan.uuid) in r.getMessage() and kind in r.getMessage()
               for r in caplog.records if r.name == "pentest.views")


@pytest.mark.parametrize(("detail", "words"), [
    ("the engine is paused; not accepting new work", "the engine is paused"),
    ("the engine is stood_down; not accepting new work", "the engine is stood down"),
    ("the engine is terminated; not accepting new work", "the engine is terminated"),
    (f"the engine's process-wide stop is in force (starting: {BODY}); not accepting new work",
     "the engine is holding itself and takes no work"),
])
def test_an_engine_that_refuses_because_it_is_stopped_is_said_to_be(world, caplog, detail, words):
    """An operator acts on this one, so it is told apart from any other refusal: by words
    of this service's, chosen by the engine's, and never by quoting them."""
    client, engagement, say = world
    say(lambda *a, **k: _answer(409, {"detail": detail}))
    answer = _scan(client, engagement)
    scan = _quotes_nothing(client, answer, caplog)
    assert words in answer.json()["error"] and words in scan.error_message and "409" in scan.error_message


def _running(*args, **kwargs):
    return _answer(202, {"answer": "status", "run_id": RUN, "state": "running", "done": False})


@pytest.mark.parametrize(("get", "said"), [
    (_timed_out, "could not be reached"),
    (lambda *a, **k: _answer(500, {"detail": BODY}), "answered 500"),
    (lambda *a, **k: _answer(404, f"<html>{BODY}</html>"), "404"),
    (lambda *a, **k: _answer(200, f"<html>{BODY}</html>"), "could not be read"),
], ids=["timed out", "a 500", "a gateway's 404", "unreadable"])
def test_a_run_that_could_not_be_read_is_told_without_the_engines_words(world, caplog, get, said):
    """The launch answers 202 with the run's id, and a collect 503: neither quotes it."""
    client, engagement, say = world
    say(_running, get)
    answer = _scan(client, engagement)
    assert (answer.status_code, answer.json()["engine_run_id"]) == (202, RUN), answer.content
    scan = _quotes_nothing(client, answer, caplog)
    assert said in answer.json()["detail"] and "may still be running" in answer.json()["detail"]
    collected = client.post(f"/api/pentest/scans/{scan.uuid}/collect/", {}, format="json")
    assert collected.status_code == 503, collected.content
    _quotes_nothing(client, collected, caplog)
    assert said in collected.json()["detail"]


def test_an_answer_of_another_shape_that_names_a_run_is_not_quoted(world, caplog):
    client, engagement, say = world
    say(lambda *a, **k: _answer(200, {"answer": BODY, "run_id": RUN}))
    answer = _scan(client, engagement)
    assert (answer.status_code, answer.json()["engine_run_id"]) == (202, RUN), answer.content
    _quotes_nothing(client, answer, caplog)
    assert "does not read" in answer.json()["detail"]


def test_a_launch_sent_again_and_refused_stays_unknown_and_quotes_nothing(world, caplog):
    client, engagement, say = world
    say(_timed_out)
    assert _scan(client, engagement).json()["status"] == PentestScan.STATUS_UNKNOWN
    scan = PentestScan.objects.get()
    held = {"detail": BODY, "idempotency": {"state": BODY, "since": BODY}}
    for status, body in ((403, {"detail": BODY}), (409, held), (200, f"<html>{BODY}</html>")):
        say(lambda *a, status=status, body=body, **k: _answer(status, body))
        again = client.post(f"/api/pentest/scans/{scan.uuid}/reconcile/", {}, format="json")
        assert again.status_code == 202, again.content
        _quotes_nothing(client, again, caplog)
        assert "still unknown" in again.json()["detail"]
        if status != 200:
            assert str(status) in again.json()["detail"]


def _ended(state, **fields):
    return lambda *a, **k: _answer(200, {"answer": "status", "run_id": RUN, "state": state, "done": True, **fields})


@pytest.mark.parametrize("collected", [False, True], ids=["inside the launch", "collected later"])
def test_a_run_that_failed_says_the_type_of_the_engines_error_and_not_its_text(world, caplog, collected):
    client, engagement, say = world
    failed = _ended("failed", error=f"OperationalError: {BODY}", result={})
    say(_running, _timed_out if collected else failed)
    answer = _scan(client, engagement)
    if collected:
        say(get=failed)
        answer = client.post(f"/api/pentest/scans/{PentestScan.objects.get().uuid}/collect/", {}, format="json")
    scan = _quotes_nothing(client, answer, caplog)
    assert scan.status == PentestScan.STATUS_FAILED and scan.engine_run_id == RUN
    assert "failed" in scan.error_message.lower() and "OperationalError" in scan.error_message


@pytest.mark.parametrize("error", [BODY, None, 7, {"at": BODY}])
def test_an_error_that_names_no_type_is_said_to_have_failed_and_no_more(world, caplog, error):
    client, engagement, say = world
    say(_running, _ended("failed", error=error, result={"error": BODY}))
    scan = _quotes_nothing(client, _scan(client, engagement), caplog)
    assert scan.status == PentestScan.STATUS_FAILED and "failed" in scan.error_message.lower()


def test_why_a_run_was_stopped_is_still_said(world, caplog):
    client, engagement, say = world
    say(_running, _ended("aborted", reason="stopped by an operator", result={}))
    scan = _quotes_nothing(client, _scan(client, engagement), caplog)
    assert "aborted" in scan.error_message and "stopped by an operator" in scan.error_message


@pytest.mark.parametrize("launch", [_scan, _llm], ids=["scan", "llm"])
@pytest.mark.parametrize("name", FAILURES)
def test_a_launch_the_gate_held_reports_the_kind_and_not_the_engines_words(world, monkeypatch, caplog, name, launch):
    """The gate's own check, asked of an engine that fails it: 409, and nothing launched."""
    client, engagement, say = world
    monkeypatch.setattr("pentest.views.preflight.check", _REAL_CHECK)
    post, kind, engine_status, _said = FAILURES[name]
    say(post)
    with caplog.at_level("DEBUG"):
        answer = launch(client, engagement)
    assert answer.status_code == 409, answer.content
    report = answer.json()["assurance"]
    # When it was asked is a number of seconds, and one in some thousand of them holds the port.
    text = answer.content.decode().replace(json.dumps(report["checked_at"]), "")
    assert [leaked for leaked in LEAKED if leaked in text or leaked in caplog.text] == [], text
    assert (report["verdict"], report["kind"], report["engine_status"]) == ("unknown", kind, engine_status), report
    assert "could not be asked" in answer.json()["error"] and not PentestScan.objects.exists()


_REAL_CHECK = preflight.check


def test_a_route_the_engine_could_not_measure_is_reported_by_its_kind(monkeypatch):
    class _Asset:
        name, identifier = "chat", "https://model.example/v1"

    monkeypatch.setattr(preflight, "_serving_routes", lambda deployment: ([(_Asset.name, _Asset.identifier)], []))

    class _Client:
        def attestation_check(self, name, url, tenant_id=None):
            raise cec.EngineError(f"Engine error 502: {BODY} at {HOST}", kind=cec.ENGINE_REFUSED, status=502)

    report = preflight._attest_routes(_Client(), None)
    assert not [leaked for leaked in LEAKED if leaked in json.dumps(report)], report
    (route,) = report["routes"]
    assert (route["verdict"], route["kind"], route["engine_status"]) == ("unobservable", "refused", 502)
    assert "could not measure this route" in route["detail"]


def test_an_error_raised_with_no_words_of_ours_falls_back_to_its_kind():
    """The message is for a log. A raise site that says nothing else is told by its kind,
    never by its message: a new one cannot publish the engine's text by leaving it out."""
    for kind in cec.ENGINE_FAILURE_KINDS:
        told = cec.EngineError(f"{BODY} at {HOST}", kind=kind, status=503).told
        assert told and not [leaked for leaked in LEAKED if leaked in told] and "503" in told, (kind, told)
