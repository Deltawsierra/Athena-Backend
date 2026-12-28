"""A request the gateway got no decision for is counted, and its answer says so.

The gateway lets a request go on when the engine gives no decision. It said so in the log
alone, and an answer that decided nothing -- an empty object, or one with neither ``allow``
nor an action -- was taken for a yes and for a healthy engine. ``audit.unanswered`` counts
each one by hour, reason and class, says it to somebody signed in, and serves the counts to an
admin. It holds nothing, and a stop never reaches it.
"""

from __future__ import annotations

import ast
import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
import requests
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.test import RequestFactory
from rest_framework.test import APIClient

from audit import unanswered
from audit.middleware import DefenderMiddleware
from tests.test_defender_middleware import engine_says

ROOT = Path(__file__).resolve().parent.parent
COUNTS = "/api/audit/gateway/no-answer/"
READ = "/api/assurance/findings/"
#: A read that shows what to stop, and the sign-in: ways to a stop, which wait for no answer.
WAYS = (("get", "/api/assurance/deployments/"), ("post", "/api/token/"))
EXPORT_BY_MAIL = "/api/detection/cve/1/email/"


@pytest.fixture()
def ledger(monkeypatch):
    fresh = unanswered.Ledger()
    monkeypatch.setattr(unanswered, "LEDGER", fresh)
    return fresh


@pytest.fixture()
def gateway(ledger, settings):
    def build(**overrides):
        for key, value in overrides.items():
            setattr(settings, key, value)
        return DefenderMiddleware(lambda request: HttpResponse("ok"))

    return build


def _ask(app, engine, request=None):
    with mock.patch("audit.middleware.outbound.post", engine):
        return app(request or RequestFactory().get(READ))


def _counted(ledger):
    return [(row["reason"], row["operation_class"], row["would_have_waited"], row["requests"])
            for row in ledger.read()["by_hour"]]


def _slow(*_args, **_kwargs):
    time.sleep(0.4)
    raise requests.ReadTimeout("too late")


@pytest.mark.parametrize("decision", [{}, {"foo": 1}, {"action": "deny-ish"}, {"allow": None}, {"allow": "false", "action": "allow"}])
def test_an_answer_that_says_neither_yes_nor_no_is_no_decision(gateway, ledger, decision, caplog):
    app = gateway()
    assert _ask(app, engine_says(decision)).status_code == 200
    assert _counted(ledger) == [("says_neither", "evidence_read", False, 1)]
    assert len(app._recent_failures) == 1, "it counted as a healthy engine"
    assert "says neither yes nor no" in caplog.text


@pytest.mark.parametrize("decision, status", [
    ({"action": "allow"}, 200), ({"allow": True}, 200), ({"allow": True, "action": "throttle"}, 429),
    ({"allow": False}, 403), ({"action": "DENY"}, 403), ({"allow": "no", "action": "block"}, 403),
])
def test_an_answer_that_decides_is_obeyed_and_counted_nowhere(gateway, ledger, decision, status):
    app = gateway(DEFENDER_MONITOR_ONLY=False)
    answer = _ask(app, engine_says(decision))
    assert answer.status_code == status
    assert unanswered.HEADER not in answer
    assert _counted(ledger) == [] and app._recent_failures == []
    assert ledger.read()["asked"] == 1


@pytest.mark.parametrize("engine, reason", [
    (engine_says(raises=requests.ConnectionError("refused")), "no_answer"),
    (_slow, "late"),
    (engine_says(status=500), "error_code"),
    (engine_says(status=403), "error_code"),
    (engine_says(ValueError("x")), "unreadable"),
    (engine_says([1, 2]), "unreadable"),
    (engine_says({}), "says_neither"),
    (engine_says(raises=RuntimeError("a fault of our own")), "not_asked"),
])
def test_every_way_of_getting_no_decision_has_its_reason_and_the_request_goes_on(gateway, ledger, engine, reason):
    app = gateway(DEFENDER_TIMEOUT_SECONDS=0.1, DEFENDER_MONITOR_ONLY=False)
    assert _ask(app, engine).status_code == 200
    assert _counted(ledger) == [(reason, "evidence_read", False, 1)]
    assert len(app._recent_failures) == 1


def test_no_free_call_is_a_reason_too(gateway, ledger):
    app = gateway(DEFENDER_MAX_IN_FLIGHT=1, DEFENDER_TIMEOUT_SECONDS=0.05)
    assert app._slots.acquire(blocking=False)
    assert _ask(app, engine_says()).status_code == 200
    assert _counted(ledger) == [("no_free_call", "evidence_read", False, 1)]


def test_a_change_is_counted_as_one_that_would_have_waited_and_an_unknown_route_is_not(gateway, ledger):
    app, silent = gateway(), engine_says(status=500)
    body = {"data": "{}", "content_type": "application/json"}
    for path in (EXPORT_BY_MAIL, "/no/such/route/"):
        assert _ask(app, silent, RequestFactory().post(path, **body)).status_code == 200
    assert sorted(_counted(ledger)) == [("error_code", "effect", True, 1), ("error_code", "no_route", False, 1)]
    said = ledger.read()
    assert said["would_have_waited"] == 1 and said["held"] == 0


def test_the_answer_says_it_to_somebody_signed_in_and_to_nobody_else(gateway, ledger):
    app = gateway()
    stranger = _ask(app, engine_says(status=500))
    assert unanswered.HEADER not in stranger
    request = RequestFactory().get(READ)
    request.user = SimpleNamespace(is_authenticated=True)
    assert _ask(app, engine_says(status=500), request)[unanswered.HEADER] == "not-judged; reason=error_code"


def test_a_stop_is_answered_with_a_silent_engine_and_is_counted_nowhere(gateway, ledger):
    app = gateway(DEFENDER_MONITOR_ONLY=False)
    pause = RequestFactory().post(
        "/api/assurance/deployments/6f9619ff-8b86-4d01-b42d-00cf4fc964ff/recompute/",
        data='{"paused": true}', content_type="application/json",
    )
    with ledger._lock:  # held by somebody else: a stop takes it nowhere
        started = time.monotonic()
        answer = _ask(app, _slow, pause)
        assert time.monotonic() - started < 0.3
    assert answer.status_code == 200 and unanswered.HEADER not in answer
    assert ledger.read()["asked"] == 0 and _counted(ledger) == []


@pytest.mark.parametrize("method, path", WAYS)
def test_a_way_to_a_stop_waits_for_no_answer_and_is_counted_nowhere(gateway, ledger, method, path):
    app = gateway(DEFENDER_MONITOR_ONLY=False)
    request = getattr(RequestFactory(), method)(path)
    with ledger._lock:  # held by somebody else: a way to a stop takes it nowhere
        started = time.monotonic()
        answer = _ask(app, _slow, request)
        assert time.monotonic() - started < 0.3
    assert answer.status_code == 200 and unanswered.HEADER not in answer
    assert ledger.read()["asked"] == 0 and _counted(ledger) == []


def test_the_counts_say_how_the_gateway_stands_when_they_are_read(gateway, ledger, monkeypatch):
    from safety import gateway as switch

    gateway(DEFENDER_MONITOR_ONLY=False)
    assert ledger.read()["gateway"] == "blocks"
    monkeypatch.setattr(switch, "_OFF", [True])  # a person turned blocking off since
    assert ledger.read()["gateway"] == "watches"


def test_no_module_of_a_stop_imports_the_counts():
    def imported(path):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                yield from (alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                yield node.module or ""
                yield from (alias.name for alias in node.names)

    modules = [*(ROOT / "safety").glob("*.py"), ROOT / "failsafe" / "views.py", ROOT / "pentest" / "owed_stops.py"]
    assert len(modules) > 8
    for path in modules:
        assert not [name for name in imported(path) if "unanswered" in name], path.name


def test_the_counts_are_kept_for_two_days_and_a_delay_nobody_measured_is_not_zero():
    now = [1_800_000_000.0]
    ledger = unanswered.Ledger(clock=lambda: now[0])
    assert ledger.read()["added_delay_ms"] == {
        "requests": 0, "half_within": None, "95_of_100_within": None, "longest": None}
    assert ledger.read()["gateway"] is None
    ledger.asked(0.010)
    ledger.went_on(unanswered.LATE, "effect", True)
    now[0] += 47 * 3600
    assert ledger.read()["went_on_without_a_decision"] == 1
    now[0] += 3600
    assert ledger.read()["went_on_without_a_decision"] == 0 and ledger.read()["asked"] == 0
    ledger.asked(0.030)
    assert len(ledger._asked) == 1 and ledger._went_on == {}
    assert ledger.read()["added_delay_ms"] == {
        "requests": 2, "half_within": 10.0, "95_of_100_within": 30.0, "longest": 30.0}


@pytest.mark.django_db
def test_the_counts_are_served_to_an_admin_alone(ledger):
    User = get_user_model()
    ledger.went_on(unanswered.LATE, "effect", True)
    for role, status in (("admin", 200), ("analyst", 403), ("viewer", 403)):
        client = APIClient()
        client.force_authenticate(user=User.objects.create_user(username=role, password="x", role=role))
        assert client.get(COUNTS).status_code == status, role
        if status == 200:
            said = json.loads(client.get(COUNTS).content)
            assert said["would_have_waited"] == 1
            assert "worker" in said["counted_by"]
            # The reads above went through the gateway too, and no engine answers here.
            assert {row["reason"] for row in said["by_hour"]} == {"late", "no_answer"}
    assert APIClient().get(COUNTS).status_code == 401
