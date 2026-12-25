"""A stop the database does not let in says so, in about two seconds (the SAFETY RULE).

On SQLite every write takes one lock, the whole database's. With it held -- a large
ingest, a transaction left open by hand -- a stop waited twenty seconds, and then answered
a bare 500 that said neither that nothing was stopped nor what to do.

Each stop now waits two seconds at most for a lock, saves nothing past that, and answers
503 with ``"in_force": false, "owed": true`` and ``Retry-After``: NOT in force, send it
again. One shape for every stop, so whoever sent it can send it again by itself.

This bounds what a stop waits. It does not put it in force: that is for the stop's own
place to be written, which nobody else holds.
"""

from __future__ import annotations

import sqlite3
import threading

import pytest
from django.db import OperationalError, connection, transaction
from django.http import HttpResponse
from django.test import RequestFactory
from django.urls import resolve

from safety import limit
from safety.stops import STOP_ROUTES
from tests.test_a_stop_in_force_keeps_being_served import clock, keys  # noqa: F401 - fixtures, used by name
from tests.test_an_override_revoke_is_a_stop_whatever_its_body import _override
from tests.test_every_stop_route_is_non_atomic import _callbacks
from tests.test_no_control_holds_back_a_stop import _admin, _client_for
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name
from tests.test_no_stop_waits_behind_an_ingest import ANSWERED_WITHIN, _pressed_at_once, _stops, on_disk  # noqa: F401

pytestmark = pytest.mark.django_db(transaction=True)

#: Not writes a stop makes: a read, and the keeper's own thread.
NO_STOP_OF_A_REQUEST = ("the engine's poll", "the keeper's own write")
#: Two seconds, and what a busy machine adds to twelve requests at once.
SAID_WITHIN = 2.0 + 1.5


class _Held:
    """The database's write lock, held by another connection until the block ends."""

    def __enter__(self):
        self.reached, self.end = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        assert self.reached.wait(ANSWERED_WITHIN)
        return self

    def _run(self):
        try:
            with transaction.atomic():
                self.reached.set()
                self.end.wait(ANSWERED_WITHIN)
        finally:
            connection.close()

    def __exit__(self, *exc):
        self.end.set()
        self.thread.join(ANSWERED_WITHIN)


def _every_stop(operator, keys):  # noqa: F811
    from rest_framework.test import APIClient
    from rest_framework_simplejwt.tokens import RefreshToken

    from pentest.models import Engagement

    stops = {name: press for name, press in _stops(operator, keys).items() if name not in NO_STOP_OF_A_REQUEST}
    held, override = _override()
    engagement = Engagement.objects.create(name="e", client_name="c", status="running", created_by=_admin())
    refresh = str(RefreshToken.for_user(_admin()))
    stops["an override's revoke"] = lambda client: client.post(
        f"/api/assurance/deployments/{held.uuid}/economics/overrides/{override.uuid}/revoke/", {}, format="json")
    stops["an engagement withdrawn"] = lambda client: client.patch(
        f"/api/pentest/engagements/{engagement.pk}/", {"status": "cancelled"}, format="json")
    stops["a sign-out"] = lambda client: APIClient().post("/api/token/revoke/", {"refresh": refresh}, format="json")
    return stops


def test_every_stop_not_let_in_says_it_is_not_in_force_and_lands_when_sent_again(rates, keys, on_disk, monkeypatch):  # noqa: F811
    operator = _client_for(_admin())
    stops, said = _every_stop(operator, keys), {}

    def keeping(name, press):
        def pressed(client):
            said[name] = press(client)
            return said[name]

        return pressed

    with _Held():
        out = _pressed_at_once(operator, {name: keeping(name, press) for name, press in stops.items()})
    late = {name: took for name, (_in_force, took, _said) in out.items() if took > SAID_WITHIN}
    assert late == {}, out
    for name, answer in said.items():
        assert answer.status_code == 503, (name, answer.status_code, answer.content[:200])
        assert answer["Retry-After"] == "1", name
        body = answer.json()
        assert (body["in_force"], body["owed"]) == (False, True), (name, body)
        code = {"a pause": "pause_owed", "an override's revoke": "economics_busy"}.get(name, "stop_owed")
        assert body["code"] == code, (name, body)
        assert body["detail"].startswith("NOT in force") and "end it again" in body["detail"], (name, body)
    # And the same request, sent again with the lock free, lands.
    again = _pressed_at_once(operator, stops)
    assert {name: landed for name, landed in again.items() if not landed[0]} == {}


def test_every_stop_route_is_limited():
    """Read from the one list of stop routes, so one added to it fails here until it is."""
    unlimited = sorted(
        name for name, callbacks in _callbacks(STOP_ROUTES).items()
        if set(STOP_ROUTES[name]) - {"GET"} and not all(getattr(callback, "waits_at_most", None) for callback in callbacks)
    )
    assert unlimited == []


def _busy_timeout():
    connection.ensure_connection()
    return connection.connection.execute("PRAGMA busy_timeout").fetchone()[0]


@pytest.fixture()
def judged(monkeypatch):
    """Whether the request a limited view gets is judged a stop."""
    def judge(stop):
        monkeypatch.setattr(limit, "is_stop", lambda request: stop)
        return RequestFactory().post("/x/")

    return judge


@pytest.mark.parametrize("stop", [True, False])
def test_only_a_stop_waits_less_and_the_connection_is_left_as_it_was(judged, stop):
    if connection.vendor != "sqlite":
        pytest.skip("the busy timeout is SQLite's")
    before, seen = _busy_timeout(), []
    limit.limited(lambda request: seen.append(_busy_timeout()) or HttpResponse())(judged(stop))
    assert seen == [2000 if stop else before]
    assert _busy_timeout() == before


def _refused(code, name):
    cause = sqlite3.OperationalError(name)
    cause.sqlite_errorcode = code
    exc = OperationalError(name)
    exc.__cause__ = cause
    return exc


@pytest.mark.parametrize(
    ("exc", "stop", "owed"),
    [
        (_refused(sqlite3.SQLITE_BUSY, "database is locked"), True, True),
        (_refused(sqlite3.SQLITE_BUSY, "database is locked"), False, False),
        # Not a lock: it may have come after the stop was saved, so it is not called unsaved.
        (_refused(sqlite3.SQLITE_IOERR, "disk I/O error"), True, False),
        (ValueError("a defect"), True, False),
    ],
    ids=["a stop, the lock", "no stop, the lock", "a stop, another fault", "a stop, a defect"],
)
def test_only_a_stop_refused_a_lock_is_answered_as_owed(judged, exc, stop, owed):
    def view(request):
        raise exc

    request = judged(stop)
    if not owed:
        with pytest.raises(type(exc)):
            limit.limited(view)(request)
        return
    answer = limit.limited(view)(request)
    assert answer.status_code == 503 and answer["Retry-After"] == "1"


def test_a_limited_view_is_still_the_view_its_route_names():
    match = resolve("/api/failsafe/commands/")
    assert match.view_name == "failsafe:commands"
    assert getattr(match.func, "csrf_exempt", False) is True
