"""A Stop owed on a launch whose answer was lost is delivered through a launch lookup.

A Stop asked for such a scan was recorded and owed, and could never be sent: the scan
names no run, and the one way to learn it was to send the launch again, which can start
the scan the Stop stops. The engine now answers ``POST /api/scans/launch-lookup``: what
came of the launch sent with a key, from its records, starting nothing.

What each answer does to the owed Stop, held here over real sockets:

    the lookup's answer                                   the Stop, and the scan
    ----------------------------------------------------  ----------------------------------
    ``run``, naming it                                    sent to that run; the scan pending
    ``no_run``, ``fenced``                                closed, nothing to stop; failed
    ``unknown``                                           owed; unknown
    a 503, a 404, a gateway's page, an unmarked body,     owed, saying which; unknown
      an unknown state, a timeout, no connection

The lookup is asked by ``manage.py deliver_owed_stops``, by a reconcile of the scan, and
by the launch that lost its answer. The Stop's own answer never asks it: a Stop is saved
and answered without waiting on the engine's records. No branch sends ``POST /api/scan``.
"""

from __future__ import annotations

import io
import time
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection, connections
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from ai_engine.services import cyberengine_client as cec
from pentest.models import PentestScan
from tests import test_a_lost_launch_answer_reads_unknown as lost
from tests.test_a_lost_launch_answer_reads_unknown import (  # noqa: F401  (engine is a fixture)
    _analyst,
    _client,
    _closed_port_url,
    _engagement,
    _launch,
    _lost_launch,
    _reconcile,
    _stop,
    engine,
)

pytestmark = pytest.mark.django_db

LOOKUP = "/api/scans/launch-lookup"
UNKNOWN = PentestScan.STATUS_UNKNOWN
PENDING = PentestScan.STATUS_PENDING
FAILED = PentestScan.STATUS_FAILED
PAGE = "<html><body><h1>Not here</h1></body></html>"
OPERATOR = "operator-for-this-test"


def _said(key, state, **fields):
    return {"answer": "launch_lookup", "idempotency_key": key, "state": state, "run_id": None,
            "detail": f"the records say {state}", **fields}


class LookupEngine(lost.Engine):
    """The engine of the lost-launch tests, with the launch lookup.

    It answers from the same key records its launches write. ``lookup_answer``, when
    set, answers in its place: ``(handler, key) -> None``."""

    def __init__(self):
        self.lookups = []
        self.fenced = set()
        self.lookup_answer = None
        super().__init__()

    def _handler(engine):  # noqa: F811, N805 - as the class it extends
        class Handler(super()._handler()):
            def do_POST(self):
                if self.path != LOOKUP:
                    return super().do_POST()
                body = self.read_body()
                with engine.lock:
                    engine.requests.append(("POST", self.path, dict(self.headers)))
                    engine.lookups.append((dict(self.headers), body))
                key = body["idempotency_key"]
                return (engine.lookup_answer or engine.look_up)(self, key)

        return Handler

    def look_up(self, h, key):
        with self.lock:
            held = dict(self.keys.get(key) or {})
            if not held:
                self.fenced.add(key)
        if not held:
            return h.answer(200, _said(key, "fenced", fenced_until=_later()))
        if held["state"] != "done":
            return h.answer(200, _said(key, "unknown", launch_state=held["state"]))
        run_id = held["body"].get("run_id")
        if run_id is None:
            return h.answer(200, _said(key, "no_run", launch_status=held["status"]))
        return h.answer(200, _said(key, "run", run_id=run_id, run_ids=[run_id]))

    def sent(self, since=0):
        """The engine API calls after the first ``since`` requests."""
        return [(m, p) for m, p, _h in self.requests[since:] if p.startswith("/api/")]


def _later():
    return (timezone.now() + timedelta(hours=24)).isoformat()


@pytest.fixture(autouse=True)
def _with_a_lookup(monkeypatch):
    monkeypatch.setattr(lost, "Engine", LookupEngine)


def _answers(status, body=None, **how):
    """An answer, whatever the key. ``body`` may be a function of the key."""
    return lambda h, key: h.answer(status, body(key) if callable(body) else body, **how)


def _deliver():
    """``manage.py deliver_owed_stops``: what it printed, and whether it exited zero."""
    out = io.StringIO()
    try:
        call_command("deliver_owed_stops", stdout=out, stderr=out)
    except CommandError as exc:
        return out.getvalue() + str(exc), False
    return out.getvalue(), True


def _owed_on_a_lost_launch(engine, mode="lost-reset"):  # noqa: F811
    engine.finish_on_read = False
    client, _response, scan = _lost_launch(engine, mode)
    assert scan.status == UNKNOWN and scan.engine_run_id is None
    assert _stop(client, scan).status_code == 202
    scan.refresh_from_db()
    assert scan.stop_owed
    return client, scan


# ===========================================================================
# 1. The client: it trusts only an answer marked as a lookup, in a known state
# ===========================================================================


def _look_up(base, key="key-1"):
    look = getattr(cec.CyberEngineClient(base_url=base, api_key=OPERATOR), "lookup_launch", None)
    assert look is not None, "the client cannot look a launch up by its key"
    return look(key)


def test_a_lookup_sends_the_launch_s_key_in_its_body_and_no_idempotency_header(engine):  # noqa: F811
    found = _look_up(engine.base)

    assert found["state"] == "fenced"
    ((headers, body),) = engine.lookups
    assert body == {"idempotency_key": "key-1"}
    names = {name.lower(): value for name, value in headers.items()}
    assert names["x-api-key"] == OPERATOR
    assert "idempotency-key" not in names
    assert engine.sent() == [("POST", LOOKUP)]


@pytest.mark.parametrize("fields, read", [
    ({"state": "run", "run_id": "run-9", "run_ids": ["run-9", "run-3"]}, ("run", "run-9", ["run-3"], None)),
    ({"state": "run", "run_id": "run-9"}, ("run", "run-9", [], None)),
    ({"state": "no_run", "launch_status": 409}, ("no_run", None, [], 409)),
    ({"state": "unknown"}, ("unknown", None, [], None)),
    ({"state": "fenced"}, ("fenced", None, [], None)),
])
def test_each_state_the_engine_names_is_read(engine, fields, read):  # noqa: F811
    engine.lookup_answer = _answers(200, lambda key: {**_said(key, None), **fields})

    found = _look_up(engine.base)

    assert (found["state"], found["run_id"], found["other_run_ids"], found["launch_status"]) == read


#: Answers that say nothing about the launch, and what the owed Stop says of each.
NO_ANSWER = {
    "an older engine's 404": (_answers(404, {"detail": "Not Found"}), "HTTP 404"),
    "an older engine's 405": (_answers(405, {"detail": "Method Not Allowed"}), "HTTP 405"),
    "a marked body on a 404": (_answers(404, lambda k: _said(k, "fenced")), "HTTP 404"),
    "a gateway's page": (_answers(200, text=PAGE, content_type="text/html"), "could not be read"),
    "a gateway's 502": (_answers(502, text=PAGE, content_type="text/html"), "HTTP 502"),
    "the engine's 503": (_answers(503, lambda k: _said(k, None), headers={"Retry-After": "1"}), "HTTP 503"),
    "no mark": (_answers(200, lambda k: {**_said(k, "fenced"), "answer": "status"}), "could not be read"),
    "a list": (_answers(200, ["launch_lookup"]), "could not be read"),
    "a state it does not know": (_answers(200, lambda k: _said(k, "never")), "could not be read"),
    "a state that is a list": (_answers(200, lambda k: _said(k, ["run"])), "could not be read"),
    "no state": (_answers(200, lambda k: _said(k, None)), "could not be read"),
    "a run with no id": (_answers(200, lambda k: _said(k, "run")), "could not be read"),
    "a run with a blank id": (_answers(200, lambda k: _said(k, "run", run_id="  ")), "could not be read"),
    "another launch's key": (_answers(200, lambda k: _said("not-" + k, "fenced")), "could not be read"),
    "a 202": (_answers(202, lambda k: _said(k, "fenced")), "HTTP 202"),
    "too long a body": (
        _answers(200, lambda k: _said(k, "fenced", padding="x" * cec.MAX_STOP_LANE_BODY)), "could not be read"),
    "a connection that closes": (lambda h, key: None, "could not be reached"),
}


@pytest.mark.parametrize("what", sorted(NO_ANSWER))
def test_an_answer_that_is_not_a_lookup_s_raises_the_named_error(engine, what):  # noqa: F811
    engine.lookup_answer, _words = NO_ANSWER[what]
    error = getattr(cec, "LaunchNotLookedUp", None)
    assert error is not None, "the client has no error for a lookup without an answer"
    assert issubclass(error, cec.EngineError)

    with pytest.raises(error):
        _look_up(engine.base)
    assert len(engine.lookups) == 1, "the client asked again by itself"


def test_an_engine_that_hangs_or_is_not_there_raises_the_named_error(engine, monkeypatch):  # noqa: F811
    error = getattr(cec, "LaunchNotLookedUp", None)
    assert error is not None, "the client has no error for a lookup without an answer"
    with pytest.raises(error) as raised:
        _look_up(_closed_port_url())
    assert raised.value.kind == cec.ENGINE_UNREACHABLE

    monkeypatch.setattr(cec, "ENGINE_TIMEOUT", (2.0, 0.3))
    engine.lookup_answer = lambda h, key: time.sleep(1.5)
    with pytest.raises(error) as raised:
        _look_up(engine.base)
    assert raised.value.kind == cec.ENGINE_UNREACHABLE


# ===========================================================================
# 2. The owed Stop, delivered by manage.py deliver_owed_stops
# ===========================================================================


def test_the_run_a_lookup_names_is_kept_and_sent_the_stop(engine):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    (run_id,) = engine.runs
    before = len(engine.requests)

    said, exited_zero = _deliver()

    assert exited_zero, said
    assert engine.sent(before) == [("POST", LOOKUP), ("POST", f"/api/scans/{run_id}/abort")]
    assert engine.lookups[0][1] == {"idempotency_key": scan.launch_key}
    assert engine.launch_keys() == [scan.launch_key], "the launch was sent again"
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, run_id, False)
    assert engine.runs[run_id]["state"] == "aborted"


@pytest.mark.parametrize("state, fields, reason", [
    ("no_run", {"launch_status": 409}, "answered the launch HTTP 409 and registered no run"),
    ("fenced", {}, "holds no launch with this scan's key"),
])
def test_a_launch_that_started_no_run_closes_the_stop_and_fails_the_scan(engine, state, fields, reason):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine, "gateway-502-before-engine")
    engine.lookup_answer = _answers(200, lambda key: _said(key, state, **fields))

    said, exited_zero = _deliver()

    assert exited_zero, said
    assert engine.aborts() == [] and len(engine.launches) == 1
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.verdict, scan.stop_owed) == (FAILED, None, None, False)
    assert reason in scan.error_message
    assert f"the records say {state}" in scan.error_message
    assert scan.stop_detail.startswith("Nothing to stop")
    assert _reconcile(client, scan).status_code == 409, "a stopped launch was sent again"
    assert len(engine.launches) == 1


def test_the_reason_a_launch_started_no_run_says_no_credential_of_the_target(engine):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)
    planted = "cnrylookup" + "0123456789"  # pragma: allowlist secret
    PentestScan.objects.filter(pk=scan.pk).update(target_url=f"https://user:{planted}@offline.invalid/")
    engine.lookup_answer = _answers(
        200, lambda key: {**_said(key, "no_run"), "detail": f"refused https://user:{planted}@offline.invalid/"})

    said, _exited_zero = _deliver()

    scan.refresh_from_db()
    assert scan.status == FAILED
    assert planted not in said + scan.error_message + scan.stop_detail


@pytest.mark.parametrize("what", ["the engine cannot say yet", *sorted(NO_ANSWER)])
def test_a_lookup_that_settles_nothing_leaves_the_stop_owed_and_says_which(engine, what):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    engine.lookup_answer, words = NO_ANSWER.get(
        what, (_answers(200, lambda key: _said(key, "unknown")), "cannot say yet"))

    said, exited_zero = _deliver()

    assert not exited_zero and "still owed" in said
    assert len(engine.lookups) == 1
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (UNKNOWN, None, True)
    for expected in ("Owed, not delivered", "this Stop has not stopped its run", words):
        assert expected in scan.stop_detail
    assert engine.aborts() == [] and len(engine.launches) == 1


def test_a_lookup_that_raises_anything_leaves_the_stop_owed(engine, monkeypatch):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)

    def broken(self, key):
        raise ValueError("a lookup broke, quoting something")

    monkeypatch.setattr(cec.CyberEngineClient, "lookup_launch", broken, raising=False)
    said, exited_zero = _deliver()

    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed and scan.status == UNKNOWN
    assert "ValueError" in scan.stop_detail
    assert "quoting something" not in said + scan.stop_detail


def test_a_run_whose_abort_fails_is_kept_and_the_next_delivery_needs_no_lookup(engine, monkeypatch):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)
    (run_id,) = engine.runs
    real = LookupEngine.abort
    monkeypatch.setattr(LookupEngine, "abort", lambda self, h, body: h.answer(500, {"detail": "no"}))

    _said_, exited_zero = _deliver()

    assert not exited_zero
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, run_id, True)
    assert f"run {run_id} is not known to be stopped" in scan.stop_detail

    monkeypatch.setattr(LookupEngine, "abort", real)
    assert _deliver()[1]
    assert len(engine.lookups) == 1


def _several_runs(engine, *older):  # noqa: F811
    """The engine names ``older`` runs, still running, beside the launch's own for its key."""
    (first,) = engine.runs
    for run_id in older:
        engine.runs[run_id] = dict(engine.runs[first], run_id=run_id)
    named = [first, *older]
    engine.lookup_answer = _answers(200, lambda key: _said(key, "run", run_id=first, run_ids=named))
    return first


def _aborts_refused_for(monkeypatch, *refused):
    """The engine answers 500 to a stop of each of ``refused``."""
    real = LookupEngine.abort

    def abort(self, h, body):
        if any(f"/{run_id}/abort" in h.path for run_id in refused):
            return h.answer(500, {"detail": "no"})
        return real(self, h, body)

    monkeypatch.setattr(LookupEngine, "abort", abort)
    return lambda: monkeypatch.setattr(LookupEngine, "abort", real)


def _abort_of(*run_ids):
    return [f"/api/scans/{run_id}/abort" for run_id in run_ids]


def test_every_run_the_engine_names_for_the_launch_is_sent_the_stop(engine):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older", "run-oldest", "run-older")

    said, exited_zero = _deliver()

    assert engine.aborts() == _abort_of(first, "run-older", "run-oldest")
    assert {run["state"] for run in engine.runs.values()} == {"aborted"}
    assert exited_zero, said
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, first, False)
    for run_id in (first, "run-older", "run-oldest"):
        assert run_id in scan.stop_detail
    assert "Owed" not in scan.stop_detail


@pytest.mark.parametrize("failing", ["first", "older"])
def test_a_run_that_does_not_answer_holds_back_no_other_and_keeps_the_stop_owed(engine, monkeypatch, failing):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older", "run-oldest")
    refused = first if failing == "first" else "run-older"
    others = [run_id for run_id in (first, "run-older", "run-oldest") if run_id != refused]
    answers_again = _aborts_refused_for(monkeypatch, refused)

    _said_, exited_zero = _deliver()

    assert engine.aborts() == _abort_of(first, "run-older", "run-oldest")
    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed and scan.engine_run_id == first
    assert f"Answered for: {', '.join(others)}." in scan.stop_detail
    assert f"Not known to be stopped: {refused}." in scan.stop_detail

    # The Stop pressed again reaches the run the scan names, and settles nothing it cannot.
    pressed = _stop(client, scan)
    assert pressed.status_code == 202 and pressed.json()["stop"]["state"] == "owed"

    # Sent again to every run: one already stopped answers that it had ended.
    answers_again()
    said, exited_zero = _deliver()
    assert exited_zero, said
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, first, False)
    assert {run["state"] for run in engine.runs.values()} == {"aborted"}
    assert "had already ended" in scan.stop_detail
    assert len(engine.launches) == 1


def test_a_run_whose_stop_is_not_in_force_yet_keeps_the_stop_owed(engine, monkeypatch):  # noqa: F811
    """The engine has the stop for one of the launch's runs and does not have it in force:
    that run goes on, so the Stop is not delivered to every run."""
    _client_, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older")
    real = LookupEngine.abort

    def abort(self, h, body):
        if "/run-older/abort" not in h.path:
            return real(self, h, body)
        return h.answer(202, {"run_id": "run-older", "state": None, "reason": "r", "recorded": False},
                        headers={"X-Stop-Acceptance-Unavailable": "the stop is not in force yet"})

    monkeypatch.setattr(LookupEngine, "abort", abort)
    _said_, exited_zero = _deliver()

    assert engine.aborts() == _abort_of(first, "run-older")
    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed and f"Answered for: {first}." in scan.stop_detail
    assert "Not known to be stopped: run-older." in scan.stop_detail


def test_an_abort_that_raises_anything_holds_back_no_other_run(engine, monkeypatch):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older")
    real = cec.CyberEngineClient.abort_scan

    def abort(self, run_id, reason=None):
        if run_id == first:
            raise ValueError("an abort broke, quoting something")
        return real(self, run_id, reason)

    monkeypatch.setattr(cec.CyberEngineClient, "abort_scan", abort)
    said, exited_zero = _deliver()

    assert engine.aborts() == _abort_of("run-older")
    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed and f"Not known to be stopped: {first}." in scan.stop_detail
    assert "quoting something" not in said + scan.stop_detail


@pytest.mark.parametrize("by", ["command", "reconcile", "stop"])
def test_a_stop_part_delivered_stays_owed_while_no_lookup_answers(engine, monkeypatch, by):  # noqa: F811
    """The run the scan names answers, and the others cannot be learned: never delivered."""
    client, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older")
    _aborts_refused_for(monkeypatch, "run-older")
    _deliver()
    engine.lookup_answer = NO_ANSWER["the engine's 503"][0]
    before = len(engine.requests)

    if by == "command":
        assert not _deliver()[1]
    elif by == "reconcile":
        answer = _reconcile(client, scan)
        assert answer.status_code == 202, answer.content
        assert answer.json()["engine_run_id"] == first and "collect_url" not in answer.json()
    else:
        assert _stop(client, scan).status_code == 202
        assert ("POST", LOOKUP) not in engine.sent(before)

    assert ("POST", f"/api/scans/{first}/abort") in engine.sent(before)
    assert ("POST", "/api/scan") not in engine.sent(before)
    scan.refresh_from_db()
    assert scan.stop_owed and scan.engine_run_id == first
    assert "Owed, not delivered to every run" in scan.stop_detail


def test_a_part_delivered_stop_whose_records_the_engine_has_dropped_is_settled(engine, monkeypatch):  # noqa: F811
    """The engine keeps the record of a run that is live, so a key it no longer holds has
    nothing running under it. The scan names a run, so it is collected, never failed."""
    _client_, scan = _owed_on_a_lost_launch(engine)
    first = _several_runs(engine, "run-older")
    _aborts_refused_for(monkeypatch, "run-older")
    _deliver()
    engine.lookup_answer = _answers(200, lambda key: _said(key, "fenced"))

    assert _deliver()[1]

    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, first, False)


def test_runs_past_the_bound_are_named_and_keep_the_stop_owed(engine):  # noqa: F811
    from pentest import views

    bound = getattr(views, "RUNS_STOPPED_AT_ONCE", None)
    assert bound, "the runs one delivery is sent to are not bounded"
    _client_, scan = _owed_on_a_lost_launch(engine)
    older = [f"run-{n:03d}" for n in range(bound + 1)]
    first = _several_runs(engine, *older)

    _said_, exited_zero = _deliver()

    assert engine.aborts() == _abort_of(first, *older[:bound - 1])
    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed
    assert f"Not sent to yet: {', '.join(older[bound - 1:])}." in scan.stop_detail


@pytest.mark.parametrize("configured, used", [((2.0, 60.0), (2.0, 5.0)), ((2.0, 1.0), (2.0, 1.0))])
def test_a_lookup_waits_briefly_and_a_stop_as_long_as_it_did(monkeypatch, configured, used):
    monkeypatch.setattr(cec, "ENGINE_TIMEOUT", configured)
    waits = {}

    def post(url, *, timeout, **_how):
        waits[url.rsplit("/", 1)[-1]] = timeout
        raise cec.requests.ConnectionError("not sent")

    monkeypatch.setattr(cec.outbound, "post", post)
    client = cec.CyberEngineClient(base_url="http://engine.invalid", api_key=OPERATOR)
    for call in (client.lookup_launch, client.abort_scan):
        with pytest.raises(cec.EngineError):
            call("one")

    assert waits == {"launch-lookup": used, "abort": configured}


def test_a_stop_whose_run_is_named_is_sent_before_any_lookup(engine):  # noqa: F811
    """A lookup that hangs may not hold back the Stop owed on another scan."""
    _client_, unknown = _owed_on_a_lost_launch(engine)
    named = PentestScan.objects.create(
        user=unknown.user, target_url=lost.TARGET, consent=True, status=PENDING,
        engine_run_id="run-named", stop_requested_at=timezone.now(),
    )
    assert named.pk > unknown.pk
    before = len(engine.requests)

    _deliver()

    assert engine.sent(before)[:2] == [("POST", "/api/scans/run-named/abort"), ("POST", LOOKUP)]


def test_with_no_engine_configured_the_stop_stays_owed_and_says_so(engine, settings):  # noqa: F811
    _client_, scan = _owed_on_a_lost_launch(engine)
    settings.CYBERENGINE_URL = ""

    _said_, exited_zero = _deliver()

    assert not exited_zero
    scan.refresh_from_db()
    assert scan.stop_owed and scan.status == UNKNOWN
    assert "no engine is configured" in scan.stop_detail


def test_only_an_unknown_launch_is_looked_up(engine):  # noqa: F811
    """A launch still waiting for its answer is under way: a lookup could fence it."""
    scan = PentestScan.objects.create(
        user=_analyst(), target_url=lost.TARGET, consent=True, status=PENDING, stop_requested_at=timezone.now(),
    )
    assert not _deliver()[1]
    assert engine.lookups == []
    scan.refresh_from_db()
    assert scan.stop_owed and scan.status == PENDING


# ===========================================================================
# 3. The reconcile: it looks up while a Stop is owed, and never sends the launch
# ===========================================================================


def test_a_reconcile_adopts_the_run_a_lookup_names_without_sending_the_launch(engine):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    (run_id,) = engine.runs
    before = len(engine.requests)

    reconciled = _reconcile(client, scan)

    assert engine.sent(before) == [("POST", LOOKUP), ("POST", f"/api/scans/{run_id}/abort")]
    assert reconciled.status_code == 202, reconciled.content
    body = reconciled.json()
    assert (body["status"], body["engine_run_id"], body["stop"]["state"]) == (PENDING, run_id, "delivered")
    assert body["collect_url"] == f"/api/pentest/scans/{scan.uuid}/collect/"
    assert client.post(body["collect_url"], format="json").json()["status"] == PentestScan.STATUS_STOPPED


def test_a_reconcile_of_a_launch_that_started_no_run_ends_the_scan(engine):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine, "gateway-502-before-engine")

    reconciled = _reconcile(client, scan)

    assert reconciled.status_code == 200, reconciled.content
    body = reconciled.json()
    assert (body["status"], body["engine_run_id"], body["stop"]["state"]) == (FAILED, None, "delivered")
    assert "holds no launch with this scan's key" in body["detail"]
    assert engine.runs == {} and len(engine.launches) == 1
    assert engine.fenced == {scan.launch_key}


@pytest.mark.parametrize("what", ["an older engine's 404", "the engine's 503", "a gateway's page"])
def test_a_reconcile_whose_lookup_settles_nothing_is_refused_as_before(engine, what):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    engine.lookup_answer, words = NO_ANSWER[what]

    reconciled = _reconcile(client, scan)

    assert reconciled.status_code == 409, reconciled.content
    body = reconciled.json()
    assert "a Stop is owed on this scan" in body["error"]
    assert body["stop"]["state"] == "owed" and words in body["stop"]["detail"]
    assert body["status"] == UNKNOWN and len(engine.launches) == 1
    assert len(engine.lookups) == 1


def test_a_reconcile_with_no_stop_owed_asks_no_lookup(engine):  # noqa: F811
    """A lookup of a launch the engine never saw fences its key, so the resend an
    operator asked for would be refused. With no Stop owed the launch is sent again,
    as it always was."""
    client, _response, scan = _lost_launch(engine, "gateway-502-before-engine")

    reconciled = _reconcile(client, scan)

    assert reconciled.status_code == 200, reconciled.content
    assert engine.lookups == [] and len(engine.launches) == 2 and len(engine.runs) == 1


# ===========================================================================
# 4. The safety rule
# ===========================================================================


def _run_named(key):
    return _said(key, "run", run_id="run-1", run_ids=["run-1"])


BRANCHES = {
    "run": _answers(200, _run_named),
    "no_run": _answers(200, lambda k: _said(k, "no_run", launch_status=429)),
    "fenced": _answers(200, lambda k: _said(k, "fenced")),
    "unknown": _answers(200, lambda k: _said(k, "unknown")),
    **{what: answer for what, (answer, _words) in NO_ANSWER.items()},
}


@pytest.mark.parametrize("branch", sorted(BRANCHES))
def test_no_stop_path_sends_a_launch_whatever_the_lookup_answers(engine, branch):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    engine.lookup_answer = BRANCHES[branch]
    before = len(engine.requests)

    _deliver()
    _stop(client, scan)
    _reconcile(client, scan)
    _deliver()
    _stop(client, scan)

    sent = engine.sent(before)
    assert ("POST", LOOKUP) in sent, "nothing was looked up, so this holds nothing"
    assert ("POST", "/api/scan") not in sent
    assert not [p for _m, p in sent if "abort-all" in p]
    assert len(engine.launches) == 1 and len(engine.runs) == 1


def test_the_stop_s_own_answer_asks_no_lookup_however_often_it_is_pressed(engine):  # noqa: F811
    client, scan = _owed_on_a_lost_launch(engine)
    engine.lookup_answer = lambda h, key: time.sleep(lost.STALL_SECONDS)
    before = len(engine.requests)

    began = time.monotonic()
    again = _stop(client, scan)
    took = time.monotonic() - began

    assert again.status_code == 202, again.content
    assert again.json()["stop"]["state"] == "owed"
    assert engine.sent(before) == []
    assert took < cec.ENGINE_TIMEOUT[1], took


@pytest.fixture
def wrapped(monkeypatch):
    """Requests wrapped in a transaction, in memory, as Django reads it per request."""
    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)


def _pressed_during_the_lookup(scan, act, answers):
    """A lookup answer that first does ``act`` on the engine's own thread."""
    def answer(h, key):
        try:
            act(PentestScan.objects.get(pk=scan.pk))
        finally:
            connection.close()
        return answers(h, key)

    return answer


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("by", ["command", "reconcile"])
def test_a_stop_pressed_while_a_lookup_is_out_is_answered_at_once(engine, wrapped, by):  # noqa: F811
    """The lookup holds no lock and no transaction a Stop needs, and the first Stop was
    committed before it was sent."""
    client, scan = _owed_on_a_lost_launch(engine)
    seen = []

    def press(row):
        request = APIRequestFactory().post(f"/api/pentest/scans/{row.uuid}/stop/", {}, format="json")
        force_authenticate(request, user=row.user)
        from pentest import views

        began = time.monotonic()
        answer = views.stop_pentest_scan(request, scan_id=row.uuid)
        seen.append((row.stop_owed, answer.status_code, time.monotonic() - began))

    in_a_transaction = []
    real = cec.CyberEngineClient._send_post

    def watched(self, *args, **kwargs):
        in_a_transaction.append(connection.in_atomic_block)
        return real(self, *args, **kwargs)

    engine.lookup_answer = _pressed_during_the_lookup(scan, press, engine.look_up)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(cec.CyberEngineClient, "_send_post", watched)
        _deliver() if by == "command" else _reconcile(client, scan)

    ((recorded, status, took),) = seen
    assert recorded and status == 202
    assert took < 2.0, took
    assert in_a_transaction == [False, False]
    scan.refresh_from_db()
    assert not scan.stop_owed and len(engine.aborts()) == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("state", ["fenced", "no_run", "unknown"])
def test_a_run_named_while_the_lookup_was_out_is_sent_the_stop_whatever_it_answers(engine, state):  # noqa: F811
    """A lookup's answer is older than the row by then: it closes nothing and fails nothing."""
    _client_, scan = _owed_on_a_lost_launch(engine)
    (run_id,) = engine.runs

    def name(row):
        PentestScan.objects.filter(pk=row.pk).update(engine_run_id=run_id, status=PENDING)

    engine.lookup_answer = _pressed_during_the_lookup(scan, name, _answers(200, lambda k: _said(k, state)))

    assert _deliver()[1]
    assert engine.aborts() == [f"/api/scans/{run_id}/abort"]
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, run_id, False)


@pytest.mark.django_db(transaction=True)
def test_a_stop_asked_while_a_launch_loses_its_answer_is_delivered_by_that_launch(engine):  # noqa: F811
    analyst = _analyst()
    engagement = _engagement(analyst)
    engine.finish_on_read = False
    engine.modes.append("lost-reset")
    stops = []

    def stop_arrives(run_id):
        try:
            stops.append(_stop(_client(analyst), PentestScan.objects.get(user=analyst)).status_code)
        finally:
            connection.close()

    engine.before_answer = stop_arrives
    _response, scan = _launch(_client(analyst), engagement)

    (run_id,) = engine.runs
    assert stops == [202]
    assert engine.aborts() == [f"/api/scans/{run_id}/abort"]
    scan.refresh_from_db()
    assert (scan.status, scan.engine_run_id, scan.stop_owed) == (PENDING, run_id, False)
    assert len(engine.launches) == 1


def test_a_stop_pressed_again_after_a_lookup_goes_to_the_same_run(engine):  # noqa: F811
    """The run is kept on the scan, so nothing is looked up again."""
    client, scan = _owed_on_a_lost_launch(engine)
    (run_id,) = engine.runs
    assert _deliver()[1]
    assert _stop(client, scan).status_code == 200
    assert _deliver()[1]
    assert set(engine.aborts()) == {f"/api/scans/{run_id}/abort"}
    assert len(engine.lookups) == 1 and len(engine.launches) == 1
