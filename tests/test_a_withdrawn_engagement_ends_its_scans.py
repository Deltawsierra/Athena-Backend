"""Withdrawing an engagement's authority stops the scans it no longer authorises.

An engagement authorises a scan while it is running, inside its testing window, and names
the target's host in its scope. Moved off running, its window closed, or a host taken out of
its scope, it authorises that no more, and each open scan of it gets its Stop, on the road a
pressed Stop takes: owed until the engine confirms, and sent again until then
(pentest.owed_stops). A window that runs out by the clock is found by the same thread.

The engagement is saved first, always, and nothing after that can fail the answer or hold it.
"""

from __future__ import annotations

import threading
import time
import uuid
from datetime import timedelta

import pytest
from django.db import DatabaseError, connection, transaction
from django.test import RequestFactory
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from pentest import owed_stops, withdrawn
from pentest.models import Engagement, PentestScan
from tests.test_a_lost_launch_answer_reads_unknown import (
    SCAN_URL,
    TARGET,
    _analyst,
    _client,
    _engagement,
    _launch,
    engine,  # noqa: F401 - a fixture, used by name
)

pytestmark = pytest.mark.django_db(transaction=True)

LANDS_WITHIN = 20.0


def _until(true, within=LANDS_WITHIN):
    ends = time.monotonic() + within
    while not (landed := true()) and time.monotonic() < ends:
        time.sleep(0.02)
    return landed


@pytest.fixture()
def keeper():
    assert owed_stops.start()
    yield
    owed_stops.stop()


def _scan(engagement, *, run=None, target=TARGET, **over):
    values = {
        "user": engagement.created_by, "engagement": engagement, "target_url": target, "consent": True,
        "status": PentestScan.STATUS_PENDING, "engine_run_id": run,
    }
    return PentestScan.objects.create(**{**values, **over})


def _running(engine, engagement, **over):  # noqa: F811
    """An open scan of ``engagement`` whose run goes on at the engine."""
    engine.finish_on_read = False
    run = str(uuid.uuid4())
    engine.runs[run] = {"run_id": run, "state": "running", "done": False}
    return _scan(engagement, run=run, **over)


def _patch(engagement, **data):
    answer = _client(engagement.created_by).patch(f"/api/pentest/engagements/{engagement.pk}/", data, format="json")
    assert answer.status_code == 200, answer.content
    return answer.json()


def _aborted(engine, scan):  # noqa: F811
    return f"/api/scans/{scan.engine_run_id}/abort" in engine.aborts()


def _past():
    return (timezone.now() - timedelta(minutes=1)).isoformat()


WITHDRAWN = {
    "paused": lambda: {"status": "paused"},
    "cancelled": lambda: {"status": "cancelled"},
    "completed": lambda: {"status": "completed"},
    "its scope emptied": lambda: {"scope_hosts": []},
    "its window closed": lambda: {"testing_window_end": _past()},
    "its window taken away": lambda: {"testing_window_end": None},
}


# ------------------------------------------------------------------------- the withdrawal


@pytest.mark.parametrize("how", list(WITHDRAWN))
def test_a_withdrawal_stops_the_open_scans_of_that_engagement_and_no_other(engine, keeper, how):  # noqa: F811
    analyst = _analyst()
    engagement, other = _engagement(analyst), _engagement(analyst)
    scan, untouched = _running(engine, engagement), _running(engine, other)
    ended = _scan(engagement, run=str(uuid.uuid4()), status=PentestScan.STATUS_COMPLETED)

    said = _patch(engagement, **WITHDRAWN[how]())
    assert [(row["scan_id"], row["state"]) for row in said["scans"]] == [(str(scan.uuid), "owed")]
    assert "stopped" not in said["scans"][0]["detail"].lower()

    assert _until(lambda: _aborted(engine, scan))
    assert _until(lambda: not PentestScan.objects.get(pk=scan.pk).stop_owed)
    # Everything of the engagement is asked beside it (the test of that has the rest), and no other scan's run.
    assert [path for path in engine.aborts() if path != "/api/engagements/abort"] == [f"/api/scans/{scan.engine_run_id}/abort"]
    for left in (untouched, ended):
        left.refresh_from_db()
        assert left.stop_requested_at is None


def test_a_scope_that_got_smaller_stops_only_the_scans_whose_host_left_it(engine, keeper):  # noqa: F811
    engagement = _engagement(_analyst(), scope_hosts=["a.example", "b.example"])
    kept = _running(engine, engagement, target="https://www.a.example/")
    left = _running(engine, engagement, target="https://b.example/login")
    said = _patch(engagement, scope_hosts=["a.example"])
    assert [row["scan_id"] for row in said["scans"]] == [str(left.uuid)]
    assert _until(lambda: _aborted(engine, left))
    kept.refresh_from_db()
    assert kept.stop_requested_at is None and not _aborted(engine, kept)


@pytest.mark.parametrize(
    "change",
    [{"name": "Another name"}, {"status": "running"}, {"scope_hosts": ["offline.invalid", "more.example"]},
     {"scope_summary": "in words"}],
    ids=["its name", "running as it was", "a wider scope", "its summary"],
)
def test_a_change_that_withdraws_nothing_sends_nothing(engine, keeper, change):  # noqa: F811
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    said = _patch(engagement, **change)
    assert said.get("scans", []) == []
    owed_stops._LOOK.set()
    time.sleep(0.5)
    scan.refresh_from_db()
    assert scan.stop_requested_at is None and engine.aborts() == []


def test_the_answer_says_stopped_only_of_a_scan_the_engine_confirmed(engine):  # noqa: F811
    engagement = _engagement(_analyst())
    now = timezone.now()
    stopped = _running(engine, engagement, stop_requested_at=now, stop_delivered_at=now, stop_detail="In force.")
    pressed = _running(engine, engagement, stop_requested_at=now, stop_detail="Owed.")
    going, waiting = _running(engine, engagement), _scan(engagement)
    lost = _scan(engagement, status=PentestScan.STATUS_UNKNOWN)
    said = {row["scan_id"]: row["state"] for row in _patch(engagement, status="paused")["scans"]}
    assert said == {
        str(stopped.uuid): "stopped", str(pressed.uuid): "owed", str(going.uuid): "owed", str(waiting.uuid): "owed",
        str(lost.uuid): "not-known",
    }
    pressed.refresh_from_db()
    assert pressed.stop_requested_at == now  # the person's own Stop stands as it was asked


def test_authority_given_back_undoes_no_stop(engine):  # noqa: F811
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    _patch(engagement, status="paused")
    said = _patch(engagement, status="running")
    assert said["scans"] == []
    scan.refresh_from_db()
    assert scan.stop_owed


# --------------------------------------------------- nothing holds the save or the answer


def test_the_answer_waits_for_no_engine(engine, keeper, monkeypatch):  # noqa: F811
    """The engine takes the stop and does not answer."""
    from ai_engine.services import cyberengine_client as cec

    engagement = _engagement(_analyst())
    _patch(engagement, name="warm")  # this process's first
    scan = _running(engine, engagement)
    asked = threading.Event()

    def hangs(self, run_id, reason=None):
        asked.set()
        time.sleep(3)
        raise cec.EngineError("no answer")

    monkeypatch.setattr(cec.CyberEngineClient, "abort_scan", hangs)
    began = time.monotonic()
    said = _patch(engagement, status="cancelled")
    took = time.monotonic() - began
    assert took < 1.0 and [row["state"] for row in said["scans"]] == ["owed"]
    assert asked.wait(LANDS_WITHIN)
    scan.refresh_from_db()
    assert scan.stop_owed


@pytest.mark.parametrize("fault", ["the scans cannot be read", "the stops cannot be written", "a defect"])
def test_a_fault_after_the_save_fails_neither_the_save_nor_the_answer(engine, monkeypatch, fault):  # noqa: F811
    """And the thread that looks for owed Stops finds the scan by itself."""
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)

    def raises(*_args, **_kwargs):
        raise (ValueError if fault == "a defect" else DatabaseError)("not now")

    with monkeypatch.context() as broken:
        broken.setattr(withdrawn, "_ask" if fault == "the stops cannot be written" else "_no_longer_authorised", raises)
        said = _patch(engagement, status="paused")
    assert said["status"] == "paused" and said["scans"] is None and "by itself" in said["scans_detail"]
    engagement.refresh_from_db()
    assert engagement.status == "paused"
    owed_stops.start()
    try:
        assert _until(lambda: _aborted(engine, scan))
    finally:
        owed_stops.stop()


def test_a_held_write_lock_after_the_save_does_not_hold_the_answer(engine):  # noqa: F811
    if connection.vendor != "sqlite":
        pytest.skip("the one write lock is SQLite's")
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    _patch(engagement, name="warm")
    let_go = threading.Event()

    def holds(reached):
        try:
            with transaction.atomic():
                reached.set()
                let_go.wait(30)
        finally:
            connection.close()

    # Taken by somebody the moment the engagement is saved.
    real, reached = Engagement.save, threading.Event()

    def saves(self, *args, **kwargs):
        real(self, *args, **kwargs)
        threading.Thread(target=holds, args=(reached,), daemon=True).start()
        assert reached.wait(10)

    Engagement.save = saves
    try:
        began = time.monotonic()
        said = _patch(engagement, status="paused")
        took = time.monotonic() - began
    finally:
        Engagement.save = real
        let_go.set()
    assert took < 1.5, took
    assert said["status"] == "paused" and said["scans"] is None
    scan.refresh_from_db()
    assert scan.stop_requested_at is None  # and the thread finds it, as above


# ----------------------------------------------------------------- nobody sent a request


def test_a_window_that_runs_out_by_the_clock_stops_its_scans(engine, keeper):  # noqa: F811
    analyst = _analyst()
    ends = timezone.now() + timedelta(seconds=3)
    engagement, open_for_long = _engagement(analyst, testing_window_end=ends), _engagement(analyst)
    scan, other = _running(engine, engagement), _running(engine, open_for_long)
    owed_stops._LOOK.set()
    assert _until(lambda: _aborted(engine, scan))
    late = (timezone.now() - ends).total_seconds()
    print(f"the Stop reached the engine {late:.2f} s after the window ran out")
    assert 0 <= late < 3.0
    assert not _aborted(engine, other)
    other.refresh_from_db()
    assert other.stop_requested_at is None


@pytest.mark.parametrize("how", ["the row changed by somebody else", "the engagement gone"])
def test_a_withdrawal_no_request_made_is_found_too(engine, keeper, how):  # noqa: F811
    """In the admin, a shell, a cascade."""
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    if how == "the engagement gone":
        Engagement.objects.filter(pk=engagement.pk).delete()
    else:
        Engagement.objects.filter(pk=engagement.pk).update(status="completed")
    assert _until(lambda: _aborted(engine, scan))


# ------------------------------------------------------------ a launch that is on its way


def _withdraw_by_request(engagement):
    from pentest import views

    request = APIRequestFactory().patch(f"/api/pentest/engagements/{engagement.pk}/", {"status": "cancelled"}, format="json")
    force_authenticate(request, user=engagement.created_by)
    answer = views.engagement_detail(request, engagement_id=engagement.pk)
    assert answer.status_code == 200
    return answer.data


def test_a_launch_that_was_authorised_and_not_sent_yet_is_not_sent(engine, monkeypatch):  # noqa: F811
    """The withdrawal lands after the launch's first check, and before its row is there."""
    analyst = _analyst()
    engagement = _engagement(analyst)
    said = []
    monkeypatch.setattr("pentest.views.preflight.check",
                        lambda client, tenant_id=None: said.append(_withdraw_by_request(engagement)))
    response, scan = _launch(_client(analyst), engagement)
    assert said[0]["scans"] == [] and engine.launches == []
    assert response.status_code == 403 and "nothing was started" in response.json()["error"]
    assert scan.status == PentestScan.STATUS_FAILED and not scan.stop_owed


def test_a_launch_whose_row_the_withdrawal_saw_is_not_sent(engine, monkeypatch):  # noqa: F811
    """It lands between the launch's row and the request to the engine."""
    from pentest import views

    analyst = _analyst()
    engagement = _engagement(analyst)
    said, real = [], views._send_launch

    def sends(*args, **kwargs):
        said.append(_withdraw_by_request(engagement))
        return real(*args, **kwargs)

    monkeypatch.setattr(views, "_send_launch", sends)
    response, scan = _launch(_client(analyst), engagement)
    assert [row["state"] for row in said[0]["scans"]] == ["owed"] and engine.launches == []
    assert response.status_code == 403
    assert scan.status == PentestScan.STATUS_FAILED and not scan.stop_owed  # nothing was left to stop


def test_a_launch_the_engine_has_already_is_stopped_the_moment_its_run_is_named(engine):  # noqa: F811
    """The other order: the request is at the engine when the withdrawal lands."""
    analyst = _analyst()
    engagement = _engagement(analyst)
    said = []

    def withdraws(_run_id):
        try:
            said.append(_withdraw_by_request(engagement))
        finally:
            connection.close()

    engine.before_answer, engine.finish_on_read = withdraws, False
    _response, scan = _launch(_client(analyst), engagement)
    assert [row["state"] for row in said[0]["scans"]] == ["owed"]
    assert engine.aborts() == [f"/api/scans/{scan.engine_run_id}/abort"]
    kinds = [path.rsplit("/", 1)[-1] if path.endswith("abort") else method for method, path, _h in engine.requests]
    assert kinds.index("abort") < kinds.index("GET"), kinds  # before its result was asked for
    assert not scan.stop_owed


def test_a_launch_sent_again_loses_too_and_its_first_send_stays_unknown(engine, monkeypatch):  # noqa: F811
    analyst = _analyst()
    engagement, client = _engagement(analyst), _client(analyst)
    engine.modes.append("gateway-502-before-engine")
    _response, scan = _launch(client, engagement)
    sent = len(engine.launches)
    monkeypatch.setattr("pentest.views.preflight.check",
                        lambda _client, tenant_id=None: _withdraw_by_request(engagement) and {"verdict": "unchanged"})
    answer = client.post(f"/api/pentest/scans/{scan.uuid}/reconcile/", format="json")
    assert answer.status_code == 409 and len(engine.launches) == sent
    scan.refresh_from_db()
    assert scan.status == PentestScan.STATUS_UNKNOWN and scan.stop_owed


def test_a_launch_against_a_model_endpoint_is_not_sent_either(engine, monkeypatch):  # noqa: F811
    from ai_engine.services.cyberengine_client import CyberEngineClient

    analyst = _analyst()
    engagement = _engagement(analyst)
    sent = []
    # An engine that tests assistants: where none does, nothing is started and none is recorded.
    monkeypatch.setattr(CyberEngineClient, "serves_llm_scans", lambda self: True)
    monkeypatch.setattr(CyberEngineClient, "run_llm_scan", lambda self, payload: sent.append(payload))
    monkeypatch.setattr("pentest.views.preflight.check",
                        lambda client, tenant_id=None: _withdraw_by_request(engagement) and {"verdict": "unchanged"})
    answer = _client(analyst).post("/api/pentest/llm-scan/", {
        "base_url": "https://offline.invalid/v1", "consent": True, "engagement_id": engagement.pk}, format="json")
    assert answer.status_code == 403 and sent == []
    assert PentestScan.objects.get(uuid=answer.json()["scan_id"]).status == PentestScan.STATUS_FAILED


# ------------------------------------------------------------------------------ the delete


def test_an_engagement_with_an_open_scan_is_not_deleted_until_it_has_ended(engine):  # noqa: F811
    engagement = _engagement(_analyst())
    client = _client(engagement.created_by)
    going, lost = _running(engine, engagement), _scan(engagement, status=PentestScan.STATUS_UNKNOWN)
    url = f"/api/pentest/engagements/{engagement.pk}/"
    refused = client.delete(url)
    assert refused.status_code == 409
    body = refused.json()
    assert body["code"] == "scans_open" and "PATCH" in body["detail"]
    assert {row["scan_id"] for row in body["scans"]} == {str(going.uuid), str(lost.uuid)}
    assert Engagement.objects.filter(pk=engagement.pk).exists() and engine.aborts() == []

    PentestScan.objects.filter(pk=going.pk).update(stop_requested_at=timezone.now(), stop_delivered_at=timezone.now())
    PentestScan.objects.filter(pk=lost.pk).update(status=PentestScan.STATUS_FAILED)
    assert client.delete(url).status_code == 204
    going.refresh_from_db()
    assert going.engagement_id is None  # the scan's record stays


def test_a_launch_of_an_engagement_deleted_meanwhile_starts_nothing(engine, monkeypatch):  # noqa: F811
    analyst = _analyst()
    engagement = _engagement(analyst)
    monkeypatch.setattr("pentest.views.preflight.check",
                        lambda client, tenant_id=None: Engagement.objects.filter(pk=engagement.pk).delete())
    response = _client(analyst).post(SCAN_URL, {"url": TARGET, "consent": True, "engagement_id": engagement.pk}, format="json")
    assert response.status_code == 403 and engine.launches == []


# --------------------------------------------------------------------- what is held a stop


@pytest.mark.parametrize(
    ("hosts", "stop"),
    [([], True), (["a.example"], True), (["b.example", "a.example"], False), (["a.example", "c.example"], False),
     (["a.example", "b.example", "c.example"], False), (["c.example"], False)],
    ids=["emptied", "one left out", "the same", "one changed", "wider", "another"],
)
def test_a_scope_that_only_got_smaller_is_a_stop(hosts, stop):
    """No gateway or throttle holds it back. A change that adds a host is judged like any other."""
    import json

    from safety.stops import is_stop

    engagement = _engagement(_analyst(), scope_hosts=["a.example", "b.example"])
    request = RequestFactory().patch(f"/api/pentest/engagements/{engagement.pk}/", json.dumps({"scope_hosts": hosts}),
                                     content_type="application/json")
    assert is_stop(request) is stop


