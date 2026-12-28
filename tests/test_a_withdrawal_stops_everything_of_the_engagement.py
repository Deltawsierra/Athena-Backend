"""A withdrawn engagement's Stop reaches everything the engine runs for it, and every launch
says when its testing window ends.

The scans this service launched are stopped one by one (pentest.withdrawn). Retests are
started at the engine by others, under the same reference. So a withdrawal also asks the
engine to stop everything of that engagement, and that Stop is owed like any other: sent
again until the engine confirms it. An engine that does not have the route yet is said so,
and the single Stops go as ever.
"""

from __future__ import annotations

import json
import time
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.db import OperationalError
from django.utils import timezone

from pentest import owed_stops, withdrawn
from pentest.models import Engagement, EngagementStop, PentestScan
from tests.test_a_lost_launch_answer_reads_unknown import (
    _analyst,
    _client,
    _closed_port_url,
    _engagement,
    _launch,
    engine,  # noqa: F401 - a fixture, used by name
)
from tests.test_a_withdrawn_engagement_ends_its_scans import _patch, _running, _until, keeper  # noqa: F401

pytestmark = pytest.mark.django_db(transaction=True)

ROUTE = "/api/engagements/abort"


@pytest.fixture()
def quick(monkeypatch):
    """Owed Stops are tried again quickly."""
    monkeypatch.setattr(owed_stops, "FIRST_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(owed_stops, "LONGEST_WAIT_AT_FIRST_SECONDS", 0.2)


@pytest.fixture()
def asked(engine):  # noqa: F811
    """What an engine that has the route was asked, each body as it came. ``answers`` says how
    the next ones are answered, first first; otherwise it stops everything of the reference."""
    got, answers = [], []
    handler = engine.server.RequestHandlerClass
    before = handler.do_POST

    def do_POST(self):
        if self.path != ROUTE:
            return before(self)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        got.append(body)
        if answers:
            status, said, kind = answers.pop(0)
            return self.answer(status, text=said if isinstance(said, str) else json.dumps(said), content_type=kind)
        with engine.lock:
            stopped = [run_id for run_id, run in engine.runs.items()
                       if run.get("engagement_ref") == body["engagement_ref"] and not run["done"]]
            for run_id in stopped:
                engine.runs[run_id].update(state="aborted", done=True)
        return self.answer(200, {"engagement_ref": body["engagement_ref"], "stopping": stopped,
                                 "reason": body.get("reason"), "recorded": True, "flushed": True})

    handler.do_POST = do_POST
    got_and = type("Asked", (list,), {})(got)
    got_and.got, got_and.answers = got, answers
    return got_and


def _read(engagement):
    return _client(engagement.created_by).get(f"/api/pentest/engagements/{engagement.pk}/").json()


def _stop_of(engagement):
    return _read(engagement)["engagement_stop"]


def _retest(engine, engagement, run="retest-1"):  # noqa: F811
    engine.runs[run] = {"run_id": run, "state": "running", "done": False, "engagement_ref": str(engagement.pk)}
    return engine.runs[run]


# --------------------------------------------------------------------------- it is asked


@pytest.mark.parametrize("change", [{"status": "paused"}, {"scope_hosts": []}, {"testing_window_end": None}],
                         ids=["paused", "its scope emptied", "its window closed"])
def test_a_withdrawal_stops_what_others_started_for_the_engagement_too(engine, asked, keeper, change):  # noqa: F811
    engagement, other = _engagement(_analyst()), _engagement(_analyst())
    retest, untouched = _retest(engine, engagement), _retest(engine, other, "retest-2")
    assert _stop_of(engagement) is None
    said = _patch(engagement, **change)
    assert said["engagement_stop"]["state"] == "owed"
    assert _until(lambda: _stop_of(engagement)["state"] == "stopped")
    assert [body["engagement_ref"] for body in asked.got] == [str(engagement.pk)]
    assert retest["done"] and not untouched["done"]
    assert "1 run" in _stop_of(engagement)["detail"]


def test_a_smaller_scope_stops_its_scans_one_by_one_and_not_everything(engine, asked, keeper):  # noqa: F811
    engagement = _engagement(_analyst(), scope_hosts=["a.example", "b.example"])
    left = _running(engine, engagement, target="https://b.example/")
    said = _patch(engagement, scope_hosts=["a.example"])
    assert said["engagement_stop"] is None and "retest" in said["scans_detail"].lower()
    assert _until(lambda: engine.aborts() == [f"/api/scans/{left.engine_run_id}/abort"])
    assert asked.got == []


def test_a_window_that_runs_out_stops_everything_once_with_no_scan_of_ours_open(engine, asked, keeper):  # noqa: F811
    analyst = _analyst()
    now = timezone.now()
    engagement = _engagement(analyst, testing_window_end=now + timedelta(seconds=2))
    _engagement(analyst, testing_window_start=now - timedelta(days=9), testing_window_end=now - timedelta(days=8))
    retest = _retest(engine, engagement)
    owed_stops._LOOK.set()
    assert _until(lambda: retest["done"])
    late = (timezone.now() - engagement.testing_window_end).total_seconds()
    assert 0 <= late < 3.0
    for _ in range(3):
        owed_stops._LOOK.set()
        time.sleep(0.2)
    assert [body["engagement_ref"] for body in asked.got] == [str(engagement.pk)]


# --------------------------------------------------------------------- it is owed like any


def test_it_is_sent_again_until_the_engine_has_it_recorded(engine, asked, keeper, quick):  # noqa: F811
    unrecorded = {"stopping": None, "stopped_here": 0, "stopped_here_runs": [], "recorded": False, "detail": "not yet"}
    asked.answers += [(202, unrecorded, "application/json"), (404, "<html>no such page</html>", "text/html"),
                      (502, "bad gateway", "text/plain")]
    engagement = _engagement(_analyst())
    retest = _retest(engine, engagement)
    _patch(engagement, status="cancelled")
    assert _until(lambda: _stop_of(engagement)["state"] == "stopped")
    assert len(asked.got) == 4 and retest["done"]


def test_an_engine_that_cannot_be_reached_holds_neither_the_answer_nor_the_single_stops(engine, asked, quick, settings):  # noqa: F811
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    _patch(engagement, name="warm")
    there, settings.CYBERENGINE_URL = settings.CYBERENGINE_URL, _closed_port_url()
    owed_stops.start()
    try:
        began = time.monotonic()
        said = _patch(engagement, status="paused")
        assert time.monotonic() - began < 1.0
        assert (said["engagement_stop"]["state"], said["scans"][0]["state"]) == ("owed", "owed")
        assert _until(lambda: EngagementStop.objects.get().last_tried_at is not None)
        assert _stop_of(engagement)["state"] == "owed"
        settings.CYBERENGINE_URL = there
        assert _until(lambda: _stop_of(engagement)["state"] == "stopped")
        assert _until(lambda: not PentestScan.objects.get(pk=scan.pk).stop_owed)
    finally:
        owed_stops.stop()


def test_one_that_could_not_be_recorded_takes_no_single_stop_with_it_and_is_recorded_by_the_keeper(engine, asked, monkeypatch):  # noqa: F811
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    write = withdrawn._ask_for_everything

    def locked(_engagements):
        raise OperationalError("database is locked")

    monkeypatch.setattr(withdrawn, "_ask_for_everything", locked)
    said = _patch(engagement, status="paused")
    scan.refresh_from_db()
    assert scan.stop_requested_at is not None and len(said["scans"]) == 1
    assert said["engagement_stop"] is None and "could not be recorded" in said["scans_detail"]
    monkeypatch.setattr(withdrawn, "_ask_for_everything", write)
    withdrawn.look()
    assert _stop_of(engagement)["state"] == "owed"
    withdrawn.look()
    assert EngagementStop.objects.count() == 1


def test_an_engine_without_the_route_is_said_so_and_the_single_stops_go(engine, keeper, quick):  # noqa: F811
    engagement = _engagement(_analyst())
    scan = _running(engine, engagement)
    _patch(engagement, status="paused")
    assert _until(lambda: _stop_of(engagement)["state"] == "not-known")
    assert "does not have" in _stop_of(engagement)["detail"]
    assert _until(lambda: f"/api/scans/{scan.engine_run_id}/abort" in engine.aborts())
    time.sleep(0.6)
    assert engine.aborts().count(ROUTE) == 1  # not asked again: the engine has answered


def test_the_command_that_sends_what_is_owed_sends_it_too(engine, asked):  # noqa: F811
    engagement = _engagement(_analyst())
    retest = _retest(engine, engagement)
    _patch(engagement, status="paused")
    call_command("deliver_owed_stops")
    assert retest["done"] and _stop_of(engagement)["state"] == "stopped"


# ------------------------------------------------------- it reaches nothing authorised since


def test_nothing_is_launched_for_an_engagement_whose_stop_is_still_owed(engine, asked):  # noqa: F811
    """Delivered late, it would stop what was authorised again meanwhile."""
    analyst = _analyst()
    engagement = _engagement(analyst)
    _patch(engagement, status="paused")
    assert _patch(engagement, status="running")["engagement_stop"]["state"] == "owed"
    refused = _client(analyst).post("/api/pentest/scan/", {
        "url": "https://offline.invalid/", "consent": True, "engagement_id": engagement.pk}, format="json")
    assert refused.status_code == 403 and "still owed" in refused.json()["error"]
    assert engine.launches == [] and not PentestScan.objects.exists()

    call_command("deliver_owed_stops")
    _response, scan = _launch(_client(analyst), engagement)
    assert len(engine.launches) == 1 and scan.stop_requested_at is None


def test_a_launch_on_its_way_loses_to_it(engine, asked, monkeypatch):  # noqa: F811
    """Paused and running again while the launch waited: its engagement authorises it, and
    the Stop of everything is still owed."""
    analyst = _analyst()
    engagement = _engagement(analyst)

    def twice(client, tenant_id=None):
        _patch(engagement, status="paused")
        _patch(engagement, status="running")

    monkeypatch.setattr("pentest.views.preflight.check", twice)
    response, scan = _launch(_client(analyst), engagement)
    assert response.status_code == 403 and engine.launches == [] and scan.status == PentestScan.STATUS_FAILED


# ------------------------------------------------------------------------ the window's end


def test_every_launch_says_when_its_testing_window_ends(engine):  # noqa: F811
    engagement = _engagement(_analyst())
    _launch(_client(engagement.created_by), engagement)
    [(_key, body)] = engine.launches
    assert body["testing_window_ends_at"] == engagement.testing_window_end.isoformat().replace("+00:00", "Z")


def test_a_launch_sent_again_says_the_end_it_said_first(engine):  # noqa: F811
    """The engine holds a repeated launch against the first one, its whole body: one that
    named another end would be another request, and what came of the first stay unknown."""
    engagement = _engagement(_analyst())
    client = _client(engagement.created_by)
    engine.modes.append("lost-reset")
    _response, scan = _launch(client, engagement)
    assert scan.status == PentestScan.STATUS_UNKNOWN
    Engagement.objects.filter(pk=engagement.pk).update(testing_window_end=timezone.now() + timedelta(days=3))
    answer = client.post(f"/api/pentest/scans/{scan.uuid}/reconcile/", format="json")
    assert answer.status_code == 200, answer.content
    first, again = engine.launches
    assert first == again and len(engine.runs) == 1


def test_a_scan_launched_before_ends_were_sent_is_sent_again_without_one(engine):  # noqa: F811
    engagement = _engagement(_analyst())
    client = _client(engagement.created_by)
    engine.modes.append("lost-reset")
    _response, scan = _launch(client, engagement)
    PentestScan.objects.filter(pk=scan.pk).update(testing_window_ends_at=None)
    client.post(f"/api/pentest/scans/{scan.uuid}/reconcile/", format="json")
    assert "testing_window_ends_at" not in engine.launches[-1][1]
