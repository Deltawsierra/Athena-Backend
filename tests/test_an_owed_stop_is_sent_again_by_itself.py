"""An owed Stop is sent again by the backend itself, until it is in force or its run has
ended (the SAFETY RULE).

A Stop the engine did not take into force is owed: kept on its scan, and said so. Nothing
sent it again by itself. It waited for the next Stop, for a reconcile, for the launch to
name a run, or for a person to run ``manage.py deliver_owed_stops``, which nothing in this
repository schedules. A Stop somebody pressed must not depend on anybody remembering a
command.

Each process of the backend now keeps a thread that sends what is owed
(``pentest.owed_stops``): a second after the Stop was asked, then after a wait that grows to
five seconds for the first ten minutes and to thirty after them, for as long as the process
lives. Here with a stand-in engine that is down and comes back, is down for good, answers that the stop is not in force
yet, or hangs; with two processes on one database; with a process started while a Stop is
owed, and one that forked; and with a database that cannot be read.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import DatabaseError, connection, connections
from django.utils import timezone

from ai_engine.services import cyberengine_client as cec
from pentest import owed_stops
from pentest.models import PentestScan
from tests.test_a_lost_launch_answer_reads_unknown import (
    _analyst,
    _client,
    _closed_port_url,
    _stop,
    engine,  # noqa: F401 - a fixture, used by name
)
from tests.test_a_stop_the_engine_has_not_in_force_is_still_owed import IN_FORCE, NOT_IN_FORCE, _answering
from tests.test_no_control_holds_back_a_stop import STOP_LATENCY_BOUND

pytestmark = pytest.mark.django_db(transaction=True)

REPO = Path(__file__).resolve().parent.parent
#: How long a test waits for something the keeper does by itself.
LANDS_WITHIN = 30.0
NOT_YET = NOT_IN_FORCE["not held here, the write pending"]
LANDED = IN_FORCE["recorded, stopping"]
DOWN = (503, {"detail": "starting"}, {})


def _until(what, true, within=LANDS_WITHIN):
    ends = time.monotonic() + within
    while time.monotonic() < ends:
        if true():
            return
        threading.Event().wait(0.02)
    raise AssertionError(f"{what}: not within {within:g} s")


@pytest.fixture()
def quick(monkeypatch):
    """The keeper's waits, a tenth of what they are."""
    monkeypatch.setattr(owed_stops, "FIRST_WAIT_SECONDS", 0.1)
    monkeypatch.setattr(owed_stops, "LONGEST_WAIT_SECONDS", 0.8)
    monkeypatch.setattr(owed_stops, "LOOK_EVERY_SECONDS", 0.2)


@pytest.fixture()
def keeper(quick):
    """This process's keeper, running for the test."""
    assert owed_stops.start()
    yield owed_stops
    owed_stops.stop()
    assert not owed_stops.running()


def _scan(run="run-1", **over):
    values = {
        "user": _analyst(), "target_url": "https://offline.invalid/", "consent": True,
        "status": PentestScan.STATUS_PENDING, "engine_run_id": run,
    }
    return PentestScan.objects.create(**{**values, **over})


def _owed_scan(run="run-1", ago=0.0, **over):
    """A scan whose Stop was asked ``ago`` seconds ago and is owed."""
    return _scan(run, stop_requested_at=timezone.now() - timedelta(seconds=ago), stop_detail="Owed.", **over)


def _reading(scan):
    return _client(scan.user).get(f"/api/pentest/scans/{scan.uuid}/").json()["stop"]


def _delivered(scan):
    return PentestScan.objects.filter(pk=scan.pk, stop_delivered_at__isnull=False).exists()


# ------------------------------------------------------------ it is sent, and settled


def test_a_stop_pressed_while_the_engine_is_down_lands_once_it_is_up(engine, keeper, settings):  # noqa: F811
    _answering(engine, LANDED)
    scan = _scan()
    settings.CYBERENGINE_URL = _closed_port_url()
    pressed = _stop(_client(scan.user), scan)
    assert pressed.status_code == 202 and pressed.json()["stop"]["state"] == "owed", pressed.content
    _until("the keeper tried again", lambda: _reading(scan)["last_tried_at"] > pressed.json()["stop"]["last_tried_at"])
    assert _reading(scan)["state"] == "owed" and engine.aborts() == []

    settings.CYBERENGINE_URL = engine.base
    _until("the Stop landed", lambda: _delivered(scan))
    assert engine.aborts() == ["/api/scans/run-1/abort"]
    reading = _reading(scan)
    assert reading["state"] == "delivered" and "into force" in reading["detail"]
    assert reading["next_try_at"] is None
    # Landed, it is not sent again.
    threading.Event().wait(1.0)
    assert len(engine.aborts()) == 1


def test_an_engine_down_for_good_is_asked_for_ever_and_never_oftener_than_the_ceiling(engine, keeper):  # noqa: F811
    times = []

    def abort(h, body):
        times.append(time.monotonic())
        return h.answer(503, {"detail": "starting"})

    engine.abort = abort
    scan = _owed_scan()
    _until("nine tries", lambda: len(times) >= 9)
    waits = [after - before for before, after in zip(times, times[1:], strict=False)]
    # It grows, up to the ceiling, and stays there: never given up, never in a rush.
    assert waits[0] < 0.6 < 0.7 < waits[-1], waits
    assert all(wait > 0.7 for wait in waits[-3:]), waits
    reading = _reading(scan)
    assert reading["state"] == "owed" and reading["detail"].startswith("Owed, not delivered")
    assert reading["requested_at"] < reading["last_tried_at"] < reading["next_try_at"], reading


def test_a_stop_not_in_force_yet_is_never_closed_and_is_sent_until_it_is(engine, keeper):  # noqa: F811
    left = [NOT_YET] * 4
    _answering(engine, *left, LANDED)
    scan = _owed_scan()
    seen = set()

    def landed():
        row = PentestScan.objects.values("stop_delivered_at", "stop_detail").get(pk=scan.pk)
        seen.add((len(engine.aborts()) <= len(left), row["stop_delivered_at"] is None))
        return row["stop_delivered_at"] is not None

    _until("the Stop came into force", landed)
    assert len(engine.aborts()) == len(left) + 1
    assert (True, False) not in seen, "it was closed on an answer that said it was not in force"


def test_a_run_that_had_ended_settles_its_stop(engine, keeper):  # noqa: F811
    _answering(engine, (200, {"state": "completed", "detail": "not running"}, {}))
    scan = _owed_scan()
    _until("the Stop was settled", lambda: _delivered(scan))
    assert "had already ended" in _reading(scan)["detail"]


def test_a_stop_owed_on_a_launch_still_waiting_sends_nothing_until_a_run_is_named(engine, keeper):  # noqa: F811
    _answering(engine, LANDED)
    scan = _owed_scan(run=None)
    _until("the keeper looked at it", lambda: _reading(scan)["last_tried_at"] is not None)
    threading.Event().wait(1.0)
    # The gateway asks the engine of this test's own reads; nothing was sent for the scan.
    assert {path for _method, path, _headers in engine.requests} <= {"/defend"}
    assert _reading(scan)["state"] == "owed"
    PentestScan.objects.filter(pk=scan.pk).update(engine_run_id="run-9")
    _until("the Stop landed", lambda: _delivered(scan))
    assert engine.aborts() == ["/api/scans/run-9/abort"]


# ------------------------------------------------- it holds nothing, and nobody, back


def test_nothing_is_held_while_the_engine_is_waited_for(engine, keeper, monkeypatch):  # noqa: F811
    _answering(engine, LANDED)
    held, real = [], cec.CyberEngineClient.abort_scan

    def abort(self, *args, **kwargs):
        held.append((connections["default"].connection is not None, connection.in_atomic_block))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(cec.CyberEngineClient, "abort_scan", abort)
    scan = _owed_scan()
    _until("the Stop landed", lambda: _delivered(scan))
    assert held == [(False, False)]


def test_a_stop_that_hangs_holds_back_no_other(engine, keeper):  # noqa: F811
    hang = threading.Event()

    def abort(h, body):
        if "/hangs" in h.path:
            hang.wait(LANDS_WITHIN)
        return h.answer(LANDED[0], {"run_id": "r", **LANDED[1]}, headers=LANDED[2])

    engine.abort = abort
    try:
        hanging = _owed_scan("hangs", ago=60)
        _until("the first was sent", lambda: engine.aborts())
        other = _owed_scan("answers")
        _until("the other landed", lambda: _delivered(other), within=2.5)
        assert not _delivered(hanging)
    finally:
        hang.set()


def test_a_stops_own_request_waits_no_longer_with_the_keeper_busy(engine, quick):  # noqa: F811
    """Timed with no keeper, then with one that has more hanging Stops than it sends at once."""
    hang = threading.Event()

    def abort(h, body):
        if "/hangs" in h.path:
            hang.wait(LANDS_WITHIN)
        return h.answer(LANDED[0], {"run_id": "r", **LANDED[1]}, headers=LANDED[2])

    engine.abort = abort

    def press():
        scan = _scan("pressed")
        client = _client(scan.user)
        began = time.monotonic()
        answer = _stop(client, scan)
        took = time.monotonic() - began
        assert answer.status_code == 200, answer.content
        return took

    press()  # the process's first request, its imports
    idle = sorted(press() for _n in range(7))
    for n in range(owed_stops.SENT_AT_ONCE + 4):
        _owed_scan(f"hangs-{n}", ago=60)
    assert owed_stops.start()
    try:
        _until("the keeper was busy", lambda: len(engine.aborts()) >= 8 + owed_stops.SENT_AT_ONCE)
        busy = sorted(press() for _n in range(7))
    finally:
        hang.set()
        owed_stops.stop()
    print(f"a Stop's own request, median: {idle[3]:.3f} s with no keeper, {busy[3]:.3f} s with it busy")
    assert busy[3] < idle[3] + STOP_LATENCY_BOUND, (idle, busy)


def test_a_late_answer_that_it_is_owed_is_not_written_over_a_stop_that_landed(engine):  # noqa: F811
    """Two senders of one Stop: the slower one's answer said it was not in force."""
    from pentest.views import _record_stop

    scan = _owed_scan()
    PentestScan.objects.filter(pk=scan.pk).update(stop_delivered_at=timezone.now(), stop_detail="In force.")
    _record_stop(scan, detail="Owed, not delivered.")
    reading = _reading(scan)
    assert (reading["state"], reading["detail"]) == ("delivered", "In force.")


# ------------------------------------------------------------------ a clock that is set


class _Clock:
    """The keeper's clock, ``moved`` from the real one."""

    def __init__(self):
        self.moved = timedelta()

    def now(self):
        return timezone.now() + self.moved


@pytest.fixture()
def clock(monkeypatch):
    set_clock = _Clock()
    monkeypatch.setattr(owed_stops, "timezone", set_clock)
    return set_clock


@pytest.mark.parametrize("hours", [-1, 1], ids=["back an hour", "forward an hour"])
def test_a_clock_that_is_set_neither_holds_a_stop_nor_rushes_it(engine, clock, keeper, hours):  # noqa: F811
    """The next try is a time of day. Set back after a try, it lay an hour ahead and the
    Stop waited for it; and a Stop asked "in the future" was tried again every second."""
    times = []

    def abort(h, body):
        times.append(time.monotonic())
        status, said, headers = answers[0]
        return h.answer(status, {"run_id": "run-1", **said}, headers=headers)

    answers = [DOWN]
    engine.abort = abort
    scan = _owed_scan()
    _until("two tries", lambda: len(times) >= 2)

    clock.moved = timedelta(hours=hours)
    before, set_at = len(times), time.monotonic()
    _until("a try after the clock was set", lambda: len(times) > before, within=5)
    _until("four more", lambda: len(times) >= before + 5)
    after = [when for when in times if when > set_at]
    waits = [later - earlier for earlier, later in zip(after[1:], after[2:], strict=False)]
    assert all(wait > 0.6 for wait in waits), waits

    answers[0] = LANDED
    _until("the Stop landed", lambda: _delivered(scan), within=5)


def test_a_next_try_this_rule_never_wrote_is_due_now(clock):
    """Further ahead than the longest wait: the clock was set back since it was written."""
    now = clock.now()
    longest = timedelta(seconds=owed_stops.LONGEST_WAIT_SECONDS)
    waits, far = _owed_scan("waits"), _owed_scan("far")
    PentestScan.objects.filter(pk=waits.pk).update(stop_next_try_at=now + longest)
    PentestScan.objects.filter(pk=far.pk).update(stop_next_try_at=now + longest + timedelta(seconds=1))
    assert [row[0] for row in owed_stops._due(now)] == [far.pk]


@pytest.mark.parametrize(
    ("owed_for", "waits"),
    [(0, 1), (1.5, 1.5), (4, 4), (20, 5), (599, 5), (600, 30), (3600, 30), (-0.2, 1), (-20, 5), (-3600, 30)],
)
def test_the_next_wait_is_within_its_bounds_whichever_way_the_clock_was_set(owed_for, waits):
    now = timezone.now()
    assert owed_stops._next_try(now - timedelta(seconds=owed_for), now) == now + timedelta(seconds=waits)


# ------------------------------------------------------------- a database not readable


def test_a_database_that_cannot_be_read_is_asked_again_and_said(engine, quick, monkeypatch, caplog):  # noqa: F811
    _answering(engine, LANDED)
    scan = _owed_scan()
    real, refused = owed_stops._due, []

    def due(now):
        if len(refused) < 4:
            refused.append(now)
            raise DatabaseError("the database cannot be read")
        return real(now)

    monkeypatch.setattr(owed_stops, "_due", due)
    with caplog.at_level(logging.ERROR):
        assert owed_stops.start()
        try:
            _until("the Stop landed", lambda: _delivered(scan))
        finally:
            owed_stops.stop()
    said = [record.getMessage() for record in caplog.records if "owed" in record.getMessage()]
    assert len(said) == 1 and "DatabaseError" in said[0] and "asked again" in said[0], said


# ------------------------------------------------------------------ processes of its own


#: A process of the backend, as a server's worker is one: Django set up, and nothing else
#: done. It never gets a request. It lives until its standard input closes.
WORKER = """
import os, sys
from django.conf import settings
database, engine, fork = sys.argv[1:4]
settings.DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": database, "OPTIONS": {"timeout": 20}}}
settings.CYBERENGINE_URL, settings.CYBERENGINE_OPERATOR_KEY = engine, "operator-key-for-this-test"
import django
django.setup()
from pentest import owed_stops
if fork == "fork":
    child = os.fork()
    if child:
        owed_stops.stop()
        os.waitpid(child, 0)
        os._exit(0)
print(owed_stops.running(), flush=True)
sys.stdin.read()
os._exit(0)
"""


@pytest.fixture()
def database(tmp_path):
    """What this test has written, copied to a file other processes can open."""

    def copy():
        path = tmp_path / f"copy-{len(list(tmp_path.iterdir()))}.sqlite3"
        with connection.cursor() as cursor:
            cursor.execute(f"VACUUM INTO '{path}'")  # not-a-decision-writer: copies the test's database to a file
        return str(path)

    if connection.vendor != "sqlite":
        pytest.skip("the processes share a SQLite file")
    return copy


@pytest.fixture()
def worker(engine):  # noqa: F811
    started = []

    def start(path, fork=""):
        process = subprocess.Popen(
            [sys.executable, "-c", WORKER, path, engine.base, fork],
            cwd=REPO, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env={**os.environ, "DJANGO_SETTINGS_MODULE": "tests.settings_test", owed_stops.SWITCH: "on",
                 "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
        )
        started.append(process)
        assert process.stdout.readline().strip() == "True", "the process keeps no owed Stop"
        return process

    yield start
    for process in started:
        process.stdin.close()
        process.wait(timeout=LANDS_WITHIN)


def _settled_in(path, scan):
    import sqlite3

    with sqlite3.connect(path, timeout=20) as own:
        (delivered,) = own.execute(
            "SELECT stop_delivered_at FROM pentest_pentestscan WHERE id = ?", [scan.pk]
        ).fetchone()
    return delivered is not None


@pytest.mark.parametrize("fork", ["", pytest.param("fork", marks=pytest.mark.skipif(
    not hasattr(os, "fork"), reason="no fork on this platform"))], ids=["started", "forked after its thread began"])
def test_a_process_that_starts_with_a_stop_owed_sends_it_and_needs_no_request(engine, worker, database, fork):  # noqa: F811
    _answering(engine, LANDED)
    scan = _owed_scan(ago=3600)
    path = database()
    worker(path, fork)
    _until("the Stop landed", lambda: _settled_in(path, scan))
    assert engine.aborts() == ["/api/scans/run-1/abort"]


def test_two_processes_send_one_try_each_time_and_not_two(engine, worker, database):  # noqa: F811
    """Both look, and one takes each try. Sent twice would be one stop all the same; what
    is held to here is that processes do not all press on an engine that is down."""
    times = []

    def abort(h, body):
        times.append(time.monotonic())
        status, said, headers = DOWN if len(times) < 5 else LANDED
        return h.answer(status, {"run_id": "run-1", **said}, headers=headers)

    engine.abort = abort
    scan = _owed_scan()
    path = database()
    worker(path), worker(path)
    _until("the Stop landed", lambda: _settled_in(path, scan), within=60)
    # Five tries, at waits of a second and more that double: had each process made its own,
    # the five would have come in half the time.
    assert len(times) == 5 and times[-1] - times[0] > 6, times


# ------------------------------------------------------------------- where it starts


@pytest.mark.parametrize(
    ("argv", "serves"),
    [
        (["/srv/venv/bin/gunicorn", "config.wsgi"], True),
        (["/srv/venv/bin/uvicorn", "config.asgi:application"], True),
        (["-c"], True),
        (["manage.py", "runserver"], True),
        (["/srv/app/manage.py", "runserver", "0.0.0.0:8000"], True),
        (["manage.py", "migrate"], False),
        (["manage.py", "deliver_owed_stops"], False),
        (["manage.py"], False),
        (["/srv/venv/bin/django-admin", "check"], False),
        ([], True),
    ],
)
def test_it_starts_in_a_process_that_serves_and_not_in_a_command(monkeypatch, argv, serves):
    monkeypatch.setenv(owed_stops.SWITCH, "on")
    assert owed_stops.wanted(argv) is serves
    monkeypatch.setenv(owed_stops.SWITCH, "off")
    assert owed_stops.wanted(argv) is False


def test_a_test_process_keeps_none_of_its_own():
    """Django is set up before the tests' conftest is read, so a switch set there came too
    late: each test process ran a keeper, which sent other tests' owed Stops."""
    assert owed_stops._WANTED == [False]
    assert not owed_stops.running()


def test_a_stop_starts_a_keeper_that_died(engine, quick, monkeypatch):  # noqa: F811
    """Asked for a thread the system could not give, or whose thread ended: the next Stop
    left owed starts it, and waits for nothing."""
    _answering(engine, DOWN)
    monkeypatch.setattr(owed_stops, "_WANTED", [True])
    assert not owed_stops.running()
    scan = _scan()
    try:
        assert _stop(_client(scan.user), scan).status_code == 202
        assert owed_stops.running()
    finally:
        owed_stops.stop()
