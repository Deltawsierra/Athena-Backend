"""An owed Stop reaches an engine that cannot be reached, on the engine's own poll.

A Stop goes to the engine by a request to it. An engine behind a link that lets it out and
nobody in never gets that request, and its scan goes on, although it asks this backend for
its signed commands every few seconds. Its poll's answer names the runs that are owed a Stop
now, in a header beside the commands, under a MAC made with a key derived from the poll
token; and its next poll says what became of each (pentest.owed_on_the_poll).

It can stop a run and nothing else. It never touches the signed commands, and the poll waits
for nothing more than one read for it: what the engine says is written by the keeper's
thread (pentest.owed_stops).

The engine's side is written out here, from the wire as it was agreed on and not from this
backend's code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from collections import Counter
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import OperationalError, connection, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from ai_engine.services.cyberengine_client import CyberEngineClient
from pentest import owed_on_the_poll, owed_stops
from pentest.models import Engagement, PentestScan, PollingEngine
from tests.test_no_control_holds_back_a_stop import POLL_TOKEN, _admin
from tests.test_no_control_holds_back_a_stop import configure, rates  # noqa: F401 - fixtures, used by name

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.usefixtures("rates")]

OPERATOR_KEY = "operator-key-of-the-backend"
LIST, ANSWER = "X-Failsafe-Owed-Stops", "X-Failsafe-Owed-Stops-Answer"


# ---------------------------------------------------------------- the engine's side


def _mac(text, token=POLL_TOKEN):
    key = hmac.new(token.encode("utf-8"), b"mythos/failsafe/owed-stops/v1", hashlib.sha256).digest()
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _read(header, engine_id):
    """The run ids of a list this engine would act on."""
    found = re.fullmatch(r"v1;t=(\d+);key=(sha256:[0-9a-f]{64});ids=([0-9a-f,-]+);mac=([0-9a-f]{64})", header)
    assert found, header
    t, key, ids, mac = found.groups()
    assert mac == _mac(f"owed\n{engine_id}\n{t}\n{key}\n{ids}")
    assert key == "sha256:" + hashlib.sha256(OPERATOR_KEY.encode("utf-8")).hexdigest()
    assert abs(int(t) - time.time()) < 60
    return ids.split(",")


def _says(words, engine_id="engine-a", *, token=POLL_TOKEN):
    a, t = ",".join(f"{run}:{word}" for run, word in words.items()), int(time.time())
    return f"v1;t={t};a={a};mac={_mac(f'answer{chr(10)}{engine_id}{chr(10)}{t}{chr(10)}{a}', token)}"


def _poll(engine_id="engine-a", answer=None, **headers):
    params = {} if engine_id is None else {"engine_id": engine_id}
    if answer is not None:
        headers["HTTP_X_FAILSAFE_OWED_STOPS_ANSWER"] = answer
    return APIClient().get("/api/failsafe/pending/", params, HTTP_X_FAILSAFE_POLL_TOKEN=POLL_TOKEN, **headers)


# --------------------------------------------------------------------------- fixtures


@pytest.fixture(autouse=True)
def the_operator_key(settings):
    settings.CYBERENGINE_OPERATOR_KEY = OPERATOR_KEY


@pytest.fixture()
def owner():
    return _admin()


@pytest.fixture()
def keeper(monkeypatch):
    """This process's keeper, which sends nothing by the direct way: the engine cannot be reached."""
    monkeypatch.setattr(owed_stops, "_due", lambda now: [])
    owed_stops._NOTED.clear()
    owed_stops.start()
    yield
    owed_stops.stop()


def _owed(owner, *, run=None, asked=0, **more):
    """A scan whose Stop was asked ``asked`` seconds ago and is owed."""
    more.setdefault("status", PentestScan.STATUS_PENDING)
    asked_at = timezone.now() - timedelta(seconds=asked)
    scan = PentestScan.objects.create(
        user=owner, target_url="https://client.example/", consent=True, engine_run_id=run or str(uuid.uuid4()),
        stop_requested_at=asked_at, stop_detail="Owed.", **more,
    )
    # Launched ten minutes before its Stop was asked.
    PentestScan.objects.filter(pk=scan.pk).update(created_at=asked_at - timedelta(minutes=10))
    scan.refresh_from_db()
    return scan


def _polled(engine_id, *, since=60, until=0):
    """``engine_id`` on record as polling from ``since`` to ``until`` days ago."""
    now = timezone.now()
    return PollingEngine.objects.create(
        engine_id=engine_id, first_polled_at=now - timedelta(days=since), last_polled_at=now - timedelta(days=until))


def _settled(scan, within=20.0):
    ends = time.monotonic() + within
    while time.monotonic() < ends:
        scan.refresh_from_db()
        if scan.stop_delivered_at is not None:
            return True
        time.sleep(0.05)
    return False


# --------------------------------------------------------------------------- the list


def test_a_poll_names_the_runs_owed_a_stop_and_no_other(owner):
    owed, other = _owed(owner), _owed(owner, asked=40)
    _owed(owner, stop_delivered_at=timezone.now())
    PentestScan.objects.create(user=owner, target_url="https://c.example/", consent=True, engine_run_id=str(uuid.uuid4()))
    unnamed = PentestScan.objects.create(user=owner, target_url="https://c.example/", consent=True,
                                         status=PentestScan.STATUS_UNKNOWN, stop_requested_at=timezone.now())
    answer = _poll()
    assert answer.status_code == 200 and answer.json() == []
    assert sorted(_read(answer[LIST], "engine-a")) == sorted([owed.engine_run_id, other.engine_run_id])
    assert unnamed.engine_run_id is None
    # Which engine holds a run is not known here, so each that polls is told, under its own name.
    assert sorted(_read(_poll("engine-b")[LIST], "engine-b")) == sorted([owed.engine_run_id, other.engine_run_id])


def test_a_withdrawn_engagements_scan_is_named_on_the_next_poll(owner):
    """Nobody pressed its Stop, and the engine cannot be reached (pentest.withdrawn)."""
    now = timezone.now()
    engagement = Engagement.objects.create(
        created_by=owner, name="Client", status="running", scope_hosts=["client.example"],
        testing_window_start=now - timedelta(hours=1), testing_window_end=now + timedelta(hours=1))
    scan = PentestScan.objects.create(
        user=owner, engagement=engagement, target_url="https://client.example/", consent=True,
        engine_run_id=str(uuid.uuid4()))
    assert LIST not in _poll()
    client = APIClient()
    client.force_authenticate(user=owner)
    said = client.patch(f"/api/pentest/engagements/{engagement.pk}/", {"status": "paused"}, format="json").json()
    assert [row["state"] for row in said["scans"]] == ["owed"]
    assert _read(_poll()[LIST], "engine-a") == [scan.engine_run_id]


def test_the_list_is_read_at_each_poll_and_never_kept(owner):
    scan = _owed(owner)
    assert _read(_poll()[LIST], "engine-a") == [scan.engine_run_id]
    PentestScan.objects.filter(pk=scan.pk).update(stop_delivered_at=timezone.now())
    assert LIST not in _poll()
    PentestScan.objects.filter(pk=scan.pk).update(stop_delivered_at=None)
    assert _read(_poll()[LIST], "engine-a") == [scan.engine_run_id]


def test_nothing_is_sent_where_nothing_is_owed_or_no_key_can_be_named(owner, settings):
    assert LIST not in _poll()
    _owed(owner)
    assert LIST in _poll()
    settings.CYBERENGINE_OPERATOR_KEY = ""
    assert LIST not in _poll()


def test_the_newest_is_always_named_and_no_old_one_is_hidden_for_good(owner):
    """Thirty-two whose runs no engine knows stay owed. They must not hide the next."""
    old = [_owed(owner, asked=1000 + n).engine_run_id for n in range(60)]
    new = _owed(owner).engine_run_id
    seen = Counter()
    for _ in range(40):
        named = _read(_poll()[LIST], "engine-a")
        assert len(named) == len(set(named)) == 32 and new in named
        seen.update(named)
    assert set(old) <= set(seen)


@pytest.mark.parametrize("run", ["run-7", "A" * 8 + "-0000-4000-8000-" + "0" * 12, "x,y;mac=1", "a\r\nX-Other: 1"])
def test_a_run_that_is_no_uuid_goes_the_direct_way_alone(owner, run):
    _owed(owner, run=run)
    assert LIST not in _poll()
    good = _owed(owner)
    assert _read(_poll()[LIST], "engine-a") == [good.engine_run_id]


@pytest.mark.parametrize("engine_id", [None, "", "a\nb", "a\x7f"])
def test_an_engine_whose_name_cannot_be_bound_gets_no_list(owner, engine_id):
    _owed(owner)
    answer = _poll(engine_id)
    assert answer.status_code == 200 and LIST not in answer


def test_an_engine_named_beyond_ascii_reads_its_list(owner):
    scan = _owed(owner)
    assert _read(_poll("Prüfstand ⚙ 1")[LIST], "Prüfstand ⚙ 1") == [scan.engine_run_id]


def test_a_list_that_cannot_be_read_changes_nothing_else(owner, monkeypatch, caplog):
    _owed(owner)
    before = _poll()

    def fails(*_args):
        raise OperationalError("disk I/O error")

    monkeypatch.setattr(owed_on_the_poll, "_owed_runs", fails)
    answer = _poll()
    assert (answer.status_code, answer.content) == (200, before.content) and LIST not in answer
    assert {k: v for k, v in answer.items() if k != LIST} == {k: v for k, v in before.items() if k != LIST}
    assert "OperationalError" in caplog.text


# ------------------------------------------------------------------- what the engine says


@pytest.mark.parametrize("word", ["aborting", "ended"])
def test_a_stop_the_engine_has_in_force_or_whose_run_is_over_is_settled(owner, keeper, word):
    scan, other = _owed(owner), _owed(owner)
    assert _poll(answer=_says({scan.engine_run_id: word})).status_code == 200
    assert _settled(scan)
    assert scan.engine_run_id in scan.stop_detail and "poll" in scan.stop_detail
    other.refresh_from_db()
    assert other.stop_delivered_at is None
    assert _read(_poll()[LIST], "engine-a") == [other.engine_run_id]


@pytest.mark.parametrize("word", ["not-known", "stopped-i-think"])
def test_a_run_the_engine_does_not_know_stays_owed(owner, keeper, word):
    scan, told = _owed(owner), _owed(owner)
    _poll(answer=_says({scan.engine_run_id: word, told.engine_run_id: "ended"}))
    assert _settled(told)  # so that answer was read and written
    scan.refresh_from_db()
    assert scan.stop_delivered_at is None
    assert scan.engine_run_id in _read(_poll()[LIST], "engine-a")


WEEK = 7 * 24 * 3600


def _until(true, within=20.0):
    ends = time.monotonic() + within
    while not (landed := true()) and time.monotonic() < ends:
        time.sleep(0.05)
    return landed


def _named(engine_id="engine-a"):
    answer = _poll(engine_id)
    return _read(answer[LIST], engine_id) if LIST in answer else []


def _reads(owner, scan):
    client = APIClient()
    client.force_authenticate(user=owner)
    return client.get(f"/api/pentest/scans/{scan.uuid}/").json()["stop"]


def _said_of(scan, engine_id):
    """Say that ``engine_id`` knows no run of ``scan``, and wait until it is written."""
    _poll(engine_id, answer=_says({scan.engine_run_id: "not-known"}, engine_id))
    return _until(lambda: engine_id in (PentestScan.objects.get(pk=scan.pk).stop_not_known_to or {}))


def _told(caplog):
    return [record.getMessage() for record in caplog.records if "given up on the engines' polls" in record.getMessage()]


def test_a_run_no_engine_knows_for_a_week_is_given_up_on_the_poll_and_a_person_is_told(
    owner, keeper, caplog, monkeypatch
):
    """Or the runs no engine ever knew would fill the list for good. It stays owed, and the
    direct way goes on."""
    _polled("engine-a")
    young, old = _owed(owner, asked=WEEK - 600), _owed(owner, asked=WEEK + 60)
    assert _said_of(young, "engine-a") and _said_of(old, "engine-a")
    assert _until(lambda: _named() == [young.engine_run_id])

    said = _reads(owner, old)
    assert said["state"] == "owed" and "every one that polled since this scan was launched" in said["detail"], said
    assert _reads(owner, young)["detail"] == "Owed."  # the one engine there is has answered, and a week has not passed
    [told] = _told(caplog)
    assert old.engine_run_id in told and "engine-a" in told
    assert list(owed_stops._owed().filter(pk=old.pk))  # the direct way still has it

    def nowhere(*_args):
        raise RuntimeError("the direct way does not work here")

    monkeypatch.setattr(CyberEngineClient, "from_settings", nowhere)
    client = APIClient()
    client.force_authenticate(user=owner)
    assert client.post(f"/api/pentest/scans/{old.uuid}/stop/", {}, format="json").status_code == 202
    old.refresh_from_db()
    assert (old.stop_known_by_no_engine_at, old.stop_not_known_to) == (None, None)
    assert old.engine_run_id in _named()


def test_a_run_is_named_for_as_long_as_one_engine_has_not_answered_and_the_scan_says_which(owner, keeper, caplog):
    """It may be running it, behind a link that was cut all that time."""
    _polled("engine-a"), _polled("engine-b", until=6)
    _polled("engine-gone", until=30)  # it polled last before the scan was launched
    scan = _owed(owner, asked=WEEK + 60)
    assert _said_of(scan, "engine-a")
    detail = _reads(owner, scan)["detail"]
    assert "know no such run: engine-a. Not answered yet: engine-b (last polled " in detail and "gone" not in detail
    assert _named() == [scan.engine_run_id] and _told(caplog) == []

    # It is back, and does not know the run either.
    assert _named("engine-b") == [scan.engine_run_id]
    assert _said_of(scan, "engine-b")
    assert _until(lambda: _named() == [])
    [told] = _told(caplog)
    assert "(engine-a, engine-b)" in told


def test_what_an_engine_said_on_the_first_day_counts_after_a_week(owner, keeper):
    """It may be gone by then."""
    _polled("engine-a"), _polled("engine-b")
    scan = _owed(owner, asked=60)
    assert _said_of(scan, "engine-b")
    week_ago = timezone.now() - timedelta(days=8)
    PentestScan.objects.filter(pk=scan.pk).update(created_at=week_ago, stop_requested_at=week_ago)
    assert _said_of(scan, "engine-a")
    assert _until(lambda: _named() == [])


def test_a_scan_launched_before_any_engine_was_on_record_is_not_given_up(owner, keeper):
    """Which engines polled when it was launched is not known."""
    scan = _owed(owner, asked=WEEK + 60)
    assert _said_of(scan, "engine-a")
    assert PollingEngine.objects.filter(engine_id="engine-a").exists()
    assert _named() == [scan.engine_run_id]
    scan.refresh_from_db()
    assert scan.stop_known_by_no_engine_at is None


def test_an_engine_is_on_record_as_polling_from_its_first_poll_to_its_last(owner, keeper, monkeypatch):
    monkeypatch.setattr(owed_stops, "NOTED_EVERY_SECONDS", 0.0)
    _poll("engine-a")
    assert _until(lambda: PollingEngine.objects.filter(engine_id="engine-a").exists(), within=30)
    first = PollingEngine.objects.get()
    assert _until(lambda: _poll("engine-a") and PollingEngine.objects.get().last_polled_at > first.last_polled_at, within=30)
    assert PollingEngine.objects.get().first_polled_at == first.first_polled_at


def test_one_run_of_a_launch_that_started_several_does_not_settle_its_stop(owner, keeper):
    """The scan is still unknown: the other runs of its launch are learned by a lookup."""
    scan, told = _owed(owner, status=PentestScan.STATUS_UNKNOWN), _owed(owner)
    _poll(answer=_says({scan.engine_run_id: "aborting", told.engine_run_id: "aborting"}))
    assert _settled(told)
    scan.refresh_from_db()
    assert (scan.stop_delivered_at, scan.status) == (None, PentestScan.STATUS_UNKNOWN)


def _changed(answer):
    return answer[:-1] + ("0" if answer[-1] != "0" else "1")


@pytest.mark.parametrize(
    "make",
    [
        lambda run: _changed(_says({run: "ended"})),
        lambda run: _says({run: "ended"}, "engine-b"),
        lambda run: _says({run: "ended"}, token="another token"),
        lambda run: _says({run: "ended"}).replace("ended", "aborting"),
        lambda run: _says({run: "ended"} | {str(uuid.uuid4()): "ended" for _ in range(32)}),
        lambda run: f"{_says({run: 'ended'})},{_says({run: 'ended'})}",
        lambda run: _says({run: "ended"}).replace("v1;", "v2;"),
        lambda run: "v1;" + "x" * 100_000,
        lambda run: "",
    ],
    ids=["its mac", "another engine's", "another token's", "a word changed", "too many", "twice", "another version",
         "too long", "empty"],
)
def test_an_answer_that_does_not_check_out_settles_nothing_and_the_poll_goes_on(owner, keeper, make):
    scan, told = _owed(owner), _owed(owner)
    answer = _poll(answer=make(scan.engine_run_id))
    assert answer.status_code == 200 and scan.engine_run_id in _read(answer[LIST], "engine-a")
    _poll(answer=_says({told.engine_run_id: "ended"}))
    assert _settled(told)
    scan.refresh_from_db()
    assert scan.stop_delivered_at is None


def test_without_the_poll_token_no_answer_is_read_and_no_list_is_sent(owner, monkeypatch):
    scan, read = _owed(owner), []
    monkeypatch.setattr(owed_on_the_poll, "take_the_answer", lambda *args: read.append(args))
    answer = APIClient().get("/api/failsafe/pending/", {"engine_id": "engine-a"},
                             HTTP_X_FAILSAFE_OWED_STOPS_ANSWER=_says({scan.engine_run_id: "ended"}))
    assert answer.status_code == 401 and LIST not in answer and read == []


# --------------------------------------------------------------------- what a poll costs


def _statements(call):
    kinds = Counter()

    def count(execute, sql, params, many, context):
        kinds[sql.split(None, 1)[0].lower()] += 1
        return execute(sql, params, many, context)

    with connection.execute_wrapper(count):
        call()
    return kinds


def test_a_poll_costs_one_read_more_and_writes_nothing_for_what_it_is_told(owner, monkeypatch):
    scan = _owed(owner)
    with_both = _statements(lambda: _poll(answer=_says({scan.engine_run_id: "ended"})))
    monkeypatch.setattr(owed_on_the_poll, "_owed_runs", lambda: [])
    without = _statements(lambda: _poll())
    assert with_both - without == Counter(select=1)
    assert not {"insert", "update", "delete"} & set(with_both)


def test_a_poll_told_of_a_stop_waits_for_no_write_lock(owner, keeper):
    """With the lock held elsewhere, the poll answers; what it was told is written after."""
    scan, held, let_go = _owed(owner), threading.Event(), threading.Event()

    def holds():
        try:
            with transaction.atomic():
                PentestScan.objects.filter(pk=scan.pk).update(stop_detail="held")
                held.set()
                let_go.wait(60)
        finally:
            connection.close()

    _poll()  # this process's first
    holder = threading.Thread(target=holds)
    holder.start()
    try:
        assert held.wait(60)
        began = time.monotonic()
        answer = _poll(answer=_says({scan.engine_run_id: "aborting"}))
        took = time.monotonic() - began
        assert answer.status_code == 200 and took < 2.0, took
        scan.refresh_from_db()
        assert scan.stop_delivered_at is None
    finally:
        let_go.set()
        holder.join(60)
    assert _settled(scan, within=40.0)


def test_nothing_of_the_token_or_the_key_reaches_the_log(owner, caplog):
    scan = _owed(owner)
    _poll(answer=_changed(_says({scan.engine_run_id: "ended"})))
    assert caplog.text  # it says that an answer was ignored
    for secret in (POLL_TOKEN, OPERATOR_KEY, hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()):
        assert secret not in caplog.text


# --------------------------------------------------------- the vector both sides hold

#: athena-engine's tests/vectors/owed-stops-v1.json, byte for byte.
VECTOR = json.loads((Path(__file__).parent / "vectors" / "owed-stops-v1.json").read_text(encoding="utf-8"))


def _each(cases):
    return pytest.mark.parametrize("case", cases, ids=[case["name"] for case in cases])


def test_the_vector_and_this_backend_name_the_wire_alike():
    assert VECTOR["label"].encode() == owed_on_the_poll.LABEL
    assert (VECTOR["list_header"], VECTOR["answer_header"]) == (LIST, ANSWER)
    assert VECTOR["most_ids"] == owed_on_the_poll.AT_MOST
    assert set(VECTOR["words"]) == {owed_on_the_poll.IN_FORCE, owed_on_the_poll.ENDED, owed_on_the_poll.NOT_KNOWN}


@_each(VECTOR["lists"])
def test_a_list_is_written_as_the_vector_has_it(settings, monkeypatch, case):
    settings.FAILSAFE_POLL_TOKEN = case["token"]
    monkeypatch.setattr(owed_on_the_poll, "_owed_runs", lambda: case["ids"])
    monkeypatch.setattr(owed_on_the_poll, "_operator_key_hash", lambda: case["key"])
    monkeypatch.setattr(owed_on_the_poll.time, "time", lambda: case["t"])
    monkeypatch.setattr(owed_on_the_poll.random, "sample", lambda rest, n: rest[:n])
    assert owed_on_the_poll.list_for(case["engine_id"]) == {LIST: case["header"]}


@_each(VECTOR["answers"])
def test_an_answer_is_read_as_the_vector_has_it(settings, monkeypatch, case):
    settings.FAILSAFE_POLL_TOKEN = case["token"]
    said = []
    monkeypatch.setattr(owed_stops, "said_on_a_poll", lambda engine_id, words: said.append((engine_id, words)))
    owed_on_the_poll.take_the_answer(case["engine_id"], case["header"])
    assert said == [(case["engine_id"], case["words"])]
    owed_on_the_poll.take_the_answer(case["engine_id"] + "x", case["header"])
    assert said == [(case["engine_id"], case["words"])]
