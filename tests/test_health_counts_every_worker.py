"""``/api/health/`` reads what EVERY worker lost or refused, not only the one that answers.

#217 made each count of what a process lost or refused (a line meant for stderr, a log
record, an unrecorded dispatch refused past its bound) read "degraded" in health. The
counts are per process, and a probe is answered by one worker: a loss in another
worker read "ok". Now each worker publishes its counts as a small file in one
directory (``assurance.worker_reports``), and health sums them all.

The workers here are real processes: each test starts worker B as a child Python
process that publishes from the same directory, and asks health of this one, worker
A. B is the publisher a serving worker runs (``ensure_publisher``), with its counts
read from ``assurance.oplog`` as ``dispatch.degraded_counts`` reads them -- the child
does not load Django, so the dispatch module's third count is zero there.

What is proved:

- a loss in worker B reads "degraded", with B's count, in worker A's health;
- a report that cannot be read, a report directory that cannot be read, and a live
  worker's report not rewritten within its bound (a worker killed outright) read
  "unknown", never "ok";
- a worker that exits keeps its counts in health until an operator acknowledges
  them, and the acknowledgement records who and when; a live worker's report cannot
  be acknowledged;
- publishing is never on a stop's path: a stop is answered within its bound while
  every publish hangs and fails, and the failed publish is counted and shown.
"""

from __future__ import annotations

import datetime
import io
import json
import logging
import os
import pathlib
import subprocess
import sys
import threading
import time
import types
import uuid

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings
from rest_framework.test import APIClient

from assurance import dispatch, oplog, worker_reports

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Worker B: a process that publishes its report as a serving worker does, loses
#: ``argv[1]`` lines meant for stderr (the count ``oplog`` keeps of them), prints its
#: report id, and exits normally when its stdin closes.
WORKER_B = r"""
import sys

from assurance import oplog, worker_reports


def counts():
    # assurance.dispatch.degraded_counts, read without Django.
    return {
        "stderr_lines_lost": oplog.STDERR_LOST[0],
        "log_records_dropped": oplog.LOG_DROPPED[0],
        "unrecorded_dispatches_refused": 0,
    }


worker_reports.ensure_publisher(counts)
oplog.STDERR_LOST[0] += int(sys.argv[1])
print(worker_reports.worker_id(), flush=True)
sys.stdin.read()
"""


def _wait_for(predicate, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


class WorkerB:
    """Worker B, a child process publishing to ``directory``."""

    def __init__(self, directory: pathlib.Path, output: pathlib.Path, lost: int):
        self.directory = directory
        self.lost = lost
        env = dict(os.environ)
        env["ATHENA_WORKER_REPORT_DIR"] = str(directory)
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
        self.output_path = output
        self.output = open(output, "wb")  # noqa: SIM115 - closed in end()
        self.process = subprocess.Popen(
            [sys.executable, "-c", WORKER_B, str(lost)],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=self.output,
            stderr=subprocess.STDOUT,
        )
        self.id = None

    def report_path(self) -> pathlib.Path:
        return self.directory / f"{self.id}.json"

    def report(self):
        try:
            return json.loads(self.report_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def published(self) -> str:
        """Wait until B has published its loss; returns its id."""

        def ready():
            text = self.output_path.read_bytes().decode("utf-8", "replace").strip()
            if not self.id and text and len(text.splitlines()[0]) == 16:
                self.id = text.splitlines()[0]
            report = self.report() if self.id else None
            return bool(report and report["counts"] and report["counts"]["stderr_lines_lost"] == self.lost)

        assert _wait_for(ready), f"worker B never published: {self.output_path.read_bytes()!r}"
        return self.id

    def exit(self) -> None:
        """A normal exit: its stdin closes, the interpreter ends, ``atexit`` runs."""
        self.process.communicate(input=b"", timeout=30)
        assert self.process.returncode == 0, self.output_path.read_bytes()

    def kill(self) -> None:
        """Killed outright (SIGKILL; TerminateProcess on Windows): nothing more is written."""
        self.process.kill()
        self.process.wait(30)

    def end(self) -> None:
        if self.process.poll() is None:
            self.kill()
        if self.process.stdin is not None:
            self.process.stdin.close()
        self.output.close()


@pytest.fixture
def reports(tmp_path, monkeypatch):
    """One directory every worker of the test publishes to, and this process's
    publisher state and counts fresh. Any publisher the test starts is stopped."""
    directory = tmp_path / "reports"
    monkeypatch.setenv("ATHENA_WORKER_REPORT_DIR", str(directory))
    stop = threading.Event()
    monkeypatch.setattr(worker_reports, "_PUBLISHER", [])
    monkeypatch.setattr(worker_reports, "_RETRY", {})
    monkeypatch.setattr(worker_reports, "_STOP", stop)
    monkeypatch.setattr(worker_reports, "PUBLISH_FAILED", [0])
    monkeypatch.setattr(worker_reports, "_FAILING", [False])
    for module, name in ((oplog, "STDERR_LOST"), (oplog, "LOG_DROPPED"), (dispatch, "_UNRECORDED_REFUSED")):
        monkeypatch.setattr(module, name, [0])
    monkeypatch.setattr(dispatch, "_DEGRADED_REPORTED", [{}])
    workers = []

    def worker_b(lost):
        worker = WorkerB(directory, tmp_path / f"worker-b-{len(workers)}.out", lost)
        workers.append(worker)
        return worker

    yield types.SimpleNamespace(directory=directory, worker_b=worker_b, stop=stop)
    stop.set()
    for _pid, thread, *_rest in worker_reports._PUBLISHER:
        thread.join(10)
    for worker in workers:
        worker.end()


def test_a_worker_has_one_id_whichever_thread_asks_first(monkeypatch):
    """Two threads that ask for this worker's id at the same moment, before it has one
    (at start-up: the publisher's first write and the first request), are given the
    same id. Each is held after it has made its candidate until the other has made
    one too, so neither has kept an id when both have one in hand. Before, each kept
    its own: a report written under one id by a worker that named itself another."""
    monkeypatch.setattr(worker_reports, "_ID", {})
    both_made_one = threading.Barrier(2, timeout=10)
    made = []

    def candidate():
        made.append(uuid.uuid4().hex[:16])
        mine = made[-1]
        both_made_one.wait()
        return mine

    monkeypatch.setattr(worker_reports, "_new_id", candidate)
    given = []
    askers = [threading.Thread(target=lambda: given.append(worker_reports.worker_id())) for _ in range(2)]
    for asker in askers:
        asker.start()
    for asker in askers:
        asker.join(15)
    assert len(made) == 2 and made[0] != made[1], made
    assert len(given) == 2 and given[0] == given[1], given
    assert worker_reports.worker_id() == given[0]
    assert given[0] in made


def _health():
    answer = APIClient().get("/api/health/")
    assert answer.status_code == 200, answer.content
    return answer.json()


#: Every count health reads, and the counter that holds it in this worker. The names
#: are the ones a reader of health reads (athena-dashboard's ``shared/backend-health.ts``,
#: ``KNOWN_COUNTS``).
COUNTERS = {
    "stderr_lines_lost": (oplog, "STDERR_LOST"),
    "log_records_dropped": (oplog, "LOG_DROPPED"),
    "unrecorded_dispatches_refused": (dispatch, "_UNRECORDED_REFUSED"),
    worker_reports.UNPUBLISHED: (worker_reports, "PUBLISH_FAILED"),
}

#: Health's "ok", whole: #217's status and message, and every count, each 0, so a
#: reader can tell an "ok" that read its counts from one that reports none.
OK = {
    "status": "ok",
    "message": "Django backend is alive.",
    "counts": {
        "stderr_lines_lost": 0,
        "log_records_dropped": 0,
        "unrecorded_dispatches_refused": 0,
        "worker_reports_unpublished": 0,
    },
    "workers": {},
}


# ------------------------------------------------- "ok" carries its zero counts


@pytest.mark.django_db
def test_ok_carries_every_count_at_zero(reports):
    body = _health()
    assert body == OK, body
    assert set(body["counts"]) == set(COUNTERS), body
    assert all(type(n) is int and n == 0 for n in body["counts"].values()), body


@pytest.mark.django_db
@pytest.mark.parametrize("where", ["this worker", "another worker"])
@pytest.mark.parametrize("count", sorted(COUNTERS))
def test_any_non_zero_count_still_reads_degraded_never_ok(reports, count, where):
    """Each count above zero, in this worker or in another worker's report, reads
    degraded with that count; it is never an "ok", and never carries ok's zeros."""
    if where == "this worker":
        module, name = COUNTERS[count]
        getattr(module, name)[0] = 3
        worker = worker_reports.worker_id()
        state = worker_reports.THIS
    else:
        worker, state = "0123456789abcdef", worker_reports.LIVE
        reports.directory.mkdir()
        now = time.time()
        (reports.directory / f"{worker}.json").write_text(
            json.dumps(
                {
                    "id": worker, "host": "worker-b", "pid": 1, "published": now,
                    "published_at": datetime.datetime.fromtimestamp(now, datetime.UTC).isoformat(),
                    "exited": False, "counts": {**{one: 0 for one in COUNTERS}, count: 3},
                }
            ),
            encoding="utf-8",
        )
    body = _health()
    assert body["status"] == "degraded", body
    assert body["degraded"] == {count: 3}, body
    assert body["workers"] == {worker: {"state": state, count: 3}}, body
    assert f"{count}=3" in body["message"], body
    assert "counts" not in body and "unknown" not in body, body


# ---------------------------------------------------------- the loss in another worker


@pytest.mark.django_db
def test_a_loss_in_another_worker_reads_degraded_in_this_workers_health(reports):
    """The fail-first case: worker B loses two lines; health is asked of worker A,
    which lost nothing. On #217's head this read "ok"."""
    b = reports.worker_b(lost=2)
    b_id = b.published()
    body = _health()
    assert body["status"] == "degraded", body
    assert body["degraded"] == {"stderr_lines_lost": 2}, body
    assert body["workers"] == {b_id: {"state": worker_reports.LIVE, "stderr_lines_lost": 2}}, body
    assert "stderr_lines_lost=2" in body["message"], body
    assert "unknown" not in body, body
    b.exit()


@pytest.mark.django_db
def test_both_workers_counts_are_summed(reports):
    b = reports.worker_b(lost=2)
    b_id = b.published()
    oplog.STDERR_LOST[0] = 1
    dispatch._UNRECORDED_REFUSED[0] = 4
    body = _health()
    assert body["status"] == "degraded", body
    assert body["degraded"] == {"stderr_lines_lost": 3, "unrecorded_dispatches_refused": 4}, body
    assert body["workers"][b_id] == {"state": worker_reports.LIVE, "stderr_lines_lost": 2}, body
    assert body["workers"][worker_reports.worker_id()] == {
        "state": worker_reports.THIS, "stderr_lines_lost": 1, "unrecorded_dispatches_refused": 4,
    }, body
    b.exit()


@pytest.mark.django_db
def test_a_live_worker_that_lost_nothing_leaves_health_ok(reports):
    b = reports.worker_b(lost=0)
    b.published()
    assert _health() == OK
    b.exit()


# ------------------------------------------------------------ unknown, never ok


@pytest.mark.django_db
@pytest.mark.parametrize("lost", [0, 3])
def test_a_worker_killed_outright_reads_unknown_once_its_report_is_stale_never_ok(reports, monkeypatch, lost):
    """Killed outright, a worker writes nothing more. Within the bound its last report
    stands; past it, health reads unknown for it -- and still counts what it had
    counted (degraded, with the worker named unknown)."""
    b = reports.worker_b(lost=lost)
    b_id = b.published()
    b.kill()
    assert b.report()["exited"] is False
    within = _health()
    assert within["status"] == ("degraded" if lost else "ok"), within
    if not lost:
        assert within == OK, within
    bound = 0.5
    monkeypatch.setattr(worker_reports, "STALE_AFTER_SECONDS", bound)
    assert _wait_for(lambda: time.time() - b.report()["published"] > bound + 0.1)
    body = _health()
    assert body["status"] == ("degraded" if lost else "unknown"), body
    assert body["status"] != "ok"
    assert list(body["unknown"]) == [b_id], body
    assert body["unknown"][b_id].startswith("stale: last published"), body
    assert "0.5 s bound" in body["unknown"][b_id], body
    if lost:
        assert body["degraded"] == {"stderr_lines_lost": lost}, body
        assert body["workers"][b_id] == {"state": worker_reports.STALE, "stderr_lines_lost": lost}, body
        assert f"1 worker report(s) read unknown: {b_id} stale" in body["message"], body


@pytest.mark.django_db
@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b'{"counts": {"stderr_lines_lost": 0}, "exited": false',
        b'{"counts": {"stderr_lines_lost": -1}, "exited": false, "published": 1}',
        b'{"counts": null, "exited": false, "published": 1}',
        b'{"counts": {"stderr_lines_lost": 0}, "exited": false}',
        b"[]",
    ],
    ids=["not-json", "truncated", "negative", "counts-unread", "no-time", "not-an-object"],
)
def test_a_report_that_cannot_be_read_reads_unknown_never_ok(reports, content):
    reports.directory.mkdir()
    (reports.directory / "0123456789abcdef.json").write_bytes(content)
    body = _health()
    assert body["status"] == "unknown", body
    assert list(body["unknown"]) == ["0123456789abcdef"], body
    assert body["unknown"]["0123456789abcdef"].startswith("unreadable: "), body


@pytest.mark.django_db
def test_a_report_directory_that_cannot_be_read_reads_unknown_never_ok(reports, monkeypatch, tmp_path):
    not_a_directory = tmp_path / "a-file"
    not_a_directory.write_text("x")
    monkeypatch.setenv("ATHENA_WORKER_REPORT_DIR", str(not_a_directory))
    body = _health()
    assert body["status"] == "unknown", body
    assert body["unknown"]["directory"].startswith("the report directory could not be read"), body


@pytest.mark.django_db
def test_a_reports_read_that_raises_reads_unknown_never_ok(reports, monkeypatch):
    def unreadable(*args, **kwargs):
        raise RuntimeError("no reports")

    monkeypatch.setattr(worker_reports, "summarize", unreadable)
    body = _health()
    assert body["status"] == "unknown", body
    assert "the other workers' reports could not be read" in body["message"], body


# ------------------------------------------------- an exited worker, acknowledged


@pytest.mark.django_db
def test_an_exited_workers_counts_stay_until_acknowledged_and_the_acknowledgement_is_recorded(reports, monkeypatch):
    b = reports.worker_b(lost=2)
    b_id = b.published()
    b.exit()
    report = b.report()
    assert report is not None, "the exited worker's report went with it: its counts vanished"
    assert report["exited"] is True and report["counts"]["stderr_lines_lost"] == 2, report
    # An exited worker's report is final: no bound makes it stale, or makes it vanish.
    monkeypatch.setattr(worker_reports, "STALE_AFTER_SECONDS", 0.0)
    for _ in range(2):
        body = _health()
        assert body["status"] == "degraded", body
        assert body["degraded"] == {"stderr_lines_lost": 2}, body
        assert body["workers"][b_id] == {"state": worker_reports.EXITED, "stderr_lines_lost": 2}, body
        assert "unknown" not in body, body

    # Who acknowledges it must be said.
    with pytest.raises(CommandError, match="--by"):
        call_command("acknowledge_worker_reports", b_id, stdout=io.StringIO())
    assert _health()["status"] == "degraded"

    listed = io.StringIO()
    call_command("acknowledge_worker_reports", stdout=listed)
    assert f"{b_id}: exited, host " in listed.getvalue() and "stderr_lines_lost=2" in listed.getvalue()

    before = datetime.datetime.now(datetime.UTC)
    out = io.StringIO()
    call_command("acknowledge_worker_reports", b_id, by="operator-ann", stdout=out)
    after = datetime.datetime.now(datetime.UTC)
    assert f"worker report {b_id} (exited) acknowledged by operator-ann" in out.getvalue()
    assert _health() == OK
    assert not b.report_path().exists()

    kept = list((reports.directory / worker_reports.ACKNOWLEDGED).glob(f"{b_id}-*.json"))
    assert len(kept) == 1, kept
    record = json.loads(kept[0].read_text(encoding="utf-8"))
    assert record["acknowledged_by"] == "operator-ann"
    assert before <= datetime.datetime.fromisoformat(record["acknowledged_at"]) <= after
    assert record["state"] == worker_reports.EXITED
    assert record["report"]["counts"]["stderr_lines_lost"] == 2
    assert record["report"]["id"] == b_id


#: One reading of the clock, in nanoseconds: 715,663.6 microseconds past the second.
#: As a float of seconds it rounds, to the nearest microsecond, UP to ...715664.
_ONE_READING_NS = 1_794_834_077_715_663_600


@pytest.mark.parametrize("stamped", ["published_at", "acknowledged_at"])
def test_a_reports_instant_is_never_later_than_the_clock_it_was_read_from(tmp_path, monkeypatch, stamped):
    """A report says when it was published and when it was acknowledged, and neither
    instant is ever ahead of the clock.

    Both were made with ``datetime.fromtimestamp(time.time())``, which rounds a float
    of seconds to the NEAREST microsecond: up, for half of all readings, to an instant
    the clock has not reached. Where the clock stands still between two readings
    (Windows, for up to 15.6 ms) the next reading, which Python cuts down to the
    microsecond, is then EARLIER than the instant just recorded: a record stamped after
    the reading that followed it. The acknowledgement test above failed on exactly that,
    by one microsecond, on Windows.

    The clock is held at one reading here, as a coarse clock holds it, so the test says
    the same thing on every platform."""
    standing_clock = types.SimpleNamespace(
        time=lambda: _ONE_READING_NS / 1e9,
        time_ns=lambda: _ONE_READING_NS,
        monotonic=time.monotonic,
        sleep=time.sleep,
    )
    monkeypatch.setattr(worker_reports, "time", standing_clock)
    # What ``datetime.now(datetime.UTC)`` answers for that reading: cut, never rounded.
    whole, rest = divmod(_ONE_READING_NS, 1_000_000_000)
    the_clock = datetime.datetime.fromtimestamp(whole, datetime.UTC).replace(microsecond=rest // 1000)
    assert the_clock.microsecond == 715_663

    directory = str(tmp_path)
    assert worker_reports.publish({"stderr_lines_lost": 0}, exited=True, directory=directory) is True
    report_id = worker_reports.worker_id()
    record = json.loads((tmp_path / (report_id + worker_reports.SUFFIX)).read_text(encoding="utf-8"))
    if stamped == "acknowledged_at":
        record = worker_reports.acknowledge(report_id, by="operator-ann", directory=directory)
    instant = datetime.datetime.fromisoformat(record[stamped])
    assert instant <= the_clock, f"{stamped} is {instant - the_clock} ahead of the clock it was read from"
    assert instant == the_clock, "the instant is the reading itself, cut to the microsecond"


#: Another reading: 715,666.9 microseconds past the second. As a float of seconds it is
#: ...715667 already (a double is good to about a quarter of a microsecond here), so no
#: cutting of the float can give the clock's own microsecond back: only the reading can.
_A_READING_A_FLOAT_CARRIES_UP_NS = 1_794_834_077_715_666_900


@pytest.mark.parametrize("reading", [_ONE_READING_NS, _A_READING_A_FLOAT_CARRIES_UP_NS])
def test_the_command_s_acknowledgement_is_never_later_than_the_clock_it_was_read_from(tmp_path, monkeypatch, reading):
    """The management command read the clock itself, as ``time.time()``, and handed
    ``acknowledge`` that float of seconds. ``acknowledge`` made the instant from it with
    ``datetime.fromtimestamp``, which rounds to the NEAREST microsecond: the same step
    ahead of the clock the test above describes, left alive on the command's path. The
    acknowledgement test further up failed on it on Windows (8 Dec 2026):
    ``acknowledged_at`` read ...340668 and the very next reading of the clock, which had
    stood still, ...340667.

    The command now takes ONE reading (``worker_reports.clock``) and hands over both its
    seconds and its instant, so the record is stamped with the reading itself. The clock
    is held at one reading here, as a coarse clock holds it."""
    standing_clock = types.SimpleNamespace(
        time=lambda: reading / 1e9,
        time_ns=lambda: reading,
        monotonic=time.monotonic,
        sleep=time.sleep,
    )
    monkeypatch.setattr(worker_reports, "time", standing_clock)
    whole, rest = divmod(reading, 1_000_000_000)
    the_clock = datetime.datetime.fromtimestamp(whole, datetime.UTC).replace(microsecond=rest // 1000)

    directory = str(tmp_path)
    monkeypatch.setattr(worker_reports, "report_directory", lambda: directory)
    assert worker_reports.publish({"stderr_lines_lost": 0}, exited=True, directory=directory) is True
    report_id = worker_reports.worker_id()
    call_command("acknowledge_worker_reports", report_id, by="operator-ann", stdout=io.StringIO())
    kept = list((tmp_path / worker_reports.ACKNOWLEDGED).glob(f"{report_id}-*.json"))
    assert len(kept) == 1, kept
    record = json.loads(kept[0].read_text(encoding="utf-8"))
    instant = datetime.datetime.fromisoformat(record["acknowledged_at"])
    assert instant <= the_clock, f"acknowledged_at is {instant - the_clock} ahead of the clock it was read from"
    assert instant == the_clock, "the instant is the reading the command took, cut to the microsecond"
    # The seconds are that same reading's.
    assert record["acknowledged"] == reading / 1e9


def test_seconds_given_with_no_instant_are_cut_never_rounded(tmp_path, monkeypatch):
    """A caller that gives ``acknowledge`` seconds and no instant gets those seconds cut
    down to the microsecond: never the next one up, which ``datetime.fromtimestamp``
    gives for half of all floats."""
    directory = str(tmp_path)
    assert worker_reports.publish({"stderr_lines_lost": 0}, exited=True, directory=directory) is True
    given = _ONE_READING_NS / 1e9
    record = worker_reports.acknowledge(worker_reports.worker_id(), by="operator-ann", directory=directory, now=given)
    assert datetime.datetime.fromisoformat(record["acknowledged_at"]).microsecond == 715_663
    assert datetime.datetime.fromtimestamp(given, datetime.UTC).microsecond == 715_664, "what rounding gave"
    assert record["acknowledged"] == given


@pytest.mark.django_db
def test_a_stale_report_is_acknowledged_as_stale(reports, monkeypatch):
    b = reports.worker_b(lost=1)
    b_id = b.published()
    b.kill()
    monkeypatch.setattr(worker_reports, "STALE_AFTER_SECONDS", 0.0)
    out = io.StringIO()
    call_command("acknowledge_worker_reports", "--all", by="operator-ann", stdout=out)
    assert f"worker report {b_id} (stale) acknowledged by operator-ann" in out.getvalue()
    assert _health() == OK


@pytest.mark.django_db
def test_a_live_workers_report_cannot_be_acknowledged(reports):
    b = reports.worker_b(lost=2)
    b_id = b.published()
    with pytest.raises(CommandError, match="live worker"):
        call_command("acknowledge_worker_reports", b_id, by="operator-ann", stdout=io.StringIO())
    out = io.StringIO()
    call_command("acknowledge_worker_reports", "--all", by="operator-ann", stdout=out)
    assert "nothing to acknowledge" in out.getvalue()
    assert _health()["degraded"] == {"stderr_lines_lost": 2}
    assert not (reports.directory / worker_reports.ACKNOWLEDGED).exists()
    b.exit()


@pytest.mark.django_db
def test_a_worker_that_exits_with_nothing_counted_leaves_nothing_to_acknowledge(reports):
    b = reports.worker_b(lost=0)
    b.published()
    b.exit()
    assert not b.report_path().exists()
    assert _health() == OK


# --------------------------------------------------- never on a stop's path


def test_a_publish_is_never_made_in_the_requests_thread(reports, monkeypatch):
    """A request starts the publisher; the publisher thread writes, the request never."""
    writers = []
    real = worker_reports.publish

    def publish(*args, **kwargs):
        writers.append(threading.current_thread().name)
        return real(*args, **kwargs)

    monkeypatch.setattr(worker_reports, "publish", publish)
    monkeypatch.setattr(dispatch, "start_owed_sweeper", lambda: False)
    dispatch.ensure_owed_sweeper()
    assert _wait_for(lambda: writers), "the publisher never published"
    assert set(writers) == {worker_reports.PUBLISHER_THREAD}, writers
    assert _wait_for((reports.directory / f"{worker_reports.worker_id()}.json").exists)


def test_a_report_carries_its_workers_identity_and_whole_number_counts_only(reports):
    """A report is a sink (tests/test_no_planted_secret_leaves_through_a_sink.py): it
    holds a fixed set of fields and whole-number counts, never a byte of a request."""
    assert worker_reports.publish({"stderr_lines_lost": 2, worker_reports.UNPUBLISHED: 0}) is True
    report = json.loads((reports.directory / f"{worker_reports.worker_id()}.json").read_text(encoding="utf-8"))
    assert set(report) == {"id", "host", "pid", "published", "published_at", "exited", "counts"}, report
    assert report["counts"] == {"stderr_lines_lost": 2, worker_reports.UNPUBLISHED: 0}
    assert report["id"] == worker_reports.worker_id() and len(report["id"]) == 16
    assert report["pid"] == os.getpid() and report["exited"] is False
    assert worker_reports._parse(json.dumps(report).encode()) == report
    for bad in ({"x": "a secret"}, {"x": 1.5}, {"x": True}, {"x": -1}):
        with pytest.raises(ValueError):
            worker_reports._parse(json.dumps({**report, "counts": bad}).encode())


def test_a_failed_publish_is_counted_and_shown(reports, monkeypatch):
    def refused(directory, report_id, data):
        raise OSError("no space left on device")

    monkeypatch.setattr(worker_reports, "_write", refused)
    assert worker_reports.publish({"stderr_lines_lost": 0}) is False
    assert worker_reports.PUBLISH_FAILED[0] == 1
    assert worker_reports.local_counts(dispatch.degraded_counts)[worker_reports.UNPUBLISHED] == 1


@pytest.mark.django_db
def test_a_failed_publish_reads_degraded_in_health(reports, monkeypatch):
    worker_reports.PUBLISH_FAILED[0] = 2
    body = _health()
    assert body["status"] == "degraded", body
    assert body["degraded"] == {worker_reports.UNPUBLISHED: 2}, body


def test_a_publisher_that_cannot_start_is_started_again_after_a_backoff(reports, monkeypatch, caplog):
    real_start = threading.Thread.start
    refused = []

    def start(self):
        if self.name == worker_reports.PUBLISHER_THREAD and not refused:
            refused.append(1)
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with caplog.at_level(logging.ERROR, logger="assurance.worker_reports"):
        for _ in range(100):
            worker_reports.ensure_publisher(dispatch.degraded_counts)
        oplog.drain()
        assert caplog.text.count("could not start this worker's report publisher") == 1, caplog.text
    worker_reports._RETRY["next"] = 0.0
    worker_reports.ensure_publisher(dispatch.degraded_counts)
    pid, thread, *_rest = worker_reports._PUBLISHER[0]
    assert pid == os.getpid() and thread.is_alive() and thread.name == worker_reports.PUBLISHER_THREAD


@pytest.mark.django_db(transaction=True)
def test_a_stop_is_answered_within_its_bound_while_every_publish_hangs_and_fails(reports, monkeypatch):
    """Every publish hangs for HOLD seconds and then fails. A pause sent through the
    WSGI entry point -- the process's first, which starts the publisher -- and a
    second one, while the publisher is stuck in its write, each answer within the
    bound a stop is held to (``PROMPT``); the failed publishes are counted and read
    degraded in health."""
    from django.contrib.auth import get_user_model
    from django.utils import timezone

    from assurance.decision import recompute_decision
    from assurance.models import Deployment
    from tests.test_no_control_holds_back_a_stop import _wsgi_bearer_client
    from tests.test_no_dispatch_holds_back_a_stop import HOLD, PROMPT

    User = get_user_model()
    writing = threading.Event()

    def hangs_then_fails(directory, report_id, data):
        writing.set()
        time.sleep(HOLD)
        raise OSError("the report directory hangs, then refuses")

    monkeypatch.setattr(worker_reports, "_write", hangs_then_fails)
    admin = User.objects.create_user(username="admin-health", password="x", role=User.Roles.ADMIN)
    deployments = []
    for n in range(2):
        dep = Deployment.objects.create(name=f"health-{n}", owner=admin)
        Deployment.objects.filter(pk=dep.pk).update(last_complete_scan_at=timezone.now())
        recompute_decision(Deployment.objects.get(pk=dep.pk))
        deployments.append(Deployment.objects.get(pk=dep.pk))
    warm = APIClient()
    warm.force_authenticate(user=admin)
    # The first request of a process imports the URLconf: paid outside the entry point,
    # so the first request through it is still the one that starts the publisher.
    warm.get(f"/api/assurance/deployments/{deployments[0].uuid}/dispatch-attempts/")
    assert worker_reports._PUBLISHER == []
    client = _wsgi_bearer_client(admin)
    with override_settings(ASSURANCE_DISPATCH_SWEEP_SECONDS=0):
        took = []
        for n, dep in enumerate(deployments):
            began = time.monotonic()
            answer = client.post(f"/api/assurance/deployments/{dep.uuid}/recompute/", {"paused": True}, format="json")
            took.append(time.monotonic() - began)
            assert answer.status_code == 200, answer.content
            assert answer.json()["decision"] == Deployment.Decision.PAUSED
            if n == 0:
                assert worker_reports._PUBLISHER, "the first request did not start the publisher"
                assert writing.wait(10), "the publisher never began its write"
    assert all(t < PROMPT for t in took), f"a pause waited on a publish: {took}"
    assert _wait_for(lambda: worker_reports.PUBLISH_FAILED[0] >= 1, timeout=HOLD + 10)
    body = _health()
    assert body["status"] == "degraded", body
    assert body["degraded"][worker_reports.UNPUBLISHED] >= 1, body
