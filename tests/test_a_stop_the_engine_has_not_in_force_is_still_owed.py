"""A Stop the engine has, and says is NOT IN FORCE YET, never reads as in effect.

Athena-Engine answers ``POST /api/scans/{run_id}/abort`` with ``recorded: false`` for two
different things (api/server.py, ``abort_scan`` and ``_abort_elsewhere``):

* the process that answered is running the work. The stop is in force there from that
  moment, and the work ends at its next check; only the registry's record of it is
  missing. ``state`` is ``aborting`` and ``X-Stop-Accepted-At`` states the instant;
* it is not. Only the registry write can stop that run, and it has not completed.
  ``state`` is null, no instant is stated, and ``X-Stop-Acceptance-Unavailable`` says
  "... so the stop is not in force yet". The run goes on until the write is made.

Both were read as "the stop is in effect on the engine", the second closed the owed Stop,
and nothing sent it again. It stays owed now. The engine keeps what it was asked in that
one process's memory and tries again, and never tells this backend how that ended; a stop
sent twice is one stop. So an owed Stop is delivered only by an answer that says the stop
is in force, or that nothing was left to stop.

The SAFETY RULE: reading the answer refuses no Stop, sends nothing more in the caller's
way, and holds back no other scan's.
"""

from __future__ import annotations

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from ai_engine.services import cyberengine_client as cec
from tests.test_a_lost_launch_answer_reads_unknown import (
    _analyst,
    _client,
    _client_for,
    _engagement,
    _launch,
    _stop,
    engine,  # noqa: F401 - a fixture, used by name
)

pytestmark = pytest.mark.django_db

AT = "2026-10-13T09:00:00.123456+00:00"
WHY = ("this engine does not hold the run and the registry write that stops it has not completed, "
       "so the stop is not in force yet")
SIGNED = {"X-Stop-Accepted-At": AT, "X-Stop-Acceptance": "keyid=boot-1; sig=c2ln; attested=yes"}
UNSIGNED = {"X-Stop-Accepted-At": AT, "X-Stop-Acceptance": "unavailable",
            "X-Stop-Acceptance-Unavailable": "no stop-acceptance key this boot"}
NOT_YET = {"X-Stop-Acceptance": "unavailable", "X-Stop-Acceptance-Unavailable": WHY}
NOT_RUNNING = {"X-Stop-Acceptance": "unavailable",
               "X-Stop-Acceptance-Unavailable": "the run is not running, so no stop was taken into force"}
#: What the engine's own body says beside a write that has not completed.
PENDING = ("The stop is in effect in this engine process now. Writing it to the abort registry did not "
           "complete -- it was not confirmed within 0.4s -- and it is retried until it can be made")


def _unrecorded(state, **more):
    return {"state": state, "reason": "r", "recorded": False, "flushed": True, "detail": PENDING, **more}


def _answering(served, *answers):
    """The engine ``served`` answers each stop with the next of ``answers`` (status, body, headers),
    and the last one from then on."""
    left = list(answers)

    def abort(h, body):
        status, said, headers = left.pop(0) if len(left) > 1 else left[0]
        run_id = h.path.removeprefix("/api/scans/").removesuffix("/abort")
        return h.answer(status, {"run_id": run_id, **said}, headers=headers)

    served.abort = abort


IN_FORCE = {
    "recorded, stopping": (200, {"state": "aborting", "reason": "r", "recorded": True}, SIGNED),
    "recorded, ended": (200, {"state": "aborted", "reason": "r", "recorded": True}, SIGNED),
    "recorded, not signed": (200, {"state": "aborting", "reason": "r", "recorded": True}, UNSIGNED),
    "held here, the write pending": (202, _unrecorded("aborting"), SIGNED),
    "held here, its record closed": (202, _unrecorded("aborting", record_state="failed"), SIGNED),
    # It held the run when the stop was pressed, and the work had ended by the answer.
    "held here, ended before the answer": (202, _unrecorded(None), SIGNED),
    # Engines before the acceptance headers said only the state.
    "an earlier engine, held here": (202, _unrecorded("aborting"), {}),
    "an earlier engine, recorded": (200, {"state": "aborting", "reason": "r"}, {}),
}

NOT_IN_FORCE = {
    "not held here, the write pending": (202, _unrecorded(None), NOT_YET),
    # It registered while the answer was made: the engine still states no instant.
    "the engine says not yet, whatever the state": (202, _unrecorded("aborting"), NOT_YET),
    "an earlier engine, not held here": (202, _unrecorded(None), {}),
    "a time that cannot be read, and no state": (202, _unrecorded(None), {"X-Stop-Accepted-At": "soon"}),
}


@pytest.mark.parametrize("name", IN_FORCE)
def test_an_answer_that_says_the_stop_is_in_force_is_read_as_that(engine, name):  # noqa: F811
    status, body, headers = IN_FORCE[name]
    _answering(engine, (status, body, headers))
    said = _client_for(engine.base).abort_scan("run-1")
    assert (said["said"], said["stopped"], said["state"]) == (cec.STOP_IN_FORCE, True, body["state"])
    assert said["accepted_at"] == headers.get("X-Stop-Accepted-At")
    assert "run-1" in said["detail"] and "into force" in said["detail"]
    # A stop in force is not a run that has ended: only `aborted` says that.
    assert ("ends at its next check" in said["detail"]) == (body["state"] == "aborting"), said["detail"]
    # A record the engine has not made is said, and is no reason to say less of the stop.
    assert ("not written" in said["detail"]) == (body.get("recorded") is False), said["detail"]


@pytest.mark.parametrize("name", NOT_IN_FORCE)
def test_an_answer_that_does_not_say_so_is_never_returned_as_a_stop_that_landed(engine, name):  # noqa: F811
    """It is raised, so that no reader can take it for an answer that landed."""
    _answering(engine, NOT_IN_FORCE[name])
    with pytest.raises(cec.EngineError) as raised:
        _client_for(engine.base).abort_scan("run-1")
    exc = raised.value
    assert isinstance(exc, cec.StopNotInForceYet)
    assert (exc.kind, exc.status, exc.run_id) == (cec.ENGINE_STOP_NOT_IN_FORCE, 202, "run-1")
    assert "not in force yet" in str(exc) and "may still be going" in str(exc)
    assert "in effect" not in str(exc)
    # Why, in the engine's words, only where the engine said why.
    assert (WHY in str(exc)) == (NOT_IN_FORCE[name][2] is NOT_YET)


def test_the_other_answers_are_read_as_they_were(engine):  # noqa: F811
    client = _client_for(engine.base)
    _answering(engine, (200, {"state": "completed", "detail": "not running"}, NOT_RUNNING))
    said = client.abort_scan("run-1")
    assert (said["said"], said["stopped"], said["accepted_at"]) == (cec.STOP_NOT_RUNNING, False, None)
    assert "had already ended" in said["detail"]

    _answering(engine, (404, {"detail": "No such scan run"}, {}))
    said = client.abort_scan("run-1")
    assert (said["said"], said["stopped"]) == (cec.STOP_NO_SUCH_RUN, False)
    # A 404 is also what another tenant's run is answered: it does not say nothing runs.
    assert "has no run run-1" in said["detail"] and "nothing runs" not in said["detail"]

    for body in ({"state": "aborting"}, {"recorded": "yes", "state": "aborting"}, {"recorded": None, "reason": "r"}):
        _answering(engine, (200, body, SIGNED))
        with pytest.raises(cec.EngineError) as raised:
            client.abort_scan("run-1")
        assert raised.value.kind == cec.ENGINE_UNREADABLE and not isinstance(raised.value, cec.StopNotInForceYet)


@pytest.fixture
def running(engine, monkeypatch):  # noqa: F811
    """A scan whose launch answered while its run goes on: (its operator's client, launch another)."""
    engine.finish_on_read = False
    monkeypatch.setattr(cec, "SCAN_COLLECT_SECONDS", 0)
    analyst = _analyst()
    client = _client(analyst)
    engagement = _engagement(analyst)

    def launch():
        answer, scan = _launch(client, engagement)
        assert answer.status_code == 202 and scan.engine_run_id, answer.content
        return scan

    return client, launch


def test_a_stop_not_in_force_yet_stays_owed_and_says_so(engine, running):  # noqa: F811
    client, launch = running
    scan = launch()
    _answering(engine, NOT_IN_FORCE["not held here, the write pending"],
               NOT_IN_FORCE["not held here, the write pending"], IN_FORCE["recorded, stopping"])

    stopped = _stop(client, scan)

    # Answered after the one request it always makes: nothing is retried in the caller's way.
    abort = f"/api/scans/{scan.engine_run_id}/abort"
    assert engine.aborts() == [abort]
    assert stopped.status_code == 202, stopped.content
    for stop in (stopped.json()["stop"], client.get(f"/api/pentest/scans/{scan.uuid}/").json()["stop"]):
        assert (stop["state"], stop["delivered_at"]) == ("owed", None), stop
        assert stop["detail"].startswith("Owed, not delivered") and WHY in stop["detail"]
        assert "may still be going" in stop["detail"] and "deliver_owed_stops" in stop["detail"]
        # The engine has it: neither "in effect" nor "has not reached the engine".
        assert "in effect" not in stop["detail"] and "has not reached the engine" not in stop["detail"]

    # The command sends it again, and fails while the engine does not say it is in force.
    with pytest.raises(CommandError, match="still owed") as owed:
        call_command("deliver_owed_stops")
    assert "has not answered" not in str(owed.value), "the engine did answer"
    call_command("deliver_owed_stops")
    assert engine.aborts() == [abort] * 3
    stop = client.get(f"/api/pentest/scans/{scan.uuid}/").json()["stop"]
    assert stop["state"] == "delivered" and "into force" in stop["detail"]


def test_a_stop_not_in_force_yet_refuses_no_later_stop_and_holds_back_no_other(engine, running):  # noqa: F811
    client, launch = running
    first, second = launch(), launch()
    not_yet, in_force = NOT_IN_FORCE["not held here, the write pending"], IN_FORCE["recorded, stopping"]
    _answering(engine, not_yet)
    assert [_stop(client, scan).status_code for scan in (first, first, second)] == [202, 202, 202]
    assert len(engine.aborts()) == 3

    _answering(engine, not_yet, in_force)
    with pytest.raises(CommandError, match=str(first.uuid)) as owed:
        call_command("deliver_owed_stops")
    assert str(second.uuid) not in str(owed.value)
    states = [client.get(f"/api/pentest/scans/{scan.uuid}/").json()["stop"]["state"] for scan in (first, second)]
    assert states == ["owed", "delivered"]
