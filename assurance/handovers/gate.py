"""Asking the stop: before a yes, before anything is served, before anything is fetched, before a
thread is taken on.

This service has no one stop of a customer. What means here that a system's work is stopped is this,
and each is asked:

* **the engine:** its governor is paused, stood down or terminated, or it holds itself and takes no
  work. Only ``running`` and not held is not stopped. An engine without that governor, one that does
  not say whether it holds itself, and one that does not answer are not known;
* **a signed stop of that engine** that is in force here, whether or not the engine has fetched it;
* **the engagement** the system is assessed under: paused, cancelled or completed, or its window over.
  One that has not begun, and a system without one, are not known: nothing says that its work goes on;
* **the system's own pause,** which holds its release.

Not asked: the Stop of one scan, which ends that scan and not the customer's work; and the switch of
automated dispatch, which is off as delivered and stands for messages to other tools.

Only ``stopped`` False lets anything out or in. True, and None, do not, and it is the same for both.

**A stop between two looks** is not missed: each of these leaves something on record, a stop mark of
the engine, a Stop of everything of an engagement, a change of the recommendation to paused. Each that
no row here names yet is written down before anything else, and ends every yes from before it
(:meth:`Asked.write`). An engagement that was saved since the last look, or changed for another, counts
as one too: it may have been withdrawn in between, and nothing says that it was not.

This asks the stop. No stop asks this, waits for it or knows of it. It reads the stops' records
without a lock. No lock is held while the engine is asked, and it is asked for :data:`ENGINE_S` at
most."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from django.utils import timezone

from . import rows
from .models import Row

ENGINE_S = 5.0
CONNECT_S = 3.05
STATE = "/api/failsafe/state"
_STOPPED = {"paused": "paused", "stood_down": "stood down", "terminated": "terminated"}


@dataclass(frozen=True)
class Asked:
    stopped: bool | None
    #: Every stop on record, as this package writes it down.
    marks: tuple[str, ...] = ()
    #: Why nothing goes out or in, for a person. Empty when it does.
    why: str = ""
    #: The engine's own name, where it answered.
    engine: str = ""
    #: What the engine alone said: whether it is stopped, and why.
    said: tuple[bool | None, str] = (None, "")

    @property
    def open(self) -> bool:
        return self.stopped is False

    def write(self, deployment: int) -> None:
        """Write down what was learned of a stop. Under :func:`assurance.handovers.rows.alone`, and
        before anything is decided there."""
        for row in rows.after_a_stop(rows.of_stops(deployment), self.stopped, self.marks):
            row.deployment_id = deployment
            row.save()

    def seen(self, thread: list[Row]) -> list[Row]:
        """``thread`` as it would read with those rows, for a page, which writes nothing."""
        known = [row for row in thread if not row.pair]
        return [*thread, *rows.after_a_stop(known, self.stopped, self.marks)]

    def again(self, deployment: int) -> Asked:
        """This answer of the engine with what is on record at this moment, for whoever holds the lock
        and decides: a stop may have been recorded since the engine was asked."""
        return _together(self.said, self.engine, deployment)


def ask(deployment: int) -> Asked:
    said, engine = _engine()
    return _together(said, engine, deployment)


def _together(said: tuple[bool | None, str], engine: str, deployment: int) -> Asked:
    found, marks = [said], []
    for stopped, why, more in (_signed(engine), *_system(deployment)):  # a stop counts before "not known"
        found.append((stopped, why))
        marks += more
    for wanted in (True, None):
        for stopped, why in found:
            if stopped is wanted:
                return Asked(wanted, tuple(marks), why, engine, said)
    return Asked(False, tuple(marks), "", engine, said)


def _engine() -> tuple[tuple[bool | None, str], str]:
    """What the engine says of itself, and its name."""
    from ai_engine.services.cyberengine_client import (
        MAX_STOP_LANE_BODY,
        CyberEngineClient,
        EngineError,
    )

    silent = "it is not known whether the engine is stopped: it did not answer"
    try:
        client = CyberEngineClient.from_settings()
        answer = client._send_get(STATE, timeout=(CONNECT_S, ENGINE_S), total=ENGINE_S)
        if answer.status_code != 200:
            return (None, silent), ""
        body = client._read_json(answer, STATE, max_body=MAX_STOP_LANE_BODY)
    except (EngineError, RuntimeError):
        return (None, silent), ""
    return _of_state(body)


def _of_state(body: object) -> tuple[tuple[bool | None, str], str]:
    if not isinstance(body, Mapping):
        return (None, "it is not known whether the engine is stopped: its answer cannot be read"), ""
    named = body.get("engine_id")
    engine = named if isinstance(named, str) and len(named) <= 200 else ""
    state, held = body.get("state"), body.get("start_up")
    if isinstance(state, str) and state in _STOPPED:
        return (True, f"the engine is {_STOPPED[state]}"), engine
    if isinstance(held, Mapping) and (held.get("held") is True or held.get("waiting")):
        return (True, "the engine holds itself and takes no work"), engine
    if body.get("enabled") is not True or state != "running" or not engine:
        return (None, "the engine does not say whether it is stopped"), engine
    if not isinstance(held, Mapping) or held.get("held") is not False or not isinstance(held.get("waiting"), Mapping):
        return (None, "the engine does not say whether it holds itself"), engine
    return (False, ""), engine


def _signed(engine: str) -> tuple[bool | None, str, list[str]]:
    """The signed stops of that engine this service has on record."""
    from failsafe.models import STOP_ACTIONS, FailsafeCommand, FailsafeStopMark

    if not engine:
        return False, "", []  # it was not reached, and that alone says "not known"
    marks = [
        f"signed/{mark.stop_uuid}/{mark.last_ready_at or mark.created_at}"
        for mark in FailsafeStopMark.objects.filter(engine_id=engine)
    ]
    if FailsafeCommand.objects.filter(engine_id=engine, in_force=True, action__in=STOP_ACTIONS).exists():
        return True, "a signed stop of the engine is in force", marks
    return False, "", marks


def _system(deployment: int):
    """What is on record of the system itself: its engagement, and its own pause."""
    from assurance.models import DecisionTransition, Deployment
    from assurance.revision import published_decision
    from pentest.models import EngagementStop

    paused = Deployment.Decision.PAUSED
    marks = [
        f"pause/{pk}" for pk in DecisionTransition.objects.filter(
            deployment_id=deployment, to_decision=paused).order_by("pk").values_list("pk", flat=True)
    ]
    row = Deployment.objects.select_related("engagement").filter(pk=deployment).first()
    # As its log has it: the row alone can stand behind a pause.
    in_force = published_decision(deployment)
    if row is None or in_force is None:
        yield None, "this system is no longer on record", marks
        return
    yield in_force[0] == paused, "this system is paused", marks
    under = row.engagement
    if under is None:
        yield None, "no engagement is on record for this system, so it is not known whether its work goes on", []
        return
    marks = [f"engagement/{under.pk}/{under.updated_at.isoformat()}"]
    marks += [
        f"engagement-stop/{pk}" for pk in
        EngagementStop.objects.filter(engagement_ref=str(under.pk)).order_by("pk").values_list("pk", flat=True)
    ]
    yield (*_engagement(under), marks)


def _engagement(under) -> tuple[bool | None, str]:
    now = timezone.now()
    if under.status in ("paused", "cancelled", "completed"):
        return True, f"the engagement of this system is {under.status}"
    if under.testing_window_end is not None and under.testing_window_end < now:
        return True, "the window of this system's engagement is over"
    if under.status != "running" or not under.window_is_open(now):
        return None, "the engagement of this system has not begun, or names no window"
    return False, ""


#: For a page that asks no engine (:mod:`assurance.handovers.beside`).
NOT_ASKED = Asked(None, why="the stop was not asked")
