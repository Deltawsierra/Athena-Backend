"""The measured times of one deployment: how long it took to notice, to stop and to be back.

Read from what is on record (``docs/economics/spec-v1.md``, section 58):

- **the ledger**: an incident a second person confirmed, by its moments where they are known, else
  by its days (the day it was found, and the days it lasted), which give a least and a most;
- **a drill of the stop, or an exercise**, entered by hand (:class:`~.models.MeasuredTime`).

A time measured on a replica is a hint, listed apart and marked, and is in no count: the replica
has not the people, the load or the hour of the real one. An entry nobody confirmed is counted
beside and not used. An incident and its corrections are one.

It writes nothing, and no stop reads it: a drill's time is what somebody wrote down afterwards.
"""

from __future__ import annotations

from collections import Counter
from datetime import date
from decimal import Decimal

from . import losses
from .engine.money import decimal_text
from .engine.speeds import SCHEMA, Timed, range_of, spread
from .engine.stated import (
    BACK,
    MOMENTS,
    NOTICE,
    REPLICA,
    STAGES,
    STOP,
    WHOLE,
    minute,
)
from .models import MeasuredTime

INCIDENT = "incident"
WORDS = {
    NOTICE: "from the moment it began until somebody noticed", STOP: "from the notice until it was stopped",
    BACK: "from the stop until the service was back", WHOLE: "from the moment it began until the service was back",
}
#: Which two moments of an incident each stage lies between.
BETWEEN = {NOTICE: MOMENTS[0:2], STOP: MOMENTS[1:3], BACK: MOMENTS[2:4], WHOLE: (MOMENTS[0], MOMENTS[3])}
HOW = {INCIDENT: "a real incident", "stop_drill": "a drill of the stop", "exercise": "an exercise", REPLICA: "a replica"}
HINT = "measured on a replica: a hint only, in no count, because the replica has not the people, the load or the hour of the real one"
LIMITS = (
    "an incident nobody noticed has no time here, so the time to notice reads shorter than it is",
    "people know that a drill comes: its times are often shorter than those of a real incident",
)
DAY = Decimal(24)


def _hours(first: str, last: str) -> Decimal:
    seconds = (minute(last) - minute(first)).total_seconds()
    return (Decimal(int(seconds)) / 3600).quantize(Decimal("0.01"))


def _days(first: str, last: str) -> Timed:
    """Between a moment of one day and a moment of another: a least and a most."""
    n = (date.fromisoformat(last) - date.fromisoformat(first)).days
    return Timed(DAY * max(0, n - 1), DAY * (n + 1))


def _of_incident(said: dict) -> dict[str, tuple[Timed, str]]:
    times, found = said.get("times") or {}, {}
    for stage, (first, last) in BETWEEN.items():
        if first in times and last in times:
            hours = _hours(times[first], times[last])
            found[stage] = (Timed(hours, hours), "to the minute")
    if NOTICE not in found and said.get("found_on"):
        found[NOTICE] = (_days(said["happened_on"], said["found_on"]), "to the day")
    if WHOLE not in found and said["period"] is not None:
        found[WHOLE] = (_days(said["period"]["from"], said["period"]["to"]), "to the day")
    return found


def measured(deployment) -> tuple[dict[str, list[tuple[Timed, dict]]], list[dict], int]:
    """``(each stage's times with what each rests on, the hints, entries not confirmed)``."""
    held: dict[str, list[tuple[Timed, dict]]] = {stage: [] for stage in STAGES}
    hints, waiting = [], 0
    for row, why in losses.walk(deployment)[2]:
        if why in (losses.NOT_VERIFIED, losses.NOT_CONFIRMED):
            waiting += 1
            continue
        for stage, (timed, known) in _of_incident(row.said).items():
            held[stage].append((timed, {"how": INCIDENT, "on": row.said["happened_on"], "record": str(row.uuid), "known": known}))
    for row in MeasuredTime.objects.filter(deployment=deployment).order_by("id"):
        if not row.holds():
            waiting += 1
            continue
        said = row.said
        hours = Decimal(said["hours"])
        rests = {"how": said["how"], "on": said["on"], "record": str(row.uuid), "known": f"as {row.author_username} entered it"}
        if said["how"] == REPLICA:
            hints.append({"what": said["what"], "hours": said["hours"], **rests, "says": HINT})
        else:
            held[said["what"]].append((Timed(hours, hours), rests))
    return held, hints, waiting


def document(deployment) -> dict:
    """Every stage's measured times, as a distribution with its count."""
    held, hints, waiting = measured(deployment)
    stages = []
    for stage in STAGES:
        times = held[stage]
        by = Counter(rests["how"] for _, rests in times)
        stages.append({
            "what": stage, "words": WORDS[stage], **spread(timed for timed, _ in times),
            "from": [{"how": how, "words": HOW[how], "count": by[how]} for how in HOW if by[how]],
            "times": [{"least": decimal_text(timed.least), "most": decimal_text(timed.most), **rests} for timed, rests in times],
        })
    return {"schema": SCHEMA, "deployment": str(deployment.uuid), "unit": "hours", "stages": stages, "hints_from_a_replica": hints,
            "not_used": {"count": waiting, "why": "not confirmed by a second person, or the stored row does not verify"} if waiting else None,
            "does_not_say": list(LIMITS), "changes_a_figure": False}


def for_a_length(deployment) -> dict:
    """The measured lengths of the whole, as the range a scenario could hold, and what they are."""
    times = measured(deployment)[0][WHOLE]
    return {"count": len(times), "range": range_of(timed for timed, _ in times),
            "pieces": [{"kind": rests["how"], "ref": rests["record"], "on": rests["on"]} for _, rests in times]}


__all__ = ["HINT", "document", "for_a_length", "measured"]
