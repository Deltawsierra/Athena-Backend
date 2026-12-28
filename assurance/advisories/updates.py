"""One update, and which holes it closed: for each part of a system, the advisories that no longer
speak of it, and those that still do.

A newer version closes the hole it was made for and can leave three others open. :func:`updates`
sets the two newest lists of a place side by side, each with its own newest reading, and says of
every part whose version changed what became of each advisory that affected it before:

- ``closed``: the newer reading looked and answers that this version is not affected;
- ``open``: the newer reading says that it is affected;
- ``not_known``: anything else. An advisory that is merely gone from the newer reading is not
  closed by that, and an old or a missing reading closes nothing. Each says why.

``new`` is what affects the newer version and did not affect the one before.

A part is matched by its product id and its name, and only where each list holds it once: two
copies of one part are two parts, and which of them was updated is not guessed. A part that is no
longer listed is named apart, and is "gone" only where the newer list was said to be whole.

It reads what is on record and works no advisory out. It changes no finding, no claim and no
decision, and nothing on a stop's path loads it.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from django.db.models import Max

from .ai_stack import (
    AFFECTED,
    MAX_PLACES,
    READING_OLD,
    WAITING,
    _with_readings,
    said_of,
)
from .models import OwnedList

CLOSED, OPEN, NOT_KNOWN = "closed", "open", "not_known"
MAX_PARTS = 200
WHY = {
    WAITING: "the newer list has not been read against the advisories yet",
    READING_OLD: "the newer list was last read against the advisories too long ago to say that a hole is closed",
    "not_named": "the newer reading does not speak of it, and that is no word that it is closed",
}
SAYS = "An update closes the holes it is said to close, one by one. The others stay open until something says otherwise."


def _by_part(held: OwnedList) -> dict[tuple[str, str], tuple[int, dict[str, Any]]]:
    parts = [(at, one) for at, one in enumerate(held.components())]
    times = Counter((one["product_id"], one["name"]) for _, one in parts)
    return {(one["product_id"], one["name"]): (at, one) for at, one in parts if times[one["product_id"], one["name"]] == 1}


def _became(before: dict[str, Any], after: dict[str, Any] | None, silent: str) -> dict[str, Any]:
    """What became of one advisory that affected the version before, by any name it goes by."""
    from mythos_core.advisories import NOT_AFFECTED, REASONS

    names = set(before["advisory_ids"])
    found = [one for one in (after or {}).get("advisories", []) if names & set(one["advisory_ids"])]
    out = {"advisory_ids": before["advisory_ids"], "fixed_in": before["fixed_in"]}
    if any(one["answer"] == AFFECTED for one in found):
        return {**out, "reads": OPEN, "because": REASONS[next(one["reason"] for one in found if one["answer"] == AFFECTED)]}
    if found and all(one["answer"] == NOT_AFFECTED for one in found):
        return {**out, "reads": CLOSED, "because": REASONS[found[0]["reason"]]}
    if found:
        return {**out, "reads": NOT_KNOWN, "because": REASONS[next(one["reason"] for one in found if one["answer"] != NOT_AFFECTED)]}
    return {**out, "reads": NOT_KNOWN, "because": WHY[silent]}


def _affecting(said: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [one for one in (said or {}).get("advisories", []) if one["answer"] == AFFECTED]


def _place(older: OwnedList, newer: OwnedList, readings: dict[int, Any], now: datetime) -> dict[str, Any]:
    was, _ = said_of(readings.get(older.id), readings[older.id].as_of) if readings.get(older.id) else ({}, WAITING)
    now_said, silent = said_of(readings.get(newer.id), now)
    before, after = _by_part(older), _by_part(newer)
    parts = []
    for key in sorted(before.keys() & after.keys()):
        (at, one), (then, other) = before[key], after[key]
        if one["version"] == other["version"]:
            continue
        affected = _affecting(was.get(at))
        became = [_became(each, now_said.get(then), silent or "not_named") for each in affected]
        known = {name for each in affected for name in each["advisory_ids"]}
        parts.append({
            "product_id": one["product_id"], "name": one["name"], "from": one["version"], "to": other["version"],
            CLOSED: [each for each in became if each["reads"] == CLOSED], OPEN: [each for each in became if each["reads"] == OPEN],
            NOT_KNOWN: [each for each in became if each["reads"] == NOT_KNOWN],
            "new": [{"advisory_ids": each["advisory_ids"], "fixed_in": each["fixed_in"]} for each in _affecting(now_said.get(then))
                    if not known & set(each["advisory_ids"])],
            "looked_at_before": at in was, "looked_at_since": then in now_said,
        })
    parts.sort(key=lambda one: (-len(one[OPEN]) - len(one["new"]), -len(one[NOT_KNOWN]), one["name"]))
    left = [{"name": before[key][1]["name"], "version": before[key][1]["version"]} for key in sorted(before.keys() - after.keys())]
    return {
        "place": newer.place, "older_list_at": older.recorded_at.isoformat(), "newer_list_at": newer.recorded_at.isoformat(),
        "updated": len(parts), "parts": parts[:MAX_PARTS],
        "counts": {name: sum(len(one[name]) for one in parts) for name in (CLOSED, OPEN, NOT_KNOWN, "new")},
        "no_longer_listed": {"parts": left[:MAX_PARTS], "count": len(left), "gone": "yes" if newer.whole == "yes" else "not known"},
    }


def updates(deployment: Any, *, now: datetime) -> dict[str, Any]:
    """Each place of ``deployment`` that has two lists, with what its newest update came to."""
    named = OwnedList.objects.filter(deployment_id=deployment.pk)
    heads = [one["last"] for one in named.order_by().values("place").annotate(last=Max("id")).order_by("-last")[: MAX_PLACES + 1]]
    pairs, alone = [], []
    for newer in OwnedList.objects.filter(id__in=heads[:MAX_PLACES]).order_by("-id"):
        older = named.filter(place=newer.place, id__lt=newer.id).order_by("-id").first()
        if older is None:
            alone.append(newer.place)
        else:
            pairs.append((older, newer))
    readings = {held.id: reading for held, reading in _with_readings([one for pair in pairs for one in pair])}
    return {"says": SAYS, "places": [_place(older, newer, readings, now) for older, newer in pairs], "one_list_only": alone,
            "more_places": len(heads) > MAX_PLACES}
