"""A deployment's AI stack: which parts it is built from, what the advisories say of each, and
which secrets were found in what its owner handed in.

:func:`stack` puts together three things already on record and works nothing out anew: the
newest list of each place, its newest reading, and the newest result for each file handed in.
It sends nothing to a system of the customer's, and it says so: no trace store is read, so
whether one holds secrets, and who may read it, stay "not looked".

Three rules hold for the answer beside a part:

- a list nobody has read against the advisories since it came is ``not_looked``, ``waiting``;
- a reading over a week old can still say a part is affected. Nothing else it said stands
  (``reading_old``), as an old copy of the advisories can accuse and not acquit;
- the version of a client says nothing of the server it talks to, and ``part`` says which it is.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from django.db.models import Max

from .ai_products import CHECKED, KINDS, product_of
from .models import AdvisoryReading, OwnedList, SecretsFound

#: The most places, and the most parts of each, that are served. More are counted.
MAX_PLACES = 20
MAX_PARTS = 500
#: How long what a reading said stands, but for "affected".
READING_STANDS = timedelta(days=7)
AFFECTED, NOT_LOOKED = "affected", "not_looked"
WAITING, READING_OLD = "waiting", "reading_old"
#: What this check never looks at, so that nobody reads its silence as an answer.
NOT_READ = ("trace_store_contents", "trace_store_readers", "whether_a_flaw_can_be_reached")


def _newest(table: Any, deployment: Any) -> tuple[list[Any], bool]:
    """The newest row for each place, the newest first, and whether there are more places."""
    ids = (
        table.objects.filter(deployment_id=deployment.pk)
        .order_by()
        .values("place")
        .annotate(newest=Max("id"))
        .order_by("-newest")
        .values_list("newest", flat=True)[: MAX_PLACES + 1]
    )
    found = list(ids)
    return list(table.objects.filter(id__in=found[:MAX_PLACES]).order_by("-id")), len(found) > MAX_PLACES


def said_of(reading: AdvisoryReading | None, now: datetime) -> tuple[dict[int, dict[str, Any]], str | None]:
    """What a reading says of each component, by its place in the list, and why nothing is
    said of one that is not there."""
    if reading is None:
        return {}, WAITING
    old = now - reading.as_of > READING_STANDS
    content = reading.content()
    said = {}
    for one in content["named"]:
        if old and one["answer"] != AFFECTED:
            continue
        said[one["at"]] = {
            "answer": one["answer"],
            "reason": one["reason"],
            "advisories": [
                {name: answer[name] for name in ("advisory_ids", "kinds", "answer", "reason", "fixed_in")}
                for answer in one["answers"]
                if not old or answer["answer"] == AFFECTED
            ],
        }
    if not old:
        for group in content["rest"]:
            for at in group["at"]:
                said[at] = {"answer": group["answer"], "reason": group["reason"], "advisories": []}
    return said, READING_OLD if old else None


def _with_readings(lists: list[OwnedList]) -> list[tuple[OwnedList, AdvisoryReading | None]]:
    """Each of ``lists`` with its own newest reading, or None."""
    newest = (
        AdvisoryReading.objects.filter(owned_list__in=lists)
        .order_by()
        .values("owned_list")
        .annotate(newest=Max("id"))
        .values_list("newest", flat=True)
    )
    readings = {row.owned_list_id: row for row in AdvisoryReading.objects.filter(id__in=list(newest))}
    return [(held, readings.get(held.id)) for held in lists]


def newest_with_readings(deployment: Any) -> tuple[list[tuple[OwnedList, AdvisoryReading | None]], bool]:
    """The newest list of each place of ``deployment`` with its newest reading, and whether it
    has more places than are read."""
    lists, more = _newest(OwnedList, deployment)
    return _with_readings(lists), more


def _parts(held: OwnedList, reading: AdvisoryReading | None, now: datetime) -> list[dict[str, Any]]:
    said, unsaid = said_of(reading, now)
    nothing = {"answer": NOT_LOOKED, "reason": unsaid, "advisories": []}
    parts = []
    for at, component in enumerate(held.components()):
        product = product_of(component["product_id"])
        if product is None:
            continue
        parts.append(
            {
                "place": held.place,
                "product": product.product,
                "kind": product.kind,
                "part": product.part,
                "component": component["name"],
                "product_id": component["product_id"],
                "id_basis": component["id_basis"],
                "version": component["version"],
                "version_basis": component["version_basis"],
                **said.get(at, nothing),
            }
        )
    return parts


def stack(deployment: Any, *, now: datetime) -> dict[str, Any]:
    """The deployment's AI stack as it stands on record at ``now``."""
    lists, more_lists = _newest(OwnedList, deployment)
    parts, places = [], []
    for held, reading in _with_readings(lists):
        found = _parts(held, reading, now)
        parts.extend(found)
        places.append(
            {
                "place": held.place,
                "list": str(held.uuid),
                "format": held.format,
                "source": held.source,
                "whole": held.whole,
                "recorded_at": held.recorded_at,
                "components": held.total,
                "not_readable": held.unread,
                "ai_parts": len(found),
                "read_at": None if reading is None else reading.as_of,
                "copies": [] if reading is None else reading.copies,
            }
        )
    counts: dict[str, int] = {}
    for part in parts:
        counts[part["answer"]] = counts.get(part["answer"], 0) + 1
    parts.sort(key=lambda one: (one["answer"] != AFFECTED, KINDS.index(one["kind"]), one["product"], one["component"]))
    files, more_files = _newest(SecretsFound, deployment)
    return {
        "parts": parts[:MAX_PARTS],
        "parts_in_all": len(parts),
        "counts": counts,
        "places": places,
        "secrets": [_served(row) for row in files],
        "more_places": more_lists or more_files,
        "ids_checked": CHECKED,
        "not_read": list(NOT_READ),
    }


def _served(row: SecretsFound) -> dict[str, Any]:
    document = row.document()
    return {
        "place": row.place,
        "uuid": str(row.uuid),
        "recorded_at": row.recorded_at,
        "looked_at": document["looked_at"],
        "secrets": row.secrets,
        "examples": document["examples"],
        "more_found_than_written": document["more_found_than_written"],
        "names": document["names"],
        "found": document["found"],
        "shapes": len(document["shapes"]),
    }
