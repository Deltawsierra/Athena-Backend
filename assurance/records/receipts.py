"""The receipt of an emergency update: the last signed sighting of each copy, read by
:mod:`assurance.records.copies`. Nothing is written, and nothing is asked of a copy.

What is read is bounded: the copies on the list, at most :data:`MAX_UNLISTED` that are on
none, and the last sighting of each. Where more copies than that were seen, the receipt says
so and never reads as if the update had reached them all.
"""

from __future__ import annotations

from django.db.models import Max, Q
from django.utils import timezone

from assurance import observed_outcomes

from . import collected, copies
from .lists import as_fixed, head_versions
from .models import CollectedRecord, FixedList

#: How many copies that are on no list are read and named.
MAX_UNLISTED = 100
#: How many copies one query asks for by name and moment.
_AT_ONCE = 50


def outlines(deployment, rows: list[FixedList]) -> dict[int, dict]:
    """What each of ``rows`` lists, with no sighting read: a page of lists says where each is
    read."""
    out = {}
    for row in rows:
        why = copies.unreadable(as_fixed(row, deployment))
        out[row.pk] = {
            "readable": why is None, "release": None,
            "items": None if why is not None else [{"id": item["id"], "text": item["text"]} for item in row.items],
            "reads": f"this list cannot be read: {why}" if why is not None else (
                "what was seen of these copies is read one version at a time, in its receipt"),
        }
    return out


def _last_seen(deployment, row: FixedList) -> tuple[list[CollectedRecord], bool]:
    """The last sighting of each copy, and whether every copy that was seen is among them."""
    seen = CollectedRecord.objects.filter(
        deployment_id=deployment.pk, kind=collected.RUNNING_COPY, belongs_to=row.terms["software"],
        observed_at__gte=copies.since(row.terms),
    )
    names = [item["id"] for item in row.items]
    each = seen.order_by("subject").values("subject").annotate(last=Max("observed_at")).values_list("subject", "last")
    listed = list(each.filter(subject__in=names))
    others = list(each.exclude(subject__in=names)[: MAX_UNLISTED + 1])
    wanted = listed + others[:MAX_UNLISTED]
    rows: list[CollectedRecord] = []
    for start in range(0, len(wanted), _AT_ONCE):
        at = Q()
        for subject, last in wanted[start : start + _AT_ONCE]:
            at |= Q(subject=subject, observed_at=last)
        rows += seen.filter(at).order_by("id")
    return rows, len(others) <= MAX_UNLISTED


def reading(deployment, row: FixedList) -> dict:
    """What was seen of each copy of ``row``, as it reads now."""
    fixed = as_fixed(row, deployment)
    if copies.unreadable(fixed) is not None:
        return copies.read(fixed, now=timezone.now())
    rows, all_read = _last_seen(deployment, row)
    keyring = observed_outcomes.trusted_keyring()
    sightings = []
    for one in rows:
        one.deployment = deployment
        stands = collected.stands(one, deployment, keyring)
        sightings.append(copies.Sighting(
            copy=one.subject, event=one.event, artifact=one.document["artifact"] if stands else None,
            seen_at=one.observed_at, ref=str(one.uuid), stands=stands, signer=one.signer,
        ))
    return copies.read(fixed, sightings, now=timezone.now(), all_read=all_read)


def receipt(deployment, row: FixedList) -> dict:
    """The receipt of the update ``row`` lists the copies of."""
    read = reading(deployment, row)
    terms = row.terms if read["readable"] else dict.fromkeys(copies.TERMS)
    return {
        "schema": copies.RECEIPT, "signed": False, "deployment": str(deployment.uuid),
        "read_at": timezone.now().isoformat(),
        "list": {
            "uuid": str(row.uuid), "key": row.key, "version": row.version, "content_digest": row.content_digest,
            "in_force": row.version == head_versions(deployment, [row])[row.pk],
            "fixed_at": row.fixed_at.isoformat(), "fixed_by": row.fixed_by_ref,
        },
        **{name: terms[name] for name in ("update", "software", "artifact", "began_at", "listed_from", "max_age_hours")},
        **read,
    }
