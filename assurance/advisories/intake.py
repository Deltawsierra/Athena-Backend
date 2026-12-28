"""A component list, read and recorded for one place of one deployment.

:func:`record` reads the list with :mod:`.lists`, which refuses it whole or gives plain
components, and writes one row with one insert, after every check, in a transaction of its
own. It asks nobody who the caller is: the command that calls it does.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, BinaryIO

from django.db import transaction
from django.utils.dateparse import parse_datetime

from . import lists
from .models import OwnedList
from .packing import digest_of, pack

#: What a list of each format is, and so how well a version in it is known.
SOURCE_OF = {
    "pip": OwnedList.PACKAGE_LIST,
    "npm": OwnedList.PACKAGE_LIST,
    "dpkg": OwnedList.PACKAGE_LIST,
    "rpm": OwnedList.PACKAGE_LIST,
    "cyclonedx": OwnedList.SBOM,
    "spdx": OwnedList.SBOM,
}
MAX_PLACE = 80


class PlaceRefused(ValueError):
    """What a list is for is one printable line of at most 80 characters."""


def checked_place(place: str) -> str:
    place = place.strip()
    if not 0 < len(place) <= MAX_PLACE or not place.isprintable():
        raise PlaceRefused(PlaceRefused.__doc__)
    return place


def record(
    source: bytes | BinaryIO,
    form: str,
    *,
    deployment: Any,
    place: str,
    by_ref: str,
    whole: str = "not_said",
    distribution: str | None = None,
) -> OwnedList:
    """Record the list in ``source``, or raise :class:`.lists.ListRefused`,
    :class:`PlaceRefused` or :class:`.packing.TooLarge` with nothing written."""
    place = checked_place(place)
    if whole not in dict(OwnedList.WHOLE):
        raise ValueError("whole is yes, no or not_said")
    read = lists.read_list(source, form, distribution=distribution)
    components = [_plain(one) for one in read.components]
    row = OwnedList(
        deployment=deployment,
        place=place,
        source=SOURCE_OF[form],
        format=form,
        whole=whole,
        made_at=None if read.made_at is None else parse_datetime(read.made_at),
        packed=pack(components),
        digest=digest_of(components),
        total=len(components),
        unread=read.unread,
        unread_places=list(read.unread_places),
        passed_over=read.passed_over,
        recorded_by_ref=by_ref,
    )
    with transaction.atomic():
        row.save()
    return row


def _plain(component: lists.Component) -> dict[str, Any]:
    held = asdict(component)
    held["packages"] = list(component.packages)
    if not held["packages"]:
        del held["packages"]
    return held
