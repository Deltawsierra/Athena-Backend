"""Every deployment's newest lists, read against the advisory copies held.

:func:`read_lists` reads the newest list of each place of each deployment with Mythos-Core's
rule (:func:`mythos_core.advisories.read_component`) and records one
:class:`~.models.AdvisoryReading` for each. No component name leaves this process: the copies
are files on this machine, and each is read once for all the lists.

What the core's rule cannot know is said here in its own words:

- **A copy whose file is not there, or is no longer the file on record,** is one that is not
  held, and everything that rests on it reads ``not_looked``.
- **A record of a copy that could not be read** and that names an owned product stands in the
  reading as an advisory whose range cannot be read, so the component reads
  ``range_not_readable`` and never that nothing is published. One that could not even be told
  what it names is counted beside its copy (``may_name_anything``): it could be about any
  component, and whoever shows a reading says so.

A component's own answer and those behind it are in ``content``, for each component that an
advisory speaks of. The others are together under the one reason they share, by their place
in the list (:func:`content_of`).

This module loads the core's rule, and is loaded by the command that runs it and by nothing
a stop runs through. Each row is one insert, in a transaction of its own, after everything it
says was worked out.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from django.db import transaction
from django.db.models import Max
from mythos_core import advisories as core
from packaging.version import Version

from . import holdings, osv
from .models import AdvisoryCopy, AdvisoryReading, OwnedList
from .packing import TooLarge, digest_of, pack
from .product_ids import folded

CONTENT_SCHEMA = "athena.advisory-reading/1"
#: The core's orders, and the one of Python's own versions, which the core does not spell.
ORDERS: Mapping[str, core.Order] = {**core.ORDERS, "pypi": core.Order("pep440", Version)}
_INSTANT = "%Y-%m-%dT%H:%M:%S.%fZ"


def rule_digest() -> str:
    """The digest of the source of the rule a reading was made by."""
    return "sha256:" + hashlib.sha256(Path(core.__file__).read_bytes()).hexdigest()


def newest_lists() -> list[int]:
    """The ids of the lists that are read: the newest for each place of each deployment."""
    newest = OwnedList.objects.order_by().values("deployment", "place").annotate(newest=Max("id"))
    return sorted(row["newest"] for row in newest)


class _Held:
    """One copy, open for every list: the core's own record of it, and its advisories by the
    products they name, with look-alikes under one key."""

    def __init__(self, ecosystem: str, copy: AdvisoryCopy | None, owned: Sequence[str]) -> None:
        self.kind = osv.ECOSYSTEMS[ecosystem]
        self.copy = copy
        self.may_name_anything = 0
        self.unread: set[str] = set()
        self.by_product: dict[str, list[core.Advisory]] = {}
        read = None if copy is None else _read(copy, owned)
        if copy is None or read is None:
            self.record = core.Copy(f"{osv.SOURCE} {ecosystem}", (self.kind,), "not_held", None, None)
            return
        self.record = core.Copy(
            f"{osv.SOURCE} {ecosystem}", (self.kind,), "whole", _spelled(copy.fetched_at), _spelled(copy.newest_change)
        )
        for document in read.documents:
            try:
                self._hold(core.advisory_of(document))
            except core.AdvisoryError:
                named = {entry["product_id"] for entry in document["affected"]}
                self._hold_unread(document["id"], sorted(named))
        for unread in read.unread:
            if unread.products is None:
                self.may_name_anything += 1
            else:
                self._hold_unread(unread.advisory_id or f"osv-record-{unread.place}", unread.products)

    def _hold(self, advisory: core.Advisory) -> None:
        for product in dict.fromkeys(folded(entry.product_id) for entry in advisory.affected):
            self.by_product.setdefault(product, []).append(advisory)

    def _hold_unread(self, advisory_id: str, products: Sequence[str]) -> None:
        """A record nobody could read, as an advisory with a range that cannot be read: one
        for each product it names, because the rule takes only so many in one."""
        self.unread.add(advisory_id)
        for product in products:
            document = {
                "schema": core.ADVISORY_SCHEMA,
                "id": advisory_id,
                "aliases": [],
                "source": osv.SOURCE,
                "publisher": osv.SOURCE,
                "published_at": None,
                "modified_at": None,
                "withdrawn_at": None,
                "kind": osv.FLAW,
                "severities": [],
                "affected": [{"product_id": product, "ranges": [dict(osv.UNREADABLE_RANGE)], "versions": []}],
                "url": None,
            }
            self._hold(core.advisory_of(document))

    def holding(self, product: str) -> core.Holding:
        return core.Holding(self.record, tuple(self.by_product.get(folded(product), ())))

    def canonical(self, as_of: str) -> dict[str, Any]:
        return {
            "source": self.record.source,
            "kind": self.kind,
            "standing": self.record.standing(as_of),
            "copy": None if self.copy is None else str(self.copy.uuid),
            "sha256": None if self.copy is None else self.copy.sha256,
            "fetched_at": self.record.fetched_at,
            "newest_change": self.record.newest_change,
            "may_name_anything": self.may_name_anything,
        }


def _spelled(at: datetime) -> str:
    return at.astimezone(UTC).strftime(_INSTANT)


def _read(copy: AdvisoryCopy, owned: Sequence[str]) -> osv.OsvCopy | None:
    """What the copy's file holds for the products owned, or None where the file is not there,
    is not the one on record, or is no longer read to its end."""
    try:
        with open(holdings.path_of(copy), "rb") as handle:
            read = osv.read_copy(handle, owned)
    except (OSError, ValueError, holdings.NoDirectory, osv.CopyRefused):
        return None
    return read if read.sha256 == copy.sha256 else None


def _component(held: Mapping[str, Any]) -> core.Component:
    return core.Component(held["product_id"], held["id_basis"], held["version"], held["version_basis"])


def content_of(components: Sequence[Mapping[str, Any]], held: Sequence[_Held], as_of: str) -> dict[str, Any]:
    """What is said of each component: ``named``, those an advisory speaks of, the worst first,
    each with its place in the list and every answer; and ``rest``, the places of the others
    under the reason they share. ``advisories`` says of each advisory named what its reader
    needs to find it again, and of a record that could not be read only that."""
    named: list[dict[str, Any]] = []
    rest: dict[str, list[int]] = {}
    seen: dict[str, core.Advisory] = {}
    unread = set().union(*(one.unread for one in held))
    for place, component in enumerate(components):
        ours = _component(component)
        asked = [one.holding(ours.product_id) for one in held if one.kind == core.kind_of(ours.product_id)]
        reading = core.read_component(ours, asked, as_of=as_of, orders=ORDERS)
        if not reading.answers:
            rest.setdefault(reading.reason, []).append(place)
            continue
        named.append(
            {
                "at": place,
                "answer": reading.answer,
                "reason": reading.reason,
                "answers": [one.canonical() for one in reading.answers],
                "unread": list(reading.unread),
            }
        )
        spoken = {name for one in reading.answers for name in one.advisory_ids}
        seen.update({one.id: one for holding in asked for one in holding.advisories if one.id in spoken})
    named.sort(key=lambda one: (core.ANSWERS.index(one["answer"]), one["at"]))
    return {
        "schema": CONTENT_SCHEMA,
        "named": named,
        "rest": [
            {"answer": core.COMES_TO[reason], "reason": reason, "at": places} for reason, places in sorted(rest.items())
        ],
        "advisories": {
            name: {"read": False}
            if name in unread
            else {
                "read": True,
                "digest": core.digest(one),
                "publisher": one.publisher,
                "modified_at": one.modified_at,
                "severities": [severity.canonical() for severity in one.severities],
                "url": one.url,
            }
            for name, one in sorted(seen.items())
        },
    }


def counts_of(content: Mapping[str, Any]) -> dict[str, int]:
    """How many components came to each answer. Every answer is there, nought included."""
    counts = dict.fromkeys(core.ANSWERS, 0)
    for one in content["named"]:
        counts[one["answer"]] += 1
    for group in content["rest"]:
        counts[group["answer"]] += len(group["at"])
    return counts


def read_lists(*, as_of: datetime) -> Iterator[tuple[OwnedList, AdvisoryReading | None]]:
    """Read every newest list against the copies in force and record each reading, one at a
    time: the list, and its reading, or None where what was said is more than one row holds.
    A list recorded while this runs is read the next time."""
    at = _spelled(as_of)
    ids = newest_lists()
    owned: dict[str, set[str]] = {}
    for held in OwnedList.objects.filter(id__in=ids).order_by("id").iterator(chunk_size=1):
        for component in held.components():
            product = component["product_id"]
            owned.setdefault(core.kind_of(product), set()).add(product)
    copies = [
        _Held(ecosystem, holdings.in_force(ecosystem), sorted(owned[kind]))
        for ecosystem, kind in osv.ECOSYSTEMS.items()
        if kind in owned
    ]
    rule = rule_digest()
    for held in OwnedList.objects.filter(id__in=ids).order_by("id").iterator(chunk_size=1):
        content = content_of(held.components(), copies, at)
        try:
            packed = pack(content)
        except TooLarge:
            yield held, None
            continue
        said = {"counts": counts_of(content), "packed": packed, "digest": digest_of(content)}
        with transaction.atomic():
            row = AdvisoryReading.objects.create(
                owned_list=held,
                as_of=as_of,
                rule=rule,
                copies=[one.canonical(at) for one in copies],
                **said,
            )
        yield held, row
