"""Whose rows an order names, how many of each kind there are, and what stands in the way.

Only reads. A customer is what is named: permissions to test by id, systems by uuid. Every
border is checked before anything is counted: a system of another customer's permission, or
a system fed by another customer's scan, is refused by name and never half taken.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from functools import reduce
from operator import or_

from django.apps import apps
from django.db.models import Q, QuerySet, TextField
from django.db.models.functions import Cast

from pentest.models import Engagement, PentestScan

from .catalogue import CATALOGUE, KEEP, MAY_BE_ABSENT, PART, REMOVE, SHARED, UNTOLD, Kind

#: A name or a host shorter than this is not searched for: it would be found everywhere.
SHORTEST_SEARCHED = 4
#: The most names and hosts looked for, and the most ids a refusal or a list repeats.
MOST_SEARCHED = 200
#: How many of them one query asks for.
SEARCHED_AT_ONCE = 20
MOST_NAMED = 100

ENDED = ("completed", "cancelled")


class CustomerDataRefused(ValueError):
    """An order, or a step of one, that is not carried out: a code, and what to do."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class Customer:
    """What an order names, found."""

    engagements: tuple[int, ...]
    systems: tuple[int, ...]  #: deployment pks
    system_uuids: tuple[str, ...]
    scans: tuple[int, ...]
    names: tuple[str, ...]  #: names and hosts, for the search alone; never recorded

    @property
    def named(self) -> dict:
        return {"engagements": list(self.engagements), "systems": list(self.system_uuids)}


def model_of(kind: Kind):
    """The table ``kind`` speaks of, or None where this installation has it not."""
    try:
        return apps.get_model(kind.label)
    except LookupError:
        if kind.label in MAY_BE_ABSENT:
            return None
        raise


def _ids(values, what: str) -> tuple[int, ...]:
    if not isinstance(values, (list, tuple)) or any(type(each) is not int or each < 1 for each in values):
        raise CustomerDataRefused("not_named", f"{what} are named by their numbers")
    return tuple(sorted(set(values)))


def _uuids(values) -> tuple[str, ...]:
    try:
        return tuple(sorted({str(uuid.UUID(str(each))) for each in values}))
    except (TypeError, ValueError):
        raise CustomerDataRefused("not_named", "systems are named by their uuids") from None


def _some(values) -> str:
    values = [str(each) for each in values]
    more = len(values) - MOST_NAMED
    return ", ".join(values[:MOST_NAMED]) + (f" and {more} more" if more > 0 else "")


def find(engagements=(), systems=()) -> Customer:
    """The customer these name, or :class:`CustomerDataRefused`. Nothing is taken in that was
    not named: what lies across a border is said, for a person to name or to leave."""
    from assurance.models import Deployment, Finding

    numbers, uuids = _ids(list(engagements), "permissions to test"), _uuids(systems)
    if not numbers and not uuids:
        raise CustomerDataRefused("nothing_named", "name a permission to test or a system")
    held = {each.pk: each for each in Engagement._base_manager.filter(pk__in=numbers)}
    lost = [each for each in numbers if each not in held]
    if lost:
        raise CustomerDataRefused("no_such_permission", f"no permission to test is recorded under {_some(lost)}")
    rows = list(
        Deployment._base_manager.filter(Q(engagement_id__in=numbers) | Q(uuid__in=uuids)).only(
            "pk", "uuid", "name", "engagement_id"
        )
    )
    missing = set(uuids) - {str(each.uuid) for each in rows}
    if missing:
        raise CustomerDataRefused("no_such_system", f"no system is recorded under {_some(sorted(missing))}")
    others = sorted({each.engagement_id for each in rows if each.engagement_id and each.engagement_id not in held})
    if others:
        raise CustomerDataRefused(
            "of_another_permission",
            f"a system named here is recorded under permission {_some(others)}, which is not named. Name it too if it "
            "is the same customer's, or leave the system out",
        )
    systems_pks = tuple(sorted(each.pk for each in rows))
    in_them = Finding._base_manager.filter(deployment_id__in=systems_pks, scan__isnull=False)
    strangers = sorted(set(
        in_them.filter(scan__engagement__isnull=False).exclude(scan__engagement_id__in=numbers)
        .values_list("scan__engagement_id", flat=True)
    ))
    if strangers:
        raise CustomerDataRefused(
            "fed_by_another_permission",
            f"a system named here holds findings of a scan under permission {_some(strangers)}, which is not named",
        )
    scans = set(PentestScan._base_manager.filter(engagement_id__in=numbers).values_list("pk", flat=True))
    # A scan recorded before a permission was asked for is this customer's where its
    # findings are, and anybody's where they are not.
    scans |= set(in_them.filter(scan__engagement__isnull=True).values_list("scan_id", flat=True))
    elsewhere = sorted({
        str(each) for each in Finding._base_manager.filter(scan__engagement_id__in=numbers)
        .exclude(deployment_id__in=systems_pks).values_list("deployment__uuid", flat=True)
    })
    if elsewhere:
        raise CustomerDataRefused(
            "in_another_system",
            f"scans named here fed the systems {_some(elsewhere)}, which are not named. Name them too, or leave these "
            "permissions out",
        )
    return Customer(
        numbers, systems_pks, tuple(sorted(str(each.uuid) for each in rows)), tuple(sorted(scans)),
        _names(held.values(), rows),
    )


def _names(engagements, systems) -> tuple[str, ...]:
    """The names and hosts the kept tables are searched for."""
    said = set()
    for each in engagements:
        said |= {each.name, each.client_name, *(host for host in each.scope_hosts or () if isinstance(host, str))}
    said |= {each.name for each in systems}
    words = sorted({word.strip() for word in said if isinstance(word, str)} - {""}, key=lambda word: (len(word), word))
    return tuple(word for word in words if len(word) >= SHORTEST_SEARCHED)[:MOST_SEARCHED]


def in_the_way(customer: Customer) -> list[str]:
    """What has to end before a row of ``customer`` is removed, each in a sentence. A scan
    that may still run needs its row for its Stop, and a permission that is open lets the
    next one start."""
    from assurance.models import DecisionDispatchDue, DispatchAttempt

    said = []
    open_ones = Engagement._base_manager.filter(pk__in=customer.engagements).exclude(status__in=ENDED)
    for number in open_ones.values_list("pk", flat=True):
        said.append(f"permission {number} is still open: complete or cancel it, so that no new scan starts")
    scans = PentestScan._base_manager.filter(pk__in=customer.scans)
    going = scans.filter(status__in=(PentestScan.STATUS_PENDING, PentestScan.STATUS_UNKNOWN))
    for number in going.values_list("uuid", flat=True)[:MOST_NAMED]:
        said.append(f"scan {number} may still run: stop it, or collect its end")
    owed = scans.filter(stop_requested_at__isnull=False, stop_delivered_at__isnull=True)
    for number in owed.values_list("uuid", flat=True)[:MOST_NAMED]:
        said.append(f"a Stop is still owed to scan {number}: it has to reach the engine first")
    unread = scans.filter(ingest_began_at__isnull=False, ingested_at__isnull=True)
    for number in unread.values_list("uuid", flat=True)[:MOST_NAMED]:
        said.append(f"what scan {number} found is still being recorded: wait until it is")
    if DecisionDispatchDue._base_manager.filter(deployment_id__in=customer.systems).exists():
        said.append("a message a pause owes to a tracker is not sent yet: retry_blocking_dispatches sends it")
    unsure = DispatchAttempt._base_manager.filter(
        deployment_id__in=customer.systems,
        outcome__in=(DispatchAttempt.Outcome.SENDING, DispatchAttempt.Outcome.UNKNOWN), reconciled_at__isnull=True,
    )
    for number in unsure.values_list("pk", flat=True)[:MOST_NAMED]:
        said.append(f"whether dispatch attempt {number} reached its tracker is not known: reconcile_dispatch_attempt")
    return said


def rows_of(kind: Kind, customer: Customer) -> QuerySet:
    """The rows of ``kind`` that are the customer's, through the plain manager."""
    rows = model_of(kind)._base_manager.all()
    if kind.label == "pentest.Engagement":
        return rows.filter(pk__in=customer.engagements)
    if kind.label == "pentest.PentestScan":
        return rows.filter(pk__in=customer.scans)
    if kind.label == "assurance.Deployment":
        return rows.filter(pk__in=customer.systems)
    if not kind.reach:
        return rows.none()
    ways = [Q(**{f"{way}__in": customer.systems}) for way in kind.reach.split("|")]
    rows = rows.filter(reduce(or_, ways))
    return rows if len(ways) == 1 else rows.distinct()


def _text_columns(model) -> list[str]:
    from django.db import models

    kinds = (models.CharField, models.TextField, models.JSONField)
    fields = [field for field in model._meta.concrete_fields if isinstance(field, kinds)]
    return [field.name for field in fields if field.name != "password"]


def that_say(kind: Kind, names) -> int:
    """How many rows of a kept or untold table hold one of ``names`` in any text of theirs."""
    model = model_of(kind)
    columns = _text_columns(model)
    rows = model._base_manager.annotate(**{f"said_{name}": Cast(name, TextField()) for name in columns})
    found: set = set()
    for start in range(0, len(names), SEARCHED_AT_ONCE):
        some = names[start:start + SEARCHED_AT_ONCE]
        asked = [Q(**{f"said_{name}__icontains": word}) for name in columns for word in some]
        found |= set(rows.filter(reduce(or_, asked)).values_list("pk", flat=True))
    return len(found)


def counted(customer: Customer) -> list[dict]:
    """One line for each kind this service has: how many rows are the customer's, what a
    removal would do with them, and for a table that names nobody how many of its rows hold
    a name or a host of the customer."""
    lines = []
    for kind in CATALOGUE:
        if kind.does == SHARED or model_of(kind) is None:
            continue
        line = {"kind": kind.said, "table": kind.label, "does": kind.does}
        if kind.does in (REMOVE, PART) or kind.reach or kind.label == "pentest.Engagement":
            line["rows"] = rows_of(kind, customer).count()
        if kind.searched:
            line["say_a_name_or_host"] = that_say(kind, customer.names)
        if kind.does in (KEEP, UNTOLD, PART):
            line["why"] = kind.why
        lines.append(line)
    return lines


def engine_runs(customer: Customer) -> list[str]:
    """The run ids the engines keep this customer's scans and retests under."""
    from assurance.models import RetestCheck

    scans = PentestScan._base_manager.filter(pk__in=customer.scans, engine_run_id__isnull=False)
    retests = RetestCheck._base_manager.filter(finding__deployment_id__in=customer.systems)
    return sorted({each for rows in (scans, retests) for each in rows.values_list("engine_run_id", flat=True) if each})


def others_with_a_host_of(customer: Customer) -> list[int]:
    """Permissions that were not named and list a host of the customer's: for a person to
    look at. The same company may stand here under another name, and so may another one."""
    hosts: set[str] = set()
    for held in Engagement._base_manager.filter(pk__in=customer.engagements).values_list("scope_hosts", flat=True):
        hosts |= {str(each).lower() for each in held or ()}
    found = []
    for number, held in Engagement._base_manager.exclude(pk__in=customer.engagements).values_list("pk", "scope_hosts"):
        if hosts & {str(each).lower() for each in held or ()}:
            found.append(number)
    return sorted(found)
