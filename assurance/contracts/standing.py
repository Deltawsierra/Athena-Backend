"""What the recorded contracts cover now, asked at the moment of use.

:func:`holds` answers for one box and one host, :func:`records` for the page. The core says what a record gives
(:func:`mythos_core.standing_authorization.boxes_in_force`); what a customer took back without a signature is
taken off beside it.

**The careful side, everywhere.** A record that no longer verifies covers nothing. Where records of two customers
name one host, both have to hold the box. A host taken back takes everything under it along. A table that cannot
be read raises, and whoever asks reads that as off.

No clock but the server's, and no write. No stop asks here.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime

from django.utils import timezone

from . import words
from .models import ContractRecord
from .register import NoKeys, verified

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Standing:
    """One record as it stands: its state, its boxes less what was taken back, and the hosts it names."""

    row: ContractRecord
    state: str
    boxes: dict[str, object]
    added: tuple[ContractRecord, ...]
    #: What was taken back of this record and not given back since.
    back: tuple[ContractRecord, ...]
    proof: str | None = None

    @property
    def in_force(self) -> bool:
        return self.state == words.IN_FORCE

    @property
    def hosts(self) -> list[str]:
        return [*self.row.document["hosts"], *(host for one in self.added for host in one.document["hosts"])]

    @property
    def ends(self) -> str:
        return self.row.document["term"]["not_after"]

    def names(self, host: str) -> bool:
        """Whether it names ``host``, in the form the engine dials it."""
        from mythos_core.testing_receipt import host_in_scope

        return bool(host) and host_in_scope(host, self.hosts)

    def lost(self, host: str) -> bool:
        """Whether ``host``, or a name above it, was taken back."""
        gone = [name.removeprefix("*.") for one in self.back for name in one.document["hosts"]]
        return any(host == name or host.endswith("." + name) for name in gone)


@dataclass(frozen=True)
class Answer:
    on: bool
    says: str


def _verdict(row: ContractRecord):
    try:
        return verified(row)
    except NoKeys:
        return None


def _stand(row: ContractRecord, of_customer: list[ContractRecord], epoch: int, at: datetime) -> Standing:
    from mythos_core import standing_authorization as core

    document = row.document
    given = {one["taking_back"] for one in document["given_back"]}
    back = tuple(one for one in of_customer if one.kind == ContractRecord.TAKEN_BACK and one.digest not in given)
    added = tuple(
        one for one in of_customer
        if one.kind == ContractRecord.ADDED and one.document["authorization"] == row.digest and _authentic(_verdict(one)))
    verdict = _verdict(row)
    signed = [_verdict(one) for one in back if one.envelope is not None]
    term = document["term"]
    if any(one.document["everything"] for one in back):
        state = words.TAKEN
    elif not _authentic(verdict) or verdict.digest != row.digest or not all(_authentic(one) for one in signed):
        state = words.UNREADABLE
    elif epoch > document["revocation_epoch"]:
        state = words.REPLACED
    elif at < datetime.fromisoformat(term["not_before"]):
        state = words.NOT_YET
    elif at >= datetime.fromisoformat(term["not_after"]):
        state = words.OVER
    else:
        state = words.IN_FORCE
    boxes: dict[str, object] = {box: False for box in words.BOXES}
    if state == words.IN_FORCE:
        gone = {box for one in back for box in one.document["boxes"]}
        held = core.boxes_in_force(verdict, taken_back=signed, at=at, authorization_epoch=epoch)
        boxes = {box: False if box in gone else held[box] for box in words.BOXES}
    return Standing(row, state, boxes, added, back, verdict.proof if _authentic(verdict) else None)


def _authentic(verdict) -> bool:
    return verdict is not None and verdict.authentic


def records(
    *, host: str | None = None, at: datetime | None = None, recorded_before: datetime | None = None
) -> list[Standing]:
    """Every record of what was agreed, or those that name ``host``, the newest first; with ``recorded_before``, by
    what was on record then. Raises where the table cannot be read."""
    from mythos_core.testing_receipt import host_in_scope

    at, by_customer = at or timezone.now(), {}
    rows = ContractRecord.objects.order_by("-id")
    for row in rows if recorded_before is None else rows.filter(recorded_at__lt=recorded_before):
        by_customer.setdefault(row.customer, []).append(row)
    out = []
    for rows in by_customer.values():
        agreed = [row for row in rows if row.kind == ContractRecord.AGREED]
        epoch = max((row.document["revocation_epoch"] for row in agreed), default=0)
        if host is not None and not host_in_scope(host, [
            name for row in rows if row.kind != ContractRecord.TAKEN_BACK for name in row.document["hosts"]
        ]):
            continue
        stands = [_stand(row, rows, epoch, at) for row in agreed]
        out += [one for one in stands if host is None or one.names(host)]
    return sorted(out, key=lambda one: -one.row.pk)


def holds(box: str, host: str | None) -> Answer:
    """Whether the recorded contract that covers ``host`` holds ``box`` now, and what it says of it."""
    title = words.BOXES[box]
    if not host:
        return Answer(False, "No system is named, so no contract covers it")
    named = [one for one in records(host=host) if one.state != words.REPLACED]
    if not named:
        return Answer(False, "No recorded contract names this system")
    standing: dict[str, list[Standing]] = {}
    for one in named:
        standing.setdefault(one.row.customer, []).append(one)
    # A record that has ended does not speak against one that stands, of the same customer or of another.
    live = {who: ones for who, ones in standing.items() if any(one.state not in (words.OVER, words.NOT_YET) for one in ones)}
    if not live:
        return Answer(False, f"The contract of {named[0].row.customer}: {words.STATES[named[0].state].lower()}")
    for who, ones in live.items():
        if any(one.in_force and not one.lost(host) and words.is_given(one.boxes[box]) for one in ones):
            continue
        one = next((each for each in ones if each.in_force), ones[0])
        if not one.in_force:
            return Answer(False, f"The contract of {who}: {words.STATES[one.state].lower()}")
        if one.lost(host):
            return Answer(False, f"{who} took this system back")
        if any(box in back.document["boxes"] for back in one.back):
            return Answer(False, f"{who} took this back: {title.lower()}")
        return Answer(False, f"The contract of {who} does not allow it")
    return Answer(True, f"The contract of {' and of '.join(live)} allows it")


def counted(box: str) -> tuple[int, int]:
    """How many customers have a contract in force, and for how many of them it holds ``box`` now."""
    standing = [one for one in records() if one.in_force]
    return (
        len({one.row.customer for one in standing}),
        len({one.row.customer for one in standing if words.is_given(one.boxes[box])}),
    )


def of_engagement(engagement, standing: list[Standing]) -> dict:
    """What the recorded contracts (``standing``: those in force) say of an engagement's hosts. It lets nothing through and holds nothing back: the
    engagement's own scope, window and status are asked as before."""
    from mythos_core.authority.context import normalise_host

    hosts = engagement.scope_hosts if isinstance(engagement.scope_hosts, list) else []
    missing, customers, until = [], [], None
    for entry in hosts:
        try:
            host = normalise_host(str(entry).strip().removeprefix("*."))
        except ValueError:
            host = ""
        cover = [one for one in standing if one.names(host) and not one.lost(host)]
        if not cover:
            missing.append(str(entry))
            continue
        ends = max(one.ends for one in cover)
        until = ends if until is None else min(until, ends)
        customers += [one.row.customer for one in cover if one.row.customer not in customers]
    named, whose = len(hosts) - len(missing), " and of ".join(customers)
    if not named:
        says = "No recorded contract names a host of this engagement. The engagement holds by itself, as before."
    elif missing:
        says = f"The contract of {whose} names {named} of its {len(hosts)} hosts."
    else:
        says = f"The contract of {whose} covers {'its host' if len(hosts) == 1 else f'all {len(hosts)} of its hosts'}."
    return {"covered": bool(hosts) and not missing, "named": named, "of": len(hosts), "not_named": missing,
            "customers": customers, "until": until, "says": says}
