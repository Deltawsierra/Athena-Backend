"""Whether a record may go to the outside system it is about to be sent to.

The rule is the core's (``mythos_core.data_policy``): a destination takes the classes of data
and the fields that somebody wrote down it may take, and what nobody has decided about is held.
What a customer wrote down is the newest :class:`~assurance.records.models.DestinationsEntry` of
their deployment (:mod:`assurance.records.destinations` writes and serves it). :func:`ask` is
put the question right before each sending, and its answer says which rule held it.

**What is asked about** (:data:`KINDS`): a finding that becomes a ticket, an issue or an event,
and the comment on one that is closed; a scan's report that is mailed; a closure document that
goes to the remediation dataset. A destination is named by its system and its host
(``jira:acme.example``, ``mail:acme.example``), so another address is another destination.

**With nothing written nothing changes**: everything goes as before, and the answer says that no
rule is written. Once one is written, a destination it does not name is held.

**What it does not cover.** A file a signed-in person downloads is taken by somebody who may
read it, and is not sent by this service. What goes to the product's own engine is not asked
about either: a Stop goes the same way.

**A stop never waits for this.** Only the sending is held: the pause, its record and its answer
are made before a ticket is, and nothing they run through asks here. The push a pause sets off
says so to :func:`ask` (``of_a_stop``): where the rule cannot be read it goes out as before, and
only what the customer wrote down holds it. Any other sending is held while the rule cannot be
read. Nothing here raises, and it looks at names of fields, never at a value.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import dataclass
from urllib.parse import urlsplit

from django.db import DatabaseError, connection, transaction
from mythos_core import data_policy

logger = logging.getLogger(__name__)

SCHEMA = "mythos.data-destinations/v1"
NOT_WRITTEN = "no rule on where data may go is written for this system, so none held it"
NOT_READ = "the rule on where data may go could not be read"
PERMITTED = "the rule on where data may go permits it"


@dataclass(frozen=True)
class Kind:
    """One kind of record that is sent out: its class of data, the names of its ``fields``,
    and the ones it cannot be sent without."""

    said: str
    data_class: str
    fields: tuple[str, ...]
    needed: tuple[str, ...]


FINDING, COMMENT, SCAN_REPORT, CLOSURE = "finding", "comment", "scan_report", "closure_document"
_REPORT = ("target", "scope", "findings", "evidence", "recommendations", "engine_answer")
_CLOSURE = ("document",)
KINDS: Mapping[str, Kind] = {
    FINDING: Kind(
        "a finding, as a ticket, an issue or an event", "confidential",
        ("uuid", "fingerprint", "finding_type", "title", "severity", "description", "business_impact", "recommendation",
         "control_mapping", "location", "deployment"),
        ("uuid", "severity")),
    COMMENT: Kind(
        "a comment on a ticket that is closed", "confidential", ("uuid", "title", "deployment"), ("uuid", "title", "deployment")),
    SCAN_REPORT: Kind("a scan's report, by e-mail", "confidential", _REPORT, _REPORT),
    CLOSURE: Kind("the document of a closed finding, for the remediation dataset", "confidential", _CLOSURE, _CLOSURE),
}


@dataclass(frozen=True)
class Answer:
    """Whether it ``goes``, the fields to take out first, and why, in words."""

    goes: bool
    said: str
    written: bool = True
    removed: frozenset[str] = frozenset()
    destination: str = ""
    version: int | None = None
    reasons: tuple[str, ...] = ()
    #: Whether what was written down could be read. Held because it could not is asked again.
    read: bool = True

    def as_dict(self) -> dict:
        return {
            "goes": self.goes, "written": self.written, "said": self.said, "destination": self.destination,
            "version": self.version, "reasons": list(self.reasons), "fields_taken_out": sorted(self.removed),
        }


def named(system: str, address: object) -> str:
    """The name of the destination ``system`` at ``address``, a link or an e-mail address: its
    host and nothing else of it, since a path may hold a secret and a mailbox a person."""
    text = address if isinstance(address, str) else ""
    try:
        host = text.rpartition("@")[2].strip() if "://" not in text else urlsplit(text).hostname
    except ValueError:
        host = None
    return f"{system}:{(host or 'not known').lower()}"


def digest(row) -> str:
    """``sha256:`` over what was written, whose word it is, which version and when."""
    from .closure_evidence import canonical_digest

    return canonical_digest({
        "schema": SCHEMA, "deployment": str(row.deployment.uuid), "version": row.version, "supersedes": row.supersedes,
        "why": row.why, "by": [row.by_ref, row.by_name], "at": row.at.isoformat(), "destinations": row.destinations})


def in_force(deployments) -> list:
    """The newest entry of each of ``deployments`` that has one."""
    from .records.models import DestinationsEntry

    newest: dict = {}
    rows = DestinationsEntry.objects.filter(deployment__in=deployments).select_related("deployment").order_by("version")
    for row in rows:
        newest[row.deployment_id] = row
    return list(newest.values())


def _decide(row, destination: str, kind: Kind) -> Answer:
    if digest(row) != row.content_digest:
        raise ValueError("the entry is not as it was recorded")
    rule = next((one for one in row.destinations if one["destination"] == destination), None)
    found = data_policy.decide_outbound({"data_class": kind.data_class, "fields": list(kind.fields)}, rule)
    lacking = sorted(set(found.removed) & set(kind.needed))
    held = found.answer == data_policy.HELD or bool(lacking)
    why = [data_policy.REASONS[reason] for reason in found.reasons]
    if found.unknown:
        why.append("not decided: " + ", ".join(found.unknown))
    if lacking:
        why.append(f"it cannot be sent without {', '.join(lacking)}, which the rule takes out")
    said = f"held by version {row.version} of the rule on where data may go, for {destination}: {'; '.join(why)}"
    return Answer(not held, said if held else PERMITTED, True, frozenset() if held else frozenset(found.removed),
                  destination, row.version, found.reasons)


def ask(deployments, destination: str, kind: str, *, of_a_stop: bool = False) -> Answer:
    """Whether a record of ``kind`` of these ``deployments`` may go to ``destination``. Of more
    than one rule each has to permit it. Never raises."""
    try:
        # A savepoint only inside a transaction. Outside one it would be a transaction of its
        # own, which takes the write lock a stop needs; a plain read waits for nothing.
        with transaction.atomic() if connection.in_atomic_block else nullcontext():
            answers = [_decide(row, destination, KINDS[kind]) for row in in_force(deployments)]
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        logger.exception("the rule on where data may go could not be read for %s", destination)
        said = f"{NOT_READ}, and what a stop sets off does not wait for it" if of_a_stop else f"held: {NOT_READ}"
        return Answer(of_a_stop, said, True, destination=destination, read=False)
    if not answers:
        return Answer(True, NOT_WRITTEN, False, destination=destination)
    held = next((one for one in answers if not one.goes), None)
    if held is not None:
        return held
    first = answers[0]
    return Answer(True, first.said, True, frozenset().union(*(one.removed for one in answers)), destination,
                  first.version, first.reasons)


def of_a_scan(scan) -> list[int]:
    """The deployments whose rule a scan's report is held to: those under its permission to
    test, and those of the person it was made for. A scan names no deployment itself."""
    from django.db.models import Q

    from .models import Deployment

    asked = Q(pk__in=())
    if scan.user_id is not None:
        asked |= Q(owner_id=scan.user_id)
    if scan.engagement_id is not None:
        asked |= Q(engagement_id=scan.engagement_id)
    return list(Deployment.objects.filter(asked).values_list("pk", flat=True))


def ask_for_a_report(scan, recipient: str) -> Answer:
    """Whether ``scan``'s report may be mailed to ``recipient``."""
    destination = named("mail", recipient)
    try:
        deployments = of_a_scan(scan)
    except DatabaseError:
        logger.exception("the systems a scan's report is of could not be read")
        return Answer(False, f"held: {NOT_READ}", True, destination=destination, read=False)
    return ask(deployments, destination, SCAN_REPORT)
