"""A table of copies recorded, and how much of the copies it covers.

:func:`record` is the only writer of :class:`CopyTable`. The table is what a tool wrote after
it searched the copies somebody collected (:mod:`assurance.records.copy_cells`), posted by an
administrator and signed by nobody, so it reads ``reported``. It is evidence an answer to a
list may name. It makes no finding, and the release decision does not read it: the search has
not been measured against cases with a known answer.

COVERAGE BY COPY (:func:`coverage`) is read from the newest table: which of the copies listed
were read, and which of those hold more than a rule gives. Always both counts. The list of
copies is whoever wrote the plan's word, so a copy an earlier table named and the newest does
not is said by name, and coverage is then not complete.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone
from mythos_core.status import REPORTED

from assurance.incident_scope import person_ref

from . import copy_cells as cc
from .models import CopyTable
from .refusals import RecordRefused

SCHEMA = "mythos.copy-table/v1"
RESTS_ON = "written by a tool that searched the copies collected, posted by an administrator, and signed by nobody"
UNREADABLE = "this table cannot be read: it is not as it was recorded"
NOT_IN_THE_DECISION = "The release decision does not read this."
#: How many tables before the newest one are looked at for a copy that is no longer listed.
MAX_EARLIER = 50


def digest(row: CopyTable) -> str:
    """``sha256:`` over the canonical JSON of the table, and of the deployment it is of."""
    said = {"schema": SCHEMA, "deployment": str(row.deployment.uuid), "table": row.table}
    canonical = json.dumps(said, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def as_recorded(row: CopyTable) -> bool:
    """Whether ``row`` is what was recorded: its table by its digest, its columns by its table."""
    table = row.table
    return digest(row) == row.content_digest and (table["build"], table["collected_on"]) == (
        row.build, row.collected_on.isoformat())


def _redacted(table: dict) -> dict:
    """``table`` with a credential in any of its texts taken out, as out of the audit trail.
    Each text is looked at once, however many cells say it, and a table that held none is
    handed back as it is: a stop in the same process shares its time with this."""
    # Loaded here: nothing a stop loads reads this module.
    from audit.middleware import redact

    texts: dict[str, str] = {}

    def gather(value: object, name: str = "") -> None:
        if isinstance(value, dict):
            for key, one in value.items():
                gather(one, key)
        elif isinstance(value, list):
            for one in value:
                gather(one, name)
        elif isinstance(value, str) and name not in ("sha256", "plan_sha256"):
            texts[value] = value

    def swapped(value: object, name: str = "") -> object:
        if isinstance(value, dict):
            return {key: swapped(one, key) for key, one in value.items()}
        if isinstance(value, list):
            return [swapped(one, name) for one in value]
        return texts.get(value, value) if isinstance(value, str) else value

    gather(table)
    texts = {text: redact(text) for text in texts}
    return table if all(text == kept for text, kept in texts.items()) else swapped(table)


def record(deployment, body: object, *, by) -> CopyTable:
    """Record the table ``body`` for ``deployment``."""
    try:
        table = _redacted(cc.read(body))
        if table is not body:
            # Read again as it is kept: two names that held a credential may be one now.
            table = cc.read(table)
    except cc.NotATable as refused:
        raise RecordRefused("table_refused", str(refused)) from None
    collected_on = date.fromisoformat(table["collected_on"])
    if collected_on > timezone.now().date() + timedelta(days=1):
        raise RecordRefused("table_refused", "the copies were collected on a day that has not come")
    row = CopyTable(
        deployment=deployment, build=table["build"], collected_on=collected_on, table=table,
        recorded_by_ref=person_ref(by.pk))
    row.content_digest = digest(row)
    if CopyTable.objects.filter(deployment_id=deployment.pk, content_digest=row.content_digest).exists():
        raise RecordRefused("already_recorded", "this table is recorded already")
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "this table was recorded at the same moment") from None
    return row


# ---------------------------------------------------------------------- reading


def head(row: CopyTable) -> dict:
    """``row`` without its cells."""
    whole = as_recorded(row)
    return {
        "uuid": str(row.uuid), "readable": whole,
        "build": row.build if whole else None, "collected_on": row.collected_on if whole else None,
        "counts": cc.counts(row.table) if whole else None,
        "basis": REPORTED if whole else None, "rests_on": RESTS_ON if whole else UNREADABLE,
        "content_digest": row.content_digest, "recorded_at": row.recorded_at, "recorded_by": row.recorded_by_ref,
    }


def served(row: CopyTable) -> dict:
    """``row`` with its table, or with none where it is not as it was recorded."""
    said = head(row)
    return {**said, "table": row.table if said["readable"] else None}


def page(deployment, *, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s tables, the last recorded first, without their cells."""
    rows = CopyTable.objects.filter(deployment_id=deployment.pk).select_related("deployment")
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "copy_tables": [head(row) for row in shown],
        "copy_table_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


_COUNTED = ("fields", "fields_seen_planted", "copies_listed", "copies_read", "copies_that_broke_a_rule")


def coverage(deployment) -> dict:
    """Which copies were read, and which hold more than a rule gives, by the newest table."""
    rows = list(
        CopyTable.objects.filter(deployment_id=deployment.pk).select_related("deployment")
        .order_by("-collected_on", "-id")[: 1 + MAX_EARLIER])
    nothing = {
        "reported": bool(rows), "complete": None, "table": None, **dict.fromkeys(_COUNTED), "copies": [],
        "fields_not_known": [], "no_longer_listed": [], "files_of_no_copy": [], "not_looked_for": [],
        "in_the_decision": False,
    }
    if not rows:
        return {**nothing, "summary": f"No table of copies is recorded. {NOT_IN_THE_DECISION}"}
    newest, earlier = rows[0], rows[1:]
    if not as_recorded(newest):
        # The one before it is not read in its place: that would hide that this one is unreadable.
        return {**nothing, "complete": False, "table": head(newest), "summary": f"The newest table: {UNREADABLE}. {NOT_IN_THE_DECISION}"}
    table, counted = newest.table, cc.counts(newest.table)
    listed = [copy["copy"] for copy in table["copies"]]
    dropped = sorted({
        copy["copy"] for row in earlier if as_recorded(row) for copy in row.table["copies"]} - set(listed))
    copies = []
    for at, copy in enumerate(table["copies"]):
        cells = [(row["field"], row["copies"][at]) for row in table["fields"]]
        copies.append({
            "copy": copy["copy"], "reader": copy["reader"], "read": copy["read"],
            "why_not_read": [f"{one['file']}: {one['why']}" for one in copy["files"] if "why" in one],
            "holds_more_of": [field for field, cell in cells if cell["reads"] == cc.MORE],
            "not_judged_for": [field for field, cell in cells if cell["reads"] in cc.NOT_JUDGED],
        })
    complete = not (
        dropped or table["named_by_no_copy"]
        or any(not copy["read"] or copy["not_judged_for"] for copy in copies))
    broke = counted["copies_that_broke_a_rule"]
    summary = (
        f"{counted['copies_read']} of {counted['copies_listed']} copies listed were read whole. "
        f"{broke} {'holds' if broke == 1 else 'hold'} more than a rule gives. "
        + (f"{len(dropped)} named by an earlier table {'is' if len(dropped) == 1 else 'are'} not listed now. " if dropped else "")
        + NOT_IN_THE_DECISION
    )
    return {
        **nothing, "complete": complete, "table": head(newest), **{name: counted[name] for name in _COUNTED},
        "copies": copies,
        "fields_not_known": [row["field"] for row in table["fields"] if row["reads"] == cc.NOT_KNOWN],
        "no_longer_listed": dropped, "files_of_no_copy": table["named_by_no_copy"],
        "not_looked_for": table["not_looked_for"], "summary": summary,
    }
