"""A supplier's sheet recorded, and read. :func:`record` is the only writer of
:class:`SupplierSheet`: it checks everything first, with no transaction open, and what is
left is one insert in a short transaction of its own. It locks no row.
"""

from __future__ import annotations

from django.db import IntegrityError, transaction
from django.db.models import OuterRef, Subquery
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import suppliers as su
from .fixed_lists import NAME
from .models import SupplierSheet
from .refusals import RecordRefused, only

#: The most sheets one answer to "who holds which field" is read from.
MAX_SHEETS = 200
_BODY = frozenset({"key", "supplier", "copies", "supersedes"})


def as_sheet(row: SupplierSheet, deployment) -> su.Sheet:
    return su.Sheet(deployment=str(deployment.uuid), key=row.key, supplier=row.supplier, version=row.version,
                    supersedes=row.supersedes, copies=row.copies, content_digest=row.content_digest)


def _heads(deployment):
    newest = SupplierSheet.objects.filter(deployment_id=deployment.pk, key=OuterRef("key")).order_by("-version")
    return SupplierSheet.objects.filter(deployment_id=deployment.pk, version=Subquery(newest.values("version")[:1]))


def record(deployment, body: object, *, by) -> SupplierSheet:
    """Record the next version of one supplier's sheet for ``deployment``."""
    body = only(body, _BODY, frozenset({"key", "supplier", "copies"}), "a supplier's sheet")
    key = body["key"]
    if not isinstance(key, str) or NAME.fullmatch(key) is None:
        raise RecordRefused("key_malformed", "a sheet's key is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    try:
        supplier, copies = su.line(body["supplier"], "the supplier", 120), su.copies_of(body["copies"])
    except su.SheetRefused as exc:
        raise RecordRefused("sheet_refused", str(exc)) from None
    if any(day > timezone.now().date().isoformat() for day in su.days(copies)):
        raise RecordRefused("day_not_come", "a sheet says what was read and tried, so none of its days is still to come")
    head = SupplierSheet.objects.filter(deployment_id=deployment.pk, key=key).order_by("-version").first()
    if head is None and not copies:
        raise RecordRefused("sheet_empty", "a supplier's first sheet names at least one copy it holds")
    if body.get("supersedes") != (None if head is None else head.content_digest):
        raise RecordRefused(
            "supersedes_not_head",
            "this supplier has no sheet yet, so its first supersedes none" if head is None
            else f"supersedes is the content_digest of the version in force, {head.version}",
        )
    if head is not None and (head.supplier, head.copies) == (supplier, copies):
        raise RecordRefused("nothing_changed", f"this is what version {head.version} already says")
    row = SupplierSheet(
        deployment=deployment, key=key, supplier=supplier, version=1 if head is None else head.version + 1,
        supersedes=None if head is None else head.content_digest, copies=copies, recorded_by_ref=person_ref(by.pk),
    )
    row.content_digest = su.digest(as_sheet(row, deployment))
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "another version of this sheet was recorded at the same moment: read it first") from None
    return row


def in_force(deployment, rows: list[SupplierSheet]) -> set[int]:
    """Which of ``rows`` are the version in force of their sheet."""
    return set(_heads(deployment).filter(pk__in=[row.pk for row in rows]).values_list("pk", flat=True))


def served(row: SupplierSheet, deployment, heads: set[int]) -> dict:
    return {
        "uuid": str(row.uuid), "key": row.key, "supplier": row.supplier, "version": row.version,
        "in_force": row.pk in heads, "supersedes": row.supersedes, "content_digest": row.content_digest,
        "recorded_at": row.recorded_at.isoformat(), "recorded_by": row.recorded_by_ref,
        "reading": su.read(as_sheet(row, deployment)),
    }


def page(deployment, *, key: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s sheets, every version, the newest first."""
    rows = SupplierSheet.objects.filter(deployment_id=deployment.pk)
    if key is not None:
        rows = rows.filter(key=key)
    total = rows.count()
    shown = list(rows.order_by("-id")[offset : offset + page_size])
    heads = in_force(deployment, shown)
    return {
        "deployment": str(deployment.uuid),
        "supplier_sheets": [served(row, deployment, heads) for row in shown],
        "supplier_sheet_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def fields(deployment) -> dict:
    """Which supplier holds which field, over the sheets in force. Where a sheet cannot be
    read, or there are more than are read here, the answer says it is not whole."""
    rows = list(_heads(deployment).order_by("key")[: MAX_SHEETS + 1])
    held, unread = su.holders(as_sheet(row, deployment) for row in rows[:MAX_SHEETS])
    truncated = len(rows) > MAX_SHEETS
    return {
        "deployment": str(deployment.uuid), "basis": su.BASIS, "fields": held,
        "sheets_read": min(len(rows), MAX_SHEETS) - len(unread), "sheets_unreadable": unread, "truncated": truncated,
        "whole": not unread and not truncated and bool(rows),
    }


def text(row: SupplierSheet, deployment) -> str:
    return su.text(as_sheet(row, deployment), in_force=row.pk in in_force(deployment, [row]),
                   recorded_on=row.recorded_at.date().isoformat())
