"""A device's sheet and its reports recorded, and read. :func:`record` and :func:`report` are
the only writers of :class:`DeviceSheet` and :class:`DeviceReport`: each checks everything
first, with no transaction open, and what is left is one insert in a short transaction of
its own. Neither locks a row, and neither asks a device anything.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from django.db import IntegrityError, transaction
from django.db.models import OuterRef, Subquery
from django.utils import timezone

from assurance.incident_scope import person_ref

from . import devices as dv
from .fixed_lists import NAME
from .models import DeviceReport, DeviceSheet
from .refusals import RecordRefused, only
from .suppliers import SheetRefused

#: The most reports of one device its answers are read from, the latest first.
MAX_REPORTS = 200
#: How far a reporter's clock may run ahead of this one.
AHEAD = timedelta(minutes=5)

_SHEET = frozenset({"key", "supersedes", "name", "place", "settings", "owner", "review_by", "fresh_days"})
_SHEET_NEEDS = frozenset({"key", "name", "settings", "owner", "review_by"})


def as_sheet(row: DeviceSheet, deployment) -> dv.Sheet:
    return dv.Sheet(deployment=str(deployment.uuid), key=row.key, version=row.version, supersedes=row.supersedes,
                    said=row.said, content_digest=row.content_digest)


def as_report(row: DeviceReport, deployment) -> dv.Report:
    return dv.Report(deployment=str(deployment.uuid), device=row.device, kind=row.kind, at=row.at, said=row.said,
                     content_digest=row.content_digest)


def head(deployment, key: str) -> DeviceSheet | None:
    """The version of the device's sheet in force."""
    return DeviceSheet.objects.filter(deployment_id=deployment.pk, key=key).order_by("-version").first()


def record(deployment, body: object, *, by) -> DeviceSheet:
    """Record the next version of one device's sheet for ``deployment``."""
    body = only(body, _SHEET, _SHEET_NEEDS, "a device's sheet")
    key = body["key"]
    if not isinstance(key, str) or NAME.fullmatch(key) is None:
        raise RecordRefused("key_malformed", "a device's key is 1 to 64 of a-z, 0-9, dot, dash and underscore")
    try:
        said = dv.sheet_of({name: value for name, value in body.items() if name not in ("key", "supersedes")})
    except SheetRefused as exc:
        raise RecordRefused("sheet_refused", str(exc)) from None
    now_in_force = head(deployment, key)
    if body.get("supersedes") != (None if now_in_force is None else now_in_force.content_digest):
        raise RecordRefused(
            "supersedes_not_head",
            "this device has no sheet yet, so its first supersedes none" if now_in_force is None
            else f"supersedes is the content_digest of the version in force, {now_in_force.version}",
        )
    if now_in_force is not None and now_in_force.said == said:
        raise RecordRefused("nothing_changed", f"this is what version {now_in_force.version} already says")
    row = DeviceSheet(
        deployment=deployment, key=key, version=1 if now_in_force is None else now_in_force.version + 1,
        supersedes=None if now_in_force is None else now_in_force.content_digest, said=said,
        recorded_by_ref=person_ref(by.pk),
    )
    row.content_digest = dv.sheet_digest(as_sheet(row, deployment))
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise RecordRefused("raced", "another version of this sheet was recorded at the same moment: read it first") from None
    return row


def _at(value: object) -> datetime:
    try:
        at = datetime.fromisoformat(value) if type(value) is str else None
    except ValueError:
        at = None
    if at is None or at.tzinfo is None:
        raise RecordRefused("at_malformed", "at is when it was read, with its offset, as 2026-12-25T14:30:00+01:00")
    if at > timezone.now() + AHEAD:
        raise RecordRefused("at_not_come", "at is when it was read, so it is not still to come")
    return at.astimezone(UTC)


def report(deployment, sheet: DeviceSheet, body: object, *, by) -> DeviceReport:
    """Record what somebody read at the device of ``sheet``, or a test of its alarm."""
    body = only(body, frozenset({"kind", "at", "said"}), frozenset({"kind", "at", "said"}), "a report")
    at = _at(body["at"])
    try:
        said = dv.report_of(body["kind"], body["said"], {one["id"]: one for one in sheet.said["settings"]})
    except SheetRefused as exc:
        raise RecordRefused("report_refused", str(exc)) from None
    row = DeviceReport(deployment=deployment, device=sheet.key, kind=body["kind"], at=at, said=said,
                       recorded_by_ref=person_ref(by.pk))
    row.content_digest = dv.report_digest(as_report(row, deployment))
    with transaction.atomic():
        row.save()
    return row


def _reports(deployment, key: str):
    return DeviceReport.objects.filter(deployment_id=deployment.pk, device=key).order_by("-at", "-id")


def served(row: DeviceSheet, deployment) -> dict:
    """A device by the sheet in force, with its four answers as they read now."""
    reports = list(_reports(deployment, row.key)[: MAX_REPORTS + 1])
    return {
        "uuid": str(row.uuid), "key": row.key, "name": row.said.get("name"), "place": row.said.get("place"),
        "version": row.version, "supersedes": row.supersedes, "content_digest": row.content_digest,
        "fresh_days": row.said.get("fresh_days"), "recorded_at": row.recorded_at.isoformat(),
        "recorded_by": row.recorded_by_ref,
        "reading": dv.read(as_sheet(row, deployment), [as_report(one, deployment) for one in reports[:MAX_REPORTS]],
                           now=timezone.now(), more=len(reports) > MAX_REPORTS),
    }


def page(deployment, *, key: str | None, offset: int, page_size: int) -> dict:
    """One page of ``deployment``'s devices, by key, each by the sheet in force."""
    newest = DeviceSheet.objects.filter(deployment_id=deployment.pk, key=OuterRef("key")).order_by("-version")
    rows = DeviceSheet.objects.filter(deployment_id=deployment.pk, version=Subquery(newest.values("version")[:1]))
    if key is not None:
        rows = rows.filter(key=key)
    total = rows.count()
    shown = list(rows.order_by("key")[offset : offset + page_size])
    return {
        "deployment": str(deployment.uuid), "basis": dv.BASIS, "devices": [served(row, deployment) for row in shown],
        "device_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }


def _said(row: DeviceReport, secret: set[str]) -> dict:
    """What a report says, without what was read of a setting that has been marked secret since."""
    if row.kind != dv.READING or not row.said.get("values"):
        return row.said
    hidden = set(row.said.get("hidden", ()))
    return {**row.said, "values": {
        name: None if name in secret and name not in hidden else value for name, value in row.said["values"].items()}}


def _secret(deployment, key: str) -> set[str]:
    """The settings of device ``key`` that are secret by the last sheet that names them. A
    later sheet that no longer names one says nothing about it, so it stays secret."""
    marked: dict[str, bool] = {}
    for said in DeviceSheet.objects.filter(
            deployment_id=deployment.pk, key=key).order_by("version").values_list("said", flat=True):
        marked.update((one["id"], bool(one["secret"])) for one in said.get("settings", ()))
    return {name for name, secret in marked.items() if secret}


def said_taken_out(row: DeviceSheet | DeviceReport) -> dict:
    """What ``row`` says, as the customer's evidence has it: what was read of a setting that
    its sheets mark secret is left out as :func:`reports_page` leaves it out, and so
    is what an older version of the sheet said it should be."""
    secret = _secret(row.deployment, row.key if isinstance(row, DeviceSheet) else row.device)
    if isinstance(row, DeviceReport):
        return _said(row, secret)
    if not row.said.get("settings"):
        return row.said
    return {**row.said, "settings": [
        {**one, "should_be": None} if one["id"] in secret else one for one in row.said["settings"]]}


def reports_page(deployment, sheet: DeviceSheet, *, offset: int, page_size: int) -> dict:
    """What was handed in of one device, the latest read first."""
    rows = _reports(deployment, sheet.key)
    total = rows.count()
    shown = list(rows[offset : offset + page_size])
    secret = _secret(deployment, sheet.key)
    return {
        "deployment": str(deployment.uuid), "device": sheet.key, "basis": dv.BASIS,
        "reports": [
            {
                "uuid": str(row.uuid), "kind": row.kind, "at": row.at.isoformat(), "said": _said(row, secret),
                "recorded_at": row.recorded_at.isoformat(), "recorded_by": row.recorded_by_ref,
            }
            for row in shown
        ],
        "report_count": total, "returned": len(shown), "truncated": offset + len(shown) < total,
        "page_size": page_size, "offset": offset,
    }
