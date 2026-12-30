"""Whether a scan may do a thing, asked at the moment it would do it.

:func:`ask` reads what is stored and answers by :func:`~assurance.scan_permissions.rule.decide`. It is
put before a launch goes out, before a report is emailed and before a ticket is opened, each time and
again for whatever waited in between.

**A scan that runs is never widened.** A default or a system's setting turned on while a scan ran does
not count for that scan, then or later; one turned off counts at once, and stays (:func:`_counts`).

**What cannot be read is off.** Nothing here raises. A start is then refused, an email and a ticket are
held, and the answer says that nothing could be read. No stop asks here.
"""

from __future__ import annotations

import logging
import re
from contextlib import nullcontext
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError
from django.db import DatabaseError, connection, transaction
from django.db.models import Q
from django.utils import timezone
from mythos_core.authority.context import normalise_host

from . import rule
from .models import (
    INSTALLATION,
    ScanPermissionDefault,
    ScanPermissionSetting,
    ScanPermissionUse,
)
from .rule import Default

if TYPE_CHECKING:
    from mythos_core.scan_permissions import Decision

logger = logging.getLogger(__name__)
_UNREAD = (DatabaseError, ValidationError, LookupError, TypeError, ValueError, AttributeError)


def reading():
    """A savepoint only inside a transaction. Outside one it would be a transaction of its own, which
    takes the write lock a stop needs; a plain read waits for nothing."""
    return transaction.atomic() if connection.in_atomic_block else nullcontext()


def runs(scan) -> bool:
    return scan.status in (scan.STATUS_PENDING, scan.STATUS_UNKNOWN)


def _counts(rows, scan):
    """``rows`` less those that turned something on while ``scan`` ran."""
    if scan is None or scan.created_at is None:
        return rows
    ended = None if runs(scan) else scan.ingest_began_at or scan.collected_at or scan.created_at
    # On, or back to normal from an off: either may allow more than before.
    more = Q(on=True) if rows.model is ScanPermissionDefault else Q(on=True) | Q(on__isnull=True, was_on=False)
    widened = more & Q(changed_at__gt=scan.created_at)
    if ended is not None:
        widened &= Q(changed_at__lte=ended)
    return rows.exclude(widened)


def default_of(permission: str, scan=None) -> Default:
    rows = ScanPermissionDefault.objects.filter(scope=INSTALLATION, permission=permission)
    row = _counts(rows, scan).order_by("-version").first()
    if row is None:
        return rule.shipped(permission)
    who = row.who_may if row.who_may in rule.WHO_MAY else rule.ADMINS
    return Default(row.on, row.locked, who, row.version)


def newest_setting(subject: str, ref, permission: str, scan=None):
    rows = ScanPermissionSetting.objects.filter(subject=subject, subject_ref=ref, permission=permission)
    return _counts(rows, scan).order_by("-version").first()


def own_of(scan, permission: str) -> bool | None:
    """The scan's own setting. An address typed for a scan that began before there were permissions was
    its yes to the email, and still is."""
    row = newest_setting(ScanPermissionSetting.SCAN, scan.uuid, permission)
    if row is not None:
        return row.on
    if permission == rule.EMAIL and scan.recipient_email and not began_under_permissions(scan):
        return True
    return None


def system_of(deployment, permission: str, scan=None) -> bool | None:
    """The system's own setting of automatic tickets: the switch the system always had, on or off, so that
    nothing moved on the day of the update. Off there is off, whatever else can be read: switching it off is
    a stop and writes that one column. The rows beside it say who, when and why, and whether it was turned on
    while ``scan`` ran."""
    from assurance.models import DispatchPolicy

    if permission != rule.TICKETS:
        return None
    switch = DispatchPolicy.objects.filter(deployment=deployment).values_list("enabled", "follows_default").first()
    if switch is None:
        return None
    enabled, follows_default = switch
    if not enabled and not follows_default:
        return False
    stands = None if follows_default else True
    if scan is None:
        return stands
    subject = ScanPermissionSetting.SYSTEM
    newest = newest_setting(subject, deployment.uuid, permission)
    counted = newest_setting(subject, deployment.uuid, permission, scan)
    if newest == counted:
        return stands
    if counted is not None:
        return counted.on
    # Every change of it was made while this scan ran: what held before the first.
    first = ScanPermissionSetting.objects.filter(subject=subject, subject_ref=deployment.uuid, permission=permission)
    return first.order_by("version").first().was_on


def customer_of(customer, permission: str) -> bool | None:
    """The setting a customer has of its own, by the uuid the console knows the customer by."""
    row = newest_setting(ScanPermissionSetting.CUSTOMER, customer, permission)
    return None if row is None else row.on


def normal_of(scan, permission: str, default: Default) -> bool:
    """What holds for ``scan`` where it has no setting of its own: the default, and for tickets also a
    system it is of that has them on."""
    from assurance.models import Deployment
    from assurance.where_data_goes import of_a_scan

    if default.locked or default.on or permission != rule.TICKETS:
        return default.on
    systems = Deployment.objects.filter(pk__in=of_a_scan(scan)).only("pk", "uuid")
    return any(system_of(one, permission, scan) for one in systems)


def contract(permission: str, host: str | None):
    """What the recorded contracts say of it for ``host``, None where it needs none. Raises where they cannot be read."""
    if not rule.PERMISSIONS[permission].needs_contract:
        return None
    from assurance.contracts import standing

    return standing.holds(permission, host)


def covered(permission: str, host: str | None) -> bool | None:
    """The order's level of the rule: None where the permission needs no contract."""
    said = contract(permission, host)
    return None if said is None else said.on


def host_of(scan) -> str | None:
    """The host of ``scan`` as the engine dials it."""
    return None if scan is None else normalise_host(urlsplit(scan.target_url).hostname or "")


def stopped(scan) -> bool:
    return scan.status == scan.STATUS_STOPPED or (runs(scan) and scan.stop_requested_at is not None)


def read(
    permission: str, *, scan=None, deployment=None, customer=None, installation: bool | None = None, own=None, host=None
) -> Decision:
    """:func:`ask`, and what cannot be read raises. ``own`` is a yes or no given for this one use alone; ``host`` is
    the system it is for, the scan's own where none is named.

    A retest is asked at its own start, by the default as it is then and the setting of the scan it goes back
    to. A signed set is made without asking after a stop: a stop goes out by itself and waits for no set."""
    of = None if permission == rule.RETEST else scan
    mine = own_of(scan, permission) if own is None and scan is not None else own
    return rule.decide(
        default_of(permission, of),
        stopped=of is not None and permission not in rule.SHIPS and stopped(of),
        installation=installation,
        order=covered(permission, host or host_of(scan)) if rule.PERMISSIONS[permission].needs_contract else None,
        scan=mine,
        system=None if deployment is None else system_of(deployment, permission, scan),
        customer=None if customer is None else customer_of(customer, permission),
    )


def ask(
    permission: str, *, scan=None, deployment=None, customer=None, installation: bool | None = None
) -> Decision:
    """Whether ``scan`` may do it now, or whether it may be done for ``customer``. Never raises."""
    try:
        with reading():
            return read(permission, scan=scan, deployment=deployment, customer=customer, installation=installation)
    except _UNREAD:
        logger.exception("the permission %s could not be read", permission)
        return rule.decide(None)


def began_under_permissions(scan) -> bool:
    return ScanPermissionUse.objects.filter(scan_ref=scan.uuid, permission__in=rule.STARTS).exists()


def kinds_of(scan) -> tuple[str, ...]:
    """The kind of start ``scan`` was. Both, for a scan from before that was kept."""
    kinds = tuple(
        ScanPermissionUse.objects.filter(scan_ref=scan.uuid, permission__in=rule.STARTS)
        .values_list("permission", flat=True)
        .distinct()
        .order_by()
    )
    return kinds or rule.STARTS


def ask_to_launch(scan) -> tuple[str, Decision]:
    """Asked right before a launch goes out, the first or one sent again: the kind and its answer, the
    first that is off where the kind is not known."""
    try:
        with reading():
            kinds = kinds_of(scan)
    except _UNREAD:
        logger.exception("the kind of scan %s could not be read", scan.uuid)
        return rule.STARTS[0], rule.decide(None)
    answers = [(kind, ask(kind, scan=scan)) for kind in kinds]
    return next((one for one in answers if not one[1].on), answers[0])


def note(scan, permission: str, answer: Decision) -> None:
    """Keep what ``scan`` was answered, where that differs from what is kept already. A report says
    from it what was not done. Never raises: what cannot be written changes no answer."""
    try:
        with reading():
            last = (
                ScanPermissionUse.objects.filter(scan_ref=scan.uuid, permission=permission)
                .order_by("-pk")
                .values_list("on", "level")
                .first()
            )
            if last != (answer.on, answer.level):
                ScanPermissionUse.objects.create(
                    scan_ref=scan.uuid, permission=permission, on=answer.on, level=answer.level, asked_at=timezone.now()
                )
    except _UNREAD:
        logger.exception("what the permission %s answered scan %s could not be kept", permission, scan.uuid)


def ask_to_email(scan) -> Decision:
    """Whether the report of ``scan`` may be emailed now; kept on the scan."""
    answer = ask(rule.EMAIL, scan=scan)
    note(scan, rule.EMAIL, answer)
    return answer


def ask_for_a_ticket(finding, *, asked_for: bool = True) -> Decision:
    """Whether a ticket may be opened for ``finding`` without a person sending it. ``asked_for`` is
    false where nobody ever set tickets up for the system: then an off is no news for a report."""
    answer = ask(rule.TICKETS, scan=finding.scan, deployment=finding.deployment)
    if finding.scan is not None and (asked_for or answer.level != rule.DEFAULT) and answer.level != rule.STOP:
        note(finding.scan, rule.TICKETS, answer)
    return answer


NOT_DONE = "Not done, because a permission was off:"
NOT_KNOWN = "Whether something was left out because of a permission could not be read."


def not_done(scan) -> list[dict]:
    """What ``scan`` did not do because of a permission, as it stands now, the oldest first."""
    newest: dict[str, ScanPermissionUse] = {}
    for row in ScanPermissionUse.objects.filter(scan_ref=scan.uuid).order_by("pk"):
        newest[row.permission] = row
    return [
        {
            "permission": row.permission,
            "said": rule.PERMISSIONS[row.permission].not_done,
            "why": rule.said(rule.Decision(False, row.level)),
            "at": row.asked_at,
        }
        for row in newest.values()
        if not row.on and row.permission in rule.PERMISSIONS and row.level in rule.SAYS
    ]


#: What an entry of the engine's ``not_tested`` names that is no check of its own name.
_NOT_TESTED = {
    "bruteforce": rule.PERMISSIONS[rule.WRONG_PASSWORDS].not_done, rule.SIGN_IN: rule.PERMISSIONS[rule.SIGN_IN].not_done,
}
#: The same where it was turned off while the scan ran: some of it may have been tested before.
_NOT_TO_THE_END = {
    "bruteforce": "Wrong passwords were not tried to the end.",
    rule.SIGN_IN: "What is behind the sign-in was not tested to the end.",
}
_A_CHECK = re.compile(r"[a-z][a-z0-9_]{0,63}")


def not_tested(scan) -> list[dict]:
    """What the engine says ``scan`` did not test because a permission was off. ``asked`` where the scan was
    set to do it and was kept from it: such a scan is not whole and has no verdict."""
    said = scan.engine_response.get("not_tested") if isinstance(scan.engine_response, dict) else None
    out = []
    for one in said if isinstance(said, list) else []:
        check, permission = (one.get("check"), one.get("permission")) if isinstance(one, dict) else (None, None)
        if permission not in rule.SHIPS or not isinstance(check, str) or not _A_CHECK.fullmatch(check):
            continue
        asked = one.get("asked") is not False
        words, other = (_NOT_TO_THE_END, "did not finish") if asked else (_NOT_TESTED, "did not run")
        out.append(
            {
                "check": check,
                "permission": permission,
                "title": rule.PERMISSIONS[permission].title,
                "said": words.get(check, f"The check {check} {other}."),
                "asked": asked,
                "at": one["at"] if isinstance(one.get("at"), str) else None,
            }
        )
    return out


NOT_TESTED = "Not tested, because a permission was off:"


def lines_of_scan(scan) -> list[str]:
    """The lines of a scan's report on what was not done and not tested; none for one that is on no record.
    Never raises."""
    if getattr(scan, "pk", None) is None:
        return []
    try:
        with reading():
            held = not_done(scan)
    except _UNREAD:
        logger.exception("what scan %s did not do could not be read", scan.uuid)
        return [NOT_KNOWN]
    kept_from = [
        f"{one['said']} {one['title']} was {'turned off while the scan ran' if one['asked'] else 'off'}."
        for one in not_tested(scan)
    ]
    return [
        *([NOT_DONE, *(f"{one['said']} {one['why']}." for one in held)] if held else []),
        *([NOT_TESTED, *kept_from] if kept_from else []),
    ]
