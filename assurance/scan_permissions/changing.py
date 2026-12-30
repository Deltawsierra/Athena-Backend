"""Who may change what a scan may do, and the one insert that does it.

- A default, a lock, and who may turn a permission on for one scan: an administrator.
- Off in a scan: whoever may start or stop scans, at once and with no reason.
- On in a scan, where that is more than the default gives: an administrator, or whoever may start scans
  where an administrator opened it; never under a lock, and never in a scan that runs.
- A system's own setting of automatic tickets: an administrator, as before.
- A customer's own setting of what the assistant may read: off, whoever may start or stop scans; on, as in
  a scan.

Turning on and unlocking need a reason. A change names the version it was made on (``version``); where
another was written meanwhile it is refused as ``changed_meanwhile`` and nothing is stored. An off that
names no version is taken whatever stands. Each change is one new row; no row is touched.
"""

from __future__ import annotations

import logging

from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Exists, OuterRef

from assurance.incident_scope import person_ref
from assurance.records.repair_plans import _text as text_of

from safety.limit import waiting_at_most

from . import rule
from .asking import customer_of, default_of, newest_setting, normal_of, own_of, reading, runs, system_of
from .models import INSTALLATION, ScanPermissionDefault, ScanPermissionSetting

logger = logging.getLogger(__name__)

MAX_WHY = 500
#: How many scans, or customers, one "End these too" sets back.
ENDED_AT_ONCE = 200


class ChangeRefused(ValueError):
    """A change that was not made, and why."""

    def __init__(self, status: int, code: str, reason: str) -> None:
        super().__init__(reason)
        self.status, self.code, self.reason = status, code, reason


def is_admin(user) -> bool:
    return bool(getattr(user, "is_superuser", False) or getattr(user, "is_admin", False))


def is_starter(user) -> bool:
    """Whoever may start or stop scans."""
    return is_admin(user) or bool(getattr(user, "is_analyst", False))


def permission_of(name: object) -> rule.Permission:
    one = rule.PERMISSIONS.get(name) if isinstance(name, str) else None
    if one is None:
        raise ChangeRefused(404, "no_such_permission", "There is no such permission.")
    return one


def _why(value: object, needed: bool) -> str:
    if value is None or value == "":
        if needed:
            raise ChangeRefused(400, "why_missing", "Say in one line why. Turning on and unlocking need a reason.")
        return ""
    return text_of(value, "why", MAX_WHY)


def _flag(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise ChangeRefused(400, "malformed", f"{what} is true or false.")
    return value


def _held_to(version: object, stands: int, *, off: bool) -> None:
    if version is None and off:
        return
    if isinstance(version, bool) or not isinstance(version, int):
        raise ChangeRefused(400, "version_missing", "Name the version this change was made on.")
    if version != stands:
        raise _changed_meanwhile()


def _changed_meanwhile() -> ChangeRefused:
    return ChangeRefused(409, "changed_meanwhile", "Somebody changed this meanwhile. Nothing was stored. Look at it again.")


def _insert(row) -> None:
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise _changed_meanwhile() from None


def cannot(permission: str) -> str | None:
    """Why it can be turned on for nobody here: only the contract could allow it, or the engine or this
    installation is not set up for it."""
    if rule.PERMISSIONS[permission].needs_contract:
        from assurance.contracts import standing

        if not standing.counted(permission)[1]:
            return "No recorded contract in force allows it"
    if permission not in rule.SHIPS:
        return None
    from .signing import why_not

    why = why_not()
    if why is None and permission == rule.SIGN_IN:
        from .sign_in import why_not as no_sign_in

        why = no_sign_in()
    return why


def _refused_as_it_cannot(permission: str) -> ChangeRefused | None:
    why = cannot(permission)
    return None if why is None else ChangeRefused(409, "cannot_be_turned_on", f"{rule.PERMISSIONS[permission].title}: {why}.")


def change_default(user, name: str, body: dict) -> ScanPermissionDefault:
    """Store the next default of one permission."""
    if not is_admin(user):
        raise ChangeRefused(403, "administrators_only", "Only an administrator changes what holds for all scans.")
    one = permission_of(name)
    was = default_of(one.id)
    locked = _flag(body.get("locked", was.locked), "locked")
    # Locking turns it off; nothing is locked on.
    on = _flag(body.get("on", was.on and not locked), "on")
    who = body.get("who_may", was.who_may)
    if who not in rule.WHO_MAY:
        raise ChangeRefused(400, "malformed", f"who_may is one of {', '.join(rule.WHO_MAY)}.")
    if on and locked:
        raise ChangeRefused(400, "locks_off_only", "A lock only holds a permission off. Unlock it to turn it on.")
    _held_to(body.get("version"), was.version, off=not on and locked >= was.locked and who == was.who_may)
    if (on, locked, who) == (was.on, was.locked, was.who_may):
        raise ChangeRefused(409, "nothing_changed", "That is how it stands already.")
    refusal = _refused_as_it_cannot(one.id) if on and not was.on else None
    if refusal is not None:
        raise refusal
    row = ScanPermissionDefault(
        scope=INSTALLATION,
        permission=one.id,
        version=was.version + 1,
        on=on,
        locked=locked,
        who_may=who,
        was_on=was.on,
        was_locked=was.locked,
        was_who_may=was.who_may,
        why=_why(body.get("why"), needed=(on and not was.on) or (was.locked and not locked)),
        changed_by_ref=person_ref(user.pk),
    )
    _insert(row)
    return row


def refused_on(user, permission: str, default: rule.Default) -> ChangeRefused | None:
    """Why ``user`` may not turn it on for one scan, or one customer, or None."""
    one = "customer" if rule.PERMISSIONS[permission].of_a_customer else "scan"
    if default.locked:
        return ChangeRefused(409, "locked", f"It is locked off for every {one}. An administrator can unlock it.")
    if not rule.may_turn_on(default, admin=is_admin(user), starter=is_starter(user)):
        return ChangeRefused(403, "administrators_only", f"Only an administrator turns this on for one {one}.")
    return None


def not_of_a_scan(one: rule.Permission) -> ChangeRefused:
    return ChangeRefused(409, "not_per_scan", f"{one.title}: no scan asks this, so no scan has a setting of it.")


def change_setting_of_scan(user, scan, name: str, body: dict) -> ScanPermissionSetting:
    """Store the next setting of one scan. ``on`` is null for "Back to normal"."""
    one = permission_of(name)
    if not is_starter(user):
        raise ChangeRefused(403, "not_yours", "Only people who may start or stop scans change what a scan may do.")
    if not one.of_a_scan:
        raise not_of_a_scan(one)
    if one.at_start:
        raise ChangeRefused(
            409, "asked_at_the_start", "This was asked when the scan started. It does not end a scan: Stop does."
        )
    on = body.get("on")
    if "on" not in body or not (on is None or isinstance(on, bool)):
        raise ChangeRefused(400, "malformed", "on is true, false, or null to go back to normal.")
    default = default_of(one.id, scan)
    row = newest_setting(ScanPermissionSetting.SCAN, scan.uuid, one.id)
    was, version = own_of(scan, one.id), 0 if row is None else row.version
    _held_to(body.get("version"), version, off=on is False)
    if on == was and row is not None:
        raise ChangeRefused(409, "nothing_changed", "That is how it stands already.")
    if one.id in rule.IN_THE_RUN and not runs(scan):
        raise ChangeRefused(409, "scan_ended", "This scan has ended. It is asked again when the next one starts.")
    normal = normal_of(scan, one.id, default)
    before, after = (normal if own is None else own for own in (was, on))
    if after:
        refusal = refused_on(user, one.id, default)
        if refusal is not None:
            raise refusal
        if not before and runs(scan):
            raise ChangeRefused(
                409, "scan_runs", "This scan is running, so it can only be allowed less. Turn it on once it has ended."
            )
        refusal = None if before else _refused_as_it_cannot(one.id)
        if refusal is not None:
            raise refusal
    row = ScanPermissionSetting(
        subject=ScanPermissionSetting.SCAN,
        subject_ref=scan.uuid,
        permission=one.id,
        version=version + 1,
        on=on,
        was_on=was,
        why=_why(body.get("why"), needed=after and not before),
        changed_by_ref=person_ref(user.pk),
    )
    _insert(row)
    return row


def change_setting_of_system(user, deployment, name: str, body: dict) -> ScanPermissionSetting:
    """Store the next setting a system has of its own, and keep its old switch saying the same."""
    from assurance.models import DispatchPolicy

    if not is_admin(user):
        raise ChangeRefused(403, "administrators_only", "Only an administrator changes what holds for a system.")
    one = permission_of(name)
    if one.id != rule.TICKETS:
        raise ChangeRefused(409, "not_per_system", "Only automatic tickets are set per system.")
    on = body.get("on")
    if "on" not in body or not (on is None or isinstance(on, bool)):
        raise ChangeRefused(400, "malformed", "on is true, false, or null to go back to normal.")
    default = default_of(one.id)
    row = newest_setting(ScanPermissionSetting.SYSTEM, deployment.uuid, one.id)
    was, version = system_of(deployment, one.id), 0 if row is None else row.version
    _held_to(body.get("version"), version, off=on is False)
    before, after = (default.on if own is None else own for own in (was, on))
    if on == was and row is not None:
        raise ChangeRefused(409, "nothing_changed", "That is how it stands already.")
    if after and default.locked:
        raise refused_on(user, one.id, default)
    row = ScanPermissionSetting(
        subject=ScanPermissionSetting.SYSTEM,
        subject_ref=deployment.uuid,
        permission=one.id,
        version=version + 1,
        on=on,
        was_on=was,
        why=_why(body.get("why"), needed=after and not before),
        changed_by_ref=person_ref(user.pk),
    )
    with transaction.atomic():
        _insert(row)
        DispatchPolicy.objects.update_or_create(
            deployment=deployment, defaults={"enabled": on is True, "follows_default": on is None}
        )
    return row


def change_setting_of_customer(user, customer, name: str, body: dict) -> ScanPermissionSetting:
    """Store the next setting one customer has of its own. The customer is asked nothing: this is our side's."""
    one = permission_of(name)
    if not one.of_a_customer:
        raise ChangeRefused(409, "not_per_customer", f"{one.title}: this is not set for one customer.")
    if not is_starter(user):
        raise ChangeRefused(403, "not_yours", "Only people who may start or stop scans change this for a customer.")
    on = body.get("on")
    if "on" not in body or not (on is None or isinstance(on, bool)):
        raise ChangeRefused(400, "malformed", "on is true, false, or null to go back to normal.")
    default = default_of(one.id)
    row = newest_setting(ScanPermissionSetting.CUSTOMER, customer, one.id)
    was, version = customer_of(customer, one.id), 0 if row is None else row.version
    _held_to(body.get("version"), version, off=on is False)
    if on == was and row is not None:
        raise ChangeRefused(409, "nothing_changed", "That is how it stands already.")
    before, after = (default.on if own is None else own for own in (was, on))
    refusal = refused_on(user, one.id, default) if after else None
    if refusal is not None:
        raise refusal
    row = ScanPermissionSetting(
        subject=ScanPermissionSetting.CUSTOMER,
        subject_ref=customer,
        permission=one.id,
        version=version + 1,
        on=on,
        was_on=was,
        why=_why(body.get("why"), needed=after and not before),
        changed_by_ref=person_ref(user.pk),
    )
    _insert(row)
    return row


#: How long the note of a switch waits for a lock. The switch is made by then and waits for nothing.
NOTED_WITHIN = 0.5


def note_the_switch(user, deployment, *, was: bool | None, on: bool | None, why: str) -> None:
    """Keep who switched a system's automatic tickets, once the switch itself is stored. Switching them off
    is a stop: it is made before this is called and stands where this cannot be written. Never raises."""
    if was == on:
        return
    try:
        with waiting_at_most(NOTED_WITHIN), reading():
            last = newest_setting(ScanPermissionSetting.SYSTEM, deployment.uuid, rule.TICKETS)
            ScanPermissionSetting.objects.create(
                subject=ScanPermissionSetting.SYSTEM,
                subject_ref=deployment.uuid,
                permission=rule.TICKETS,
                version=1 if last is None else last.version + 1,
                on=on,
                was_on=was,
                why=why,
                changed_by_ref=person_ref(user.pk),
            )
    except DatabaseError:
        logger.exception("who switched the automatic tickets of deployment %s could not be kept", deployment.pk)


def refused_to_switch_on(user) -> ChangeRefused | None:
    """Why a system's own page may not switch its automatic tickets on, or None. Not readable is a no."""
    try:
        with reading():
            default = default_of(rule.TICKETS)
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        logger.exception("whether automatic tickets are locked off could not be read")
        return ChangeRefused(409, "permissions_not_read", "The permissions could not be read, so nothing was switched on.")
    return refused_on(user, rule.TICKETS, default)


def settings_in_force(subject: str, permission: str):
    """The newest row of each scan, system or customer that has a setting of its own."""
    later = ScanPermissionSetting.objects.filter(
        subject=subject, subject_ref=OuterRef("subject_ref"), permission=permission, version__gt=OuterRef("version")
    )
    return ScanPermissionSetting.objects.filter(~Exists(later), subject=subject, permission=permission, on__isnull=False)


def end_settings(user, subject: str, name: str, refs: list) -> int:
    """Set these scans, or customers, back to a normal that is off. One changed meanwhile is left as it is."""
    ended = 0
    for row in settings_in_force(subject, name).filter(on=True, subject_ref__in=refs[:ENDED_AT_ONCE]):
        after = ScanPermissionSetting(
            subject=row.subject,
            subject_ref=row.subject_ref,
            permission=name,
            version=row.version + 1,
            on=None,
            was_on=row.on,
            why="Ended with the default",
            changed_by_ref=person_ref(user.pk),
        )
        try:
            _insert(after)
        except ChangeRefused:
            continue
        ended += 1
    return ended
