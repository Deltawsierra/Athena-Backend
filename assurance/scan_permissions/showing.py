"""The page of defaults, the panel of one scan, how one customer stands and the history, as they are served.

Everybody signed in reads the defaults. Of single scans and systems a person is shown those they may
see, and a count says so of those alone. A customer is named by the console's uuid alone, to whoever may
start or stop scans. Names of people are looked up when it is read: the rows hold
the account and no name. It changes nothing.
"""

from __future__ import annotations

import re

from django.contrib.auth import get_user_model
from django.db.models import Q

from . import rule, signing
from .asking import (
    contract,
    customer_of,
    default_of,
    host_of,
    kinds_of,
    newest_setting,
    normal_of,
    not_done,
    not_tested,
    own_of,
    runs,
    stopped,
    system_of,
)
from .changing import cannot, is_admin, is_starter, refused_on, settings_in_force
from .models import ScanPermissionDefault, ScanPermissionSetting, ScanPermissionUse

PAGE = 50
#: How many of the scans or systems that differ one answer names; the count is of all.
NAMED = 50
#: What is said of a permission no box of a contract names.
SILENT = "A recorded contract says nothing of this."
SCOPE_SAID = "These hold for every scan and every customer of this installation that has no setting of its own."


def _names(refs) -> dict[str, str]:
    keys = {ref: int(found[1]) for ref in refs if (found := re.fullmatch(r"user:(\d+)", ref or ""))}
    known = get_user_model().objects.in_bulk(set(keys.values()))
    return {ref: known[key].get_username() for ref, key in keys.items() if key in known}


def _by(ref: str, names: dict[str, str]) -> str:
    return names.get(ref, "an account that is gone" if (ref or "").startswith("user:") else ref)


def systems_that_differ(user, permission: str, default: rule.Default) -> list[dict]:
    from assurance.models import Deployment

    if permission != rule.TICKETS:
        return []
    asked = Deployment.objects.filter(dispatch_policy__follows_default=False, dispatch_policy__enabled=not default.on)
    if not is_starter(user):
        asked = asked.filter(owner=user)
    out = []
    for one in asked.order_by("name", "pk").only("pk", "uuid", "name"):
        own = system_of(one, permission)
        if own is None or own == default.on:
            continue
        row = newest_setting(ScanPermissionSetting.SYSTEM, one.uuid, permission)
        out.append(
            {
                "uuid": str(one.uuid),
                "name": one.name,
                "on": own,
                "version": 0 if row is None else row.version,
                # No row: as the system had it before there was this page.
                "since": None if row is None else row.changed_at,
            }
        )
    return out


def customers_that_differ(user, permission: str, default: rule.Default) -> list[dict]:
    """The customers whose own setting is not the default."""
    if not rule.PERMISSIONS[permission].of_a_customer or not is_starter(user):
        return []
    rows = settings_in_force(ScanPermissionSetting.CUSTOMER, permission).exclude(on=default.on)
    return [
        {"uuid": str(row.subject_ref), "on": row.on, "version": row.version, "since": row.changed_at}
        for row in rows.order_by("-pk")
    ]


def standing_of_customer(user, customer) -> dict:
    """What holds for one customer now, for each permission a customer can have a setting of its own of."""
    stands = {}
    for one in rule.PERMISSIONS.values():
        if not one.of_a_customer:
            continue
        default, own = default_of(one.id), customer_of(customer, one.id)
        row = newest_setting(ScanPermissionSetting.CUSTOMER, customer, one.id)
        answer = rule.decide(default, customer=own)
        stands[one.id] = {
            "on": answer.on,
            "said": rule.said(answer),
            "level": answer.level,
            "own": own,
            "version": 0 if row is None else row.version,
            "may_turn_on": refused_on(user, one.id, default) is None,
            "may_turn_off": is_starter(user),
        }
    return {"uuid": str(customer), "permissions": stands}


def scans_that_differ(user, permission: str, default: rule.Default) -> list[dict]:
    """The scans whose own setting is not the default and can still matter."""
    from pentest.views import scans_visible_to

    if not rule.PERMISSIONS[permission].of_a_scan:
        return []
    own = dict(
        settings_in_force(ScanPermissionSetting.SCAN, permission).exclude(on=default.on).values_list("subject_ref", "on")
    )
    scans = scans_visible_to(user).filter(uuid__in=own)
    if permission in rule.STARTS:
        scans = scans.filter(status="unknown")
    elif permission in rule.IN_THE_RUN:
        scans = scans.filter(status__in=["pending", "unknown"])
    else:
        scans = scans.exclude(status__in=["failed", "stopped"])
        if permission == rule.EMAIL:
            scans = scans.filter(email_sent=False)
    return [
        {"uuid": str(scan.uuid), "target": scan.target_shown, "status": scan.status, "on": own[scan.uuid]}
        for scan in scans.order_by("-pk").defer("engine_response")
    ]


def _of_the_contracts(one: rule.Permission) -> dict:
    """What the recorded contracts say of a permission, over all customers."""
    if not one.needs_contract:
        return {"needed": False, "says": SILENT}
    from assurance.contracts import standing

    customers, hold = standing.counted(one.id)
    if not customers:
        return {"needed": True, "says": "It needs the customer's contract, and none is on record and in force."}
    return {"needed": True, "says": f"It needs the customer's contract. Of {customers} in force, {hold} allow{'s' if hold == 1 else ''} it."}


def overview(user) -> dict:
    admin, starter = is_admin(user), is_starter(user)
    newest = {
        name: ScanPermissionDefault.objects.filter(permission=name).order_by("-version").first() for name in rule.PERMISSIONS
    }
    names = _names(row.changed_by_ref for row in newest.values() if row)
    out = []
    for one in rule.PERMISSIONS.values():
        row, default = newest[one.id], default_of(one.id)
        scans, systems = scans_that_differ(user, one.id, default), systems_that_differ(user, one.id, default)
        customers = customers_that_differ(user, one.id, default)
        why_not = cannot(one.id)
        out.append(
            {
                "id": one.id,
                "title": one.title,
                "what": one.what,
                "group": one.group,
                "asks": one.asks,
                "at_start": one.at_start,
                "of_a_scan": one.of_a_scan,
                "of_a_customer": one.of_a_customer,
                "of_the_engine": one.of_the_engine,
                # Why nobody can turn it on here yet, in words; null where it works.
                "cannot": why_not,
                "contract": _of_the_contracts(one),
                "on": default.on,
                "locked": default.locked,
                "who_may": default.who_may,
                "version": default.version,
                "ships_on": one.ships_on,
                "stored": row is not None,
                "changed": None
                if row is None
                else {
                    "at": row.changed_at,
                    "by": _by(row.changed_by_ref, names),
                    "why": row.why,
                    "from": {"on": row.was_on, "locked": row.was_locked, "who_may": row.was_who_may},
                },
                "scans": {"count": len(scans), "named": scans[:NAMED]},
                "systems": {"count": len(systems), "named": systems[:NAMED]},
                "customers": {"count": len(customers), "named": customers[:NAMED]},
                "may_turn_on_for_one_scan": why_not is None and rule.may_turn_on(default, admin=admin, starter=starter),
            }
        )
    return {
        "scope": "installation",
        "scope_said": SCOPE_SAID,
        "permissions": out,
        "who_may": dict(rule.WHO_MAY),
        "not_asked": list(rule.NOT_ASKED.values()),
        "you": {"may_change_defaults": admin, "may_turn_off_in_a_scan": starter},
    }


def _not_in_its_hands(scan) -> list[dict]:
    engagement = scan.engagement
    if engagement is None:
        return [{"what": "Engagement", "value": "None on record. A launch without one is refused.", "from": "engagement"}]
    hosts = engagement.scope_hosts if isinstance(engagement.scope_hosts, list) else []
    return [
        {"what": "Hosts", "value": ", ".join(str(host) for host in hosts) or "none", "from": "engagement"},
        {
            "what": "Window",
            "value": None,
            "starts": engagement.testing_window_start,
            "ends": engagement.testing_window_end,
            "from": "engagement",
        },
        {"what": "Status", "value": engagement.get_status_display(), "from": "engagement"},
    ]


def _of_the_engine(scan) -> tuple[dict | None, dict]:
    """The newest signed set of ``scan``'s launch as the page shows it, and what it says of each permission.
    ``due``: something was turned off that no set says yet; the engine is given it when it next asks."""
    row = signing.newest_of(scan)
    if row is None:
        return None, {}
    due = runs(scan) and bool(signing.turned_off(row))
    said = {"revision": row.revision, "signed_at": row.signed_at, "due": due, "signs_in": row.signs_in}
    return said, row.permissions


def panel(user, scan) -> dict:
    """What one scan may do, before it is over and after."""
    signed, in_the_set = _of_the_engine(scan)
    kinds = kinds_of(scan)
    known = ScanPermissionUse.objects.filter(scan_ref=scan.uuid, permission__in=rule.STARTS).exists()
    running, stands = runs(scan), []
    rows = {name: newest_setting(ScanPermissionSetting.SCAN, scan.uuid, name) for name in rule.PERMISSIONS}
    locks = {
        name: ScanPermissionDefault.objects.filter(permission=name).order_by("-version").first() for name in rule.PERMISSIONS
    }
    names = _names([row.changed_by_ref for row in (*rows.values(), *locks.values()) if row])
    for one in rule.PERMISSIONS.values():
        if not one.of_a_scan or (one.at_start and (one.id not in kinds or not known)):
            continue
        in_the_run = one.id in rule.IN_THE_RUN
        # Of a scan that was given no set the engine was told nothing: there is nothing to show or change.
        if in_the_run and signed is None:
            continue
        default, own = default_of(one.id, scan), own_of(scan, one.id)
        normal = normal_of(scan, one.id, default)
        of_the_contract = contract(one.id, host_of(scan))
        answer = rule.decide(
            default, stopped=not one.of_the_engine and stopped(scan), order=None if of_the_contract is None else of_the_contract.on, scan=own
        )
        on = normal if answer.level == rule.DEFAULT else answer.on
        if in_the_run and on and not in_the_set[one.id]["on"]:
            # Off stays off for this scan, whatever was turned on since.
            answer = rule.Decision(False, in_the_set[one.id]["level"])
            on = False
        said = rule.SAYS[rule.SYSTEM][0] if on and answer.level == rule.DEFAULT and not default.on else rule.said(answer)
        row, lock = rows[one.id], locks[one.id]
        stands.append(
            {
                "id": one.id,
                "title": one.title,
                "what": one.what,
                "asks": one.asks,
                "at_start": one.at_start,
                "on": True if one.at_start else on,
                "normal": normal,
                "own": own,
                "said": "Asked when the scan started, and on then" if one.at_start else said,
                "level": answer.level,
                "contract": {
                    "needed": of_the_contract is not None,
                    "says": SILENT if of_the_contract is None else f"{of_the_contract.says}.",
                },
                "differs": not one.at_start and own is not None and own != normal,
                "version": 0 if row is None else row.version,
                "changed": None
                if row is None
                else {"at": row.changed_at, "by": _by(row.changed_by_ref, names), "why": row.why},
                "locked": None
                if not default.locked or lock is None or not lock.locked
                else {"at": lock.changed_at, "by": _by(lock.changed_by_ref, names), "why": lock.why},
                "of_the_engine": one.of_the_engine,
                "may_turn_on": not one.at_start
                and not in_the_run
                and not running
                and cannot(one.id) is None
                and is_starter(user)
                and refused_on(user, one.id, default) is None,
                "may_turn_off": not one.at_start and is_starter(user) and (running or not in_the_run),
            }
        )
    return {
        "scan": {"uuid": str(scan.uuid), "status": scan.status, "running": running, "engine_run_id": scan.engine_run_id},
        "signed": signed,
        "running_said": "This scan is running. What is turned on now counts from the next one." if running else "",
        "off_said": "Turning a permission off does not stop the scan.",
        "permissions": stands,
        "not_in_its_hands": _not_in_its_hands(scan),
        "not_signed": rule.NOT_ASKED[rule.ORDER],
        "not_asked": list(rule.NOT_ASKED.values()),
        "not_done": not_done(scan),
        "not_tested": not_tested(scan),
    }


def history(user, *, permission: str | None = None, scan=None, offset: int = 0) -> dict:
    """Every change, the newest first: of the defaults, and of the scans, systems and customers the person may see."""
    from assurance.models import Deployment
    from pentest.views import scans_visible_to

    settings = ScanPermissionSetting.objects.all()
    if scan is not None:
        settings = settings.filter(subject=ScanPermissionSetting.SCAN, subject_ref=scan.uuid)
    else:
        systems = Deployment.objects.all() if is_starter(user) else Deployment.objects.filter(owner=user)
        settings = settings.filter(
            Q(subject=ScanPermissionSetting.SCAN, subject_ref__in=scans_visible_to(user).values("uuid"))
            | Q(subject=ScanPermissionSetting.SYSTEM, subject_ref__in=systems.values("uuid"))
            | (Q(subject=ScanPermissionSetting.CUSTOMER) if is_starter(user) else Q(pk__in=[]))
        )
    defaults = ScanPermissionDefault.objects.none() if scan is not None else ScanPermissionDefault.objects.all()
    if permission is not None:
        defaults, settings = defaults.filter(permission=permission), settings.filter(permission=permission)
    end = offset + PAGE + 1
    both = sorted(
        [*defaults.order_by("-changed_at", "-pk")[:end], *settings.order_by("-changed_at", "-pk")[:end]],
        key=lambda row: row.changed_at,
        reverse=True,
    )
    shown = both[offset : offset + PAGE]
    names = _names(row.changed_by_ref for row in shown)
    lines = []
    for row in shown:
        of_all = isinstance(row, ScanPermissionDefault)
        one = rule.PERMISSIONS.get(row.permission)
        lines.append(
            {
                "permission": row.permission,
                "title": one.title if one else row.permission,
                "of": "default" if of_all else row.subject,
                "ref": None if of_all else str(row.subject_ref),
                "from": {"on": row.was_on, **({"locked": row.was_locked, "who_may": row.was_who_may} if of_all else {})},
                "to": {"on": row.on, **({"locked": row.locked, "who_may": row.who_may} if of_all else {})},
                "why": row.why,
                "at": row.changed_at,
                "by": _by(row.changed_by_ref, names),
            }
        )
    return {"changes": lines, "offset": offset, "more": len(both) > offset + PAGE}
