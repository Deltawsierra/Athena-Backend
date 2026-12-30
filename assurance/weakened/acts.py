"""Every change that weakened one of Athena's own guards, and whether a second person has looked.

:func:`entries` reads the records this service keeps of its guards anyway: the permissions of a scan, the gateway's
mode and its routes, the starts signed for an engine, and who was made an administrator. To these it adds what a console
told of the guards it reaches elsewhere (:data:`TOLD`). A change two people made together had its second person and
is not on the list.

An entry is over once somebody other than who made the change has said that they saw it, or has put the guard back
since. It writes nothing, and it raises where a record cannot be read: a list that is not whole is no all-clear.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.recorder import MigrationRecorder

from assurance.incident_scope import person_ref

from .models import WeakenedGuardSeen, WeakenedGuardTold

#: What a console may tell: the guard, whether it is weaker by it, and the words.
TOLD = {
    "kill_switch_let_go": ("kill_switch", True, "The kill switch was let go"),
    "alert_table_changed": ("alert_table", True, "What Athena does about an alert was changed"),
    "alert_table_left": ("alert_table", True, "The table of what Athena does about alerts was taken out of use"),
    "acting_alone_down": ("acting_alone", True, "What Athena may do alone was lowered by a step"),
    "acting_alone_left": ("acting_alone", True, "Athena was set back to act less by herself"),
    "acting_alone_risk": ("acting_alone", True, "A remaining risk was accepted, so that Athena may act alone"),
    "acting_alone_numbers": ("acting_alone", True, "How often Athena may be wrong before she acts alone was changed"),
    "detector_off": ("detector", True, "A detector was turned off"),
    "detector_removed": ("detector", True, "A detector was removed"),
    "detector_on": ("detector", False, "A detector was turned on"),
    "assistant_known": ("known_assistant", True, "An AI assistant was named as known, so using it raises no alert"),
    "assistant_unknown": ("known_assistant", False, "An AI assistant is no longer named as known"),
    "approver_added": ("approver", True, "Somebody was given the right to approve in the console"),
    "approver_removed": ("approver", False, "Somebody lost the right to approve in the console"),
}


@dataclass(frozen=True)
class Act:
    """One change of one guard. ``by``: who made it, as references and names; empty where nobody knows."""

    id: str
    guard: str
    weaker: bool
    said: str
    at: datetime
    by: tuple[tuple[str, str], ...] = ()
    detail: str = ""
    why: str = ""
    #: The console's page of the guard.
    page: str = ""


@dataclass(frozen=True)
class Entry:
    act: Act
    seen: tuple[WeakenedGuardSeen, ...] = ()
    put_back: Act | None = None
    #: How many more people have to look.
    needs: int = 0
    of_you: bool = field(default=False)

    @property
    def waits(self) -> bool:
        return self.put_back is None and self.needs > 0


def _is(by: Iterable[tuple[str, str]], ref: str, name: str) -> bool:
    return any((r and r == ref) or (n and n.casefold() == name.casefold()) for r, n in by)


def _permissions(since: datetime) -> list[Act]:
    from assurance.scan_permissions import rule
    from assurance.scan_permissions.models import ScanPermissionDefault, ScanPermissionSetting

    out = []
    for row in ScanPermissionDefault.objects.filter(changed_at__gte=since):
        title = rule.PERMISSIONS[row.permission].title if row.permission in rule.PERMISSIONS else row.permission
        if row.on and not row.was_on:
            weaker, said = True, f"“{title}” was turned on for every scan"
        elif row.was_locked and not row.locked:
            weaker, said = True, f"The lock on “{title}” was taken off"
        elif row.who_may != row.was_who_may and row.who_may == rule.STARTERS:
            weaker, said = True, f"More people may turn on “{title}” for one scan"
        else:
            weaker, said = False, f"“{title}” was turned off or held closer"
        out.append(Act(f"default:{row.pk}", f"permission:{row.permission}", weaker, said, row.changed_at,
                       ((row.changed_by_ref, ""),), why=row.why, page="/permissions"))
    settings = ScanPermissionSetting.objects.filter(changed_at__gte=since)
    for row in settings:
        one = rule.PERMISSIONS.get(row.permission)
        # What one scan is set to do is its order, and no guard; without the mark, or with wrong passwords, it is one.
        if one is None or (row.subject == ScanPermissionSetting.SCAN and not one.needs_contract):
            continue
        weaker = row.on is True and row.was_on is not True
        said = f"“{one.title}” was turned {'on' if weaker else 'off or back to normal'} for one {row.subject}"
        out.append(Act(f"setting:{row.pk}", f"permission:{row.permission}:{row.subject_ref}", weaker, said, row.changed_at,
                       ((row.changed_by_ref, ""),), why=row.why, page="/permissions"))
    return out


def _gateway(since: datetime) -> list[Act]:
    from audit import gateway_record as gr
    from audit.models import GatewayRouteChoice
    from safety.models import GatewayModeChange

    out = []
    # A mode that ended by itself is nobody's doing; one a person or a setting ended is.
    for row in GatewayModeChange.objects.filter(at__gte=since):
        by = ((person_ref(row.by_pk), row.by_username),) if row.by_pk is not None or row.by_username else ()
        if row.mode == gr.ENFORCING:
            signed = tuple(("", str(one)) for one in row.signed_by) if isinstance(row.signed_by, list) else ()
            out.append(Act(f"gateway:{row.pk}", "gateway", False, "Blocking at the gateway was turned on", row.at, by or signed))
        elif row.why in ("turned_off", "setting") and row.before == gr.ENFORCING:
            out.append(Act(f"gateway:{row.pk}", "gateway", True, "Blocking at the gateway was turned off", row.at, by,
                           page="/authority/gateway"))
    for row in GatewayRouteChoice.objects.filter(at__gte=since):
        weaker = row.choice == "go_on"
        said = "Requests without a decision go on again" if weaker else "Requests without a decision wait"
        out.append(Act(f"route:{row.pk}", f"route:{row.route}:{row.method}", weaker, said, row.at,
                       ((row.by_ref, row.by_name),), detail=f"{row.method} {row.route}", why=row.why, page="/authority/unanswered"))
    return out


def _resumes(since: datetime) -> list[Act]:
    from failsafe.models import FailsafeCommand

    out = []
    for row in FailsafeCommand.objects.filter(action__in=("resume", "release"), ready_at__gte=since):
        signers = {str(one.get("submitted_by")) for one in row.signatures if isinstance(one, dict) and one.get("submitted_by")}
        if len(signers) > 1:
            continue
        said = "An engine was put back to work" if row.action == "resume" else "An engine that stood down was released"
        out.append(Act(f"failsafe:{row.pk}", f"engine:{row.engine_id}", True, said, row.ready_at,
                       tuple(("", name) for name in signers), detail=row.engine_id, why=row.reason[:300], page="/failsafe"))
    return out


def _administrators(since: datetime) -> list[Act]:
    from accounts.models import CustomUser, RoleGrant

    out = []
    # One that names nobody was made at the server itself, before anybody could sign in, and by no page.
    for row in RoleGrant.objects.filter(granted_at__gte=since, granted_by_pk__isnull=False):
        if row.role != CustomUser.Roles.ADMIN and not row.is_superuser:
            continue
        # Neither who gave it nor who got it is the second person.
        both = ((person_ref(row.granted_by_pk), row.granted_by_username), (person_ref(row.account_pk), row.account_username))
        out.append(Act(f"role:{row.pk}", f"administrator:{row.account_pk}", True, "Somebody was made an administrator",
                       row.granted_at, both, detail=row.account_username, page="/admin"))
    return out


_PAGES = {"kill_switch": "/ai-control", "alert_table": "/alerts", "acting_alone": "/alerts/acting-alone", "detector": "/classifiers",
          "known_assistant": "/alerts/visitors", "approver": "/admin"}


def _told(since: datetime) -> list[Act]:
    out = []
    for row in WeakenedGuardTold.objects.filter(at__gte=since):
        if row.act not in TOLD:
            continue
        guard, weaker, said = TOLD[row.act]
        out.append(Act(f"told:{row.pk}", f"{guard}:{row.subject}", weaker, said, row.at, ((row.by_ref, ""),),
                       detail=row.detail, page=_PAGES[guard]))
    return out


SOURCES = (_permissions, _gateway, _resumes, _administrators, _told)
MADE_BY = "0145_contracts_and_weakened_guards"
_NEVER = datetime.fromisoformat("2000-01-01T00:00:00+00:00")


def began() -> datetime:
    """The day the list began: when its tables were made here. A change from before is not on it; where that day is not
    on record, all are."""
    made = MigrationRecorder(connection).migration_qs.filter(app="assurance", name=MADE_BY)
    return made.values_list("applied", flat=True).first() or _NEVER


def entries(user) -> list[Entry]:
    """Every entry, the oldest first. Raises where a record cannot be read."""
    since = began()
    acts = sorted((act for source in SOURCES for act in source(since)), key=lambda act: (act.at, act.id))
    seen: dict[str, list[WeakenedGuardSeen]] = {}
    for row in WeakenedGuardSeen.objects.order_by("id"):
        seen.setdefault(row.entry, []).append(row)
    ref, name = person_ref(user.pk), user.get_username()
    out = []
    for at, act in enumerate(acts):
        if not act.weaker:
            continue
        names = {row.by_ref: row for row in seen.get(act.id, ())}
        needs = (1 if act.by else 2) - len(names)
        back = next(
            (one for one in acts[at + 1:] if one.guard == act.guard and not one.weaker and act.by and one.by
             and not all(_is(act.by, r, n) for r, n in one.by)),
            None,
        )
        out.append(Entry(act, tuple(names.values()), back, max(needs, 0), _is(act.by, ref, name)))
    return out


def people(acts: Iterable[Act], seen: Iterable[WeakenedGuardSeen]) -> dict[str, str]:
    """The names of the accounts that are named by reference."""
    keys = {int(ref[5:]) for ref in [r for act in acts for r, _ in act.by] + [row.by_ref for row in seen]
            if ref.startswith("user:") and ref[5:].isdigit()}
    return {person_ref(pk): one.get_username() for pk, one in get_user_model().objects.in_bulk(keys).items()}
