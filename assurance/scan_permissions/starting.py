"""What a launch asks for: read, checked and kept with the scan it starts.

A launch may name the kind of test (``test_type``) and settings of its own (``permissions``: by id, on
or off, or ``{"on": ..., "why": ...}``). An address to mail the report to is a yes to the email for this
scan, where the person may give one.

It refuses the start, with the reason, where its kind is off or cannot be read, and where the launch asks
for something the person may not turn on: that is never dropped quietly. An address the person may not
turn the email on with is kept, the scan starts, and nothing is mailed; the report says so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from django.db import DatabaseError

from assurance.incident_scope import person_ref

from . import rule
from .asking import default_of, reading
from .changing import ChangeRefused, _flag, _why, not_of_a_scan, permission_of, refused_on
from .models import ScanPermissionSetting, ScanPermissionUse
from .rule import Decision

TYPED = "An address was typed when the scan was started"
UNREAD = "The permissions could not be read, so nothing was started. Scans that run go on, and Stop works. Try again shortly."


def kind_of(test_type: object) -> str:
    """The start a type of test falls under: a vulnerability scan under its own, and every other type,
    and none, under penetration tests, so that no choice of a type gets past both."""
    if isinstance(test_type, str) and re.search("vuln", test_type, re.IGNORECASE):
        return rule.VULNERABILITY
    return rule.PENETRATION


@dataclass(frozen=True)
class Start:
    """A start that was let through: its kind, the answer, and the settings the scan gets."""

    kind: str
    answer: Decision
    own: dict[str, tuple[bool, str]] = field(default_factory=dict)

    def keep(self, scan, user) -> None:
        """Written in the transaction that writes the scan's row: a scan with no record of its start is
        never launched."""
        by = person_ref(user.pk)
        for permission, (on, why) in self.own.items():
            ScanPermissionSetting.objects.create(
                subject=ScanPermissionSetting.SCAN,
                subject_ref=scan.uuid,
                permission=permission,
                version=1,
                on=on,
                was_on=None,
                why=why,
                changed_by_ref=by,
            )
        ScanPermissionUse.objects.create(scan_ref=scan.uuid, permission=self.kind, on=True, level=self.answer.level)


def _asked(raw: object, kind: str) -> dict[str, tuple[bool, object]]:
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise ChangeRefused(400, "malformed", "permissions is an object of permissions and on or off.")
    asked = {}
    for name, value in raw.items():
        one = permission_of(name)
        if not one.of_a_scan:
            raise not_of_a_scan(one)
        if one.at_start and one.id != kind:
            raise ChangeRefused(400, "another_kind", f"{one.title} does not apply to this scan.")
        on, why = (value.get("on"), value.get("why")) if isinstance(value, dict) else (value, None)
        asked[one.id] = (_flag(on, f"permissions.{one.id}"), why)
    return asked


def check(user, data, *, address: object, assistant: bool = False) -> Start:
    """The start ``data`` asks for. Raises :class:`ChangeRefused` where it is refused."""
    kind = rule.PENETRATION if assistant else kind_of(data.get("test_type"))
    asked = _asked(data.get("permissions"), kind)
    try:
        with reading():
            defaults = {name: default_of(name) for name in (kind, rule.EMAIL, rule.TICKETS)}
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        raise ChangeRefused(409, "permissions_not_read", UNREAD) from None
    own = {}
    for name, (on, why) in asked.items():
        default = defaults[name]
        # An off for tickets is kept even where the default is off: a system may have them on.
        if on == default.on and (on or name != rule.TICKETS):
            continue
        if on:
            refusal = refused_on(user, name, default)
            if refusal is not None:
                title = rule.PERMISSIONS[name].title
                raise ChangeRefused(refusal.status, refusal.code, f"Not started. {title}: {refusal.reason}")
        own[name] = (on, _why(why, needed=on))
    email = defaults[rule.EMAIL]
    if address and rule.EMAIL not in asked and not email.on and refused_on(user, rule.EMAIL, email) is None:
        own[rule.EMAIL] = (True, TYPED)
    answer = rule.decide(defaults[kind], scan=own[kind][0] if kind in own else None)
    if not answer.on:
        raise ChangeRefused(
            409,
            "permission_off",
            f"Not started. {rule.PERMISSIONS[kind].title}: {answer.said.lower()}. "
            "An administrator can change it on the Permissions page.",
        )
    return Start(kind, answer, own)
