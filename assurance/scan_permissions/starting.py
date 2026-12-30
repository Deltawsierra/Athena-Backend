"""What a launch asks for: read, checked and kept with the scan it starts.

A launch may name the kind of test (``test_type``) and settings of its own (``permissions``: by id, on
or off, or ``{"on": ..., "why": ...}``). An address to mail the report to is a yes to the email for this
scan, where the person may give one.

It refuses the start, with the reason, where its kind is off or cannot be read, and where the launch asks
for something the person may not turn on: that is never dropped quietly. An address the person may not
turn the email on with is kept, the scan starts, and nothing is mailed; the report says so.

A launch that asks for something the engine has to keep to (a sign-in, wrong passwords, no mark) starts only at an
engine that takes signed permissions (:mod:`.signing`). One that asks for none of them starts at any engine; where the
engine takes them, it carries its set as well.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from django.db import DatabaseError

from assurance.incident_scope import person_ref

from . import rule, sign_in, signing
from .asking import contract, default_of, reading
from .changing import ChangeRefused, _flag, _why, not_of_a_scan, permission_of, refused_on
from .models import ScanPermissionSetting, ScanPermissionUse

if TYPE_CHECKING:
    from mythos_core.scan_permissions import Decision

TYPED = "An address was typed when the scan was started"
UNREAD = "The permissions could not be read, so nothing was started. Scans that run go on, and Stop works. Try again shortly."


def kind_of(test_type: object) -> str:
    """The start a type of test falls under: a vulnerability scan under its own, and every other type,
    and none, under penetration tests, so that no choice of a type gets past both."""
    if isinstance(test_type, str) and re.search("vuln", test_type, re.IGNORECASE):
        return rule.VULNERABILITY
    return rule.PENETRATION


#: What a launch may have a setting of its own of, beside its kind.
_ASKED = (rule.EMAIL, rule.TICKETS, *rule.SHIPS)


@dataclass(frozen=True)
class Start:
    """A start that was let through: its kind, the answer, and the settings the scan gets."""

    kind: str
    answer: Decision
    own: dict[str, tuple[bool, str]] = field(default_factory=dict)
    #: What it signs in with, and whether its engine takes a signed set.
    sign_in: sign_in.SignIn | None = None
    signs: bool = False
    #: Whether that engine takes with it whether the results may be learned from.
    says_learning: bool = False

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


def asked_of(raw: object, kind: str) -> dict[str, tuple[bool, object]]:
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


def _uses(asked: dict, defaults: dict, typed, covers: dict) -> list[str]:
    """What of the engine's this launch would use: the sign-in typed for it, and what is on."""
    on = {name: asked[name][0] if name in asked else defaults[name].on for name in rule.IN_THE_RUN}
    if on[rule.SIGN_IN] and rule.SIGN_IN in asked and typed is None:
        raise ChangeRefused(400, "sign_in_missing", "Not started. Type the test account the scan signs in with, or leave the sign-in off.")
    return [
        name for name in rule.SHIPS
        if name in rule.IN_THE_RUN and (typed is not None if name == rule.SIGN_IN else on[name] and covers[name])
    ]


def check(user, data, *, address: object, assistant: bool = False, client=None, target: str = "") -> Start:
    """The start ``data`` asks for, at the engine ``client`` speaks to. Raises :class:`ChangeRefused` where it
    is refused."""
    kind = rule.PENETRATION if assistant else kind_of(data.get("test_type"))
    asked = asked_of(data.get("permissions"), kind)
    typed = None if assistant else sign_in.read(data.get("auth"), target)
    try:
        with reading():
            defaults = {
                name: default_of(name) for name, one in rule.PERMISSIONS.items() if one.of_a_scan and one.id in (kind, *_ASKED)
            }
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        raise ChangeRefused(409, "permissions_not_read", UNREAD) from None
    host = signing.host_of(target) if isinstance(target, str) else ""
    # What the recorded contract says of what needs one, where this launch could use it.
    said = {}
    try:
        with reading():
            for name in () if assistant else rule.IN_THE_RUN:
                if rule.PERMISSIONS[name].needs_contract and (asked[name][0] if name in asked else defaults[name].on):
                    said[name] = contract(name, host)
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        raise ChangeRefused(409, "permissions_not_read", UNREAD) from None
    covers = {name: name not in said or said[name].on for name in rule.IN_THE_RUN}
    own = {}
    for name, (on, why) in asked.items():
        if assistant and name in rule.IN_THE_RUN:
            raise ChangeRefused(400, "another_kind", f"{rule.PERMISSIONS[name].title} does not apply to this scan.")
        default, title = defaults[name], rule.PERMISSIONS[name].title
        if on and name in said and not said[name].on:
            raise ChangeRefused(409, "not_covered", f"Not started. {title}: {said[name].says}.")
        # An off for tickets is kept even where the default is off: a system may have them on.
        if on == default.on and (on or name != rule.TICKETS):
            continue
        if on:
            refusal = refused_on(user, name, default)
            if refusal is not None:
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
            f"Not started. {rule.PERMISSIONS[kind].title}: {rule.said(answer).lower()}. "
            "An administrator can change it on the Permissions page.",
        )
    if typed is not None:
        signs_in = rule.decide(defaults[rule.SIGN_IN], scan=own[rule.SIGN_IN][0] if rule.SIGN_IN in own else None)
        if not signs_in.on:
            raise ChangeRefused(
                409, "permission_off",
                f"Not started. {rule.PERMISSIONS[rule.SIGN_IN].title}: {rule.said(signs_in).lower()}, and a test account was typed.",
            )
    # Asked of the engine right before it is sent there.
    told = signing.engine_says(client) if client is not None else signing.Told(signing.NOT_UNDERSTOOD)
    cannot = told.why or signing.not_named(target)
    for name in () if assistant else _uses(asked, defaults, typed, covers):
        why = cannot or (sign_in.why_not() if name == rule.SIGN_IN else None)
        if why is not None:
            raise ChangeRefused(409, "engine_cannot", f"Not started. {rule.PERMISSIONS[name].title}: {why}.")
    return Start(kind, answer, own, typed, cannot is None, told.learning)
