"""What a retest may do, signed before the console asks the engine for it.

``POST /api/pentest/retests/permissions/``: ``{"url", "engagement_id", "scan"?, "test_type"?, "sign_in"?}``. ``url`` is
the address of the finding, ``scan`` the scan that found it, and ``sign_in`` ``{"on": true, "why"}`` where the
retest signs in. Answered 201 ``{"launch_id", "permissions"}``: the console sends the set with the retest, under that
launch id. Each is good for one retest, so whoever has to send it again asks again; no person is asked twice.

It is refused where the engagement does not authorise the address, and where its kind of test or a retest is off or
cannot be read. Where the engine does not take signed permissions, or no key signs them here yet, a retest that signs
in is refused, and a plain one goes as it did before there were sets: 200 ``{"launch_id": null, "permissions": null,
"why"}``. An engine that was told to require a set refuses it itself. A sign-in typed for a retest does not pass here; the console hands it to the engine.

It starts nothing and sends nothing. No stop comes here.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from django.core.exceptions import ValidationError
from django.db import DatabaseError
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.permissions import IsAdminOrAnalyst
from ai_engine.services.cyberengine_client import CyberEngineClient
from assurance.incident_scope import person_ref
from assurance.records.refusals import RecordRefused

from . import rule, signing, starting
from .asking import default_of, read, reading
from .changing import ChangeRefused, _why, refused_on

if TYPE_CHECKING:
    from mythos_core.scan_permissions import Decision


def _refuse(status: int, code: str, why: str) -> ChangeRefused:
    return ChangeRefused(status, code, f"Not started. {why}")


def _scan(user, asked: object):
    from pentest.views import scans_visible_to

    if asked in (None, ""):
        return None
    try:
        found = scans_visible_to(user).defer("engine_response").filter(uuid=asked).first()
    except (ValidationError, ValueError, TypeError):
        found = None
    if found is None:
        raise _refuse(404, "no_such_scan", "The scan that found this is not on record here.")
    return found


def _set_of(user, data) -> signing.ScanPermissionSet | str:
    """The signed set of this retest, or why a plain one goes without."""
    from pentest.views import authorise_target, target_is_out_of_bounds

    url = data.get("url")
    outside = target_is_out_of_bounds(url) if isinstance(url, str) and url else "the address of the finding is missing"
    if outside:
        raise _refuse(400, "malformed", outside)
    _engagement, why = authorise_target(user, data.get("engagement_id"), url)
    if why:
        raise _refuse(403, "not_authorised", why)
    scan = _scan(user, data.get("scan"))
    asked = starting.asked_of({rule.SIGN_IN: data["sign_in"]} if data.get("sign_in") else None, rule.RETEST)
    own = {name: True for name, (on, _why) in asked.items() if on}
    try:
        with reading():
            kind = read(starting.kind_of(data.get("test_type")))
        holds = signing.what_holds(scan, own=own, host=signing.host_of(url), learning=True)
        default = default_of(rule.SIGN_IN)
    except (DatabaseError, LookupError, TypeError, ValueError, AttributeError):
        raise ChangeRefused(409, "permissions_not_read", starting.UNREAD) from None
    named = starting.kind_of(data.get("test_type"))
    needed: list[tuple[str, Decision]] = [(named, kind), (rule.RETEST, holds[rule.RETEST])]
    why = ""
    if own:
        if not default.on:
            refusal = refused_on(user, rule.SIGN_IN, default)
            if refusal is not None:
                raise _refuse(refusal.status, refusal.code, f"{rule.PERMISSIONS[rule.SIGN_IN].title}: {refusal.reason}")
            why = _why(asked[rule.SIGN_IN][1], needed=True)
        needed.append((rule.SIGN_IN, holds[rule.SIGN_IN]))
    for name, answer in needed:
        if not answer.on:
            raise _refuse(409, "permission_off", f"{rule.PERMISSIONS[name].title}: {rule.said(answer)}.")
    try:
        told = signing.engine_says(CyberEngineClient.from_settings())
    except RuntimeError:
        told = signing.Told("No engine is set up")
    if not told.learning:
        del holds[signing.LEARNING]
    cannot = told.why or signing.not_named(url)
    if cannot is not None:
        if not own:
            return cannot
        raise _refuse(409, "engine_cannot", f"{rule.PERMISSIONS[rule.SIGN_IN].title}: {cannot}.")
    try:
        return signing.first(
            f"athena-backend-retest-{uuid.uuid4()}", signing.host_of(url), holds, scan_ref=scan.uuid if scan else None,
            retest=True, asked_by_ref=person_ref(user.pk), why=why,
        )
    except (DatabaseError, signing.NoKey, ValueError) as exc:
        signing.logger.error("the set of a retest could not be signed: %s", type(exc).__name__)
        raise ChangeRefused(409, "permissions_not_kept", "Not started. What this retest may do could not be stored. Try again shortly.") from None


@api_view(["POST"])
@permission_classes([IsAdminOrAnalyst])
def permit_a_retest(request):
    from pentest.views import body_is_not_an_object

    bad = body_is_not_an_object(request)
    if bad:
        return bad
    try:
        row = _set_of(request.user, request.data)
    except (ChangeRefused, RecordRefused) as refused:
        return Response({"error": refused.reason, "reason": refused.code}, status=refused.status)
    if isinstance(row, str):
        return Response({"launch_id": None, "permissions": None, "why": row}, headers={"Cache-Control": "no-store"})
    return Response(
        {"launch_id": row.launch_id, "permissions": row.envelope}, status=201, headers={"Cache-Control": "no-store"}
    )
