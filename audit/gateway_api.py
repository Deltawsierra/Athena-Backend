"""The gateway's routes, under ``/api/audit/gateway/``.

- ``GET  ``: whether this service's gateway blocks or watches, why, since when, by whom and
  until when; the list it may refuse by; what was seen while it watched; the records and the
  signatures that count; and the last changes. An admin or an analyst reads it.
- ``POST records/`` (an admin): draw up a record: ``{"blocks": [...], "days": 30}``. It turns
  nothing on. The answer has the document and, for each approver, the draft that person signs
  on their own machine with their own key.
- ``POST records/<uuid>/signatures/`` (an admin or an analyst): hand over what one person
  signed. Who signed is the key's to say, never the session's.
- ``POST watch/`` (an admin, an analyst, or the failsafe service token): turn blocking off, at
  once. ONE person, no signature, no reason asked. It is a stop (``safety.stops``).
"""

from __future__ import annotations

import contextlib
import logging
import secrets
from datetime import timedelta

from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Max, Min
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.decorators import method_decorator
from mythos_core import approval_statement as signed
from rest_framework import status
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst
from safety.limit import NOT_IN_FORCE_HEADERS, STOP_WAITS_AT_MOST_SECONDS, lock_refused, say_owed, waiting_at_most

from . import gateway_mode as mode
from . import gateway_record as gr
from .models import GatewayModeChange, GatewayRecord, GatewaySignature, GatewayWatched

SHOWN = 20


def _ref(user) -> str:
    return f"user:{user.pk}"


def watched(rules_digest: str | None) -> dict:
    """What was seen under ``rules_digest``: at least so much, since a process that ends loses
    its last quarter of an hour. ``None`` where the engine has not named its rules."""
    if rules_digest is None:
        return {"rules_digest": None, "days": 0, "judged": 0, "types": {}, "reads": "not known"}
    rows = GatewayWatched.objects.filter(rules_digest=rules_digest)
    days, judged, routes = set(), 0, {kind: {} for kind in gr.TYPES}
    for row in rows.only("since", "until", "judged", "matched").iterator():
        days |= {row.since.date(), row.until.date()}
        judged += row.judged
        for kind, by_route in row.matched.items():
            for route, count in by_route.items():
                routes[kind][route] = routes[kind].get(route, 0) + count
    span = rows.aggregate(first=Min("since"), last=Max("until"))
    return {
        "rules_digest": rules_digest, "days": len(days), "judged": judged,
        "from": None if span["first"] is None else signed.spelled_instant(span["first"]),
        "to": None if span["last"] is None else signed.spelled_instant(span["last"]),
        # One case is one route: a hundred requests to one page are one case.
        "types": {kind: {"requests": sum(by.values()), "cases": len(by)} for kind, by in routes.items()},
        "reads": f"at least {judged} requests on {len(days)} days" if judged else "not known",
    }


def _signatures(record: GatewayRecord, at) -> list[dict]:
    try:
        keyring, _tenant = mode.approvers(at)
    except mode.ApproversUnreadable:
        keyring = None
    rows = []
    for row in GatewaySignature.objects.filter(record=record).order_by("id"):
        why = "approvers_unreadable" if keyring is None else gr.why_not_counted(
            row.envelope, record.document, keyring, at=at)
        rows.append({
            "approver": row.approver, "key_id": row.key_id, "received_at": row.received_at, "counts": why is None,
            "why_not": why})
    return rows


def _said(standing: gr.Standing) -> dict:
    return {
        "mode": standing.mode, "blocking": bool(standing), "why": standing.why, "says": gr.WHY[standing.why],
        "blocks": None if standing.blocks is None else list(standing.blocks) if standing else [],
        "signed_by": list(standing.signers), "starts_at": standing.starts_at, "ends_at": standing.ends_at,
        "record": standing.record or None,
    }


class GatewayView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrAnalyst]

    def get(self, request):
        at = timezone.now()
        by_record = mode.read(at)
        setting = mode.setting_says_watch()
        now = gr.watching("setting_says_watch") if setting else by_record
        changes = list(GatewayModeChange.objects.exclude(why=mode.BEFORE_RECORDS).order_by("-id")[:SHOWN])
        records = GatewayRecord.objects.order_by("-id")[:SHOWN]
        return Response({
            **_said(now),
            # What the record alone says: the same, unless the setting says to watch.
            "by_the_record": _said(by_record),
            "since": changes[0].at if changes and changes[0].mode == now.mode else None,
            "watched": watched(mode.rules_now()),
            "records": [
                {"uuid": str(row.uuid), "digest": row.digest, "document": row.document, "drafted_at": row.drafted_at,
                 "drafted_by": row.drafted_by_ref, "signatures": _signatures(row, at)} for row in records],
            "changes": [
                {"at": row.at, "mode": row.mode, "why": row.why, "says": gr.WHY.get(row.why, row.why), "by": row.by,
                 "record": row.record_digest or None} for row in changes],
        }, headers={"Cache-Control": "no-store"})


def _refused(code: str, detail: str, answer=status.HTTP_409_CONFLICT):
    return Response({"code": code, "detail": detail, "recorded": False}, status=answer)


class GatewayRecordsView(APIView):
    permission_classes = [IsAuthenticated, IsAdmin]

    def post(self, request):
        body = request.data
        if not isinstance(body, dict) or set(body) - {"blocks", "days"} or "blocks" not in body:
            raise ValidationError({"body": "takes blocks, a list, and days, a number"})
        blocks, days = body["blocks"], body.get("days", 30)
        if not isinstance(blocks, list) or not blocks or any(one not in gr.TYPES for one in blocks if isinstance(one, str)) \
                or not all(isinstance(one, str) for one in blocks):
            raise ValidationError({"blocks": f"a list of one or more of {', '.join(gr.TYPES)}"})
        if type(days) is not int or not 1 <= days <= gr.MAX_DAYS:
            raise ValidationError({"days": f"a whole number from 1 to {gr.MAX_DAYS}"})
        now = timezone.now()
        try:
            keyring, tenant = mode.approvers(now)
        except mode.ApproversUnreadable as refused:
            return _refused("approvers_unreadable", str(refused))
        rules = mode.rules_now()
        seen = watched(rules)
        if rules is None:
            return _refused("rules_not_known", "the engine has not said which rules it judges by, so nobody can sign for them")
        if seen["days"] < gr.WATCHED_DAYS:
            return _refused(
                "not_watched_long_enough",
                f"these rules were watched on {seen['days']} days, and nobody signs for one watched on fewer than "
                f"{gr.WATCHED_DAYS}")
        document = {
            "schema": gr.SCHEMA, "audience": keyring.audience, "tenant": tenant, "gateway": gr.GATEWAY,
            "blocks": sorted(set(blocks)), "rules_digest": rules,
            "watched": {**{name: seen[name] for name in ("from", "to", "days", "judged")},
                        "types": {kind: seen["types"][kind] for kind in sorted(set(blocks))}},
            "starts_at": signed.spelled_instant(now), "ends_at": signed.spelled_instant(now + timedelta(days=days)),
            "drafted_by": _ref(request.user), "nonce": secrets.token_hex(16),
        }
        gr.check(document)
        with transaction.atomic():
            row = GatewayRecord(document=document, digest=gr.digest(document), drafted_by_ref=_ref(request.user))
            row.save()
        may_sign = [
            one.name for one in keyring.approvers()
            if one.tenant == tenant and one.status == signed.ACTIVE and gr.OBLIGATION in one.obligations]
        return Response({
            "recorded": True, "uuid": str(row.uuid), "digest": row.digest, "document": document, "blocking": False,
            "signatures_needed": gr.SIGNERS_NEEDED, "drafts": {name: gr.draft(document, name) for name in may_sign},
        }, status=status.HTTP_201_CREATED)


class GatewaySignaturesView(APIView):
    permission_classes = [IsAuthenticated, IsAdminOrAnalyst]

    def post(self, request, record):
        row = get_object_or_404(GatewayRecord, uuid=record)
        body = request.data
        if not isinstance(body, dict) or set(body) != {"envelope"}:
            raise ValidationError({"body": "takes envelope, what the core's sign command printed under that name"})
        now = timezone.now()
        try:
            keyring, _tenant = mode.approvers(now)
        except mode.ApproversUnreadable as refused:
            return _refused("approvers_unreadable", str(refused))
        why = gr.why_not_counted(body["envelope"], row.document, keyring, at=now)
        if why is not None:
            return _refused(why, "this is not one enrolled approver's yes to this record, as it stands now")
        verdict = signed.verify_statement(body["envelope"], keyring)
        try:
            with transaction.atomic():
                GatewaySignature(
                    record=row, envelope=body["envelope"], key_id=verdict.key_id, approver=verdict.statement["approver"],
                    received_from_ref=_ref(request.user)).save()
        except IntegrityError:
            return _refused("already_signed", "that key has signed this record already")
        # This process blocks from its next request where two have signed; the others within a second.
        standing = mode.refresh()
        with contextlib.suppress(Exception):
            mode.write_change(gr.watching("setting_says_watch") if mode.setting_says_watch() else standing)
        return Response(
            {"recorded": True, "by_the_record": _said(standing), "setting_says_watch": mode.setting_says_watch()},
            status=status.HTTP_201_CREATED)


class GatewayWatchView(APIView):
    """Turn blocking off. A stop: this process watches from its next request, before anything
    is read or written, and the row then tells the others within a second."""

    permission_classes = [IsAuthenticated, IsAdminOrAnalyst]

    @method_decorator(transaction.non_atomic_requests)
    def dispatch(self, request, *args, **kwargs):
        with waiting_at_most(STOP_WAITS_AT_MOST_SECONDS):
            return super().dispatch(request, *args, **kwargs)

    def post(self, request):
        at = mode.turn_off_here(_ref(request.user))
        saved = True
        try:
            mode.write_off()
        except DatabaseError as exc:
            saved = False
            if lock_refused(exc):
                say_owed("turning the gateway's blocking off")
            else:
                logging.getLogger(__name__).error("The gateway's off could not be written (%s)", type(exc).__name__)
        if saved:
            return Response({"blocking": False, "in_force": True, "saved": True, "since": at})
        return Response({
            "blocking": False, "in_force": True, "saved": False, "owed": True, "since": at,
            "detail": "The process that answered this only watches now. It could not write that down yet, so another "
                      "process of this service may still block, and so would a restart. It tries again every second. "
                      "Send this again to reach another process.",
        }, status=status.HTTP_503_SERVICE_UNAVAILABLE, headers=NOT_IN_FORCE_HEADERS)
