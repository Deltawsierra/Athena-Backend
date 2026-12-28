"""The record that turns the gateway's blocking on, over HTTP: an admin draws one up, and each of
two enrolled people signs it with a key of their own, which this service never holds.

    POST /api/audit/gateway/records/                     draw one up (admin); it turns nothing on
    POST /api/audit/gateway/records/<uuid>/signatures/   take one person's signature

How the gateway stands, and the press that turns blocking off, are :mod:`audit.gateway_views`.
"""

from __future__ import annotations

import contextlib
import secrets
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.db.models import Max, Min
from django.shortcuts import get_object_or_404
from django.utils import timezone
from mythos_core import approval_statement as signed
from rest_framework import status
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst
from safety import gateway

from . import gateway_approval as approval
from . import gateway_record as gr
from .models import GatewayRecord, GatewaySignature, GatewayWatched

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
        keyring, _tenant = approval.approvers(at)
    except approval.ApproversUnreadable:
        keyring = None
    rows = []
    for row in GatewaySignature.objects.filter(record=record).order_by("id"):
        why = "approvers_unreadable" if keyring is None else gr.why_not_counted(
            row.envelope, record.document, keyring, at=at)
        rows.append({
            "approver": row.approver, "key_id": row.key_id, "received_at": row.received_at, "counts": why is None,
            "why_not": why})
    return rows


def how_it_stands(standing: gr.Standing) -> dict:
    """A standing in words, for a reader."""
    return {
        "why": standing.why, "says": gr.WHY[standing.why],
        # What it may refuse: nothing while it watches, and no list where a setting alone turned it on.
        "types": None if standing.blocks is None else list(standing.blocks) if standing else [],
        "approved_by": list(standing.signers) if standing else [], "signed_by": list(standing.signers),
        "starts_at": standing.starts_at, "ends_at": standing.ends_at, "record": standing.record or None,
    }


def records(at) -> list[dict]:
    """The records, newest first, each with who signed and whether that counts now."""
    return [
        {"uuid": str(row.uuid), "digest": row.digest, "document": row.document, "drafted_at": row.drafted_at,
         "drafted_by": row.drafted_by_ref, "signatures": _signatures(row, at)}
        for row in GatewayRecord.objects.order_by("-id")[:SHOWN]]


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
            keyring, tenant = approval.approvers(now)
        except approval.ApproversUnreadable as refused:
            return _refused("approvers_unreadable", str(refused))
        rules = approval.rules_now()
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
            keyring, _tenant = approval.approvers(now)
        except approval.ApproversUnreadable as refused:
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
        with contextlib.suppress(Exception):  # the signature is recorded, and the keeper reads it too
            gateway.look()
            gateway.say_how_it_stands()
        by_record = gateway.standing(True)
        return Response({
            "recorded": True, "by_the_record": {"blocking": bool(by_record), **how_it_stands(by_record)},
            "allowed_by_setting": not gateway.watches_by_setting(), "mode": gateway.mode(),
        }, status=status.HTTP_201_CREATED)
