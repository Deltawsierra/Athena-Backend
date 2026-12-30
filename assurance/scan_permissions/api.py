"""The routes of :mod:`assurance.scan_permissions`, under ``/api/assurance/`` in a guard of their own.

- ``GET  scan-permissions/``: the defaults, who may change what, and which scans, systems and customers
  differ. ``?customer=<uuid>`` adds how each stands for one customer, asked now: the console asks it right
  before the assistant is given anything.
- ``GET  scan-permissions/history/``: every change, the newest first. ``?permission=``, ``?scan=`` and
  ``?offset=`` narrow it.
- ``PUT  scan-permissions/defaults/<id>/``: the next default (administrators). ``end_own`` with an off
  sets the scans, or the customers, that have it on back to normal.
- ``GET  scan-permissions/scans/<uuid>/``: the panel of one scan the person may see.
- ``PUT  scan-permissions/scans/<uuid>/<id>/``: its own setting; ``on`` null is "Back to normal".
- ``PUT  scan-permissions/systems/<uuid>/<id>/``: a system's own setting of automatic tickets
  (administrators).
- ``PUT  scan-permissions/customers/<uuid>/<id>/``: a customer's own setting of what the assistant may
  read, by the uuid the console knows the customer by.

A refusal has a ``code`` and one sentence, and nothing is stored. None of these is a stop, and no stop
reads what they write (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from uuid import UUID

from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.records.refusals import RecordRefused

from . import changing, rule, showing, signing
from .changing import ChangeRefused
from .models import ScanPermissionSetting as Setting

MAX_OFFSET = 100_000


class _View(APIView):
    permission_classes = [IsAuthenticated]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def handle_exception(self, exc):
        if isinstance(exc, (ChangeRefused, RecordRefused)):
            return Response({"code": exc.code, "detail": exc.reason, "stored": False}, status=exc.status)
        return super().handle_exception(exc)

    def scan(self, uuid):
        from pentest.views import scans_visible_to

        return get_object_or_404(scans_visible_to(self.request.user).select_related("engagement"), uuid=uuid)

    def body(self, *allowed: str) -> dict:
        body = self.request.data
        if not isinstance(body, dict):
            raise ChangeRefused(400, "malformed", "A change is one object.")
        unknown = sorted(str(name)[:60] for name in body if name not in allowed)
        if unknown:
            raise ChangeRefused(
                400, "field_unrecognised", f"A change takes {', '.join(allowed)}; not {', '.join(unknown[:5])}."
            )
        return body


class DefaultsView(_View):
    def get(self, request):
        asked = request.query_params.get("customer")
        if asked is None:
            return Response(showing.overview(request.user))
        try:
            customer = UUID(asked)
        except ValueError:
            raise ChangeRefused(400, "malformed", "customer is a customer's uuid.") from None
        return Response(
            {**showing.overview(request.user), "customer": showing.standing_of_customer(request.user, customer)}
        )


class DefaultView(_View):
    def put(self, request, permission):
        body = self.body("version", "on", "locked", "who_may", "why", "end_own")
        ending = body.get("end_own") is True and body.get("on") is False
        try:
            changing.change_default(request.user, permission, body)
        except ChangeRefused as refused:
            # Off already: then those that have it on are all there is to end.
            if not (ending and refused.code == "nothing_changed"):
                raise
        ended = 0
        if ending:
            subject = Setting.CUSTOMER if rule.PERMISSIONS[permission].of_a_customer else Setting.SCAN
            find = showing.customers_that_differ if subject == Setting.CUSTOMER else showing.scans_that_differ
            differ = find(request.user, permission, rule.Default(False))
            ended = changing.end_settings(request.user, subject, permission, [one["uuid"] for one in differ])
        return Response({**showing.overview(request.user), "ended": ended})


class HistoryView(_View):
    def get(self, request):
        asked = request.query_params
        permission = asked.get("permission")
        if permission is not None:
            permission = changing.permission_of(permission).id
        offset = asked.get("offset", "0")
        if not (offset.isascii() and offset.isdigit() and int(offset) <= MAX_OFFSET):
            raise ChangeRefused(400, "malformed", f"offset is a whole number up to {MAX_OFFSET}.")
        scan = None
        if asked.get("scan") is not None:
            try:
                scan = self.scan(asked["scan"])
            except (ValidationError, ValueError, TypeError):
                raise ChangeRefused(400, "malformed", "scan is a scan's uuid.") from None
        return Response(showing.history(request.user, permission=permission, scan=scan, offset=int(offset)))


class ScanView(_View):
    def get(self, request, uuid):
        return Response(showing.panel(request.user, self.scan(uuid)))


class ScanSettingView(_View):
    def put(self, request, uuid, permission):
        scan = self.scan(uuid)
        changing.change_setting_of_scan(request.user, scan, permission, self.body("version", "on", "why"))
        if permission in rule.SHIPS:
            signing.renew_of(scan)
        return Response(showing.panel(request.user, scan))


class SystemSettingView(_View):
    def put(self, request, uuid, permission):
        from assurance.models import Deployment

        if not changing.is_admin(request.user):
            raise ChangeRefused(403, "administrators_only", "Only an administrator changes what holds for a system.")
        deployment = get_object_or_404(Deployment, uuid=uuid)
        changing.change_setting_of_system(request.user, deployment, permission, self.body("version", "on", "why"))
        return Response(showing.overview(request.user))


class CustomerSettingView(_View):
    def put(self, request, uuid, permission):
        body = self.body("version", "on", "why")
        changing.change_setting_of_customer(request.user, uuid, permission, body)
        return Response(
            {**showing.overview(request.user), "customer": showing.standing_of_customer(request.user, uuid)}
        )


urlpatterns = [
    path("scan-permissions/", DefaultsView.as_view(), name="scan-permissions"),
    path("scan-permissions/history/", HistoryView.as_view(), name="scan-permissions-history"),
    path("scan-permissions/defaults/<slug:permission>/", DefaultView.as_view(), name="scan-permissions-default"),
    path("scan-permissions/scans/<uuid:uuid>/", ScanView.as_view(), name="scan-permissions-scan"),
    path(
        "scan-permissions/scans/<uuid:uuid>/<slug:permission>/",
        ScanSettingView.as_view(),
        name="scan-permissions-scan-setting",
    ),
    path(
        "scan-permissions/systems/<uuid:uuid>/<slug:permission>/",
        SystemSettingView.as_view(),
        name="scan-permissions-system-setting",
    ),
    path(
        "scan-permissions/customers/<uuid:uuid>/<slug:permission>/",
        CustomerSettingView.as_view(),
        name="scan-permissions-customer-setting",
    ),
]
