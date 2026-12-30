"""The routes of :mod:`assurance.scan_permissions`, under ``/api/assurance/`` in a guard of their own.

- ``GET  scan-permissions/``: the defaults, who may change what, and which scans and systems differ.
- ``GET  scan-permissions/history/``: every change, the newest first. ``?permission=``, ``?scan=`` and
  ``?offset=`` narrow it.
- ``PUT  scan-permissions/defaults/<id>/``: the next default (administrators). ``end_own`` with an off
  sets the scans that have it on back to normal.
- ``GET  scan-permissions/scans/<uuid>/``: the panel of one scan the person may see.
- ``PUT  scan-permissions/scans/<uuid>/<id>/``: its own setting; ``on`` null is "Back to normal".
- ``PUT  scan-permissions/systems/<uuid>/<id>/``: a system's own setting of automatic tickets
  (administrators).

A refusal has a ``code`` and one sentence, and nothing is stored. None of these is a stop, and no stop
reads what they write (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.records.refusals import RecordRefused

from . import changing, rule, showing
from .changing import ChangeRefused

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
        return Response(showing.overview(request.user))


class DefaultView(_View):
    def put(self, request, permission):
        body = self.body("version", "on", "locked", "who_may", "why", "end_own")
        ending = body.get("end_own") is True and body.get("on") is False
        try:
            changing.change_default(request.user, permission, body)
        except ChangeRefused as refused:
            # Off already: then the scans that have it on are all there is to end.
            if not (ending and refused.code == "nothing_changed"):
                raise
        ended = 0
        if ending:
            differ = showing.scans_that_differ(request.user, permission, rule.Default(False))
            ended = changing.end_settings_of_scans(request.user, permission, [one["uuid"] for one in differ])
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
        return Response(showing.panel(request.user, scan))


class SystemSettingView(_View):
    def put(self, request, uuid, permission):
        from assurance.models import Deployment

        if not changing.is_admin(request.user):
            raise ChangeRefused(403, "administrators_only", "Only an administrator changes what holds for a system.")
        deployment = get_object_or_404(Deployment, uuid=uuid)
        changing.change_setting_of_system(request.user, deployment, permission, self.body("version", "on", "why"))
        return Response(showing.overview(request.user))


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
]
