"""The rule map's two routes, for administrators only.

- ``GET /api/assurance/rule-map/``: the map this installation is switched on with, and the
  state of each of its rules today. Switched off, as delivered, it says so and shows
  nothing. A map that cannot be read says why and shows no row.
- ``GET /api/assurance/rule-map/export/?output=pdf|json``: the same as a document
  (:mod:`assurance.rule_map_export`). One is made at a time in a process.

Both read a file kept in memory after its first read, and no table. Neither writes, and
neither is a stop (``safety.stops.NOT_STOPS``). This module does nothing at import but
define its views; ``assurance.urls`` includes it guarded.
"""

from __future__ import annotations

import logging
import threading

from django.http import HttpResponse
from django.urls import path
from django.utils import timezone
from rest_framework import permissions
from rest_framework.response import Response
from rest_framework.views import APIView

from . import rule_map
from .inert_export import disposition
from .views import _is_admin

logger = logging.getLogger(__name__)

NO_STORE = "no-store"
OUTPUTS = ("pdf", "json")
SWITCHED_OFF = "No map is recorded on this installation. It is switched off as delivered."

_making = threading.BoundedSemaphore(1)


class IsAdmin(permissions.IsAuthenticated):
    message = "Only an administrator reads the rule map."

    def has_permission(self, request, view):
        return super().has_permission(request, view) and _is_admin(request.user)


def _now() -> dict | None:
    """The map as it reads today, or ``None`` when it is switched off."""
    loaded = rule_map.load()
    if loaded is None:
        return None
    document, digest = loaded
    return rule_map.served(document, digest, timezone.now().date())


def _refusal(code: str, detail: str, status: int) -> Response:
    return Response({"code": code, "detail": detail}, status=status)


class _RuleMapAPIView(APIView):
    permission_classes = [IsAdmin]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = NO_STORE
        response["X-Content-Type-Options"] = "nosniff"
        return response


class RuleMapView(_RuleMapAPIView):
    def get(self, request):
        try:
            served = _now()
        except rule_map.RuleMapUnreadable as exc:
            return Response({"switched_on": True, "unreadable": {"code": exc.code, "detail": str(exc)}})
        return Response(served or {"switched_on": False, "detail": SWITCHED_OFF})


class RuleMapExportView(_RuleMapAPIView):
    def perform_content_negotiation(self, request, force=False):
        # The document is chosen by ``?output=``, never by the Accept header.
        return super().perform_content_negotiation(request, force=True)

    def get(self, request):
        output = request.query_params.get("output", "pdf")
        if output not in OUTPUTS or len(request.query_params.getlist("output")) > 1:
            return _refusal("output_unknown", f"output is one of {', '.join(OUTPUTS)}.", 400)
        try:
            served = _now()
        except rule_map.RuleMapUnreadable as exc:
            return _refusal("rule_map_unreadable", f"The map cannot be read, so nothing is exported. {exc}", 409)
        if served is None:
            return _refusal("rule_map_off", SWITCHED_OFF, 409)
        if not _making.acquire(blocking=False):
            refused = _refusal("export_busy", "Another export is being made. Ask again in a few seconds.", 503)
            refused["Retry-After"] = "5"
            return refused
        try:
            from . import rule_map_export

            body = rule_map_export.render_pdf(served) if output == "pdf" else rule_map_export.json_bytes(served)
            stem = rule_map_export.file_stem(served)
        finally:
            _making.release()
        logger.info("rule map version %s (%s) exported as %s by account %s; rules: %s",
                    served["map_version"], served["digest"], output, request.user.pk,
                    ", ".join(f"{rule['id']} {rule['state']}" for rule in served["rules"]))
        response = HttpResponse(body, content_type="application/pdf" if output == "pdf" else "application/json")
        response["Content-Disposition"] = disposition(stem, output)
        return response


urlpatterns = [
    path("rule-map/", RuleMapView.as_view(), name="rule-map"),
    path("rule-map/export/", RuleMapExportView.as_view(), name="rule-map-export"),
]
