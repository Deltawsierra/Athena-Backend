"""The claims-file routes, mounted under ``/api/claims-files/``.

- ``POST <subject>/versions``: record the signed envelope in the body (201), or refuse it
  by its code with nothing recorded.
- ``GET <subject>/current``: the newest version, and the state it reads in.
- ``GET <subject>/versions/<n>``: one version as recorded, and the state it reads in.

Admins only, reads too: a file holds internal lines, the ids of the evidence behind each
and the names of who moved it. ``<subject>`` is ``product``, or ``deployment:`` and the
deployment's uuid. Every answer carries ``Cache-Control: no-store``. No route here is a
stop (``safety.stops.NOT_STOPS``).

This module loads with the URL configuration, so it does not load the core's format: each
use imports it, and a format that cannot be loaded is the refusal ``format_unavailable``.
"""

from __future__ import annotations

from django.http import QueryDict
from mythos_core import strict
from rest_framework import permissions, status
from rest_framework.exceptions import UnsupportedMediaType
from rest_framework.parsers import BaseParser
from rest_framework.response import Response
from rest_framework.views import APIView

from assurance.views import _is_admin

from .reading import newest, numbered
from .recording import ClaimsFileRefused, deployment_of, record, require_format


class RawEnvelopeParser(BaseParser):
    """The body's bytes as they came, one past the bound at most: the core's strict reader
    decodes them, and it refuses what a JSON parser would let through."""

    media_type = "application/json"

    def parse(self, stream, media_type=None, parser_context=None):
        from mythos_core import claims_file as cf

        return stream.read(cf.MAX_ENVELOPE_BYTES + 1)


class IsAdmin(permissions.IsAuthenticated):
    message = "Only an admin reads or records a claims file."

    def has_permission(self, request, view):
        return super().has_permission(request, view) and _is_admin(request.user)


class ClaimsFileView(APIView):
    permission_classes = [IsAdmin]
    parser_classes = [RawEnvelopeParser]

    def initial(self, request, *args, **kwargs):
        # Who may ask is decided first.
        super().initial(request, *args, **kwargs)
        require_format()

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def handle_exception(self, exc):
        if isinstance(exc, ClaimsFileRefused):
            return Response(
                {"code": exc.code, "detail": exc.reason, "refusals": exc.refusals, "recorded": False},
                status=exc.status,
            )
        return super().handle_exception(exc)


def _served(subject, row, reading) -> dict:
    """A version with the state it reads in. The state is what a reader acts on: the
    envelope is served in every state, as recorded."""
    envelope = None
    if row is not None:
        try:
            envelope = strict.loads(row.envelope)
        except strict.StrictRefused:
            pass  # The state says it cannot be read.
    return {
        "subject": subject,
        "state": reading.state,
        "reasons": list(reading.reasons),
        # For a file that only a rule made stricter since it was signed refuses: what to do.
        "way_out": reading.way_out,
        "evidence_no_longer_stands": list(reading.fallen),
        "version": None if row is None else row.version,
        "digest": None if row is None else row.digest,
        "supersedes": None if row is None else row.supersedes,
        "recorded_at": None if row is None else row.recorded_at,
        "recorded_by": None if row is None else row.recorded_by_username,
        "envelope": envelope,
    }


class VersionsView(ClaimsFileView):
    def post(self, request, subject):
        from mythos_core import claims_file as cf

        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            declared = 0
        if declared > cf.MAX_ENVELOPE_BYTES:
            raise ClaimsFileRefused("envelope_too_large", f"an envelope is at most {cf.MAX_ENVELOPE_BYTES} bytes")
        raw = request.data
        if isinstance(raw, QueryDict):
            # A form, already read by something in front of this route.
            raise UnsupportedMediaType(request.content_type)
        # No body at all is handed over as no bytes, and refused as not JSON.
        row = record(subject, raw or b"", by=request.user)
        return Response(
            {"recorded": True, "subject": row.subject, "version": row.version, "digest": row.digest},
            status=status.HTTP_201_CREATED,
        )


class CurrentView(ClaimsFileView):
    def get(self, request, subject):
        deployment_of(subject)
        return Response(_served(subject, *newest(subject)))


class VersionView(ClaimsFileView):
    def get(self, request, subject, version):
        deployment_of(subject)
        row, reading = numbered(subject, version)
        if reading.state == "missing":
            raise ClaimsFileRefused("version_not_recorded", "that version is not recorded")
        return Response(_served(subject, row, reading))
