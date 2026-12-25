"""The route of what abuse costs, in four columns (``docs/economics/spec-v1.md``, section 39).

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves this one route unserved and nothing else -- not the other economics
routes, not the URLconf, not a stop.

- ``POST deployments/<uuid>/economics/abuse-costs/``: the figures the customer states for a
  period and, where the body names a scenario version, that version's own run, as the four
  columns of :mod:`.abuse_costs`: money really spent, load avoided, the loss from the model
  and what the defence costs, never added. Canonical JSON with its own digest, answered
  ``no-store`` and ``nosniff``.

It is a POST because the figures come in its body. IT RECORDS NOTHING: no row is written, no
engine is asked and nothing is signed, so every account that may read the deployment may ask,
as it may read the exposure report. Who may approve a scenario version is unchanged: a version
that is not approved now reads not known, with the reason.

Access is the parameter-set routes' (:mod:`.api`): a signed-in account; a deployment the
caller cannot see, and a scenario version of another deployment, are 404. The body is strict
JSON of at most 64 KiB (413 on the declared length, and the parser never reads past it). A
figure the rules refuse is 400 with its code. While economics cannot read its currency table
the answer is 503.

It is not a stop (``safety.stops.NOT_STOPS``), reads nothing a stop or the decision reads and
holds no lock. The document's module is imported inside the view: nothing Django loads at start
imports it.
"""

from __future__ import annotations

import uuid as _uuid

from django.http import HttpResponse, QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework import permissions
from rest_framework.exceptions import UnsupportedMediaType, ValidationError
from rest_framework.views import APIView

from .api import MAX_BODY_BYTES, BodyTooLarge, StrictJSONParser, _deployment, _table_unavailable
from .engine import currency as _currency
from .engine.money import MoneyRefused
from .models import FinancialScenario

NO_STORE = "no-store"


def _refused(code: str, detail: str) -> ValidationError:
    return ValidationError({"code": code, "detail": detail})


class AbuseCostsView(APIView):
    """What abuse costs a deployment in four columns, from the figures in the body and the run
    of the scenario version it names. Records nothing."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ValidationError({"detail": "Content-Length is not a number"}) from None
        if declared > MAX_BODY_BYTES:
            raise BodyTooLarge()
        body = request.data
        if isinstance(body, QueryDict):
            raise UnsupportedMediaType(request.content_type)
        from . import abuse_costs, report

        try:
            wanted = abuse_costs.parse_request(body)
            served = abuse_costs.document(deployment, wanted, self._version(deployment, wanted.scenario))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except MoneyRefused as refused:
            raise _refused(refused.code, refused.detail or str(refused)) from None
        response = HttpResponse(report.canonical_bytes(served), content_type="application/json")
        response["X-Content-Type-Options"] = "nosniff"
        response["Cache-Control"] = NO_STORE
        return response

    @staticmethod
    def _version(deployment, named: str | None) -> FinancialScenario | None:
        """The deployment's own scenario version, or 404: another deployment's is never found."""
        if named is None:
            return None
        try:
            wanted = _uuid.UUID(named)
        except ValueError:
            raise _refused("field_malformed", "scenario is a scenario version's uuid") from None
        return get_object_or_404(FinancialScenario, deployment=deployment, uuid=wanted)


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/abuse-costs/",
        AbuseCostsView.as_view(),
        name="deployment-economics-abuse-costs",
    ),
]
