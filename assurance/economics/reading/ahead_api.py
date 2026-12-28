"""What published changes and new duties mean for one deployment (:mod:`.ahead`): four routes
under ``deployments/<uuid>/economics/``.

- ``GET insurance-watch/``: each stated policy, the published changes to ask about before it
  renews, and what rests on it;
- ``GET about/``: what the deployment's people state of it; ``POST``: a newer statement of its
  industry, countries and kinds of system;
- ``GET duties/``: each published duty to report, and whether it may concern the deployment;
- ``GET dates-ahead/``: renewals and duties of the next 12 months, the nearest first.

Access is the parameter-set routes' (:mod:`assurance.economics.api`): a deployment the caller cannot see is 404,
and an admin or an analyst writes. Guarded: a fault here leaves these routes unserved and
nothing else. None is a stop, sends anything or changes a figure.
"""

from __future__ import annotations

from django.urls import path
from django.utils import timezone
from rest_framework.response import Response

from ..api import _deployment, _table_unavailable
from ..engine import currency as _currency
from ..stated_api import _StatedView
from . import ahead
from .watch_models import AboutDeployment


def _today():
    return timezone.now().date()


class InsuranceWatchView(_StatedView):
    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        try:
            _currency.require_pinned()
            return Response(ahead.insurance_document(deployment, _today()))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()


class AboutDeploymentView(_StatedView):
    def get(self, request, uuid):
        return Response(ahead.about_document(_deployment(request, uuid)))

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        row = AboutDeployment(deployment=deployment, author=request.user, said=self._body(request))
        return self._write(row, lambda kept: ahead.about_document(deployment))


class DutiesView(_StatedView):
    def get(self, request, uuid):
        return Response(ahead.duties_document(_deployment(request, uuid)))


class DatesAheadView(_StatedView):
    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        try:
            _currency.require_pinned()
            return Response(ahead.dates_document(deployment, _today()))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()


_ROOT = "deployments/<uuid:uuid>/economics"
urlpatterns = [
    path(f"{_ROOT}/insurance-watch/", InsuranceWatchView.as_view(), name="deployment-economics-insurance-watch"),
    path(f"{_ROOT}/about/", AboutDeploymentView.as_view(), name="deployment-economics-about"),
    path(f"{_ROOT}/duties/", DutiesView.as_view(), name="deployment-economics-duties"),
    path(f"{_ROOT}/dates-ahead/", DatesAheadView.as_view(), name="deployment-economics-dates-ahead"),
]
