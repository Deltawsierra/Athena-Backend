"""The routes of forecasts kept before their period, and held later against the ledger.

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves these three routes unserved and nothing else.

- ``GET  deployments/<uuid>/economics/forecasts/``: every forecast with what came of it, and how
  they fared over all finished periods, the made-up ones apart (:mod:`.forecasts`). It runs no
  simulation. ``POST``: ``{"scenario": uuid, "period": {"from": "2027-01-01", "length": "year"}}``
  keeps the result in force as the forecast of that ``quarter`` or ``year``; ``"origin":
  "made_up"`` keeps one that only exercises the arithmetic, for any period.
- ``POST deployments/<uuid>/economics/forecasts/<forecast>/complete/``: ``{"why": text}``, that
  every loss of the period is in the ledger; for a made-up period also what is made up,
  ``"events"`` and ``"cost"``.
- ``POST deployments/<uuid>/economics/forecasts/complete/<statement>/confirm/``: the second person.

The read lists under ``waiting`` the statements nobody has confirmed, of a period that takes
one still; a confirmation may name the digest read, as in :mod:`.stated_api`.

Access and refusals are :mod:`.stated_api`'s: what the caller cannot see is 404; an admin or an
analyst writes; confirming one's own statement is 403; a period that has begun is 400; no
approved result, a result without a spread and a period that is not over are 409. Fixing one may
draw a stored run once more, so it takes a run slot (:mod:`.capacity`) and is 503 where none is free.

None is a stop (``safety.stops.NOT_STOPS``), none asks an engine, and nothing a stop, a claim or
a release reads is written or read here.
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework.response import Response

from . import capacity
from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .models import FinancialScenario, LossForecast, PeriodConfirmation, PeriodStatement
from .stated_api import _differs, _own, _read_digest, _refused, _StatedView, _waiting


class ForecastsView(_StatedView):
    """The forecasts of a deployment and what came of them."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        from . import forecasts

        try:
            _currency.require_pinned()
            return Response({**forecasts.checks(deployment), "waiting": _statements_waiting(deployment, request.user)})
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()

    @capacity.capped
    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        scenario = _own(FinancialScenario, deployment, body.pop("scenario", None))
        if scenario is None:
            raise _refused("field_malformed", "a forecast is of one scenario: name it by its uuid")
        from . import forecasts

        return self._recorded(
            lambda: forecasts.fix_forecast(deployment, scenario, body, request.user), forecasts.served)


class ForecastCompleteView(_StatedView):
    """That a forecast's period is complete, or what is made up of it."""

    def post(self, request, uuid, forecast):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        found = get_object_or_404(LossForecast.objects.filter(deployment=deployment), uuid=forecast)
        return self._write(
            PeriodStatement(deployment=deployment, forecast=found, said=body, author=request.user),
            lambda row: _answer(found, {
                "uuid": str(row.uuid), "said": row.said, "stated_by": row.author_username,
                "stated_at": row.recorded_at.isoformat(), "confirmed_by": None}))


class ForecastCompleteConfirmView(_StatedView):
    """The second person of such a statement."""

    def post(self, request, uuid, entry):
        deployment = _deployment(request, uuid)
        digest = _read_digest(self._body(request))
        found = get_object_or_404(
            PeriodStatement.objects.filter(deployment=deployment).select_related("forecast"), uuid=entry)
        return _differs(found, digest) or self._write(
            PeriodConfirmation(deployment=deployment, statement=found, confirmer=request.user),
            lambda row: _answer(found.forecast, {
                "statement_uuid": str(found.uuid), "confirmed_by": row.confirmer_username,
                "confirmed_at": row.recorded_at.isoformat()}))


def _statements_waiting(deployment, reader) -> list[dict]:
    """The statements that could be confirmed now, newest first: none of a forecast that has a
    confirmed one, and none that does not verify or whose forecast does not."""
    settled = set(PeriodConfirmation.objects.filter(deployment=deployment)
                  .values_list("statement__forecast_id", flat=True))
    rows = PeriodStatement.objects.filter(deployment=deployment).select_related("forecast").order_by("-id")
    return [
        _answer(row.forecast, _waiting(row, reader))
        for row in rows if row.forecast_id not in settled and row.holds() and row.forecast.holds()
    ]


def _answer(forecast: LossForecast, said: dict) -> dict:
    """What was recorded, with the forecast it is of, and that it is made up where it is."""
    from .forecasts import MADE_UP_SAYS

    made_up = forecast.said["origin"] == "made_up"
    return {"forecast": str(forecast.uuid), "origin": forecast.said["origin"], "period": forecast.said["period"], **said,
            **({"statement": MADE_UP_SAYS} if made_up else {})}


_ROOT = "deployments/<uuid:uuid>/economics/forecasts"
urlpatterns = [
    path(f"{_ROOT}/", ForecastsView.as_view(), name="deployment-economics-forecasts"),
    path(f"{_ROOT}/<uuid:forecast>/complete/", ForecastCompleteView.as_view(),
         name="deployment-economics-forecast-complete"),
    path(f"{_ROOT}/complete/<uuid:entry>/confirm/", ForecastCompleteConfirmView.as_view(),
         name="deployment-economics-forecast-complete-confirm"),
]
