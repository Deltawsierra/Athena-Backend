"""What was read from outside, beside one deployment: three reads
(:mod:`.outside_evidence`), and no write.

- ``GET deployments/<uuid>/economics/exploited-holes/``: which holes of its own the newest
  catalogue says are being exploited, since when, and whether a fix is out, installed or
  promised;
- ``GET deployments/<uuid>/economics/provider-outages/?from=&service=&event=``: how often a
  year and how long its declared providers were away, by their own word, and the statement a
  person may make with it at the scenario's occurrence route;
- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/exploited-holes/``: the events
  whose frequency was stated before such a hole was known.

Access is the scenario routes': a deployment the caller cannot see, or another's scenario, is
404. Guarded: a fault here leaves these three unserved. None is a stop, none sends a request,
and none changes a figure, a finding or a decision.
"""

from __future__ import annotations

from datetime import date

from django.urls import path
from django.utils import timezone
from rest_framework import permissions
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from . import outside_evidence as outside
from .api import _deployment
from .engine import parameter_set as pset
from .remediation_api import _engine_unavailable, _scenario
from .report_api import NO_STORE


def _query(request, *names: str) -> dict[str, str]:
    asked = request.query_params
    if set(asked) - set(names) or any(len(values) != 1 or not 0 < len(values[0]) <= 200 for _, values in asked.lists()):
        raise ValidationError({"code": "field_malformed", "detail": f"the query takes {list(names)}, each once"})
    return dict(asked.items())


class _Read(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def answer(self, document: dict) -> Response:
        return Response(document, headers={"Cache-Control": NO_STORE})


class ExploitedHolesView(_Read):
    def get(self, request, uuid):
        _query(request)
        return self.answer(outside.exploited_holes(_deployment(request, uuid), now=timezone.now()))


class ProviderOutagesView(_Read):
    def get(self, request, uuid):
        deployment, asked = _deployment(request, uuid), _query(request, "from", "service", "event")
        try:
            since = date.fromisoformat(asked["from"]) if "from" in asked else None
        except ValueError:
            raise ValidationError({"code": "field_malformed", "detail": "from is a day, as YYYY-MM-DD"}) from None
        try:
            return self.answer(outside.provider_outages(
                deployment, since=since, service=asked.get("service"), event=asked.get("event", "provider-outage")))
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()


class ScenarioExploitedHolesView(_Read):
    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        _query(request)
        return self.answer(outside.scenario_holes(found, now=timezone.now()))


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/exploited-holes/", ExploitedHolesView.as_view(),
         name="deployment-economics-exploited-holes"),
    path("deployments/<uuid:uuid>/economics/provider-outages/", ProviderOutagesView.as_view(),
         name="deployment-economics-provider-outages"),
    path("deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/exploited-holes/", ScenarioExploitedHolesView.as_view(),
         name="deployment-economics-scenario-exploited-holes"),
]
