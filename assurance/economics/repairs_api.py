"""The best repairs for a given sum: three routes (:mod:`.repairs`, spec section 48).

- ``GET deployments/<uuid>/economics/repairs/``: the lists of repair options recorded for this
  deployment, newest first.
- ``POST`` there: records a list a person typed in, append-only (201), or says why not.
- ``POST deployments/<uuid>/economics/repairs/<list uuid>/best/``: which of its options to buy
  with ``budget`` over ``years`` (one to five), ``seed`` and ``policy`` as a simulate request
  names them. It draws, so it takes one of the host's economics run slots
  (:mod:`.capacity`) and answers under one deadline; it records nothing, and the same question
  on the same records gives the same bytes.

Access is the mitigation routes': a deployment the caller cannot see, or a list of another one,
is 404; only an admin or an analyst records or asks. Guarded: a fault here leaves these routes
unserved and nothing else. None is a stop, and no stop reads what is recorded here.
"""

from __future__ import annotations

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework.response import Response

from . import capacity, report
from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .engine import parameter_set as pset
from .engine import repairs as engine_repairs
from .models import RepairList
from .remediation_api import _engine_unavailable, _refused
from .report_api import (
    NO_STORE,
    REQUEST_BUDGET_SECONDS,
    SIMULATION_POLICIES,
    parse_simulate,
)
from .stated_api import _StatedView

#: The policy a question is worked out on where none is named: many sets are drawn, not one.
DEFAULT_POLICY = "quick_10k"
MOST_LISTS = 50


def _served(row: RepairList) -> dict:
    return {"list": str(row.uuid), "digest": row.content_digest, "by": row.author_username,
            "recorded_at": row.recorded_at.isoformat(), "verified": row.holds(), "said": row.said}


class RepairListsView(_StatedView):
    def get(self, request, uuid):
        rows = RepairList.objects.filter(deployment=_deployment(request, uuid)).order_by("-id")
        return Response({"lists": [_served(row) for row in rows[:MOST_LISTS]], "recorded": rows.count()})

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        row = RepairList(deployment=deployment, author=request.user, said=self._body(request))
        try:
            return self._write(row, _served)
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()


class BestRepairsView(_StatedView):
    @capacity.capped
    def post(self, request, uuid, repairs):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        row = get_object_or_404(RepairList.objects.filter(deployment=deployment), uuid=repairs)
        try:
            engine_repairs._fields(body, "the question", {"budget", "years", "seed"}, {"policy"})
            years = body["years"]
            if type(years) is not int or not 1 <= years <= engine_repairs.MAX_YEARS:
                raise engine_repairs.RepairsRefused("repairs_malformed", "years is a whole number from 1 to 5")
            budget = engine_repairs.parse_budget(body["budget"])
        except engine_repairs.RepairsRefused as refused:
            raise _refused(refused.code, refused.detail) from None
        seed, policy, _ = parse_simulate({"seed": body["seed"], "policy": body.get("policy", DEFAULT_POLICY)})
        from . import repairs as service
        from . import simulation_service

        try:
            _currency.require_pinned()
            document = service.best(deployment, row, budget=budget, years=years, seed=seed, policy=policy,
                                    draws=SIMULATION_POLICIES[policy]["draws"], time_budget=REQUEST_BUDGET_SECONDS)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except (pset.ProbabilisticEngineUnavailable, ImportError):
            return _engine_unavailable()
        except MemoryError:
            return Response({"code": "memory_exhausted", "detail": "the question could not hold its values"}, status=503)
        except ValueError as refused:
            # Every refusal of the engine is a ValueError with a code; anything else is a fault and raised.
            code = getattr(refused, "code", None)
            if code is None:
                raise
            if code in simulation_service.UNRECORDED:
                return Response({"code": code, "detail": refused.detail}, status=503)
            raise _refused(code, refused.detail or str(refused)) from None
        return HttpResponse(report.canonical_bytes(document), content_type="application/json",
                            headers={"Cache-Control": NO_STORE})


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/repairs/", RepairListsView.as_view(), name="deployment-economics-repairs"),
    path("deployments/<uuid:uuid>/economics/repairs/<uuid:repairs>/best/", BestRepairsView.as_view(),
         name="deployment-economics-repairs-best"),
]
