"""The path to the money: one route (:mod:`.paths`, spec section 55).

``GET deployments/<uuid>/economics/paths/`` with ``?scenario=<uuid>`` for one scenario version:
which recorded weaknesses lead to which costly event, what is missing for each way to work, and
which repairs cut the ways. The figures are worked out on the draws of each scenario's own run, so
it takes one of the host's economics run slots (:mod:`.capacity`) and answers under one deadline.

A reader sees the ways; the figures draw simulated years, which an admin or an analyst may start,
and for anybody else they are missing with the reason. A deployment the caller cannot see, or a
scenario of another one, is 404. It records nothing. Guarded: a fault here leaves this route
unserved and nothing else. It is no stop, and no stop reads it.
"""

from __future__ import annotations

from django.http import HttpResponse
from django.urls import path
from rest_framework.response import Response

from . import capacity, report
from .api import _deployment, _may_write, _table_unavailable
from .engine import currency as _currency
from .engine import parameter_set as pset
from .models import FinancialScenario
from .remediation_api import _engine_unavailable, _refused
from .report_api import NO_STORE, REQUEST_BUDGET_SECONDS, _strict_query
from .stated_api import _own, _StatedView


def answered(work) -> HttpResponse:
    """``work()`` as canonical bytes, or its refusal as the repair routes answer theirs."""
    from . import simulation_service

    try:
        _currency.require_pinned()
        document = work()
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
    return HttpResponse(report.canonical_bytes(document), content_type="application/json", headers={"Cache-Control": NO_STORE})


class PathsView(_StatedView):
    @capacity.capped
    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        named = _own(FinancialScenario, deployment, _strict_query(request, ("scenario",)).get("scenario"))
        from . import paths

        return answered(lambda: paths.paths(deployment, scenario=named, figures=_may_write(request.user),
                                            time_budget=REQUEST_BUDGET_SECONDS))


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/paths/", PathsView.as_view(), name="deployment-economics-paths"),
]
