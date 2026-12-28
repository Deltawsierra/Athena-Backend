"""The routes of what ONE scenario took from outside (:mod:`.used`).

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own.

- ``GET deployments/<uuid>/economics/scenarios/<scenario>/outside-values/``: its starting values and
  the price its bill was reckoned with, each beside what is published now;
- ``POST .../outside-values/worth/`` (``figure``, ``seed``, ``policy``): what the newer value would
  change. It takes a run slot, answers under one deadline and records nothing;
- ``GET, POST deployments/<uuid>/economics/ai-prices/``: the prices people stated, and one more.

Who may see the deployment reads; an admin or an analyst who sees it writes and draws. A deployment
or a scenario of somebody else is 404, as one that does not exist. None of these is a stop, and no
stop reads or waits for any of it.
"""

from __future__ import annotations

import time

from django.urls import path
from rest_framework.response import Response

from .. import capacity
from ..api import _deployment, _table_unavailable
from ..engine import currency as _currency
from ..engine import parameter_set as pset
from ..learning_api import _coded
from ..models import EconomicsRefused
from ..remediation_api import _engine_unavailable, _refused, _scenario
from ..report_api import (
    DEFAULT_POLICY,
    REQUEST_BUDGET_SECONDS,
    SIMULATION_POLICIES,
    parse_simulate,
)
from ..stated_api import _StatedView


class ScenarioOutsideValuesView(_StatedView):
    """What a scenario took from outside, beside what is published now."""

    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        try:
            _currency.require_pinned()
            pset.probabilistic_engine("outside values")
            from . import used

            return Response(used.document(found))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (EconomicsRefused, ValueError) as refused:
            return _coded(refused)


class ScenarioOutsideWorthView(_StatedView):
    """What the newer value of one figure would change. It records nothing."""

    @capacity.capped
    def post(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        body = self._body(request)
        figure = body.pop("figure", None)
        if not isinstance(figure, str) or not figure:
            raise _refused("field_malformed", "figure names one figure of the scenario")
        seed, policy, _ = parse_simulate({"policy": DEFAULT_POLICY, **body})
        try:
            _currency.require_pinned()
            engine = pset.probabilistic_engine("outside values")
            from ..simulation_service import UNRECORDED
            from . import used

            deadline = time.monotonic() + REQUEST_BUDGET_SECONDS

            def check_time(stage: str) -> None:
                if time.monotonic() > deadline:
                    raise engine.ScenarioSimulationRefused(
                        "time_over_budget",
                        f"past {REQUEST_BUDGET_SECONDS:g} s at {stage}",
                    )

            wanted = SIMULATION_POLICIES[policy]
            return Response(
                {
                    "policy": policy,
                    **used.worth(
                        found,
                        figure,
                        seed=seed,
                        draws=wanted["draws"],
                        severe_percentile=wanted["severe_percentile"],
                        check_time=check_time,
                    ),
                }
            )
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except MemoryError:
            return Response(
                {
                    "code": "memory_exhausted",
                    "detail": "the question could not hold its values",
                },
                status=503,
            )
        except (EconomicsRefused, ValueError) as refused:
            if getattr(refused, "code", None) in UNRECORDED:
                return Response(
                    {"code": refused.code, "detail": refused.detail}, status=503
                )
            return _coded(refused)


class AiPricesView(_StatedView):
    """The prices of AI models people stated for this deployment, beside the published ones."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        from . import used

        try:
            _currency.require_pinned()
            return Response(used.prices_document(deployment))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        from . import used
        from .starting_models import PriceStated

        return self._write(
            PriceStated(deployment=deployment, said=body, author=request.user),
            used.price_document,
        )


_ROOT = "deployments/<uuid:uuid>/economics"
urlpatterns = [
    path(
        f"{_ROOT}/scenarios/<uuid:scenario>/outside-values/",
        ScenarioOutsideValuesView.as_view(),
        name="deployment-economics-scenario-outside-values",
    ),
    path(
        f"{_ROOT}/scenarios/<uuid:scenario>/outside-values/worth/",
        ScenarioOutsideWorthView.as_view(),
        name="deployment-economics-scenario-outside-worth",
    ),
    path(
        f"{_ROOT}/ai-prices/",
        AiPricesView.as_view(),
        name="deployment-economics-ai-prices",
    ),
]
