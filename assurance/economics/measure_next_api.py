"""What to measure next: one route (:mod:`.measure_next`, spec section 56).

``POST deployments/<uuid>/economics/measure-next/`` with ``seed`` and ``policy`` as a simulate
request names them (``quick_10k`` where none is named), ``scenario`` for one scenario version, and
``repairs`` (``list``, ``budget``, ``years``) as the best repairs of section 48 are asked for. It
draws, so it takes one of the host's economics run slots (:mod:`.capacity`) and answers under one
deadline; it records nothing, and the same question on the same records gives the same bytes.

Only an admin or an analyst asks. A deployment the caller cannot see, or a list or a scenario of
another one, is 404. Guarded: a fault here leaves this route unserved and nothing else. It is no
stop, and no stop reads it.
"""

from __future__ import annotations

from django.urls import path

from . import capacity
from .api import _deployment
from .engine import repairs as engine_repairs
from .models import FinancialScenario, RepairList
from .paths_api import answered
from .remediation_api import _refused
from .repairs_api import DEFAULT_POLICY
from .report_api import REQUEST_BUDGET_SECONDS, SIMULATION_POLICIES, parse_simulate
from .stated_api import _own, _StatedView


class MeasureNextView(_StatedView):
    @capacity.capped
    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        question = None
        try:
            engine_repairs._fields(body, "the question", {"seed"}, {"policy", "scenario", "repairs"})
            asked = body.get("repairs")
            if asked is not None:
                engine_repairs._fields(asked, "repairs", {"list", "budget", "years"})
                years = asked["years"]
                if type(years) is not int or not 1 <= years <= engine_repairs.MAX_YEARS:
                    raise engine_repairs.RepairsRefused("repairs_malformed", "years is a whole number from 1 to 5")
                budget = engine_repairs.parse_budget(asked["budget"])
                if asked["list"] is None:
                    raise engine_repairs.RepairsRefused("repairs_malformed", "list is a uuid")
                question = (_own(RepairList, deployment, asked["list"]), budget, years)
        except engine_repairs.RepairsRefused as refused:
            raise _refused(refused.code, refused.detail) from None
        seed, policy, _ = parse_simulate({"seed": body["seed"], "policy": body.get("policy", DEFAULT_POLICY)})
        named = _own(FinancialScenario, deployment, body.get("scenario"))
        from . import measure_next

        return answered(lambda: measure_next.measure_next(
            deployment, seed=seed, policy=policy, draws=SIMULATION_POLICIES[policy]["draws"], time_budget=REQUEST_BUDGET_SECONDS,
            scenario=named, question=question))


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/measure-next/", MeasureNextView.as_view(), name="deployment-economics-measure-next"),
]
