"""The routes of learning from evidence and of measured times (:mod:`.learning`, :mod:`.speeds`).

- ``GET deployments/<uuid>/economics/scenarios/<scenario>/learning/?from=&to=&because=&earlier_because=``:
  for each figure of the version in force that evidence can speak of, the figure as stated, what
  the evidence alone says and both together, contradictions first. It changes nothing.
  ``POST``: a person takes one proposal or leaves it, with why and the digest of what they read;
  the answer holds the entry for a new version, which the person writes.
- ``GET deployments/<uuid>/economics/speeds/``: how long it took to notice, to stop and to be back,
  as measured, with the count. ``POST``: one time of a drill, an exercise or a replica.
- ``POST deployments/<uuid>/economics/scenarios/<scenario>/hour-less/``: what one hour less in every
  incident is worth in the average and the bad year. It draws, so it takes a run slot, and it
  records nothing.

Access is the scenario routes': what the caller cannot see, or is another's, is 404, and an admin
or an analyst writes. A digest that is no longer the proposal's is 409 and nothing is recorded.
Guarded: a fault here leaves these routes unserved. None is a stop, and nothing a stop reads is
written or read here.
"""

from __future__ import annotations

import time

from django.urls import path
from django.utils import timezone
from rest_framework.response import Response

from . import capacity
from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .engine import parameter_set as pset
from .models import EconomicsRefused, LearningDecision, MeasuredTime
from .remediation_api import _engine_unavailable, _refused, _scenario
from .report_api import (
    DEFAULT_POLICY,
    REQUEST_BUDGET_SECONDS,
    SIMULATION_POLICIES,
    parse_simulate,
)
from .stated_api import CONFLICTS, _StatedView

ASKED = ("from", "to", "because", "earlier_because")
LEARNING_CONFLICTS = frozenset({"learning_not_in_force", "learning_differs"})


def _coded(refused: Exception):
    """A refusal with a code as 400, or 409 where it rests on what is recorded; a fault is raised."""
    code = getattr(refused, "code", None)
    if code is None:
        raise refused
    detail = getattr(refused, "detail", "") or str(refused)
    if code in LEARNING_CONFLICTS | CONFLICTS:
        return Response({"code": code, "detail": detail}, status=409)
    raise _refused(code, detail) from None


class LearningView(_StatedView):
    """Read what new evidence says of a scenario's figures, or record what a person decided."""

    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        unknown = set(request.query_params) - set(ASKED)
        if unknown:
            raise _refused("field_unrecognised", f"this address reads {', '.join(ASKED)}")
        try:
            _currency.require_pinned()
            pset.probabilistic_engine("learning")
            from . import learning

            return Response(learning.document(
                found, {name: request.query_params[name] for name in ASKED if name in request.query_params}, timezone.now().date()))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (EconomicsRefused, ValueError) as refused:
            return _coded(refused)

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        found = _scenario(deployment, scenario)
        try:
            pset.probabilistic_engine("learning")
            from . import learning

            return self._write(LearningDecision(deployment=deployment, scenario=found, said=body, author=request.user), learning.served)
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()


class SpeedsView(_StatedView):
    """The measured times of a deployment, or one more of them."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        try:
            pset.probabilistic_engine("speeds")
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        from . import speeds

        return Response(speeds.document(deployment))

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        return self._write(MeasuredTime(deployment=deployment, said=self._body(request), author=request.user), lambda row: {
            "uuid": str(row.uuid), **row.said, "by": row.author_username, "at": row.recorded_at.isoformat(), "changes_a_figure": False})


class HourLessView(_StatedView):
    """What one hour less in every incident of a scenario is worth."""

    @capacity.capped
    def post(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        seed, policy, _ = parse_simulate({"policy": DEFAULT_POLICY, **self._body(request)})
        try:
            _currency.require_pinned()
            engine = pset.probabilistic_engine("an hour less")
            from .engine import speeds as engine_speeds
            from .simulation_service import UNRECORDED, load_input

            deadline = time.monotonic() + REQUEST_BUDGET_SECONDS

            def check_time(stage: str) -> None:
                if time.monotonic() > deadline:
                    raise engine.ScenarioSimulationRefused("time_over_budget", f"past {REQUEST_BUDGET_SECONDS:g} s at {stage}")

            wanted = SIMULATION_POLICIES[policy]
            return Response({"scenario": str(found.uuid), "policy": policy, **engine_speeds.an_hour_less(
                load_input(found), seed=seed, draws=wanted["draws"], severe_percentile=wanted["severe_percentile"], check_time=check_time),
                "changes_a_figure": False})
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except MemoryError:
            return Response({"code": "memory_exhausted", "detail": "the question could not hold its values"}, status=503)
        except (EconomicsRefused, ValueError) as refused:
            if getattr(refused, "code", None) in UNRECORDED:
                return Response({"code": refused.code, "detail": refused.detail}, status=503)
            return _coded(refused)


_ROOT = "deployments/<uuid:uuid>/economics"
urlpatterns = [
    path(f"{_ROOT}/scenarios/<uuid:scenario>/learning/", LearningView.as_view(), name="deployment-economics-scenario-learning"),
    path(f"{_ROOT}/scenarios/<uuid:scenario>/hour-less/", HourLessView.as_view(), name="deployment-economics-scenario-hour-less"),
    path(f"{_ROOT}/speeds/", SpeedsView.as_view(), name="deployment-economics-speeds"),
]
