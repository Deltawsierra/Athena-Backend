"""The routes of several systems of one customer in one figure (:mod:`.company`).

- ``GET deployments/<uuid>/economics/company/``: the totals recorded for the customer this system
  belongs to, the newest first. One that holds a system the caller may not read says only that.
  ``POST``: a person names the scenarios, the shared causes, the policies that are one and the
  accepted line; the figure is drawn and recorded (201), or the one recorded for the very same is
  given back (200). It draws, so it takes a run slot.
- ``POST deployments/<uuid>/economics/company/<total>/confirm/``: the second person of its line.

A deployment the caller cannot see is 404, and an admin or an analyst writes. A scenario of a
system the caller may not read, of another customer, or that does not exist is refused in the same
words. Guarded: a fault here leaves these routes unserved. None is a stop, and nothing a stop reads
is written or read here.
"""

from __future__ import annotations

from django.db import OperationalError
from django.http import Http404
from django.urls import path
from rest_framework.response import Response

from . import capacity
from .api import _deployment, _table_unavailable, visible_deployments
from .engine import currency as _currency
from .engine import parameter_set as pset
from .models import CompanyConfirmation, EconomicsRefused
from .remediation_api import _engine_unavailable, _refused
from .report_api import (
    DEFAULT_POLICY,
    REQUEST_BUDGET_SECONDS,
    SIMULATION_POLICIES,
    parse_simulate,
)
from .stated_api import RETRY_AFTER_SECONDS, _differs, _read_digest, _StatedView


class CompanyView(_StatedView):
    """Read the totals of a customer, or draw and record one."""

    def get(self, request, uuid):
        deployment, visible = _deployment(request, uuid), visible_deployments(request.user)
        from . import company

        try:
            _currency.require_pinned()
            rows = company.totals(deployment, visible)
            return Response({
                "deployment": str(deployment.uuid), "totals": [company.served(row, deployment, visible) for row in rows],
                "systems_of_the_customer": company.left_out(deployment, visible, set()), "kinds_of_cause": company.KINDS,
                "changes_a_figure": False})
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()

    @capacity.capped
    def post(self, request, uuid):
        deployment, visible = _deployment(request, uuid), visible_deployments(request.user)
        body = self._body(request)
        seed, policy, _ = parse_simulate({"seed": body.pop("seed", 1), "policy": body.pop("policy", DEFAULT_POLICY)})
        wanted = SIMULATION_POLICIES[policy]
        try:
            _currency.require_pinned()
            pset.probabilistic_engine("company")
            from . import company
            from .simulation_service import UNRECORDED

            row, created = company.state(
                deployment, visible, body, request.user, seed=seed, policy=policy, draws=wanted["draws"],
                severe_percentile=wanted["severe_percentile"], time_budget=REQUEST_BUDGET_SECONDS)
            return Response(company.served(row, deployment, visible), status=201 if created else 200)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except MemoryError:
            return Response({"code": "memory_exhausted", "detail": "the total could not hold its values"}, status=503)
        except OperationalError:
            return Response({"code": "economics_busy", "detail": "The database was busy and nothing was recorded; send it again."},
                            status=503, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})
        except (EconomicsRefused, ValueError) as refused:
            code = getattr(refused, "code", None)
            if code is None:
                raise
            detail = getattr(refused, "detail", "") or str(refused)
            if code in UNRECORDED:
                return Response({"code": code, "detail": detail}, status=503)
            raise _refused(code, detail) from None


class CompanyConfirmView(_StatedView):
    """The second person of a total's accepted line."""

    def post(self, request, uuid, total):
        deployment, visible = _deployment(request, uuid), visible_deployments(request.user)
        digest = _read_digest(self._body(request))
        from . import company

        row = next((one for one in company.totals(deployment, visible) if one.uuid == total), None)
        if row is None or not company.served(row, deployment, visible)["shown"]:
            raise Http404
        return _differs(row, digest) or self._write(
            CompanyConfirmation(deployment=row.deployment, total=row, confirmer=request.user),
            lambda made: {"total": str(row.uuid), "confirmed_by": made.confirmer_username, "confirmed_at": made.recorded_at.isoformat()})


_ROOT = "deployments/<uuid:uuid>/economics/company"
urlpatterns = [
    path(f"{_ROOT}/", CompanyView.as_view(), name="deployment-economics-company"),
    path(f"{_ROOT}/<uuid:total>/confirm/", CompanyConfirmView.as_view(), name="deployment-economics-company-confirm"),
]
