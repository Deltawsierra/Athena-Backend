"""The AI insurance check of one deployment (:mod:`.insurance_check`): one route.

``GET  deployments/<uuid>/economics/insurance-check/``: for each scenario and each stated
policy what it says of AI, by the wording a person entered; the unclear points with the loss
both ways, the most expensive first; a question for the broker or the insurer for each; and
when to look again. ``POST``: the passages of one policy, typed in with their place, and the
day it renews. A newer entry takes the place of the one before, and none is changed.

Access is the parameter-set routes' (:mod:`.api`): a deployment the caller cannot see is 404,
and an admin or an analyst writes. Guarded: a fault here leaves this route unserved and
nothing else. It is no stop, asks no engine, sends nothing and changes no figure.
"""

from __future__ import annotations

from django.urls import path
from django.utils import timezone
from rest_framework.response import Response

from . import insurance_check
from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .models import PolicyWording
from .stated_api import _StatedView


class InsuranceCheckView(_StatedView):
    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        try:
            _currency.require_pinned()
            return Response(insurance_check.check(deployment, timezone.now().date()))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        row = PolicyWording(deployment=deployment, author=request.user, said=self._body(request))
        return self._write(row, lambda kept: {
            "entry": str(kept.uuid), "said": kept.said, "by": kept.author_username,
            "recorded_at": kept.recorded_at.isoformat(), "changes_a_figure": False})


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/insurance-check/", InsuranceCheckView.as_view(),
         name="deployment-economics-insurance-check"),
]
