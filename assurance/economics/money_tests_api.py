"""Values measured in a money test, taken in for one deployment (:mod:`.money_tests`;
``docs/economics/spec-v1.md``, section 52).

- ``POST deployments/<uuid>/economics/measured-values/`` with ``file``, ``run`` and ``because`` (and,
  for a cap, ``cap`` and ``normal_use``) records ONE value a person chose: 201 with the parameter's
  entry, ready for a scenario's attributes or a parameter set.
- ``GET`` the same address: the values taken in, the newest first, each with what it stands for and
  does not show.

An admin or an analyst takes one in; whoever sees the deployment reads. It puts the value into no
scenario by itself. It is not a stop, and nothing a stop reads is written here.
"""

from __future__ import annotations

from django.urls import path
from rest_framework.response import Response

from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .models import ValueFromTest
from .stated_api import _StatedView

MOST_LISTED = 50


def _served(row: ValueFromTest) -> dict:
    holds = row.holds()
    return {"value": str(row.uuid), "digest": row.content_digest, "by": row.author_username,
            "recorded_at": row.recorded_at.isoformat(), "verified": holds, "said": row.said if holds else None}


class MeasuredValuesView(_StatedView):
    """Read, or take in, a value of a money test."""

    def get(self, request, uuid):
        rows = ValueFromTest.objects.filter(deployment=_deployment(request, uuid)).order_by("-id")
        return Response({"values": [_served(row) for row in rows[:MOST_LISTED]], "recorded": rows.count()})

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        try:
            _currency.require_pinned()
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        return self._write(ValueFromTest(deployment=deployment, author=request.user, said=body), _served)


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/measured-values/", MeasuredValuesView.as_view(),
         name="deployment-economics-measured-values"),
]
