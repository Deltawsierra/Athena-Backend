"""What the news from outside means for one deployment (:mod:`.concerns`;
``docs/economics/spec-v1.md``, section 52).

- ``GET deployments/<uuid>/economics/concerns/?days=``: what may concern the deployment, the newest
  first, each with why; and how many had no link. ``days`` is 1 to 730, 90 where none is named.
- ``GET``, ``POST deployments/<uuid>/economics/other-names/``: the names of suppliers and providers
  on record, and the other names a person states for them.

An admin or an analyst reads and states, as they read the incidents of others; a deployment the
caller cannot see is 404. The first writes nothing. Neither is a stop, and no stop reads either.
"""

from __future__ import annotations

from django.urls import path
from django.utils import timezone
from rest_framework.response import Response

from accounts.permissions import IsAdminOrAnalyst

from ..api import _deployment, _table_unavailable
from ..engine import currency as _currency
from ..stated_api import _refused, _StatedView
from . import concerns
from .watch_models import OtherNames


class ConcernsView(_StatedView):
    permission_classes = (IsAdminOrAnalyst,)

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        if set(request.query_params) - {"days"} or len(request.query_params.getlist("days")) > 1:
            raise _refused("field_malformed", "this route takes days, once, and nothing else")
        said = request.query_params.get("days", str(concerns.DAYS))
        if not (said.isascii() and said.isdecimal() and len(said) <= 3 and 1 <= int(said) <= concerns.MOST_DAYS):
            raise _refused("field_malformed", f"days is a whole number from 1 to {concerns.MOST_DAYS}")
        try:
            _currency.require_pinned()
            return Response(concerns.document(deployment, now=timezone.now(), days=int(said)))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()


class OtherNamesView(_StatedView):
    permission_classes = (IsAdminOrAnalyst,)

    def get(self, request, uuid):
        return Response(concerns.names_document(_deployment(request, uuid)))

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        row = OtherNames(deployment=deployment, author=request.user, said=self._body(request))
        return self._write(row, lambda kept: concerns.names_document(deployment))


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/concerns/", ConcernsView.as_view(), name="deployment-economics-concerns"),
    path("deployments/<uuid:uuid>/economics/other-names/", OtherNamesView.as_view(), name="deployment-economics-other-names"),
]
