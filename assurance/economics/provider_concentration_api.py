"""What falls together when one provider falls: one read (:mod:`.provider_concentration`).

``GET deployments/<uuid>/economics/provider-concentration/?provider=&hours=&a_year=&source=``:
for each provider the customer's records name, the systems, scenarios and controls on it, and
one outage of ``hours`` with every loss in the same event. ``hours`` (above 0, at most 8760)
and ``a_year`` (how many such outages a year, above 0, at most 24) are the customer's own and
``source`` says where they are from; without them the provider's recorded outages are read.

Access is the scenario routes': a deployment the caller cannot see is 404, and only systems
the caller may read are looked at. Guarded: a fault here leaves this route unserved and
nothing else. It is no stop, records nothing, sends nothing and changes no figure.
"""

from __future__ import annotations

from decimal import Decimal

from django.urls import path
from rest_framework.exceptions import ValidationError

from . import provider_concentration as concentration
from .api import _deployment, _table_unavailable, visible_deployments
from .engine import currency as _currency
from .engine import parameter_set as pset
from .engine.concentration import MAX_A_YEAR, MAX_HOURS
from .engine.money import MoneyRefused, parse_decimal
from .models import EconomicsRefused
from .outside_evidence_api import _query, _Read
from .remediation_api import _engine_unavailable


def _number(asked: dict, name: str, most: Decimal) -> Decimal | None:
    if name not in asked:
        return None
    try:
        value = parse_decimal(asked[name], name)
    except MoneyRefused:
        value = Decimal(0)
    if not 0 < value <= most:
        raise ValidationError({"code": "field_malformed", "detail": f"{name} is a number above 0 and at most {most}"})
    return value


class ProviderConcentrationView(_Read):
    def get(self, request, uuid):
        deployment, asked = _deployment(request, uuid), _query(request, "provider", "hours", "a_year", "source")
        hours, a_year = _number(asked, "hours", MAX_HOURS), _number(asked, "a_year", MAX_A_YEAR)
        try:
            return self.answer(concentration.view(
                deployment, visible_deployments(request.user), provider=asked.get("provider"), hours=hours, a_year=a_year,
                source=asked.get("source")))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except (pset.ProbabilisticEngineUnavailable, ImportError):
            return _engine_unavailable()
        except EconomicsRefused as refused:
            raise ValidationError({"code": refused.code, "detail": refused.detail or str(refused)}) from None


urlpatterns = [
    path("deployments/<uuid:uuid>/economics/provider-concentration/", ProviderConcentrationView.as_view(),
         name="deployment-economics-provider-concentration"),
]
