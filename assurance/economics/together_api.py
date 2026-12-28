"""Which costs of a scenario version rise together: one statement recorded, and read
(:mod:`assurance.economics.engine.together`; ``docs/economics/spec-v1.md``, section 50).

- ``GET deployments/<uuid>/economics/scenarios/<scenario uuid>/together/``: the statement on
  record, the three words and what each stands for, and the figures that may be linked, each
  with the costs it drives and the figures it cannot be linked with.
- ``POST`` the same address records the version's ONE statement (201), or returns the same one
  (200). Another statement, or one after the version's first completed run, is 409: it is a new
  version. What the simulation would refuse is refused here, with its code, and nothing is
  recorded.

Access is the scenario routes': a deployment the caller cannot see, or another's scenario, is
404; an admin or an analyst records. It is not a stop, and nothing a stop reads is written here.
"""

from __future__ import annotations

from dataclasses import replace

from django.urls import path
from rest_framework.response import Response

from .api import _deployment, _table_unavailable
from .engine import currency as _currency
from .engine import parameter_set as pset
from .engine import together as tg
from .engine.money import MoneyRefused
from .engine.parameters import ParameterRefused
from .models import CostsTogether, EconomicsRefused
from .remediation_api import _engine_unavailable, _refused, _scenario
from .stated_api import _StatedView


def _served(row: CostsTogether | None) -> dict | None:
    return None if row is None else {
        "uuid": str(row.uuid), "digest": row.content_digest, "by": row.author_username,
        "recorded_at": row.recorded_at.isoformat(), "verified": row.holds(), "said": row.said,
    }


class CostsTogetherView(_StatedView):
    """Read or record which costs of a scenario version rise together."""

    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        row = CostsTogether.objects.filter(scenario=found).first()
        figures = why = None
        try:
            _currency.require_pinned()
            engine = pset.probabilistic_engine("together")
            from .simulation_service import load_input

            figures = engine.linkable(load_input(found, together=False))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (EconomicsRefused, ValueError) as refused:
            why = getattr(refused, "code", type(refused).__name__)
        return Response({
            "scenario": str(found.uuid),
            "statement": _served(row),
            "without_a_statement": f"every cost is {tg.APART}",
            "levels": [{"how": how, "correlation": str(value), "means": tg.LEVEL_WORDS[how]}
                       for how, value in tg.LEVELS.items()],
            "figures": figures,
            "figures_not_known": why,
        })

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        found = _scenario(deployment, scenario)
        try:
            _currency.require_pinned()
            parsed = tg.parse(body)
            held = CostsTogether.objects.filter(scenario=found).first()
            if held is not None and held.said == dict(parsed.document) and held.holds():
                return Response(_served(held))
            engine = pset.probabilistic_engine("together")
            from .simulation_service import load_input

            engine.plan(replace(load_input(found, together=False), together=parsed))
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (ParameterRefused, MoneyRefused, EconomicsRefused) as refused:
            raise _refused(refused.code, str(refused)) from None
        except ValueError as refused:  # the engine's own refusals, each with its code
            if not hasattr(refused, "code"):
                raise
            raise _refused(refused.code, str(refused)) from None
        return self._write(CostsTogether(deployment=deployment, scenario=found, author=request.user, said=body), _served)


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/together/",
        CostsTogetherView.as_view(),
        name="deployment-economics-scenario-together",
    ),
]
