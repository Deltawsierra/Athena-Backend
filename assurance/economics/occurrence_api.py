"""How often each event of a scenario version comes, and how much the AI may do alone:
one statement recorded, and read (:mod:`assurance.economics.engine.occurrence`).

- ``POST deployments/<uuid>/economics/scenarios/<scenario uuid>/occurrence/`` records the
  version's ONE statement (201), or returns the same one (200). Another statement, or one
  after the version's first completed run, is 409: it is a new version. What the
  simulation would refuse is refused here, with its code, and nothing is recorded. So is
  one that names something read from outside (:mod:`.outside_evidence`) that is not on record.
- ``GET`` the same address: the statement, the levels in plain words, the study the
  starting range rests on and what it does not show.

Access is the scenario routes': a deployment the caller cannot see, or another's
scenario, is 404; an admin or an analyst records, and a level of oversight is chosen by
the scenario's own author or an admin (403 otherwise). Guarded: a fault here leaves this
one route unserved. It changes no approval and no right of the AI: it says what the
owner states about them. It is not a stop, and nothing a stop reads is written here.
"""

from __future__ import annotations

from dataclasses import replace

from django.db import IntegrityError, transaction
from django.urls import path
from rest_framework import permissions, status
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .api import StrictJSONParser, _deployment, _may_write, _table_unavailable
from .engine import currency as _currency
from .engine import frequency_evidence as fe
from .engine import occurrence as oc
from .engine import parameter_set as pset
from .engine.money import MoneyRefused
from .models import (
    EconomicsRefused,
    FinancialScenario,
    FrequencyEvidence,
    ScenarioOccurrence,
)
from .remediation_api import _body, _engine_unavailable, _refused, _scenario
from .report_api import NO_STORE

CONFLICTS = frozenset({"occurrence_held", "occurrence_after_run"})


class MayNotChoose(Exception):
    """The caller is neither the scenario's author nor an admin."""


def record_statement(scenario: FinancialScenario, body, *, author) -> tuple[ScenarioOccurrence, bool]:
    """Record ``body`` as the ONE statement of ``scenario``, or return the one recorded
    for the same body (``False``). Held to its form, to the scenario's events, and to
    every rule the run holds its figures to, before anything is written."""
    parsed = oc.parse(body)
    if parsed.oversight is not None and author.pk != scenario.author_id and getattr(author, "role", "") != "admin":
        raise MayNotChoose()
    found = ScenarioOccurrence.objects.filter(scenario=scenario).first()
    if found is not None:
        if found.occurrence_digest == parsed.digest:
            return found, False
        raise EconomicsRefused("occurrence_held", f"scenario {scenario.uuid}")
    from .outside_evidence import refuse_unknown

    unknown = refuse_unknown(scenario.deployment, parsed.document)
    if unknown is not None:
        raise _refused("outside_reading_unknown", unknown)
    engine = pset.probabilistic_engine("occurrence")
    from .simulation_service import load_input

    si = load_input(scenario)
    counted = FrequencyEvidence.objects.filter(scenario=scenario).first()  # the events it holds are stated there
    whole = parsed if counted is None else fe.joined(parsed, counted.statement())
    if not whole.reads_scenario_frequency(event.loss_event_id for event in si.events):
        si = replace(si, frequency=None)
    try:
        engine.plan(replace(si, occurrence=whole))
    except (engine.ScenarioSimulationRefused, engine.dist.DistributionRefused) as refused:
        raise _refused(refused.code, refused.detail) from None
    row = ScenarioOccurrence(
        deployment_id=scenario.deployment_id, scenario=scenario, document=dict(parsed.document),
        occurrence_digest=parsed.digest, author=author,
    )
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise EconomicsRefused("occurrence_held", f"scenario {scenario.uuid}") from None
    return row, True


def served(row: ScenarioOccurrence | None, scenario: FinancialScenario) -> dict:
    failed = [] if row is None else row.failures()
    return {
        "scenario": str(scenario.uuid),
        "statement": None if row is None or failed else {
            "uuid": str(row.uuid), "digest": row.occurrence_digest, "author": row.author_username or None,
            "recorded_at": row.recorded_at.isoformat(), "document": row.document,
        },
        "failed": failed,
        "without_a_statement": "every event of the scenario comes together, at the scenario's one frequency",
        "levels": [{"level": key, "words": words, "standing": oc.AT_AN_END if key in oc.ENDS else oc.BETWEEN}
                   for key, words in oc.LEVELS.items()],
        "study": {**oc.STUDY, "does_not_show": list(oc.STUDY["does_not_show"]), "read_it_as": oc.IF},
    }


class OccurrenceView(APIView):
    """Read or record a scenario version's one statement."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        row = ScenarioOccurrence.objects.filter(scenario=found).first()
        return Response(served(row, found), headers={"Cache-Control": NO_STORE})

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied("Stating how often a scenario's events come requires an admin or analyst role.")
        found = _scenario(deployment, scenario)
        body = _body(request)
        try:
            _currency.require_pinned()
            row, created = record_statement(found, body, author=request.user)
        except MayNotChoose:
            raise PermissionDenied("The level of oversight is chosen by the scenario's author or an admin.") from None
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (EconomicsRefused, MoneyRefused) as refused:
            if refused.code in CONFLICTS:
                return Response({"code": refused.code, "detail": str(refused)}, status=status.HTTP_409_CONFLICT)
            raise _refused(refused.code, str(refused)) from None
        return Response(served(row, found), status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/occurrence/",
        OccurrenceView.as_view(),
        name="deployment-economics-scenario-occurrence",
    ),
]
