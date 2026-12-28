"""An event's yearly frequency stated from this customer's own records: attempts a year x
share that succeeds x share that does harm (:mod:`.frequency_evidence`), recorded and read.

- ``POST deployments/<uuid>/economics/scenarios/<scenario uuid>/frequency-evidence/`` records
  the version's ONE statement (201), or returns the one recorded for the same body (200).
  Another, or one after the version's first completed run, is 409: it is a new version. A
  record that cannot be counted is refused by name, and nothing is recorded.
- ``GET`` the same address: the three parts side by side, which are measured and which are
  a guess, the frequency with each at its low and its high, and what they do not say.

Access is the scenario routes': a deployment the caller cannot see, or another's scenario,
is 404, and an admin or an analyst records. Guarded: a fault here leaves this one route
unserved. It is not a stop, and nothing a stop reads is written here.
"""

from __future__ import annotations

from dataclasses import replace

from django.db import IntegrityError, transaction
from django.urls import path
from rest_framework import permissions, status
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from . import frequency_evidence as records
from .api import StrictJSONParser, _deployment, _may_write, _table_unavailable
from .engine import currency as _currency
from .engine import frequency_evidence as fe
from .engine import parameter_set as pset
from .engine.money import MoneyRefused
from .models import (
    EconomicsRefused,
    FinancialScenario,
    FrequencyEvidence,
    canonical_digest,
)
from .remediation_api import _body, _engine_unavailable, _refused, _scenario
from .report_api import NO_STORE

CONFLICTS = frozenset({"evidence_held", "evidence_after_run"})


def record_statement(scenario: FinancialScenario, body, *, author) -> tuple[FrequencyEvidence, bool]:
    """Record what ``body`` states as the ONE statement of parts of ``scenario``, or return
    the one recorded for the same body (``False``). Counted from the deployment's own records
    and held to every rule the run holds its figures to, before anything is written."""
    try:
        asked = canonical_digest(body)
    except (TypeError, ValueError):
        raise EconomicsRefused("evidence_record_malformed", "the body has no one spelling") from None
    found = FrequencyEvidence.objects.filter(scenario=scenario).first()
    if found is not None:
        if found.request_digest == asked:
            return found, False
        raise EconomicsRefused("evidence_held", f"scenario {scenario.uuid}")
    engine = pset.probabilistic_engine("frequency evidence")
    from .outside_evidence import refuse_unknown
    from .simulation_service import load_input

    document = records.document_of(scenario.deployment, body, stated_by=getattr(author, "username", ""))
    unknown = refuse_unknown(scenario.deployment, document)
    if unknown is not None:
        raise _refused("outside_reading_unknown", unknown)
    evidence = fe.parse(document)
    si = load_input(scenario)
    whole = fe.joined(si.occurrence, evidence)
    if not whole.reads_scenario_frequency(event.loss_event_id for event in si.events):
        si = replace(si, frequency=None)
    try:
        engine.plan(replace(si, occurrence=whole))
    except (engine.ScenarioSimulationRefused, engine.dist.DistributionRefused) as refused:
        raise _refused(refused.code, refused.detail) from None
    row = FrequencyEvidence(deployment_id=scenario.deployment_id, scenario=scenario, document=document,
                            evidence_digest=evidence.digest, request_digest=asked, author=author)
    try:
        with transaction.atomic():
            row.save()
    except IntegrityError:
        raise EconomicsRefused("evidence_held", f"scenario {scenario.uuid}") from None
    return row, True


def served(row: FrequencyEvidence | None, scenario: FinancialScenario) -> dict:
    failed = [] if row is None else row.failures()
    held = row is not None and not failed
    return {
        "scenario": str(scenario.uuid),
        "statement": {
            "uuid": str(row.uuid), "digest": row.evidence_digest, "author": row.author_username or None,
            "recorded_at": row.recorded_at.isoformat(), "document": row.document,
            **fe.shown(fe.joined(None, row.statement())),
            "corrected_since": records.corrected_since(scenario.deployment, row.document),
        } if held else None,
        "failed": failed,
        "without_a_statement": "the frequency is the one the scenario, or its other statement, gives",
        "does_not_say": list(fe.LIMITS),
    }


class FrequencyEvidenceView(APIView):
    """Read or record a scenario version's one statement of measured parts."""

    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def get(self, request, uuid, scenario):
        found = _scenario(_deployment(request, uuid), scenario)
        try:
            body = served(FrequencyEvidence.objects.filter(scenario=found).first(), found)
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        return Response(body, headers={"Cache-Control": NO_STORE})

    def post(self, request, uuid, scenario):
        deployment = _deployment(request, uuid)
        if not _may_write(request.user):
            raise PermissionDenied("Stating a frequency from records requires an admin or analyst role.")
        found = _scenario(deployment, scenario)
        body = _body(request)
        try:
            _currency.require_pinned()
            row, created = record_statement(found, body, author=request.user)
            answer = served(row, found)
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except pset.ProbabilisticEngineUnavailable:
            return _engine_unavailable()
        except (EconomicsRefused, MoneyRefused) as refused:
            if refused.code in CONFLICTS:
                return Response({"code": refused.code, "detail": str(refused)}, status=status.HTTP_409_CONFLICT)
            raise _refused(refused.code, str(refused)) from None
        return Response(answer, status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/scenarios/<uuid:scenario>/frequency-evidence/",
        FrequencyEvidenceView.as_view(),
        name="deployment-economics-scenario-frequency-evidence",
    ),
]
