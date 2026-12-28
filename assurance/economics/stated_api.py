"""The routes of what people state by hand: tolerance lines and the ledger of real losses.

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves these four routes unserved and nothing else.

- ``GET  deployments/<uuid>/economics/tolerance/``: the lines in force and every line, and
  each scenario version's latest completed run held against them (:mod:`.tolerance`). It runs
  no simulation. ``POST``: a new line, not in force until a second person confirms it;
  ``replaces`` names the line whose place it takes and ``scenario`` the one it is for.
- ``POST deployments/<uuid>/economics/tolerance/<line>/confirm/``: the second person.
- ``GET  deployments/<uuid>/economics/losses/``: the ledger and its sums (:mod:`.losses`).
  ``POST``: a new entry; ``corrects`` names the entry it corrects.
- ``POST deployments/<uuid>/economics/losses/<entry>/confirm/``: the second person.

Each of the two reads lists under ``waiting`` what nobody has confirmed yet and could be
confirmed now: what was stated, by whom, when, the row's digest, and that it does not count yet.
It moves no figure. A confirmation may name that digest (``{"digest": ...}``); where it is not
the row's, it is 409 ``stated_read_differs`` and nothing is recorded.

Access is the parameter-set routes' (:mod:`.api`): a deployment, a line or an entry the caller
cannot see is 404; an admin or an analyst writes. Somebody confirming what they entered
themselves is 403; an entry replaced or confirmed already is 409; a document the rules refuse is
400 with its code; a busy database, or no currency table, is 503 and nothing is recorded.

None is a stop (``safety.stops.NOT_STOPS``), none asks an engine, and nothing a stop, a claim or
a release reads is written or read here.
"""

from __future__ import annotations

import uuid as _uuid

from django.db import IntegrityError, OperationalError
from django.http import QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.exceptions import (
    PermissionDenied,
    UnsupportedMediaType,
    ValidationError,
)
from rest_framework.response import Response
from rest_framework.views import APIView

from .api import (
    BodyTooLarge,
    StrictJSONParser,
    _declared_length,
    _deployment,
    _may_write,
    _table_unavailable,
)
from .engine import currency as _currency
from .engine import governance
from .engine.stated import REFUSALS
from .models import (
    SIMULATION_COMPLETED,
    EconomicsRefused,
    FinancialScenario,
    LossEntry,
    SeparationOfDutiesRefused,
    SimulationResult,
    StatedConfirmation,
    ToleranceLine,
    _signed_in,
)

RETRY_AFTER_SECONDS = 5
#: The refusals that rest on what is recorded and not on the document: 409.
CONFLICTS = frozenset({
    "stated_replaced", "stated_confirmed_already", "stated_not_verified", "stated_read_differs",
    "forecast_none_in_force", "forecast_without_spread", "forecast_period_not_over",
    "together_held", "together_after_run", "together_not_verified",
})
SCENARIOS_LIMIT = 50


def _refused(code: str, detail: str) -> ValidationError:
    return ValidationError({"code": code, "detail": detail})


def _own(model, deployment, named):
    """The row of this deployment that the body names, or 404: another's is never found."""
    if named is None:
        return None
    try:
        wanted = _uuid.UUID(named)
    except (AttributeError, TypeError, ValueError):
        raise _refused("field_malformed", f"{model.__name__} is named by its uuid") from None
    return get_object_or_404(model.objects.filter(deployment=deployment), uuid=wanted)


WAITS = "Waits for a second person to confirm it. It does not count yet."
WAITS_FOR_ANOTHER = "You entered this: somebody else has to confirm it. It does not count yet."


def _waiting(row, reader, **more) -> dict:
    """A row nobody has confirmed, as the person who is to confirm it reads it."""
    author = governance.Person(id=row.author_id, username=row.author_username)
    yours = governance.same_person(author, _signed_in(reader))
    return {"uuid": str(row.uuid), **more, "stated": row.said, "by": row.author_username,
            "at": row.recorded_at.isoformat(), "digest": row.content_digest, "counts": False, "yours": yours,
            "says": WAITS_FOR_ANOTHER if yours else WAITS}


def _still_waiting(model, deployment, earlier: str, field: str) -> list:
    """The deployment's lines or losses that could be confirmed now, newest first: none that is
    confirmed, that a newer one has taken the place of, or that does not verify."""
    rows = list(model.objects.filter(deployment=deployment).select_related("scenario", earlier).order_by("-id"))
    link = model._meta.get_field(earlier)
    taken = {link.value_from_object(row) for row in rows}
    taken |= set(StatedConfirmation.objects.filter(deployment=deployment).values_list(f"{field}_id", flat=True))
    return [row for row in rows if row.pk not in taken and row.holds()]


def _named(row, earlier: str, other) -> dict:
    """What ``row`` is for, and as ``earlier`` the entry ``other`` whose place it takes."""
    return {"scenario": str(row.scenario.uuid) if row.scenario_id else None,
            earlier: None if other is None else str(other.uuid)}


def _read_digest(body: dict) -> str | None:
    """The digest of what the person read, where the confirmation names it."""
    digest = body.pop("digest", None)
    if body:
        raise _refused("field_unrecognised", 'a confirmation says nothing but the digest read: send {} or {"digest": ...}')
    if digest is not None and not isinstance(digest, str):
        raise _refused("field_malformed", "a digest is a text")
    return digest


def _differs(row, digest: str | None) -> Response | None:
    if digest is None or digest == row.content_digest:
        return None
    return Response({"code": "stated_read_differs", "detail": REFUSALS["stated_read_differs"]},
                    status=status.HTTP_409_CONFLICT)


class _StatedView(APIView):
    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [StrictJSONParser]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response

    def _body(self, request) -> dict:
        if not _may_write(request.user):
            raise PermissionDenied("Lines, losses and their confirmations are written by an admin or an analyst.")
        _declared_length(request, BodyTooLarge)
        body = request.data
        if isinstance(body, QueryDict):
            if body:
                raise UnsupportedMediaType(request.content_type)
            return {}
        if not isinstance(body, dict):
            raise _refused("field_malformed", "send a JSON object")
        return dict(body)

    def _write(self, row, answer) -> Response:
        """Record ``row`` and answer with ``answer(row)``, or say why it was not recorded."""

        def save():
            row.save()
            return row

        return self._recorded(save, answer)

    def _recorded(self, make, answer) -> Response:
        """Answer with ``answer`` of the row that ``make`` records, or say why there is none."""
        try:
            row = make()
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        except EconomicsRefused as refused:
            code = status.HTTP_400_BAD_REQUEST
            if isinstance(refused, SeparationOfDutiesRefused):
                code = status.HTTP_403_FORBIDDEN
            elif refused.code in CONFLICTS:
                code = status.HTTP_409_CONFLICT
            return Response({"code": refused.code, "detail": refused.detail or str(refused)}, status=code)
        except IntegrityError:
            return Response(
                {"code": "stated_raced", "detail": "Another entry was recorded at the same moment, or this account was "
                 "removed; nothing was recorded. Read again."}, status=status.HTTP_409_CONFLICT)
        except OperationalError:
            return Response(
                {"code": "economics_busy", "detail": "The database was busy and nothing was recorded; send it again."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})
        return Response(answer(row), status=status.HTTP_201_CREATED)


class ToleranceView(_StatedView):
    """The lines an owner accepts, and the results held against them."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        from . import report, tolerance

        try:
            _currency.require_pinned()
            standing, left = tolerance.standing_lines(deployment.pk, timezone.now().date())
            results = []
            versions = FinancialScenario.objects.filter(deployment=deployment, superseded_by__isnull=True)
            for version in versions.order_by("-id")[:SCENARIOS_LIMIT]:
                run = (SimulationResult.objects.exposure_runs()
                       .filter(scenario=version, status=SIMULATION_COMPLETED).order_by("-id").first())
                results.append({
                    "scenario": str(version.uuid), "title": version.title,
                    "simulation": None if run is None else str(run.uuid),
                    "held": {"not_reported": "no completed run is recorded for this version"} if run is None
                    else report.held_against_lines(run),
                })
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()
        return Response({
            "deployment": str(deployment.uuid), "statement": tolerance.DECIDES_NOTHING,
            "in_force": [_line(row, second) for row, second in standing], "not_counted": left, "results": results,
            "waiting": [_waiting(row, request.user, **_named(row, "replaces", row.replaces))
                        for row in _still_waiting(ToleranceLine, deployment, "replaces", "line")],
            "results_not_listed": max(0, versions.count() - SCENARIOS_LIMIT),
        })

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        scenario = _own(FinancialScenario, deployment, body.pop("scenario", None))
        replaces = _own(ToleranceLine, deployment, body.pop("replaces", None))
        return self._write(
            ToleranceLine(deployment=deployment, scenario=scenario, replaces=replaces, said=body, author=request.user),
            lambda row: _line(row, None))


def _line(row: ToleranceLine, second: StatedConfirmation | None) -> dict:
    return {"uuid": str(row.uuid), "scenario": str(row.scenario.uuid) if row.scenario_id else None, **row.said,
            "set_by": row.author_username, "set_at": row.recorded_at.isoformat(),
            "replaces": str(row.replaces.uuid) if row.replaces_id else None,
            "confirmed_by": second.confirmer_username if second else None}


class LossesView(_StatedView):
    """The ledger of real incidents."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        from . import losses

        try:
            _currency.require_pinned()
            return Response({
                "deployment": str(deployment.uuid), **losses.ledger(deployment),
                "waiting": [_waiting(row, request.user, **_named(row, "corrects", row.corrects))
                            for row in _still_waiting(LossEntry, deployment, "corrects", "loss")],
            })
        except _currency.CurrencyTableInvalid:
            return _table_unavailable()

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        scenario = _own(FinancialScenario, deployment, body.pop("scenario", None))
        corrects = _own(LossEntry, deployment, body.pop("corrects", None))
        from . import losses

        return self._write(
            LossEntry(deployment=deployment, scenario=scenario, corrects=corrects, said=body, author=request.user),
            lambda row: losses.entry(row, None, None, True))


class _ConfirmView(_StatedView):
    model, field = ToleranceLine, "line"

    def post(self, request, uuid, entry):
        deployment = _deployment(request, uuid)
        digest = _read_digest(self._body(request))
        found = get_object_or_404(self.model.objects.filter(deployment=deployment), uuid=entry)
        return _differs(found, digest) or self._write(
            StatedConfirmation(deployment=deployment, confirmer=request.user, **{self.field: found}),
            lambda row: {self.field: str(found.uuid), "confirmed_by": row.confirmer_username,
                         "confirmed_at": row.recorded_at.isoformat()})


class ToleranceConfirmView(_ConfirmView):
    """The second person of a tolerance line."""


class LossConfirmView(_ConfirmView):
    """The second person of a loss entry."""

    model, field = LossEntry, "loss"


_ROOT = "deployments/<uuid:uuid>/economics"
urlpatterns = [
    path(f"{_ROOT}/tolerance/", ToleranceView.as_view(), name="deployment-economics-tolerance"),
    path(f"{_ROOT}/tolerance/<uuid:entry>/confirm/", ToleranceConfirmView.as_view(),
         name="deployment-economics-tolerance-confirm"),
    path(f"{_ROOT}/losses/", LossesView.as_view(), name="deployment-economics-losses"),
    path(f"{_ROOT}/losses/<uuid:entry>/confirm/", LossConfirmView.as_view(),
         name="deployment-economics-loss-confirm"),
]
