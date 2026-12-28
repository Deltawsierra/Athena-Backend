"""The routes of a first answer without an expert (``docs/economics/spec-v1.md``, section 54).

- ``GET deployments/<uuid>/economics/money-places/``: where money moves or a bill can grow, by what
  is recorded; ``POST`` takes or drops one place, with a reason.
- ``GET deployments/<uuid>/economics/guided/``: the ready scenarios and the rounds begun; ``POST``
  begins one.
- ``GET .../guided/<round>/``: the questions, the answers, what is missing, and the draft once
  enough is answered. ``POST .../answers/`` records one answer, ``POST .../confirm/`` records the
  parameter set and builds the scenario of the draft whose digest was read.
- ``GET economics/range-practice/``: ten questions of general knowledge, and the caller's own
  results; ``POST`` marks one practice. It is served to nobody else, whatever their role.

A deployment the caller cannot see is 404, and so is another's round. An admin or an analyst
writes; anybody signed in may practise. These routes start no run, send nothing and are no stop,
and nothing a stop reads is written here.
"""

from __future__ import annotations

from django.http import QueryDict
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework import status
from rest_framework.exceptions import UnsupportedMediaType
from rest_framework.response import Response

from . import guided, money_places
from .api import BodyTooLarge, _declared_length, _deployment, _table_unavailable
from .engine import currency as _currency
from .engine import practice
from .engine.guided import GuidedRefused
from .engine.money import MoneyRefused
from .engine.parameter_set import ProbabilisticEngineUnavailable
from .engine.stated import StatedRefused, text
from .first_models import GuidedRound, MoneyPlaceDecision, RangePractice
from .models import EconomicsRefused
from .remediation_api import _engine_unavailable
from .stated_api import _refused, _StatedView
from .typed_text import without_credentials

ROUNDS_MAX = 50
#: The refusals that rest on what is recorded and not on what was sent.
_CONFLICTS = frozenset(
    {
        "guided_confirmed_already",
        "guided_not_enough",
        "guided_read_differs",
        "guided_not_verified",
    }
)


def _fields(body: dict, required: set, optional: set = frozenset()) -> None:
    if set(body) - required - optional or required - set(body):
        raise _refused(
            "field_malformed",
            f"send {sorted(required)}"
            + (f" and, if you like, {sorted(optional)}" if optional else ""),
        )


class _GuidedView(_StatedView):
    """The answers every route here gives to a refusal."""

    def handle_exception(self, exc):
        if isinstance(exc, GuidedRefused):
            code = (
                status.HTTP_409_CONFLICT
                if exc.code in _CONFLICTS
                else status.HTTP_400_BAD_REQUEST
            )
            exc_response = Response({"code": exc.code, "detail": str(exc)}, status=code)
        elif isinstance(exc, _currency.CurrencyTableInvalid):
            exc_response = _table_unavailable()
        elif isinstance(exc, ProbabilisticEngineUnavailable):
            exc_response = _engine_unavailable()
        elif isinstance(exc, StatedRefused | EconomicsRefused | MoneyRefused):
            exc_response = Response(
                {"code": exc.code, "detail": exc.detail or str(exc)},
                status=status.HTTP_400_BAD_REQUEST,
            )
        else:
            return super().handle_exception(exc)
        exc_response.exception = True
        return exc_response


def _decided(row: MoneyPlaceDecision) -> dict:
    return {
        "uuid": str(row.uuid),
        "place": row.place,
        **row.said,
        "by": row.author_username,
        "recorded_at": row.recorded_at.isoformat(),
    }


class MoneyPlacesView(_GuidedView):
    """Read the places the records speak of, or take or drop one."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        return Response(
            {"deployment": str(deployment.uuid), **money_places.find(deployment)}
        )

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        _fields(body, {"place", "record_digest", "decision", "reason"})
        if body["decision"] not in (money_places.TAKEN, money_places.DROPPED):
            raise _refused("field_malformed", "decision is taken or dropped")
        reason = without_credentials(text(body["reason"], "reason"))
        found = money_places.find(deployment)
        place = next(
            (
                p
                for p in found["proposals"] + found["asked"] + found["dropped"]
                if p["place"] == body["place"]
            ),
            None,
        )
        if place is None:
            raise _refused(
                "place_unknown", "no record of this system speaks of this place now"
            )
        if place["record_digest"] != body["record_digest"]:
            return Response(
                {
                    "code": "place_changed",
                    "detail": "The record says something else now. Read it again.",
                },
                status=status.HTTP_409_CONFLICT,
            )
        said = {
            "decision": body["decision"],
            "reason": reason,
            "kind": place["kind"],
            "word": place["word"],
            "record": place["record"],
            "record_digest": place["record_digest"],
        }
        return self._write(
            MoneyPlaceDecision(
                deployment=deployment,
                author=request.user,
                place=place["place"],
                said=said,
            ),
            _decided,
        )


class GuidedRoundsView(_GuidedView):
    """The ready scenarios and the rounds begun, or a new round."""

    def get(self, request, uuid):
        deployment = _deployment(request, uuid)
        rows = GuidedRound.objects.filter(deployment=deployment).order_by("-id")
        return Response(
            {
                "deployment": str(deployment.uuid),
                "scenarios": guided.scenarios(),
                "rounds": [
                    {
                        "round": str(r.uuid),
                        **r.said,
                        "by": r.author_username,
                        "recorded_at": r.recorded_at.isoformat(),
                    }
                    for r in rows[:ROUNDS_MAX]
                    if r.holds()
                ],
                "rounds_in_all": rows.count(),
            }
        )

    def post(self, request, uuid):
        deployment = _deployment(request, uuid)
        body = self._body(request)
        _fields(body, {"pack", "template", "currency", "title"}, {"place"})
        place = body.get("place")
        if place is not None:
            rows = MoneyPlaceDecision.objects.filter(deployment=deployment).order_by(
                "-id"
            )
            last = rows.filter(place=place).first() if isinstance(place, str) else None
            if (
                last is None
                or not last.holds()
                or last.said["decision"] != money_places.TAKEN
            ):
                raise _refused(
                    "place_not_taken", "a round begins from a place that somebody took"
                )
        row = guided.begin(deployment, body, author=request.user, place=place)
        return self._write(row, lambda made: guided.served(guided.Round(made)))


def _round(request, uuid, named) -> guided.Round:
    deployment = _deployment(request, uuid)
    return guided.Round(
        get_object_or_404(GuidedRound.objects.filter(deployment=deployment), uuid=named)
    )


class GuidedRoundView(_GuidedView):
    def get(self, request, uuid, guide):
        return Response(guided.served(_round(request, uuid, guide)))


class GuidedAnswersView(_GuidedView):
    """One answer; the newest answer to a question counts."""

    def post(self, request, uuid, guide):
        found = _round(request, uuid, guide)
        body = self._body(request)
        return self._write(
            found.answer(body, author=request.user),
            lambda row: guided.served(guided.Round(found.row)),
        )


class GuidedConfirmView(_GuidedView):
    """The draft that was read becomes a parameter set and a scenario."""

    def post(self, request, uuid, guide):
        found = _round(request, uuid, guide)
        body = self._body(request)
        _fields(body, {"digest", "part", "finding"})
        return self._recorded(
            lambda: found.confirm(
                body["digest"], body["part"], body["finding"], author=request.user
            ),
            lambda row: guided.served(guided.Round(found.row)),
        )


class RangePracticeView(_GuidedView):
    """The caller's own practice, and nobody else's."""

    def get(self, request):
        mine = RangePractice.objects.filter(person_ref=request.user.pk).order_by("-id")
        return Response(
            {
                **practice.asked(),
                "yours": [
                    {"at": r.recorded_at.isoformat(), **r.said}
                    for r in mine[:ROUNDS_MAX]
                ],
                "says": "Only you see this. It is not shown to anybody else and changes no figure.",
            }
        )

    def post(self, request):
        _declared_length(request, BodyTooLarge)
        if isinstance(request.data, QueryDict):
            raise UnsupportedMediaType(request.content_type)
        said = practice.result(request.data)
        said["seen_before"] = RangePractice.objects.filter(
            person_ref=request.user.pk
        ).exists()
        return self._write(
            RangePractice(person_ref=request.user.pk, said=said),
            lambda row: {"at": row.recorded_at.isoformat(), **row.said},
        )


urlpatterns = [
    path(
        "deployments/<uuid:uuid>/economics/money-places/",
        MoneyPlacesView.as_view(),
        name="deployment-economics-money-places",
    ),
    path(
        "deployments/<uuid:uuid>/economics/guided/",
        GuidedRoundsView.as_view(),
        name="deployment-economics-guided",
    ),
    path(
        "deployments/<uuid:uuid>/economics/guided/<uuid:guide>/",
        GuidedRoundView.as_view(),
        name="deployment-economics-guided-round",
    ),
    path(
        "deployments/<uuid:uuid>/economics/guided/<uuid:guide>/answers/",
        GuidedAnswersView.as_view(),
        name="deployment-economics-guided-answers",
    ),
    path(
        "deployments/<uuid:uuid>/economics/guided/<uuid:guide>/confirm/",
        GuidedConfirmView.as_view(),
        name="deployment-economics-guided-confirm",
    ),
    path(
        "economics/range-practice/",
        RangePracticeView.as_view(),
        name="economics-range-practice",
    ),
]
