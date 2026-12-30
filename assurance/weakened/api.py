"""The routes of :mod:`assurance.weakened`, under ``/api/assurance/`` in a guard of their own.

- ``GET  weakened-guards/``: what waits for a second person, the oldest first, and the last that is over.
- ``POST weakened-guards/seen/``: ``{"id"}``: "I have seen this". Refused to whoever made the change.
- ``POST weakened-guards/``: ``{"change", "act", "subject"?, "detail"?, "at"?}``: a console tells what the signed-in person
  did to a guard it reaches elsewhere, after it was done.

Administrators and analysts. None of these is a stop, none undoes a change, and no stop, resume or change of a guard
reads or waits for them (``safety.stops.NOT_STOPS``).
"""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

from django.db import IntegrityError, transaction
from django.urls import path
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsAdminOrAnalyst
from assurance.incident_scope import person_ref

from . import acts
from .models import WeakenedGuardSeen, WeakenedGuardTold

#: How many entries that are over are shown beside those that wait. Those that wait are all shown.
OVER_SHOWN = 20
#: How long after a change a console may still tell it.
TOLD_WITHIN = timedelta(days=60)
NOBODY = "Nobody knows who did it, so two different people have to look."


def _shown(one: acts.Entry, names: dict) -> dict:
    act = one.act
    return {
        "id": act.id,
        "said": act.said,
        "detail": act.detail,
        "why": act.why,
        "at": act.at,
        "days": max((timezone.now() - act.at).days, 0),
        "by": [names.get(ref) or name or "an account that is gone" for ref, name in act.by],
        "by_said": "" if act.by else NOBODY,
        "page": act.page,
        "needs": one.needs,
        "yours": one.of_you,
        "seen": [{"by": names.get(row.by_ref, "an account that is gone"), "at": row.at} for row in one.seen],
        "put_back": None if one.put_back is None else {
            "by": [names.get(ref) or name for ref, name in one.put_back.by], "at": one.put_back.at},
    }


def page(user) -> dict:
    found = acts.entries(user)
    waiting, over = [one for one in found if one.waits], [one for one in found if not one.waits]
    over = over[::-1][:OVER_SHOWN]
    shown = [*waiting, *over]
    names = acts.people(
        [*(one.act for one in shown), *(one.put_back for one in shown if one.put_back)], [row for one in shown for row in one.seen])
    ref = person_ref(user.pk)
    return {
        "waiting": [{**_shown(one, names), "seen_by_you": any(row.by_ref == ref for row in one.seen)} for one in waiting],
        "over": [_shown(one, names) for one in over],
        "over_in_all": sum(not one.waits for one in found),
        "began": acts.began(),
    }


def _refused(status: int, code: str, why: str) -> Response:
    return Response({"code": code, "detail": why, "stored": False}, status=status)


class _View(APIView):
    permission_classes = [IsAdminOrAnalyst]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(request, response, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        return response


class WeakenedView(_View):
    def get(self, request):
        return Response(page(request.user))

    def post(self, request):
        body = request.data if isinstance(request.data, dict) else {}
        act, subject, detail = body.get("act"), body.get("subject", ""), body.get("detail", "")
        try:
            change = UUID(str(body.get("change")))
        except ValueError:
            return _refused(400, "malformed", "Nothing was stored: change is the console's number of this change.")
        if act not in acts.TOLD or not isinstance(subject, str) or not isinstance(detail, str):
            return _refused(400, "malformed", "Nothing was stored: this change is not one the list knows.")
        now, said = timezone.now(), body.get("at")
        try:
            at = parse_datetime(said) if isinstance(said, str) else None
        except ValueError:
            at = None
        # When it was done, by the console's clock, where that can be: a note sent again later keeps its day.
        if at is None or timezone.is_naive(at) or not now - TOLD_WITHIN <= at <= now:
            at = now
        try:
            with transaction.atomic():
                WeakenedGuardTold.objects.create(
                    change=change, at=at, act=act, subject=subject[:80], detail=detail[:300], by_ref=person_ref(request.user.pk))
        except IntegrityError:
            return Response({"stored": True, "again": True})
        return Response({"stored": True, "again": False}, status=201)


class SeenView(_View):
    def post(self, request):
        asked = request.data.get("id") if isinstance(request.data, dict) else None
        one = next((each for each in acts.entries(request.user) if each.act.id == asked), None)
        if one is None:
            return _refused(404, "no_such_entry", "There is no such entry.")
        if one.of_you:
            return _refused(409, "you_did_it", "You made this change, so somebody else has to look at it.")
        try:
            with transaction.atomic():
                WeakenedGuardSeen.objects.create(entry=one.act.id, by_ref=person_ref(request.user.pk))
        except IntegrityError:
            return _refused(409, "seen_already", "You have seen this already. Somebody else has to look at it.")
        return Response(page(request.user), status=201)


urlpatterns = [
    path("weakened-guards/", WeakenedView.as_view(), name="weakened-guards"),
    path("weakened-guards/seen/", SeenView.as_view(), name="weakened-guards-seen"),
]
