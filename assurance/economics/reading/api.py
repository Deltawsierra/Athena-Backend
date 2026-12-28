"""The reading desk's routes: the list, the rounds, the records, and the two acts of an admin.

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves these routes unserved and nothing else.

- ``GET economics/reading/sources/``: every source of the fixed list with its lane, its
  licence, its switch, every reason it is not read, and the newest acts on it;
- ``GET economics/reading/rounds/``: the newest rounds, each with a line for every source;
- ``GET economics/reading/records/?lane=&source=&before=``: what was read, by lane;
- ``POST economics/reading/sources/<key>/licence-reviews/`` and
  ``POST economics/reading/sources/<key>/switch/``: an admin records what they found in a
  licence, or switches the source on or off, each with a reason.

An analyst or an admin reads; a viewer does not (403), and only an admin acts. A body is
strict JSON of at most 64 KiB, with the fields named and no other. No route starts a round, and
none accepts a proposal. The desk belongs to the installation, so no route names a deployment.

A text from outside is served as a JSON string, ``nosniff`` and ``no-store``: never as markup,
and an address in it is text too. None of these is a stop (``safety.stops.NOT_STOPS``), and
switching a source off stops nothing that runs. The desk's own modules are imported inside the
views: nothing Django loads at start imports them.
"""

from __future__ import annotations

import json

from django.db import OperationalError
from django.http import HttpResponse
from django.urls import path
from rest_framework.exceptions import ValidationError
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst

from ..api import StrictJSONParser


def _answer(document: dict, status: int = 200) -> HttpResponse:
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = HttpResponse(body, content_type="application/json", status=status)
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _asked(request, *names: str) -> dict:
    """The query's fields: those named, each once at most, and no other."""
    if set(request.query_params) - set(names) or any(len(values) != 1 for _, values in request.query_params.lists()):
        raise ValidationError({"code": "field_malformed", "detail": f"the query takes {list(names)}, each once"})
    return dict(request.query_params.items())


class ReadingSourcesView(APIView):
    """The fixed list, each source as it stands now."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        from . import desk

        _asked(request)
        return _answer(desk.sources_document())


class ReadingRoundsView(APIView):
    """The newest rounds and what became of each source in them."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        from . import desk

        _asked(request)
        return _answer(desk.rounds_document())


class ReadingRecordsView(APIView):
    """What was read, the newest first, by lane and by source."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        from . import desk

        try:
            return _answer(desk.records_document(**_asked(request, "lane", "source", "before")))
        except desk.DeskRefused as refused:
            raise ValidationError({"code": refused.code, "detail": refused.detail}) from None


class _Act(APIView):
    """An act of an admin on one source: recorded as a row of its own, or refused."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request, key):
        from ..models import EconomicsRefused
        from . import desk

        try:
            return _answer(self.act(desk, request.user, key, request.data), status=201)
        except desk.DeskRefused as refused:
            status = 404 if refused.code == "source_unknown" else 400
            return _answer({"code": refused.code, "detail": refused.detail}, status=status)
        except EconomicsRefused as refused:
            return _answer({"code": refused.code, "detail": str(refused)}, status=403)
        except OperationalError:
            response = _answer({"code": "busy", "detail": "the database was busy: nothing was recorded"}, status=503)
            response["Retry-After"] = "2"
            return response


class ReadingLicenceReviewsView(_Act):
    """Record what was found in a source's licence."""

    @staticmethod
    def act(desk, person, key, body) -> dict:
        return desk._review(desk.record_review(person, key, body))


class ReadingSwitchView(_Act):
    """Switch a source on or off."""

    @staticmethod
    def act(desk, person, key, body) -> dict:
        return desk._switch(desk.record_switch(person, key, body))


urlpatterns = [
    path("economics/reading/sources/", ReadingSourcesView.as_view(), name="economics-reading-sources"),
    path("economics/reading/rounds/", ReadingRoundsView.as_view(), name="economics-reading-rounds"),
    path("economics/reading/records/", ReadingRecordsView.as_view(), name="economics-reading-records"),
    path(
        "economics/reading/sources/<slug:key>/licence-reviews/",
        ReadingLicenceReviewsView.as_view(),
        name="economics-reading-licence-reviews",
    ),
    path(
        "economics/reading/sources/<slug:key>/switch/", ReadingSwitchView.as_view(), name="economics-reading-switch"
    ),
]
