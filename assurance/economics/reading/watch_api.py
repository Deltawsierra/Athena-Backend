"""The routes of the two watches of the installation (:mod:`.watches`): changes in insurers'
policies for AI, and new duties to report.

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves these routes unserved and nothing else.

- ``GET economics/watches/?about=&before=``: the entries, and the drafts nobody accepted;
  ``POST``: a change an admin read and entered by hand;
- ``GET economics/watches/<uuid>/``: one entry;
- ``POST economics/watches/drafts/``: a draft of a filing or a rule the reading desk proposed;
- ``POST economics/watches/drafts/<uuid>/accept/``: a person read it and says what it says.

An analyst or an admin reads; a viewer does not (403), and only an admin writes. Bodies, codes
and headers are as at the collection of incidents (:mod:`.incident_api`). No route names a
deployment, none is a stop (``safety.stops.NOT_STOPS``), and no stop reads what they write.
"""

from __future__ import annotations

from django.db import OperationalError
from django.urls import path
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst

from ..api import StrictJSONParser
from .api import _answer, _asked

#: The refusals that rest on what is recorded and not on what was sent: 409.
CONFLICTS = frozenset({
    "watch_replaced", "watch_replaces_another_kind", "watch_accepted_already", "watch_drafted_already",
    "watch_proposal_not_usable", "watch_not_verified", "watch_raced",
})


def _served(make, status: int = 200):
    from ..models import EconomicsRefused
    from . import watches

    try:
        return _answer(make(watches), status=status)
    except watches.WatchRefused as refused:
        code = 404 if refused.code == "watch_unknown" else 409 if refused.code in CONFLICTS else 400
        return _answer({"code": refused.code, "detail": str(refused)}, status=code)
    except EconomicsRefused as refused:
        return _answer({"code": refused.code, "detail": str(refused)}, status=403)
    except OperationalError:
        if status == 200:
            raise
        response = _answer({"code": "busy", "detail": "the database was busy: nothing was recorded"}, status=503)
        response["Retry-After"] = "2"
        return response


class WatchesView(APIView):
    """The entries of both watches, and one entered by hand."""

    parser_classes = [StrictJSONParser]

    def get_permissions(self):
        return [IsAdmin() if self.request.method == "POST" else IsAdminOrAnalyst()]

    def get(self, request):
        asked = _asked(request, "about", "before")
        return _served(lambda watches: watches.watches_document(**asked))

    def post(self, request):
        return _served(lambda watches: watches.enter(request.user, request.data), status=201)


class WatchView(APIView):
    """One entry."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request, uuid):
        _asked(request)
        return _served(lambda watches: watches.one_document(uuid))


class WatchDraftsView(APIView):
    """A draft of what the reading desk proposed."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request):
        return _served(lambda watches: watches.draft(request.user, request.data), status=201)


class WatchAcceptView(APIView):
    """A person has read a draft's source, and says what it says."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request, uuid):
        return _served(lambda watches: watches.accept(request.user, uuid, request.data), status=201)


_ROOT = "economics/watches"
urlpatterns = [
    path(f"{_ROOT}/", WatchesView.as_view(), name="economics-watches"),
    path(f"{_ROOT}/drafts/", WatchDraftsView.as_view(), name="economics-watch-drafts"),
    path(f"{_ROOT}/drafts/<uuid:uuid>/accept/", WatchAcceptView.as_view(), name="economics-watch-accept"),
    path(f"{_ROOT}/<uuid:uuid>/", WatchView.as_view(), name="economics-watch"),
]
