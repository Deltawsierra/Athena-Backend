"""The routes of the collection of incidents that happened to others (:mod:`.incidents`).

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a
fault here leaves these routes unserved and nothing else.

- ``GET economics/incidents/?state=&before=``: the collection; ``POST``: a report entered by
  hand, as a new incident or under the one that holds its reference number;
- ``GET economics/incidents/use/``: what the collection may be used for;
- ``GET economics/incidents/<uuid>/?on=``: one incident, and what it cost as known on a day;
- ``POST economics/incidents/<uuid>/reports/``, ``.../losses/``, ``.../facts/`` and
  ``.../join/``: a further report, an amount or its correction, the facts, the same incident;
- ``POST economics/incidents/drafts/``: a draft of a penalty the reading desk proposed;
- ``POST economics/incidents/reports/<uuid>/accept/``: a person has read such a draft.

An analyst or an admin reads; a viewer does not (403), and only an admin writes. A body is
strict JSON of at most 64 KiB. What the rules refuse is 400 with its code, an unknown id 404,
what is recorded otherwise already 409, and a busy database 503 with nothing recorded.

A text from outside is served as the desk serves one: a JSON string, ``nosniff`` and
``no-store``. The collection belongs to the installation, so no route names a deployment. None
of these is a stop (``safety.stops.NOT_STOPS``), and no stop reads what they write. The
collection's own modules are imported inside the views.
"""

from __future__ import annotations

from django.db import OperationalError
from django.urls import path
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst

from ..api import StrictJSONParser, _table_unavailable
from ..engine import currency as _currency
from .api import _answer, _asked
from .held import busy

#: The refusals that rest on what is recorded and not on what was sent: 409.
CONFLICTS = frozenset({
    "incident_replaced", "incident_names_no_amount", "incident_draft", "incident_not_a_draft", "incident_accepted_already",
    "incident_joined_already", "incident_same_entry", "incident_marks_disagree", "incident_proposal_not_usable",
    "incident_drafted_already", "incident_not_verified", "incident_raced",
})


def _served(make, status: int = 200):
    """The answer of ``make``, given the collection's module, or why there is none. A read that
    the database fails is answered as every other read is (:mod:`safety.degraded`)."""
    from ..models import EconomicsRefused
    from . import incidents

    try:
        return _answer(make(incidents), status=status)
    except incidents.IncidentRefused as refused:
        code = 404 if refused.code == "incident_unknown" else 409 if refused.code in CONFLICTS else 400
        return _answer({"code": refused.code, "detail": str(refused)}, status=code)
    except EconomicsRefused as refused:
        return _answer({"code": refused.code, "detail": str(refused)}, status=403)
    except _currency.CurrencyTableInvalid:
        return _table_unavailable()
    except OperationalError as error:
        if status == 200:
            raise
        return busy(error)


class IncidentsView(APIView):
    """The collection, and a report entered by hand."""

    parser_classes = [StrictJSONParser]

    def get_permissions(self):
        return [IsAdmin() if self.request.method == "POST" else IsAdminOrAnalyst()]

    def get(self, request):
        asked = _asked(request, "state", "before")
        return _served(lambda incidents: incidents.incidents_document(**asked))

    def post(self, request):
        return _served(lambda incidents: incidents.enter(request.user, request.data), status=201)


class IncidentUseView(APIView):
    """What the collection may be used for."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        _asked(request)
        return _served(lambda incidents: incidents.use_document())


class IncidentView(APIView):
    """One incident."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request, uuid):
        asked = _asked(request, "on")
        return _served(lambda incidents: incidents.incident_document(uuid, **asked))


class _Write(APIView):
    """One write of an admin: recorded as rows of its own, or refused."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]
    @staticmethod
    def does(incidents):
        """The function of :mod:`.incidents` that does it."""
        raise NotImplementedError

    def post(self, request, **named):
        return _served(
            lambda incidents: self.does(incidents)(request.user, *named.values(), request.data), status=201)


class IncidentDraftsView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.draft


class IncidentAcceptView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.accept


class IncidentReportsView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.add_report


class IncidentLossesView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.add_loss


class IncidentFactsView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.set_facts


class IncidentJoinView(_Write):
    @staticmethod
    def does(incidents):
        return incidents.join


_ROOT = "economics/incidents"
urlpatterns = [
    path(f"{_ROOT}/", IncidentsView.as_view(), name="economics-incidents"),
    path(f"{_ROOT}/use/", IncidentUseView.as_view(), name="economics-incidents-use"),
    path(f"{_ROOT}/drafts/", IncidentDraftsView.as_view(), name="economics-incident-drafts"),
    path(f"{_ROOT}/reports/<uuid:uuid>/accept/", IncidentAcceptView.as_view(), name="economics-incident-accept"),
    path(f"{_ROOT}/<uuid:uuid>/", IncidentView.as_view(), name="economics-incident"),
    path(f"{_ROOT}/<uuid:uuid>/reports/", IncidentReportsView.as_view(), name="economics-incident-reports"),
    path(f"{_ROOT}/<uuid:uuid>/losses/", IncidentLossesView.as_view(), name="economics-incident-losses"),
    path(f"{_ROOT}/<uuid:uuid>/facts/", IncidentFactsView.as_view(), name="economics-incident-facts"),
    path(f"{_ROOT}/<uuid:uuid>/join/", IncidentJoinView.as_view(), name="economics-incident-join"),
]
