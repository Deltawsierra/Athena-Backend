"""The routes of the values taken over from outside (:mod:`.outside_values`) and of the releases of
starting values (:mod:`.starting_values`).

Mounted under ``/api/assurance/`` by :mod:`assurance.urls`, GUARDED, in a guard of its own: a fault
here leaves these routes unserved and nothing else.

- ``GET economics/outside-values/?about=&before=``: the values; ``POST``: one typed in with its page;
- ``POST economics/outside-values/take/``: one taken over from a record of the reading desk;
- ``GET economics/outside-values/beside/``: an amount as stated and beside it in today's money, or in
  another currency. A reading: nothing is recorded;
- ``GET economics/outside-values/<uuid>/``: one value;
- ``GET economics/starting-values/``: the releases, the one in force whole; ``POST``: publish one;
- ``POST economics/starting-values/preview/``: what a release would hold. Nothing is recorded;
- ``GET economics/starting-values/<uuid>/``: one release; ``POST .../confirm/`` and ``.../withdraw/``.

An analyst or an admin reads; a viewer does not (403), and only an admin writes. A body is strict
JSON of at most 64 KiB. What the rules refuse is 400 with its code, an unknown id 404, what is
recorded otherwise already 409, the publisher as second person 403, and a busy database 503 with
nothing recorded. None of these is a stop (``safety.stops.NOT_STOPS``), none names a deployment, and
no stop reads what they write. The modules themselves are imported inside the views.
"""

from __future__ import annotations

from django.db import OperationalError
from django.urls import path
from rest_framework.views import APIView

from accounts.permissions import IsAdmin, IsAdminOrAnalyst

from ..api import StrictJSONParser, _table_unavailable
from ..engine import currency as _currency
from .api import _answer, _asked

#: The refusals that rest on what is recorded and not on what was sent: 409.
CONFLICTS = frozenset(
    {
        "outside_value_record_not_usable",
        "outside_value_not_verified",
        "outside_value_replaced",
        "outside_value_raced",
        "starting_differs",
        "starting_nothing_changed",
        "starting_outdated",
        "starting_confirmed_already",
        "starting_withdrawn_already",
        "starting_not_verified",
        "starting_raced",
    }
)
UNKNOWN = frozenset({"outside_value_unknown", "starting_unknown"})


def _served(make, status: int = 200, *, reads: bool = False):
    """The answer of ``make``, given both modules, or why there is none."""
    from ..models import EconomicsRefused
    from . import outside_values, starting_values

    try:
        _currency.require_pinned()
        return _answer(make(outside_values, starting_values), status=status)
    except (
        outside_values.OutsideValueRefused,
        starting_values.StartingRefused,
    ) as refused:
        code = (
            404
            if refused.code in UNKNOWN
            else 409
            if refused.code in CONFLICTS
            else 400
        )
        if refused.code == "starting_second_person_required":
            code = 403
        return _answer({"code": refused.code, "detail": str(refused)}, status=code)
    except EconomicsRefused as refused:
        return _answer({"code": refused.code, "detail": str(refused)}, status=403)
    except _currency.CurrencyTableInvalid:
        return _table_unavailable()
    except OperationalError:
        if reads:
            raise
        response = _answer(
            {"code": "busy", "detail": "the database was busy: nothing was recorded"},
            status=503,
        )
        response["Retry-After"] = "2"
        return response


class _ReadOrWrite(APIView):
    parser_classes = [StrictJSONParser]

    def get_permissions(self):
        return [IsAdmin() if self.request.method == "POST" else IsAdminOrAnalyst()]


class OutsideValuesView(_ReadOrWrite):
    """The values taken over, and one more typed in with its page and its day."""

    def get(self, request):
        asked = _asked(request, "about", "before")
        return _served(lambda values, _: values.values_document(**asked), reads=True)

    def post(self, request):
        return _served(
            lambda values, _: values.enter(request.user, request.data), status=201
        )


class OutsideValueTakeView(APIView):
    """One value taken over from a record of the reading desk."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request):
        return _served(
            lambda values, _: values.take(request.user, request.data), status=201
        )


class OutsideValueBesideView(APIView):
    """An amount as stated, and beside it in today's money or in another currency."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request):
        asked = _asked(request, "amount", "currency", "when", "index", "rate")
        return _served(lambda values, _: values.beside(**asked), reads=True)


class OutsideValueView(APIView):
    """One value."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request, uuid):
        _asked(request)
        return _served(lambda values, _: values.one_document(uuid), reads=True)


class StartingReleasesView(_ReadOrWrite):
    """The releases of starting values, and one more of them."""

    def get(self, request):
        _asked(request)
        return _served(lambda _, starting: starting.releases_document(), reads=True)

    def post(self, request):
        return _served(
            lambda _, starting: starting.publish(request.user, request.data), status=201
        )


class StartingPreviewView(APIView):
    """What a release would hold. It records nothing."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request):
        return _served(lambda _, starting: starting.preview(request.user, request.data))


class StartingReleaseView(APIView):
    """One release, whole."""

    permission_classes = [IsAdminOrAnalyst]

    def get(self, request, uuid):
        _asked(request)
        return _served(lambda _, starting: starting.one_document(uuid), reads=True)


class StartingConfirmView(APIView):
    """The second person of a release."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request, uuid):
        return _served(
            lambda _, starting: starting.confirm(request.user, uuid, request.data),
            status=201,
        )


class StartingWithdrawView(APIView):
    """A release withdrawn, with why."""

    permission_classes = [IsAdmin]
    parser_classes = [StrictJSONParser]

    def post(self, request, uuid):
        return _served(
            lambda _, starting: starting.withdraw(request.user, uuid, request.data),
            status=201,
        )


_VALUES, _STARTING = "economics/outside-values", "economics/starting-values"
urlpatterns = [
    path(f"{_VALUES}/", OutsideValuesView.as_view(), name="economics-outside-values"),
    path(
        f"{_VALUES}/take/",
        OutsideValueTakeView.as_view(),
        name="economics-outside-value-take",
    ),
    path(
        f"{_VALUES}/beside/",
        OutsideValueBesideView.as_view(),
        name="economics-outside-value-beside",
    ),
    path(
        f"{_VALUES}/<uuid:uuid>/",
        OutsideValueView.as_view(),
        name="economics-outside-value",
    ),
    path(
        f"{_STARTING}/",
        StartingReleasesView.as_view(),
        name="economics-starting-values",
    ),
    path(
        f"{_STARTING}/preview/",
        StartingPreviewView.as_view(),
        name="economics-starting-preview",
    ),
    path(
        f"{_STARTING}/<uuid:uuid>/",
        StartingReleaseView.as_view(),
        name="economics-starting-release",
    ),
    path(
        f"{_STARTING}/<uuid:uuid>/confirm/",
        StartingConfirmView.as_view(),
        name="economics-starting-confirm",
    ),
    path(
        f"{_STARTING}/<uuid:uuid>/withdraw/",
        StartingWithdrawView.as_view(),
        name="economics-starting-withdraw",
    ),
]
